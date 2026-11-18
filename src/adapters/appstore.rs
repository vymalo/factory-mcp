use async_trait::async_trait;
use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};

use crate::ports::{
    AppStoreConnectClient, ReleaseTestFlightInput, ReleaseTestFlightOutput, TestFlightBuildInfo,
    TestFlightBuildStatusInput, TestFlightBuildStatusOutput, ToolPortError, validate_path_segment,
    validate_reverse_dns, validate_safe_ident,
};

#[derive(Clone)]
pub struct ReqwestAppStoreConnectClient {
    client: reqwest::Client,
    api_base_url: String,
    bearer_token: Option<String>,
    issuer_id: Option<String>,
    key_id: Option<String>,
    private_key_pem: Option<String>,
}

impl ReqwestAppStoreConnectClient {
    pub fn new(
        client: reqwest::Client,
        api_base_url: String,
        bearer_token: Option<String>,
        issuer_id: Option<String>,
        key_id: Option<String>,
        private_key_pem: Option<String>,
    ) -> Self {
        Self {
            client,
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            bearer_token,
            issuer_id,
            key_id,
            private_key_pem,
        }
    }

    fn resolve_bearer_token(&self) -> Result<String, ToolPortError> {
        if let Some(ref token) = self.bearer_token {
            return Ok(token.clone());
        }
        let (Some(issuer_id), Some(key_id), Some(pem)) =
            (&self.issuer_id, &self.key_id, &self.private_key_pem)
        else {
            return Err(ToolPortError::Execution(
                "App Store Connect credentials not configured (set ASC_BEARER_TOKEN or ASC_ISSUER_ID + ASC_KEY_ID + ASC_PRIVATE_KEY_PEM)".to_string(),
            ));
        };

        #[derive(Serialize)]
        struct AscClaims<'a> {
            iss: &'a str,
            iat: i64,
            exp: i64,
            aud: &'a str,
        }

        let now = Utc::now().timestamp();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(key_id.clone());
        header.typ = Some("JWT".to_string());

        let claims = AscClaims {
            iss: issuer_id,
            iat: now,
            exp: now + 600,
            aud: "appstoreconnect-v1",
        };
        let key = EncodingKey::from_ec_pem(pem.as_bytes()).map_err(|e| {
            ToolPortError::Execution(format!("invalid ASC ES256 private key PEM: {e}"))
        })?;
        jsonwebtoken::encode(&header, &claims, &key)
            .map_err(|e| ToolPortError::Execution(format!("failed to sign ASC JWT: {e}")))
    }

    async fn resolve_app_id(&self, token: &str, bundle_id: &str) -> Result<String, ToolPortError> {
        #[derive(Deserialize)]
        struct AppsResp {
            data: Vec<AppItem>,
        }
        #[derive(Deserialize)]
        struct AppItem {
            id: String,
        }

        let mut url = reqwest::Url::parse(&format!("{}/v1/apps", self.api_base_url))
            .map_err(|e| ToolPortError::InvalidInput(format!("invalid ASC URL: {e}")))?;
        url.query_pairs_mut()
            .append_pair("filter[bundleId]", bundle_id)
            .append_pair("limit", "1");

        let resp = self
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!("ASC apps lookup failed: {}", e.without_url()))
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(ToolPortError::Execution(format!(
                "ASC apps lookup returned HTTP {status}: {}",
                text.chars().take(256).collect::<String>()
            )));
        }
        let apps: AppsResp = resp.json().await.map_err(|e| {
            ToolPortError::Execution(format!("failed to decode ASC apps response: {e}"))
        })?;
        apps.data
            .into_iter()
            .next()
            .map(|a| a.id)
            .ok_or_else(|| ToolPortError::Execution(format!("no ASC app found for '{bundle_id}'")))
    }

    async fn resolve_beta_group_id(
        &self,
        token: &str,
        app_id: &str,
        group_name_or_id: &str,
    ) -> Result<String, ToolPortError> {
        #[derive(Deserialize)]
        struct GroupsResp {
            data: Vec<GroupItem>,
        }
        #[derive(Deserialize)]
        struct GroupItem {
            id: String,
            attributes: GroupAttrs,
        }
        #[derive(Deserialize)]
        struct GroupAttrs {
            name: Option<String>,
        }

        validate_path_segment(app_id, "app_id")?;
        let url = build_asc_url(&self.api_base_url, &["v1", "apps", app_id, "betaGroups"])?;
        let resp = self
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!(
                    "ASC betaGroups lookup failed: {}",
                    e.without_url()
                ))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(ToolPortError::Execution(format!(
                "ASC betaGroups returned HTTP {status}: {}",
                text.chars().take(256).collect::<String>()
            )));
        }

        let groups: GroupsResp = resp.json().await.map_err(|e| {
            ToolPortError::Execution(format!("failed to decode ASC betaGroups: {e}"))
        })?;
        groups
            .data
            .into_iter()
            .find(|g| {
                g.id == group_name_or_id
                    || g.attributes
                        .name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(group_name_or_id))
            })
            .map(|g| g.id)
            .ok_or_else(|| {
                ToolPortError::Execution(format!(
                    "beta group '{group_name_or_id}' not found for app '{app_id}'"
                ))
            })
    }
}

#[derive(Debug, Deserialize)]
struct AscBuildsResp {
    data: Vec<AscBuildItem>,
}

#[derive(Debug, Deserialize)]
struct AscBuildItem {
    id: String,
    attributes: AscBuildAttrs,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AscBuildAttrs {
    version: Option<String>,
    build_number: Option<String>,
    processing_state: Option<String>,
    uploaded_date: Option<String>,
}

#[async_trait]
impl AppStoreConnectClient for ReqwestAppStoreConnectClient {
    async fn get_testflight_builds(
        &self,
        input: TestFlightBuildStatusInput,
    ) -> Result<TestFlightBuildStatusOutput, ToolPortError> {
        validate_reverse_dns(&input.bundle_id, "bundle_id")?;
        if let Some(ref version) = input.version {
            validate_safe_ident(version, "version")?;
        }
        let limit = input.limit.unwrap_or(10).clamp(1, 50);

        let token = self.resolve_bearer_token()?;
        let app_id = self.resolve_app_id(&token, &input.bundle_id).await?;

        let mut url = reqwest::Url::parse(&format!("{}/v1/builds", self.api_base_url))
            .map_err(|e| ToolPortError::InvalidInput(format!("invalid ASC URL: {e}")))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("filter[app]", &app_id);
            query.append_pair("limit", &limit.to_string());
            query.append_pair("sort", "-uploadedDate");
            if let Some(ref version) = input.version {
                query.append_pair("filter[version]", version);
            }
        }

        let resp = self
            .client
            .get(url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!("ASC builds query failed: {}", e.without_url()))
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(ToolPortError::Execution(format!(
                "ASC builds query returned HTTP {status}: {}",
                text.chars().take(256).collect::<String>()
            )));
        }

        let parsed: AscBuildsResp = resp.json().await.map_err(|e| {
            ToolPortError::Execution(format!("failed to decode ASC builds response: {e}"))
        })?;

        let builds = parsed
            .data
            .into_iter()
            .map(|b| TestFlightBuildInfo {
                id: b.id,
                version: b.attributes.version.unwrap_or_default(),
                build_number: b.attributes.build_number,
                processing_state: b
                    .attributes
                    .processing_state
                    .unwrap_or_else(|| "UNKNOWN".to_string()),
                uploaded_date: b.attributes.uploaded_date.unwrap_or_default(),
            })
            .collect();

        Ok(TestFlightBuildStatusOutput {
            bundle_id: input.bundle_id,
            builds,
        })
    }

    async fn release_testflight(
        &self,
        input: ReleaseTestFlightInput,
        approver: &str,
    ) -> Result<ReleaseTestFlightOutput, ToolPortError> {
        validate_reverse_dns(&input.bundle_id, "bundle_id")?;
        validate_path_segment(&input.build_id, "build_id")?;
        if let Some(ref group) = input.beta_group {
            let trimmed = group.trim();
            if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
                return Err(ToolPortError::InvalidInput(
                    "beta_group must be 1..=128 non-control characters".to_string(),
                ));
            }
        }

        let token = self.resolve_bearer_token()?;
        let app_id = self.resolve_app_id(&token, &input.bundle_id).await?;

        if let Some(ref group_name_or_id) = input.beta_group {
            let group_id = self
                .resolve_beta_group_id(&token, &app_id, group_name_or_id)
                .await?;
            validate_path_segment(&group_id, "beta_group_id")?;
            let url = build_asc_url(
                &self.api_base_url,
                &["v1", "betaGroups", &group_id, "relationships", "builds"],
            )?;
            let resp = self
                .client
                .post(url)
                .bearer_auth(&token)
                .json(&serde_json::json!({
                    "data": [{ "type": "builds", "id": input.build_id }]
                }))
                .send()
                .await
                .map_err(|e| {
                    ToolPortError::Execution(format!(
                        "ASC betaGroups build assignment failed: {}",
                        e.without_url()
                    ))
                })?;

            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(ToolPortError::Execution(format!(
                    "ASC betaGroups build assignment returned HTTP {status}: {}",
                    text.chars().take(256).collect::<String>()
                )));
            }

            Ok(ReleaseTestFlightOutput {
                status: "distributed_to_beta_group".to_string(),
                bundle_id: input.bundle_id,
                build_id: input.build_id,
                beta_group: Some(group_id),
                approver: approver.to_string(),
            })
        } else {
            let url = format!("{}/v1/betaAppReviewSubmissions", self.api_base_url);
            let resp = self
                .client
                .post(url)
                .bearer_auth(&token)
                .json(&serde_json::json!({
                    "data": {
                        "type": "betaAppReviewSubmissions",
                        "relationships": {
                            "build": {
                                "data": { "type": "builds", "id": input.build_id }
                            }
                        }
                    }
                }))
                .send()
                .await
                .map_err(|e| {
                    ToolPortError::Execution(format!(
                        "ASC betaAppReviewSubmissions failed: {}",
                        e.without_url()
                    ))
                })?;

            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(ToolPortError::Execution(format!(
                    "ASC betaAppReviewSubmissions returned HTTP {status}: {}",
                    text.chars().take(256).collect::<String>()
                )));
            }

            Ok(ReleaseTestFlightOutput {
                status: "submitted_for_beta_review".to_string(),
                bundle_id: input.bundle_id,
                build_id: input.build_id,
                beta_group: None,
                approver: approver.to_string(),
            })
        }
    }
}

fn build_asc_url(base_url: &str, segments: &[&str]) -> Result<reqwest::Url, ToolPortError> {
    let mut url = reqwest::Url::parse(base_url)
        .map_err(|e| ToolPortError::InvalidInput(format!("invalid ASC URL: {e}")))?;
    {
        let mut path_segs = url
            .path_segments_mut()
            .map_err(|_| ToolPortError::InvalidInput("ASC URL cannot be a base".to_string()))?;
        path_segs.pop_if_empty();
        for seg in segments {
            path_segs.push(seg);
        }
    }
    Ok(url)
}
