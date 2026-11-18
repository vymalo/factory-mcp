use async_trait::async_trait;
use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};

use crate::ports::{
    PlayReleaseInfo, PlayStoreClient, PlayTrackStatusInput, PlayTrackStatusOutput,
    ReleasePlayInternalInput, ReleasePlayInternalOutput, ToolPortError, validate_path_segment,
    validate_reverse_dns, validate_rollout_fraction,
};

#[derive(Clone)]
pub struct GooglePlayStoreClient {
    client: reqwest::Client,
    api_base_url: String,
    access_token: Option<String>,
    service_account_json: Option<String>,
}

impl GooglePlayStoreClient {
    pub fn new(
        client: reqwest::Client,
        api_base_url: String,
        access_token: Option<String>,
        service_account_json: Option<String>,
    ) -> Self {
        Self {
            client,
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            access_token,
            service_account_json,
        }
    }

    async fn resolve_bearer_token(&self) -> Result<String, ToolPortError> {
        if let Some(ref token) = self.access_token {
            return Ok(token.clone());
        }

        let Some(ref sa_json) = self.service_account_json else {
            return Err(ToolPortError::Execution(
                "Google Play credentials not configured (set GOOGLE_PLAY_ACCESS_TOKEN or GOOGLE_PLAY_SERVICE_ACCOUNT_JSON)".to_string(),
            ));
        };

        #[derive(Deserialize)]
        struct ServiceAccount {
            client_email: String,
            private_key: String,
            #[serde(default = "default_token_uri")]
            token_uri: String,
        }
        fn default_token_uri() -> String {
            "https://oauth2.googleapis.com/token".to_string()
        }

        #[derive(Serialize)]
        struct JwtAssertion<'a> {
            iss: &'a str,
            scope: &'a str,
            aud: &'a str,
            iat: i64,
            exp: i64,
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
        }

        let sa: ServiceAccount = serde_json::from_str(sa_json).map_err(|e| {
            ToolPortError::Execution(format!("invalid GOOGLE_PLAY_SERVICE_ACCOUNT_JSON: {e}"))
        })?;
        let now = Utc::now().timestamp();
        let claims = JwtAssertion {
            iss: &sa.client_email,
            scope: "https://www.googleapis.com/auth/androidpublisher",
            aud: &sa.token_uri,
            iat: now,
            exp: now + 3600,
        };
        let key = EncodingKey::from_rsa_pem(sa.private_key.as_bytes()).map_err(|e| {
            ToolPortError::Execution(format!("invalid Google Play private_key PEM: {e}"))
        })?;
        let assertion = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &key)
            .map_err(|e| {
                ToolPortError::Execution(format!("failed to sign Google Play OAuth JWT: {e}"))
            })?;

        let resp = self
            .client
            .post(&sa.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!(
                    "Google OAuth token exchange failed: {}",
                    e.without_url()
                ))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(ToolPortError::Execution(format!(
                "Google OAuth returned HTTP {status}: {}",
                text.chars().take(256).collect::<String>()
            )));
        }

        let token_resp: TokenResponse = resp.json().await.map_err(|e| {
            ToolPortError::Execution(format!("failed to decode Google OAuth response: {e}"))
        })?;
        Ok(token_resp.access_token)
    }

    async fn create_edit(&self, token: &str, package_name: &str) -> Result<String, ToolPortError> {
        #[derive(Deserialize)]
        struct EditResponse {
            id: String,
        }

        let url = build_play_url(
            &self.api_base_url,
            &[
                "androidpublisher",
                "v3",
                "applications",
                package_name,
                "edits",
            ],
        )?;
        let resp = self
            .client
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!("Play create edit failed: {}", e.without_url()))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(ToolPortError::Execution(format!(
                "Play create edit returned HTTP {status}: {}",
                text.chars().take(256).collect::<String>()
            )));
        }
        let edit: EditResponse = resp.json().await.map_err(|e| {
            ToolPortError::Execution(format!("failed to decode Play edit response: {e}"))
        })?;
        validate_path_segment(&edit.id, "edit_id")?;
        Ok(edit.id)
    }

    async fn delete_edit(&self, token: &str, package_name: &str, edit_id: &str) {
        if validate_path_segment(edit_id, "edit_id").is_err() {
            return;
        }
        if let Ok(url) = build_play_url(
            &self.api_base_url,
            &[
                "androidpublisher",
                "v3",
                "applications",
                package_name,
                "edits",
                edit_id,
            ],
        ) {
            let _ = self.client.delete(url).bearer_auth(token).send().await;
        }
    }
}

fn build_play_url(base_url: &str, segments: &[&str]) -> Result<reqwest::Url, ToolPortError> {
    let mut url = reqwest::Url::parse(base_url)
        .map_err(|e| ToolPortError::InvalidInput(format!("invalid Play API URL: {e}")))?;
    {
        let mut path_segs = url.path_segments_mut().map_err(|_| {
            ToolPortError::InvalidInput("Play API URL cannot be a base".to_string())
        })?;
        path_segs.pop_if_empty();
        for seg in segments {
            path_segs.push(seg);
        }
    }
    Ok(url)
}

#[derive(Debug, Deserialize)]
struct PlayTrackApiResponse {
    #[serde(default)]
    releases: Vec<PlayTrackApiRelease>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlayTrackApiRelease {
    name: Option<String>,
    status: Option<String>,
    #[serde(default)]
    version_codes: Vec<String>,
    user_fraction: Option<f64>,
}

#[async_trait]
impl PlayStoreClient for GooglePlayStoreClient {
    async fn get_track_status(
        &self,
        input: PlayTrackStatusInput,
    ) -> Result<PlayTrackStatusOutput, ToolPortError> {
        validate_reverse_dns(&input.package_name, "package_name")?;
        let track = input
            .track
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("internal")
            .to_string();
        validate_path_segment(&track, "track")?;

        let token = self.resolve_bearer_token().await?;
        let edit_id = self.create_edit(&token, &input.package_name).await?;
        validate_path_segment(&edit_id, "edit_id")?;

        let url = build_play_url(
            &self.api_base_url,
            &[
                "androidpublisher",
                "v3",
                "applications",
                &input.package_name,
                "edits",
                &edit_id,
                "tracks",
                &track,
            ],
        )?;
        let resp = self.client.get(url).bearer_auth(&token).send().await;
        self.delete_edit(&token, &input.package_name, &edit_id)
            .await;

        let resp = resp.map_err(|e| {
            ToolPortError::Execution(format!("Play get track failed: {}", e.without_url()))
        })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(ToolPortError::Execution(format!(
                "Play get track returned HTTP {status}: {}",
                text.chars().take(256).collect::<String>()
            )));
        }

        let parsed: PlayTrackApiResponse = resp.json().await.map_err(|e| {
            ToolPortError::Execution(format!("failed to decode Play track response: {e}"))
        })?;

        let releases = parsed
            .releases
            .into_iter()
            .map(|r| PlayReleaseInfo {
                name: r.name,
                status: r.status.unwrap_or_else(|| "unknown".to_string()),
                version_codes: r.version_codes,
                user_fraction: r.user_fraction.map(|f| f.to_string()),
            })
            .collect();

        Ok(PlayTrackStatusOutput {
            package_name: input.package_name,
            track,
            releases,
        })
    }

    async fn release_internal(
        &self,
        input: ReleasePlayInternalInput,
        approver: &str,
    ) -> Result<ReleasePlayInternalOutput, ToolPortError> {
        validate_reverse_dns(&input.package_name, "package_name")?;
        validate_path_segment(&input.track, "track")?;
        if input.version_code <= 0 {
            return Err(ToolPortError::InvalidInput(
                "version_code must be a positive integer".to_string(),
            ));
        }
        let user_fraction = match input.rollout_fraction {
            Some(ref frac) => Some(validate_rollout_fraction(frac)?),
            None => None,
        };

        let token = self.resolve_bearer_token().await?;
        let edit_id = self.create_edit(&token, &input.package_name).await?;
        validate_path_segment(&edit_id, "edit_id")?;

        let mut release_obj = serde_json::json!({
            "versionCodes": [input.version_code.to_string()],
            "status": input.release_status,
        });
        if let Some(ref name) = input.release_name {
            release_obj["name"] = serde_json::Value::String(name.clone());
        }
        if let Some(frac) = user_fraction {
            release_obj["userFraction"] = serde_json::json!(frac);
        }

        let track_url = build_play_url(
            &self.api_base_url,
            &[
                "androidpublisher",
                "v3",
                "applications",
                &input.package_name,
                "edits",
                &edit_id,
                "tracks",
                &input.track,
            ],
        )?;
        let update_resp = self
            .client
            .put(track_url)
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "track": input.track,
                "releases": [release_obj],
            }))
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!("Play update track failed: {}", e.without_url()))
            })?;

        if !update_resp.status().is_success() {
            let status = update_resp.status();
            let text = update_resp.text().await.unwrap_or_default();
            self.delete_edit(&token, &input.package_name, &edit_id)
                .await;
            return Err(ToolPortError::Execution(format!(
                "Play update track returned HTTP {status}: {}",
                text.chars().take(256).collect::<String>()
            )));
        }

        let commit_seg = format!("{edit_id}:commit");
        validate_path_segment(&commit_seg, "edit_id")?;
        let commit_url = build_play_url(
            &self.api_base_url,
            &[
                "androidpublisher",
                "v3",
                "applications",
                &input.package_name,
                "edits",
                &commit_seg,
            ],
        )?;
        let commit_resp = self
            .client
            .post(commit_url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!("Play commit edit failed: {}", e.without_url()))
            })?;

        if !commit_resp.status().is_success() {
            let status = commit_resp.status();
            let text = commit_resp.text().await.unwrap_or_default();
            return Err(ToolPortError::Execution(format!(
                "Play commit edit returned HTTP {status}: {}",
                text.chars().take(256).collect::<String>()
            )));
        }

        Ok(ReleasePlayInternalOutput {
            status: "committed".to_string(),
            package_name: input.package_name,
            track: input.track,
            edit_id,
            version_code: input.version_code,
            approver: approver.to_string(),
        })
    }
}
