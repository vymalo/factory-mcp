use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use authkestra::axum::resource_refusal_response;
use authkestra::core::auth::state::{
    IDENTITY_ATTR_AUTH_TIME, IDENTITY_ATTR_STEP_UP_SATISFIED, Identity,
};
use authkestra::mcp::www_authenticate_unauthorized;
use authkestra::resource::jwt::{Jwks, JwtStrategy, ValidationConfig};
use authkestra::resource::{Guard, ResourceRefusal};
use axum::extract::{FromRef, FromRequestParts};
use axum::http::{StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::config::{ConfigError, OidcConfig};

pub const DEFAULT_STEP_UP_AMR_VALUES: &[&str] = &["mfa", "webauthn", "hwk", "totp", "otp"];

#[derive(Clone, Debug, Deserialize)]
pub struct VerifiedJwtClaims {
    pub sub: String,
    pub iss: Option<String>,
    pub email: Option<String>,
    pub preferred_username: Option<String>,
    pub scope: Option<String>,
    pub scp: Option<Vec<String>>,
    pub roles: Option<Vec<String>>,
    pub groups: Option<Vec<String>>,
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    pub amr: Option<Vec<String>>,
}

impl VerifiedJwtClaims {
    pub fn granted_scopes(&self) -> BTreeSet<String> {
        let mut scopes = BTreeSet::new();
        if let Some(ref s) = self.scope {
            for item in s.split_whitespace() {
                if !item.is_empty() {
                    scopes.insert(item.to_string());
                }
            }
        }
        if let Some(ref scp) = self.scp {
            for item in scp {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    scopes.insert(trimmed.to_string());
                }
            }
        }
        scopes
    }

    pub fn granted_roles(&self) -> BTreeSet<String> {
        let mut roles = BTreeSet::new();
        if let Some(ref r) = self.roles {
            for item in r {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    roles.insert(trimmed.to_string());
                }
            }
        }
        if let Some(ref g) = self.groups {
            for item in g {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    roles.insert(trimmed.to_string());
                }
            }
        }
        roles
    }
}

pub fn claims_to_identity(
    claims: &VerifiedJwtClaims,
    default_issuer: &str,
    step_up_acr_values: &[String],
) -> Identity {
    let provider_id = claims
        .iss
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_issuer.to_string());

    let mut attributes = HashMap::new();

    let scopes = claims.granted_scopes();
    if !scopes.is_empty() {
        let joined: Vec<&str> = scopes.iter().map(String::as_str).collect();
        attributes.insert("scope".to_string(), joined.join(" "));
    }

    // Never fabricate auth_time from iat; ReproofRequirement fails closed when absent.
    if let Some(auth_time) = claims.auth_time {
        attributes.insert(IDENTITY_ATTR_AUTH_TIME.to_string(), auth_time.to_string());
    }

    let acr_satisfied = claims
        .acr
        .as_deref()
        .is_some_and(|acr| step_up_acr_values.iter().any(|allowed| allowed == acr));
    let amr_satisfied = claims.amr.as_ref().is_some_and(|amrs| {
        amrs.iter().any(|amr| {
            let lower = amr.to_ascii_lowercase();
            DEFAULT_STEP_UP_AMR_VALUES.contains(&lower.as_str())
        })
    });

    if acr_satisfied || amr_satisfied {
        attributes.insert(
            IDENTITY_ATTR_STEP_UP_SATISFIED.to_string(),
            "true".to_string(),
        );
    }

    Identity {
        provider_id,
        external_id: claims.sub.clone(),
        email: claims.email.clone(),
        username: claims.preferred_username.clone(),
        attributes,
    }
}

#[derive(Clone, Debug)]
pub struct ApproverPolicy {
    pub required_scopes: Vec<String>,
    pub accepted_roles: Vec<String>,
    pub require_same_requester_identity: bool,
}

impl ApproverPolicy {
    pub fn is_authorized_approver(&self, claims: &VerifiedJwtClaims) -> bool {
        let granted_scopes = claims.granted_scopes();
        let granted_roles = claims.granted_roles();

        let scope_ok = !self.required_scopes.is_empty()
            && self
                .required_scopes
                .iter()
                .all(|req| granted_scopes.contains(req));

        let role_ok = !self.accepted_roles.is_empty()
            && self
                .accepted_roles
                .iter()
                .any(|role| granted_roles.contains(role));

        scope_ok || role_ok
    }
}

#[derive(Clone)]
pub struct JwksReadiness {
    jwks_url: Option<String>,
    ready: Arc<AtomicBool>,
    client: reqwest::Client,
}

impl JwksReadiness {
    pub fn static_ready() -> Self {
        Self {
            jwks_url: None,
            ready: Arc::new(AtomicBool::new(true)),
            client: reqwest::Client::new(),
        }
    }

    pub fn for_remote(jwks_url: String, client: reqwest::Client) -> Self {
        Self {
            jwks_url: Some(jwks_url),
            ready: Arc::new(AtomicBool::new(false)),
            client,
        }
    }

    pub fn is_ready_cached(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub async fn check_ready(&self) -> Result<(), String> {
        if self.ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(url) = &self.jwks_url else {
            self.ready.store(true, Ordering::Release);
            return Ok(());
        };
        let resp = self
            .client
            .get(url)
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .map_err(|e| format!("JWKS probe failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("JWKS endpoint returned HTTP {}", resp.status()));
        }
        let jwks: Jwks = resp
            .json()
            .await
            .map_err(|e| format!("JWKS response invalid JSON: {e}"))?;
        if jwks.keys.is_empty() {
            return Err("JWKS endpoint returned zero keys".to_string());
        }
        self.ready.store(true, Ordering::Release);
        Ok(())
    }
}

pub fn build_guard_from_oidc(
    oidc: &OidcConfig,
    http_client: reqwest::Client,
) -> Result<(Arc<Guard<VerifiedJwtClaims>>, JwksReadiness, String), ConfigError> {
    let mut builder = ValidationConfig::builder()
        .refresh_interval(oidc.jwks_refresh_interval)
        .require_kid(oidc.require_kid)
        .leeway(oidc.leeway_secs);

    if let Some(ref iss) = oidc.issuer {
        builder = builder.issuer(iss);
    }
    if !oidc.audiences.is_empty() {
        builder = builder.audiences(oidc.audiences.iter().cloned());
    }

    let readiness = if let Some(ref static_json) = oidc.static_jwks_json {
        let jwks: Jwks = serde_json::from_str(static_json).map_err(|e| ConfigError::Invalid {
            key: "OIDC_STATIC_JWKS_JSON",
            reason: format!("invalid JWKS JSON: {e}"),
        })?;
        builder = builder.static_jwks(jwks);
        JwksReadiness::static_ready()
    } else if let Some(ref jwks_url) = oidc.jwks_url {
        builder = builder.jwks_url(jwks_url);
        JwksReadiness::for_remote(jwks_url.clone(), http_client)
    } else {
        return Err(ConfigError::Missing(
            "OIDC_JWKS_URL or OIDC_STATIC_JWKS_JSON",
        ));
    };

    let validation_config = builder.build();
    let strategy = JwtStrategy::<VerifiedJwtClaims>::new(validation_config);
    let guard = Arc::new(Guard::builder().strategy(strategy).build());
    let default_issuer = oidc
        .issuer
        .clone()
        .unwrap_or_else(|| "factory-oidc".to_string());

    Ok((guard, readiness, default_issuer))
}

#[derive(Clone, Debug)]
pub struct MetadataUrl(pub String);

pub struct AuthenticatedCaller(pub VerifiedJwtClaims);

impl<S> FromRequestParts<S> for AuthenticatedCaller
where
    S: Send + Sync,
    Arc<Guard<VerifiedJwtClaims>>: FromRef<S>,
    MetadataUrl: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let guard = Arc::<Guard<VerifiedJwtClaims>>::from_ref(state);
        let MetadataUrl(metadata_url) = MetadataUrl::from_ref(state);

        match guard.authenticate_with_refusal(parts).await {
            Ok(Some(claims)) => Ok(AuthenticatedCaller(claims)),
            Ok(None) => {
                let www_auth = www_authenticate_unauthorized(&metadata_url);
                let mut resp = (
                    StatusCode::UNAUTHORIZED,
                    [
                        (header::WWW_AUTHENTICATE, www_auth.as_str()),
                        (header::CACHE_CONTROL, "no-store"),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    ],
                    axum::Json(serde_json::json!({
                        "error": "unauthorized",
                        "error_description": "Missing or unsupported Authorization credential"
                    })),
                )
                    .into_response();
                resp.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_str(&www_auth)
                        .unwrap_or_else(|_| header::HeaderValue::from_static("Bearer")),
                );
                Err(resp)
            }
            Err(refusal) => {
                let normalized = normalize_refusal(refusal);
                Err(resource_refusal_response(&normalized))
            }
        }
    }
}

fn normalize_refusal(refusal: ResourceRefusal) -> ResourceRefusal {
    if refusal.status == 500
        && let Some(desc) = refusal.error_description.as_deref()
    {
        let desc_lower = desc.to_ascii_lowercase();
        if desc_lower.contains("missing a 'kid'") || desc_lower.contains("key not found") {
            return ResourceRefusal::invalid_token(refusal.scheme, desc);
        }
        if desc_lower.starts_with("http error:") || desc_lower.starts_with("discovery error:") {
            return ResourceRefusal::temporarily_unavailable(refusal.scheme, desc);
        }
    }
    refusal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_to_identity_never_fabricates_auth_time_and_checks_acr_amr() {
        let claims = VerifiedJwtClaims {
            sub: "u1".to_string(),
            iss: Some("https://idp.test".to_string()),
            email: None,
            preferred_username: None,
            scope: Some("factory:read".to_string()),
            scp: Some(vec!["factory:deploy".to_string()]),
            roles: Some(vec!["admin".to_string()]),
            groups: None,
            auth_time: None,
            acr: None,
            amr: Some(vec!["pwd".to_string()]),
        };

        let id = claims_to_identity(&claims, "fallback", &["urn:authkestra:acr:mfa".to_string()]);
        assert_eq!(id.provider_id, "https://idp.test");
        assert!(!id.attributes.contains_key(IDENTITY_ATTR_AUTH_TIME));
        assert!(!id.attributes.contains_key(IDENTITY_ATTR_STEP_UP_SATISFIED));
        let scopes = id.attributes.get("scope").unwrap();
        assert!(scopes.contains("factory:read"));
        assert!(scopes.contains("factory:deploy"));
    }

    #[test]
    fn approver_policy_checks_scope_or_role() {
        let policy = ApproverPolicy {
            required_scopes: vec!["factory:approve".to_string()],
            accepted_roles: vec!["approver".to_string(), "admin".to_string()],
            require_same_requester_identity: true,
        };

        let no_authz = VerifiedJwtClaims {
            sub: "u1".to_string(),
            iss: None,
            email: None,
            preferred_username: None,
            scope: Some("factory:deploy".to_string()),
            scp: None,
            roles: Some(vec!["viewer".to_string()]),
            groups: None,
            auth_time: Some(100),
            acr: None,
            amr: None,
        };
        assert!(!policy.is_authorized_approver(&no_authz));

        let by_scope = VerifiedJwtClaims {
            scope: Some("factory:deploy factory:approve".to_string()),
            ..no_authz.clone()
        };
        assert!(policy.is_authorized_approver(&by_scope));

        let by_group = VerifiedJwtClaims {
            groups: Some(vec!["admin".to_string()]),
            ..no_authz
        };
        assert!(policy.is_authorized_approver(&by_group));
    }

    #[test]
    fn normalize_refusal_maps_kid_to_401_jwks_errors_to_503_and_preserves_other_500() {
        let kid = normalize_refusal(ResourceRefusal::internal_error(
            "Token is Missing a 'kid' header",
        ));
        assert_eq!(kid.status, 401);
        assert_eq!(kid.error, "invalid_token");

        let key_not_found = normalize_refusal(ResourceRefusal::internal_error(
            "Key Not Found in JWKS cache",
        ));
        assert_eq!(key_not_found.status, 401);
        assert_eq!(key_not_found.error, "invalid_token");

        let http_err = normalize_refusal(ResourceRefusal::internal_error(
            "HTTP error: connection refused",
        ));
        assert_eq!(http_err.status, 503);
        assert_eq!(http_err.error, "temporarily_unavailable");

        let discovery_err = normalize_refusal(ResourceRefusal::internal_error(
            "Discovery error: issuer timed out",
        ));
        assert_eq!(discovery_err.status, 503);
        assert_eq!(discovery_err.error, "temporarily_unavailable");

        let original = ResourceRefusal::internal_error("unexpected state bug");
        let expected_scheme = original.scheme;
        let other = normalize_refusal(original);
        assert_eq!(other.status, 500);
        assert_eq!(other.error, "server_error");
        assert_eq!(other.scheme, expected_scheme);
        assert_eq!(
            other.error_description.as_deref(),
            Some("unexpected state bug")
        );
    }
}
