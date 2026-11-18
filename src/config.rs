use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid configuration for {key}: {reason}")]
    Invalid { key: &'static str, reason: String },
    #[error("missing required configuration: {0}")]
    Missing(&'static str),
}

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub listen_addr: SocketAddr,
    pub log_format: LogFormat,
    pub oidc: OidcConfig,
    pub mcp: McpSecurityConfig,
    pub adapters: AdaptersConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Pretty,
}

#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub issuer: Option<String>,
    pub jwks_url: Option<String>,
    pub static_jwks_json: Option<String>,
    pub audiences: Vec<String>,
    pub require_kid: bool,
    pub jwks_refresh_interval: Duration,
    pub leeway_secs: u64,
}

#[derive(Clone, Debug)]
pub struct McpSecurityConfig {
    pub resource_uri: String,
    pub approval_base_url: String,
    pub approver_required_scopes: Vec<String>,
    pub approver_accepted_roles: Vec<String>,
    pub require_same_requester_identity: bool,
    pub approval_ttl_secs: u64,
    pub reproof_max_age_secs: u64,
    pub require_step_up: bool,
    pub step_up_acr_values: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct AdaptersConfig {
    pub github_api_url: String,
    pub github_token: Option<String>,
    pub blueprint_source_url: String,
    pub blueprint_work_dir: String,
    pub docker_bin: String,
    pub compose_work_dir: Option<String>,
    pub deploy_webhook_url: Option<String>,
    pub deploy_webhook_token: Option<String>,
    pub google_play_api_url: String,
    pub google_play_access_token: Option<String>,
    pub google_play_service_account_json: Option<String>,
    pub asc_api_url: String,
    pub asc_bearer_token: Option<String>,
    pub asc_issuer_id: Option<String>,
    pub asc_key_id: Option<String>,
    pub asc_private_key_pem: Option<String>,
    pub http_timeout_ms: u64,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let listen_addr_raw = match std::env::var("LISTEN_ADDR") {
            Ok(v) if !v.trim().is_empty() => v,
            _ => match std::env::var("PORT") {
                Ok(port) if !port.trim().is_empty() => format!("0.0.0.0:{}", port.trim()),
                _ => "0.0.0.0:8091".to_string(),
            },
        };
        let listen_addr: SocketAddr =
            listen_addr_raw.parse().map_err(|e| ConfigError::Invalid {
                key: "LISTEN_ADDR",
                reason: format!("invalid socket address '{listen_addr_raw}': {e}"),
            })?;

        let log_format = match std::env::var("LOG_FORMAT")
            .unwrap_or_else(|_| "json".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "pretty" => LogFormat::Pretty,
            _ => LogFormat::Json,
        };

        let issuer = non_empty_env("OIDC_ISSUER");
        let jwks_url = non_empty_env("OIDC_JWKS_URL");
        let static_jwks_json = non_empty_env("OIDC_STATIC_JWKS_JSON");

        if jwks_url.is_none() && static_jwks_json.is_none() {
            return Err(ConfigError::Missing(
                "OIDC_JWKS_URL or OIDC_STATIC_JWKS_JSON",
            ));
        }

        let audiences = parse_csv_env("OIDC_AUDIENCE", &[]);
        let require_kid = parse_bool_env("OIDC_REQUIRE_KID", true)?;
        let jwks_refresh_secs = parse_u64_env("OIDC_JWKS_REFRESH_SECS", 300)?;
        let leeway_secs = parse_u64_env("OIDC_LEEWAY_SECS", 60)?;

        let resource_uri = non_empty_env("MCP_RESOURCE_URI")
            .unwrap_or_else(|| format!("http://localhost:{}/mcp", listen_addr.port()));
        let approval_base_url = non_empty_env("MCP_APPROVAL_BASE_URL").unwrap_or_default();
        let approver_required_scopes = parse_csv_env("MCP_APPROVER_SCOPES", &["factory:approve"]);
        let approver_accepted_roles = parse_csv_env(
            "MCP_APPROVER_ROLES",
            &["factory:approver", "approver", "admin"],
        );
        let require_same_requester_identity =
            parse_bool_env("MCP_REQUIRE_SAME_REQUESTER_IDENTITY", true)?;
        let approval_ttl_secs = parse_u64_env("MCP_APPROVAL_TTL_SECS", 300)?;
        let reproof_max_age_secs = parse_u64_env("MCP_REPROOF_MAX_AGE_SECS", 300)?;
        let require_step_up = parse_bool_env("MCP_REQUIRE_STEP_UP", true)?;
        let step_up_acr_values = parse_csv_env(
            "MCP_STEP_UP_ACR_VALUES",
            &["urn:authkestra:acr:mfa", "urn:mfa", "mfa"],
        );

        let adapters = AdaptersConfig {
            github_api_url: non_empty_env("GITHUB_API_URL")
                .unwrap_or_else(|| "https://api.github.com".to_string()),
            github_token: non_empty_env("GITHUB_TOKEN"),
            blueprint_source_url: non_empty_env("BLUEPRINT_SOURCE_URL").unwrap_or_else(|| {
                "https://github.com/marcjazz/app-factory-blueprint.git".to_string()
            }),
            blueprint_work_dir: non_empty_env("BLUEPRINT_WORK_DIR")
                .unwrap_or_else(|| "/tmp/factory-mcp-workspaces".to_string()),
            docker_bin: non_empty_env("DOCKER_BIN").unwrap_or_else(|| "docker".to_string()),
            compose_work_dir: non_empty_env("COMPOSE_WORK_DIR"),
            deploy_webhook_url: non_empty_env("DEPLOY_WEBHOOK_URL"),
            deploy_webhook_token: non_empty_env("DEPLOY_WEBHOOK_TOKEN"),
            google_play_api_url: non_empty_env("GOOGLE_PLAY_API_URL")
                .unwrap_or_else(|| "https://androidpublisher.googleapis.com".to_string()),
            google_play_access_token: non_empty_env("GOOGLE_PLAY_ACCESS_TOKEN"),
            google_play_service_account_json: non_empty_env("GOOGLE_PLAY_SERVICE_ACCOUNT_JSON"),
            asc_api_url: non_empty_env("ASC_API_URL")
                .unwrap_or_else(|| "https://api.appstoreconnect.apple.com".to_string()),
            asc_bearer_token: non_empty_env("ASC_BEARER_TOKEN"),
            asc_issuer_id: non_empty_env("ASC_ISSUER_ID"),
            asc_key_id: non_empty_env("ASC_KEY_ID"),
            asc_private_key_pem: non_empty_env("ASC_PRIVATE_KEY_PEM"),
            http_timeout_ms: parse_u64_env("ADAPTER_HTTP_TIMEOUT_MS", 15_000)?,
        };

        Ok(Self {
            listen_addr,
            log_format,
            oidc: OidcConfig {
                issuer,
                jwks_url,
                static_jwks_json,
                audiences,
                require_kid,
                jwks_refresh_interval: Duration::from_secs(jwks_refresh_secs),
                leeway_secs,
            },
            mcp: McpSecurityConfig {
                resource_uri,
                approval_base_url,
                approver_required_scopes,
                approver_accepted_roles,
                require_same_requester_identity,
                approval_ttl_secs,
                reproof_max_age_secs,
                require_step_up,
                step_up_acr_values,
            },
            adapters,
        })
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_csv_env(key: &str, defaults: &[&str]) -> Vec<String> {
    match std::env::var(key) {
        Ok(val) => val
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect(),
        Err(_) => defaults.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn parse_bool_env(key: &'static str, default: bool) -> Result<bool, ConfigError> {
    match non_empty_env(key) {
        None => Ok(default),
        Some(val) => match val.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(ConfigError::Invalid {
                key,
                reason: format!("expected boolean, got '{val}'"),
            }),
        },
    }
}

fn parse_u64_env(key: &'static str, default: u64) -> Result<u64, ConfigError> {
    match non_empty_env(key) {
        None => Ok(default),
        Some(val) => val.parse::<u64>().map_err(|e| ConfigError::Invalid {
            key,
            reason: format!("expected unsigned integer, got '{val}': {e}"),
        }),
    }
}
