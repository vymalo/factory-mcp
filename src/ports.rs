use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum ToolPortError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("external execution failed: {0}")]
    Execution(String),
}

// ---------------------------------------------------------------------------
// 1. blueprint_instantiate
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlueprintInstantiateInput {
    pub target_repo: String,
    pub app_name: String,
    pub android_package_name: String,
    pub ios_bundle_id: String,
    #[serde(default)]
    pub template_ref: Option<String>,
    #[serde(default)]
    pub create_repo: Option<bool>,
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub target_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlueprintInstantiateOutput {
    pub repo_url: String,
    pub branch: String,
    pub commit_sha: String,
    pub files_written: usize,
    pub pushed: bool,
}

#[async_trait]
pub trait BlueprintInstantiator: Send + Sync {
    async fn instantiate(
        &self,
        input: BlueprintInstantiateInput,
    ) -> Result<BlueprintInstantiateOutput, ToolPortError>;
}

// ---------------------------------------------------------------------------
// 2. container_readyz_status
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReadyzCheckInput {
    pub base_url: String,
    #[serde(default)]
    pub readyz_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReadyzCheckOutput {
    pub url: String,
    pub healthy: bool,
    pub status_code: u16,
    pub latency_ms: u64,
    pub body: String,
}

#[async_trait]
pub trait ContainerHealthClient: Send + Sync {
    async fn check_readyz(
        &self,
        input: ReadyzCheckInput,
    ) -> Result<ReadyzCheckOutput, ToolPortError>;
}

// ---------------------------------------------------------------------------
// 3. compose_service_status
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeStatusInput {
    #[serde(default)]
    pub project_name: Option<String>,
    #[serde(default)]
    pub compose_file: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeServiceInfo {
    pub name: String,
    pub state: String,
    pub health: String,
    pub status: String,
    pub ports: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeStatusOutput {
    pub project_name: Option<String>,
    pub services: Vec<ComposeServiceInfo>,
}

#[async_trait]
pub trait ComposeInspector: Send + Sync {
    async fn inspect_services(
        &self,
        input: ComposeStatusInput,
    ) -> Result<ComposeStatusOutput, ToolPortError>;
}

// ---------------------------------------------------------------------------
// 4. github_actions_status
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubActionsStatusInput {
    pub owner: String,
    pub repo: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub workflow: Option<String>,
    #[serde(default)]
    pub limit: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowRunInfo {
    pub id: u64,
    pub name: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub head_sha: String,
    pub html_url: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubActionsStatusOutput {
    pub owner: String,
    pub repo: String,
    pub runs: Vec<WorkflowRunInfo>,
}

#[async_trait]
pub trait GitHubActionsClient: Send + Sync {
    async fn list_workflow_runs(
        &self,
        input: GitHubActionsStatusInput,
    ) -> Result<GitHubActionsStatusOutput, ToolPortError>;
}

// ---------------------------------------------------------------------------
// 5 & 8. play_track_status / release_play_internal
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayTrackStatusInput {
    pub package_name: String,
    #[serde(default)]
    pub track: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayReleaseInfo {
    pub name: Option<String>,
    pub status: String,
    pub version_codes: Vec<String>,
    pub user_fraction: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayTrackStatusOutput {
    pub package_name: String,
    pub track: String,
    pub releases: Vec<PlayReleaseInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleasePlayInternalInput {
    pub package_name: String,
    pub track: String,
    pub version_code: i64,
    pub release_status: String,
    /// Decimal fraction encoded as string (e.g. "0.2") to preserve RFC 8785 JCS fidelity.
    #[serde(default)]
    pub rollout_fraction: Option<String>,
    #[serde(default)]
    pub release_name: Option<String>,
    #[serde(default)]
    pub aab_artifact_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleasePlayInternalOutput {
    pub status: String,
    pub package_name: String,
    pub track: String,
    pub edit_id: String,
    pub version_code: i64,
    pub approver: String,
}

#[async_trait]
pub trait PlayStoreClient: Send + Sync {
    async fn get_track_status(
        &self,
        input: PlayTrackStatusInput,
    ) -> Result<PlayTrackStatusOutput, ToolPortError>;

    async fn release_internal(
        &self,
        input: ReleasePlayInternalInput,
        approver: &str,
    ) -> Result<ReleasePlayInternalOutput, ToolPortError>;
}

// ---------------------------------------------------------------------------
// 6 & 9. testflight_build_status / release_testflight
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFlightBuildStatusInput {
    pub bundle_id: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub limit: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFlightBuildInfo {
    pub id: String,
    pub version: String,
    pub build_number: Option<String>,
    pub processing_state: String,
    pub uploaded_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFlightBuildStatusOutput {
    pub bundle_id: String,
    pub builds: Vec<TestFlightBuildInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseTestFlightInput {
    pub bundle_id: String,
    pub build_id: String,
    #[serde(default)]
    pub beta_group: Option<String>,
    #[serde(default)]
    pub skip_waiting: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseTestFlightOutput {
    pub status: String,
    pub bundle_id: String,
    pub build_id: String,
    pub beta_group: Option<String>,
    pub approver: String,
}

#[async_trait]
pub trait AppStoreConnectClient: Send + Sync {
    async fn get_testflight_builds(
        &self,
        input: TestFlightBuildStatusInput,
    ) -> Result<TestFlightBuildStatusOutput, ToolPortError>;

    async fn release_testflight(
        &self,
        input: ReleaseTestFlightInput,
        approver: &str,
    ) -> Result<ReleaseTestFlightOutput, ToolPortError>;
}

// ---------------------------------------------------------------------------
// 7. deploy_container_rollout
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployRolloutInput {
    pub service: String,
    pub image_tag: String,
    #[serde(default)]
    pub compose_project: Option<String>,
    #[serde(default)]
    pub compose_file: Option<String>,
    pub environment: String,
    #[serde(default)]
    pub verify_readyz_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployRolloutOutput {
    pub status: String,
    pub service: String,
    pub image_tag: String,
    pub environment: String,
    pub rollout_id: String,
    pub readyz_healthy: Option<bool>,
    pub approver: String,
}

#[async_trait]
pub trait ContainerRolloutTrigger: Send + Sync {
    async fn trigger_rollout(
        &self,
        input: DeployRolloutInput,
        approver: &str,
    ) -> Result<DeployRolloutOutput, ToolPortError>;
}

// ---------------------------------------------------------------------------
// Shared Input Validation Helpers
// ---------------------------------------------------------------------------

pub fn validate_app_slug(slug: &str) -> Result<(), ToolPortError> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(ToolPortError::InvalidInput(
            "app_name must be 1..=64 characters".to_string(),
        ));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(ToolPortError::InvalidInput(
            "app_name must contain only lowercase ASCII letters, digits, '-' or '_'".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_reverse_dns(name: &str, field: &str) -> Result<(), ToolPortError> {
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 2 {
        return Err(ToolPortError::InvalidInput(format!(
            "{field} must be reverse-DNS (e.g. com.example.app)"
        )));
    }
    for part in parts {
        if part.is_empty()
            || !part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(ToolPortError::InvalidInput(format!(
                "{field} contains invalid segment '{part}'"
            )));
        }
    }
    Ok(())
}

pub fn validate_repo_full_name(repo: &str) -> Result<(&str, &str), ToolPortError> {
    let parts: Vec<&str> = repo.split('/').collect();
    if parts.len() != 2 {
        return Err(ToolPortError::InvalidInput(
            "target_repo must be formatted as 'owner/repo'".to_string(),
        ));
    }
    validate_github_ident(parts[0], "owner")?;
    validate_github_ident(parts[1], "repo")?;
    Ok((parts[0], parts[1]))
}

pub fn validate_github_ident(ident: &str, field: &str) -> Result<(), ToolPortError> {
    if ident.is_empty()
        || ident.len() > 100
        || ident == "."
        || ident == ".."
        || ident.contains("..")
        || ident.starts_with('.')
        || ident.ends_with('.')
        || ident.starts_with('-')
        || ident.ends_with('-')
        || !ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(ToolPortError::InvalidInput(format!(
            "invalid {field} identifier '{ident}'"
        )));
    }
    Ok(())
}

pub fn validate_http_url(raw: &str, field: &str) -> Result<Url, ToolPortError> {
    let parsed = Url::parse(raw)
        .map_err(|e| ToolPortError::InvalidInput(format!("invalid {field} URL: {e}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(ToolPortError::InvalidInput(format!(
            "{field} must use http or https scheme"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(ToolPortError::InvalidInput(format!(
            "{field} must include a host"
        )));
    }
    Ok(parsed)
}

pub fn validate_path_segment(val: &str, field: &str) -> Result<(), ToolPortError> {
    if val.is_empty()
        || val.len() > 128
        || val == "."
        || val == ".."
        || val.contains("..")
        || val.starts_with('-')
        || val.contains('/')
        || val.contains('\\')
        || val.chars().any(|c| c.is_whitespace() || c.is_control())
        || !val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == ':')
    {
        return Err(ToolPortError::InvalidInput(format!(
            "invalid {field} path segment '{val}'"
        )));
    }
    Ok(())
}

pub fn validate_compose_file(val: &str) -> Result<(), ToolPortError> {
    let trimmed = val.trim();
    let path = std::path::Path::new(trimmed);
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c.is_control() || c == '\0')
        || path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ToolPortError::InvalidInput(
            "compose_file must be a relative path and must not be empty, start with '-', or contain '..'".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_safe_ident(val: &str, field: &str) -> Result<(), ToolPortError> {
    if val.is_empty()
        || val.len() > 128
        || val == "."
        || val == ".."
        || val.contains("..")
        || val.starts_with('-')
        || val.contains('\\')
        || val.chars().any(|c| c.is_whitespace() || c.is_control())
        || !val.chars().all(|c| {
            c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == ':' || c == '/'
        })
    {
        return Err(ToolPortError::InvalidInput(format!(
            "invalid {field} value '{val}'"
        )));
    }
    Ok(())
}

pub fn validate_rollout_fraction(raw: &str) -> Result<f64, ToolPortError> {
    let parsed: f64 = raw.trim().parse().map_err(|_| {
        ToolPortError::InvalidInput(format!("rollout_fraction '{raw}' is not a valid decimal"))
    })?;
    if !parsed.is_finite() || parsed <= 0.0 || parsed > 1.0 {
        return Err(ToolPortError::InvalidInput(
            "rollout_fraction must be in (0, 1]".to_string(),
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_accept_valid_and_reject_invalid_inputs() {
        assert!(validate_app_slug("demo-app_1").is_ok());
        assert!(validate_app_slug("BadUpper").is_err());
        assert!(validate_app_slug("").is_err());

        assert!(validate_reverse_dns("com.example.app", "pkg").is_ok());
        assert!(validate_reverse_dns("singlepart", "pkg").is_err());
        assert!(validate_reverse_dns("com..app", "pkg").is_err());

        assert_eq!(
            validate_repo_full_name("marcjazz/factory-mcp").unwrap(),
            ("marcjazz", "factory-mcp")
        );
        assert!(validate_repo_full_name("onlyone").is_err());
        assert!(validate_repo_full_name("a/b/c").is_err());
        assert!(validate_repo_full_name("./.").is_err());
        assert!(validate_repo_full_name("../repo").is_err());
        assert!(validate_repo_full_name("-owner/repo").is_err());
        assert!(validate_repo_full_name("owner/.repo").is_err());
        assert!(validate_repo_full_name("owner/repo.").is_err());

        assert!(validate_http_url("https://example.com/readyz", "url").is_ok());
        assert!(validate_http_url("ftp://example.com", "url").is_err());

        assert!(validate_path_segment("internal", "track").is_ok());
        assert!(validate_path_segment("app-server_1:v1.0", "service").is_ok());
        assert!(validate_path_segment("../../../../v1/apps", "track").is_err());
        assert!(validate_path_segment(".", "track").is_err());
        assert!(validate_path_segment("..", "track").is_err());
        assert!(validate_path_segment("-flag", "track").is_err());
        assert!(validate_path_segment("a/b", "track").is_err());
        assert!(validate_path_segment("a%2fb", "track").is_err());

        assert!(validate_compose_file("deploy/compose/compose.yaml").is_ok());
        assert!(validate_compose_file("-f").is_err());
        assert!(validate_compose_file("/etc/passwd").is_err());
        assert!(validate_compose_file("../compose.yaml").is_err());

        assert!(validate_safe_ident("app-server", "service").is_ok());
        assert!(validate_safe_ident("-flag-injection", "service").is_err());
        assert!(validate_safe_ident("bad;cmd", "service").is_err());

        assert!((validate_rollout_fraction("0.2").unwrap() - 0.2).abs() < 1e-9);
        assert!(validate_rollout_fraction("0").is_err());
        assert!(validate_rollout_fraction("1.5").is_err());
        assert!(validate_rollout_fraction("NaN").is_err());
    }
}
