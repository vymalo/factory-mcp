pub mod appstore;
pub mod blueprint;
pub mod compose;
pub mod github;
pub mod health;
pub mod play;
pub mod rollout;

use std::sync::Arc;
use std::time::Duration;

use crate::config::AdaptersConfig;
use crate::ports::{
    AppStoreConnectClient, BlueprintInstantiator, ComposeInspector, ContainerHealthClient,
    ContainerRolloutTrigger, GitHubActionsClient, PlayStoreClient,
};

#[derive(Clone)]
pub struct ToolPorts {
    pub blueprint: Arc<dyn BlueprintInstantiator>,
    pub health: Arc<dyn ContainerHealthClient>,
    pub compose: Arc<dyn ComposeInspector>,
    pub github_actions: Arc<dyn GitHubActionsClient>,
    pub play_store: Arc<dyn PlayStoreClient>,
    pub app_store_connect: Arc<dyn AppStoreConnectClient>,
    pub container_rollout: Arc<dyn ContainerRolloutTrigger>,
}

pub fn build_http_client(timeout: Duration) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(concat!("factory-mcp/", env!("CARGO_PKG_VERSION")))
        .build()
}

impl ToolPorts {
    pub fn from_config(config: &AdaptersConfig) -> Result<Self, reqwest::Error> {
        let timeout = Duration::from_millis(config.http_timeout_ms.max(500));
        let client = build_http_client(timeout)?;

        let health: Arc<dyn ContainerHealthClient> =
            Arc::new(health::HttpContainerHealthClient::new(client.clone()));
        let blueprint: Arc<dyn BlueprintInstantiator> =
            Arc::new(blueprint::GitBlueprintInstantiator::new(
                client.clone(),
                config.blueprint_source_url.clone(),
                config.blueprint_work_dir.clone(),
                config.github_api_url.clone(),
                config.github_token.clone(),
            ));
        let compose: Arc<dyn ComposeInspector> = Arc::new(compose::DockerComposeInspector::new(
            config.docker_bin.clone(),
            config.compose_work_dir.clone(),
        ));
        let github_actions: Arc<dyn GitHubActionsClient> =
            Arc::new(github::ReqwestGitHubActionsClient::new(
                client.clone(),
                config.github_api_url.clone(),
                config.github_token.clone(),
            ));
        let play_store: Arc<dyn PlayStoreClient> = Arc::new(play::GooglePlayStoreClient::new(
            client.clone(),
            config.google_play_api_url.clone(),
            config.google_play_access_token.clone(),
            config.google_play_service_account_json.clone(),
        ));
        let app_store_connect: Arc<dyn AppStoreConnectClient> =
            Arc::new(appstore::ReqwestAppStoreConnectClient::new(
                client.clone(),
                config.asc_api_url.clone(),
                config.asc_bearer_token.clone(),
                config.asc_issuer_id.clone(),
                config.asc_key_id.clone(),
                config.asc_private_key_pem.clone(),
            ));
        let container_rollout: Arc<dyn ContainerRolloutTrigger> =
            Arc::new(rollout::CompositeContainerRolloutTrigger::new(
                client,
                health.clone(),
                config.docker_bin.clone(),
                config.compose_work_dir.clone(),
                config.deploy_webhook_url.clone(),
                config.deploy_webhook_token.clone(),
            ));

        Ok(Self {
            blueprint,
            health,
            compose,
            github_actions,
            play_store,
            app_store_connect,
            container_rollout,
        })
    }
}
