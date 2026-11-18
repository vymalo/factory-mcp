use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use tokio::process::Command;
use uuid::Uuid;

use crate::ports::{
    ContainerHealthClient, ContainerRolloutTrigger, DeployRolloutInput, DeployRolloutOutput,
    ReadyzCheckInput, ToolPortError, validate_http_url, validate_safe_ident,
};

#[derive(Clone)]
pub struct CompositeContainerRolloutTrigger {
    client: reqwest::Client,
    health: Arc<dyn ContainerHealthClient>,
    docker_bin: String,
    compose_work_dir: Option<String>,
    deploy_webhook_url: Option<String>,
    deploy_webhook_token: Option<String>,
}

impl CompositeContainerRolloutTrigger {
    pub fn new(
        client: reqwest::Client,
        health: Arc<dyn ContainerHealthClient>,
        docker_bin: String,
        compose_work_dir: Option<String>,
        deploy_webhook_url: Option<String>,
        deploy_webhook_token: Option<String>,
    ) -> Self {
        Self {
            client,
            health,
            docker_bin,
            compose_work_dir,
            deploy_webhook_url,
            deploy_webhook_token,
        }
    }

    async fn run_compose_cmd(
        &self,
        input: &DeployRolloutInput,
        subcommand: &[&str],
    ) -> Result<(), ToolPortError> {
        let mut cmd = Command::new(&self.docker_bin);
        cmd.arg("compose");
        if let Some(ref compose_file) = input.compose_file {
            cmd.arg("-f").arg(compose_file);
        }
        if let Some(ref project) = input.compose_project {
            cmd.arg("-p").arg(project);
        }
        for arg in subcommand {
            cmd.arg(arg);
        }
        cmd.arg(&input.service);
        cmd.env("IMAGE_TAG", &input.image_tag);
        if let Some(ref dir) = self.compose_work_dir
            && Path::new(dir).exists()
        {
            cmd.current_dir(dir);
        }
        let output = cmd.output().await.map_err(|e| {
            ToolPortError::Execution(format!(
                "failed to invoke '{} compose': {e}",
                self.docker_bin
            ))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ToolPortError::Execution(format!(
                "docker compose {:?} exited with {}: {}",
                subcommand,
                output.status,
                stderr.trim()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl ContainerRolloutTrigger for CompositeContainerRolloutTrigger {
    async fn trigger_rollout(
        &self,
        input: DeployRolloutInput,
        approver: &str,
    ) -> Result<DeployRolloutOutput, ToolPortError> {
        validate_safe_ident(&input.service, "service")?;
        validate_safe_ident(&input.image_tag, "image_tag")?;
        validate_safe_ident(&input.environment, "environment")?;
        if let Some(ref project) = input.compose_project {
            validate_safe_ident(project, "compose_project")?;
        }
        if let Some(ref compose_file) = input.compose_file
            && (compose_file.trim().is_empty() || compose_file.contains(".."))
        {
            return Err(ToolPortError::InvalidInput(
                "compose_file must not be empty or contain '..'".to_string(),
            ));
        }
        if let Some(ref readyz_url) = input.verify_readyz_url {
            validate_http_url(readyz_url, "verify_readyz_url")?;
        }

        let rollout_id = if let Some(ref webhook_url) = self.deploy_webhook_url {
            #[derive(Deserialize)]
            struct WebhookResp {
                rollout_id: Option<String>,
            }

            let mut req = self.client.post(webhook_url).json(&serde_json::json!({
                "service": input.service,
                "image_tag": input.image_tag,
                "compose_project": input.compose_project,
                "compose_file": input.compose_file,
                "environment": input.environment,
                "approver": approver,
            }));
            if let Some(ref token) = self.deploy_webhook_token {
                req = req.bearer_auth(token);
            }

            let resp = req.send().await.map_err(|e| {
                ToolPortError::Execution(format!(
                    "deploy webhook request failed: {}",
                    e.without_url()
                ))
            })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(ToolPortError::Execution(format!(
                    "deploy webhook returned HTTP {status}: {}",
                    text.chars().take(256).collect::<String>()
                )));
            }
            resp.json::<WebhookResp>()
                .await
                .ok()
                .and_then(|r| r.rollout_id)
                .unwrap_or_else(|| Uuid::new_v7(uuid::Timestamp::now(uuid::NoContext)).to_string())
        } else {
            self.run_compose_cmd(&input, &["pull"]).await?;
            self.run_compose_cmd(&input, &["up", "-d", "--wait"])
                .await?;
            Uuid::new_v7(uuid::Timestamp::now(uuid::NoContext)).to_string()
        };

        let readyz_healthy = match input.verify_readyz_url {
            Some(ref url) => {
                let check = self
                    .health
                    .check_readyz(ReadyzCheckInput {
                        base_url: url.clone(),
                        readyz_path: None,
                        timeout_ms: Some(5_000),
                    })
                    .await?;
                Some(check.healthy)
            }
            None => None,
        };

        Ok(DeployRolloutOutput {
            status: "rolled_out".to_string(),
            service: input.service,
            image_tag: input.image_tag,
            environment: input.environment,
            rollout_id,
            readyz_healthy,
            approver: approver.to_string(),
        })
    }
}
