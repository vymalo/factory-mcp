use std::path::Path;

use async_trait::async_trait;
use serde::Deserialize;
use tokio::process::Command;

use crate::ports::{
    ComposeInspector, ComposeServiceInfo, ComposeStatusInput, ComposeStatusOutput, ToolPortError,
    validate_safe_ident,
};

#[derive(Clone)]
pub struct DockerComposeInspector {
    docker_bin: String,
    work_dir: Option<String>,
}

impl DockerComposeInspector {
    pub fn new(docker_bin: String, work_dir: Option<String>) -> Self {
        Self {
            docker_bin,
            work_dir,
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawComposePsEntry {
    #[serde(alias = "Service")]
    service: Option<String>,
    #[serde(alias = "Name")]
    name: Option<String>,
    #[serde(alias = "State")]
    state: Option<String>,
    #[serde(alias = "Health")]
    health: Option<String>,
    #[serde(alias = "Status")]
    status: Option<String>,
    #[serde(alias = "Ports", default)]
    ports: Option<String>,
    #[serde(alias = "Publishers", default)]
    publishers: Option<Vec<RawPublisher>>,
}

#[derive(Debug, Deserialize)]
struct RawPublisher {
    #[serde(rename = "PublishedPort")]
    published_port: Option<u16>,
    #[serde(rename = "TargetPort")]
    target_port: Option<u16>,
    #[serde(rename = "Protocol")]
    protocol: Option<String>,
}

pub fn parse_compose_ps_output(raw: &str) -> Result<Vec<ComposeServiceInfo>, ToolPortError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let entries: Vec<RawComposePsEntry> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| {
            ToolPortError::Execution(format!("failed to parse docker compose JSON array: {e}"))
        })?
    } else {
        let mut parsed = Vec::new();
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let item: RawComposePsEntry = serde_json::from_str(line).map_err(|e| {
                ToolPortError::Execution(format!("failed to parse docker compose NDJSON line: {e}"))
            })?;
            parsed.push(item);
        }
        parsed
    };

    Ok(entries
        .into_iter()
        .map(|entry| {
            let name = entry
                .service
                .or(entry.name)
                .unwrap_or_else(|| "unknown".to_string());
            let mut ports = Vec::new();
            if let Some(pubs) = entry.publishers {
                for p in pubs {
                    if let (Some(pub_port), Some(target_port)) = (p.published_port, p.target_port)
                        && pub_port > 0
                    {
                        let proto = p.protocol.as_deref().unwrap_or("tcp");
                        ports.push(format!("{pub_port}->{target_port}/{proto}"));
                    }
                }
            } else if let Some(p_str) = entry.ports {
                for seg in p_str.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    ports.push(seg.to_string());
                }
            }
            ComposeServiceInfo {
                name,
                state: entry.state.unwrap_or_else(|| "unknown".to_string()),
                health: entry.health.unwrap_or_default(),
                status: entry.status.unwrap_or_default(),
                ports,
            }
        })
        .collect())
}

#[async_trait]
impl ComposeInspector for DockerComposeInspector {
    async fn inspect_services(
        &self,
        input: ComposeStatusInput,
    ) -> Result<ComposeStatusOutput, ToolPortError> {
        if let Some(ref project) = input.project_name {
            validate_safe_ident(project, "project_name")?;
        }
        if let Some(ref svc) = input.service {
            validate_safe_ident(svc, "service")?;
        }
        if let Some(ref compose_file) = input.compose_file
            && (compose_file.trim().is_empty() || compose_file.contains(".."))
        {
            return Err(ToolPortError::InvalidInput(
                "compose_file must not be empty or contain '..'".to_string(),
            ));
        }

        let mut cmd = Command::new(&self.docker_bin);
        cmd.arg("compose");
        if let Some(ref compose_file) = input.compose_file {
            cmd.arg("-f").arg(compose_file);
        }
        if let Some(ref project) = input.project_name {
            cmd.arg("-p").arg(project);
        }
        cmd.arg("ps").arg("--format").arg("json");
        if let Some(ref svc) = input.service {
            cmd.arg(svc);
        }
        if let Some(ref dir) = self.work_dir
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
                "docker compose ps exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let services = parse_compose_ps_output(&stdout)?;

        Ok(ComposeStatusOutput {
            project_name: input.project_name,
            services,
        })
    }
}
