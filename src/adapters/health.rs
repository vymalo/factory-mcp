use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::ports::{
    ContainerHealthClient, ReadyzCheckInput, ReadyzCheckOutput, ToolPortError, validate_http_url,
};

const MAX_READYZ_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct HttpContainerHealthClient {
    client: reqwest::Client,
}

impl HttpContainerHealthClient {
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

#[async_trait]
impl ContainerHealthClient for HttpContainerHealthClient {
    async fn check_readyz(
        &self,
        input: ReadyzCheckInput,
    ) -> Result<ReadyzCheckOutput, ToolPortError> {
        let mut target = validate_http_url(&input.base_url, "base_url")?;
        let path = input
            .readyz_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("/readyz");

        if !path.starts_with('/') || path.contains("..") || path.contains("://") {
            return Err(ToolPortError::InvalidInput(
                "readyz_path must be a relative path starting with '/'".to_string(),
            ));
        }

        let base_path = target.path().trim_end_matches('/').to_string();
        target.set_path(&format!("{base_path}{path}"));

        let timeout_ms = input.timeout_ms.unwrap_or(5_000).clamp(100, 30_000);
        let started = Instant::now();
        let response = self
            .client
            .get(target.clone())
            .timeout(Duration::from_millis(timeout_ms))
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!("readyz probe failed: {}", e.without_url()))
            })?;

        let latency_ms = started.elapsed().as_millis() as u64;
        let status_code = response.status().as_u16();
        let healthy = response.status().is_success();

        let bytes = response.bytes().await.map_err(|e| {
            ToolPortError::Execution(format!("failed reading readyz body: {}", e.without_url()))
        })?;
        let truncated = &bytes[..bytes.len().min(MAX_READYZ_BODY_BYTES)];
        let body = String::from_utf8_lossy(truncated).into_owned();

        Ok(ReadyzCheckOutput {
            url: target.to_string(),
            healthy,
            status_code,
            latency_ms,
            body,
        })
    }
}
