use async_trait::async_trait;
use serde::Deserialize;

use crate::ports::{
    GitHubActionsClient, GitHubActionsStatusInput, GitHubActionsStatusOutput, ToolPortError,
    WorkflowRunInfo, validate_github_ident, validate_safe_ident,
};

#[derive(Clone)]
pub struct ReqwestGitHubActionsClient {
    client: reqwest::Client,
    api_base_url: String,
    token: Option<String>,
}

impl ReqwestGitHubActionsClient {
    pub fn new(client: reqwest::Client, api_base_url: String, token: Option<String>) -> Self {
        Self {
            client,
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            token,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GitHubWorkflowRunsResponse {
    workflow_runs: Vec<GitHubWorkflowRun>,
}

#[derive(Debug, Deserialize)]
struct GitHubWorkflowRun {
    id: u64,
    name: Option<String>,
    status: Option<String>,
    conclusion: Option<String>,
    head_sha: String,
    html_url: String,
    created_at: String,
}

#[async_trait]
impl GitHubActionsClient for ReqwestGitHubActionsClient {
    async fn list_workflow_runs(
        &self,
        input: GitHubActionsStatusInput,
    ) -> Result<GitHubActionsStatusOutput, ToolPortError> {
        validate_github_ident(&input.owner, "owner")?;
        validate_github_ident(&input.repo, "repo")?;
        if let Some(ref branch) = input.branch {
            validate_safe_ident(branch, "branch")?;
        }
        if let Some(ref wf) = input.workflow {
            validate_github_ident(wf, "workflow")?;
        }

        let limit = input.limit.unwrap_or(10).clamp(1, 50);
        let base_path = match input.workflow {
            Some(ref wf) => format!(
                "{}/repos/{}/{}/actions/workflows/{}/runs",
                self.api_base_url, input.owner, input.repo, wf
            ),
            None => format!(
                "{}/repos/{}/{}/actions/runs",
                self.api_base_url, input.owner, input.repo
            ),
        };

        let mut url = reqwest::Url::parse(&base_path)
            .map_err(|e| ToolPortError::InvalidInput(format!("invalid GitHub URL: {e}")))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("per_page", &limit.to_string());
            if let Some(ref branch) = input.branch {
                query.append_pair("branch", branch);
            }
        }

        let mut req = self
            .client
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(ref token) = self.token {
            req = req.bearer_auth(token);
        }

        let resp = req.send().await.map_err(|e| {
            ToolPortError::Execution(format!("GitHub API request failed: {}", e.without_url()))
        })?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(ToolPortError::Execution(format!(
                "GitHub API returned HTTP {}: {}",
                status,
                err_body.chars().take(256).collect::<String>()
            )));
        }

        let parsed: GitHubWorkflowRunsResponse = resp.json().await.map_err(|e| {
            ToolPortError::Execution(format!("failed to decode GitHub workflow runs: {e}"))
        })?;

        let runs = parsed
            .workflow_runs
            .into_iter()
            .map(|r| WorkflowRunInfo {
                id: r.id,
                name: r.name.unwrap_or_else(|| "workflow".to_string()),
                status: r.status.unwrap_or_else(|| "unknown".to_string()),
                conclusion: r.conclusion,
                head_sha: r.head_sha,
                html_url: r.html_url,
                created_at: r.created_at,
            })
            .collect();

        Ok(GitHubActionsStatusOutput {
            owner: input.owner,
            repo: input.repo,
            runs,
        })
    }
}
