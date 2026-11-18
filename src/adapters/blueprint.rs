use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use uuid::Uuid;

use crate::ports::{
    BlueprintInstantiateInput, BlueprintInstantiateOutput, BlueprintInstantiator, ToolPortError,
    validate_app_slug, validate_repo_full_name, validate_reverse_dns, validate_safe_ident,
};

#[derive(Clone)]
pub struct GitBlueprintInstantiator {
    client: reqwest::Client,
    blueprint_source_url: String,
    work_dir: String,
    github_api_url: String,
    github_token: Option<String>,
}

impl GitBlueprintInstantiator {
    pub fn new(
        client: reqwest::Client,
        blueprint_source_url: String,
        work_dir: String,
        github_api_url: String,
        github_token: Option<String>,
    ) -> Self {
        Self {
            client,
            blueprint_source_url,
            work_dir,
            github_api_url: github_api_url.trim_end_matches('/').to_string(),
            github_token,
        }
    }

    async fn maybe_create_github_repo(
        &self,
        owner: &str,
        repo: &str,
        private: bool,
        token: &str,
    ) -> Result<String, ToolPortError> {
        #[derive(Serialize)]
        struct CreateRepoReq<'a> {
            name: &'a str,
            private: bool,
            auto_init: bool,
        }
        #[derive(Deserialize)]
        struct RepoResp {
            html_url: String,
        }

        // Check authenticated user vs org
        let user_resp = self
            .client
            .get(format!("{}/user", self.github_api_url))
            .header("Accept", "application/vnd.github+json")
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!("GitHub /user lookup failed: {}", e.without_url()))
            })?;

        let is_org = if user_resp.status().is_success() {
            #[derive(Deserialize)]
            struct UserLogin {
                login: String,
            }
            let u: UserLogin = user_resp.json().await.map_err(|e| {
                ToolPortError::Execution(format!("failed to decode GitHub /user: {e}"))
            })?;
            !u.login.eq_ignore_ascii_case(owner)
        } else {
            false
        };

        let create_url = if is_org {
            format!("{}/orgs/{}/repos", self.github_api_url, owner)
        } else {
            format!("{}/user/repos", self.github_api_url)
        };

        let resp = self
            .client
            .post(create_url)
            .header("Accept", "application/vnd.github+json")
            .bearer_auth(token)
            .json(&CreateRepoReq {
                name: repo,
                private,
                auto_init: false,
            })
            .send()
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!(
                    "GitHub repo creation request failed: {}",
                    e.without_url()
                ))
            })?;

        if resp.status().is_success() {
            let created: RepoResp = resp.json().await.map_err(|e| {
                ToolPortError::Execution(format!(
                    "failed to decode GitHub create repo response: {e}"
                ))
            })?;
            Ok(created.html_url)
        } else if resp.status().as_u16() == 422 {
            Ok(format!("https://github.com/{owner}/{repo}"))
        } else {
            let text = resp.text().await.unwrap_or_default();
            Err(ToolPortError::Execution(format!(
                "GitHub create repo failed: {}",
                text.chars().take(256).collect::<String>()
            )))
        }
    }
}

async fn run_git(args: &[&str], cwd: Option<&Path>) -> Result<String, ToolPortError> {
    let mut cmd = Command::new("git");
    cmd.args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd
        .output()
        .await
        .map_err(|e| ToolPortError::Execution(format!("failed to execute git: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ToolPortError::Execution(format!(
            "git {:?} failed ({}): {}",
            args.first().copied().unwrap_or(""),
            output.status,
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn render_template_tree(
    root: &Path,
    app_name: &str,
    android_package_name: &str,
    ios_bundle_id: &str,
    target_repo: &str,
) -> Result<usize, ToolPortError> {
    let mut stack = vec![root.to_path_buf()];
    let mut files_written = 0usize;

    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| ToolPortError::Execution(format!("read_dir failed: {e}")))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| ToolPortError::Execution(format!("dir entry error: {e}")))?;
            let path = entry.path();
            if path.file_name().and_then(|n| n.to_str()) == Some(".git") {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            files_written += 1;
            if let Ok(content) = std::fs::read_to_string(&path) {
                let updated = content
                    .replace("{{APP_NAME}}", app_name)
                    .replace("{{ANDROID_PACKAGE_NAME}}", android_package_name)
                    .replace("{{IOS_BUNDLE_ID}}", ios_bundle_id)
                    .replace("{{TARGET_REPO}}", target_repo);
                if updated != content {
                    std::fs::write(&path, updated).map_err(|e| {
                        ToolPortError::Execution(format!(
                            "failed to write templated file {}: {e}",
                            path.display()
                        ))
                    })?;
                }
            }
        }
    }
    Ok(files_written)
}

#[async_trait]
impl BlueprintInstantiator for GitBlueprintInstantiator {
    async fn instantiate(
        &self,
        input: BlueprintInstantiateInput,
    ) -> Result<BlueprintInstantiateOutput, ToolPortError> {
        let (owner, repo) = validate_repo_full_name(&input.target_repo)?;
        validate_app_slug(&input.app_name)?;
        validate_reverse_dns(&input.android_package_name, "android_package_name")?;
        validate_reverse_dns(&input.ios_bundle_id, "ios_bundle_id")?;
        if let Some(ref tpl_ref) = input.template_ref {
            validate_safe_ident(tpl_ref, "template_ref")?;
        }

        let work_dir_path = if let Some(ref custom_dir) = input.target_dir {
            if custom_dir.contains("..") {
                return Err(ToolPortError::InvalidInput(
                    "target_dir must not contain '..'".to_string(),
                ));
            }
            PathBuf::from(custom_dir)
        } else {
            PathBuf::from(&self.work_dir).join(format!("{}-{}", input.app_name, Uuid::new_v4()))
        };

        if let Some(parent) = work_dir_path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                ToolPortError::Execution(format!("failed to create workspace parent dir: {e}"))
            })?;
        }

        let mut clone_args = vec!["clone", "--depth", "1"];
        if let Some(ref tpl_ref) = input.template_ref {
            clone_args.push("--branch");
            clone_args.push(tpl_ref);
        }
        let work_str = work_dir_path.to_string_lossy().to_string();
        clone_args.push(&self.blueprint_source_url);
        clone_args.push(&work_str);

        run_git(&clone_args, None).await?;

        let dot_git = work_dir_path.join(".git");
        if dot_git.exists() {
            tokio::fs::remove_dir_all(&dot_git).await.map_err(|e| {
                ToolPortError::Execution(format!("failed to strip blueprint .git: {e}"))
            })?;
        }

        let files_written = render_template_tree(
            &work_dir_path,
            &input.app_name,
            &input.android_package_name,
            &input.ios_bundle_id,
            &input.target_repo,
        )?;

        run_git(&["init", "-b", "main"], Some(&work_dir_path)).await?;
        run_git(
            &["config", "user.name", "App Factory MCP"],
            Some(&work_dir_path),
        )
        .await?;
        run_git(
            &["config", "user.email", "factory-mcp@app-factory.local"],
            Some(&work_dir_path),
        )
        .await?;
        run_git(&["add", "-A"], Some(&work_dir_path)).await?;
        let commit_msg = format!(
            "chore(blueprint): instantiate {} ({})",
            input.app_name, input.target_repo
        );
        run_git(&["commit", "-m", &commit_msg], Some(&work_dir_path)).await?;
        let commit_sha = run_git(&["rev-parse", "HEAD"], Some(&work_dir_path)).await?;

        let mut repo_url = format!("https://github.com/{owner}/{repo}");
        let mut pushed = false;

        if input.create_repo.unwrap_or(false) {
            if let Some(ref token) = self.github_token {
                let private = input
                    .visibility
                    .as_deref()
                    .map(|v| !v.eq_ignore_ascii_case("public"))
                    .unwrap_or(true);
                repo_url = self
                    .maybe_create_github_repo(owner, repo, private, token)
                    .await?;
                let remote_with_auth =
                    format!("https://x-access-token:{token}@github.com/{owner}/{repo}.git");
                run_git(
                    &["remote", "add", "origin", &remote_with_auth],
                    Some(&work_dir_path),
                )
                .await?;
                run_git(&["push", "-u", "origin", "main"], Some(&work_dir_path)).await?;
                pushed = true;
            } else {
                return Err(ToolPortError::Execution(
                    "create_repo=true requested but GITHUB_TOKEN is not configured".to_string(),
                ));
            }
        }

        Ok(BlueprintInstantiateOutput {
            repo_url,
            branch: "main".to_string(),
            commit_sha,
            files_written,
            pushed,
        })
    }
}
