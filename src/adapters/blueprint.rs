use std::path::{Component, Path};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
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
    github_git_base_url: String,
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
            github_git_base_url: "https://github.com".to_string(),
        }
    }

    pub fn with_git_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.github_git_base_url = base_url.into().trim_end_matches('/').to_string();
        self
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

fn same_url_origin(a: &str, b: &str) -> bool {
    let (Ok(url_a), Ok(url_b)) = (url::Url::parse(a), url::Url::parse(b)) else {
        return false;
    };
    let (Some(host_a), Some(host_b)) = (url_a.host_str(), url_b.host_str()) else {
        return false;
    };
    (
        url_a.scheme(),
        host_a.to_ascii_lowercase(),
        url_a.port_or_known_default(),
    ) == (
        url_b.scheme(),
        host_b.to_ascii_lowercase(),
        url_b.port_or_known_default(),
    )
}

fn redact_secret(text: &str, secret: Option<&str>) -> String {
    let Some(tok) = secret.filter(|s| !s.is_empty()) else {
        return text.to_string();
    };
    let basic = STANDARD.encode(format!("x-access-token:{tok}"));
    text.replace(tok, "[REDACTED]")
        .replace(&basic, "[REDACTED]")
}

async fn run_git(
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: &[(&str, &str)],
    secret_to_redact: Option<&str>,
) -> Result<String, ToolPortError> {
    let mut cmd = Command::new("git");
    cmd.args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd
        .output()
        .await
        .map_err(|e| ToolPortError::Execution(format!("failed to execute git: {e}")))?;
    if !output.status.success() {
        let stderr = redact_secret(&String::from_utf8_lossy(&output.stderr), secret_to_redact);
        let stdout = redact_secret(&String::from_utf8_lossy(&output.stdout), secret_to_redact);
        let detail = if stderr.trim().is_empty() {
            stdout.trim().to_string()
        } else if stdout.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            format!("{} ({})", stderr.trim(), stdout.trim())
        };
        return Err(ToolPortError::Execution(format!(
            "git {:?} failed ({}): {}",
            args.first().copied().unwrap_or(""),
            output.status,
            detail
        )));
    }
    let stdout = redact_secret(&String::from_utf8_lossy(&output.stdout), secret_to_redact);
    Ok(stdout.trim().to_string())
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

        tokio::fs::create_dir_all(&self.work_dir)
            .await
            .map_err(|e| {
                ToolPortError::Execution(format!("failed to create blueprint work_dir: {e}"))
            })?;
        let canonical_work_dir = tokio::fs::canonicalize(&self.work_dir).await.map_err(|e| {
            ToolPortError::Execution(format!("failed to canonicalize blueprint work_dir: {e}"))
        })?;

        let work_dir_path = if let Some(ref custom_dir) = input.target_dir {
            let trimmed = custom_dir.trim();
            let rel = Path::new(trimmed);
            if trimmed.is_empty()
                || rel.is_absolute()
                || trimmed.starts_with('/')
                || trimmed.starts_with('\\')
                || trimmed.contains('\0')
            {
                return Err(ToolPortError::InvalidInput(
                    "target_dir must be a non-empty relative path within BLUEPRINT_WORK_DIR"
                        .to_string(),
                ));
            }
            for comp in rel.components() {
                match comp {
                    Component::Normal(_) | Component::CurDir => {}
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(ToolPortError::InvalidInput(
                            "target_dir must not contain '..', root, or prefix components"
                                .to_string(),
                        ));
                    }
                }
            }
            let candidate = canonical_work_dir.join(rel);
            if candidate == canonical_work_dir {
                return Err(ToolPortError::InvalidInput(
                    "target_dir must name a subdirectory under BLUEPRINT_WORK_DIR".to_string(),
                ));
            }
            let mut probe = canonical_work_dir.clone();
            for comp in rel.components() {
                if let Component::Normal(seg) = comp {
                    probe.push(seg);
                    if tokio::fs::symlink_metadata(&probe).await.is_ok() {
                        let canon_probe = tokio::fs::canonicalize(&probe).await.map_err(|e| {
                            ToolPortError::InvalidInput(format!("invalid target_dir path: {e}"))
                        })?;
                        if !canon_probe.starts_with(&canonical_work_dir) {
                            return Err(ToolPortError::InvalidInput(
                                "target_dir escapes BLUEPRINT_WORK_DIR via symlink".to_string(),
                            ));
                        }
                    }
                }
            }
            let parent = candidate.parent().ok_or_else(|| {
                ToolPortError::InvalidInput(
                    "target_dir must have a parent directory within BLUEPRINT_WORK_DIR".to_string(),
                )
            })?;
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                ToolPortError::Execution(format!("failed to create workspace parent dir: {e}"))
            })?;
            let canonical_parent = tokio::fs::canonicalize(parent).await.map_err(|e| {
                ToolPortError::Execution(format!(
                    "failed to canonicalize workspace parent dir: {e}"
                ))
            })?;
            if !canonical_parent.starts_with(&canonical_work_dir) {
                return Err(ToolPortError::InvalidInput(
                    "target_dir parent escapes BLUEPRINT_WORK_DIR".to_string(),
                ));
            }
            let file_name = candidate.file_name().ok_or_else(|| {
                ToolPortError::InvalidInput("target_dir must name a target directory".to_string())
            })?;
            canonical_parent.join(file_name)
        } else {
            canonical_work_dir.join(format!("{}-{}", input.app_name, Uuid::new_v4()))
        };

        let secret_opt = self.github_token.as_deref();
        let clone_auth = self
            .github_token
            .as_deref()
            .filter(|_| same_url_origin(&self.blueprint_source_url, &self.github_git_base_url))
            .map(|tok| {
                let key = format!("http.{}/.extraheader", self.github_git_base_url);
                let val = format!(
                    "Authorization: basic {}",
                    STANDARD.encode(format!("x-access-token:{tok}"))
                );
                (key, val)
            });

        let mut clone_args = vec!["clone", "--depth", "1"];
        if let Some(ref tpl_ref) = input.template_ref {
            clone_args.push("--branch");
            clone_args.push(tpl_ref);
        }
        let work_str = work_dir_path.to_string_lossy().to_string();
        clone_args.push(&self.blueprint_source_url);
        clone_args.push(&work_str);

        if let Some((ref key, ref val)) = clone_auth {
            run_git(
                &clone_args,
                None,
                &[
                    ("GIT_CONFIG_COUNT", "1"),
                    ("GIT_CONFIG_KEY_0", key.as_str()),
                    ("GIT_CONFIG_VALUE_0", val.as_str()),
                ],
                secret_opt,
            )
            .await?;
        } else {
            run_git(&clone_args, None, &[], secret_opt).await?;
        }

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

        run_git(
            &["init", "-b", "main"],
            Some(&work_dir_path),
            &[],
            secret_opt,
        )
        .await?;
        run_git(
            &["config", "user.name", "App Factory MCP"],
            Some(&work_dir_path),
            &[],
            secret_opt,
        )
        .await?;
        run_git(
            &["config", "user.email", "factory-mcp@app-factory.local"],
            Some(&work_dir_path),
            &[],
            secret_opt,
        )
        .await?;
        run_git(&["add", "-A"], Some(&work_dir_path), &[], secret_opt).await?;
        let commit_msg = format!(
            "chore(blueprint): instantiate {} ({})",
            input.app_name, input.target_repo
        );
        run_git(
            &["commit", "-m", &commit_msg],
            Some(&work_dir_path),
            &[],
            secret_opt,
        )
        .await?;
        let commit_sha = run_git(
            &["rev-parse", "HEAD"],
            Some(&work_dir_path),
            &[],
            secret_opt,
        )
        .await?;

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
                let clean_remote = format!("{}/{owner}/{repo}.git", self.github_git_base_url);
                run_git(
                    &["remote", "add", "origin", &clean_remote],
                    Some(&work_dir_path),
                    &[],
                    secret_opt,
                )
                .await?;
                let header_key = format!("http.{}/.extraheader", self.github_git_base_url);
                let header_val = format!(
                    "Authorization: basic {}",
                    STANDARD.encode(format!("x-access-token:{token}"))
                );
                run_git(
                    &["push", "-u", "origin", "main"],
                    Some(&work_dir_path),
                    &[
                        ("GIT_CONFIG_COUNT", "1"),
                        ("GIT_CONFIG_KEY_0", header_key.as_str()),
                        ("GIT_CONFIG_VALUE_0", header_val.as_str()),
                    ],
                    secret_opt,
                )
                .await?;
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

#[cfg(test)]
mod tests {
    use super::same_url_origin;

    #[test]
    fn same_url_origin_checks_scheme_host_and_port_strictly() {
        assert!(same_url_origin(
            "https://github.com/marcjazz/app-factory-blueprint.git",
            "https://github.com"
        ));
        assert!(same_url_origin(
            "https://GITHUB.COM:443/marcjazz/repo.git",
            "https://github.com"
        ));
        assert!(same_url_origin(
            "http://127.0.0.1:8080/org/repo.git",
            "http://127.0.0.1:8080"
        ));
        // Prefix-attack host or port must NOT match
        assert!(!same_url_origin(
            "https://github.com.evil.com/org/repo.git",
            "https://github.com"
        ));
        assert!(!same_url_origin(
            "http://127.0.0.1:80809/org/repo.git",
            "http://127.0.0.1:8080"
        ));
        assert!(!same_url_origin(
            "http://github.com/org/repo.git",
            "https://github.com"
        ));
        // Local paths fall back safely to false
        assert!(!same_url_origin(
            "/tmp/local-blueprint",
            "https://github.com"
        ));
        assert!(!same_url_origin(
            "file:///tmp/local-blueprint",
            "https://github.com"
        ));
    }
}
