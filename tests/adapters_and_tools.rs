use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use factory_mcp::adapters::appstore::ReqwestAppStoreConnectClient;
use factory_mcp::adapters::blueprint::GitBlueprintInstantiator;
use factory_mcp::adapters::build_http_client;
use factory_mcp::adapters::compose::parse_compose_ps_output;
use factory_mcp::adapters::github::ReqwestGitHubActionsClient;
use factory_mcp::adapters::health::HttpContainerHealthClient;
use factory_mcp::adapters::play::GooglePlayStoreClient;
use factory_mcp::adapters::rollout::CompositeContainerRolloutTrigger;
use factory_mcp::install_rustls_ring_provider;
use factory_mcp::ports::{
    AppStoreConnectClient, BlueprintInstantiateInput, BlueprintInstantiator, ContainerHealthClient,
    ContainerRolloutTrigger, DeployRolloutInput, GitHubActionsClient, GitHubActionsStatusInput,
    PlayStoreClient, PlayTrackStatusInput, ReadyzCheckInput, ReleasePlayInternalInput,
    ReleaseTestFlightInput, TestFlightBuildStatusInput, ToolPortError,
};
use serde_json::json;
use tempfile::TempDir;
use wiremock::matchers::{bearer_token, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn test_client() -> reqwest::Client {
    install_rustls_ring_provider();
    build_http_client(Duration::from_secs(5)).expect("build http client")
}

#[tokio::test]
async fn test_http_container_health_client_readyz() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/readyz"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"status":"ready"}"#))
        .mount(&server)
        .await;

    let client = HttpContainerHealthClient::new(test_client());
    let out = client
        .check_readyz(ReadyzCheckInput {
            base_url: server.uri(),
            readyz_path: None,
            timeout_ms: Some(2000),
        })
        .await
        .expect("readyz check");

    assert!(out.healthy);
    assert_eq!(out.status_code, 200);
    assert!(out.body.contains("ready"));

    let bad = client
        .check_readyz(ReadyzCheckInput {
            base_url: "ftp://invalid.local".to_string(),
            readyz_path: None,
            timeout_ms: None,
        })
        .await;
    assert!(matches!(bad, Err(ToolPortError::InvalidInput(_))));
}

#[tokio::test]
async fn test_github_actions_client_lists_runs() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/marcjazz/app-factory-blueprint/actions/runs"))
        .and(query_param("per_page", "5"))
        .and(query_param("branch", "main"))
        .and(bearer_token("gh-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "workflow_runs": [{
                "id": 991,
                "name": "CI",
                "status": "completed",
                "conclusion": "success",
                "head_sha": "abc123",
                "html_url": "https://github.com/marcjazz/app-factory-blueprint/actions/runs/991",
                "created_at": "2026-11-18T12:00:00Z"
            }]
        })))
        .mount(&server)
        .await;

    let client =
        ReqwestGitHubActionsClient::new(test_client(), server.uri(), Some("gh-secret".to_string()));
    let out = client
        .list_workflow_runs(GitHubActionsStatusInput {
            owner: "marcjazz".to_string(),
            repo: "app-factory-blueprint".to_string(),
            branch: Some("main".to_string()),
            workflow: None,
            limit: Some(5),
        })
        .await
        .expect("github actions runs");

    assert_eq!(out.runs.len(), 1);
    assert_eq!(out.runs[0].id, 991);
    assert_eq!(out.runs[0].conclusion.as_deref(), Some("success"));
}

#[tokio::test]
async fn test_google_play_store_client_status_and_release() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/androidpublisher/v3/applications/com.acme.app/edits"))
        .and(bearer_token("play-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "edit-1"})))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/androidpublisher/v3/applications/com.acme.app/edits/edit-1/tracks/internal",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "releases": [{
                "name": "1.0.0",
                "status": "completed",
                "versionCodes": ["12"]
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path(
            "/androidpublisher/v3/applications/com.acme.app/edits/edit-1",
        ))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(
            "/androidpublisher/v3/applications/com.acme.app/edits/edit-1/tracks/internal",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"track": "internal"})))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/androidpublisher/v3/applications/com.acme.app/edits/edit-1:commit",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "edit-1"})))
        .mount(&server)
        .await;

    let client = GooglePlayStoreClient::new(
        test_client(),
        server.uri(),
        Some("play-token".to_string()),
        None,
    );

    let status = client
        .get_track_status(PlayTrackStatusInput {
            package_name: "com.acme.app".to_string(),
            track: None,
        })
        .await
        .expect("get track status");
    assert_eq!(status.track, "internal");
    assert_eq!(status.releases[0].version_codes, vec!["12"]);

    let release = client
        .release_internal(
            ReleasePlayInternalInput {
                package_name: "com.acme.app".to_string(),
                track: "internal".to_string(),
                version_code: 13,
                release_status: "inProgress".to_string(),
                rollout_fraction: Some("0.25".to_string()),
                release_name: Some("1.0.1".to_string()),
                aab_artifact_ref: None,
            },
            "oidc:alice",
        )
        .await
        .expect("release internal");
    assert_eq!(release.status, "committed");
    assert_eq!(release.approver, "oidc:alice");
}

#[tokio::test]
async fn test_app_store_connect_client_status_and_release() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/apps"))
        .and(query_param("filter[bundleId]", "com.acme.ios"))
        .and(bearer_token("asc-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{ "id": "app-100" }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/builds"))
        .and(query_param("filter[app]", "app-100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{
                "id": "build-55",
                "attributes": {
                    "version": "1.0.0",
                    "buildNumber": "55",
                    "processingState": "VALID",
                    "uploadedDate": "2026-11-18T10:00:00Z"
                }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/apps/app-100/betaGroups"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{
                "id": "grp-1",
                "attributes": { "name": "Internal QA" }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/betaGroups/grp-1/relationships/builds"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let client = ReqwestAppStoreConnectClient::new(
        test_client(),
        server.uri(),
        Some("asc-token".to_string()),
        None,
        None,
        None,
    );

    let builds = client
        .get_testflight_builds(TestFlightBuildStatusInput {
            bundle_id: "com.acme.ios".to_string(),
            version: None,
            limit: Some(5),
        })
        .await
        .expect("get testflight builds");
    assert_eq!(builds.builds.len(), 1);
    assert_eq!(builds.builds[0].id, "build-55");

    let dist = client
        .release_testflight(
            ReleaseTestFlightInput {
                bundle_id: "com.acme.ios".to_string(),
                build_id: "build-55".to_string(),
                beta_group: Some("Internal QA".to_string()),
                skip_waiting: Some(true),
            },
            "oidc:alice",
        )
        .await
        .expect("release testflight");
    assert_eq!(dist.status, "distributed_to_beta_group");
    assert_eq!(dist.beta_group.as_deref(), Some("grp-1"));
}

#[tokio::test]
async fn test_rollout_trigger_webhook_with_readyz_verification() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/deploy"))
        .and(bearer_token("deploy-secret"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({"rollout_id": "ro-777"})))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/readyz"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ready"))
        .mount(&server)
        .await;

    let http = test_client();
    let health = Arc::new(HttpContainerHealthClient::new(http.clone()));
    let trigger = CompositeContainerRolloutTrigger::new(
        http,
        health,
        "docker".to_string(),
        None,
        Some(format!("{}/deploy", server.uri())),
        Some("deploy-secret".to_string()),
    );

    let out = trigger
        .trigger_rollout(
            DeployRolloutInput {
                service: "app-server".to_string(),
                image_tag: "ghcr.io/marcjazz/demo:v1".to_string(),
                compose_project: Some("demo".to_string()),
                compose_file: None,
                environment: "staging".to_string(),
                verify_readyz_url: Some(server.uri()),
            },
            "oidc:alice",
        )
        .await
        .expect("trigger rollout");

    assert_eq!(out.rollout_id, "ro-777");
    assert_eq!(out.readyz_healthy, Some(true));
    assert_eq!(out.approver, "oidc:alice");
}

#[tokio::test]
async fn test_git_blueprint_instantiator_clones_and_renders_templates() {
    let src_dir = TempDir::new().unwrap();
    let dest_parent = TempDir::new().unwrap();
    let dest_dir = dest_parent.path().join("instantiated-app");

    // Create a genuine source git repo on disk with template placeholders
    std::fs::write(
        src_dir.path().join("README.md"),
        "# {{APP_NAME}}\nRepo: {{TARGET_REPO}}\nAndroid: {{ANDROID_PACKAGE_NAME}}\niOS: {{IOS_BUNDLE_ID}}\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(src_dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(src_dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.email", "test@example.com"])
            .current_dir(src_dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(src_dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(src_dir.path())
            .status()
            .unwrap()
            .success()
    );

    let instantiator = GitBlueprintInstantiator::new(
        test_client(),
        src_dir.path().to_string_lossy().into_owned(),
        dest_parent.path().to_string_lossy().into_owned(),
        "https://api.github.com".to_string(),
        None,
    );

    let out = instantiator
        .instantiate(BlueprintInstantiateInput {
            target_repo: "marcjazz/demo-app".to_string(),
            app_name: "demo-app".to_string(),
            android_package_name: "com.marcjazz.demoapp".to_string(),
            ios_bundle_id: "com.marcjazz.demoapp".to_string(),
            template_ref: None,
            create_repo: Some(false),
            visibility: None,
            target_dir: Some(dest_dir.to_string_lossy().into_owned()),
        })
        .await
        .expect("instantiate blueprint");

    assert_eq!(out.branch, "main");
    assert!(!out.commit_sha.is_empty());
    assert_eq!(out.files_written, 1);
    assert!(!out.pushed);

    let rendered = std::fs::read_to_string(dest_dir.join("README.md")).unwrap();
    assert!(rendered.contains("# demo-app"));
    assert!(rendered.contains("Repo: marcjazz/demo-app"));
    assert!(rendered.contains("Android: com.marcjazz.demoapp"));
    assert!(rendered.contains("iOS: com.marcjazz.demoapp"));
}

#[test]
fn test_parse_compose_ps_ndjson_and_array() {
    let ndjson = r#"
{"Service":"app-server","State":"running","Health":"healthy","Status":"Up 10m","Publishers":[{"PublishedPort":8080,"TargetPort":8080,"Protocol":"tcp"}]}
{"Service":"postgres","State":"running","Health":"healthy","Status":"Up 10m","Ports":"5432/tcp"}
"#;
    let parsed = parse_compose_ps_output(ndjson).expect("ndjson");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].name, "app-server");
    assert_eq!(parsed[0].ports, vec!["8080->8080/tcp"]);
    assert_eq!(parsed[1].ports, vec!["5432/tcp"]);

    let arr = r#"[{"Service":"caddy","State":"running","Health":"","Status":"Up 5m"}]"#;
    let parsed_arr = parse_compose_ps_output(arr).expect("array");
    assert_eq!(parsed_arr.len(), 1);
    assert_eq!(parsed_arr[0].name, "caddy");
}
