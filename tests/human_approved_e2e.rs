use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use factory_mcp::adapters::ToolPorts;
use factory_mcp::auth::{VerifiedJwtClaims, build_guard_from_oidc};
use factory_mcp::config::{AdaptersConfig, AppConfig, LogFormat, McpSecurityConfig, OidcConfig};
use factory_mcp::install_rustls_ring_provider;
use factory_mcp::mcp_server::{build_app_router, build_app_state};
use factory_mcp::ports::{
    AppStoreConnectClient, BlueprintInstantiateInput, BlueprintInstantiateOutput,
    BlueprintInstantiator, ComposeInspector, ComposeServiceInfo, ComposeStatusInput,
    ComposeStatusOutput, ContainerHealthClient, ContainerRolloutTrigger, DeployRolloutInput,
    DeployRolloutOutput, GitHubActionsClient, GitHubActionsStatusInput, GitHubActionsStatusOutput,
    PlayReleaseInfo, PlayStoreClient, PlayTrackStatusInput, PlayTrackStatusOutput,
    ReadyzCheckInput, ReadyzCheckOutput, ReleasePlayInternalInput, ReleasePlayInternalOutput,
    ReleaseTestFlightInput, ReleaseTestFlightOutput, TestFlightBuildInfo,
    TestFlightBuildStatusInput, TestFlightBuildStatusOutput, ToolPortError, WorkflowRunInfo,
};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use serde_json::{Value, json};
use tower::ServiceExt;

const TEST_ISSUER: &str = "https://idp.factory.test";
const TEST_AUDIENCE: &str = "factory-mcp";
const TEST_KID: &str = "test-rs256-key-1";

struct TestKeypair {
    encoding_key: EncodingKey,
    jwks_json: String,
}

impl TestKeypair {
    fn generate() -> Self {
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
        let public_key = private_key.to_public_key();
        let pem = private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .expect("pkcs8 pem");
        let encoding_key = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key");

        let n = URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be());
        let jwks_json = json!({
            "keys": [{
                "kty": "RSA",
                "kid": TEST_KID,
                "alg": "RS256",
                "use": "sig",
                "n": n,
                "e": e
            }]
        })
        .to_string();

        Self {
            encoding_key,
            jwks_json,
        }
    }

    fn sign(&self, claims: &TestClaims) -> String {
        self.sign_with_kid(claims, Some(TEST_KID))
    }

    fn sign_with_kid(&self, claims: &TestClaims, kid: Option<&str>) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = kid.map(ToString::to_string);
        jsonwebtoken::encode(&header, claims, &self.encoding_key).expect("jwt encode")
    }
}

#[derive(Serialize)]
struct TestClaims {
    sub: String,
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    roles: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amr: Option<Vec<String>>,
}

impl TestClaims {
    fn new(sub: &str, scope: Option<&str>) -> Self {
        let now = Utc::now().timestamp();
        Self {
            sub: sub.to_string(),
            iss: TEST_ISSUER.to_string(),
            aud: TEST_AUDIENCE.to_string(),
            exp: now + 600,
            iat: now,
            scope: scope.map(ToString::to_string),
            roles: None,
            auth_time: Some(now - 5),
            acr: Some("urn:authkestra:acr:mfa".to_string()),
            amr: None,
        }
    }
}

#[derive(Default)]
struct MockCounters {
    deploy_calls: AtomicUsize,
    play_release_calls: AtomicUsize,
    testflight_release_calls: AtomicUsize,
    compose_calls: AtomicUsize,
}

#[derive(Clone)]
struct MockPorts {
    counters: Arc<MockCounters>,
}

impl MockPorts {
    fn new() -> (Self, ToolPorts) {
        let counters = Arc::new(MockCounters::default());
        let mock = Arc::new(Self {
            counters: counters.clone(),
        });
        let ports = ToolPorts {
            blueprint: mock.clone(),
            health: mock.clone(),
            compose: mock.clone(),
            github_actions: mock.clone(),
            play_store: mock.clone(),
            app_store_connect: mock.clone(),
            container_rollout: mock.clone(),
        };
        (Self { counters }, ports)
    }
}

#[async_trait]
impl BlueprintInstantiator for MockPorts {
    async fn instantiate(
        &self,
        input: BlueprintInstantiateInput,
    ) -> Result<BlueprintInstantiateOutput, ToolPortError> {
        Ok(BlueprintInstantiateOutput {
            repo_url: format!("https://github.com/{}", input.target_repo),
            branch: "main".to_string(),
            commit_sha: "abc123def456".to_string(),
            files_written: 12,
            pushed: input.create_repo.unwrap_or(false),
        })
    }
}

#[async_trait]
impl ContainerHealthClient for MockPorts {
    async fn check_readyz(
        &self,
        input: ReadyzCheckInput,
    ) -> Result<ReadyzCheckOutput, ToolPortError> {
        Ok(ReadyzCheckOutput {
            url: format!("{}/readyz", input.base_url.trim_end_matches('/')),
            healthy: true,
            status_code: 200,
            latency_ms: 4,
            body: r#"{"status":"ready"}"#.to_string(),
        })
    }
}

#[async_trait]
impl ComposeInspector for MockPorts {
    async fn inspect_services(
        &self,
        input: ComposeStatusInput,
    ) -> Result<ComposeStatusOutput, ToolPortError> {
        self.counters.compose_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ComposeStatusOutput {
            project_name: input.project_name,
            services: vec![ComposeServiceInfo {
                name: input.service.unwrap_or_else(|| "app-server".to_string()),
                state: "running".to_string(),
                health: "healthy".to_string(),
                status: "Up 2 hours (healthy)".to_string(),
                ports: vec!["8080->8080/tcp".to_string()],
            }],
        })
    }
}

#[async_trait]
impl GitHubActionsClient for MockPorts {
    async fn list_workflow_runs(
        &self,
        input: GitHubActionsStatusInput,
    ) -> Result<GitHubActionsStatusOutput, ToolPortError> {
        Ok(GitHubActionsStatusOutput {
            owner: input.owner,
            repo: input.repo,
            runs: vec![WorkflowRunInfo {
                id: 42,
                name: "ci".to_string(),
                status: "completed".to_string(),
                conclusion: Some("success".to_string()),
                head_sha: "deadbeef".to_string(),
                html_url: "https://github.com/org/repo/actions/runs/42".to_string(),
                created_at: "2026-11-18T12:00:00Z".to_string(),
            }],
        })
    }
}

#[async_trait]
impl PlayStoreClient for MockPorts {
    async fn get_track_status(
        &self,
        input: PlayTrackStatusInput,
    ) -> Result<PlayTrackStatusOutput, ToolPortError> {
        Ok(PlayTrackStatusOutput {
            package_name: input.package_name,
            track: input.track.unwrap_or_else(|| "internal".to_string()),
            releases: vec![PlayReleaseInfo {
                name: Some("1.0.0".to_string()),
                status: "completed".to_string(),
                version_codes: vec!["101".to_string()],
                user_fraction: None,
            }],
        })
    }

    async fn release_internal(
        &self,
        input: ReleasePlayInternalInput,
        approver: &str,
    ) -> Result<ReleasePlayInternalOutput, ToolPortError> {
        self.counters
            .play_release_calls
            .fetch_add(1, Ordering::SeqCst);
        Ok(ReleasePlayInternalOutput {
            status: "committed".to_string(),
            package_name: input.package_name,
            track: input.track,
            edit_id: "edit-99".to_string(),
            version_code: input.version_code,
            approver: approver.to_string(),
        })
    }
}

#[async_trait]
impl AppStoreConnectClient for MockPorts {
    async fn get_testflight_builds(
        &self,
        input: TestFlightBuildStatusInput,
    ) -> Result<TestFlightBuildStatusOutput, ToolPortError> {
        Ok(TestFlightBuildStatusOutput {
            bundle_id: input.bundle_id,
            builds: vec![TestFlightBuildInfo {
                id: "build-7".to_string(),
                version: input.version.unwrap_or_else(|| "1.0.0".to_string()),
                build_number: Some("7".to_string()),
                processing_state: "VALID".to_string(),
                uploaded_date: "2026-11-18T11:00:00Z".to_string(),
            }],
        })
    }

    async fn release_testflight(
        &self,
        input: ReleaseTestFlightInput,
        approver: &str,
    ) -> Result<ReleaseTestFlightOutput, ToolPortError> {
        self.counters
            .testflight_release_calls
            .fetch_add(1, Ordering::SeqCst);
        Ok(ReleaseTestFlightOutput {
            status: "distributed_to_beta_group".to_string(),
            bundle_id: input.bundle_id,
            build_id: input.build_id,
            beta_group: input.beta_group,
            approver: approver.to_string(),
        })
    }
}

#[async_trait]
impl ContainerRolloutTrigger for MockPorts {
    async fn trigger_rollout(
        &self,
        input: DeployRolloutInput,
        approver: &str,
    ) -> Result<DeployRolloutOutput, ToolPortError> {
        self.counters.deploy_calls.fetch_add(1, Ordering::SeqCst);
        Ok(DeployRolloutOutput {
            status: "rolled_out".to_string(),
            service: input.service,
            image_tag: input.image_tag,
            environment: input.environment,
            rollout_id: "rollout-1".to_string(),
            readyz_healthy: Some(true),
            approver: approver.to_string(),
        })
    }
}

fn setup_test_app() -> (axum::Router, TestKeypair, MockPorts) {
    install_rustls_ring_provider();
    let keypair = TestKeypair::generate();
    let (mock, ports) = MockPorts::new();

    let config = AppConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        log_format: LogFormat::Pretty,
        oidc: OidcConfig {
            issuer: Some(TEST_ISSUER.to_string()),
            jwks_url: None,
            static_jwks_json: Some(keypair.jwks_json.clone()),
            audiences: vec![TEST_AUDIENCE.to_string()],
            require_kid: true,
            jwks_refresh_interval: std::time::Duration::from_secs(300),
            leeway_secs: 60,
        },
        mcp: McpSecurityConfig {
            resource_uri: "https://mcp.factory.test/mcp".to_string(),
            approval_base_url: "".to_string(),
            approver_required_scopes: vec!["factory:approve".to_string()],
            approver_accepted_roles: vec!["factory:approver".to_string(), "admin".to_string()],
            require_same_requester_identity: true,
            approval_ttl_secs: 300,
            reproof_max_age_secs: 300,
            require_step_up: true,
            step_up_acr_values: vec!["urn:authkestra:acr:mfa".to_string()],
        },
        adapters: AdaptersConfig {
            github_api_url: "https://api.github.com".to_string(),
            github_token: None,
            blueprint_source_url: "https://github.com/marcjazz/app-factory-blueprint.git"
                .to_string(),
            blueprint_work_dir: "/tmp/factory-mcp-test".to_string(),
            docker_bin: "docker".to_string(),
            compose_work_dir: None,
            deploy_webhook_url: None,
            deploy_webhook_token: None,
            google_play_api_url: "https://androidpublisher.googleapis.com".to_string(),
            google_play_access_token: None,
            google_play_service_account_json: None,
            asc_api_url: "https://api.appstoreconnect.apple.com".to_string(),
            asc_bearer_token: None,
            asc_issuer_id: None,
            asc_key_id: None,
            asc_private_key_pem: None,
            http_timeout_ms: 5000,
        },
    };

    let client = reqwest::Client::new();
    let (guard, readiness, default_issuer) =
        factory_mcp::auth::build_guard_from_oidc(&config.oidc, client).expect("build guard");
    assert!(readiness.is_ready_cached());
    let state = build_app_state(&config, guard, readiness, default_issuer, &ports);
    let app = build_app_router(state);
    (app, keypair, mock)
}

async fn read_json(resp: axum::response::Response) -> (StatusCode, axum::http::HeaderMap, Value) {
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, headers, json)
}

fn post_mcp_req(token: Option<&str>, session_id: Option<&str>, body: Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(sid) = session_id {
        builder = builder.header("x-session-id", sid);
    }
    builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn test_01_unauthenticated_and_unverified_identity_header_rejected() {
    let (app, _keys, _mock) = setup_test_app();

    // Unauthenticated POST /mcp -> 401 with WWW-Authenticate
    let req = post_mcp_req(
        None,
        Some("sess-1"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    );
    let (status, headers, _) = read_json(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));

    // Unverified x-authkestra-identity header must be ignored (allow_unverified_identity_header = false)
    let forged = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            "x-authkestra-identity",
            r#"{"provider_id":"forged","external_id":"admin","attributes":{"scope":"factory:deploy"}}"#,
        )
        .body(Body::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy_container_rollout","arguments":{}}}"#,
        ))
        .unwrap();
    let (status, _, _) = read_json(app.clone().oneshot(forged).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Unauthenticated GET & POST /mcp/approve -> 401 with WWW-Authenticate
    let get_app = Request::builder()
        .method("GET")
        .uri("/mcp/approve?id=abc")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = read_json(app.clone().oneshot(get_app).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));

    let post_app = Request::builder()
        .method("POST")
        .uri("/mcp/approve")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approval_id":"abc"}"#))
        .unwrap();
    let (status, headers, _) = read_json(app.oneshot(post_app).await.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn test_02_health_ready_metadata_and_rmcp_handshake() {
    let (app, keys, _mock) = setup_test_app();
    let jwt = keys.sign(&TestClaims::new("alice", Some("factory:read")));

    // Healthz & Readyz (unauthenticated)
    let (status, _, body) = read_json(
        app.clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");

    let (status, _, body) = read_json(
        app.clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ready");

    // RFC 9728 metadata
    let (status, _, meta) = read_json(
        app.clone()
            .oneshot(
                Request::get("/.well-known/oauth-protected-resource")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(meta["resource"], "https://mcp.factory.test/mcp");

    // rmcp initialize
    let init_req = post_mcp_req(
        Some(&jwt),
        Some("rmcp-sess-1"),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "orch-tools-mcp", "version": "0.1.0" }
            }
        }),
    );
    let (status, headers, init_body) =
        read_json(app.clone().oneshot(init_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("mcp-session-id").unwrap(), "rmcp-sess-1");
    assert_eq!(init_body["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_body["result"]["serverInfo"]["name"], "factory-mcp");

    // notifications/initialized -> 202 Accepted
    let notif_req = post_mcp_req(
        Some(&jwt),
        Some("rmcp-sess-1"),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    );
    let (status, _, _) = read_json(app.clone().oneshot(notif_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // ping -> 200 OK {}
    let ping_req = post_mcp_req(
        Some(&jwt),
        Some("rmcp-sess-1"),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
    );
    let (status, _, ping_body) = read_json(app.clone().oneshot(ping_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ping_body["result"], json!({}));

    // tools/list -> all 9 tools sorted alphabetically
    let list_req = post_mcp_req(
        Some(&jwt),
        Some("rmcp-sess-1"),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    );
    let (status, _, list_body) = read_json(app.oneshot(list_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = list_body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "blueprint_instantiate",
            "compose_service_status",
            "container_readyz_status",
            "deploy_container_rollout",
            "github_actions_status",
            "play_track_status",
            "release_play_internal",
            "release_testflight",
            "testflight_build_status",
        ]
    );
}

#[tokio::test]
async fn test_03_scoped_tools_and_null_arguments_normalization() {
    let (app, keys, mock) = setup_test_app();
    let no_scope_jwt = keys.sign(&TestClaims::new("alice", Some("unrelated:scope")));
    let read_jwt = keys.sign(&TestClaims::new("alice", Some("factory:read")));

    // Missing scope -> -32002 + WWW-Authenticate insufficient_scope
    let denied_req = post_mcp_req(
        Some(&no_scope_jwt),
        Some("sess-scoped"),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "compose_service_status",
                "arguments": null
            }
        }),
    );
    let (status, headers, body) = read_json(app.clone().oneshot(denied_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], -32002);
    let www = headers
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www.contains("insufficient_scope"));
    assert!(www.contains("factory:read"));

    // With scope and omitted arguments -> normalized to {} and executed
    let ok_req = post_mcp_req(
        Some(&read_jwt),
        Some("sess-scoped"),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "compose_service_status"
            }
        }),
    );
    let (status, _, body) = read_json(app.oneshot(ok_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["error"].is_null());
    assert_eq!(mock.counters.compose_calls.load(Ordering::SeqCst), 1);
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["services"][0]["state"], "running");
}

#[tokio::test]
async fn test_04_to_13_human_approved_full_security_matrix() {
    let (app, keys, mock) = setup_test_app();

    let alice_deploy_only = keys.sign(&TestClaims::new("alice", Some("factory:deploy")));
    let alice_full = keys.sign(&TestClaims::new(
        "alice",
        Some("factory:deploy factory:approve factory:release:play factory:release:testflight"),
    ));
    let bob_approver = keys.sign(&TestClaims::new(
        "bob",
        Some("factory:deploy factory:approve"),
    ));

    let mut stale_claims = TestClaims::new("alice", Some("factory:deploy factory:approve"));
    stale_claims.auth_time = Some(Utc::now().timestamp() - 900);
    let alice_stale = keys.sign(&stale_claims);

    let mut no_mfa_claims = TestClaims::new("alice", Some("factory:deploy factory:approve"));
    no_mfa_claims.acr = None;
    no_mfa_claims.amr = None;
    let alice_no_mfa = keys.sign(&no_mfa_claims);

    let mut missing_auth_time = TestClaims::new("alice", Some("factory:deploy factory:approve"));
    missing_auth_time.auth_time = None;
    let alice_no_auth_time = keys.sign(&missing_auth_time);

    let deploy_args = json!({
        "service": "app-server",
        "image_tag": "v1.2.3",
        "environment": "staging"
    });

    // Step 4: Initial HumanApproved call -> -32001 StepUpElicitation
    let initial_req = post_mcp_req(
        Some(&alice_deploy_only),
        Some("sess-deploy-1"),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "deploy_container_rollout",
                "arguments": deploy_args
            }
        }),
    );
    let (status, _, body) = read_json(app.clone().oneshot(initial_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], -32001);
    let approval_id = body["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(body["error"]["data"]["challenge_digest"].is_string());
    assert!(
        body["error"]["data"]["verification_url"]
            .as_str()
            .unwrap()
            .contains(&approval_id)
    );

    // Step 5: GET /mcp/approve and POST /mcp/approve with wrong user (bob != alice) -> 403
    let wrong_get = Request::builder()
        .method("GET")
        .uri(format!("/mcp/approve?id={approval_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {bob_approver}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = read_json(app.clone().oneshot(wrong_get).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let wrong_post = Request::builder()
        .method("POST")
        .uri("/mcp/approve")
        .header(header::AUTHORIZATION, format!("Bearer {bob_approver}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-deploy-1")
        .body(Body::from(json!({"approval_id": approval_id}).to_string()))
        .unwrap();
    let (status, _, _) = read_json(app.clone().oneshot(wrong_post).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Step 6: POST /mcp/approve with missing approver scope/role -> 403
    let missing_scope_post = Request::builder()
        .method("POST")
        .uri("/mcp/approve")
        .header(header::AUTHORIZATION, format!("Bearer {alice_deploy_only}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-deploy-1")
        .body(Body::from(json!({"approval_id": approval_id}).to_string()))
        .unwrap();
    let (status, _, _) = read_json(app.clone().oneshot(missing_scope_post).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Step 7: POST /mcp/approve with wrong x-session-id -> 403
    let wrong_sess_post = Request::builder()
        .method("POST")
        .uri("/mcp/approve")
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-wrong")
        .body(Body::from(json!({"approval_id": approval_id}).to_string()))
        .unwrap();
    let (status, _, _) = read_json(app.clone().oneshot(wrong_sess_post).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Step 8: POST /mcp/approve with stale auth_time, missing auth_time, or missing MFA -> 401 reproof_failed
    for bad_jwt in [&alice_stale, &alice_no_mfa, &alice_no_auth_time] {
        let req = Request::builder()
            .method("POST")
            .uri("/mcp/approve")
            .header(header::AUTHORIZATION, format!("Bearer {bad_jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-session-id", "sess-deploy-1")
            .body(Body::from(json!({"approval_id": approval_id}).to_string()))
            .unwrap();
        let (status, _, body) = read_json(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "reproof_failed");
    }

    // Step 9a: GET /mcp/approve by authorized alice returns original_arguments + requester
    let ok_get = Request::builder()
        .method("GET")
        .uri(format!("/mcp/approve?id={approval_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header("x-session-id", "sess-deploy-1")
        .body(Body::empty())
        .unwrap();
    let (status, _, get_body) = read_json(app.clone().oneshot(ok_get).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(get_body["original_arguments"], deploy_args);
    assert_eq!(get_body["requester"]["external_id"], "alice");

    // Step 9b: POST /mcp/approve by authorized alice with fresh MFA -> 200 ApprovalResult
    let ok_post = Request::builder()
        .method("POST")
        .uri("/mcp/approve")
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-deploy-1")
        .body(Body::from(json!({"approval_id": approval_id}).to_string()))
        .unwrap();
    let (status, _, approve_body) = read_json(app.clone().oneshot(ok_post).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(approve_body["status"], "approved");
    let exec_token = approve_body["execution_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Step 12 (before consuming): different caller JWT identity (bob) tries to redeem alice's execution_token -> 403 / -32002
    let hijacked_retry = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {bob_approver}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-deploy-1")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) = read_json(app.clone().oneshot(hijacked_retry).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], -32002);
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 0);

    // Step 10: Tampered arguments with valid token -> -32003 RPC_PARAMETER_MISMATCH, and subsequent retry -> -32004
    let tampered_retry = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-deploy-1")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": {
                        "service": "app-server",
                        "image_tag": "evil-tag",
                        "environment": "staging"
                    }
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) = read_json(app.clone().oneshot(tampered_retry).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], -32003);
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 0);

    // Token was atomically consumed by the tampered check -> original args now get -32004
    let replay_after_tamper = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-deploy-1")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) =
        read_json(app.clone().oneshot(replay_after_tamper).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], -32004);

    // Step 11: Fresh challenge + approval -> retry with wrong x-session-id -> -32003
    let init2 = post_mcp_req(
        Some(&alice_full),
        Some("sess-deploy-2"),
        json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "deploy_container_rollout",
                "arguments": deploy_args
            }
        }),
    );
    let (_, _, b2) = read_json(app.clone().oneshot(init2).await.unwrap()).await;
    let approval_id_2 = b2["error"]["data"]["approval_id"].as_str().unwrap();
    let (_, _, app2) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp/approve")
                    .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-session-id", "sess-deploy-2")
                    .body(Body::from(
                        json!({"approval_id": approval_id_2}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let exec_token_2 = app2["execution_token"].as_str().unwrap();

    let wrong_sess_retry = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-wrong-on-retry")
        .header("x-authkestra-approval-token", exec_token_2)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) = read_json(app.clone().oneshot(wrong_sess_retry).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], -32003);
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 0);

    // Step 13a: Fresh challenge + approval -> valid retry via x-authkestra-approval-token header + reordered JSON keys -> executes once!
    let init3 = post_mcp_req(
        Some(&alice_full),
        Some("sess-deploy-3"),
        json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": {
                "name": "deploy_container_rollout",
                "arguments": {
                    "service": "app-server",
                    "image_tag": "v1.2.3",
                    "environment": "staging"
                }
            }
        }),
    );
    let (_, _, b3) = read_json(app.clone().oneshot(init3).await.unwrap()).await;
    let approval_id_3 = b3["error"]["data"]["approval_id"].as_str().unwrap();
    let (_, _, app3) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp/approve")
                    .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-session-id", "sess-deploy-3")
                    .body(Body::from(
                        json!({"approval_id": approval_id_3}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let exec_token_3 = app3["execution_token"].as_str().unwrap();

    // Send keys in reverse order & pass token in HTTP header
    let valid_retry_header = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-deploy-3")
        .header("x-authkestra-approval-token", exec_token_3)
        .body(Body::from(
            r#"{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"deploy_container_rollout","arguments":{"environment":"staging","image_tag":"v1.2.3","service":"app-server"}}}"#,
        ))
        .unwrap();
    let (status, _, body) = read_json(app.clone().oneshot(valid_retry_header).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["error"].is_null());
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 1);

    // Second retry with same token -> -32004
    let replay_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-deploy-3")
        .header("x-authkestra-approval-token", exec_token_3)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 18,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (_, _, body) = read_json(app.clone().oneshot(replay_req).await.unwrap()).await;
    assert_eq!(body["error"]["code"], -32004);

    // Step 13b: release_play_internal (string rollout_fraction) & release_testflight via _authkestra_approval_token arg
    let play_init = post_mcp_req(
        Some(&alice_full),
        Some("sess-play"),
        json!({
            "jsonrpc": "2.0",
            "id": 19,
            "method": "tools/call",
            "params": {
                "name": "release_play_internal",
                "arguments": {
                    "package_name": "com.factory.app",
                    "track": "internal",
                    "version_code": 42,
                    "release_status": "inProgress",
                    "rollout_fraction": "0.2"
                }
            }
        }),
    );
    let (_, _, play_elicit) = read_json(app.clone().oneshot(play_init).await.unwrap()).await;
    assert_eq!(play_elicit["error"]["code"], -32001);
    let play_app_id = play_elicit["error"]["data"]["approval_id"]
        .as_str()
        .unwrap();
    let (_, _, play_app) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp/approve")
                    .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"approval_id": play_app_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let play_exec_token = play_app["execution_token"].as_str().unwrap();
    let play_retry = post_mcp_req(
        Some(&alice_full),
        Some("sess-play"),
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "release_play_internal",
                "arguments": {
                    "package_name": "com.factory.app",
                    "track": "internal",
                    "version_code": 42,
                    "release_status": "inProgress",
                    "rollout_fraction": "0.2",
                    "_authkestra_approval_token": play_exec_token
                }
            }
        }),
    );
    let (status, _, body) = read_json(app.clone().oneshot(play_retry).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["error"].is_null());
    assert_eq!(mock.counters.play_release_calls.load(Ordering::SeqCst), 1);

    // release_testflight
    let tf_init = post_mcp_req(
        Some(&alice_full),
        Some("sess-tf"),
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "release_testflight",
                "arguments": {
                    "bundle_id": "com.factory.app",
                    "build_id": "build-77",
                    "beta_group": "Internal QA"
                }
            }
        }),
    );
    let (_, _, tf_elicit) = read_json(app.clone().oneshot(tf_init).await.unwrap()).await;
    assert_eq!(tf_elicit["error"]["code"], -32001);
    let tf_app_id = tf_elicit["error"]["data"]["approval_id"].as_str().unwrap();
    let (_, _, tf_app) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp/approve")
                    .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"approval_id": tf_app_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let tf_exec_token = tf_app["execution_token"].as_str().unwrap();
    let tf_retry = post_mcp_req(
        Some(&alice_full),
        Some("sess-tf"),
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "release_testflight",
                "arguments": {
                    "bundle_id": "com.factory.app",
                    "build_id": "build-77",
                    "beta_group": "Internal QA",
                    "_authkestra_approval_token": tf_exec_token
                }
            }
        }),
    );
    let (status, _, body) = read_json(app.oneshot(tf_retry).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["error"].is_null());
    assert_eq!(
        mock.counters
            .testflight_release_calls
            .load(Ordering::SeqCst),
        1
    );
}

#[tokio::test]
async fn test_14_role_based_approver_and_amr_step_up() {
    let (app, keys, _mock) = setup_test_app();
    let mut role_claims = TestClaims::new("carol", Some("factory:deploy"));
    role_claims.roles = Some(vec!["admin".to_string()]);
    role_claims.acr = None;
    role_claims.amr = Some(vec!["webauthn".to_string()]);
    let carol_jwt = keys.sign(&role_claims);

    let init_req = post_mcp_req(
        Some(&carol_jwt),
        Some("sess-carol"),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "deploy_container_rollout",
                "arguments": {
                    "service": "worker",
                    "image_tag": "sha-123",
                    "environment": "prod"
                }
            }
        }),
    );
    let (_, _, init_body) = read_json(app.clone().oneshot(init_req).await.unwrap()).await;
    assert_eq!(init_body["error"]["code"], -32001);
    let approval_id = init_body["error"]["data"]["approval_id"].as_str().unwrap();

    let approve_req = Request::builder()
        .method("POST")
        .uri("/mcp/approve")
        .header(header::AUTHORIZATION, format!("Bearer {carol_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-carol")
        .body(Body::from(json!({"approval_id": approval_id}).to_string()))
        .unwrap();
    let (status, _, approve_body) = read_json(app.oneshot(approve_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(approve_body["status"], "approved");
    assert!(approve_body["execution_token"].is_string());

    // Sanity check claims struct deserialization
    let parsed: VerifiedJwtClaims = serde_json::from_value(json!({
        "sub": "carol",
        "scp": ["factory:deploy"],
        "roles": ["admin"]
    }))
    .unwrap();
    assert!(parsed.granted_scopes().contains("factory:deploy"));
    assert!(parsed.granted_roles().contains("admin"));
}

#[tokio::test]
async fn test_15_remote_jwks_readiness_and_shutdown_503() {
    install_rustls_ring_provider();
    let keypair = TestKeypair::generate();
    let (_mock, ports) = MockPorts::new();
    let jwks_server = wiremock::MockServer::start().await;

    let oidc = OidcConfig {
        issuer: Some(TEST_ISSUER.to_string()),
        jwks_url: Some(format!("{}/jwks", jwks_server.uri())),
        static_jwks_json: None,
        audiences: vec![TEST_AUDIENCE.to_string()],
        require_kid: true,
        jwks_refresh_interval: std::time::Duration::from_secs(300),
        leeway_secs: 60,
    };
    let config = AppConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        log_format: LogFormat::Pretty,
        oidc: oidc.clone(),
        mcp: McpSecurityConfig {
            resource_uri: "https://mcp.factory.test/mcp".to_string(),
            approval_base_url: "".to_string(),
            approver_required_scopes: vec!["factory:approve".to_string()],
            approver_accepted_roles: vec!["admin".to_string()],
            require_same_requester_identity: true,
            approval_ttl_secs: 300,
            reproof_max_age_secs: 300,
            require_step_up: true,
            step_up_acr_values: vec!["urn:authkestra:acr:mfa".to_string()],
        },
        adapters: AdaptersConfig {
            github_api_url: "https://api.github.com".to_string(),
            github_token: None,
            blueprint_source_url: "https://github.com/marcjazz/app-factory-blueprint.git"
                .to_string(),
            blueprint_work_dir: "/tmp/factory-mcp-test".to_string(),
            docker_bin: "docker".to_string(),
            compose_work_dir: None,
            deploy_webhook_url: None,
            deploy_webhook_token: None,
            google_play_api_url: "https://androidpublisher.googleapis.com".to_string(),
            google_play_access_token: None,
            google_play_service_account_json: None,
            asc_api_url: "https://api.appstoreconnect.apple.com".to_string(),
            asc_bearer_token: None,
            asc_issuer_id: None,
            asc_key_id: None,
            asc_private_key_pem: None,
            http_timeout_ms: 5000,
        },
    };

    let (guard, readiness, default_issuer) =
        build_guard_from_oidc(&oidc, reqwest::Client::new()).expect("build guard");
    assert!(!readiness.is_ready_cached());
    let state = build_app_state(&config, guard, readiness, default_issuer, &ports);
    let shutdown_flag = state.shutting_down.clone();
    let app = build_app_router(state);

    // Before JWKS endpoint responds -> /readyz returns 503
    let (status, _, _) = read_json(
        app.clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // Mount JWKS endpoint -> /readyz flips to 200 and JWT auth works end-to-end
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/jwks"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_string(keypair.jwks_json.clone())
                .insert_header("content-type", "application/json"),
        )
        .mount(&jwks_server)
        .await;

    let (status, _, _) = read_json(
        app.clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let jwt = keypair.sign(&TestClaims::new("alice", Some("factory:read")));
    let list_req = post_mcp_req(
        Some(&jwt),
        Some("sess-jwks"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    );
    let (status, _, body) = read_json(app.clone().oneshot(list_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["tools"].as_array().unwrap().len(), 9);

    // Flip shutdown flag -> both /healthz and /readyz return 503
    shutdown_flag.store(true, Ordering::Release);
    let (status, _, _) = read_json(
        app.clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, _, _) = read_json(
        app.oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn test_16_all_remaining_scoped_tools_and_approve_error_codes() {
    let (app, keys, _mock) = setup_test_app();
    let jwt = keys.sign(&TestClaims::new(
        "alice",
        Some("factory:read factory:blueprint factory:approve"),
    ));

    // Exercise blueprint_instantiate, container_readyz_status, github_actions_status, play_track_status, testflight_build_status via /mcp
    let calls = vec![
        (
            "blueprint_instantiate",
            json!({
                "target_repo": "marcjazz/demo-app",
                "app_name": "demo-app",
                "android_package_name": "com.marcjazz.demo",
                "ios_bundle_id": "com.marcjazz.demo"
            }),
        ),
        (
            "container_readyz_status",
            json!({"base_url": "http://app-server:8080"}),
        ),
        (
            "github_actions_status",
            json!({"owner": "marcjazz", "repo": "demo-app"}),
        ),
        (
            "play_track_status",
            json!({"package_name": "com.marcjazz.demo"}),
        ),
        (
            "testflight_build_status",
            json!({"bundle_id": "com.marcjazz.demo"}),
        ),
    ];

    for (idx, (tool_name, args)) in calls.into_iter().enumerate() {
        let req = post_mcp_req(
            Some(&jwt),
            Some("sess-scoped-all"),
            json!({
                "jsonrpc": "2.0",
                "id": idx + 1,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": args
                }
            }),
        );
        let (status, _, body) = read_json(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK, "tool {tool_name} HTTP status");
        assert!(
            body["error"].is_null(),
            "tool {tool_name} unexpected error: {}",
            body["error"]
        );
        assert_eq!(body["result"]["isError"], false);
    }

    // /mcp/approve missing id -> 400; unknown id -> 404
    let (status, _, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/mcp/approve")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/mcp/approve?id=does-not-exist")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp/approve")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"approval_id":""}"#))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = read_json(
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp/approve")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"approval_id":"does-not-exist"}"#))
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

async fn obtain_deploy_exec_token(
    app: &axum::Router,
    alice_jwt: &str,
    session_id: &str,
    deploy_args: &Value,
) -> String {
    let init_req = post_mcp_req(
        Some(alice_jwt),
        Some(session_id),
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "deploy_container_rollout",
                "arguments": deploy_args
            }
        }),
    );
    let (status, _, init_body) = read_json(app.clone().oneshot(init_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(init_body["error"]["code"], -32001);
    let approval_id = init_body["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    let approve_req = Request::builder()
        .method("POST")
        .uri("/mcp/approve")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", session_id)
        .body(Body::from(json!({"approval_id": approval_id}).to_string()))
        .unwrap();
    let (status, _, approve_body) =
        read_json(app.clone().oneshot(approve_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    approve_body["execution_token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn test_17_probe_b1a_exec_token_on_scoped_tool_does_not_allow_bob_replay() {
    let (app, keys, mock) = setup_test_app();
    let alice_jwt = keys.sign(&TestClaims::new(
        "alice",
        Some("factory:read factory:deploy factory:approve"),
    ));
    let bob_jwt = keys.sign(&TestClaims::new("bob", Some("factory:deploy")));

    let deploy_args = json!({
        "service": "app-server",
        "image_tag": "v1.2.3",
        "environment": "staging"
    });
    let exec_token = obtain_deploy_exec_token(&app, &alice_jwt, "sess-b1a", &deploy_args).await;

    // PROBE_B1a: alice passes execution_token to a different (Scoped) tool -> rejected 403 without deleting exec_bindings
    let scoped_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-b1a")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "container_readyz_status",
                    "arguments": { "base_url": "http://app-server:8080" }
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, scoped_body) = read_json(app.clone().oneshot(scoped_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(scoped_body["error"]["code"], -32003);

    // bob attempts replay on deploy_container_rollout -> MUST fail 403 / -32002 with 0 deploy calls
    let bob_replay = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-b1a")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, bob_body) = read_json(app.clone().oneshot(bob_replay).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(bob_body["error"]["code"], -32002);
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 0);

    // alice can still redeem her own token once
    let alice_redeem = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-b1a")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 103,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, alice_body) = read_json(app.oneshot(alice_redeem).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(alice_body["error"].is_null());
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_18_probe_b1b_exec_token_with_insufficient_scope_does_not_allow_bob_replay() {
    let (app, keys, mock) = setup_test_app();
    let alice_full = keys.sign(&TestClaims::new(
        "alice",
        Some("factory:deploy factory:approve"),
    ));
    let alice_read_only = keys.sign(&TestClaims::new("alice", Some("factory:read")));
    let bob_deploy = keys.sign(&TestClaims::new("bob", Some("factory:deploy")));

    let deploy_args = json!({
        "service": "app-server",
        "image_tag": "v1.2.4",
        "environment": "staging"
    });
    let exec_token = obtain_deploy_exec_token(&app, &alice_full, "sess-b1b", &deploy_args).await;

    // PROBE_B1b: alice retries deploy_container_rollout using a JWT with only factory:read (-32002)
    // McpRouter does NOT consume execution_token on -32002, so exec_bindings MUST stay intact.
    let alice_low_scope = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_read_only}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-b1b")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, low_body) =
        read_json(app.clone().oneshot(alice_low_scope).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(low_body["error"]["code"], -32002);
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 0);

    // bob (with factory:deploy) attempts replay -> MUST still be rejected 403 / -32002!
    let bob_replay = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {bob_deploy}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-b1b")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, bob_body) = read_json(app.clone().oneshot(bob_replay).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(bob_body["error"]["code"], -32002);
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 0);

    // alice (with factory:deploy) can still execute once
    let alice_redeem = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice_full}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-id", "sess-b1b")
        .header("x-authkestra-approval-token", &exec_token)
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 203,
                "method": "tools/call",
                "params": {
                    "name": "deploy_container_rollout",
                    "arguments": deploy_args
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, alice_body) = read_json(app.oneshot(alice_redeem).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(alice_body["error"].is_null());
    assert_eq!(mock.counters.deploy_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_19_missing_and_unknown_kid_jwt_returns_401() {
    let (app, keys, _mock) = setup_test_app();
    let claims = TestClaims::new("alice", Some("factory:read"));

    let missing_kid_jwt = keys.sign_with_kid(&claims, None);
    let unknown_kid_jwt = keys.sign_with_kid(&claims, Some("unknown-kid-999"));

    for bad_jwt in [missing_kid_jwt, unknown_kid_jwt] {
        let req = post_mcp_req(
            Some(&bad_jwt),
            Some("sess-kid"),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        );
        let (status, headers, body) = read_json(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let www = headers
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            www.contains("invalid_token"),
            "expected invalid_token WWW-Authenticate, got '{www}'"
        );
        assert_eq!(body["error"], "invalid_token");

        let approve_req = Request::builder()
            .method("GET")
            .uri("/mcp/approve?id=abc")
            .header(header::AUTHORIZATION, format!("Bearer {bad_jwt}"))
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = read_json(app.clone().oneshot(approve_req).await.unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn test_20_jwks_unavailable_returns_503() {
    install_rustls_ring_provider();
    let keypair = TestKeypair::generate();
    let (_mock, ports) = MockPorts::new();
    let jwks_server = wiremock::MockServer::start().await;

    // 1. OIDC_JWKS_URL returns HTTP 503 before JWKS keys are cached -> POST /mcp must return 503 (not 500)
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/jwks"))
        .respond_with(wiremock::ResponseTemplate::new(503).set_body_string("upstream unavailable"))
        .mount(&jwks_server)
        .await;

    let make_app = |jwks_url: String| {
        let oidc = OidcConfig {
            issuer: Some(TEST_ISSUER.to_string()),
            jwks_url: Some(jwks_url),
            static_jwks_json: None,
            audiences: vec![TEST_AUDIENCE.to_string()],
            require_kid: true,
            jwks_refresh_interval: std::time::Duration::from_secs(300),
            leeway_secs: 60,
        };
        let config = AppConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            log_format: LogFormat::Pretty,
            oidc: oidc.clone(),
            mcp: McpSecurityConfig {
                resource_uri: "https://mcp.factory.test/mcp".to_string(),
                approval_base_url: "".to_string(),
                approver_required_scopes: vec!["factory:approve".to_string()],
                approver_accepted_roles: vec!["admin".to_string()],
                require_same_requester_identity: true,
                approval_ttl_secs: 300,
                reproof_max_age_secs: 300,
                require_step_up: true,
                step_up_acr_values: vec!["urn:authkestra:acr:mfa".to_string()],
            },
            adapters: AdaptersConfig {
                github_api_url: "https://api.github.com".to_string(),
                github_token: None,
                blueprint_source_url: "https://github.com/marcjazz/app-factory-blueprint.git"
                    .to_string(),
                blueprint_work_dir: "/tmp/factory-mcp-test".to_string(),
                docker_bin: "docker".to_string(),
                compose_work_dir: None,
                deploy_webhook_url: None,
                deploy_webhook_token: None,
                google_play_api_url: "https://androidpublisher.googleapis.com".to_string(),
                google_play_access_token: None,
                google_play_service_account_json: None,
                asc_api_url: "https://api.appstoreconnect.apple.com".to_string(),
                asc_bearer_token: None,
                asc_issuer_id: None,
                asc_key_id: None,
                asc_private_key_pem: None,
                http_timeout_ms: 5000,
            },
        };
        let (guard, readiness, default_issuer) =
            build_guard_from_oidc(&oidc, reqwest::Client::new()).expect("build guard");
        let state = build_app_state(&config, guard, readiness, default_issuer, &ports);
        build_app_router(state)
    };

    let jwt = keypair.sign(&TestClaims::new("alice", Some("factory:read")));

    let app_503 = make_app(format!("{}/jwks", jwks_server.uri()));
    let req_503 = post_mcp_req(
        Some(&jwt),
        Some("sess-jwks-503"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    );
    let (status, _, body) = read_json(app_503.oneshot(req_503).await.unwrap()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "temporarily_unavailable");

    // 2. Unreachable OIDC_JWKS_URL (closed listener port) -> POST /mcp must also return 503 (not 500)
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);

    let app_unreach = make_app(format!("http://127.0.0.1:{closed_port}/jwks"));
    let req_unreach = post_mcp_req(
        Some(&jwt),
        Some("sess-jwks-unreach"),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );
    let (status, _, body) = read_json(app_unreach.oneshot(req_unreach).await.unwrap()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "temporarily_unavailable");
}
