use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use authkestra::axum::AxumState;
use authkestra::axum::mcp::{
    ApprovalSubmissionPayload, QueryApproveParams, axum_resource_metadata_handler,
};
use authkestra::core::store::KvStore;
use authkestra::core::store::memory::MemoryStore;
use authkestra::mcp::{
    APPROVAL_TOKEN_ARG_KEY, APPROVAL_TOKEN_HEADER, ApprovedExecutionRecord, JSONRPC_VERSION,
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, McpError, McpRouter, McpSecurityTier,
    PendingApprovalChallenge, ProtectedResourceMetadata, RPC_INVALID_REQUEST,
    RPC_PARAMETER_MISMATCH, RPC_PARSE_ERROR, RPC_STEP_UP_REQUIRED, RPC_TOKEN_REPLAY_OR_EXPIRED,
    RPC_UNAUTHORIZED, StepUpElicitation, canonicalize_arguments, compute_challenge_digest,
    www_authenticate_insufficient_scope, www_authenticate_unauthorized,
};
use authkestra::resource::Guard;
use axum::body::Bytes;
use axum::extract::{FromRef, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::adapters::ToolPorts;
use crate::auth::{
    ApproverPolicy, AuthenticatedCaller, JwksReadiness, MetadataUrl, VerifiedJwtClaims,
    claims_to_identity,
};
use crate::config::AppConfig;
use crate::tools::{ALL_FACTORY_SCOPES, build_factory_tools};

const HEADER_MCP_SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalContextRecord {
    pub approval_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub original_arguments: Value,
    pub challenge_digest: String,
    pub expires_at: i64,
    pub requester_provider_id: String,
    pub requester_external_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutionIdentityBinding {
    pub session_id: String,
    pub tool_name: String,
    pub requester_provider_id: String,
    pub requester_external_id: String,
}

#[derive(Clone, AxumState)]
#[authkestra(crate = ::authkestra::axum)]
pub struct AppState {
    #[authkestra(store)]
    pub guard: Arc<Guard<VerifiedJwtClaims>>,
    #[authkestra(store)]
    pub mcp_router: Arc<McpRouter>,
    pub metadata_url: MetadataUrl,
    pub approval_contexts: Arc<MemoryStore<ApprovalContextRecord>>,
    pub exec_bindings: Arc<MemoryStore<ExecutionIdentityBinding>>,
    pub authz_policy: ApproverPolicy,
    pub jwks_readiness: JwksReadiness,
    pub shutting_down: Arc<AtomicBool>,
    pub default_issuer: String,
    pub step_up_acr_values: Vec<String>,
    pub approval_ttl_secs: u64,
}

impl FromRef<AppState> for MetadataUrl {
    fn from_ref(state: &AppState) -> Self {
        state.metadata_url.clone()
    }
}

pub fn build_app_state(
    config: &AppConfig,
    guard: Arc<Guard<VerifiedJwtClaims>>,
    jwks_readiness: JwksReadiness,
    default_issuer: String,
    ports: &ToolPorts,
) -> AppState {
    let pending_store = Arc::new(MemoryStore::<PendingApprovalChallenge>::new());
    let execution_store = Arc::new(MemoryStore::<ApprovedExecutionRecord>::new());

    let mut metadata = ProtectedResourceMetadata::new(&config.mcp.resource_uri)
        .with_scopes(ALL_FACTORY_SCOPES.iter().copied())
        .with_name("App Factory MCP Server");
    if let Some(ref iss) = config.oidc.issuer {
        metadata = metadata.with_auth_server(iss);
    }

    let mut builder = McpRouter::builder(pending_store, execution_store)
        .allow_unverified_identity_header(false)
        .approval_base_url(&config.mcp.approval_base_url)
        .resource_metadata(metadata);

    for tool in build_factory_tools(ports, &config.mcp) {
        builder = builder.tool(tool);
    }

    let mcp_router = Arc::new(builder.build());

    AppState {
        guard,
        mcp_router,
        metadata_url: MetadataUrl("/.well-known/oauth-protected-resource".to_string()),
        approval_contexts: Arc::new(MemoryStore::new()),
        exec_bindings: Arc::new(MemoryStore::new()),
        authz_policy: ApproverPolicy {
            required_scopes: config.mcp.approver_required_scopes.clone(),
            accepted_roles: config.mcp.approver_accepted_roles.clone(),
            require_same_requester_identity: config.mcp.require_same_requester_identity,
        },
        jwks_readiness,
        shutting_down: Arc::new(AtomicBool::new(false)),
        default_issuer,
        step_up_acr_values: config.mcp.step_up_acr_values.clone(),
        approval_ttl_secs: config.mcp.approval_ttl_secs,
    }
}

pub fn build_app_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route(
            "/.well-known/oauth-protected-resource",
            get(axum_resource_metadata_handler::<AppState>),
        )
        .route("/mcp", post(mcp_endpoint))
        .route(
            "/mcp/approve",
            get(approve_query_endpoint).post(approve_submit_endpoint),
        )
        .with_state(state)
}

async fn healthz_handler(State(state): State<AppState>) -> Response {
    if state.shutting_down.load(Ordering::Acquire) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "shutting_down" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
}

async fn readyz_handler(State(state): State<AppState>) -> Response {
    if state.shutting_down.load(Ordering::Acquire) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not_ready", "reason": "shutting_down" })),
        )
            .into_response();
    }
    match state.jwks_readiness.check_ready().await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ready" }))).into_response(),
        Err(reason) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not_ready", "reason": reason })),
        )
            .into_response(),
    }
}

fn ctx_key(approval_id: &str) -> String {
    format!("factory:approval_ctx:{approval_id}")
}

fn exec_binding_key(exec_token: &str) -> String {
    format!("factory:exec_binding:{exec_token}")
}

fn extract_optional_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-session-id")
        .or_else(|| headers.get("mcp-session-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn with_session_header(mut headers: HeaderMap, session_id: &str) -> HeaderMap {
    if let Ok(val) = HeaderValue::from_str(session_id) {
        headers.insert(HEADER_MCP_SESSION_ID, val);
    }
    headers
}

fn json_error_response(
    status: StatusCode,
    error: &str,
    description: impl Into<String>,
) -> Response {
    (
        status,
        Json(json!({
            "error": error,
            "error_description": description.into(),
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct RawJsonRpcEnvelope {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

async fn mcp_endpoint(
    State(state): State<AppState>,
    AuthenticatedCaller(claims): AuthenticatedCaller,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let session_id =
        extract_optional_session_id(&headers).unwrap_or_else(|| Uuid::new_v4().to_string());
    let caller_identity =
        claims_to_identity(&claims, &state.default_issuer, &state.step_up_acr_values);

    let raw_env: RawJsonRpcEnvelope = match serde_json::from_slice(&body_bytes) {
        Ok(env) => env,
        Err(e) => {
            let err_resp = JsonRpcResponse {
                jsonrpc: JSONRPC_VERSION.to_string(),
                id: None,
                result: None,
                error: Some(JsonRpcError {
                    code: RPC_PARSE_ERROR,
                    message: format!("Parse error: {e}"),
                    data: None,
                }),
            };
            let resp_headers = with_session_header(HeaderMap::new(), &session_id);
            return (StatusCode::OK, resp_headers, Json(err_resp)).into_response();
        }
    };

    if raw_env.jsonrpc != JSONRPC_VERSION {
        let err_resp = JsonRpcResponse {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: raw_env.id,
            result: None,
            error: Some(JsonRpcError {
                code: RPC_INVALID_REQUEST,
                message: format!(
                    "Invalid JSON-RPC version '{}': expected '{}'",
                    raw_env.jsonrpc, JSONRPC_VERSION
                ),
                data: None,
            }),
        };
        let resp_headers = with_session_header(HeaderMap::new(), &session_id);
        return (StatusCode::OK, resp_headers, Json(err_resp)).into_response();
    }

    // Streamable HTTP notification handling (e.g. notifications/initialized for rmcp 3.5)
    let is_notification = raw_env.id.is_none()
        || raw_env.id == Some(Value::Null) && raw_env.method.starts_with("notifications/");
    if raw_env.method.starts_with("notifications/") && (raw_env.id.is_none() || is_notification) {
        let resp_headers = with_session_header(HeaderMap::new(), &session_id);
        return (StatusCode::ACCEPTED, resp_headers).into_response();
    }

    // Streamable HTTP handshake & keepalive methods for rmcp 3.5 compatibility
    match raw_env.method.as_str() {
        "initialize" => {
            let requested_version = raw_env
                .params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .filter(|v| matches!(*v, "2024-11-05" | "2025-03-26" | "2025-06-18"))
                .unwrap_or("2025-03-26");

            let rpc_res = JsonRpcResponse {
                jsonrpc: JSONRPC_VERSION.to_string(),
                id: raw_env.id,
                result: Some(json!({
                    "protocolVersion": requested_version,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "factory-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                })),
                error: None,
            };
            let resp_headers = with_session_header(HeaderMap::new(), &session_id);
            return (StatusCode::OK, resp_headers, Json(rpc_res)).into_response();
        }
        "ping" => {
            let rpc_res = JsonRpcResponse {
                jsonrpc: JSONRPC_VERSION.to_string(),
                id: raw_env.id,
                result: Some(json!({})),
                error: None,
            };
            let resp_headers = with_session_header(HeaderMap::new(), &session_id);
            return (StatusCode::OK, resp_headers, Json(rpc_res)).into_response();
        }
        _ => {}
    }

    let mut rpc_req = JsonRpcRequest {
        jsonrpc: raw_env.jsonrpc,
        id: raw_env.id,
        method: raw_env.method,
        params: raw_env.params,
    };

    // Normalize tools/call arguments and enforce caller-to-requester identity binding on execution_token retry
    let mut call_tool_name: Option<String> = None;
    let mut original_call_args: Option<Value> = None;
    let mut exec_token_opt: Option<String> = None;

    if rpc_req.method == "tools/call"
        && let Some(Value::Object(ref mut params_map)) = rpc_req.params
    {
        call_tool_name = params_map
            .get("name")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        // Normalize omitted or null arguments to `{}` so header token injection always works
        match params_map.get("arguments") {
            None | Some(Value::Null) => {
                params_map.insert("arguments".to_string(), json!({}));
            }
            _ => {}
        }

        if let Some(token_val) = headers
            .get(APPROVAL_TOKEN_HEADER)
            .and_then(|h| h.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Some(Value::Object(args_map)) = params_map.get_mut("arguments")
            && !args_map.contains_key(APPROVAL_TOKEN_ARG_KEY)
        {
            args_map.insert(
                APPROVAL_TOKEN_ARG_KEY.to_string(),
                Value::String(token_val.to_string()),
            );
        }

        // Capture original arguments snapshot (for step-up context storage if no token was supplied)
        if let Some(args_val) = params_map.get("arguments") {
            original_call_args = Some(args_val.clone());
        }

        // If an execution token is present, verify caller identity, tool, and session BEFORE execution
        exec_token_opt = params_map
            .get("arguments")
            .and_then(|a| a.get(APPROVAL_TOKEN_ARG_KEY))
            .and_then(Value::as_str)
            .map(ToString::to_string);

        if let Some(ref exec_token) = exec_token_opt {
            match state.exec_bindings.get(&exec_binding_key(exec_token)).await {
                Ok(Some(binding)) => {
                    if binding.requester_provider_id != caller_identity.provider_id
                        || binding.requester_external_id != caller_identity.external_id
                    {
                        tracing::warn!(
                            requester = %binding.requester_external_id,
                            caller = %caller_identity.external_id,
                            "rejected execution_token retry from different caller identity"
                        );
                        let mut resp_headers = with_session_header(HeaderMap::new(), &session_id);
                        let www_auth = www_authenticate_unauthorized(&state.metadata_url.0);
                        if let Ok(val) = HeaderValue::from_str(&www_auth) {
                            resp_headers.insert(header::WWW_AUTHENTICATE, val);
                        }
                        let rpc_res = JsonRpcResponse {
                            jsonrpc: JSONRPC_VERSION.to_string(),
                            id: rpc_req.id,
                            result: None,
                            error: Some(JsonRpcError {
                                code: RPC_UNAUTHORIZED,
                                message:
                                    "Unauthorized: caller identity does not match approval requester"
                                        .to_string(),
                                data: None,
                            }),
                        };
                        return (StatusCode::FORBIDDEN, resp_headers, Json(rpc_res))
                            .into_response();
                    }
                    if Some(binding.tool_name.as_str()) != call_tool_name.as_deref()
                        || binding.session_id != session_id
                    {
                        tracing::warn!(
                            binding_tool = %binding.tool_name,
                            call_tool = ?call_tool_name,
                            binding_session = %binding.session_id,
                            session_id = %session_id,
                            "rejected execution_token retry for mismatched tool_name or session_id"
                        );
                        let resp_headers = with_session_header(HeaderMap::new(), &session_id);
                        let rpc_res = JsonRpcResponse {
                            jsonrpc: JSONRPC_VERSION.to_string(),
                            id: rpc_req.id,
                            result: None,
                            error: Some(JsonRpcError {
                                code: RPC_PARAMETER_MISMATCH,
                                message: "Execution token is not bound to this tool or session"
                                    .to_string(),
                                data: None,
                            }),
                        };
                        return (StatusCode::FORBIDDEN, resp_headers, Json(rpc_res))
                            .into_response();
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::error!(error = %e, "failed to look up ExecutionIdentityBinding");
                    return json_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "Failed to verify execution identity binding",
                    );
                }
            }
        }
    }

    let rpc_res = state
        .mcp_router
        .handle_json_rpc(rpc_req, Some(caller_identity.clone()), session_id.clone())
        .await;

    // Delete exec_bindings ONLY after handle_json_rpc completes AND only if McpRouter succeeded
    // or consumed the execution_token (-32003 parameter/session mismatch or -32004 replay/expired).
    // Never delete on -32002 insufficient scope or -32601/-32602.
    if let Some(ref exec_token) = exec_token_opt {
        let should_delete_binding = match rpc_res.error.as_ref() {
            None => true,
            Some(err) => {
                err.code == RPC_PARAMETER_MISMATCH || err.code == RPC_TOKEN_REPLAY_OR_EXPIRED
            }
        };
        if should_delete_binding {
            let _ = state
                .exec_bindings
                .delete(&exec_binding_key(exec_token))
                .await;
        }
    }

    // On -32001 (StepUpRequired), record ApprovalContextRecord binding requester identity + original args
    if let Some(ref err) = rpc_res.error
        && err.code == RPC_STEP_UP_REQUIRED
        && let (Some(data), Some(tool_name), Some(orig_args)) = (
            &err.data,
            call_tool_name.as_ref(),
            original_call_args.as_ref(),
        )
        && let Ok(elicitation) = serde_json::from_value::<StepUpElicitation>(data.clone())
    {
        let record = ApprovalContextRecord {
            approval_id: elicitation.approval_id.clone(),
            session_id: session_id.clone(),
            tool_name: tool_name.clone(),
            original_arguments: orig_args.clone(),
            challenge_digest: elicitation.challenge_digest.clone(),
            expires_at: elicitation.expires_at,
            requester_provider_id: caller_identity.provider_id.clone(),
            requester_external_id: caller_identity.external_id.clone(),
        };
        let ttl = Duration::from_secs(state.approval_ttl_secs.saturating_add(60));
        if let Err(e) = state
            .approval_contexts
            .set(&ctx_key(&elicitation.approval_id), record, ttl)
            .await
        {
            tracing::error!(error = %e, "failed to store ApprovalContextRecord");
        }
    }

    let mut resp_headers = with_session_header(HeaderMap::new(), &session_id);
    if let Some(ref err) = rpc_res.error
        && err.code == RPC_UNAUTHORIZED
    {
        if err.message.to_lowercase().contains("insufficient scope") {
            let required_scopes = call_tool_name
                .as_deref()
                .and_then(|name| state.mcp_router.tools().get(name))
                .map(|tool| match &tool.security_tier {
                    McpSecurityTier::Scoped { required_scopes }
                    | McpSecurityTier::HumanApproved {
                        required_scopes, ..
                    } => required_scopes.clone(),
                    McpSecurityTier::Public => Vec::new(),
                })
                .unwrap_or_default();
            let www_auth =
                www_authenticate_insufficient_scope(&state.metadata_url.0, &required_scopes);
            if let Ok(val) = HeaderValue::from_str(&www_auth) {
                resp_headers.insert(header::WWW_AUTHENTICATE, val);
            }
        } else {
            let www_auth = www_authenticate_unauthorized(&state.metadata_url.0);
            if let Ok(val) = HeaderValue::from_str(&www_auth) {
                resp_headers.insert(header::WWW_AUTHENTICATE, val);
            }
        }
    }

    (StatusCode::OK, resp_headers, Json(rpc_res)).into_response()
}

async fn approve_query_endpoint(
    State(state): State<AppState>,
    AuthenticatedCaller(claims): AuthenticatedCaller,
    headers: HeaderMap,
    Query(params): Query<QueryApproveParams>,
) -> Response {
    let Some(approval_id) = params
        .id
        .or(params.approval_id)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing 'id' or 'approval_id' query parameter",
        );
    };

    if !state.authz_policy.is_authorized_approver(&claims) {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "Caller lacks required approver scope or role",
        );
    }

    let ctx = match state.approval_contexts.get(&ctx_key(&approval_id)).await {
        Ok(Some(ctx)) => ctx,
        Ok(None) => {
            return json_error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Pending approval challenge not found or expired",
            );
        }
        Err(e) => {
            return json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                e.to_string(),
            );
        }
    };

    let caller_identity =
        claims_to_identity(&claims, &state.default_issuer, &state.step_up_acr_values);
    if state.authz_policy.require_same_requester_identity
        && (caller_identity.provider_id != ctx.requester_provider_id
            || caller_identity.external_id != ctx.requester_external_id)
    {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "identity_mismatch",
            "Authenticated caller does not match the original requester identity",
        );
    }

    if let Some(ref presented_sid) = extract_optional_session_id(&headers)
        && presented_sid != &ctx.session_id
    {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "session_mismatch",
            "Session header does not match pending approval challenge session",
        );
    }

    let challenge = match state.mcp_router.query_pending_approval(&approval_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return json_error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Pending approval challenge not found or expired",
            );
        }
        Err(e) => {
            return json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                e.to_string(),
            );
        }
    };

    let Ok(jcs_bytes) = canonicalize_arguments(&ctx.original_arguments) else {
        return json_error_response(
            StatusCode::CONFLICT,
            "digest_mismatch",
            "Stored original arguments could not be canonicalized",
        );
    };
    let recomputed = compute_challenge_digest(
        &ctx.session_id,
        &ctx.tool_name,
        &jcs_bytes,
        challenge.expires_at,
    );
    if recomputed != challenge.challenge_digest {
        return json_error_response(
            StatusCode::CONFLICT,
            "digest_mismatch",
            "Challenge digest mismatch against stored request arguments",
        );
    }

    (
        StatusCode::OK,
        Json(json!({
            "approval_id": challenge.approval_id,
            "session_id": challenge.session_id,
            "tool_name": challenge.tool_name,
            "challenge_digest": challenge.challenge_digest,
            "expires_at": challenge.expires_at,
            "reproof_max_age_secs": challenge.reproof_max_age_secs,
            "reproof_require_step_up": challenge.reproof_require_step_up,
            "created_at": challenge.created_at,
            "original_arguments": ctx.original_arguments,
            "requester": {
                "provider_id": ctx.requester_provider_id,
                "external_id": ctx.requester_external_id,
            }
        })),
    )
        .into_response()
}

async fn approve_submit_endpoint(
    State(state): State<AppState>,
    AuthenticatedCaller(claims): AuthenticatedCaller,
    headers: HeaderMap,
    Json(payload): Json<ApprovalSubmissionPayload>,
) -> Response {
    let Some(approval_id) = payload
        .approval_id
        .or(payload.id)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing 'approval_id' or 'id' in submission body",
        );
    };

    if !state.authz_policy.is_authorized_approver(&claims) {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "Approver lacks required approver scope or role",
        );
    }

    let ctx = match state.approval_contexts.get(&ctx_key(&approval_id)).await {
        Ok(Some(ctx)) => ctx,
        Ok(None) => {
            return json_error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Pending approval challenge not found or expired",
            );
        }
        Err(e) => {
            return json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                e.to_string(),
            );
        }
    };

    if let Some(ref presented_sid) = extract_optional_session_id(&headers)
        && presented_sid != &ctx.session_id
    {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "session_mismatch",
            "Session header does not match pending approval challenge session",
        );
    }

    let approver_identity =
        claims_to_identity(&claims, &state.default_issuer, &state.step_up_acr_values);
    if state.authz_policy.require_same_requester_identity
        && (approver_identity.provider_id != ctx.requester_provider_id
            || approver_identity.external_id != ctx.requester_external_id)
    {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "identity_mismatch",
            "Approver identity does not match the original requester identity",
        );
    }

    let challenge = match state.mcp_router.query_pending_approval(&approval_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return json_error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Pending approval challenge not found or expired",
            );
        }
        Err(e) => {
            return json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                e.to_string(),
            );
        }
    };

    let Ok(jcs_bytes) = canonicalize_arguments(&ctx.original_arguments) else {
        return json_error_response(
            StatusCode::CONFLICT,
            "digest_mismatch",
            "Stored original arguments could not be canonicalized",
        );
    };
    let recomputed = compute_challenge_digest(
        &ctx.session_id,
        &ctx.tool_name,
        &jcs_bytes,
        challenge.expires_at,
    );
    if recomputed != challenge.challenge_digest {
        return json_error_response(
            StatusCode::CONFLICT,
            "digest_mismatch",
            "Challenge digest mismatch against stored request arguments",
        );
    }

    match state
        .mcp_router
        .approve_challenge(&approval_id, &approver_identity)
        .await
    {
        Ok(result) => {
            let binding = ExecutionIdentityBinding {
                session_id: ctx.session_id.clone(),
                tool_name: ctx.tool_name.clone(),
                requester_provider_id: ctx.requester_provider_id.clone(),
                requester_external_id: ctx.requester_external_id.clone(),
            };
            let ttl_secs =
                ((ctx.expires_at - Utc::now().timestamp()).max(1) as u64).saturating_add(60);
            if let Err(e) = state
                .exec_bindings
                .set(
                    &exec_binding_key(&result.execution_token),
                    binding,
                    Duration::from_secs(ttl_secs),
                )
                .await
            {
                tracing::error!(error = %e, "failed to store ExecutionIdentityBinding");
                return json_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Failed to record execution identity binding",
                );
            }

            let _ = state.approval_contexts.delete(&ctx_key(&approval_id)).await;
            (StatusCode::OK, Json(result)).into_response()
        }
        Err(McpError::Reproof(err)) => {
            json_error_response(StatusCode::UNAUTHORIZED, "reproof_failed", err.to_string())
        }
        Err(McpError::Unauthorized(msg)) => {
            json_error_response(StatusCode::NOT_FOUND, "not_found", msg)
        }
        Err(e) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            e.to_string(),
        ),
    }
}
