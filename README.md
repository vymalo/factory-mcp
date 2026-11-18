# factory-mcp

Unified Model Context Protocol (MCP) server for **App Factory**, built with [`authkestra-mcp` `0.15.3`](https://crates.io/crates/authkestra-mcp) and `axum` `0.8` using pure-Rust TLS (`rustls-no-provider` + `ring`, zero `aws-lc-rs` / `openssl-sys`, zero Kubernetes/Helm/CNPG dependencies).

## Endpoints

| Method & Path | Auth | Description |
|---|---|---|
| `GET /healthz` | Unauthenticated | Process liveness probe (`200 ok`, `503 shutting_down` during graceful shutdown). |
| `GET /readyz` | Unauthenticated | Readiness probe verifying OIDC JWKS validator readiness (`200 ready` / `503 not_ready`). |
| `GET /.well-known/oauth-protected-resource` | Unauthenticated | RFC 9728 OAuth 2.0 Protected Resource Metadata document. |
| `POST /mcp` | Bearer JWT | Streamable HTTP JSON-RPC 2.0 MCP endpoint (`rmcp 3.5` compatible: `initialize`, `notifications/*` -> `202`, `ping`, `tools/list`, `tools/call`). |
| `GET /mcp/approve?id=...` | Bearer JWT | Inspects a pending `HumanApproved` step-up challenge, returning `original_arguments` and `requester` after verifying approver authorization and requester identity binding. |
| `POST /mcp/approve` | Bearer JWT | Approves a pending step-up challenge after enforcing approver scope/role authorization, requester identity binding, `x-session-id` binding, JCS digest verification, and `ReproofRequirement` freshness + MFA check (`401 reproof_failed` on failure). |

## Tool Inventory & Security Tiers

### Scoped Tools (`McpSecurityTier::Scoped`)

| Tool | Required Scope | Description |
|---|---|---|
| `blueprint_instantiate` | `factory:blueprint` | Clones and instantiates `app-factory-blueprint` into a target repository/directory, substituting app slug, Android package name, and iOS bundle ID, and optionally creating/pushing the GitHub repo. |
| `container_readyz_status` | `factory:read` | Probes a container service's `/readyz` HTTP endpoint and reports status, latency, and body. |
| `compose_service_status` | `factory:read` | Inspects Docker Compose service states and health via `docker compose ps --format json`. |
| `github_actions_status` | `factory:read` | Queries GitHub Actions workflow runs for an `owner/repo`. |
| `play_track_status` | `factory:read` | Queries Google Play track release status via Android Publisher API v3. |
| `testflight_build_status` | `factory:read` | Queries Apple TestFlight builds via App Store Connect API v1. |

### Human-Approved Mutating Tools (`McpSecurityTier::HumanApproved`)

| Tool | Required Scope | Description |
|---|---|---|
| `deploy_container_rollout` | `factory:deploy` | Triggers a container rollout via authenticated deploy webhook or `docker compose pull && up -d --wait`, with optional post-rollout `/readyz` verification. |
| `release_play_internal` | `factory:release:play` | Submits/promotes a Google Play track release (`rollout_fraction` encoded as a decimal string for RFC 8785 JCS fidelity). |
| `release_testflight` | `factory:release:testflight` | Distributes an App Store Connect build to a TestFlight beta group or submits for beta review. |

## `/mcp/approve` Security & HumanApproved Workflow

`factory-mcp` keeps `allow_unverified_identity_header(false)` at all times and enforces strict identity and parameter binding around `McpRouter`:

1. **Initial Call (`POST /mcp` `tools/call`)**: Caller presents a valid Bearer JWT with the tool's required scope and an `x-session-id` (or `mcp-session-id`) header. Missing/`null` `arguments` are normalized to `{}`. `McpRouter` canonicalizes arguments with RFC 8785 JCS, computes the SHA-256 `challenge_digest`, persists a `PendingApprovalChallenge`, and returns JSON-RPC `-32001` (`StepUpElicitation` with `approval_id`, `challenge_digest`, `verification_url`). `factory-mcp` records an `ApprovalContextRecord` binding `(requester_provider_id, requester_external_id, session_id, original_arguments, challenge_digest)`.
2. **Challenge Inspection (`GET /mcp/approve?id=<approval_id>`)**: Requires Bearer JWT, approver authorization (`factory:approve` scope or configured approver role), requester identity match, optional `x-session-id` match, and JCS `challenge_digest` verification. Returns challenge metadata plus `original_arguments` and `requester`.
3. **Human Step-Up Approval (`POST /mcp/approve`)**: Enforces:
   - Bearer JWT authentication (`401` with RFC 9728 `WWW-Authenticate` if missing/invalid)
   - Approver scope/role authorization (`403` if lacking `MCP_APPROVER_SCOPES` and `MCP_APPROVER_ROLES`)
   - Caller-to-requester identity binding (`403` on mismatch)
   - `x-session-id` / `mcp-session-id` binding when header is supplied (`403` on mismatch)
   - JCS `challenge_digest` integrity check (`409` on mismatch)
   - `ReproofRequirement` freshness (`auth_time` within `MCP_REPROOF_MAX_AGE_SECS`) and MFA (`acr` / `amr`) check (`401 reproof_failed` on failure)
   - Atomic single-use challenge consumption via `McpRouter::approve_challenge`, returning `{ "status": "approved", "execution_token": "..." }` and binding `execution_token` to the requester's identity.
4. **Approved Retry (`POST /mcp` `tools/call`)**: Caller presents the same Bearer JWT, same `x-session-id`, identical arguments (any JSON key order), and `execution_token` via `x-authkestra-approval-token` header or `_authkestra_approval_token` argument. `factory-mcp` rejects mismatched caller identities (`403` / `-32002`) before `McpRouter` atomically consumes the `execution_token` and verifies `(session_id, tool_name, challenge_digest)` (`-32003` on parameter/session mismatch, `-32004` on replay/expiry).

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `LISTEN_ADDR` | `0.0.0.0:8091` | Socket bind address (falls back to `0.0.0.0:$PORT` if unset). |
| `PORT` | `8091` | Port used when `LISTEN_ADDR` is not set. |
| `LOG_FORMAT` | `json` | `json` or `pretty`. |
| `OIDC_ISSUER` | *(optional)* | Expected JWT `iss` claim and authorization server URL in RFC 9728 metadata. |
| `OIDC_JWKS_URL` | *(required unless `OIDC_STATIC_JWKS_JSON`)* | Remote JWKS endpoint URL. |
| `OIDC_STATIC_JWKS_JSON` | *(optional)* | Inline static JWKS JSON for testing/offline deployments. |
| `OIDC_AUDIENCE` | *(optional)* | Comma-separated expected `aud` claim values. |
| `OIDC_REQUIRE_KID` | `true` | Require `kid` header in JWTs. |
| `OIDC_JWKS_REFRESH_SECS` | `300` | JWKS cache TTL in seconds. |
| `OIDC_LEEWAY_SECS` | `60` | JWT `exp`/`nbf` clock-skew leeway in seconds. |
| `MCP_RESOURCE_URI` | `http://localhost:8091/mcp` | Protected resource URI advertised in RFC 9728 metadata. |
| `MCP_APPROVAL_BASE_URL` | `""` | Base URL prefix for `verification_url` in `StepUpElicitation`. |
| `MCP_APPROVER_SCOPES` | `factory:approve` | Comma-separated scopes required for `/mcp/approve`. |
| `MCP_APPROVER_ROLES` | `factory:approver,approver,admin` | Comma-separated `roles`/`groups` accepted for `/mcp/approve`. |
| `MCP_REQUIRE_SAME_REQUESTER_IDENTITY` | `true` | Require `/mcp/approve` caller identity to match original requester identity. |
| `MCP_APPROVAL_TTL_SECS` | `300` | Pending approval challenge and execution token TTL in seconds. |
| `MCP_REPROOF_MAX_AGE_SECS` | `300` | Maximum `auth_time` age in seconds for `ReproofRequirement`. |
| `MCP_REQUIRE_STEP_UP` | `true` | Require `acr`/`amr` MFA satisfaction on `/mcp/approve`. |
| `MCP_STEP_UP_ACR_VALUES` | `urn:authkestra:acr:mfa,urn:mfa,mfa` | Comma-separated `acr` values satisfying `step_up_satisfied`. |
| `GITHUB_API_URL` | `https://api.github.com` | GitHub REST API base URL. |
| `GITHUB_TOKEN` | *(optional)* | GitHub token for repo creation/push and private workflow status. |
| `BLUEPRINT_SOURCE_URL` | `https://github.com/marcjazz/app-factory-blueprint.git` | Git URL of the App Factory blueprint repository. |
| `BLUEPRINT_WORK_DIR` | `/tmp/factory-mcp-workspaces` | Scratch directory for blueprint instantiation. |
| `DOCKER_BIN` | `docker` | Docker CLI binary path for Compose inspection/rollouts. |
| `COMPOSE_WORK_DIR` | *(optional)* | Working directory for `docker compose` commands. |
| `DEPLOY_WEBHOOK_URL` | *(optional)* | Authenticated HTTP deploy webhook URL (if unset, falls back to `docker compose pull && up -d --wait`). |
| `DEPLOY_WEBHOOK_TOKEN` | *(optional)* | Bearer token for `DEPLOY_WEBHOOK_URL`. |
| `GOOGLE_PLAY_API_URL` | `https://androidpublisher.googleapis.com` | Android Publisher API base URL. |
| `GOOGLE_PLAY_ACCESS_TOKEN` | *(optional)* | Pre-minted Google Play OAuth2 access token. |
| `GOOGLE_PLAY_SERVICE_ACCOUNT_JSON` | *(optional)* | Google Play service account JSON for RS256 OAuth2 JWT exchange. |
| `ASC_API_URL` | `https://api.appstoreconnect.apple.com` | App Store Connect API base URL. |
| `ASC_BEARER_TOKEN` | *(optional)* | Pre-minted App Store Connect bearer token. |
| `ASC_ISSUER_ID`, `ASC_KEY_ID`, `ASC_PRIVATE_KEY_PEM` | *(optional)* | App Store Connect `.p8` ES256 key credentials. |
| `ADAPTER_HTTP_TIMEOUT_MS` | `15000` | HTTP client timeout for downstream adapters. |

## Verification & Container Build

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo tree -i aws-lc-rs -e features
cargo deny check
docker build -t factory-mcp:m4-check -f Dockerfile .
```
