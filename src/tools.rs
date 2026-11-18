use authkestra::core::auth::ReproofRequirement;
use authkestra::mcp::{McpError, McpSecurityTier, ToolCallResult, ToolContext, ToolDefinition};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::adapters::ToolPorts;
use crate::config::McpSecurityConfig;
use crate::ports::{
    DeployRolloutInput, ReleasePlayInternalInput, ReleaseTestFlightInput, ToolPortError,
};

pub const ALL_FACTORY_SCOPES: &[&str] = &[
    "factory:read",
    "factory:blueprint",
    "factory:deploy",
    "factory:release:play",
    "factory:release:testflight",
    "factory:approve",
];

fn parse_args<T: DeserializeOwned>(args: Value) -> Result<T, McpError> {
    serde_json::from_value(args).map_err(|e| McpError::InvalidArguments(e.to_string()))
}

fn map_port_error(err: ToolPortError) -> McpError {
    match err {
        ToolPortError::InvalidInput(msg) => McpError::InvalidArguments(msg),
        ToolPortError::Execution(msg) => McpError::Execution(msg),
    }
}

fn json_result<T: Serialize>(value: &T) -> Result<ToolCallResult, McpError> {
    let serialized = serde_json::to_string(value).map_err(|e| McpError::Internal(e.to_string()))?;
    Ok(ToolCallResult::text(serialized))
}

fn approver_display(ctx: &ToolContext) -> String {
    ctx.approver_identity
        .as_ref()
        .map(|id| format!("{}:{}", id.provider_id, id.external_id))
        .unwrap_or_else(|| "unrecorded".to_string())
}

pub fn build_factory_tools(ports: &ToolPorts, security: &McpSecurityConfig) -> Vec<ToolDefinition> {
    let reproof = ReproofRequirement::new(security.reproof_max_age_secs)
        .require_step_up(security.require_step_up);

    // 1. blueprint_instantiate (Scoped)
    let blueprint_port = ports.blueprint.clone();
    let blueprint_instantiate = ToolDefinition::new(
        "blueprint_instantiate",
        json!({
            "type": "object",
            "properties": {
                "target_repo": { "type": "string", "description": "Target GitHub repository in owner/repo format" },
                "app_name": { "type": "string", "description": "Lowercase app slug (e.g. my-app)" },
                "android_package_name": { "type": "string", "description": "Android applicationId in reverse-DNS format" },
                "ios_bundle_id": { "type": "string", "description": "iOS CFBundleIdentifier in reverse-DNS format" },
                "template_ref": { "type": "string", "description": "Optional git branch or tag of app-factory-blueprint" },
                "create_repo": { "type": "boolean", "description": "Whether to create and push to the remote GitHub repository" },
                "visibility": { "type": "string", "enum": ["private", "public"] },
                "target_dir": { "type": "string", "description": "Optional local target directory path" }
            },
            "required": ["target_repo", "app_name", "android_package_name", "ios_bundle_id"],
            "additionalProperties": false
        }),
        McpSecurityTier::scoped(["factory:blueprint"]),
        move |args, _ctx| {
            let port = blueprint_port.clone();
            async move {
                let input = parse_args(args)?;
                let output = port.instantiate(input).await.map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description(
        "Instantiates app-factory-blueprint into a target repository with configured app identifiers.",
    );

    // 2. container_readyz_status (Scoped)
    let health_port = ports.health.clone();
    let container_readyz_status = ToolDefinition::new(
        "container_readyz_status",
        json!({
            "type": "object",
            "properties": {
                "base_url": { "type": "string", "description": "Base HTTP(S) URL of the container service" },
                "readyz_path": { "type": "string", "description": "Readiness probe path (default /readyz)" },
                "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 30000 }
            },
            "required": ["base_url"],
            "additionalProperties": false
        }),
        McpSecurityTier::scoped(["factory:read"]),
        move |args, _ctx| {
            let port = health_port.clone();
            async move {
                let input = parse_args(args)?;
                let output = port.check_readyz(input).await.map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description("Probes a container service's /readyz HTTP endpoint.");

    // 3. compose_service_status (Scoped)
    let compose_port = ports.compose.clone();
    let compose_service_status = ToolDefinition::new(
        "compose_service_status",
        json!({
            "type": "object",
            "properties": {
                "project_name": { "type": "string" },
                "compose_file": { "type": "string" },
                "service": { "type": "string" }
            },
            "additionalProperties": false
        }),
        McpSecurityTier::scoped(["factory:read"]),
        move |args, _ctx| {
            let port = compose_port.clone();
            async move {
                let input = parse_args(args)?;
                let output = port.inspect_services(input).await.map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description("Inspects Docker Compose container service states and health.");

    // 4. github_actions_status (Scoped)
    let gh_port = ports.github_actions.clone();
    let github_actions_status = ToolDefinition::new(
        "github_actions_status",
        json!({
            "type": "object",
            "properties": {
                "owner": { "type": "string" },
                "repo": { "type": "string" },
                "branch": { "type": "string" },
                "workflow": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
            },
            "required": ["owner", "repo"],
            "additionalProperties": false
        }),
        McpSecurityTier::scoped(["factory:read"]),
        move |args, _ctx| {
            let port = gh_port.clone();
            async move {
                let input = parse_args(args)?;
                let output = port
                    .list_workflow_runs(input)
                    .await
                    .map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description("Queries GitHub Actions workflow runs for an owner/repo.");

    // 5. play_track_status (Scoped)
    let play_read_port = ports.play_store.clone();
    let play_track_status = ToolDefinition::new(
        "play_track_status",
        json!({
            "type": "object",
            "properties": {
                "package_name": { "type": "string" },
                "track": { "type": "string" }
            },
            "required": ["package_name"],
            "additionalProperties": false
        }),
        McpSecurityTier::scoped(["factory:read"]),
        move |args, _ctx| {
            let port = play_read_port.clone();
            async move {
                let input = parse_args(args)?;
                let output = port.get_track_status(input).await.map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description("Queries Google Play track release status for an Android package.");

    // 6. testflight_build_status (Scoped)
    let asc_read_port = ports.app_store_connect.clone();
    let testflight_build_status = ToolDefinition::new(
        "testflight_build_status",
        json!({
            "type": "object",
            "properties": {
                "bundle_id": { "type": "string" },
                "version": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
            },
            "required": ["bundle_id"],
            "additionalProperties": false
        }),
        McpSecurityTier::scoped(["factory:read"]),
        move |args, _ctx| {
            let port = asc_read_port.clone();
            async move {
                let input = parse_args(args)?;
                let output = port
                    .get_testflight_builds(input)
                    .await
                    .map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description("Queries Apple TestFlight build processing status via App Store Connect.");

    // 7. deploy_container_rollout (HumanApproved)
    let rollout_port = ports.container_rollout.clone();
    let deploy_container_rollout = ToolDefinition::new(
        "deploy_container_rollout",
        json!({
            "type": "object",
            "properties": {
                "service": { "type": "string" },
                "image_tag": { "type": "string" },
                "compose_project": { "type": "string" },
                "compose_file": { "type": "string" },
                "environment": { "type": "string" },
                "verify_readyz_url": { "type": "string" }
            },
            "required": ["service", "image_tag", "environment"],
            "additionalProperties": false
        }),
        McpSecurityTier::human_approved(
            ["factory:deploy"],
            reproof.clone(),
            security.approval_ttl_secs,
        ),
        move |args, ctx: ToolContext| {
            let port = rollout_port.clone();
            async move {
                let input: DeployRolloutInput = parse_args(args)?;
                let approver = approver_display(&ctx);
                let output = port
                    .trigger_rollout(input, &approver)
                    .await
                    .map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description(
        "Triggers a container rollout via Compose or deploy webhook. Requires HumanApproved step-up.",
    );

    // 8. release_play_internal (HumanApproved)
    let play_write_port = ports.play_store.clone();
    let release_play_internal = ToolDefinition::new(
        "release_play_internal",
        json!({
            "type": "object",
            "properties": {
                "package_name": { "type": "string" },
                "track": { "type": "string" },
                "version_code": { "type": "integer", "minimum": 1 },
                "release_status": { "type": "string" },
                "rollout_fraction": {
                    "type": "string",
                    "description": "Fractional rollout encoded as decimal string (e.g. '0.2') for JCS fidelity"
                },
                "release_name": { "type": "string" },
                "aab_artifact_ref": { "type": "string" }
            },
            "required": ["package_name", "track", "version_code", "release_status"],
            "additionalProperties": false
        }),
        McpSecurityTier::human_approved(
            ["factory:release:play"],
            reproof.clone(),
            security.approval_ttl_secs,
        ),
        move |args, ctx: ToolContext| {
            let port = play_write_port.clone();
            async move {
                let input: ReleasePlayInternalInput = parse_args(args)?;
                let approver = approver_display(&ctx);
                let output = port
                    .release_internal(input, &approver)
                    .await
                    .map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description(
        "Submits/promotes a Google Play track release. Requires HumanApproved step-up.",
    );

    // 9. release_testflight (HumanApproved)
    let asc_write_port = ports.app_store_connect.clone();
    let release_testflight = ToolDefinition::new(
        "release_testflight",
        json!({
            "type": "object",
            "properties": {
                "bundle_id": { "type": "string" },
                "build_id": { "type": "string" },
                "beta_group": { "type": "string" },
                "skip_waiting": { "type": "boolean" }
            },
            "required": ["bundle_id", "build_id"],
            "additionalProperties": false
        }),
        McpSecurityTier::human_approved(
            ["factory:release:testflight"],
            reproof,
            security.approval_ttl_secs,
        ),
        move |args, ctx: ToolContext| {
            let port = asc_write_port.clone();
            async move {
                let input: ReleaseTestFlightInput = parse_args(args)?;
                let approver = approver_display(&ctx);
                let output = port
                    .release_testflight(input, &approver)
                    .await
                    .map_err(map_port_error)?;
                json_result(&output)
            }
        },
    )
    .with_description(
        "Distributes an App Store Connect build to TestFlight. Requires HumanApproved step-up.",
    );

    vec![
        blueprint_instantiate,
        container_readyz_status,
        compose_service_status,
        github_actions_status,
        play_track_status,
        testflight_build_status,
        deploy_container_rollout,
        release_play_internal,
        release_testflight,
    ]
}
