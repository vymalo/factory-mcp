use std::sync::atomic::Ordering;
use std::time::Duration;

use factory_mcp::adapters::{ToolPorts, build_http_client};
use factory_mcp::auth::build_guard_from_oidc;
use factory_mcp::config::{AppConfig, LogFormat};
use factory_mcp::install_rustls_ring_provider;
use factory_mcp::mcp_server::{build_app_router, build_app_state};

fn init_tracing(format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,authkestra_mcp=info,authkestra_resource=info".into());
    match format {
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .init();
        }
        LogFormat::Pretty => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
    }
}

async fn shutdown_signal(shutting_down: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }

    tracing::info!("shutdown signal received; marking /healthz and /readyz unavailable");
    shutting_down.store(true, Ordering::Release);
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Must install pure-Rust ring crypto provider before constructing any reqwest::Client or ValidationConfig.
    install_rustls_ring_provider();

    let config = AppConfig::from_env()?;
    init_tracing(config.log_format);

    let jwks_client = build_http_client(Duration::from_secs(10))?;
    let (guard, jwks_readiness, default_issuer) = build_guard_from_oidc(&config.oidc, jwks_client)?;

    // Warm JWKS readiness probe in the background so /readyz flips to 200 promptly once IdP is up.
    let warmup_readiness = jwks_readiness.clone();
    tokio::spawn(async move {
        if let Err(err) = warmup_readiness.check_ready().await {
            tracing::warn!(error = %err, "initial JWKS warmup probe failed; /readyz will retry");
        } else {
            tracing::info!("initial JWKS readiness check succeeded");
        }
    });

    let ports = ToolPorts::from_config(&config.adapters)?;
    let state = build_app_state(&config, guard, jwks_readiness, default_issuer, &ports);
    let shutdown_flag = state.shutting_down.clone();
    let app = build_app_router(state);

    let listener = tokio::net::TcpListener::bind(config.listen_addr).await?;
    tracing::info!(addr = %config.listen_addr, "factory-mcp listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(shutdown_flag))
        .await?;

    Ok(())
}
