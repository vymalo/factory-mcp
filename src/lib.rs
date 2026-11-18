pub mod adapters;
pub mod auth;
pub mod config;
pub mod mcp_server;
pub mod ports;
pub mod tools;

use std::sync::Once;

static RUSTLS_INIT: Once = Once::new();

pub fn install_rustls_ring_provider() {
    RUSTLS_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
