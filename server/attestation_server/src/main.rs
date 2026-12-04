#[cfg(any(
    all(feature = "maa", feature = "raw-report"),
    all(feature = "aws-snp", feature = "azure")
))]
compile_error!("attestation backends are mutually exclusive; enable exactly one of `maa`, `raw-report` or `aws-snp`");

#[cfg(not(any(feature = "maa", feature = "raw-report", feature = "aws-snp")))]
compile_error!("enable one attestation backend: `maa`, `raw-report` or `aws-snp`");

#[cfg(all(feature = "aws-snp", feature = "dev-unbound-attestation"))]
compile_error!("AWS SNP collection requires a client nonce, including in debug images");

extern crate base64 as b64;

#[cfg(feature = "aws-snp")]
mod aws_guest;
#[cfg(feature = "aws-snp")]
mod aws_snp;
mod base64;
mod enclave_key;
mod proxy_routes;
mod session_routes;
mod state;

#[cfg(feature = "azure")]
mod base64_str;
#[cfg(feature = "azure")]
mod base64url;
#[cfg(feature = "azure")]
mod eph_key_tpm;
#[cfg(feature = "azure")]
mod imds_operations;
#[cfg(feature = "azure")]
mod json_base64;
#[cfg(feature = "azure")]
mod json_base64url;
#[cfg(feature = "azure")]
mod maa_jwt;
#[cfg(feature = "azure")]
pub(crate) mod tpm;
#[cfg(feature = "azure")]
pub(crate) mod vtpm;

#[cfg(feature = "azure")]
#[path = "azure.rs"]
mod platform;
#[cfg(feature = "aws-snp")]
#[path = "aws.rs"]
mod platform;

use platform::{generate_attestation, get_attestation};

use akx::{EpochManager, SessionConfig, SessionStore};
use anyhow::anyhow;
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use std::{fs, sync::Arc};

use crate::enclave_key::{get_enclave_key, PlatformAttester};
use crate::proxy_routes::{post_proxy, DappUpstream, ProxyGates};
use crate::session_routes::{post_session, post_session_complete};
use crate::state::AppState;

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPayload {
    pub nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
}

#[derive(Debug)]
enum ServerError {
    BadRequest(String),
    #[cfg(feature = "azure")]
    InternalServerError(String),
    #[cfg(feature = "aws-snp")]
    ServiceUnavailable(String),
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            ServerError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
            #[cfg(feature = "azure")]
            ServerError::InternalServerError(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg),
            #[cfg(feature = "aws-snp")]
            ServerError::ServiceUnavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg),
        };
        let body = format!("Error: {}", msg);

        (status, body).into_response()
    }
}

#[derive(Debug, Deserialize)]
struct AttestationRequest {
    nonce: Option<String>,
    payload: Option<String>,
    // Optional because the TCG event log can make the responses much larger.
    // Should be requested only when the verifier needs to replay boot events into PCR values.
    #[cfg(any(feature = "raw-report", feature = "aws-snp"))]
    binary_bios_measurements: Option<bool>,
}

#[cfg(feature = "dev-unbound-attestation")]
#[cfg(any(feature = "azure", test))]
fn allow_unbound_attestation() -> bool {
    std::env::var("TEMENOS_ALLOW_UNBOUND_ATTESTATION")
        .map(|value| {
            matches!(
                value.trim().to_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

#[cfg(not(feature = "dev-unbound-attestation"))]
#[cfg(any(feature = "azure", test))]
fn allow_unbound_attestation() -> bool {
    false
}

fn normalize_nonce(nonce: Option<String>) -> Option<String> {
    nonce
        .map(|nonce| nonce.trim().to_string())
        .filter(|nonce| !nonce.is_empty())
}

fn normalize_payload(payload: Option<String>) -> Option<String> {
    payload.filter(|payload| !payload.is_empty())
}

fn validate_attestation_inputs(
    nonce: Option<String>,
    payload: Option<String>,
    allow_unbound: bool,
) -> Result<(Option<String>, Option<String>), &'static str> {
    let nonce = normalize_nonce(nonce);
    let payload = normalize_payload(payload);

    match (&nonce, &payload) {
        (Some(_), _) => Ok((nonce, payload)),
        (None, Some(_)) => Err("payload requires a nonce"),
        (None, None) if allow_unbound => Ok((None, None)),
        (None, None) => Err(
            "nonce is required for attestation; unbound evidence is available only in explicitly configured debug images",
        ),
    }
}

#[cfg(feature = "azure")]
fn attestation_inputs(
    nonce: Option<String>,
    payload: Option<String>,
) -> Result<(Option<String>, Option<String>), &'static str> {
    validate_attestation_inputs(nonce, payload, allow_unbound_attestation())
}

#[cfg(test)]
mod attestation_input_tests {
    #[cfg(not(feature = "dev-unbound-attestation"))]
    use super::allow_unbound_attestation;
    use super::validate_attestation_inputs;
    #[cfg(feature = "maa")]
    use crate::platform::maa_client_nonce;

    #[test]
    fn accepts_nonce_bound_inputs() {
        let inputs = validate_attestation_inputs(
            Some("  client-nonce  ".to_string()),
            Some("payload".to_string()),
            false,
        );

        assert_eq!(
            inputs,
            Ok((
                Some("client-nonce".to_string()),
                Some("payload".to_string())
            ))
        );
    }

    #[test]
    fn rejects_unbound_inputs_by_default() {
        let error = validate_attestation_inputs(None, None, false).unwrap_err();

        assert!(error.contains("nonce is required"));
    }

    #[cfg(not(feature = "dev-unbound-attestation"))]
    #[test]
    fn production_binary_has_no_unbound_capability() {
        assert!(!allow_unbound_attestation());
    }

    #[cfg(all(feature = "maa", not(feature = "dev-unbound-attestation")))]
    #[test]
    fn production_maa_nonce_has_no_fallback() {
        assert!(maa_client_nonce(None).is_err());
    }

    #[cfg(all(feature = "maa", feature = "dev-unbound-attestation"))]
    #[test]
    fn debug_unbound_maa_nonce_is_generated_per_request() {
        let first = maa_client_nonce(None).expect("debug nonce should be generated");
        let second = maa_client_nonce(None).expect("debug nonce should be generated");

        assert!(!first.is_empty());
        assert_ne!(first, second);
    }

    #[test]
    fn permits_unbound_inputs_only_when_explicitly_allowed() {
        assert_eq!(
            validate_attestation_inputs(None, None, true),
            Ok((None, None))
        );
    }

    #[test]
    fn rejects_payload_without_nonce_even_when_unbound_is_allowed() {
        assert_eq!(
            validate_attestation_inputs(None, Some("payload".to_string()), true),
            Err("payload requires a nonce")
        );
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    #[cfg(feature = "aws-snp")]
    {
        if std::env::args().nth(1).as_deref() == Some("measure-app-root") {
            anyhow::ensure!(
                std::env::args().len() == 2,
                "measure-app-root takes no caller-selected paths or hashes"
            );
            return aws_guest::measure_app();
        }
        aws_guest::initialize().await?;
    }

    // Epoch key-gen at process start (systemd starts us after network /
    // measured-setup). The persisted counter in AKX_EPOCH_FILE increments once
    // per boot so each reboot is a new epoch; timed rotation is optional via
    // AKX_EPOCH_ROTATE_SECS (Phase 6).
    let epoch = next_boot_epoch();
    // PlatformAttester::attest uses Handle::block_on and must run off the async
    // worker (also used by background refresh/rotate via spawn_blocking).
    let epoch_mgr = Arc::new(
        tokio::task::spawn_blocking(move || EpochManager::new(&PlatformAttester, epoch))
            .await
            .map_err(|e| anyhow!("epoch key attestation join error: {e}"))?
            .map_err(|e| anyhow!("epoch key attestation failed: {e}"))?,
    );
    println!("Minted epoch key (epoch={epoch})");

    spawn_epoch_maintenance(epoch_mgr.clone());

    let upstream = DappUpstream::from_env()?;
    let state = AppState {
        epoch: epoch_mgr,
        sessions: Arc::new(SessionStore::new(SessionConfig::default())),
        upstream,
        proxy_gates: Arc::new(ProxyGates::new()),
        #[cfg(feature = "aws-snp")]
        aws_collector: platform::collector(),
    };

    let app = Router::new()
        .route("/", get(get_attestation))
        .route("/enclave-key", get(get_enclave_key))
        .route("/session", post(post_session))
        .route("/session/complete", post(post_session_complete))
        .route("/proxy", post(post_proxy))
        .with_state(state);

    // Caddy runs in Docker and reaches this listener through the host-gateway
    // address. Guest iptables restricts port 8000 to Docker bridge interfaces;
    // public access is TLS-only through Caddy on port 443.
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8000").await?;
    println!("Starting http server at : 0.0.0.0:8000");
    Ok(axum::serve(listener, app).await?)
}

/// Load the persisted epoch counter, increment it, and write it back. Falls
/// back to `1` (and creates the file) if unset / unreadable. Override the path
/// with `AKX_EPOCH_FILE` (systemd sets `/var/lib/attestation_server/epoch`).
fn next_boot_epoch() -> u64 {
    let path = std::env::var("AKX_EPOCH_FILE")
        .unwrap_or_else(|_| "/var/lib/attestation_server/epoch".to_string());
    let prev = fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let next = prev.saturating_add(1).max(1);
    if let Some(parent) = std::path::Path::new(&path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(&path, format!("{next}\n")) {
        eprintln!("warning: could not persist epoch counter to {path}: {e}");
    }
    next
}

/// Background tasks (Phase 6):
/// - periodically **refresh** the attestation of the current epoch key so
///   clients polling `GET /enclave-key` get fresh evidence without blocking;
/// - optionally **rotate** the epoch key on a longer interval.
fn spawn_epoch_maintenance(epoch: Arc<EpochManager>) {
    let refresh_secs: u64 = std::env::var("AKX_ATTEST_REFRESH_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let rotate_secs: u64 = std::env::var("AKX_EPOCH_ROTATE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    if refresh_secs > 0 {
        let epoch_r = epoch.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(refresh_secs));
            ticker.tick().await; // skip the immediate first tick (just attested at boot)
            loop {
                ticker.tick().await;
                match tokio::task::spawn_blocking({
                    let epoch_r = epoch_r.clone();
                    move || epoch_r.refresh_attestation(&PlatformAttester)
                })
                .await
                {
                    Ok(Ok(())) => {
                        println!("Refreshed epoch attestation (epoch={})", epoch_r.epoch());
                    }
                    Ok(Err(e)) => eprintln!("epoch attestation refresh failed: {e}"),
                    Err(e) => eprintln!("epoch attestation refresh join error: {e}"),
                }
            }
        });
    }

    if rotate_secs > 0 {
        let epoch_r = epoch;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(rotate_secs));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let new_epoch = epoch_r.epoch().saturating_add(1);
                match tokio::task::spawn_blocking({
                    let epoch_r = epoch_r.clone();
                    move || epoch_r.rotate(&PlatformAttester, new_epoch)
                })
                .await
                {
                    Ok(Ok(())) => {
                        // Keep the persisted counter in sync with timed rotations.
                        if let Ok(path) = std::env::var("AKX_EPOCH_FILE") {
                            let _ = fs::write(&path, format!("{new_epoch}\n"));
                        }
                        println!("Rotated epoch key (epoch={new_epoch})");
                    }
                    Ok(Err(e)) => eprintln!("epoch rotation failed: {e}"),
                    Err(e) => eprintln!("epoch rotation join error: {e}"),
                }
            }
        });
    }
}
