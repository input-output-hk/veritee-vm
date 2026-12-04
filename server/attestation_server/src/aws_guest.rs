//! Measured guest operations. PCR mutation happens before client attestations.

use std::collections::BTreeSet;
use std::net::TcpStream;
use std::path::Path;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use attestation_server::aws_measurements::{
    app_event, decode_root, guest_event, setup_pcr, ServiceBinding, SERVICE_BINDING_VERSION, ZERO,
};
use openssl::hash::MessageDigest;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tss_esapi::handles::PcrHandle;
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{Digest, DigestValues, PcrSelectionListBuilder, PcrSlot};
use tss_esapi::tcti_ldr::DeviceConfig;
use tss_esapi::{Context as Tpm, TctiNameConf};

static BINDING: OnceLock<Option<ServiceBinding>> = OnceLock::new();

fn local_tpm() -> Result<Tpm> {
    // Both our PCR operations and AWS's collector use the same local resource
    // manager. This profile does not accept a replacement transport from env.
    for (name, expected) in [
        ("TPM_DEVICE", "/dev/tpm0"),
        ("TPM_RESOURCE_MANAGER_DEVICE", "/dev/tpmrm0"),
    ] {
        ensure!(
            std::env::var_os(name).is_none_or(|value| value == expected),
            "the AWS measured profile requires local TPM devices"
        );
    }
    Tpm::new(TctiNameConf::Device("/dev/tpmrm0".parse::<DeviceConfig>()?))
        .context("open local NitroTPM")
}

fn read_pcr(tpm: &mut Tpm) -> Result<[u8; 48]> {
    let selection = PcrSelectionListBuilder::new()
        .with_selection(HashingAlgorithm::Sha384, &[PcrSlot::Slot15])
        .build()?;
    let (_, actual, values) = tpm.pcr_read(selection.clone())?;
    ensure!(
        actual == selection && values.len() == 1,
        "NitroTPM lacks the required SHA-384 PCR15 bank"
    );
    values.value()[0]
        .value()
        .try_into()
        .context("invalid SHA-384 PCR15 length")
}

fn extend_pcr(tpm: &mut Tpm, value: [u8; 48]) -> Result<()> {
    let mut digests = DigestValues::new();
    digests.set(HashingAlgorithm::Sha384, Digest::try_from(value.to_vec())?);
    tpm.execute_with_session(Some(AuthSession::Password), |tpm| {
        tpm.pcr_extend(PcrHandle::Pcr15, digests)
    })?;
    Ok(())
}

fn app_root() -> Result<String> {
    let value = std::fs::read_to_string("/root/application_disk_root_hash")?
        .trim()
        .to_owned();
    decode_root(&value)?;
    Ok(value)
}

/// Called from verified app setup before starting any application container.
pub(crate) fn measure_app() -> Result<()> {
    let root = decode_root(&app_root()?)?;
    let guest_id = crate::aws_snp::local_guest_id()?;
    let expected = setup_pcr(&root, &guest_id);
    let mut tpm = local_tpm()?;
    let current = read_pcr(&mut tpm)?;
    if current == expected {
        return Ok(());
    }
    ensure!(
        current == ZERO,
        "PCR15 already contains an unexpected measurement; a fresh boot is required"
    );
    extend_pcr(&mut tpm, app_event(&root))?;
    extend_pcr(&mut tpm, ZERO)?;
    extend_pcr(&mut tpm, guest_event(&guest_id))?;
    ensure!(
        read_pcr(&mut tpm)? == expected,
        "application and SNP guest PCR15 extension failed"
    );
    Ok(())
}

fn hosts(value: &Value, result: &mut BTreeSet<String>) -> Result<()> {
    match value {
        Value::Object(object) => {
            if let Some(matches) = object.get("match").and_then(Value::as_array) {
                for condition in matches {
                    if let Some(values) = condition.get("host").and_then(Value::as_array) {
                        for host in values {
                            result.insert(
                                host.as_str()
                                    .context("invalid Caddy hostname matcher")?
                                    .to_owned(),
                            );
                            ensure!(result.len() <= 16, "too many TLS endpoints");
                        }
                    }
                }
            }
            for value in object.values() {
                hosts(value, result)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                hosts(value, result)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn local_spki(hostname: &str) -> Result<String> {
    let stream = TcpStream::connect_timeout(&"127.0.0.1:443".parse()?, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut connector = SslConnector::builder(SslMethod::tls_client())?;
    // This is local key discovery before measuring it, not remote trust. The
    // verifier checks its own TLS peer against the authenticated PCR binding.
    connector.set_verify(SslVerifyMode::NONE);
    let connection = connector.build().connect(hostname, stream)?;
    let certificate = connection
        .ssl()
        .peer_certificate()
        .context("Caddy supplied no TLS certificate")?;
    let spki = certificate.public_key()?.public_key_to_der()?;
    Ok(openssl::hash::hash(MessageDigest::sha256(), &spki)?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

async fn caddy_config() -> Result<Value> {
    const LIMIT: u64 = 128 * 1024;
    // Drop kills the Docker client on a timeout or oversized response. Nothing
    // from stderr is retained; adapted JSON is the only input to this profile.
    let mut child = Command::new("docker")
        .args([
            "compose",
            "--project-directory",
            "/root/run.d",
            "exec",
            "-T",
            "caddy",
            "caddy",
            "adapt",
            "--config",
            "/etc/caddy/Caddyfile",
        ])
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().context("missing Caddy output pipe")?;
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        stdout.take(LIMIT + 1).read_to_end(&mut bytes).await?;
        ensure!(
            bytes.len() as u64 <= LIMIT,
            "Caddy configuration is too large"
        );
        ensure!(
            child.wait().await?.success(),
            "Caddy configuration adapter failed"
        );
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("Caddy configuration adapter timed out")??;
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) async fn initialize() -> Result<()> {
    if !Path::new("/dev/disk/by-partlabel/app").exists() {
        BINDING
            .set(None)
            .map_err(|_| anyhow::anyhow!("binding already initialized"))?;
        return Ok(()); // A base image can still collect diagnostic hardware evidence.
    }
    // Let Caddy parse its own measured configuration rather than introducing a
    // second Caddyfile parser. This command executes only the pinned Caddy app.
    let config = caddy_config().await?;
    tokio::task::spawn_blocking(move || initialize_binding(config)).await?
}

fn initialize_binding(config: Value) -> Result<()> {
    let mut endpoints = BTreeSet::new();
    hosts(&config, &mut endpoints)?;
    let mut binding = ServiceBinding {
        version: SERVICE_BINDING_VERSION,
        application_root_hash: app_root()?,
        tls_spki_sha256: endpoints
            .into_iter()
            .map(|host| (host, "00".repeat(32)))
            .collect(),
    };
    binding.tls_event()?; // Validate exact DNS hosts before opening TLS connections.
    for (host, spki) in &mut binding.tls_spki_sha256 {
        *spki = local_spki(host)?;
    }
    let mut tpm = local_tpm()?;
    let guest_id = crate::aws_snp::local_guest_id()?;
    let expected = binding.expected_pcr(&guest_id)?;
    let current = read_pcr(&mut tpm)?;
    if current != expected {
        ensure!(
            current == setup_pcr(&decode_root(&binding.application_root_hash)?, &guest_id),
            "TLS measurement requires the verified application setup state"
        );
        extend_pcr(&mut tpm, binding.tls_event()?)?;
        ensure!(
            read_pcr(&mut tpm)? == expected,
            "TLS PCR15 extension failed"
        );
    }
    BINDING
        .set(Some(binding))
        .map_err(|_| anyhow::anyhow!("binding already initialized"))?;
    Ok(())
}

pub(crate) fn current() -> Result<Option<ServiceBinding>> {
    let binding = BINDING
        .get()
        .context("AWS service binding not initialized")?;
    if let Some(binding) = binding {
        for (host, expected) in &binding.tls_spki_sha256 {
            ensure!(
                &local_spki(host)? == expected,
                "the serving TLS key changed after its boot measurement"
            );
        }
    }
    Ok(binding.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caddy_host_matchers_are_used_and_unrelated_host_headers_are_ignored() {
        let config = serde_json::json!({"apps":{"http":{"servers":{"srv0":{"routes":[
            {"match":[{"host":["proof.example.test","attestation.example.test"]}],"handle":[{"headers":{"Host":"unrelated"}}]},
            {"handle":[{"routes":[{"match":[{"host":["proof.example.test"]}]}]}]}
        ]}}}}});
        let mut found = BTreeSet::new();
        hosts(&config, &mut found).unwrap();
        assert_eq!(
            found,
            BTreeSet::from([
                "attestation.example.test".into(),
                "proof.example.test".into()
            ])
        );
    }
}
