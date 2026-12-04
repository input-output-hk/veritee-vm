//! Offline NitroTPM signature and PCR comparison, without a TPM or AWS login.
//! AMD report verification and full OS/app/TLS authorization are separate.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use attestation_server::aws_measurements::{decode_root, ServiceBinding};
use attestation_server::nitro_tpm::verify_document;
use openssl::{
    hash::{hash, MessageDigest},
    x509::X509,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceInputs {
    binding: ServiceBinding,
    expected_application_root: String,
    peer_hostname: String,
    /// Captured by the verifier from the same TLS connection as the response.
    peer_certificate_pem: String,
}

fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= maximum, "input exceeds its size limit");
    Ok(bytes)
}

fn from_hex(value: &str) -> Result<Vec<u8>> {
    ensure!(
        [64, 96, 128].contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid expected PCR digest"
    );
    (0..value.len())
        .step_by(2)
        .map(|offset| {
            u8::from_str_radix(&value[offset..offset + 2], 16).context("invalid expected PCR hex")
        })
        .collect()
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!([4, 5].contains(&args.len()), "usage: verify_nitro_tpm DOCUMENT.cbor EXPECTED_CLIENT_CHALLENGE.bin SNP_REPORT.bin EXPECTED_PCRS.json [SERVICE_INPUTS.json]");
    let document = read(Path::new(&args[0]), 64 * 1024)?;
    let nonce: [u8; 64] = read(Path::new(&args[1]), 64)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected client challenge must contain 64 bytes"))?;
    let snp = read(Path::new(&args[2]), 1184)?;
    ensure!(snp.len() == 1184, "expected a complete binary SNP report");
    let expected: BTreeMap<u8, String> =
        serde_json::from_slice(&read(Path::new(&args[3]), 16 * 1024)?)?;
    let policy = expected
        .iter()
        .map(|(index, digest)| Ok((*index, from_hex(digest)?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    let claims = verify_document(&document, &nonce, &snp, now)?;
    claims.check_pcrs(&policy)?;
    let service_checked = if let Some(path) = args.get(4) {
        let input: ServiceInputs = serde_json::from_slice(&read(Path::new(path), 32 * 1024)?)?;
        let certificate = X509::from_pem(input.peer_certificate_pem.as_bytes())?;
        let spki: [u8; 32] = hash(
            MessageDigest::sha256(),
            &certificate.public_key()?.public_key_to_der()?,
        )?
        .as_ref()
        .try_into()?;
        let boot = |index| -> Result<[u8; 48]> {
            policy
                .get(&index)
                .context("missing trusted boot PCR")?
                .as_slice()
                .try_into()
                .context("AWS service profile requires SHA-384 PCRs")
        };
        input.binding.verify(
            &claims,
            &boot(4)?,
            &boot(12)?,
            &decode_root(&input.expected_application_root)?,
            &input.peer_hostname,
            &spki,
        )?;
        true
    } else {
        false
    };
    println!(
        "{}",
        serde_json::json!({
            "nitrotpm_document_verified": true,
            "nitrotpm_document_bound_in_snp_report_data": true,
            "module_id": claims.module_id(),
            "instance_id": claims.instance_id()?,
            "timestamp_ms": claims.timestamp_ms(),
            "matched_pcrs": expected,
            "service_measurements_verified": service_checked,
            "boot_measured_snp_guest_binding_verified": service_checked,
            "snp_report_id": claims.snp_report_id().iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "amd_snp_signature_checked": false,
            "platform_certified_snp_tpm_binding_checked": false,
            "os_app_tls_authorized": false
        })
    );
    Ok(())
}
