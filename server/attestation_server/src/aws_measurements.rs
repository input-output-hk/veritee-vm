//! AWS's signed PCRs bind a measured boot profile, the app root and TLS keys.
//!
//! The caller supplies approved boot measurements and the expected application
//! root independently. A guest-provided policy is never an approval. SNP report
//! signature/TCB validation remains a separate check; this module does not claim
//! a provider-certified hardware association between independent SNP/TPM keys.

use std::collections::BTreeMap;

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

use crate::nitro_tpm::AuthenticatedDocument;

pub const BANK: &str = "sha384";
pub const PCR_INDEX: u8 = 15;
pub const ZERO: [u8; 48] = [0; 48];
pub const SERVICE_BINDING_VERSION: u8 = 2;
const APP_DOMAIN: &[u8] = b"veritee-aws-app-root-v1\0";
const GUEST_DOMAIN: &[u8] = b"veritee-aws-snp-guest-v1\0";
const TLS_DOMAIN: &[u8] = b"veritee-aws-tls-spki-v1\0";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceBinding {
    pub version: u8,
    pub application_root_hash: String,
    /// Exact DNS host -> lowercase SHA-256 of the certificate's DER SPKI.
    pub tls_spki_sha256: BTreeMap<String, String>,
}

fn hash(domain: &[u8], data: &[u8]) -> [u8; 48] {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA384);
    digest.update(domain);
    digest.update(data);
    digest
        .finish()
        .as_ref()
        .try_into()
        .expect("SHA-384 is 48 bytes")
}

pub fn extend(current: &[u8; 48], event: &[u8; 48]) -> [u8; 48] {
    hash(current, event)
}

pub fn decode_root(value: &str) -> Result<[u8; 32]> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "expected a lowercase SHA-256 application root"
    );
    let mut root = [0; 32];
    for (index, byte) in root.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    Ok(root)
}

pub fn app_event(root: &[u8; 32]) -> [u8; 48] {
    hash(APP_DOMAIN, root)
}

pub fn guest_event(report_id: &[u8; 32]) -> [u8; 48] {
    hash(GUEST_DOMAIN, report_id)
}

pub fn setup_pcr(root: &[u8; 32], report_id: &[u8; 32]) -> [u8; 48] {
    let app = extend(&extend(&ZERO, &app_event(root)), &ZERO);
    extend(&app, &guest_event(report_id))
}

impl ServiceBinding {
    pub fn tls_event(&self) -> Result<[u8; 48]> {
        ensure!(
            self.version == SERVICE_BINDING_VERSION,
            "unsupported AWS service binding version"
        );
        decode_root(&self.application_root_hash)?;
        ensure!(
            !self.tls_spki_sha256.is_empty() && self.tls_spki_sha256.len() <= 16,
            "expected one to sixteen TLS endpoints"
        );
        for (host, spki) in &self.tls_spki_sha256 {
            ensure!(
                !host.is_empty()
                    && host.len() <= 253
                    && host.split('.').all(|label| !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')),
                "invalid exact TLS hostname"
            );
            decode_root(spki)?;
        }
        // BTreeMap keys are sorted; hostnames and digests above are ASCII. The
        // v1 preimage is this compact host->digest JSON, not arbitrary metadata.
        Ok(hash(
            TLS_DOMAIN,
            &serde_json::to_vec(&self.tls_spki_sha256)?,
        ))
    }

    pub fn expected_pcr(&self, report_id: &[u8; 32]) -> Result<[u8; 48]> {
        Ok(extend(
            &setup_pcr(&decode_root(&self.application_root_hash)?, report_id),
            &self.tls_event()?,
        ))
    }

    /// Authorize service measurements only after the AWS document was verified.
    /// `peer_spki` comes from the client's actual TLS connection, not this body.
    pub fn verify(
        &self,
        document: &AuthenticatedDocument,
        expected_boot_pcr4: &[u8; 48],
        expected_boot_pcr12: &[u8; 48],
        expected_application_root: &[u8; 32],
        peer_hostname: &str,
        peer_spki: &[u8; 32],
    ) -> Result<()> {
        ensure!(
            decode_root(&self.application_root_hash)? == *expected_application_root,
            "application root does not match the selected registration"
        );
        let expected_peer: String = peer_spki.iter().map(|byte| format!("{byte:02x}")).collect();
        ensure!(
            self.tls_spki_sha256.get(peer_hostname) == Some(&expected_peer),
            "TLS peer key does not match the attested endpoint"
        );
        document.check_pcrs(&BTreeMap::from([
            (4, expected_boot_pcr4.to_vec()),
            (12, expected_boot_pcr12.to_vec()),
            (
                PCR_INDEX,
                self.expected_pcr(document.snp_report_id())?.to_vec(),
            ),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUEST_ID: [u8; 32] = [0xef; 32];

    fn binding() -> ServiceBinding {
        ServiceBinding {
            version: SERVICE_BINDING_VERSION,
            application_root_hash: "ab".repeat(32),
            tls_spki_sha256: BTreeMap::from([("proof.example.test".into(), "cd".repeat(32))]),
        }
    }

    #[test]
    fn pcr_derivation_matches_independently_computed_sha384_vector() {
        let hex = |bytes: [u8; 48]| -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        };
        // Generated independently using Python hashlib.sha384 and compact,
        // sorted-key json.dumps. This freezes both event and extension bytes.
        assert_eq!(hex(app_event(&[0xab; 32])), "a9261c10b018174e38432e9ef3eeecb653fc622d0bdadf6fc6a7dbc3e07cf7f5f43a688e274696ecede84b9097f9dcdb");
        assert_eq!(hex(guest_event(&GUEST_ID)), "3d30180acad44664750bb30758a2549f85904b613624a3845195ab7a1480f8a0c6710efacaa1c820dd2360bb2984e72b");
        assert_eq!(hex(setup_pcr(&[0xab; 32], &GUEST_ID)), "320c82da191bddfbb965e3d823bbdca9e99a5f2e70be5eb1873ed117396dbe40c7e9a376ec7ef2617f31d02866a8c627");
        assert_eq!(hex(binding().tls_event().unwrap()), "894b26cb6ec136bfddb4c05b9a85d3d96d78d2163df8885d5919e6947f236d9659443ed155048572eeda2b79e05f8e16");
        assert_eq!(hex(binding().expected_pcr(&GUEST_ID).unwrap()), "24ecf66066e911a94c1db36a505fac7893e848f6748142e7565d43ce92319e144906fa703d89fb9d424f9ac44b992c69");
    }

    #[test]
    fn expected_measurements_and_the_actual_peer_must_all_match() {
        let binding = binding();
        let mut document = AuthenticatedDocument {
            module_id: "synthetic".into(),
            timestamp_ms: 1,
            snp_report_id: GUEST_ID,
            pcrs: BTreeMap::from([
                (4, vec![4; 48]),
                (12, vec![12; 48]),
                (15, binding.expected_pcr(&GUEST_ID).unwrap().to_vec()),
            ]),
        };
        let check = |doc: &AuthenticatedDocument, root, host, key| {
            binding.verify(doc, &[4; 48], &[12; 48], root, host, key)
        };
        assert!(check(&document, &[0xab; 32], "proof.example.test", &[0xcd; 32]).is_ok());
        assert!(check(&document, &[0; 32], "proof.example.test", &[0xcd; 32]).is_err());
        assert!(check(&document, &[0xab; 32], "other.example.test", &[0xcd; 32]).is_err());
        assert!(check(&document, &[0xab; 32], "proof.example.test", &[0; 32]).is_err());
        document.snp_report_id[0] ^= 1;
        assert!(check(&document, &[0xab; 32], "proof.example.test", &[0xcd; 32]).is_err());
        document.snp_report_id = GUEST_ID;
        for index in [4, 12, 15] {
            let original = document.pcrs.insert(index, vec![0; 48]).unwrap();
            assert!(check(&document, &[0xab; 32], "proof.example.test", &[0xcd; 32]).is_err());
            document.pcrs.insert(index, original);
        }
        document.pcrs.remove(&12);
        assert!(check(&document, &[0xab; 32], "proof.example.test", &[0xcd; 32]).is_err());
    }

    #[test]
    fn changing_an_application_or_any_tls_key_changes_the_measurement() {
        let binding = binding();
        let expected = binding.expected_pcr(&GUEST_ID).unwrap();
        let mut changed = binding.clone();
        changed.application_root_hash = "00".repeat(32);
        assert_ne!(expected, changed.expected_pcr(&GUEST_ID).unwrap());
        changed = binding.clone();
        changed
            .tls_spki_sha256
            .insert("proof.example.test".into(), "00".repeat(32));
        assert_ne!(expected, changed.expected_pcr(&GUEST_ID).unwrap());
        assert_ne!(expected, binding.expected_pcr(&[0; 32]).unwrap());
        assert_ne!(expected, setup_pcr(&[0xab; 32], &GUEST_ID));
    }

    #[test]
    fn malformed_hashes_wildcards_and_unsupported_versions_are_rejected() {
        for host in [
            "*.example.test",
            "EXAMPLE.test",
            "../example.test",
            "-x.test",
            "x..test",
            "",
        ] {
            let mut value = binding();
            value.tls_spki_sha256 = BTreeMap::from([(host.into(), "cd".repeat(32))]);
            assert!(value.expected_pcr(&GUEST_ID).is_err());
        }
        let mut value = binding();
        for version in [0, 1, 3] {
            value.version = version;
            assert!(value.expected_pcr(&GUEST_ID).is_err());
        }
        for root in ["AB".repeat(32), "x".repeat(64), "00".repeat(31)] {
            assert!(decode_root(&root).is_err());
        }
    }
}
