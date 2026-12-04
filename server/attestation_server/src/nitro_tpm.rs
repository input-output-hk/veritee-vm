//! NitroTPM evidence using AWS's collector and an offline verifier.
//!
//! The pinned AWS root authenticates the document and its PCR values. This
//! module does not authorize an OS, application or TLS key. In particular,
//! signed caller-supplied data is not proof that an arbitrary key lives in the
//! TPM, or that a supplied SNP report came from the same VM.

use std::collections::BTreeMap;
use std::io::Cursor;

use anyhow::{bail, ensure, Context, Result};
use ciborium::value::Value;
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::sign::Verifier;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::X509VerifyParam;
use openssl::x509::{X509StoreContext, X509};
use sev::firmware::guest::AttestationReport;
use sev::parser::ByteParser;

const ROOT_PEM: &[u8] = include_bytes!("root_ca_aws/AWS_NitroEnclaves_Root-G1.pem");
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
const MAX_CERTIFICATE_BYTES: usize = 4096;
const MAX_CERTIFICATES: usize = 8;
const MAX_AGE_MS: u64 = 5 * 60 * 1000;
const MAX_FUTURE_SKEW_MS: u64 = 5000;
const SNP_BINDING_DOMAIN: &[u8] = b"veritee-aws-snp-nitrotpm-binding-v1\0";

/// Authenticated provider claims, before OS/application policy evaluation.
#[derive(Debug)]
pub struct AuthenticatedDocument {
    pub(crate) module_id: String,
    pub(crate) timestamp_ms: u64,
    pub(crate) pcrs: BTreeMap<u8, Vec<u8>>,
    pub(crate) snp_report_id: [u8; 32],
}

impl AuthenticatedDocument {
    pub fn module_id(&self) -> &str {
        &self.module_id
    }
    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms
    }
    pub fn pcrs(&self) -> &BTreeMap<u8, Vec<u8>> {
        &self.pcrs
    }

    /// Guest ID from the associated SNP report. Its AMD signature must be
    /// validated separately; the service profile checks its PCR15 commitment.
    pub fn snp_report_id(&self) -> &[u8; 32] {
        &self.snp_report_id
    }

    /// EC2 identity from the authenticated Nitro module ID, never a request field.
    /// Account and region still come from the verifier's trusted configuration.
    pub fn instance_id(&self) -> Result<&str> {
        let (instance, tpm) = self
            .module_id
            .split_once("-tpm")
            .context("unsupported NitroTPM module identity")?;
        let id = instance
            .strip_prefix("i-")
            .context("invalid EC2 instance identity")?;
        let hex = |value: &str| {
            value
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        };
        ensure!(
            [8, 17].contains(&id.len()) && hex(id) && tpm.len() == 16 && hex(tpm),
            "unsupported NitroTPM module identity"
        );
        Ok(instance)
    }

    /// Compare a trusted, explicitly selected PCR policy with provider claims.
    pub fn check_pcrs(&self, expected: &BTreeMap<u8, Vec<u8>>) -> Result<()> {
        ensure!(!expected.is_empty(), "an expected PCR policy is required");
        for (index, digest) in expected {
            ensure!(
                self.pcrs.get(index) == Some(digest),
                "NitroTPM PCR {index} does not match the expected policy"
            );
        }
        Ok(())
    }
}

/// Bind the verifier's challenge and exact signed Nitro bytes into SNP REPORT_DATA.
/// Document hashing uses its original wire bytes, without CBOR reserialization.
/// This association is not, on its own, a hardware co-residence proof.
pub fn snp_report_data(challenge: &[u8; 64], document: &[u8]) -> [u8; 64] {
    let document_hash = ring::digest::digest(&ring::digest::SHA256, document);
    let mut hash = ring::digest::Context::new(&ring::digest::SHA512);
    hash.update(SNP_BINDING_DOMAIN);
    hash.update(challenge);
    hash.update(document_hash.as_ref());
    hash.finish()
        .as_ref()
        .try_into()
        .expect("SHA-512 is 64 bytes")
}

/// Collect through the local TPM device. No EC2 or KMS API is used.
#[cfg(feature = "aws-snp")]
pub fn collect(nonce: &[u8; 64]) -> Result<Vec<u8>> {
    let document = nitro_tpm_attest::AttestationRequest::new()
        .nonce(nonce.to_vec())?
        .issue()
        .context("collect NitroTPM attestation document")?;
    ensure!(
        !document.is_empty() && document.len() <= MAX_DOCUMENT_BYTES,
        "NitroTPM document exceeds the supported size"
    );
    Ok(document)
}

/// Verify provider signatures, chain, freshness and the requested association.
/// `now_ms` must come from the verifier's clock, never from the evidence.
pub fn verify_document(
    document: &[u8],
    expected_nonce: &[u8; 64],
    snp_report: &[u8],
    now_ms: u64,
) -> Result<AuthenticatedDocument> {
    let root = X509::from_pem(ROOT_PEM).context("parse pinned AWS Nitro root")?;
    verify_with_root(document, expected_nonce, snp_report, now_ms, root)
}

fn decode(bytes: &[u8]) -> Result<Value> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_DOCUMENT_BYTES,
        "invalid CBOR document size"
    );
    let mut reader = Cursor::new(bytes);
    let value = ciborium::de::from_reader_with_recursion_limit(&mut reader, 16)
        .context("decode bounded CBOR")?;
    ensure!(
        reader.position() == bytes.len() as u64,
        "trailing CBOR bytes"
    );
    Ok(value)
}

fn bytes(value: &Value) -> Result<&[u8]> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => bail!("expected a CBOR byte string"),
    }
}

fn text(value: &Value) -> Result<&str> {
    match value {
        Value::Text(value) => Ok(value),
        _ => bail!("expected a CBOR text string"),
    }
}

fn unsigned(value: &Value) -> Result<u64> {
    match value {
        Value::Integer(value) => (*value).try_into().context("invalid unsigned integer"),
        _ => bail!("expected an unsigned CBOR integer"),
    }
}

fn fields(value: &Value) -> Result<BTreeMap<&str, &Value>> {
    let Value::Map(entries) = value else {
        bail!("expected a CBOR map");
    };
    ensure!(entries.len() <= 9, "too many NitroTPM document fields");
    let mut result = BTreeMap::new();
    for (key, value) in entries {
        let key = text(key)?;
        ensure!(
            [
                "module_id",
                "timestamp",
                "digest",
                "nitrotpm_pcrs",
                "certificate",
                "cabundle",
                "public_key",
                "user_data",
                "nonce",
            ]
            .contains(&key),
            "unsupported NitroTPM document field"
        );
        ensure!(result.insert(key, value).is_none(), "duplicate CBOR field");
    }
    Ok(result)
}

fn field<'a>(fields: &BTreeMap<&str, &'a Value>, name: &str) -> Result<&'a Value> {
    fields
        .get(name)
        .copied()
        .with_context(|| format!("missing {name}"))
}

fn certificate(value: &Value) -> Result<X509> {
    let der = bytes(value)?;
    ensure!(
        !der.is_empty() && der.len() <= MAX_CERTIFICATE_BYTES,
        "invalid certificate size"
    );
    X509::from_der(der).context("parse Nitro certificate")
}

fn verify_with_root(
    document: &[u8],
    expected_nonce: &[u8; 64],
    snp_report: &[u8],
    now_ms: u64,
    root: X509,
) -> Result<AuthenticatedDocument> {
    let value = match decode(document)? {
        Value::Tag(18, value) => *value,
        Value::Tag(_, _) => bail!("unsupported COSE tag"),
        value => value,
    };
    let Value::Array(parts) = value else {
        bail!("expected COSE_Sign1 array");
    };
    ensure!(parts.len() == 4, "invalid COSE_Sign1 length");
    let protected = bytes(&parts[0])?;
    ensure!(protected.len() <= 1024, "oversized COSE protected header");
    let Value::Map(headers) = decode(protected)? else {
        bail!("invalid COSE protected header");
    };
    ensure!(
        headers == vec![(Value::Integer(1.into()), Value::Integer((-35).into()))],
        "COSE protected algorithm must be ES384 with no unsupported headers"
    );
    ensure!(
        matches!(&parts[1], Value::Map(entries) if entries.is_empty()),
        "unsupported COSE unprotected headers"
    );
    let payload = bytes(&parts[2])?;
    let signature = bytes(&parts[3])?;
    ensure!(signature.len() == 96, "invalid ES384 signature length");
    let payload_value = decode(payload)?;
    let claims = fields(&payload_value)?;
    let leaf = certificate(field(&claims, "certificate")?)?;
    let Value::Array(bundle) = field(&claims, "cabundle")? else {
        bail!("invalid certificate bundle");
    };
    ensure!(
        !bundle.is_empty() && bundle.len() <= MAX_CERTIFICATES,
        "invalid certificate bundle length"
    );
    let mut intermediates = Stack::new()?;
    for item in bundle {
        intermediates.push(certificate(item)?)?;
    }
    // The supplied bundle is untrusted. Only the independently pinned root is
    // installed as a trust anchor; no OS roots or online lookups are enabled.
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(root)?;
    let mut parameters = X509VerifyParam::new()?;
    parameters.set_time(
        (now_ms / 1000)
            .try_into()
            .context("invalid verifier time")?,
    );
    store.set_param(&parameters)?;
    let store = store.build();
    let mut context = X509StoreContext::new()?;
    ensure!(
        context.init(&store, &leaf, &intermediates, |ctx| ctx.verify_cert())?,
        "Nitro certificate chain is not valid at the verifier's time"
    );
    let public_key = leaf.public_key()?;
    ensure!(
        public_key.ec_key()?.group().curve_name() == Some(Nid::SECP384R1),
        "Nitro signing key must be P-384"
    );
    let structure = Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.to_vec()),
    ]);
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&structure, &mut signed)?;
    let signature = EcdsaSig::from_private_components(
        BigNum::from_slice(&signature[..48])?,
        BigNum::from_slice(&signature[48..])?,
    )?
    .to_der()?;
    let mut verifier = Verifier::new(MessageDigest::sha384(), &public_key)?;
    verifier.update(&signed)?;
    ensure!(
        verifier.verify(&signature)?,
        "invalid Nitro document signature"
    );

    let module_id = text(field(&claims, "module_id")?)?;
    ensure!(
        !module_id.is_empty() && module_id.len() <= 256,
        "invalid module ID"
    );
    ensure!(
        text(field(&claims, "digest")?)? == "SHA384",
        "unsupported document digest"
    );
    let timestamp_ms = unsigned(field(&claims, "timestamp")?)?;
    ensure!(timestamp_ms > 0, "invalid Nitro timestamp");
    ensure!(
        timestamp_ms <= now_ms.saturating_add(MAX_FUTURE_SKEW_MS)
            && now_ms.saturating_sub(timestamp_ms) <= MAX_AGE_MS,
        "Nitro document is stale or from the future"
    );
    ensure!(
        bytes(field(&claims, "nonce")?)? == expected_nonce,
        "Nitro document does not bind the verifier's challenge"
    );
    ensure!(snp_report.len() == 1184, "expected a complete SNP report");
    let report = AttestationReport::from_bytes(snp_report).context("parse supplied SNP report")?;
    ensure!(
        matches!(report.version, 2 | 3 | 5),
        "unsupported SNP report version"
    );
    ensure!(
        report.report_data == snp_report_data(expected_nonce, document),
        "SNP REPORT_DATA does not bind the challenge and exact Nitro document"
    );
    if let Some(value) = claims.get("user_data") {
        if !matches!(value, Value::Null) {
            ensure!(bytes(value)?.len() <= 512, "oversized supplied user data");
        }
    }
    if let Some(value) = claims.get("public_key") {
        if !matches!(value, Value::Null) {
            ensure!(bytes(value)?.len() <= 1024, "oversized supplied public key");
        }
    }
    let Value::Map(values) = field(&claims, "nitrotpm_pcrs")? else {
        bail!("invalid NitroTPM PCR map");
    };
    ensure!(
        !values.is_empty() && values.len() <= 32,
        "invalid PCR count"
    );
    let mut pcrs = BTreeMap::new();
    for (index, value) in values {
        let index = unsigned(index)?;
        ensure!(index < 32, "unsupported PCR index");
        let digest = bytes(value)?;
        ensure!(
            [32, 48, 64].contains(&digest.len()),
            "invalid PCR digest length"
        );
        ensure!(
            pcrs.insert(index as u8, digest.to_vec()).is_none(),
            "duplicate PCR index"
        );
    }
    Ok(AuthenticatedDocument {
        snp_report_id: report.report_id,
        module_id: module_id.to_owned(),
        timestamp_ms,
        pcrs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::{Asn1Integer, Asn1Time};
    use openssl::ec::{EcGroup, EcKey};
    use openssl::pkey::{PKey, Private};
    use openssl::sign::Signer;
    use openssl::x509::extension::{BasicConstraints, KeyUsage};
    use openssl::x509::X509NameBuilder;

    const NOW_MS: u64 = 1_800_000_000_000;
    const NONCE: [u8; 64] = [7; 64];

    // Structural SNP fixture only; no AMD signature is manufactured here.
    fn snp(document: &[u8]) -> Vec<u8> {
        AttestationReport {
            version: 2,
            sig_algo: 1,
            report_data: snp_report_data(&NONCE, document),
            report_id: [0xef; 32],
            chip_id: [1; 64],
            ..Default::default()
        }
        .to_bytes()
        .unwrap()
        .to_vec()
    }

    fn encode(value: &Value) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(value, &mut bytes).unwrap();
        bytes
    }

    fn key() -> PKey<Private> {
        PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
        )
        .unwrap()
    }

    fn cert(key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>, end: i64) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text(
            "CN",
            if issuer.is_some() {
                "Synthetic signer"
            } else {
                "Synthetic test root"
            },
        )
        .unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let serial =
            Asn1Integer::from_bn(&BigNum::from_u32(if issuer.is_some() { 2 } else { 1 }).unwrap())
                .unwrap();
        cert.set_serial_number(&serial).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(issuer.map_or(name.as_ref(), |(cert, _)| cert.subject_name()))
            .unwrap();
        cert.set_pubkey(key).unwrap();
        cert.set_not_before(&Asn1Time::from_unix((NOW_MS / 1000) as i64 - 600).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::from_unix(end).unwrap())
            .unwrap();
        let mut constraints = BasicConstraints::new();
        constraints.critical();
        if issuer.is_none() {
            constraints.ca();
        }
        cert.append_extension(constraints.build().unwrap()).unwrap();
        let mut usage = KeyUsage::new();
        usage.critical();
        if issuer.is_none() {
            usage.key_cert_sign().crl_sign();
        } else {
            usage.digital_signature();
        }
        cert.append_extension(usage.build().unwrap()).unwrap();
        cert.sign(issuer.map_or(key, |(_, key)| key), MessageDigest::sha384())
            .unwrap();
        cert.build()
    }

    struct Fixture {
        root: X509,
        leaf: X509,
        key: PKey<Private>,
    }

    impl Fixture {
        fn new(expired: bool) -> Self {
            let root_key = key();
            let root = cert(&root_key, None, (NOW_MS / 1000) as i64 + 3600);
            let key = key();
            let leaf = cert(
                &key,
                Some((&root, &root_key)),
                (NOW_MS / 1000) as i64 + if expired { -1 } else { 600 },
            );
            Self { root, leaf, key }
        }

        fn document(&self, edit: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
            let mut fields = vec![
                ("module_id".into(), Value::Text("synthetic-nitrotpm".into())),
                ("timestamp".into(), Value::Integer(NOW_MS.into())),
                ("digest".into(), Value::Text("SHA384".into())),
                (
                    "nitrotpm_pcrs".into(),
                    Value::Map(vec![(Value::Integer(4.into()), Value::Bytes(vec![4; 32]))]),
                ),
                (
                    "certificate".into(),
                    Value::Bytes(self.leaf.to_der().unwrap()),
                ),
                (
                    "cabundle".into(),
                    Value::Array(vec![Value::Bytes(self.root.to_der().unwrap())]),
                ),
                ("nonce".into(), Value::Bytes(NONCE.to_vec())),
                ("user_data".into(), Value::Null),
            ]
            .into_iter()
            .map(|(key, value): (String, Value)| (Value::Text(key), value))
            .collect();
            edit(&mut fields);
            let payload = encode(&Value::Map(fields));
            let protected = encode(&Value::Map(vec![(
                Value::Integer(1.into()),
                Value::Integer((-35).into()),
            )]));
            let structure = encode(&Value::Array(vec![
                Value::Text("Signature1".into()),
                Value::Bytes(protected.clone()),
                Value::Bytes(vec![]),
                Value::Bytes(payload.clone()),
            ]));
            let mut signer = Signer::new(MessageDigest::sha384(), &self.key).unwrap();
            signer.update(&structure).unwrap();
            let signature = EcdsaSig::from_der(&signer.sign_to_vec().unwrap()).unwrap();
            let mut raw = signature.r().to_vec_padded(48).unwrap();
            raw.extend(signature.s().to_vec_padded(48).unwrap());
            encode(&Value::Array(vec![
                Value::Bytes(protected),
                Value::Map(vec![]),
                Value::Bytes(payload),
                Value::Bytes(raw),
            ]))
        }

        fn verify(&self, document: &[u8]) -> Result<AuthenticatedDocument> {
            verify_with_root(document, &NONCE, &snp(document), NOW_MS, self.root.clone())
        }
    }

    fn replace(fields: &mut [(Value, Value)], name: &str, value: Value) {
        fields
            .iter_mut()
            .find(|(key, _)| key == &Value::Text(name.into()))
            .unwrap()
            .1 = value;
    }

    #[test]
    fn pinned_root_matches_aws_published_der_fingerprint() {
        let root = X509::from_pem(ROOT_PEM).unwrap();
        let actual: String = root
            .digest(MessageDigest::sha256())
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            actual,
            "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"
        );
    }

    #[test]
    fn ec2_identity_is_extracted_only_from_a_well_formed_signed_module_id() {
        let fixture = Fixture::new(false);
        for module in [
            "i-0123456789abcdef0-tpm0123456789abcdef",
            "i-01234567-tpm0123456789abcdef",
        ] {
            let document =
                fixture.document(|fields| replace(fields, "module_id", Value::Text(module.into())));
            let claims = fixture.verify(&document).unwrap();
            assert_eq!(
                claims.instance_id().unwrap(),
                module.split_once("-tpm").unwrap().0
            );
        }
        for module in [
            "synthetic",
            "i-0123456789abcdef0-tpm0",
            "i-0123456789abcdef0-tpm0123456789abcdef-extra",
            "i-0123456789ABCDEF0-tpm0123456789abcdef",
            "i-../etc/passwd-tpm0123456789abcdef",
        ] {
            let document =
                fixture.document(|fields| replace(fields, "module_id", Value::Text(module.into())));
            assert!(fixture.verify(&document).unwrap().instance_id().is_err());
        }
    }

    #[test]
    fn signed_tagged_and_untagged_claims_require_an_explicit_pcr_policy() {
        let fixture = Fixture::new(false);
        let plain = fixture.document(|_| {});
        for document in [
            plain.clone(),
            encode(&Value::Tag(18, Box::new(decode(&plain).unwrap()))),
        ] {
            let claims = fixture.verify(&document).unwrap();
            assert_eq!(claims.module_id, "synthetic-nitrotpm");
            assert_eq!(claims.timestamp_ms, NOW_MS);
            assert!(claims.check_pcrs(&BTreeMap::new()).is_err());
            assert!(claims
                .check_pcrs(&BTreeMap::from([(4, vec![4; 32])]))
                .is_ok());
            assert!(claims
                .check_pcrs(&BTreeMap::from([(4, vec![5; 32])]))
                .is_err());
            assert!(claims
                .check_pcrs(&BTreeMap::from([(15, vec![0; 32])]))
                .is_err());
        }
    }

    #[test]
    fn nonce_and_snp_association_are_checked_against_verifier_inputs() {
        let fixture = Fixture::new(false);
        let document = fixture.document(|_| {});
        assert!(verify_with_root(
            &document,
            &[8; 64],
            &snp(&document),
            NOW_MS,
            fixture.root.clone()
        )
        .is_err());
        assert!(verify_with_root(
            &document,
            &NONCE,
            b"other SNP bytes",
            NOW_MS,
            fixture.root.clone()
        )
        .is_err());
    }

    #[test]
    fn document_binding_matches_independent_sha256_sha512_vector() {
        // Independently computed with Python hashlib, without CBOR normalization.
        let actual: String = snp_report_data(&NONCE, &[4, 5, 6])
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(actual, "abff2bfea822e185b7087fd6c497573a0685df20561d34879010bafb3ae9d0ac9db4e4f6b58621513939e47a49c12944e30d4390bd4796ce15eed64bfd4c11e4");
        assert_ne!(
            snp_report_data(&NONCE, &[4, 5, 6]),
            snp_report_data(&NONCE, &[4, 5, 7])
        );
        assert_ne!(
            snp_report_data(&NONCE, &[4, 5, 6]),
            snp_report_data(&[8; 64], &[4, 5, 6])
        );
    }

    #[test]
    fn another_valid_signed_document_cannot_be_substituted_into_the_pair() {
        let fixture = Fixture::new(false);
        let document = fixture.document(|_| {});
        let other = fixture.document(|fields| {
            replace(
                fields,
                "module_id",
                Value::Text("other-synthetic-tpm".into()),
            )
        });
        // Both COSE documents are correctly signed and carry the same nonce.
        assert!(fixture.verify(&document).is_ok());
        assert!(fixture.verify(&other).is_ok());
        assert!(verify_with_root(
            &other,
            &NONCE,
            &snp(&document),
            NOW_MS,
            fixture.root.clone()
        )
        .is_err());

        // Even a semantically equivalent tagged encoding has different bytes.
        let tagged = encode(&Value::Tag(18, Box::new(decode(&document).unwrap())));
        assert!(fixture.verify(&tagged).is_ok());
        assert!(verify_with_root(
            &tagged,
            &NONCE,
            &snp(&document),
            NOW_MS,
            fixture.root.clone()
        )
        .is_err());
    }

    #[test]
    fn changed_snp_binding_and_unsupported_report_formats_are_rejected() {
        let fixture = Fixture::new(false);
        let document = fixture.document(|_| {});
        let mut report = snp(&document);
        // REPORT_DATA is a fixed field in the supported SNP report formats.
        report[0x50] ^= 1;
        assert!(
            verify_with_root(&document, &NONCE, &report, NOW_MS, fixture.root.clone()).is_err()
        );
        let mut report = snp(&document);
        report[..4].copy_from_slice(&99_u32.to_le_bytes());
        assert!(
            verify_with_root(&document, &NONCE, &report, NOW_MS, fixture.root.clone()).is_err()
        );
        assert!(verify_with_root(
            &document,
            &NONCE,
            &report[..1183],
            NOW_MS,
            fixture.root.clone()
        )
        .is_err());
    }

    #[test]
    fn signed_measurements_and_service_evidence_are_checked_together() {
        use crate::aws_measurements::ServiceBinding;
        let fixture = Fixture::new(false);
        let binding = ServiceBinding {
            version: crate::aws_measurements::SERVICE_BINDING_VERSION,
            application_root_hash: "ab".repeat(32),
            tls_spki_sha256: BTreeMap::from([("proof.example.test".into(), "cd".repeat(32))]),
        };
        for approved in [true, false] {
            let pcr15 = if approved {
                binding.expected_pcr(&[0xef; 32]).unwrap().to_vec()
            } else {
                vec![0; 48]
            };
            let document = fixture.document(|fields| {
                replace(
                    fields,
                    "nitrotpm_pcrs",
                    Value::Map(vec![
                        (Value::Integer(4.into()), Value::Bytes(vec![4; 48])),
                        (Value::Integer(12.into()), Value::Bytes(vec![0; 48])),
                        (Value::Integer(15.into()), Value::Bytes(pcr15)),
                    ]),
                )
            });
            // Both documents have a valid signature. Only the approved profile
            // may pass; a valid provider signature alone does not authorize it.
            let claims = fixture.verify(&document).unwrap();
            assert_eq!(
                binding
                    .verify(
                        &claims,
                        &[4; 48],
                        &[0; 48],
                        &[0xab; 32],
                        "proof.example.test",
                        &[0xcd; 32]
                    )
                    .is_ok(),
                approved
            );
            assert!(binding
                .verify(
                    &claims,
                    &[4; 48],
                    &[0; 48],
                    &[0xab; 32],
                    "proof.example.test",
                    &[0; 32]
                )
                .is_err());
        }
    }

    #[test]
    fn another_snp_guest_cannot_reuse_the_signed_service_measurements() {
        use crate::aws_measurements::{ServiceBinding, SERVICE_BINDING_VERSION};
        let fixture = Fixture::new(false);
        let binding = ServiceBinding {
            version: SERVICE_BINDING_VERSION,
            application_root_hash: "ab".repeat(32),
            tls_spki_sha256: BTreeMap::from([("proof.example.test".into(), "cd".repeat(32))]),
        };
        let document = fixture.document(|fields| {
            replace(
                fields,
                "nitrotpm_pcrs",
                Value::Map(vec![
                    (Value::Integer(4.into()), Value::Bytes(vec![4; 48])),
                    (Value::Integer(12.into()), Value::Bytes(vec![0; 48])),
                    (
                        Value::Integer(15.into()),
                        Value::Bytes(binding.expected_pcr(&[0xef; 32]).unwrap().to_vec()),
                    ),
                ]),
            )
        });
        let check = |claims: &AuthenticatedDocument| {
            binding.verify(
                claims,
                &[4; 48],
                &[0; 48],
                &[0xab; 32],
                "proof.example.test",
                &[0xcd; 32],
            )
        };
        assert!(check(&fixture.verify(&document).unwrap()).is_ok());

        // Structural SNP fixture only; the hardware test supplies AMD-signed
        // reports. A different guest can commit the same document/challenge,
        // but its immutable REPORT_ID cannot satisfy the boot PCR15 binding.
        let mut other = AttestationReport::from_bytes(&snp(&document)).unwrap();
        other.report_id = [0x11; 32];
        let claims = verify_with_root(
            &document,
            &NONCE,
            &other.to_bytes().unwrap(),
            NOW_MS,
            fixture.root.clone(),
        )
        .unwrap();
        assert_eq!(claims.snp_report_id(), &[0x11; 32]);
        assert!(check(&claims)
            .unwrap_err()
            .to_string()
            .contains("PCR 15 does not match"));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let fixture = Fixture::new(false);
        let document = fixture.document(|_| {});
        let Value::Array(mut parts) = decode(&document).unwrap() else {
            panic!()
        };
        let Value::Bytes(signature) = &mut parts[3] else {
            panic!()
        };
        signature[0] ^= 1;
        assert!(fixture.verify(&encode(&Value::Array(parts))).is_err());
    }

    #[test]
    fn untrusted_and_expired_signing_certificates_are_rejected() {
        let fixture = Fixture::new(false);
        let document = fixture.document(|_| {});
        let other = Fixture::new(false);
        assert!(verify_with_root(&document, &NONCE, &snp(&document), NOW_MS, other.root).is_err());
        assert!(verify_document(&document, &NONCE, &snp(&document), NOW_MS).is_err());
        let expired = Fixture::new(true);
        assert!(expired.verify(&expired.document(|_| {})).is_err());
    }

    #[test]
    fn stale_and_future_signed_documents_are_rejected() {
        let fixture = Fixture::new(false);
        for timestamp in [0, NOW_MS - MAX_AGE_MS - 1, NOW_MS + MAX_FUTURE_SKEW_MS + 1] {
            let document = fixture
                .document(|fields| replace(fields, "timestamp", Value::Integer(timestamp.into())));
            assert!(fixture.verify(&document).is_err());
        }
    }

    #[test]
    fn duplicate_fields_and_enclave_pcr_maps_are_rejected() {
        let fixture = Fixture::new(false);
        let duplicate = fixture.document(|fields| {
            fields.push((Value::Text("nonce".into()), Value::Bytes(NONCE.to_vec())))
        });
        assert!(fixture.verify(&duplicate).is_err());
        let enclave = fixture.document(|fields| {
            fields
                .iter_mut()
                .find(|(key, _)| key == &Value::Text("nitrotpm_pcrs".into()))
                .unwrap()
                .0 = Value::Text("pcrs".into())
        });
        assert!(fixture.verify(&enclave).is_err());
    }

    #[test]
    fn invalid_pcr_values_and_duplicate_indices_are_rejected() {
        let fixture = Fixture::new(false);
        for entries in [
            vec![],
            vec![(Value::Integer(32.into()), Value::Bytes(vec![0; 32]))],
            vec![(Value::Integer(4.into()), Value::Bytes(vec![0; 31]))],
            vec![
                (Value::Integer(4.into()), Value::Bytes(vec![0; 32])),
                (Value::Integer(4.into()), Value::Bytes(vec![1; 32])),
            ],
        ] {
            let document =
                fixture.document(|fields| replace(fields, "nitrotpm_pcrs", Value::Map(entries)));
            assert!(fixture.verify(&document).is_err());
        }
    }

    #[test]
    fn parser_rejects_trailing_deep_and_oversized_input() {
        let fixture = Fixture::new(false);
        let mut document = fixture.document(|_| {});
        document.push(0);
        assert!(fixture.verify(&document).is_err());
        assert!(decode(&vec![0; MAX_DOCUMENT_BYTES + 1]).is_err());
        let mut nested = vec![0x81; 32];
        nested.push(0);
        assert!(decode(&nested).is_err());
    }

    #[test]
    fn header_algorithm_confusion_and_unprotected_headers_are_rejected() {
        let fixture = Fixture::new(false);
        let document = fixture.document(|_| {});
        let Value::Array(parts) = decode(&document).unwrap() else {
            panic!()
        };
        for (index, replacement) in [
            (
                0,
                Value::Bytes(encode(&Value::Map(vec![(
                    Value::Integer(1.into()),
                    Value::Integer((-7).into()),
                )]))),
            ),
            (
                1,
                Value::Map(vec![(
                    Value::Integer(1.into()),
                    Value::Integer((-35).into()),
                )]),
            ),
            (3, Value::Bytes(vec![0; 64])),
        ] {
            let mut changed = parts.clone();
            changed[index] = replacement;
            assert!(fixture.verify(&encode(&Value::Array(changed))).is_err());
        }
    }
}
