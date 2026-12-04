//! Direct SNP evidence and an AWS-signed NitroTPM document from local devices.
//!
//! This is an evidence collector, not an OS/app verifier. In particular, hashing
//! guest-supplied disk roots or TLS keys into report_data would not establish
//! that a trusted boot path measured them. The service binding uses PCR15;
//! hardware co-residence of the separate evidence sources remains unproven.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{bail, Context};
use attestation_server::aws_measurements::ServiceBinding;
use axum::extract::{Query, State};
use axum::Json;
use serde::Serialize;
use sev::firmware::guest::AttestationReport;
use sev::firmware::host::{CertTableEntry, CertType};
use sev::parser::ByteParser;
use tokio::sync::Semaphore;

use crate::aws_snp::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, REPORT_BYTES};
use crate::{validate_attestation_inputs, AttestationRequest, ClientPayload, ServerError};

const BINDING_DOMAIN: &[u8] = b"veritee-aws-snp-http-v2\0";
const MAX_NONCE_BYTES: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const REPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// A separate mode keeps AWS's signed PCR document distinct from Azure's
/// AK-certified TPM quote. Neither is interchangeable with the other.
#[derive(Debug, Serialize)]
pub(crate) struct ResponseStruct {
    version: &'static str,
    attestation: AttestationEvidence,
}

#[derive(Debug, Serialize)]
#[serde(tag = "mode", content = "evidence", rename_all = "snake_case")]
enum AttestationEvidence {
    AwsSevSnpNitroTpm {
        #[serde(with = "crate::base64")]
        report: Vec<u8>,
        certificates: Vec<Certificate>,
        #[serde(with = "crate::base64")]
        nitrotpm_document: Vec<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        service_binding: Option<ServiceBinding>,
        request: ClientPayload,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum CertificateKind {
    Ark,
    Ask,
    Vcek,
    Vlek,
}

#[derive(Debug, Serialize)]
struct Certificate {
    kind: CertificateKind,
    #[serde(with = "crate::base64")]
    der: Vec<u8>,
}

struct RawReport {
    report: Vec<u8>,
    certificates: Vec<CertTableEntry>,
    nitrotpm_document: Vec<u8>,
    service_binding: Option<ServiceBinding>,
}

trait ReportSource: Send + Sync {
    fn collect(&self, report_data: [u8; 64]) -> anyhow::Result<RawReport>;
}

struct GuestDevice;

impl ReportSource for GuestDevice {
    fn collect(&self, report_data: [u8; 64]) -> anyhow::Result<RawReport> {
        let service_binding = crate::aws_guest::current()?;
        let nitrotpm_document = attestation_server::nitro_tpm::collect(&report_data)?;
        let bound_data =
            attestation_server::nitro_tpm::snp_report_data(&report_data, &nitrotpm_document);
        let (report, certificates) = crate::aws_snp::collect_report(bound_data)?;
        Ok(RawReport {
            report,
            certificates,
            nitrotpm_document,
            service_binding,
        })
    }
}

/// One hardware request at a time, shared by HTTP and epoch-key refresh. Busy
/// callers get 503 rather than occupying async workers or an unbounded queue.
pub(crate) struct Collector {
    source: Arc<dyn ReportSource>,
    gate: Arc<Semaphore>,
}

impl Default for Collector {
    fn default() -> Self {
        Self {
            source: Arc::new(GuestDevice),
            gate: Arc::new(Semaphore::new(1)),
        }
    }
}

pub(crate) fn collector() -> Arc<Collector> {
    static COLLECTOR: OnceLock<Arc<Collector>> = OnceLock::new();
    COLLECTOR
        .get_or_init(|| Arc::new(Collector::default()))
        .clone()
}

fn request_inputs(
    nonce: Option<String>,
    payload: Option<String>,
) -> Result<ClientPayload, ServerError> {
    // Debug mode never relaxes client freshness for this backend.
    let (nonce, payload) = validate_attestation_inputs(nonce, payload, false)
        .map_err(|error| ServerError::BadRequest(error.to_owned()))?;
    let nonce = nonce.expect("validated nonce-bound inputs");
    if nonce.len() > MAX_NONCE_BYTES
        || payload
            .as_ref()
            .is_some_and(|p| p.len() > MAX_PAYLOAD_BYTES)
    {
        return Err(ServerError::BadRequest(
            "nonce exceeds 256 bytes or payload exceeds 16384 bytes".into(),
        ));
    }
    Ok(ClientPayload { nonce, payload })
}

/// Keep the v2 client-challenge encoding: domain label, then UTF-8 JSON with
/// nonce followed by payload when present. Evidence v3 changes the association:
/// Nitro signs first, then SNP binds the challenge and exact document SHA-256.
fn report_data(request: &ClientPayload) -> [u8; 64] {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA512);
    hash.update(BINDING_DOMAIN);
    hash.update(&serde_json::to_vec(request).expect("string-only request serializes"));
    hash.finish()
        .as_ref()
        .try_into()
        .expect("SHA-512 is 64 bytes")
}

impl Collector {
    async fn attest(&self, request: ClientPayload) -> Result<ResponseStruct, ServerError> {
        let permit = self.gate.clone().try_acquire_owned().map_err(|_| {
            ServerError::ServiceUnavailable("AWS attestation collector is busy; retry later".into())
        })?;
        let source = self.source.clone();
        let expected = report_data(&request);
        let task = tokio::task::spawn_blocking(move || {
            // Keep the permit in the blocking task. An HTTP cancellation or
            // timeout must not allow a second ioctl while the first still runs.
            let _permit = permit;
            let raw = source.collect(expected)?;
            assemble(raw, request, &expected)
        });
        match tokio::time::timeout(REPORT_TIMEOUT, task).await {
            Ok(Ok(Ok(response))) => Ok(response),
            result => {
                log::error!("AWS attestation collection failed: {result:?}");
                Err(ServerError::ServiceUnavailable(
                    "could not collect fresh AWS SNP and NitroTPM evidence".into(),
                ))
            }
        }
    }
}

fn assemble(
    raw: RawReport,
    request: ClientPayload,
    expected: &[u8; 64],
) -> anyhow::Result<ResponseStruct> {
    if raw.report.len() != REPORT_BYTES {
        bail!("unexpected SNP report length");
    }
    if raw.nitrotpm_document.is_empty() || raw.nitrotpm_document.len() > 64 * 1024 {
        bail!("missing or oversized NitroTPM document");
    }
    let report = AttestationReport::from_bytes(&raw.report).context("parse SNP report")?;
    if !matches!(report.version, 2 | 3 | 5) {
        bail!("unsupported SNP report version");
    }
    let bound_data =
        attestation_server::nitro_tpm::snp_report_data(expected, &raw.nitrotpm_document);
    if report.report_data != bound_data || report.vmpl != 0 || report.sig_algo != 1 {
        bail!("SNP report does not match the request, VMPL or signing algorithm");
    }
    let leaf = match report.key_info.signing_key() {
        0 => CertificateKind::Vcek,
        1 => CertificateKind::Vlek,
        _ => bail!("unsupported SNP endorsement key"),
    };
    if raw.certificates.len() > MAX_CERTIFICATES {
        bail!("too many certificate-table entries");
    }
    let mut certificates: Vec<Certificate> = Vec::new();
    for certificate in raw.certificates {
        let kind = match certificate.cert_type {
            CertType::ARK => CertificateKind::Ark,
            CertType::ASK => CertificateKind::Ask,
            CertType::VCEK => CertificateKind::Vcek,
            CertType::VLEK => CertificateKind::Vlek,
            _ => continue,
        };
        if certificate.data.is_empty()
            || certificate.data.len() > MAX_CERTIFICATE_BYTES
            || certificates.iter().any(|entry| entry.kind == kind)
        {
            bail!("invalid or duplicate SNP certificate-table entry");
        }
        certificates.push(Certificate {
            kind,
            der: certificate.data,
        });
    }
    if !certificates.iter().any(|entry| entry.kind == leaf) {
        bail!("certificate table lacks the report's endorsement certificate");
    }
    // Certificate bytes are untrusted evidence. The client must validate the
    // SNP signature/TCB and chain to independently configured AMD roots, and
    // verify the NitroTPM document against the pinned AWS root and its own
    // challenge. The cross-reference does not alone prove hardware co-residence.
    Ok(ResponseStruct {
        version: "3",
        attestation: AttestationEvidence::AwsSevSnpNitroTpm {
            report: raw.report,
            certificates,
            nitrotpm_document: raw.nitrotpm_document,
            service_binding: raw.service_binding,
            request,
        },
    })
}

pub(crate) async fn get_attestation(
    State(collector): State<Arc<Collector>>,
    Query(request): Query<AttestationRequest>,
) -> Result<Json<ResponseStruct>, ServerError> {
    if request.binary_bios_measurements.unwrap_or(false) {
        return Err(ServerError::BadRequest(
            "binary boot event logs are not available in this AWS profile".into(),
        ));
    }
    let request = request_inputs(request.nonce, request.payload)?;
    collector.attest(request).await.map(Json)
}

pub(crate) async fn generate_attestation(
    nonce: Option<String>,
    payload: Option<String>,
) -> anyhow::Result<ResponseStruct> {
    let request = request_inputs(nonce, payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    collector()
        .attest(request)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::b64::prelude::*;
    use std::sync::Mutex;

    fn request(nonce: &str, payload: Option<&str>) -> ClientPayload {
        request_inputs(Some(nonce.into()), payload.map(str::to_owned)).unwrap()
    }

    fn raw(data: [u8; 64]) -> RawReport {
        let report = AttestationReport {
            version: 2,
            report_data: attestation_server::nitro_tpm::snp_report_data(&data, &[4, 5, 6]),
            sig_algo: 1,
            chip_id: [1; 64],
            ..Default::default()
        };
        RawReport {
            report: report.to_bytes().unwrap().to_vec(),
            // Structural collector fixture, not signature-validation evidence.
            certificates: vec![CertTableEntry {
                cert_type: CertType::VCEK,
                data: vec![1, 2, 3],
            }],
            nitrotpm_document: vec![4, 5, 6],
            service_binding: None,
        }
    }

    #[derive(Default)]
    struct RecordingSource(Mutex<Vec<[u8; 64]>>);

    impl ReportSource for RecordingSource {
        fn collect(&self, data: [u8; 64]) -> anyhow::Result<RawReport> {
            self.0.lock().unwrap().push(data);
            Ok(raw(data))
        }
    }

    fn test_collector(source: Arc<dyn ReportSource>) -> Arc<Collector> {
        Arc::new(Collector {
            source,
            gate: Arc::new(Semaphore::new(1)),
        })
    }

    #[test]
    fn requires_bounded_nonce_bound_requests() {
        for nonce in [
            None,
            Some("".into()),
            Some("  ".into()),
            Some("a".repeat(257)),
        ] {
            assert!(request_inputs(nonce, None).is_err());
        }
        assert!(request_inputs(None, Some("payload".into())).is_err());
        assert!(request_inputs(Some("nonce".into()), Some("x".repeat(16385))).is_err());
        assert!(request_inputs(Some("n".repeat(256)), Some("x".repeat(16384))).is_ok());
    }

    #[test]
    fn binding_covers_nonce_and_payload_and_preserves_absence() {
        let value = request("nonce", Some("payload"));
        let binding = report_data(&value);
        assert_eq!(BASE64_STANDARD.encode(binding), "2KoHyeLXK1GOQSFkcY9XOEFgTLhy8/Ts5TnNfGc+ZhUPoOguV6V8chF1bMpLGBz20oCqQ/Jr7UDrt64T48+m/A==");
        // Independent Python hashlib/json vector covers UTF-8 and escaping.
        assert_eq!(BASE64_STANDARD.encode(report_data(&request("nonce-π", Some("payload-☃\n\"")))), "k74gFz4MB8D07Px2yFBmIwENwpJX+tCyO+zC1WIjW0OqbRGMhI82uuCGGO8SWjq44zoGjVa2yXJq11ZSpGACBQ==");
        assert_ne!(binding, report_data(&request("other", Some("payload"))));
        assert_ne!(binding, report_data(&request("nonce", Some("other"))));
        assert_ne!(binding, report_data(&request("nonce", None)));
        assert_eq!(
            report_data(&request("nonce", Some(""))),
            report_data(&request("nonce", None))
        );
    }

    #[test]
    fn rejects_wrong_report_binding_vmpl_algorithm_and_missing_leaf() {
        let value = request("nonce", Some("payload"));
        let data = report_data(&value);
        assert!(assemble(raw([0; 64]), value.clone(), &data).is_err());
        for (offset, number) in [(0x30, 1_u32), (0x34, 2_u32), (0x48, 28_u32)] {
            let mut evidence = raw(data);
            evidence.report[offset..offset + 4].copy_from_slice(&number.to_le_bytes());
            assert!(assemble(evidence, value.clone(), &data).is_err());
        }
        let mut evidence = raw(data);
        evidence.certificates.clear();
        assert!(assemble(evidence, value.clone(), &data).is_err());
        let mut evidence = raw(data);
        evidence.report.pop();
        assert!(assemble(evidence, value.clone(), &data).is_err());
        for document in [vec![], vec![0; 64 * 1024 + 1]] {
            let mut evidence = raw(data);
            evidence.nitrotpm_document = document;
            assert!(assemble(evidence, value.clone(), &data).is_err());
        }
        let mut evidence = raw(data);
        evidence.nitrotpm_document[0] ^= 1;
        assert!(assemble(evidence, value.clone(), &data).is_err());
    }

    #[test]
    fn returns_a_distinct_aws_shape_and_retains_vlek_bytes() {
        let value = request("nonce", Some("payload"));
        let data = report_data(&value);
        let mut evidence = raw(data);
        evidence.report[0x48..0x4c].copy_from_slice(&4_u32.to_le_bytes());
        evidence.certificates[0].cert_type = CertType::VLEK;
        let response = serde_json::to_value(assemble(evidence, value, &data).unwrap()).unwrap();
        assert_eq!(response["version"], "3");
        assert_eq!(response["attestation"]["mode"], "aws_sev_snp_nitro_tpm");
        assert_eq!(
            response["attestation"]["evidence"]["nitrotpm_document"],
            "BAUG"
        );
        assert_eq!(
            response["attestation"]["evidence"]["certificates"][0]["kind"],
            "vlek"
        );
        assert_eq!(
            response["attestation"]["evidence"]["certificates"][0]["der"],
            "AQID"
        );
        for name in ["msg", "sig", "pcr"] {
            assert!(response.get(name).is_none());
        }
        assert!(response["attestation"]["evidence"]
            .get("runtime_data")
            .is_none());
    }

    #[test]
    fn collects_version_five_with_masked_chip_id() {
        let value = request("nonce", None);
        let data = report_data(&value);
        let mut evidence = raw(data);
        let report = AttestationReport {
            version: 5,
            sig_algo: 1,
            key_info: 4_u32.into(),
            report_data: attestation_server::nitro_tpm::snp_report_data(
                &data,
                &evidence.nitrotpm_document,
            ),
            cpuid_fam_id: Some(0x19),
            cpuid_mod_id: Some(1),
            cpuid_step: Some(1),
            launch_mit_vector: Some(0),
            current_mit_vector: Some(0),
            ..Default::default()
        };
        evidence.report = report.to_bytes().unwrap().to_vec();
        evidence.certificates[0].cert_type = CertType::VLEK;
        assert!(assemble(evidence, value, &data).is_ok());
    }

    #[test]
    fn rejects_duplicate_empty_and_oversized_certificates() {
        let value = request("nonce", None);
        let data = report_data(&value);
        for size in [0, MAX_CERTIFICATE_BYTES + 1] {
            let mut evidence = raw(data);
            evidence.certificates[0].data = vec![0; size];
            assert!(assemble(evidence, value.clone(), &data).is_err());
        }
        let mut evidence = raw(data);
        evidence.certificates.push(evidence.certificates[0].clone());
        assert!(assemble(evidence, value, &data).is_err());
    }

    #[tokio::test]
    async fn http_rejects_bad_requests_before_hardware_and_collects_each_challenge() {
        let source = Arc::new(RecordingSource::default());
        let app = axum::Router::new()
            .route("/", axum::routing::get(get_attestation))
            .with_state(test_collector(source.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for query in [
            "",
            "?payload=body",
            "?nonce=n&binary_bios_measurements=true",
        ] {
            assert_eq!(
                client
                    .get(format!("{url}/{query}"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                400
            );
        }
        assert!(source.0.lock().unwrap().is_empty());
        for nonce in ["first", "second"] {
            let response = client
                .get(format!("{url}/?nonce={nonce}&payload=body"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
            let json: serde_json::Value = response.json().await.unwrap();
            let encoded = json["attestation"]["evidence"]["report"].as_str().unwrap();
            let report =
                AttestationReport::from_bytes(&BASE64_STANDARD.decode(encoded).unwrap()).unwrap();
            assert_eq!(
                report.report_data,
                attestation_server::nitro_tpm::snp_report_data(
                    &report_data(&request(nonce, Some("body"))),
                    &BASE64_STANDARD
                        .decode(
                            json["attestation"]["evidence"]["nitrotpm_document"]
                                .as_str()
                                .unwrap()
                        )
                        .unwrap()
                )
            );
        }
        assert_eq!(source.0.lock().unwrap().len(), 2);
        server.abort();
    }

    #[tokio::test]
    async fn collection_failure_releases_gate_and_returns_no_partial_evidence() {
        struct FailingSource;
        impl ReportSource for FailingSource {
            fn collect(&self, _: [u8; 64]) -> anyhow::Result<RawReport> {
                anyhow::bail!("device unavailable")
            }
        }
        let collector = test_collector(Arc::new(FailingSource));
        for _ in 0..2 {
            let error = collector.attest(request("nonce", None)).await.unwrap_err();
            let response = axum::response::IntoResponse::into_response(error);
            assert_eq!(response.status(), 503);
            assert_eq!(collector.gate.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn cancellation_keeps_hardware_gate_until_ioctl_finishes() {
        struct BlockingSource {
            entered: tokio::sync::Notify,
            release: (Mutex<bool>, std::sync::Condvar),
        }
        impl ReportSource for BlockingSource {
            fn collect(&self, data: [u8; 64]) -> anyhow::Result<RawReport> {
                self.entered.notify_one();
                let (lock, condvar) = &self.release;
                let released = lock.lock().unwrap();
                let (released, timeout) = condvar
                    .wait_timeout_while(released, Duration::from_secs(5), |v| !*v)
                    .unwrap();
                anyhow::ensure!(
                    *released && !timeout.timed_out(),
                    "test collector not released"
                );
                Ok(raw(data))
            }
        }
        let source = Arc::new(BlockingSource {
            entered: tokio::sync::Notify::new(),
            release: (Mutex::new(false), std::sync::Condvar::new()),
        });
        let collector = test_collector(source.clone());
        let first = tokio::spawn({
            let collector = collector.clone();
            async move { collector.attest(request("first", None)).await }
        });
        source.entered.notified().await;
        first.abort();
        assert!(matches!(
            collector.attest(request("second", None)).await,
            Err(ServerError::ServiceUnavailable(_))
        ));
        *source.release.0.lock().unwrap() = true;
        source.release.1.notify_one();
        let permit = tokio::time::timeout(Duration::from_secs(2), collector.gate.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
        assert!(collector.attest(request("third", None)).await.is_ok());
    }
}
