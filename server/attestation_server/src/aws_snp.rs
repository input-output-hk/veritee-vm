//! Bounded Linux SNP extended-report collection.
//!
//! The pinned sev library's extended-report helper parses certificate offsets
//! through raw pointers. Certificate tables come from the untrusted host, so
//! use the kernel UAPI with a fixed buffer and parse that buffer with checked
//! slices. No server memory outside that buffer can become certificate evidence.
//!
//! ABI: Linux v6.14 include/uapi/linux/sev-guest.h (the pinned AWS kernel line).

use std::{fs::File, os::fd::AsRawFd};

use anyhow::{bail, ensure, Context};
use ring::rand::{SecureRandom, SystemRandom};
use sev::firmware::guest::AttestationReport;
use sev::firmware::host::{CertTableEntry, CertType};
use sev::parser::ByteParser;

// Linux v6.14 get_ext_report() rejects certificates larger than
// SEV_FW_BLOB_MAX_SIZE (include/linux/psp-sev.h), even if memory is available.
const MAX_CERT_TABLE_BYTES: usize = 16 * 1024;
pub(crate) const MAX_CERTIFICATES: usize = 16;
pub(crate) const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;
const ENTRY_BYTES: usize = 24;
pub(crate) const REPORT_BYTES: usize = 1184;

/// Read this guest's firmware-assigned identity over the kernel's authenticated
/// SNP guest-request channel. No caller-supplied identity is measured at boot.
pub(crate) fn local_guest_id() -> anyhow::Result<[u8; 32]> {
    let mut challenge = [0; 64];
    SystemRandom::new()
        .fill(&mut challenge)
        .map_err(|_| anyhow::anyhow!("generate local SNP identity challenge"))?;
    let (bytes, _) = collect_report(challenge)?;
    let report =
        AttestationReport::from_bytes(&bytes).context("parse local SNP identity report")?;
    ensure!(
        matches!(report.version, 2 | 3 | 5)
            && report.vmpl == 0
            && report.sig_algo == 1
            && report.report_data == challenge,
        "local SNP identity report has an unexpected profile or challenge"
    );
    Ok(report.report_id)
}

#[repr(C)]
struct ReportRequest {
    user_data: [u8; 64],
    vmpl: u32,
    reserved: [u8; 28],
}

#[repr(C)]
struct ExtendedRequest {
    data: ReportRequest,
    certs_address: u64,
    certs_len: u32,
    reserved: u32,
}

#[repr(C)]
struct GuestIoctl {
    message_version: u8,
    reserved: [u8; 7],
    request_data: u64,
    response_data: u64,
    exitinfo2: u64,
}

#[repr(C, align(4096))]
struct CertificateBuffer([u8; MAX_CERT_TABLE_BYTES]);

const _: () = {
    assert!(std::mem::size_of::<ReportRequest>() == 96);
    assert!(std::mem::size_of::<ExtendedRequest>() == 112);
    assert!(std::mem::size_of::<GuestIoctl>() == 32);
    assert!(std::mem::offset_of!(GuestIoctl, request_data) == 8);
    assert!(std::mem::offset_of!(GuestIoctl, response_data) == 16);
    assert!(std::mem::offset_of!(GuestIoctl, exitinfo2) == 24);
};

pub(crate) fn collect_report(
    report_data: [u8; 64],
) -> anyhow::Result<(Vec<u8>, Vec<CertTableEntry>)> {
    let device = File::open("/dev/sev-guest").context("open /dev/sev-guest")?;
    let mut certificates = Box::new(CertificateBuffer([0; MAX_CERT_TABLE_BYTES]));
    let mut response = [0_u8; 4000];
    let mut request = ExtendedRequest {
        data: ReportRequest {
            user_data: report_data,
            vmpl: 0,
            reserved: [0; 28],
        },
        certs_address: certificates.0.as_mut_ptr() as u64,
        certs_len: MAX_CERT_TABLE_BYTES as u32,
        reserved: 0,
    };
    let mut message = GuestIoctl {
        message_version: 1,
        reserved: [0; 7],
        request_data: (&mut request as *mut ExtendedRequest) as u64,
        response_data: response.as_mut_ptr() as u64,
        exitinfo2: 0,
    };
    // SAFETY: the ABI sizes/offsets are asserted above. All pointer fields name
    // live initialized writable buffers with the advertised sizes. The ioctl
    // is synchronous; none are moved/dropped until it returns. Returned host
    // addresses are never dereferenced, and host lengths cannot resize buffers.
    let result = unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            libc::_IOWR::<GuestIoctl>(b'S' as u32, 2) as libc::c_ulong,
            &mut message as *mut GuestIoctl,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error()).context("SNP_GET_EXT_REPORT");
    }
    ensure!(
        message.exitinfo2 == 0,
        "SNP firmware/VMM error: {:#x}",
        message.exitinfo2
    );
    ensure!(read_u32(&response[..4]) == 0, "SNP report response failed");
    ensure!(
        read_u32(&response[4..8]) as usize == REPORT_BYTES,
        "invalid SNP response size"
    );
    let length = request.certs_len as usize;
    ensure!(
        length <= MAX_CERT_TABLE_BYTES,
        "host certificate table exceeds limit"
    );
    Ok((
        response[32..32 + REPORT_BYTES].to_vec(),
        parse_certificate_table(&certificates.0[..length])?,
    ))
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("fixed-width UAPI field"))
}

fn parse_certificate_table(bytes: &[u8]) -> anyhow::Result<Vec<CertTableEntry>> {
    ensure!(
        bytes.len() <= MAX_CERT_TABLE_BYTES,
        "oversized certificate table"
    );
    let mut descriptors = Vec::new();
    for index in 0..=MAX_CERTIFICATES {
        let start = index * ENTRY_BYTES;
        let header = bytes
            .get(start..start + ENTRY_BYTES)
            .context("truncated certificate table")?;
        let kind = CertType::from_bytes(&header[..16]).context("invalid certificate GUID")?;
        if kind == CertType::Empty {
            ensure!(
                header.iter().all(|b| *b == 0),
                "invalid certificate-table terminator"
            );
            return extract_certificates(bytes, descriptors, start + ENTRY_BYTES);
        }
        ensure!(
            index < MAX_CERTIFICATES,
            "too many certificate-table entries"
        );
        let offset = read_u32(&header[16..20]) as usize;
        let length = read_u32(&header[20..24]) as usize;
        ensure!(
            length > 0 && length <= MAX_CERTIFICATE_BYTES,
            "invalid certificate size"
        );
        let end = offset
            .checked_add(length)
            .context("certificate range overflow")?;
        ensure!(end <= bytes.len(), "certificate outside supplied buffer");
        descriptors.push((kind, offset..end));
    }
    bail!("missing certificate-table terminator")
}

fn extract_certificates(
    bytes: &[u8],
    descriptors: Vec<(CertType, std::ops::Range<usize>)>,
    table_end: usize,
) -> anyhow::Result<Vec<CertTableEntry>> {
    for (index, (kind, range)) in descriptors.iter().enumerate() {
        ensure!(
            range.start >= table_end,
            "certificate overlaps table headers"
        );
        for (previous_kind, previous_range) in &descriptors[..index] {
            ensure!(kind != previous_kind, "duplicate certificate GUID");
            ensure!(
                range.start >= previous_range.end || previous_range.start >= range.end,
                "overlapping certificate ranges"
            );
        }
    }
    descriptors
        .into_iter()
        .map(|(cert_type, range)| {
            let data = bytes
                .get(range)
                .context("invalid certificate range")?
                .to_vec();
            Ok(CertTableEntry { cert_type, data })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(entries: &[(CertType, &[u8])]) -> Vec<u8> {
        let mut bytes = vec![0; (entries.len() + 1) * ENTRY_BYTES];
        for (index, (kind, data)) in entries.iter().enumerate() {
            let header = index * ENTRY_BYTES;
            let offset = bytes.len() as u32;
            bytes[header..header + 16].copy_from_slice(&kind.to_bytes().unwrap());
            bytes[header + 16..header + 20].copy_from_slice(&offset.to_le_bytes());
            bytes[header + 20..header + 24].copy_from_slice(&(data.len() as u32).to_le_bytes());
            bytes.extend_from_slice(data);
        }
        bytes
    }

    #[test]
    fn kernel_ioctl_number_matches_x86_64_uapi() {
        assert_eq!(libc::_IOWR::<GuestIoctl>(b'S' as u32, 2), 0xc0205302);
    }

    #[test]
    fn certificate_buffer_matches_kernel_blob_limit() {
        // Known ABI limit, separate from the parser's per-certificate bounds.
        assert_eq!(std::mem::size_of::<CertificateBuffer>(), 0x4000);
        assert_eq!(std::mem::align_of::<CertificateBuffer>(), 4096);
    }

    #[test]
    fn parses_only_bytes_inside_the_supplied_table() {
        let bytes = table(&[(CertType::VLEK, b"vlek"), (CertType::ASK, b"asvk")]);
        let entries = parse_certificate_table(&bytes).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].cert_type, CertType::VLEK);
        assert_eq!(entries[0].data, b"vlek");
        assert_eq!(entries[1].data, b"asvk");
    }

    #[test]
    fn rejects_offsets_lengths_and_ranges_before_copying() {
        let good = table(&[(CertType::VLEK, b"vlek")]);
        for (field, value) in [
            (16, u32::MAX),
            (16, 24),
            (20, 0),
            (20, u32::MAX),
            (20, 17_000),
        ] {
            let mut bad = good.clone();
            bad[field..field + 4].copy_from_slice(&value.to_le_bytes());
            assert!(parse_certificate_table(&bad).is_err());
        }
        assert!(parse_certificate_table(&good[..23]).is_err());
        let mut no_terminator = good.clone();
        no_terminator[24..40].copy_from_slice(&CertType::ASK.to_bytes().unwrap());
        assert!(parse_certificate_table(&no_terminator).is_err());
        let mut bad_terminator = good;
        bad_terminator[40] = 1;
        assert!(parse_certificate_table(&bad_terminator).is_err());
    }

    #[test]
    fn rejects_aliasing_duplicate_and_oversized_tables() {
        let mut overlapping = table(&[(CertType::VLEK, b"vlek"), (CertType::ASK, b"asvk")]);
        let start = overlapping[16..20].to_vec();
        overlapping[40..44].copy_from_slice(&start);
        assert!(parse_certificate_table(&overlapping).is_err());
        let duplicate = table(&[(CertType::VLEK, b"one"), (CertType::VLEK, b"two")]);
        assert!(parse_certificate_table(&duplicate).is_err());
        assert!(parse_certificate_table(&vec![0; MAX_CERT_TABLE_BYTES + 1]).is_err());
    }
}
