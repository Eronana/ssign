//! Step 3b — the local Authenticode work, all cross-platform (no Windows APIs).
//!
//! - `pe_hash`  : Authenticode SHA-256 of a PE.
//! - `prepare`  : build the SpcIndirectData + signed attributes and return the
//!   SHA-256 that Certum must sign (over the signed attrs).
//! - `finalize` : wrap [attrs + signature + cert] into a PKCS#7 SignedData and
//!   splice it into the PE's certificate table (`finalize_with_certs` also
//!   embeds additional certificates, e.g. a cross certificate).

use crate::asn1;
use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use std::path::Path;

// ---- OIDs -----------------------------------------------------------------
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_PKCS7_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_SPC_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
const OID_SPC_STATEMENT_TYPE: &str = "1.3.6.1.4.1.311.2.1.11";
const OID_SPC_SP_OPUS_INFO: &str = "1.3.6.1.4.1.311.2.1.12";
const OID_SPC_INDIVIDUAL: &str = "1.3.6.1.4.1.311.2.1.21";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
const OID_TIMESTAMP_TOKEN: &str = "1.3.6.1.4.1.311.3.3.1";

/// The `SpcAttributeTypeAndOptionalValue` is identical for every PE signature
/// (SPC_PE_IMAGE_DATA + the "<<<Obsolete>>>" moniker); captured verbatim.
const SPC_ATTR_CONST: &[u8] = &[
    0x30, 0x34, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f, 0x30, 0x26,
    0x03, 0x02, 0x07, 0x80, 0xa0, 0x20, 0xa2, 0x1e, 0x80, 0x1c, 0x00, 0x3c, 0x00, 0x3c, 0x00, 0x3c,
    0x00, 0x4f, 0x00, 0x62, 0x00, 0x73, 0x00, 0x6f, 0x00, 0x6c, 0x00, 0x65, 0x00, 0x74, 0x00, 0x65,
    0x00, 0x3e, 0x00, 0x3e, 0x00, 0x3e,
];

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

// ---- PE hashing -----------------------------------------------------------

fn u32le(b: &[u8], off: usize) -> Result<u32> {
    let s = b.get(off..off + 4).context("PE truncated")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

struct PeLayout {
    checksum_off: usize,
    sec_dir_entry_off: usize,
    cert_table_off: usize,
    cert_table_size: usize,
}

fn pe_layout(pe: &[u8]) -> Result<PeLayout> {
    if pe.get(..2) != Some(b"MZ") {
        bail!("not a PE (no MZ signature)");
    }
    let pe_off = u32le(pe, 0x3c)? as usize;
    if pe.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        bail!("not a PE (no PE signature)");
    }
    let opt_off = pe_off + 24;
    let is_pe32plus = match pe.get(opt_off..opt_off + 2).context("PE truncated")? {
        [0x0b, 0x01] => false,
        [0x0b, 0x02] => true,
        _ => bail!("unknown optional-header magic"),
    };
    let checksum_off = opt_off + 64;
    let data_dir_off = opt_off + if is_pe32plus { 112 } else { 96 };
    let sec_dir_entry_off = data_dir_off + 4 * 8;
    Ok(PeLayout {
        checksum_off,
        sec_dir_entry_off,
        cert_table_off: u32le(pe, sec_dir_entry_off)? as usize,
        cert_table_size: u32le(pe, sec_dir_entry_off + 4)? as usize,
    })
}

/// Compute the Authenticode SHA-256 hash of a PE image.
pub fn pe_hash(pe: &[u8]) -> Result<[u8; 32]> {
    let l = pe_layout(pe)?;
    let (cert_start, cert_end) = if l.cert_table_size == 0 {
        (pe.len(), pe.len())
    } else {
        let cert_end = l
            .cert_table_off
            .checked_add(l.cert_table_size)
            .context("certificate table length overflows")?;
        if l.cert_table_off > pe.len() || cert_end > pe.len() {
            bail!("certificate table lies outside the PE file");
        }
        // The hash covers the headers up to the security directory entry and
        // then stops at the table: a table said to start inside the headers
        // would make that range run backwards.
        if l.cert_table_off < l.sec_dir_entry_off + 8 {
            bail!("certificate table overlaps the PE headers");
        }
        (l.cert_table_off, cert_end)
    };
    let mut h = Sha256::new();
    h.update(&pe[..l.checksum_off]);
    h.update(&pe[l.checksum_off + 4..l.sec_dir_entry_off]);
    h.update(&pe[l.sec_dir_entry_off + 8..cert_start]);
    if cert_end < pe.len() {
        h.update(&pe[cert_end..]);
    }
    // An unsigned file is zero-padded to an 8-byte boundary by embed() before the
    // certificate table is appended, and that padding falls inside the region
    // Windows hashes. It must be hashed here too, or every PE whose length is not
    // already a multiple of 8 gets a digest Windows disagrees with.
    if l.cert_table_size == 0 {
        let pad = (8 - (pe.len() % 8)) % 8;
        h.update(&[0u8; 8][..pad]);
    }
    Ok(h.finalize().into())
}

// ---- prepare / finalize ---------------------------------------------------

/// The Certum intermediates that issue SimplySign code signing certificates:
/// "Code Signing 2021 CA" (standard) and "Extended Validation Code Signing
/// 2021 CA" (EV). The one that issued the signing certificate is embedded, so
/// the chain to the (widely trusted) root is complete in the signature itself.
/// Windows does not fetch a missing intermediate for the UAC prompt, which
/// then shows "Unknown publisher".
const INTERMEDIATES_DER: &[&[u8]] = &[
    include_bytes!("certs/ccsca2021.der"),
    include_bytes!("certs/cevcsca2021.der"),
];

/// The embedded intermediate whose subject is `issuer_der` (the DER-encoded
/// issuer Name of the signing certificate), if any.
fn intermediate_for(issuer_der: &[u8]) -> Option<&'static [u8]> {
    INTERMEDIATES_DER.iter().copied().find(|der| {
        x509_cert::Certificate::from_der(der)
            .ok()
            .and_then(|c| c.tbs_certificate().subject().to_der().ok())
            .is_some_and(|subject| subject == issuer_der)
    })
}

/// Decode a PEM certificate to DER (pass-through if already DER).
pub fn pem_to_der(cert: &[u8]) -> Result<Vec<u8>> {
    if cert.starts_with(b"-----BEGIN") {
        let pem = std::str::from_utf8(cert).context("certificate PEM not UTF-8")?;
        Ok(der::Document::from_pem(pem)
            .context("decoding certificate PEM")?
            .1
            .into_vec())
    } else {
        Ok(cert.to_vec())
    }
}

/// The X.509 certificates in `bytes`, each as its original DER encoding: a
/// single DER certificate, or every block of a PEM file. Text around the PEM
/// blocks is ignored, as OpenSSL does; a block that is not a `CERTIFICATE`, or
/// does not parse as one, is an error, and so is a file with no certificate.
pub fn parse_certificates(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const END: &[u8] = b"-----END ";
    const DASHES: &[u8] = b"-----";

    let der_error = match x509_cert::Certificate::from_der(bytes) {
        Ok(_) => return Ok(vec![bytes.to_vec()]),
        Err(e) => e,
    };
    let mut certs = Vec::new();
    let mut rest = bytes;
    while let Some(start) = find(rest, BEGIN) {
        let n = certs.len() + 1;
        let block = &rest[start..];
        // The block runs through the closing dashes of its "-----END <label>-----".
        let end = find(block, END)
            .with_context(|| format!("PEM block {n} has no -----END line"))?
            + END.len();
        let len = find(&block[end..], DASHES)
            .with_context(|| format!("PEM block {n} has an unterminated -----END line"))?
            + end
            + DASHES.len();
        let mut decoder = der::pem::Decoder::new_detect_wrap(&block[..len])
            .map_err(|e| anyhow!("PEM block {n} is malformed: {e}"))?;
        let label = decoder.type_label();
        if label != "CERTIFICATE" {
            bail!("PEM block {n} is a {label}, not a CERTIFICATE");
        }
        let mut der = Vec::new();
        decoder
            .decode_to_end(&mut der)
            .map_err(|e| anyhow!("PEM block {n} is not valid base64: {e}"))?;
        x509_cert::Certificate::from_der(&der)
            .with_context(|| format!("PEM block {n} is not an X.509 certificate"))?;
        certs.push(der);
        rest = &block[len..];
    }
    if certs.is_empty() {
        return Err(anyhow::Error::new(der_error)
            .context("neither a PEM file with a CERTIFICATE nor a DER X.509 certificate"));
    }
    Ok(certs)
}

/// [`parse_certificates`] on the file at `path`; errors name the file.
pub fn load_certificates(path: &Path) -> Result<Vec<Vec<u8>>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading certificate file {}", path.display()))?;
    parse_certificates(&bytes)
        .with_context(|| format!("no usable certificate in {}", path.display()))
}

/// The offset of the first `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Everything needed to finish a signature once Certum returns the RSA bytes.
pub struct Prepared {
    /// SHA-256 over the DER-encoded signed attributes — this is what Certum signs.
    pub to_be_signed: [u8; 32],
    /// The whole file bytes (an already-signed file is refused by `embed`).
    pe: Vec<u8>,
    /// SpcIndirectData eContent (full SEQUENCE).
    spc_indirect: Vec<u8>,
    /// Signed attributes, encoded as a SET OF (0x31) — hashed and embedded.
    signed_attrs_set: Vec<u8>,
}

/// Build the SpcIndirectData and signed attributes for `pe`, returning the
/// digest Certum must sign plus the context needed to finalize.
pub fn prepare(
    pe: &[u8],
    name: Option<&str>,
    url: Option<&str>,
    signing_time: &str,
) -> Result<Prepared> {
    let h_pe = pe_hash(pe)?;

    // SpcIndirectDataContent = SEQUENCE { SpcAttr(const), DigestInfo(sha256, H_pe) }
    let digest_info = asn1::seq(&[
        &asn1::seq(&[&asn1::oid(OID_SHA256), &asn1::null()]),
        &asn1::octet_string(&h_pe),
    ]);
    let mut spc_content = SPC_ATTR_CONST.to_vec();
    spc_content.extend_from_slice(&digest_info);
    let spc_indirect = asn1::tlv(0x30, &spc_content);
    // Authenticode quirk: messageDigest is the hash of the SEQUENCE *content*.
    let message_digest = sha256(&spc_content);

    // Signed attributes (each: SEQUENCE { OID, SET { value } }).
    let mut attrs: Vec<Vec<u8>> = vec![
        asn1::seq(&[
            &asn1::oid(OID_CONTENT_TYPE),
            &asn1::set(&[&asn1::oid(OID_SPC_INDIRECT_DATA)]),
        ]),
        asn1::seq(&[
            &asn1::oid(OID_SIGNING_TIME),
            &asn1::set(&[&asn1::utc_time(signing_time)]),
        ]),
        asn1::seq(&[
            &asn1::oid(OID_SPC_STATEMENT_TYPE),
            &asn1::set(&[&asn1::seq(&[&asn1::oid(OID_SPC_INDIVIDUAL)])]),
        ]),
        asn1::seq(&[
            &asn1::oid(OID_MESSAGE_DIGEST),
            &asn1::set(&[&asn1::octet_string(&message_digest)]),
        ]),
    ];
    if name.is_some() || url.is_some() {
        attrs.push(asn1::seq(&[
            &asn1::oid(OID_SPC_SP_OPUS_INFO),
            &asn1::set(&[&opus_info(name, url)]),
        ]));
    }
    // DER SET OF: members sorted ascending by their encoding.
    attrs.sort();
    let refs: Vec<&[u8]> = attrs.iter().map(|a| a.as_slice()).collect();
    let signed_attrs_set = asn1::set(&refs);

    Ok(Prepared {
        to_be_signed: sha256(&signed_attrs_set),
        pe: pe.to_vec(),
        spc_indirect,
        signed_attrs_set,
    })
}

/// SpcSpOpusInfo ::= SEQUENCE { programName [0] EXPLICIT SpcString OPTIONAL,
///                              moreInfo    [1] EXPLICIT SpcLink   OPTIONAL }
fn opus_info(name: Option<&str>, url: Option<&str>) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if let Some(n) = name {
        // programName = [0] { SpcString ascii = [1] IMPLICIT }
        parts.push(asn1::ctx(0, &asn1::ctx_prim(1, n.as_bytes())));
    }
    if let Some(u) = url {
        // moreInfo = [1] { SpcLink url = [0] IMPLICIT }
        parts.push(asn1::ctx(1, &asn1::ctx_prim(0, u.as_bytes())));
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    asn1::seq(&refs)
}

/// Assemble the PKCS#7 SignedData with Certum's `signature` and splice it into
/// the PE; returns the signed image bytes.
pub fn finalize(
    prep: Prepared,
    signature: &[u8],
    cert_der: &[u8],
    timestamp_token: Option<&[u8]>,
) -> Result<Vec<u8>> {
    finalize_with_certs(prep, signature, cert_der, &[], timestamp_token)
}

/// [`finalize`], with `additional_certs` (DER) embedded after the leaf and its
/// Certum intermediate, like `signtool /ac` or `osslsigncode -ac` — e.g. a cross
/// certificate for machines that only trust an older root. A certificate whose
/// bytes are already in the set is skipped. The certificates sit outside the
/// signed attributes, so they change neither the digest Certum signed nor the
/// signer info.
pub fn finalize_with_certs(
    prep: Prepared,
    signature: &[u8],
    cert_der: &[u8],
    additional_certs: &[Vec<u8>],
    timestamp_token: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let cert = x509_cert::Certificate::from_der(cert_der).context("parsing signing certificate")?;
    let public_key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public_key)
        .verify(&prep.signed_attrs_set, signature)
        .map_err(|_| anyhow!("the cloud signature does not verify with the signing certificate"))?;
    let issuer = cert
        .tbs_certificate()
        .issuer()
        .to_der()
        .context("encoding issuer")?;
    let serial = cert
        .tbs_certificate()
        .serial_number()
        .to_der()
        .context("encoding serial")?;
    let issuer_and_serial = asn1::seq(&[&issuer, &serial]);

    let sha256_algid = asn1::seq(&[&asn1::oid(OID_SHA256), &asn1::null()]);
    let rsa_algid = asn1::seq(&[&asn1::oid(OID_RSA), &asn1::null()]);

    // authenticatedAttributes as [0] IMPLICIT (0xa0) — same content we hashed.
    let auth_attrs_ctx = {
        // signed_attrs_set is 0x31|len|content; re-tag to 0xa0.
        let content = &prep.signed_attrs_set[1 + der_len_size(&prep.signed_attrs_set)..];
        asn1::ctx(0, content)
    };

    // unauthenticatedAttributes [1] IMPLICIT SET OF — carries the RFC3161 token.
    let unauth = timestamp_token.map(|tok| {
        let attr = asn1::seq(&[&asn1::oid(OID_TIMESTAMP_TOKEN), &asn1::set(&[tok])]);
        asn1::ctx(1, &attr)
    });

    let one = asn1::int_one();
    let sig_octet = asn1::octet_string(signature);
    let mut si_parts: Vec<&[u8]> = vec![
        &one,
        &issuer_and_serial,
        &sha256_algid,
        &auth_attrs_ctx,
        &rsa_algid,
        &sig_octet,
    ];
    if let Some(u) = &unauth {
        si_parts.push(u);
    }
    let signer_info = asn1::seq(&si_parts);

    // encapContentInfo = SEQUENCE { OID SPC_INDIRECT_DATA, [0] { SpcIndirectData } }
    let encap = asn1::seq(&[
        &asn1::oid(OID_SPC_INDIRECT_DATA),
        &asn1::ctx(0, &prep.spc_indirect),
    ]);

    // certificates [0] IMPLICIT SET OF: the leaf plus the Certum intermediate
    // that issued it, so the chain to the trusted root is complete, then any
    // additional ones. Emitted in that order, not sorted, as before.
    let mut certs: Vec<&[u8]> = vec![cert_der];
    if let Some(intermediate) = intermediate_for(&issuer) {
        certs.push(intermediate);
    }
    for extra in additional_certs {
        if !certs.contains(&extra.as_slice()) {
            certs.push(extra);
        }
    }

    let signed_data = asn1::seq(&[
        &asn1::int_one(),
        &asn1::set(&[&sha256_algid]),
        &encap,
        &asn1::ctx(0, &certs.concat()),
        &asn1::set(&[&signer_info]),
    ]);

    let pkcs7 = asn1::seq(&[
        &asn1::oid(OID_PKCS7_SIGNED_DATA),
        &asn1::ctx(0, &signed_data),
    ]);

    embed(prep.pe, &pkcs7)
}

/// Number of length octets in a DER TLV starting at `tlv[0]`.
fn der_len_size(tlv: &[u8]) -> usize {
    if tlv[1] < 0x80 {
        1
    } else {
        1 + (tlv[1] & 0x7f) as usize
    }
}

/// Splice a PKCS#7 blob into the PE's attribute certificate table.
fn embed(mut pe: Vec<u8>, pkcs7: &[u8]) -> Result<Vec<u8>> {
    let l = pe_layout(&pe)?;
    if l.cert_table_size != 0 {
        bail!("file already has a signature");
    }
    while !pe.len().is_multiple_of(8) {
        pe.push(0);
    }
    let table_off = pe.len();
    let win_cert_len = 8 + pkcs7.len();
    pe.extend_from_slice(&(win_cert_len as u32).to_le_bytes());
    pe.extend_from_slice(&[0x00, 0x02]); // wRevision  = WIN_CERT_REVISION_2_0
    pe.extend_from_slice(&[0x02, 0x00]); // wCertType  = WIN_CERT_TYPE_PKCS_SIGNED_DATA
    pe.extend_from_slice(pkcs7);
    while !(pe.len() - table_off).is_multiple_of(8) {
        pe.push(0);
    }
    let table_size = pe.len() - table_off;

    pe[l.sec_dir_entry_off..l.sec_dir_entry_off + 4]
        .copy_from_slice(&(table_off as u32).to_le_bytes());
    pe[l.sec_dir_entry_off + 4..l.sec_dir_entry_off + 8]
        .copy_from_slice(&(table_size as u32).to_le_bytes());

    let checksum = pe_checksum(&pe, l.checksum_off);
    pe[l.checksum_off..l.checksum_off + 4].copy_from_slice(&checksum.to_le_bytes());
    Ok(pe)
}

/// The PE image checksum (16-bit ones-complement sum + file length).
fn pe_checksum(pe: &[u8], checksum_off: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i + 1 < pe.len() {
        if i == checksum_off {
            i += 4; // the checksum field counts as zero
            continue;
        }
        let w = u16::from_le_bytes([pe[i], pe[i + 1]]) as u64;
        sum += w;
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    if i < pe.len() {
        sum += pe[i] as u64;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32) + pe.len() as u32
}

// ---- public helpers used by main ------------------------------------------

/// Authenticode SHA-256 of a file on disk.
pub fn digest(file: &Path) -> Result<[u8; 32]> {
    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    pe_hash(&bytes)
}

/// Format a Unix timestamp as an ASN.1 UTCTime (`YYMMDDhhmmssZ`).
pub fn utc_time(unix: u64) -> String {
    // civil-from-days (Howard Hinnant's algorithm).
    let days = (unix / 86400) as i64;
    let secs = unix % 86400;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        y.rem_euclid(100),
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject_der(cert_der: &[u8]) -> Vec<u8> {
        let cert = x509_cert::Certificate::from_der(cert_der).unwrap();
        cert.tbs_certificate().subject().to_der().unwrap()
    }

    fn issuer_der(cert_der: &[u8]) -> Vec<u8> {
        let cert = x509_cert::Certificate::from_der(cert_der).unwrap();
        cert.tbs_certificate().issuer().to_der().unwrap()
    }

    /// An EV certificate is issued by "Extended Validation Code Signing 2021
    /// CA", a standard one by "Code Signing 2021 CA": each must get its own
    /// issuer embedded, or Windows UAC shows "Unknown publisher".
    #[test]
    fn picks_the_intermediate_that_issued_the_certificate() {
        let standard: &[u8] = include_bytes!("certs/ccsca2021.der");
        let ev: &[u8] = include_bytes!("certs/cevcsca2021.der");
        assert_eq!(intermediate_for(&subject_der(standard)), Some(standard));
        assert_eq!(intermediate_for(&subject_der(ev)), Some(ev));
    }

    #[test]
    fn embeds_no_intermediate_for_a_foreign_issuer() {
        let cert_der = include_bytes!("../tests/fixtures/selftest_cert.der");
        assert_eq!(intermediate_for(&issuer_der(cert_der)), None);
    }

    #[test]
    fn pe_hash_covers_the_alignment_padding() {
        // embed() zero-pads an unsigned PE to an 8-byte boundary before appending
        // the certificate table, and Windows hashes that padding. Hashing the file
        // as it stands must therefore agree with hashing the padded bytes — if it
        // does not, every PE whose length is not already a multiple of 8 is signed
        // with a digest Windows rejects (Status: HashMismatch).
        let base = include_bytes!("../tests/fixtures/hello.exe");

        let mut odd = base.to_vec();
        odd.extend_from_slice(b"ABCDE");
        assert_ne!(
            odd.len() % 8,
            0,
            "fixture must not be 8-aligned for this test"
        );

        let mut padded = odd.clone();
        while !padded.len().is_multiple_of(8) {
            padded.push(0);
        }

        assert_eq!(pe_hash(&odd).unwrap(), pe_hash(&padded).unwrap());
    }

    #[test]
    fn rejects_certificate_table_outside_the_file() {
        let mut pe = vec![0u8; 0x200];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x98..0x9a].copy_from_slice(&[0x0b, 0x01]);
        pe[0x118..0x11c].copy_from_slice(&(0xffff_fff0u32).to_le_bytes());
        pe[0x11c..0x120].copy_from_slice(&(0x20u32).to_le_bytes());
        assert!(pe_hash(&pe).is_err());
    }

    /// Found by fuzzing: a table offset inside the headers made pe_hash slice
    /// `pe[0x120..0]` and panic.
    #[test]
    fn rejects_a_certificate_table_inside_the_headers() {
        let mut pe = vec![0u8; 0x200];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x98..0x9a].copy_from_slice(&[0x0b, 0x01]);
        pe[0x118..0x11c].copy_from_slice(&(0u32).to_le_bytes());
        pe[0x11c..0x120].copy_from_slice(&(0x20u32).to_le_bytes());
        assert!(pe_hash(&pe).is_err());
    }

    #[test]
    fn ignores_a_stale_certificate_offset_when_the_table_is_empty() {
        let mut pe = vec![0u8; 0x200];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x98..0x9a].copy_from_slice(&[0x0b, 0x01]);
        pe[0x118..0x11c].copy_from_slice(&(0xffff_fff0u32).to_le_bytes());
        pe[0x11c..0x120].copy_from_slice(&(0u32).to_le_bytes());
        assert!(pe_hash(&pe).is_ok());
    }

    #[test]
    fn pe_hash_matches_osslsigncode() {
        let pe = include_bytes!("../tests/fixtures/hello.exe");
        assert_eq!(
            hex::encode_upper(pe_hash(pe).unwrap()),
            "BC17B1C98515D63F366BCD9F472054AE49CD5E839043265CE060B38B33CA2A43"
        );
    }

    #[test]
    fn message_digest_uses_sequence_content() {
        // Rebuild the SpcIndirectData for the fixture's known H_pe and check the
        // messageDigest matches what osslsigncode embedded.
        let h_pe = hex::decode("BC17B1C98515D63F366BCD9F472054AE49CD5E839043265CE060B38B33CA2A43")
            .unwrap();
        let digest_info = asn1::seq(&[
            &asn1::seq(&[&asn1::oid(OID_SHA256), &asn1::null()]),
            &asn1::octet_string(&h_pe),
        ]);
        let mut spc_content = SPC_ATTR_CONST.to_vec();
        spc_content.extend_from_slice(&digest_info);
        assert_eq!(
            hex::encode_upper(sha256(&spc_content)),
            "320623882B0DBD238471A6E7DC3C1F3177D2DD38C0DC166FB12109BA89698E4B"
        );
    }

    #[test]
    fn utc_time_format() {
        assert_eq!(utc_time(0), "700101000000Z");
        // 1783667881 == 2026-07-10 07:18:01 UTC (the fixture's signingTime).
        assert_eq!(utc_time(1783667881), "260710071801Z");
    }

    fn selftest_signature(prep: &Prepared) -> Vec<u8> {
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::PrivateKey;
        let key =
            PrivateKey::from_pkcs8_pem(include_str!("../tests/fixtures/selftest_key.pem")).unwrap();
        key.pkcs1v15_sign_prehash::<Sha256>(&prep.to_be_signed)
            .unwrap()
    }

    fn selftest_prep(signing_time: u64) -> Prepared {
        let pe = include_bytes!("../tests/fixtures/hello.exe");
        prepare(pe, Some("ssign"), None, &utc_time(signing_time)).unwrap()
    }

    #[test]
    fn embeds_a_signature_that_verifies() {
        let cert_der = include_bytes!("../tests/fixtures/selftest_cert.der");
        let prep = selftest_prep(1783667881);
        let signature = selftest_signature(&prep);
        let signed = finalize(prep, &signature, cert_der, None).unwrap();
        assert!(pe_layout(&signed).unwrap().cert_table_size > 0);
    }

    #[test]
    fn refuses_a_signature_with_a_flipped_byte() {
        let cert_der = include_bytes!("../tests/fixtures/selftest_cert.der");
        let prep = selftest_prep(1783667881);
        let mut signature = selftest_signature(&prep);
        signature[100] ^= 1;
        assert!(finalize(prep, &signature, cert_der, None).is_err());
    }

    #[test]
    fn refuses_a_valid_signature_over_other_attributes() {
        let cert_der = include_bytes!("../tests/fixtures/selftest_cert.der");
        let signature = selftest_signature(&selftest_prep(1783667881));
        let prep = selftest_prep(1783667882);
        assert!(finalize(prep, &signature, cert_der, None).is_err());
    }

    #[test]
    fn refuses_a_signature_from_another_key() {
        let other_cert: &[u8] = include_bytes!("certs/ccsca2021.der");
        let prep = selftest_prep(1783667881);
        let signature = selftest_signature(&prep);
        assert!(finalize(prep, &signature, other_cert, None).is_err());
    }

    // ---- additional certificates (`--ac`) ---------------------------------

    /// "Certum Trusted Network CA 2" cross-signed by "Certum Trusted Network
    /// CA"; the file ends without a newline.
    const CROSS_PEM: &str = include_str!("../tests/fixtures/certum-ctnca2-cross.pem");
    const STANDARD_CA: &[u8] = include_bytes!("certs/ccsca2021.der");

    fn cross_der() -> Vec<u8> {
        pem_to_der(CROSS_PEM.as_bytes()).unwrap()
    }

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    /// The selftest certificate with its issuer rewritten to the subject of
    /// Certum's "Code Signing 2021 CA", so that `finalize` embeds that
    /// intermediate as it would for a real SimplySign certificate. Its own
    /// signature no longer matches, which nothing here checks; its key is still
    /// the selftest key, so the cloud signature check still passes.
    fn leaf_issued_by_certum() -> Vec<u8> {
        let selftest: &[u8] = include_bytes!("../tests/fixtures/selftest_cert.der");
        let cert = asn1::children(selftest).unwrap();
        let mut tbs = asn1::children(cert[0]).unwrap();
        // TBSCertificate: [0] version, serialNumber, signature, issuer, ...
        assert_eq!(tbs[0][0], 0xa0);
        let issuer = subject_der(STANDARD_CA);
        tbs[3] = &issuer;
        asn1::seq(&[&asn1::seq(&tbs), cert[1], cert[2]])
    }

    fn sign_with(leaf: &[u8], additional: &[Vec<u8>]) -> Vec<u8> {
        let prep = selftest_prep(1783667881);
        let signature = selftest_signature(&prep);
        finalize_with_certs(prep, &signature, leaf, additional, None).unwrap()
    }

    /// The fields of the SignedData embedded in a signed PE: version,
    /// digestAlgorithms, encapContentInfo, [0] certificates, signerInfos.
    fn signed_data_fields(pe: &[u8]) -> Vec<Vec<u8>> {
        let l = pe_layout(pe).unwrap();
        let win_cert_len = u32le(pe, l.cert_table_off).unwrap() as usize;
        let pkcs7 = &pe[l.cert_table_off + 8..l.cert_table_off + win_cert_len];
        let content_info = asn1::children(pkcs7).unwrap();
        let signed_data = asn1::content(content_info[1]).unwrap();
        let fields = asn1::children(signed_data).unwrap();
        assert_eq!(fields.len(), 5);
        fields.into_iter().map(<[u8]>::to_vec).collect()
    }

    fn embedded_certificates(pe: &[u8]) -> Vec<Vec<u8>> {
        let certificates = &signed_data_fields(pe)[3];
        assert_eq!(certificates[0], 0xa0);
        asn1::children(certificates)
            .unwrap()
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect()
    }

    /// The PE checksum written another way: zero the field, add up every
    /// 16-bit word, fold the carries once at the end, add the file length.
    fn reference_checksum(pe: &[u8], checksum_off: usize) -> u32 {
        let mut image = pe.to_vec();
        image[checksum_off..checksum_off + 4].fill(0);
        if image.len() % 2 == 1 {
            image.push(0);
        }
        let mut sum: u64 = image
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&w| u16::from_le_bytes(w) as u64)
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u32 + pe.len() as u32
    }

    #[test]
    fn embeds_additional_certificates_after_the_leaf_and_the_intermediate() {
        let leaf = leaf_issued_by_certum();
        let signed = sign_with(&leaf, &[cross_der()]);
        assert_eq!(
            embedded_certificates(&signed),
            vec![leaf, STANDARD_CA.to_vec(), cross_der()]
        );
    }

    #[test]
    fn skips_additional_certificates_already_in_the_set() {
        let leaf = leaf_issued_by_certum();
        let additional = vec![
            STANDARD_CA.to_vec(), // the intermediate, already embedded
            cross_der(),
            leaf.clone(), // the leaf itself
            cross_der(),  // given twice
        ];
        let signed = sign_with(&leaf, &additional);
        assert_eq!(
            embedded_certificates(&signed),
            vec![leaf, STANDARD_CA.to_vec(), cross_der()]
        );
    }

    /// Pinned from `finalize` as it was before additional certificates existed
    /// (0.1.13): without them, the output must stay byte for byte the same.
    #[test]
    fn without_additional_certificates_the_output_is_unchanged() {
        let leaf = leaf_issued_by_certum();
        let signed = sign_with(&leaf, &[]);
        assert_eq!(
            hex::encode_upper(sha256(&signed)),
            "34C501D884B53951A3863B412365428CD7EF88A359A9B5777AB74A98BABF200A"
        );
        let prep = selftest_prep(1783667881);
        let signature = selftest_signature(&prep);
        assert_eq!(finalize(prep, &signature, &leaf, None).unwrap(), signed);
    }

    /// The certificates sit outside the signed attributes: adding some changes
    /// no other SignedData field, and the authenticated attributes still hash
    /// to the digest Certum signed.
    #[test]
    fn additional_certificates_do_not_change_what_is_signed() {
        let leaf = leaf_issued_by_certum();
        let prep = selftest_prep(1783667881);
        let without = signed_data_fields(&sign_with(&leaf, &[]));
        let with = signed_data_fields(&sign_with(&leaf, &[cross_der()]));
        for (i, field) in ["version", "digestAlgorithms", "encapContentInfo"]
            .iter()
            .enumerate()
        {
            assert_eq!(without[i], with[i], "{field} changed");
        }
        assert_ne!(without[3], with[3]);
        assert_eq!(without[4], with[4], "signerInfos changed");

        let signer_info = asn1::children(&with[4]).unwrap()[0];
        let auth_attrs = asn1::children(signer_info).unwrap()[3];
        assert_eq!(auth_attrs[0], 0xa0);
        // Re-tagged as the SET OF they were hashed as.
        let as_signed = asn1::set(&[asn1::content(auth_attrs).unwrap()]);
        assert_eq!(as_signed, prep.signed_attrs_set);
        assert_eq!(sha256(&as_signed), prep.to_be_signed);
    }

    /// The bigger blob still lands right: the WIN_CERTIFICATE length, the
    /// 8-byte padding, the security directory entry and the PE checksum all
    /// follow it, and the Authenticode digest is the unsigned file's.
    #[test]
    fn a_signature_with_additional_certificates_keeps_the_pe_consistent() {
        let pe: &[u8] = include_bytes!("../tests/fixtures/hello.exe");
        let leaf = leaf_issued_by_certum();
        let without = sign_with(&leaf, &[]);
        let signed = sign_with(&leaf, &[cross_der()]);
        let l = pe_layout(&signed).unwrap();

        // The table starts on the 8-byte boundary after the unsigned file and
        // runs to the end of the output, padded to 8 bytes.
        assert_eq!(l.cert_table_off, pe.len().next_multiple_of(8));
        assert_eq!(l.cert_table_off + l.cert_table_size, signed.len());
        assert_eq!(l.cert_table_size % 8, 0);

        // WIN_CERTIFICATE { dwLength, wRevision 2.0, wCertType PKCS_SIGNED_DATA }
        // whose dwLength ends exactly where the PKCS#7 DER does.
        let table = &signed[l.cert_table_off..];
        let win_cert_len = u32le(table, 0).unwrap() as usize;
        assert_eq!(&table[4..8], &[0x00, 0x02, 0x02, 0x00]);
        let pkcs7 = &table[8..win_cert_len];
        assert_eq!(
            asn1::content(pkcs7).unwrap().as_ptr_range().end,
            pkcs7.as_ptr_range().end
        );
        assert_eq!(l.cert_table_size, win_cert_len.next_multiple_of(8));
        assert!(table[win_cert_len..].iter().all(|&b| b == 0));
        assert!(l.cert_table_size > pe_layout(&without).unwrap().cert_table_size);

        assert_eq!(
            u32le(&signed, l.checksum_off).unwrap(),
            reference_checksum(&signed, l.checksum_off)
        );

        // Before the table, only the checksum and the directory entry changed.
        for (i, (a, b)) in pe.iter().zip(&signed).enumerate() {
            let patched = (l.checksum_off..l.checksum_off + 4).contains(&i)
                || (l.sec_dir_entry_off..l.sec_dir_entry_off + 8).contains(&i);
            assert!(patched || a == b, "byte {i:#x} changed");
        }
        assert_eq!(pe_hash(&signed).unwrap(), pe_hash(pe).unwrap());

        for cert in embedded_certificates(&signed) {
            x509_cert::Certificate::from_der(&cert).unwrap();
        }
    }

    #[test]
    fn parses_a_pem_certificate() {
        let certs = parse_certificates(CROSS_PEM.as_bytes()).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(
            hex::encode_upper(sha256(&certs[0])),
            "08E7EAC998A62C4155CC4CBC5EDA32F5B41A12C012F29AB3433BD366348149F0"
        );
    }

    #[test]
    fn parses_every_certificate_of_a_pem_file_in_order() {
        let standard_pem =
            der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::CRLF, STANDARD_CA)
                .unwrap();
        let bundle = format!(
            "Certum Trusted Network CA 2 <- Certum Trusted Network CA\n{CROSS_PEM}\n\n\
             subject=Certum Code Signing 2021 CA\r\n{standard_pem}"
        );
        assert_eq!(
            parse_certificates(bundle.as_bytes()).unwrap(),
            vec![cross_der(), STANDARD_CA.to_vec()]
        );
    }

    #[test]
    fn parses_a_der_certificate() {
        assert_eq!(
            parse_certificates(STANDARD_CA).unwrap(),
            vec![STANDARD_CA.to_vec()]
        );
    }

    #[test]
    fn rejects_files_that_are_not_only_certificates() {
        let key = include_str!("../tests/fixtures/selftest_key.pem");
        let not_a_cert =
            der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::LF, &asn1::int_one())
                .unwrap();
        let no_end = CROSS_PEM.replace("-----END CERTIFICATE-----", "");
        let bad_base64 = CROSS_PEM.replacen("MIIF", "M!IF", 1);
        let mut trailing = STANDARD_CA.to_vec();
        trailing.push(0);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("an empty file", Vec::new()),
            ("text", b"not a certificate\n".to_vec()),
            (
                "truncated DER",
                STANDARD_CA[..STANDARD_CA.len() - 1].to_vec(),
            ),
            ("DER with trailing bytes", trailing),
            ("a private key", key.into()),
            (
                "a certificate then a private key",
                format!("{CROSS_PEM}\n{key}").into(),
            ),
            ("a CERTIFICATE block that is not one", not_a_cert.into()),
            ("a block without its END line", no_end.into()),
            ("a block with bad base64", bad_base64.into()),
        ];
        for (what, bytes) in cases {
            assert!(parse_certificates(&bytes).is_err(), "accepted {what}");
        }
    }

    #[test]
    fn loads_a_certificate_file_and_names_the_file_on_error() {
        assert_eq!(
            load_certificates(&fixture("certum-ctnca2-cross.pem")).unwrap(),
            vec![cross_der()]
        );
        let err = format!(
            "{:#}",
            load_certificates(&fixture("selftest_key.pem")).unwrap_err()
        );
        assert!(err.contains("selftest_key.pem"), "{err}");
        assert!(err.contains("PRIVATE KEY"), "{err}");
        let err = format!(
            "{:#}",
            load_certificates(&fixture("no-such-file.pem")).unwrap_err()
        );
        assert!(err.contains("no-such-file.pem"), "{err}");
    }

    /// End-to-end assembly check with a local self-signed key: prepare -> sign
    /// the digest ourselves (exactly as Certum would) -> finalize -> write a PE.
    /// Run with `cargo test -- --ignored`, then `osslsigncode verify` the output.
    #[test]
    #[ignore = "writes /tmp/ssign_selftest.exe for external osslsigncode verify"]
    fn selftest_assembles_verifiable_pe() {
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::PrivateKey;

        let pe = include_bytes!("../tests/fixtures/hello.exe");
        let cert_der = include_bytes!("../tests/fixtures/selftest_cert.der");
        let key =
            PrivateKey::from_pkcs8_pem(include_str!("../tests/fixtures/selftest_key.pem")).unwrap();

        let prep = prepare(
            pe,
            Some("ssign selftest"),
            Some("https://github.com/Le-Syl21"),
            &utc_time(1783667881),
        )
        .unwrap();
        // Certum returns RSASSA-PKCS1-v1_5 over the signed-attrs digest; do the same.
        let signature = key
            .pkcs1v15_sign_prehash::<Sha256>(&prep.to_be_signed)
            .unwrap();
        let ts = crate::timestamp::fetch("http://time.certum.pl/", &signature).ok();
        let signed = finalize(prep, &signature, cert_der, ts.as_deref()).unwrap();
        std::fs::write("/tmp/ssign_selftest.exe", &signed).unwrap();
        assert!(pe_layout(&signed).unwrap().cert_table_size > 0);
    }
}
