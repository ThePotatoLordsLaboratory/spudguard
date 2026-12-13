//! The smallest DER reader for exactly the shapes `spudctl pki` handles: Ed25519
//! certificate requests (PKCS#10) and the certificates this authority issues.
//!
//! Signing is done by `rcgen` (already in the workspace). Reading a request and
//! reading back an issued certificate (for `status` and `renew`) is done here, so
//! no X.509 parser has to be added. Every length is definite and minimal (at most two
//! length bytes, no indefinite form), tags use the short form, every object is at most
//! [`MAX_DER`] bytes, a constructed element has at most 64 children, there is no recursion,
//! and every structure that is read is consumed exactly; anything outside these shapes is
//! refused. A request's subject and attributes are only skipped (by their lengths), never
//! read: the signature covers them and the authority sets its own subject.
use crate::error::{Result, ensure, rej};

/// DER tags used here.
pub mod tag {
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
    pub const BOOLEAN: u8 = 0x01;
    /// `[0]` constructed (certificate version, request attributes).
    pub const CTX0: u8 = 0xa0;
    /// `[3]` constructed (certificate extensions).
    pub const CTX3: u8 = 0xa3;
    /// `[2]` primitive (dNSName in a general name).
    pub const DNS_NAME: u8 = 0x82;
}

/// Encoded object identifiers (content bytes only).
pub mod oid {
    pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    pub const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    pub const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
}

/// Largest object accepted anywhere (a certificate or request is far smaller).
pub const MAX_DER: usize = 16 * 1024;

/// One element: tag, content, and the whole encoding.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub whole: &'a [u8],
}

/// Read one element from the front of `input`; returns it and the rest.
pub fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    ensure(input.len() <= MAX_DER, "der_too_large")?;
    let (&t, rest) = input.split_first().ok_or(rej("der_truncated"))?;
    ensure(t & 0x1f != 0x1f, "der_tag")?;
    let (&first, rest) = rest.split_first().ok_or(rej("der_truncated"))?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        ensure((1..=2).contains(&n), "der_length")?;
        let (bytes, rest) = rest.split_at_checked(n).ok_or(rej("der_truncated"))?;
        let mut len = 0usize;
        for b in bytes {
            len = (len << 8) | usize::from(*b);
        }
        // DER: minimal length encoding only.
        ensure(len >= 0x80 && (n == 1 || len > 0xff), "der_length")?;
        (len, rest)
    };
    let header = input.len().saturating_sub(rest.len());
    let (content, after) = rest.split_at_checked(len).ok_or(rej("der_truncated"))?;
    let whole = input.get(..header.saturating_add(len)).ok_or(rej("der_truncated"))?;
    Ok((Tlv { tag: t, content, whole }, after))
}

/// Read one element of the given tag.
pub fn expect(input: &[u8], want: u8) -> Result<(Tlv<'_>, &[u8])> {
    let (t, rest) = read(input)?;
    ensure(t.tag == want, "der_unexpected_tag")?;
    Ok((t, rest))
}

/// Read exactly one element of the given tag, with nothing after it.
pub fn exactly(input: &[u8], want: u8) -> Result<Tlv<'_>> {
    let (t, rest) = expect(input, want)?;
    ensure(rest.is_empty(), "der_trailing_data")?;
    Ok(t)
}

/// All elements of a constructed content, in order (at most 64).
pub fn children(mut content: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !content.is_empty() {
        let (t, rest) = read(content)?;
        out.push(t);
        ensure(out.len() <= 64, "der_too_many_elements")?;
        content = rest;
    }
    Ok(out)
}

/// The 32-byte key of an Ed25519 SubjectPublicKeyInfo, which must be exactly
/// `SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING 00 || key }`.
pub fn ed25519_key_of_spki(spki: &[u8]) -> Result<[u8; 32]> {
    let seq = exactly(spki, tag::SEQUENCE)?;
    let (alg, rest) = expect(seq.content, tag::SEQUENCE)?;
    let o = exactly(alg.content, tag::OID).map_err(|_| rej("not_ed25519"))?;
    ensure(o.content == oid::ED25519, "not_ed25519")?;
    let bits = exactly(rest, tag::BIT_STRING)?;
    let (&unused, key) = bits.content.split_first().ok_or(rej("der_truncated"))?;
    ensure(unused == 0 && key.len() == 32, "not_ed25519")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(key);
    Ok(out)
}

fn ed25519_signature_algorithm(alg: &[u8]) -> Result<()> {
    let seq = exactly(alg, tag::SEQUENCE)?;
    let o = exactly(seq.content, tag::OID).map_err(|_| rej("signature_not_ed25519"))?;
    ensure(o.content == oid::ED25519, "signature_not_ed25519")
}

fn signature_bits(bits: &Tlv<'_>) -> Result<[u8; 64]> {
    let (&unused, sig) = bits.content.split_first().ok_or(rej("der_truncated"))?;
    ensure(unused == 0 && sig.len() == 64, "signature_shape")?;
    let mut out = [0u8; 64];
    out.copy_from_slice(sig);
    Ok(out)
}

fn verify_ed25519(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<()> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| rej("not_ed25519"))?;
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).map_err(|_| rej("signature_invalid"))
}

/// A verified Ed25519 certificate request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// SubjectPublicKeyInfo DER, exactly as in the request.
    pub spki_der: Vec<u8>,
    /// The Ed25519 public key.
    pub key: [u8; 32],
}

/// Parse a PKCS#10 request (version 0, Ed25519 key, Ed25519 signature) and check
/// its self-signature, which proves the requester holds the private key.
/// The subject and attributes are read past, never used: the authority sets its own.
pub fn parse_request(der: &[u8]) -> Result<Request> {
    let outer = exactly(der, tag::SEQUENCE)?;
    let (info, rest) = expect(outer.content, tag::SEQUENCE)?;
    let (alg, rest) = expect(rest, tag::SEQUENCE)?;
    let bits = exactly(rest, tag::BIT_STRING)?;
    ed25519_signature_algorithm(alg.whole)?;
    let parts = children(info.content)?;
    let [version, subject, spki, rest @ ..] = parts.as_slice() else { return Err(rej("request_shape")) };
    ensure(version.tag == tag::INTEGER && version.content == [0], "request_version")?;
    ensure(subject.tag == tag::SEQUENCE && spki.tag == tag::SEQUENCE, "request_shape")?;
    ensure(rest.len() <= 1 && rest.iter().all(|a| a.tag == tag::CTX0), "request_shape")?;
    let key = ed25519_key_of_spki(spki.whole)?;
    verify_ed25519(&key, info.whole, &signature_bits(&bits)?)?;
    Ok(Request { spki_der: spki.whole.to_vec(), key })
}

/// What `spudctl pki` reads back from a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub serial_hex: String,
    pub not_before: i64,
    pub not_after: i64,
    pub spki_der: Vec<u8>,
    /// Ed25519 key, when the key is Ed25519 (every key this authority issues for).
    pub key: Option<[u8; 32]>,
    pub subject_cn: Option<String>,
    pub issuer_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub is_ca: bool,
    pub server_auth: bool,
    pub client_auth: bool,
    pub dns_names: Vec<String>,
    /// The signed part, and the signature over it (Ed25519 only).
    pub tbs_der: Vec<u8>,
    pub signature: Option<[u8; 64]>,
}

impl Certificate {
    /// Check this certificate's signature with an Ed25519 issuer key.
    pub fn verify_signed_by(&self, issuer_key: &[u8; 32]) -> Result<()> {
        let sig = self.signature.ok_or(rej("signature_not_ed25519"))?;
        verify_ed25519(issuer_key, &self.tbs_der, &sig)
    }
}

fn digits(b: &[u8]) -> Result<i64> {
    ensure(!b.is_empty() && b.iter().all(u8::is_ascii_digit), "der_time")?;
    Ok(b.iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0')))
}

/// UTCTime `YYMMDDHHMMSSZ` or GeneralizedTime `YYYYMMDDHHMMSSZ` to unix seconds.
pub fn parse_time(t: &Tlv<'_>) -> Result<i64> {
    let s = t.content;
    let (year, rest) = match (t.tag, s.len()) {
        (tag::UTC_TIME, 13) => {
            let yy = digits(s.get(..2).ok_or(rej("der_time"))?)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..).ok_or(rej("der_time"))?)
        }
        (tag::GENERALIZED_TIME, 15) => (digits(s.get(..4).ok_or(rej("der_time"))?)?, s.get(4..).ok_or(rej("der_time"))?),
        _ => return Err(rej("der_time")),
    };
    ensure(rest.last() == Some(&b'Z'), "der_time")?;
    let f = |a: usize| -> Result<i64> { digits(rest.get(a..a + 2).ok_or(rej("der_time"))?) };
    let (mo, d, h, mi, se) = (f(0)?, f(2)?, f(4)?, f(6)?, f(8)?);
    let month = time::Month::try_from(u8::try_from(mo).map_err(|_| rej("der_time"))?).map_err(|_| rej("der_time"))?;
    let date = time::Date::from_calendar_date(
        i32::try_from(year).map_err(|_| rej("der_time"))?,
        month,
        u8::try_from(d).map_err(|_| rej("der_time"))?,
    )
    .map_err(|_| rej("der_time"))?;
    let tod = time::Time::from_hms(
        u8::try_from(h).map_err(|_| rej("der_time"))?,
        u8::try_from(mi).map_err(|_| rej("der_time"))?,
        u8::try_from(se).map_err(|_| rej("der_time"))?,
    )
    .map_err(|_| rej("der_time"))?;
    Ok(time::PrimitiveDateTime::new(date, tod).assume_utc().unix_timestamp())
}

fn common_name(name: &Tlv<'_>) -> Result<Option<String>> {
    for rdn in children(name.content)? {
        ensure(rdn.tag == tag::SET, "der_name")?;
        for atv in children(rdn.content)? {
            ensure(atv.tag == tag::SEQUENCE, "der_name")?;
            let parts = children(atv.content)?;
            let [o, v] = parts.as_slice() else { return Err(rej("der_name")) };
            if o.tag == tag::OID && o.content == oid::COMMON_NAME {
                ensure(matches!(v.tag, tag::UTF8_STRING | tag::PRINTABLE_STRING), "der_name")?;
                let s = std::str::from_utf8(v.content).map_err(|_| rej("der_name"))?;
                // Shown back in status: no control or direction-changing characters.
                ensure(crate::text::is_plain_display_text(s), "der_name")?;
                return Ok(Some(s.to_owned()));
            }
        }
    }
    Ok(None)
}

/// A DER INTEGER that is positive and in its shortest form (RFC 5280 serial numbers).
fn positive_minimal_integer(content: &[u8]) -> bool {
    match content {
        [] => false,
        [first, ..] if first & 0x80 != 0 => false,
        [0] => false,
        [0, second, ..] => second & 0x80 != 0,
        _ => true,
    }
}

fn read_extensions(c: &mut Certificate, ext: &Tlv<'_>) -> Result<()> {
    let list = exactly(ext.content, tag::SEQUENCE)?;
    let mut seen: Vec<&[u8]> = Vec::new();
    for e in children(list.content)? {
        ensure(e.tag == tag::SEQUENCE, "der_extension")?;
        let parts = children(e.content)?;
        let (o, value) = match parts.as_slice() {
            [o, v] => (o, v),
            // DER leaves out the default FALSE, so a present flag must be TRUE.
            [o, crit, v] if crit.tag == tag::BOOLEAN && crit.content == [0xff] => (o, v),
            _ => return Err(rej("der_extension")),
        };
        ensure(o.tag == tag::OID && value.tag == tag::OCTET_STRING, "der_extension")?;
        // RFC 5280: an extension appears at most once (a second one must not override the first).
        ensure(!seen.contains(&o.content), "der_extension_repeated")?;
        seen.push(o.content);
        if o.content == oid::BASIC_CONSTRAINTS {
            let bc = exactly(value.content, tag::SEQUENCE)?;
            c.is_ca = children(bc.content)?
                .first()
                .is_some_and(|f| f.tag == tag::BOOLEAN && f.content == [0xff]);
        } else if o.content == oid::EXT_KEY_USAGE {
            let seq = exactly(value.content, tag::SEQUENCE)?;
            for p in children(seq.content)? {
                ensure(p.tag == tag::OID, "der_extension")?;
                c.server_auth |= p.content == oid::SERVER_AUTH;
                c.client_auth |= p.content == oid::CLIENT_AUTH;
            }
        } else if o.content == oid::SUBJECT_ALT_NAME {
            let seq = exactly(value.content, tag::SEQUENCE)?;
            for n in children(seq.content)? {
                if n.tag == tag::DNS_NAME {
                    // An IA5String: printable ASCII only.
                    ensure(!n.content.is_empty() && n.content.iter().all(u8::is_ascii_graphic), "der_extension")?;
                    let s = std::str::from_utf8(n.content).map_err(|_| rej("der_extension"))?;
                    c.dns_names.push(s.to_owned());
                }
            }
        }
    }
    Ok(())
}

/// Parse an X.509 v3 certificate far enough for status, renewal and checks.
pub fn parse_certificate(der: &[u8]) -> Result<Certificate> {
    let outer = exactly(der, tag::SEQUENCE)?;
    let (tbs, rest) = expect(outer.content, tag::SEQUENCE)?;
    let (alg, rest) = expect(rest, tag::SEQUENCE)?;
    let bits = exactly(rest, tag::BIT_STRING)?;
    let parts = children(tbs.content)?;
    let [version, serial, sig_alg, issuer, validity, subject, spki, more @ ..] = parts.as_slice() else {
        return Err(rej("certificate_shape"));
    };
    ensure(version.tag == tag::CTX0, "certificate_version")?;
    let v = exactly(version.content, tag::INTEGER)?;
    ensure(v.content == [2], "certificate_version")?;
    ensure(
        serial.tag == tag::INTEGER && serial.content.len() <= 21 && positive_minimal_integer(serial.content),
        "certificate_serial",
    )?;
    // RFC 5280: the signed part names the same signature algorithm as the outer one.
    ensure(sig_alg.whole == alg.whole, "certificate_signature_mismatch")?;
    ensure(issuer.tag == tag::SEQUENCE && subject.tag == tag::SEQUENCE && spki.tag == tag::SEQUENCE, "certificate_shape")?;
    ensure(validity.tag == tag::SEQUENCE, "certificate_shape")?;
    let times = children(validity.content)?;
    let [nb, na] = times.as_slice() else { return Err(rej("certificate_shape")) };
    let key = ed25519_key_of_spki(spki.whole).ok();
    let signature = ed25519_signature_algorithm(alg.whole).ok().map(|()| signature_bits(&bits)).transpose()?;
    let mut c = Certificate {
        serial_hex: hex::encode(serial.content),
        not_before: parse_time(nb)?,
        not_after: parse_time(na)?,
        spki_der: spki.whole.to_vec(),
        key,
        subject_cn: common_name(subject)?,
        issuer_der: issuer.whole.to_vec(),
        subject_der: subject.whole.to_vec(),
        is_ca: false,
        server_auth: false,
        client_auth: false,
        dns_names: Vec::new(),
        tbs_der: tbs.whole.to_vec(),
        signature,
    };
    ensure(c.not_before <= c.not_after, "certificate_validity")?;
    // At most one extensions block, and nothing else after the key.
    match more {
        [] => {}
        [m] if m.tag == tag::CTX3 => read_extensions(&mut c, m)?,
        _ => return Err(rej("certificate_shape")),
    }
    Ok(c)
}

/// Decode exactly one PEM block with the given label (bounded, base64 strict).
pub fn pem_block(text: &str, label: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    ensure(text.len() <= 64 * 1024, "pem_too_large")?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut lines = text.lines().map(str::trim_end).skip_while(|l| l.trim().is_empty());
    ensure(lines.next() == Some(begin.as_str()), "pem_shape")?;
    let mut body = String::new();
    let mut closed = false;
    for l in lines.by_ref() {
        if l == end {
            closed = true;
            break;
        }
        ensure(l.len() <= 76 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='), "pem_shape")?;
        body.push_str(l);
    }
    ensure(closed, "pem_shape")?;
    ensure(lines.all(|l| l.trim().is_empty()), "pem_trailing_data")?;
    let der = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()).map_err(|_| rej("pem_base64"))?;
    ensure(!der.is_empty() && der.len() <= MAX_DER, "pem_shape")?;
    Ok(der)
}

/// Encode DER as one PEM block (64-character lines).
pub fn to_pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_must_be_minimal_and_complete() {
        assert_eq!(read(&[0x04, 0x81, 0x01, 0x00]).unwrap_err().code(), "der_length");
        assert_eq!(read(&[0x04, 0x02, 0x00]).unwrap_err().code(), "der_truncated");
        assert_eq!(read(&[0x04, 0x83, 0, 0, 1]).unwrap_err().code(), "der_length");
        let (t, rest) = read(&[0x04, 0x01, 0x07, 0xff]).unwrap();
        assert_eq!((t.tag, t.content, rest), (0x04, &[7u8][..], &[0xffu8][..]));
        assert_eq!(exactly(&[0x04, 0x01, 0x07, 0xff], 0x04).unwrap_err().code(), "der_trailing_data");
    }

    #[test]
    fn times_parse_both_forms() {
        let utc = Tlv { tag: tag::UTC_TIME, content: b"261111120000Z", whole: &[] };
        let generalized = Tlv { tag: tag::GENERALIZED_TIME, content: b"20261111120000Z", whole: &[] };
        assert_eq!(parse_time(&utc).unwrap(), parse_time(&generalized).unwrap());
        assert_eq!(parse_time(&utc).unwrap(), 1_794_398_400);
        let bad = Tlv { tag: tag::UTC_TIME, content: b"261311120000Z", whole: &[] };
        assert!(parse_time(&bad).is_err());
    }

    #[test]
    fn pem_round_trip_and_refusals() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x05];
        let p = to_pem("CERTIFICATE", &der);
        assert_eq!(pem_block(&p, "CERTIFICATE").unwrap(), der);
        assert_eq!(pem_block(&p, "CERTIFICATE REQUEST").unwrap_err().code(), "pem_shape");
        assert_eq!(pem_block(&format!("{p}{p}"), "CERTIFICATE").unwrap_err().code(), "pem_trailing_data");
    }

    /// DER for one element (definite length, minimal form).
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n <= 0xff => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }
    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }
    fn name(cn: &[u8]) -> Vec<u8> {
        let atv = tlv(tag::SEQUENCE, &cat(&[tlv(tag::OID, oid::COMMON_NAME), tlv(tag::UTF8_STRING, cn)]));
        tlv(tag::SEQUENCE, &tlv(tag::SET, &atv))
    }
    fn ext(o: &[u8], critical: Option<u8>, value: &[u8]) -> Vec<u8> {
        let mut parts = vec![tlv(tag::OID, o)];
        if let Some(c) = critical { parts.push(tlv(tag::BOOLEAN, &[c])); }
        parts.push(tlv(tag::OCTET_STRING, value));
        tlv(tag::SEQUENCE, &cat(&parts))
    }
    /// The parts of a certificate that `parse_certificate` reads, each replaceable.
    struct Parts { serial: Vec<u8>, tbs_alg: Vec<u8>, subject: Vec<u8>, times: (Vec<u8>, Vec<u8>), extensions: Vec<Vec<u8>> }
    impl Parts {
        fn good() -> Self {
            let bc = ext(oid::BASIC_CONSTRAINTS, Some(0xff), &tlv(tag::SEQUENCE, &tlv(tag::BOOLEAN, &[0xff])));
            let san = ext(oid::SUBJECT_ALT_NAME, None, &tlv(tag::SEQUENCE, &tlv(tag::DNS_NAME, b"gateway.example.test")));
            Parts {
                serial: tlv(tag::INTEGER, &[0x01, 0x02]),
                tbs_alg: tlv(tag::SEQUENCE, &tlv(tag::OID, oid::ED25519)),
                subject: name(b"spudguard-device"),
                times: (tlv(tag::UTC_TIME, b"261111120000Z"), tlv(tag::UTC_TIME, b"271111120000Z")),
                extensions: vec![tlv(tag::CTX3, &tlv(tag::SEQUENCE, &cat(&[bc, san])))],
            }
        }
        fn der(&self) -> Vec<u8> {
            let alg = tlv(tag::SEQUENCE, &tlv(tag::OID, oid::ED25519));
            let spki = spud_wire::enroll::ed25519_spki_der(&[7u8; 32]);
            let mut tbs = vec![
                tlv(tag::CTX0, &tlv(tag::INTEGER, &[2])),
                self.serial.clone(),
                self.tbs_alg.clone(),
                name(b"issuer"),
                tlv(tag::SEQUENCE, &cat(&[self.times.0.clone(), self.times.1.clone()])),
                self.subject.clone(),
                spki,
            ];
            tbs.extend(self.extensions.iter().cloned());
            let mut sig = vec![0u8];
            sig.extend([0u8; 64]);
            tlv(tag::SEQUENCE, &cat(&[tlv(tag::SEQUENCE, &cat(&tbs)), alg, tlv(tag::BIT_STRING, &sig)]))
        }
    }

    #[test]
    fn certificate_reader_refuses_what_der_and_the_certificate_profile_forbid() {
        let c = parse_certificate(&Parts::good().der()).unwrap();
        assert!(c.is_ca && c.dns_names == ["gateway.example.test"] && c.serial_hex == "0102");
        assert_eq!(c.subject_cn.as_deref(), Some("spudguard-device"));
        let refused = |edit: &dyn Fn(&mut Parts)| {
            let mut p = Parts::good();
            edit(&mut p);
            parse_certificate(&p.der()).unwrap_err().code()
        };
        // The signed part names the same signature algorithm as the outer one.
        assert_eq!(refused(&|p| p.tbs_alg = tlv(tag::SEQUENCE, &tlv(tag::OID, &[0x2b, 0x65, 0x71]))), "certificate_signature_mismatch");
        // A serial is a positive integer in its shortest form.
        for bad in [&[0x00, 0x01][..], &[0x80], &[0x00], &[0xff, 0x80]] {
            assert_eq!(refused(&|p| p.serial = tlv(tag::INTEGER, bad)), "certificate_serial", "{bad:?}");
        }
        // Validity runs forwards.
        assert_eq!(refused(&|p| p.times = (p.times.1.clone(), p.times.0.clone())), "certificate_validity");
        // One extensions block, each extension once, each a SEQUENCE, a critical flag only as TRUE.
        assert_eq!(refused(&|p| p.extensions.push(p.extensions[0].clone())), "certificate_shape");
        let bc = |crit| ext(oid::BASIC_CONSTRAINTS, crit, &tlv(tag::SEQUENCE, &tlv(tag::BOOLEAN, &[0xff])));
        assert_eq!(refused(&|p| p.extensions = vec![tlv(tag::CTX3, &tlv(tag::SEQUENCE, &cat(&[bc(None), bc(None)])))]), "der_extension_repeated");
        assert_eq!(refused(&|p| p.extensions = vec![tlv(tag::CTX3, &tlv(tag::SEQUENCE, &bc(Some(0x00))))]), "der_extension");
        let not_seq = tlv(tag::SET, &cat(&[tlv(tag::OID, oid::BASIC_CONSTRAINTS), tlv(tag::OCTET_STRING, &tlv(tag::SEQUENCE, &[]))]));
        assert_eq!(refused(&|p| p.extensions = vec![tlv(tag::CTX3, &tlv(tag::SEQUENCE, &not_seq))]), "der_extension");
        // A name is SETs of SEQUENCEs, and its text holds no control or direction characters.
        let atv_set = tlv(tag::SEQUENCE, &tlv(tag::SET, &tlv(tag::SET, &cat(&[tlv(tag::OID, oid::COMMON_NAME), tlv(tag::UTF8_STRING, b"x")]))));
        assert_eq!(refused(&|p| p.subject = atv_set.clone()), "der_name");
        assert_eq!(refused(&|p| p.subject = name("device\u{202e}x".as_bytes())), "der_name");
        // A DNS name is printable ASCII.
        for bad in [&b"gate\x01way"[..], "gäte.example.test".as_bytes()] {
            let san = ext(oid::SUBJECT_ALT_NAME, None, &tlv(tag::SEQUENCE, &tlv(tag::DNS_NAME, bad)));
            assert_eq!(refused(&|p| p.extensions = vec![tlv(tag::CTX3, &tlv(tag::SEQUENCE, &san))]), "der_extension");
        }
    }

    #[test]
    fn hostile_requests_are_refused_without_panic() {
        let (_, pem) = crate::pki::tests::request();
        let good = pem_block(&pem, "CERTIFICATE REQUEST").unwrap();
        parse_request(&good).unwrap();
        // Every truncation, every single-byte change and every byte appended is refused or,
        // for a change inside the unread subject or attributes, still caught by the signature.
        for n in 0..good.len() {
            assert!(parse_request(good.get(..n).unwrap()).is_err(), "prefix {n}");
        }
        for i in 0..good.len() {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut b = good.clone();
                b[i] ^= flip;
                assert!(parse_request(&b).is_err(), "byte {i} ^ {flip:#x}");
            }
        }
        let mut longer = good.clone();
        longer.push(0);
        assert_eq!(parse_request(&longer).unwrap_err().code(), "der_trailing_data");
        // An indefinite length, a long-form length of three bytes, a high tag number.
        assert_eq!(read(&[0x30, 0x80, 0x00, 0x00]).unwrap_err().code(), "der_length");
        assert_eq!(read(&[0x30, 0x83, 0x00, 0x00, 0x01, 0x00]).unwrap_err().code(), "der_length");
        assert_eq!(read(&[0x1f, 0x81, 0x01, 0x00]).unwrap_err().code(), "der_tag");
        assert_eq!(read(&vec![0x04; MAX_DER + 1]).unwrap_err().code(), "der_too_large");
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let _ = parse_request(&b);
            let _ = parse_certificate(&b);
        }
    }

    #[test]
    fn spki_must_be_ed25519() {
        let key = [7u8; 32];
        let spki = spud_wire::enroll::ed25519_spki_der(&key);
        assert_eq!(ed25519_key_of_spki(&spki).unwrap(), key);
        let mut other = spki.clone();
        if let Some(b) = other.get_mut(8) {
            *b = 0x71;
        }
        assert_eq!(ed25519_key_of_spki(&other).unwrap_err().code(), "not_ed25519");
    }
}
