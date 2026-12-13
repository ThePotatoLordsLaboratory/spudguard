//! Public pins and exact document requests; no node private signing material.
use std::path::Path;
use spud_proto::{Rejected, Value};
fn bad() -> Rejected { Rejected::new("approver_pin_invalid") }
pub fn load(path: &Path) -> Result<spud_response::two_codes::PublicPins, Rejected> {
    parse(&crate::config::trusted(path,1024)?.0)
}
pub fn parse(raw: &[u8]) -> Result<spud_response::two_codes::PublicPins, Rejected> {
    if raw.len() > 1024 { return Err(bad()); }
    let v = spud_proto::strict::parse(raw,&spud_proto::strict::Limits::MANIFEST).map_err(|_| bad())?;
    if v.as_object().is_none_or(|o| o.len()!=2) { return Err(bad()); }
    let decode = |name| -> Result<[u8;32],Rejected> {
        let s = v.get(name).and_then(Value::as_str).ok_or_else(bad)?;
        if s.len()!=64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err(bad()); }
        hex::decode(s).map_err(|_| bad())?.try_into().map_err(|_| bad())
    };
    spud_response::two_codes::PublicPins::new(decode("approve")?,decode("admin")?)
}
/// Exact bodies and bounded display expiry. The signed digest binds both bodies.
pub fn document_request(raw: &[u8], now: i64) -> Result<(Value,Value,i64),Rejected> {
    let v = spud_proto::strict::parse(raw,&spud_proto::strict::Limits::MANIFEST).map_err(|_| bad())?;
    if v.as_object().is_none_or(|o| o.len()!=4 || ["registry","policy","signed_at","not_after"].iter().any(|k| !o.contains_key(*k))) { return Err(bad()); }
    let at = v.get("signed_at").and_then(Value::as_i64).ok_or_else(bad)?;
    let expiry = v.get("not_after").and_then(Value::as_i64).ok_or_else(bad)?;
    if now < at || now >= expiry || expiry.checked_sub(at).is_none_or(|s| !(1..=90).contains(&s)) { return Err(Rejected::new("manifest_expired")); }
    let r = v.get("registry").cloned().ok_or_else(bad)?;
    let p = v.get("policy").cloned().ok_or_else(bad)?;
    crate::one_key::documents(&r,&p)?;
    Ok((r,p,expiry))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_file_refuses_extra_private_fields_overlap_and_noncanonical_pins() {
        let a = hex::encode(ed25519_dalek::SigningKey::from_bytes(&[1;32]).verifying_key().as_bytes());
        let b = hex::encode(ed25519_dalek::SigningKey::from_bytes(&[2;32]).verifying_key().as_bytes());
        let raw = format!(r#"{{"approve":"{a}","admin":"{b}"}}"#);
        assert!(parse(raw.as_bytes()).is_ok());
        for raw in [format!(r#"{{"approve":"{a}","admin":"{a}"}}"#),
            format!(r#"{{"approve":"{a}","admin":"{b}","secret":"extra"}}"#),
            format!(r#"{{"approve":"{}","admin":"{b}"}}"#,a.to_uppercase())] {
            assert!(parse(raw.as_bytes()).is_err());
        }
        assert!(parse(&vec![b' ';1025]).is_err());
    }
}
