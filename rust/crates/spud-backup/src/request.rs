//! Fixed read-only backup verbs; no paths in protocol data.
use crate::error::{BackupError, Result, ensure};
use spud_proto::{
    Map, Value,
    strict::{Limits, parse},
};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Snapshot(u8),
    Part(String),
    LedgerPart(String),
}
pub fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Request {
    pub fn from_command(command: &str) -> Result<Self> {
        match command {
            "snapshot-v1" => Ok(Self::Snapshot(1)),
            "snapshot-v2" => Ok(Self::Snapshot(2)),
            "snapshot-v3" => Ok(Self::Snapshot(3)),
            s => {
                if let Some(h) = s.strip_prefix("part-v2 ")
                    && valid_hash(h)
                {
                    return Ok(Self::Part(h.into()));
                }
                if let Some(h) = s.strip_prefix("ledger-part-v3 ")
                    && valid_hash(h)
                {
                    return Ok(Self::LedgerPart(h.into()));
                }
                Err(BackupError::rejected("backup_command_not_allowed"))
            }
        }
    }
    pub fn to_value(&self) -> Value {
        let (v, op, sha) = match self {
            Self::Snapshot(v) => (*v, "snapshot", None),
            Self::Part(h) => (2, "part", Some(h)),
            Self::LedgerPart(h) => (3, "ledger_part", Some(h)),
        };
        let mut m = Map::new();
        m.insert("schema_version".into(), u32::from(v).into());
        m.insert("operation".into(), op.into());
        if let Some(h) = sha {
            m.insert("sha256".into(), h.as_str().into());
        }
        Value::Object(m)
    }
    pub fn encode(&self) -> Vec<u8> {
        spud_proto::canonical::to_vec(&self.to_value())
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure(bytes.len() <= 256, "backup_request_limit")?;
        let v = parse(bytes, &Limits::with_max_bytes(256)).map_err(|e| BackupError::rejected(e.code()))?;
        let m = v.as_object().ok_or(BackupError::rejected("backup_request_schema"))?;
        let ver = m.get("schema_version").and_then(Value::as_number).and_then(|n| n.as_i64());
        let request = match (ver, m.get("operation").and_then(Value::as_str)) {
            (Some(v @ 1..=3), Some("snapshot")) => Self::Snapshot(v as u8),
            (Some(2), Some("part")) => Self::Part(
                m.get("sha256")
                    .and_then(Value::as_str)
                    .filter(|h| valid_hash(h))
                    .ok_or(BackupError::rejected("backup_request_schema"))?
                    .into(),
            ),
            (Some(3), Some("ledger_part")) => Self::LedgerPart(
                m.get("sha256")
                    .and_then(Value::as_str)
                    .filter(|h| valid_hash(h))
                    .ok_or(BackupError::rejected("backup_request_schema"))?
                    .into(),
            ),
            _ => return Err(BackupError::rejected("backup_request_schema")),
        };
        ensure(v == request.to_value(), "backup_request_schema")?;
        Ok(request)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    #[test]
    fn exact_verbs_and_json_types() {
        for c in ["snapshot-v1", "snapshot-v2", "snapshot-v3"] {
            let r = Request::from_command(c).unwrap();
            assert_eq!(Request::parse(&r.encode()).unwrap(), r);
        }
        for b in [
            b"{\"schema_version\":true,\"operation\":\"snapshot\"}".as_slice(),
            b"{\"schema_version\":1,\"schema_version\":1,\"operation\":\"snapshot\"}",
            b"{\"schema_version\":1,\"operation\":\"snapshot\",\"path\":\"/tmp\"}",
        ] {
            assert!(Request::parse(b).is_err());
        }
        assert!(Request::from_command("snapshot-v1;whoami").is_err());
    }
    proptest! {#[test]fn request_parser_never_panics(b in proptest::collection::vec(any::<u8>(),0..600)){let _=Request::parse(&b);}}
}
