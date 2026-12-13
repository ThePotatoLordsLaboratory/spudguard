//! Bounded package inventory and listener metadata (BN-08), as received centrally.
//!
//! Inventory arrives as a *census*: one small header, then ordered batches of at most
//! 16 KiB, the last flagged `last`. A census that is out of order, over any bound, or
//! that never reaches its last batch is refused: an incomplete inventory is never
//! matched as if it were complete. Rows carry only package metadata; any unknown field
//! (a password, an environment dump, a URL) rejects the batch.

use crate::error::{IntelError, Result, codes};
use crate::image::is_image_digest;
use crate::limits::*;
use crate::text::is_token;
use crate::version::Ecosystem;
use serde::Deserialize;
use spud_proto::strict::Limits;
use std::collections::HashSet;

/// Census header schema.
pub const HEADER_SCHEMA: &str = "spudguard.inventory.header.v1";
/// Census batch schema.
pub const BATCH_SCHEMA: &str = "spudguard.inventory.batch.v1";
/// Listener snapshot schema.
pub const LISTENER_DOC_SCHEMA: &str = "spudguard.inventory.listeners.v1";

/// Opens a census.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryHeader {
    /// Always [`HEADER_SCHEMA`].
    pub schema: String,
    /// Authenticated device the census describes.
    pub device_id: String,
    /// Identifier tying batches to this header.
    pub census_id: String,
    /// Package ecosystem.
    pub ecosystem: Ecosystem,
    /// Distro release label (for example `debian-12`). Must name an advisory snapshot's release.
    pub release: String,
    /// Machine architecture.
    pub arch: String,
    /// Collection time (unix seconds).
    pub collected_at: i64,
    /// Set when the census is of a container image and not of the device itself: the image's
    /// manifest digest (`sha256:...`). A tag is not accepted.
    #[serde(default)]
    pub image_digest: Option<String>,
}

/// One installed package.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRow {
    /// Binary package name.
    pub name: String,
    /// Installed binary version (full distro version string).
    pub version: String,
    /// Package architecture, if multi-arch.
    #[serde(default)]
    pub arch: Option<String>,
    /// Source package name, if different from the binary name.
    #[serde(default)]
    pub source: Option<String>,
    /// Source package version, if different from the binary version (for example binNMU builds).
    #[serde(default)]
    pub source_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBatch {
    schema: String,
    census_id: String,
    seq: u32,
    last: bool,
    rows: Vec<PackageRow>,
}

fn is_version_text(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_VERSION_BYTES && s.bytes().all(|b| b.is_ascii_graphic())
}

fn validate_row(r: &PackageRow) -> Result<()> {
    let ok = is_token(&r.name, MAX_TEXT_BYTES)
        && is_version_text(&r.version)
        && r.arch.as_deref().is_none_or(|a| is_token(a, 32))
        && r.source.as_deref().is_none_or(|s| is_token(s, MAX_TEXT_BYTES))
        && r.source_version.as_deref().is_none_or(is_version_text)
        && (r.source_version.is_none() || r.source.is_some());
    if !ok {
        return Err(IntelError::rejected(codes::BAD_ROW));
    }
    let size = 16
        + r.name.len()
        + r.version.len()
        + r.arch.as_ref().map_or(0, String::len)
        + r.source.as_ref().map_or(0, String::len)
        + r.source_version.as_ref().map_or(0, String::len);
    if size > MAX_ROW_BYTES {
        return Err(IntelError::rejected(codes::ROW_TOO_LARGE));
    }
    Ok(())
}

/// A complete, bounded inventory.
#[derive(Clone, Debug)]
pub struct Inventory {
    /// Census header.
    pub header: InventoryHeader,
    /// Installed packages (exact duplicates removed).
    pub rows: Vec<PackageRow>,
    /// Exact duplicate rows dropped.
    pub duplicates: u64,
}

/// Accumulates a census batch by batch.
#[derive(Debug)]
pub struct CensusBuilder {
    header: InventoryHeader,
    rows: Vec<PackageRow>,
    seen: HashSet<PackageRow>,
    bytes: usize,
    next_seq: u32,
    closed: bool,
    duplicates: u64,
}

impl CensusBuilder {
    /// Parse and validate the header document.
    pub fn begin(header_bytes: &[u8]) -> Result<Self> {
        let limits = Limits {
            max_bytes: MAX_HEADER_BYTES,
            max_depth: 4,
            max_string_bytes: 256,
            max_container_items: 16,
            max_total_values: 32,
            allow_floats: false,
        };
        let header: InventoryHeader = spud_proto::from_slice(header_bytes, &limits)?;
        let ok = header.schema == HEADER_SCHEMA
            && is_token(&header.device_id, MAX_TOKEN_BYTES)
            && is_token(&header.census_id, MAX_TOKEN_BYTES)
            && is_token(&header.release, MAX_TOKEN_BYTES)
            && is_token(&header.arch, 32)
            && header.collected_at >= 0
            && header.image_digest.as_deref().is_none_or(is_image_digest);
        if !ok {
            return Err(IntelError::rejected(codes::INVENTORY_SCHEMA));
        }
        Ok(CensusBuilder {
            header,
            rows: Vec::new(),
            seen: HashSet::new(),
            bytes: header_bytes.len(),
            next_seq: 0,
            closed: false,
            duplicates: 0,
        })
    }

    /// Add the next batch. Batches must arrive in order with no gaps.
    pub fn push_batch(&mut self, batch_bytes: &[u8]) -> Result<()> {
        if self.closed {
            return Err(IntelError::rejected(codes::CENSUS_CLOSED));
        }
        if batch_bytes.len() > MAX_BATCH_BYTES {
            return Err(IntelError::rejected(codes::BATCH_TOO_LARGE));
        }
        if self.bytes.saturating_add(batch_bytes.len()) > MAX_CENSUS_BYTES {
            return Err(IntelError::rejected(codes::INVENTORY_TOO_LARGE));
        }
        let limits = Limits {
            max_bytes: MAX_BATCH_BYTES,
            max_depth: 6,
            max_string_bytes: 512,
            max_container_items: 1_024,
            max_total_values: 8_192,
            allow_floats: false,
        };
        let batch: RawBatch = spud_proto::from_slice(batch_bytes, &limits)?;
        if batch.schema != BATCH_SCHEMA || batch.census_id != self.header.census_id {
            return Err(IntelError::rejected(codes::INVENTORY_SCHEMA));
        }
        if batch.seq != self.next_seq {
            return Err(IntelError::rejected(codes::BATCH_SEQUENCE));
        }
        if self.rows.len().saturating_add(batch.rows.len()) > MAX_INVENTORY_ROWS {
            return Err(IntelError::rejected(codes::TOO_MANY_ROWS));
        }
        // Validate the whole batch before accepting any of it.
        for r in &batch.rows {
            validate_row(r)?;
        }
        for r in batch.rows {
            if self.seen.contains(&r) {
                self.duplicates += 1;
            } else {
                self.seen.insert(r.clone());
                self.rows.push(r);
            }
        }
        self.bytes = self.bytes.saturating_add(batch_bytes.len());
        self.next_seq = self.next_seq.saturating_add(1);
        self.closed = batch.last;
        Ok(())
    }

    /// Finish. Fails unless the batch flagged `last` was received.
    pub fn finish(self) -> Result<Inventory> {
        if !self.closed {
            return Err(IntelError::rejected(codes::TRUNCATED_CENSUS));
        }
        Ok(Inventory { header: self.header, rows: self.rows, duplicates: self.duplicates })
    }
}

/// Transport protocol of a listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// How widely a listener is bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Bind {
    /// Loopback only.
    Loopback,
    /// A private/LAN interface address.
    Private,
    /// The wildcard address (all interfaces).
    Wildcard,
    /// A publicly routable interface address.
    Public,
}

impl Bind {
    /// Whether anything other than the local host can address this listener (by bind
    /// address alone: a firewall may still block it).
    pub fn is_remote(self) -> bool {
        self != Bind::Loopback
    }
}

/// Whether the endpoint could attribute the listener to a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Attribution {
    /// Owner package known.
    Attributed,
    /// Owner unknown (unprivileged observation, other namespace, short-lived socket).
    Unattributed,
}

/// One observed listener (declared metadata, never an active probe).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// Protocol.
    pub proto: Proto,
    /// Port.
    pub port: u16,
    /// Bind scope.
    pub bind: Bind,
    /// Attribution state.
    pub attribution: Attribution,
    /// Owning package (binary or source name); required exactly when attributed.
    #[serde(default)]
    pub package: Option<String>,
}

impl Listener {
    pub(crate) fn valid(&self) -> bool {
        self.port != 0
            && match (self.attribution, self.package.as_deref()) {
                (Attribution::Attributed, Some(p)) => is_token(p, MAX_TEXT_BYTES),
                (Attribution::Unattributed, None) => true,
                _ => false,
            }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListeners {
    schema: String,
    device_id: String,
    collected_at: i64,
    complete: bool,
    listeners: Vec<Listener>,
}

/// A bounded listener snapshot.
#[derive(Clone, Debug)]
pub struct ListenerSnapshot {
    /// Device the snapshot describes.
    pub device_id: String,
    /// Collection time (unix seconds).
    pub collected_at: i64,
    /// The endpoint states the snapshot is complete (not truncated).
    pub complete: bool,
    /// Listener rows.
    pub listeners: Vec<Listener>,
}

impl ListenerSnapshot {
    /// Parse a listener snapshot document.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let limits = Limits {
            max_bytes: MAX_LISTENER_DOC_BYTES,
            max_depth: 5,
            max_string_bytes: 256,
            max_container_items: MAX_LISTENERS + 1,
            max_total_values: MAX_LISTENERS * 8 + 64,
            allow_floats: false,
        };
        let raw: RawListeners = spud_proto::from_slice(bytes, &limits)?;
        if raw.schema != LISTENER_DOC_SCHEMA || !is_token(&raw.device_id, MAX_TOKEN_BYTES) || raw.collected_at < 0 {
            return Err(IntelError::rejected(codes::LISTENER_SCHEMA));
        }
        if raw.listeners.len() > MAX_LISTENERS {
            return Err(IntelError::rejected(codes::TOO_MANY_LISTENERS));
        }
        for l in &raw.listeners {
            if !l.valid() {
                return Err(IntelError::rejected(codes::BAD_LISTENER));
            }
        }
        Ok(ListenerSnapshot {
            device_id: raw.device_id,
            collected_at: raw.collected_at,
            complete: raw.complete,
            listeners: raw.listeners,
        })
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;

    pub fn header(eco: &str, release: &str) -> Vec<u8> {
        format!(
            "{{\"schema\":\"{HEADER_SCHEMA}\",\"device_id\":\"dev-1\",\"census_id\":\"c1\",\"ecosystem\":\"{eco}\",\
             \"release\":\"{release}\",\"arch\":\"amd64\",\"collected_at\":1000}}"
        )
        .into_bytes()
    }

    pub fn batch(seq: u32, last: bool, rows: &[(&str, &str)]) -> Vec<u8> {
        let rows = rows
            .iter()
            .map(|(n, v)| format!("{{\"name\":\"{n}\",\"version\":\"{v}\"}}"))
            .collect::<Vec<_>>()
            .join(",");
        format!("{{\"schema\":\"{BATCH_SCHEMA}\",\"census_id\":\"c1\",\"seq\":{seq},\"last\":{last},\"rows\":[{rows}]}}")
            .into_bytes()
    }

    /// One-batch inventory from `(name, version)` rows.
    pub fn inventory(eco: &str, release: &str, rows: &[(&str, &str)]) -> Inventory {
        let mut b = CensusBuilder::begin(&header(eco, release)).unwrap();
        b.push_batch(&batch(0, true, rows)).unwrap();
        b.finish().unwrap()
    }

    pub fn listeners(complete: bool, rows: &[(&str, u16, &str, Option<&str>)]) -> ListenerSnapshot {
        let rows = rows
            .iter()
            .map(|(proto, port, bind, pkg)| match pkg {
                Some(p) => format!(
                    "{{\"proto\":\"{proto}\",\"port\":{port},\"bind\":\"{bind}\",\"attribution\":\"attributed\",\"package\":\"{p}\"}}"
                ),
                None => format!("{{\"proto\":\"{proto}\",\"port\":{port},\"bind\":\"{bind}\",\"attribution\":\"unattributed\"}}"),
            })
            .collect::<Vec<_>>()
            .join(",");
        let doc = format!(
            "{{\"schema\":\"{LISTENER_DOC_SCHEMA}\",\"device_id\":\"dev-1\",\"collected_at\":1000,\"complete\":{complete},\"listeners\":[{rows}]}}"
        );
        ListenerSnapshot::parse(doc.as_bytes()).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn test_census_in_order_completes() {
        let mut b = CensusBuilder::begin(&header("deb", "debian-12")).unwrap();
        b.push_batch(&batch(0, false, &[("a", "1.0-1"), ("b", "2.0-1")])).unwrap();
        b.push_batch(&batch(1, true, &[("c", "3.0-1"), ("a", "1.0-1")])).unwrap();
        let inv = b.finish().unwrap();
        assert_eq!((inv.rows.len(), inv.duplicates), (3, 1));
        assert_eq!(inv.header.ecosystem, Ecosystem::Deb);
    }

    #[test]
    fn test_truncated_census_is_refused() {
        let mut b = CensusBuilder::begin(&header("deb", "debian-12")).unwrap();
        b.push_batch(&batch(0, false, &[("a", "1.0-1")])).unwrap();
        assert_eq!(b.finish().unwrap_err().code(), "truncated_census");
        let b = CensusBuilder::begin(&header("deb", "debian-12")).unwrap();
        assert_eq!(b.finish().unwrap_err().code(), "truncated_census");
    }

    #[test]
    fn test_batch_ordering_gaps_replays_and_closed_census() {
        let mut b = CensusBuilder::begin(&header("deb", "d")).unwrap();
        assert_eq!(b.push_batch(&batch(1, false, &[])).unwrap_err().code(), "batch_sequence");
        b.push_batch(&batch(0, false, &[("a", "1")])).unwrap();
        assert_eq!(b.push_batch(&batch(0, false, &[("a", "1")])).unwrap_err().code(), "batch_sequence");
        assert_eq!(b.push_batch(&batch(2, false, &[])).unwrap_err().code(), "batch_sequence");
        b.push_batch(&batch(1, true, &[])).unwrap();
        assert_eq!(b.push_batch(&batch(2, true, &[])).unwrap_err().code(), "census_closed");
    }

    #[test]
    fn test_foreign_census_id_and_schema_refused() {
        let mut b = CensusBuilder::begin(&header("deb", "d")).unwrap();
        let other = String::from_utf8(batch(0, true, &[])).unwrap().replace("\"c1\"", "\"c2\"");
        assert_eq!(b.push_batch(other.as_bytes()).unwrap_err().code(), "inventory_schema");
        let wrong = String::from_utf8(batch(0, true, &[])).unwrap().replace("batch.v1", "batch.v9");
        assert_eq!(b.push_batch(wrong.as_bytes()).unwrap_err().code(), "inventory_schema");
    }

    #[test]
    fn test_secret_like_fields_reject_the_batch() {
        let mut b = CensusBuilder::begin(&header("deb", "d")).unwrap();
        for extra in ["\"password\":\"hunter2\"", "\"env\":{\"TOKEN\":\"x\"}", "\"url\":\"https://u:p@h/\""] {
            let doc = format!(
                "{{\"schema\":\"{BATCH_SCHEMA}\",\"census_id\":\"c1\",\"seq\":0,\"last\":true,\"rows\":[{{\"name\":\"a\",\"version\":\"1\",{extra}}}]}}"
            );
            assert_eq!(b.push_batch(doc.as_bytes()).unwrap_err().code(), "invalid_schema", "{extra}");
        }
        let top = String::from_utf8(batch(0, true, &[])).unwrap().replacen('{', "{\"api_key\":\"k\",", 1);
        assert!(b.push_batch(top.as_bytes()).is_err());
    }

    #[test]
    fn test_row_validation_and_size() {
        let mut b = CensusBuilder::begin(&header("deb", "d")).unwrap();
        for (n, v) in [("bad name", "1"), ("", "1"), ("a", ""), ("a", "1 2"), ("caf\\u00e9", "1"), ("-a", "1")] {
            let r = b.push_batch(&batch(0, true, &[(n, v)]));
            assert!(r.is_err(), "{n:?} {v:?}");
        }
        let long = "a".repeat(120);
        let doc = format!(
            "{{\"schema\":\"{BATCH_SCHEMA}\",\"census_id\":\"c1\",\"seq\":0,\"last\":true,\"rows\":[{{\"name\":\"{long}\",\
             \"version\":\"{v}\",\"arch\":\"{a}\",\"source\":\"{long}\",\"source_version\":\"{v}\"}}]}}",
            v = "1".repeat(120),
            a = "x".repeat(30)
        );
        assert_eq!(b.push_batch(doc.as_bytes()).unwrap_err().code(), "inventory_row_too_large");
        // source_version without source is incoherent.
        let doc = format!(
            "{{\"schema\":\"{BATCH_SCHEMA}\",\"census_id\":\"c1\",\"seq\":0,\"last\":true,\"rows\":[{{\"name\":\"a\",\"version\":\"1\",\"source_version\":\"1\"}}]}}"
        );
        assert_eq!(b.push_batch(doc.as_bytes()).unwrap_err().code(), "bad_inventory_row");
        // A rejected batch leaves the census untouched and usable.
        b.push_batch(&batch(0, true, &[("ok", "1")])).unwrap();
        assert_eq!(b.finish().unwrap().rows.len(), 1);
    }

    #[test]
    fn test_batch_and_census_size_bounds() {
        let mut b = CensusBuilder::begin(&header("deb", "d")).unwrap();
        let big = vec![b' '; MAX_BATCH_BYTES + 1];
        assert_eq!(b.push_batch(&big).unwrap_err().code(), "batch_too_large");
        // Exercise the row cap and the census byte cap directly.
        let mut c = CensusBuilder::begin(&header("deb", "d")).unwrap();
        c.rows = (0..MAX_INVENTORY_ROWS).map(|i| PackageRow { name: format!("p{i}"), version: "1".into(), arch: None, source: None, source_version: None }).collect();
        assert_eq!(c.push_batch(&batch(0, true, &[("extra", "1")])).unwrap_err().code(), "too_many_inventory_rows");
        c.bytes = MAX_CENSUS_BYTES;
        assert_eq!(c.push_batch(&batch(0, true, &[("extra", "1")])).unwrap_err().code(), "inventory_too_large");
    }

    #[test]
    fn test_header_validation() {
        let h = String::from_utf8(header("deb", "d")).unwrap();
        assert!(CensusBuilder::begin(h.replace("\"deb\"", "\"apk\"").as_bytes()).is_err());
        assert!(CensusBuilder::begin(h.replace("header.v1", "header.v2").as_bytes()).is_err());
        assert!(CensusBuilder::begin(h.replace("dev-1", "dev 1").as_bytes()).is_err());
        assert!(CensusBuilder::begin(h.replacen('{', "{\"x\":1,", 1).as_bytes()).is_err());
        assert!(CensusBuilder::begin(&vec![b' '; MAX_HEADER_BYTES + 1]).is_err());
    }

    #[test]
    fn test_listener_snapshot_rules() {
        let l = listeners(true, &[("tcp", 22, "wildcard", Some("openssh-server")), ("udp", 53, "loopback", None)]);
        assert_eq!(l.listeners.len(), 2);
        assert!(l.complete);
        let doc = |row: &str| {
            format!("{{\"schema\":\"{LISTENER_DOC_SCHEMA}\",\"device_id\":\"d\",\"collected_at\":1,\"complete\":true,\"listeners\":[{row}]}}")
        };
        for row in [
            r#"{"proto":"tcp","port":22,"bind":"wildcard","attribution":"attributed"}"#,
            r#"{"proto":"tcp","port":22,"bind":"wildcard","attribution":"unattributed","package":"x"}"#,
            r#"{"proto":"tcp","port":0,"bind":"wildcard","attribution":"unattributed"}"#,
            r#"{"proto":"tcp","port":70000,"bind":"wildcard","attribution":"unattributed"}"#,
            r#"{"proto":"sctp","port":1,"bind":"wildcard","attribution":"unattributed"}"#,
            r#"{"proto":"tcp","port":1,"bind":"wildcard","attribution":"unattributed","cmdline":"x"}"#,
        ] {
            assert!(ListenerSnapshot::parse(doc(row).as_bytes()).is_err(), "{row}");
        }
        let many = vec![r#"{"proto":"tcp","port":1,"bind":"loopback","attribution":"unattributed"}"#; MAX_LISTENERS + 1].join(",");
        assert_eq!(ListenerSnapshot::parse(doc(&many).as_bytes()).unwrap_err().code(), "too_many_listeners");
        let ok = vec![r#"{"proto":"tcp","port":1,"bind":"loopback","attribution":"unattributed"}"#; MAX_LISTENERS].join(",");
        assert_eq!(ListenerSnapshot::parse(doc(&ok).as_bytes()).unwrap().listeners.len(), MAX_LISTENERS);
    }

    proptest! {
        #[test]
        fn prop_census_parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = CensusBuilder::begin(&data);
            let mut b = CensusBuilder::begin(&header("deb", "d")).unwrap();
            let _ = b.push_batch(&data);
            let _ = ListenerSnapshot::parse(&data);
        }

        #[test]
        fn prop_valid_batches_roundtrip(names in proptest::collection::vec("[a-z][a-z0-9+.-]{0,20}", 0..30)) {
            let rows: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "1.0-1")).collect();
            let inv = inventory("deb", "debian-12", &rows);
            let unique: std::collections::BTreeSet<&String> = names.iter().collect();
            prop_assert_eq!(inv.rows.len(), unique.len());
        }
    }
}
