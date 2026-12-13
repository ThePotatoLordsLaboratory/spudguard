//! Owner-pinned private fixtures: operator-import integrity, never device authentication.
use crate::{Error, Result};
use serde::Deserialize;
use spud_proto::{Value, strict::Limits};
use std::path::Path;

pub const MAX_FIXTURE_BYTES: u64 = 4 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    collector_id: String,
    records: Vec<Value>,
}
/// Cannot be constructed from an input boolean or source identity claim.
/// The hash and expected collector must be supplied independently by the operator.
pub struct PinnedFixture {
    pub(crate) collector: String,
    pub(crate) sha256: String,
    pub(crate) records: Vec<Value>,
    pub(crate) shadow: bool,
    /// The extra input a live case came from (its source name). `None` for the main input
    /// and for operator fixtures.
    pub(crate) input: Option<&'static str>,
}
impl PinnedFixture {
    pub fn load(path: &Path, expected_sha256: &str, expected_collector: &str) -> Result<Self> {
        crate::runtime::check_replay_path(path)?;
        valid_hash(expected_sha256)?;
        let bytes = spud_store::fs::read_private_file_bounded(
            path,
            MAX_FIXTURE_BYTES,
            spud_store::fs::ModeRule::ExactlyOwnerRw,
        )?;
        if spud_proto::digest::sha256_hex(&bytes).as_str() != expected_sha256 {
            return Err(Error::new("fixture_hash_mismatch"));
        }
        let env: Envelope = spud_proto::from_slice(&bytes, &Limits::IMPORT).map_err(|e| Error::new(e.code()))?;
        if env.schema != "spudguard.offline-fixture.v1" || env.collector_id != expected_collector {
            return Err(Error::new("fixture_source_mismatch"));
        }
        spud_proto::types::text::label(expected_collector, 80).map_err(|e| Error::new(e.code()))?;
        if !(1..=1000).contains(&env.records.len()) {
            return Err(Error::new("fixture_record_count"));
        }
        for record in &env.records {
            if record.as_object().is_none() {
                return Err(Error::new("invalid_fixture_record"));
            }
            if spud_proto::canonical::to_vec(record).len() > 65536 {
                return Err(Error::new("event_size_limit"));
            }
            // Never allow raw input to impersonate the normalized manager envelope.
            for key in [
                "collector_id",
                "event_id",
                "source_format",
                "provenance",
                "identity_assurance",
                "offline_replay",
                "test_event",
                "execution",
                "protected",
                "containment_eligible",
            ] {
                if record.get(key).is_some() {
                    return Err(Error::new("fixture_spoofed_envelope"));
                }
            }
        }
        Ok(Self {
            collector: env.collector_id,
            sha256: expected_sha256.to_owned(),
            records: env.records,
            shadow: false,
            input: None,
        })
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}
pub(crate) fn valid_hash(hash: &str) -> Result<()> {
    if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else {
        Err(Error::new("invalid_hash"))
    }
}
