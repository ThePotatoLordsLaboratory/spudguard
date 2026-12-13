//! What the manager's health record says about the sensors' black boxes (Wave 26A/26C): each
//! sensor's recorder storage, the counts over all of them, and the newest random inspection.
//!
//! The record is read whole under the health record's own cap (64 KiB); this reading takes at
//! most [`MAX_ROWS`] rows of it and drops any row it cannot read. A field it cannot read stays
//! unknown; nothing is guessed. The words are the manager's own codes, cut short, and are drawn
//! escaped.

use std::collections::BTreeMap;

use serde_json::Value as Json;

/// Rows read, at most (the manager writes at most 16).
pub const MAX_ROWS: usize = 16;
/// The longest device name or status word kept.
const MAX_WORD: usize = 64;

/// One sensor's recorder storage, as the manager last saw it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageRow {
    /// The device, as the manager names it.
    pub device: String,
    /// The site's name for the device or VM, when the site names it ([`BlackboxReading::apply_labels`]).
    pub label: Option<String>,
    /// MiB used.
    pub used_mib: Option<u64>,
    /// MiB the recorder may use.
    pub cap_mib: Option<u64>,
    /// Percent full, 0 to 100.
    pub fill_percent: Option<u64>,
    /// Segments kept.
    pub segments: Option<u64>,
    /// The recorder's own state word.
    pub state: Option<String>,
    /// Its mode word.
    pub mode: Option<String>,
    /// When the manager heard of it, in ms since 1970.
    pub received_ms: Option<u64>,
    /// Held for a case: nothing of it ages out.
    pub held: bool,
    /// A pull of it is waiting.
    pub pending_pull: bool,
    /// When it was last inspected, in ms since 1970.
    pub last_audit_ms: Option<u64>,
    /// How that inspection ended (`clean`, `pending`, or a finding's word).
    pub last_audit_status: Option<String>,
}

impl StorageRow {
    /// Whether the owner should look: held, a pull waiting, nine tenths full, or its newest
    /// inspection not clean. The manager's own rule, read the same way.
    pub fn needs_attention(&self) -> bool {
        self.held
            || self.pending_pull
            || self.fill_percent.is_some_and(|f| f >= 90)
            || self.last_audit_status.as_deref().is_some_and(|s| !matches!(s, "clean" | "pending"))
    }
}

/// The counts over every sensor that reports a black box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageSummary {
    /// Sensors that report one.
    pub sensors: u64,
    /// Rows in the record.
    pub shown: u64,
    /// Rows left out of it.
    pub omitted: u64,
    /// Held for a case.
    pub held: u64,
    /// A pull waiting.
    pub pending_pull: u64,
    /// Nine tenths full or more, over every sensor. `None` from an older manager that did not
    /// count it: never drawn as 0.
    pub fill_90_percent: Option<u64>,
    /// Needing the owner's eye.
    pub needs_attention: u64,
}

/// The newest inspection of a black box, random or asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LastAudit {
    /// Its id.
    pub audit_id: String,
    /// The device inspected.
    pub device: String,
    /// The site's name for the device or VM, when the site names it ([`BlackboxReading::apply_labels`]).
    pub label: Option<String>,
    /// What started it (`quiet_day`, `operator`, ...).
    pub trigger: Option<String>,
    /// The UTC day it was for.
    pub utc_day: Option<String>,
    /// Its status word.
    pub status: Option<String>,
    /// Findings.
    pub findings: Option<u64>,
    /// Whether the recording's hash chain was whole.
    pub chain_ok: Option<bool>,
    /// When it was started, in ms since 1970.
    pub created_ms: Option<u64>,
    /// When it finished, in ms since 1970; `None` while it runs.
    pub completed_ms: Option<u64>,
}

/// What the record says about black boxes, including that it says nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlackboxReading {
    /// The `blackbox_storage` list was there: some sensor reports a black box.
    pub reported: bool,
    /// The rows, at most [`MAX_ROWS`].
    pub rows: Vec<StorageRow>,
    /// The counts, when the record gave them.
    pub summary: Option<StorageSummary>,
    /// The newest inspection.
    pub last_audit: Option<LastAudit>,
    /// The manager could not read its storage view (a code).
    pub storage_error: Option<String>,
    /// The manager's random inspection failed (a code).
    pub audit_error: Option<String>,
}

fn word(v: Option<&Json>) -> Option<String> {
    clean(v?.as_str()?)
}

/// A word trimmed, without control characters and cut to [`MAX_WORD`]; an empty one is none.
fn clean(s: &str) -> Option<String> {
    let kept: String = s.chars().filter(|c| !c.is_control()).collect();
    let s = kept.trim();
    (!s.is_empty()).then(|| s.chars().take(MAX_WORD).collect())
}

fn num(v: Option<&Json>) -> Option<u64> {
    v.and_then(Json::as_u64)
}

fn flag(v: Option<&Json>) -> bool {
    v.and_then(Json::as_bool).unwrap_or(false)
}

impl BlackboxReading {
    /// Read `feeds.agents` of a health record. Anything not of its shape is left out.
    pub fn from_health(health: &Json) -> Self {
        let Some(agents) = health.get("feeds").and_then(|f| f.get("agents")) else { return Self::default() };
        let list = agents.get("blackbox_storage").and_then(Json::as_array);
        let rows = list
            .into_iter()
            .flatten()
            .take(MAX_ROWS)
            .filter_map(|r| {
                Some(StorageRow {
                    device: word(r.get("device"))?,
                    label: word(r.get("label")),
                    used_mib: num(r.get("used_mib")),
                    cap_mib: num(r.get("cap_mib")).filter(|c| *c > 0),
                    fill_percent: num(r.get("fill_percent")).map(|f| f.min(100)),
                    segments: num(r.get("segments")),
                    state: word(r.get("state")),
                    mode: word(r.get("mode")),
                    received_ms: num(r.get("received_ms")),
                    held: flag(r.get("held")),
                    pending_pull: flag(r.get("pending_pull")),
                    last_audit_ms: num(r.get("last_audit_ms")),
                    last_audit_status: word(r.get("last_audit_status")),
                })
            })
            .collect();
        let summary = agents.get("blackbox_storage_summary").filter(|s| s.is_object()).map(|s| StorageSummary {
            sensors: num(s.get("sensors")).unwrap_or(0),
            shown: num(s.get("shown")).unwrap_or(0),
            omitted: num(s.get("omitted")).unwrap_or(0),
            held: num(s.get("held")).unwrap_or(0),
            pending_pull: num(s.get("pending_pull")).unwrap_or(0),
            fill_90_percent: num(s.get("fill_90_percent")),
            needs_attention: num(s.get("needs_attention")).unwrap_or(0),
        });
        let last_audit = agents.get("last_blackbox_audit").and_then(|a| {
            Some(LastAudit {
                audit_id: word(a.get("audit_id"))?,
                device: word(a.get("device"))?,
                label: word(a.get("label")),
                trigger: word(a.get("trigger_kind")),
                utc_day: word(a.get("utc_day")),
                status: word(a.get("status")),
                findings: num(a.get("findings")),
                chain_ok: a.get("chain_ok").and_then(Json::as_bool),
                created_ms: num(a.get("created_ms")),
                completed_ms: num(a.get("completed_ms")),
            })
        });
        BlackboxReading {
            reported: list.is_some(),
            rows,
            summary,
            last_audit,
            storage_error: word(agents.get("blackbox_storage_error")),
            audit_error: word(agents.get("blackbox_audit_error")),
        }
    }

    /// Give each row and the newest inspection the site's name for its device, from `labels`
    /// (device to name), where the record did not already name it. A name is trimmed, loses its
    /// control characters and is cut to the same length as any other word here; an empty one
    /// is no name.
    pub fn apply_labels(&mut self, labels: &BTreeMap<String, String>) {
        let name = |d: &str| labels.get(d).and_then(|l| clean(l));
        for r in &mut self.rows {
            if r.label.is_none() {
                r.label = name(&r.device);
            }
        }
        if let Some(a) = self.last_audit.as_mut().filter(|a| a.label.is_none()) {
            a.label = name(&a.device);
        }
    }

    /// Whether there is anything to show: a black box, or an error reading them.
    pub fn any(&self) -> bool {
        self.reported || self.storage_error.is_some() || self.audit_error.is_some() || self.last_audit.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_storage_rows_counts_and_newest_inspection_are_read_and_bounded() {
        let row = |d: &str, fill: u64| json!({"device": d, "used_mib": fill, "cap_mib": 100, "fill_percent": fill, "segments": 3, "state": "recording", "mode": "ring", "received_ms": 1, "held": false, "pending_pull": false, "last_audit_ms": null, "last_audit_status": null});
        let many: Vec<Json> = (0..40).map(|i| row(&format!("s{i}"), 10)).collect();
        let health = json!({"feeds": {"agents": {
            "blackbox_storage": many,
            "blackbox_storage_summary": {"sensors": 40, "shown": 16, "omitted": 24, "held": 1, "pending_pull": 0, "fill_90_percent": 2, "needs_attention": 3},
            "last_blackbox_audit": {"audit_id": "a1", "device": "files.example", "trigger_kind": "quiet_day", "utc_day": "2026-12-11", "status": "clean", "findings": 0, "chain_ok": true, "created_ms": 5, "completed_ms": 9},
        }}});
        let r = BlackboxReading::from_health(&health);
        assert!(r.reported && r.any());
        assert_eq!(r.rows.len(), MAX_ROWS);
        assert_eq!(r.summary.map(|s| (s.sensors, s.omitted, s.needs_attention)), Some((40, 24, 3)));
        let a = r.last_audit.unwrap();
        assert_eq!((a.device.as_str(), a.status.as_deref(), a.chain_ok, a.completed_ms), ("files.example", Some("clean"), Some(true), Some(9)));
    }

    #[test]
    fn what_cannot_be_read_stays_unknown_and_a_row_without_a_device_is_dropped() {
        let health = json!({"feeds": {"agents": {"blackbox_storage": [
            {"device": "", "fill_percent": 5},
            {"device": "a\u{7}b", "fill_percent": 400, "cap_mib": 0, "held": "yes", "last_audit_status": "chain_broken"},
            "nonsense",
        ], "blackbox_storage_error": "view_failed"}}});
        let r = BlackboxReading::from_health(&health);
        assert_eq!(r.rows.len(), 1);
        let row = &r.rows[0];
        assert_eq!((row.device.as_str(), row.fill_percent, row.cap_mib, row.held), ("ab", Some(100), None, false));
        assert!(row.needs_attention());
        assert_eq!(r.storage_error.as_deref(), Some("view_failed"));
        assert_eq!(BlackboxReading::from_health(&json!({"feeds": {"agents": {}}})), BlackboxReading::default());
        assert!(!BlackboxReading::default().any());
    }

    #[test]
    fn the_sites_names_are_given_to_rows_and_the_newest_inspection_cleaned_and_bounded() {
        let hex = "7a80c4c5709c".repeat(5) + "abcd";
        let health = json!({"feeds": {"agents": {
            "blackbox_storage": [{"device": hex}, {"device": "files.example", "label": "Files"}, {"device": "other"}],
            "last_blackbox_audit": {"audit_id": "a1", "device": hex},
        }}});
        let mut r = BlackboxReading::from_health(&health);
        assert_eq!(r.rows[0].label, None);
        assert_eq!(r.rows[1].label.as_deref(), Some("Files"));
        let labels = BTreeMap::from([
            (hex.clone(), format!("  web01\u{7}{}  ", "x".repeat(200))),
            ("files.example".to_owned(), "not used".to_owned()),
            ("other".to_owned(), " \u{7} ".to_owned()),
        ]);
        r.apply_labels(&labels);
        let web = r.rows[0].label.as_deref().unwrap();
        assert!(web.starts_with("web01x") && web.chars().count() == MAX_WORD && !web.contains('\u{7}'));
        // A name the record already gave is kept; a blank one is no name.
        assert_eq!(r.rows[1].label.as_deref(), Some("Files"));
        assert_eq!(r.rows[2].label, None);
        assert_eq!(r.last_audit.as_ref().and_then(|a| a.label.as_deref()), Some(web));
    }
}
