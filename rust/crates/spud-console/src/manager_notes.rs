//! The manager's newer health keys and daily-brief lines that are not "needs a person": room on
//! disk, the backup, inputs waiting for room, the manager standing back, the caps on closing, the
//! folders the sensors cannot watch, and the brief's quiet lines (changes done as announced,
//! announced changes that could not be compared, sensors silent for part of a day that deliver
//! again, file-change losses the sensors recovered from).
//!
//! Health keys read (each absent on an older manager, and then nothing is shown):
//! `disk` (`checked_at`, `places.<name>` with `state`, `free_percent`, `free_bytes`,
//! `size_bytes`, `error`; `failures`), `backup` (`known`, `running`, `finished_seconds_ago`),
//! `input_waiting.<input>` (`waiting`, `since`, `seconds`, `highest_level`, `reserve_admitted`,
//! `urgent_ahead_admitted`), `pressure` (`paused_now`, `paused_since`), `closing.caps`
//! (`max_per_machine_per_day`, `max_per_pattern_per_day`, `over_today`, `machines_over_today`,
//! `rules_over_today`), `agent_devices.watch_holes` (`sensors`, `folders_by_reason`,
//! `root_readers_not_working`), `health_shortened` (`devices`).
//!
//! Brief keys read: `needs_a_person.done_as_announced` (`count`, `machines_count`),
//! `needs_a_person.silent_devices.delivering_again`, `what_happened.announced_changes`
//! (`matched`, `not_compared`, `not_compared_by_status.metadata_only`),
//! `sensor_faults.recovered_file_change_losses`, `closing_caps` (`over.any`, `sample.state`,
//! `sample.chosen`, `sample.candidates`), `housekeeping.pressure_paused_backup_seconds`.
//!
//! Names of machines and inputs are text the manager passes on: bounded here and escaped where
//! they are drawn. Codes that are not codes become `other`.

use serde_json::Value as Json;

use crate::validate::is_code;

/// Places, inputs, machines and rules read from one member, at most.
pub const MAX_ROWS: usize = 8;
/// Longest machine or rule name kept, in characters.
pub const NAME_CHARS: usize = 64;

fn u64_of(v: Option<&Json>) -> Option<u64> {
    v.and_then(Json::as_u64)
}

fn f64_of(v: Option<&Json>) -> Option<f64> {
    v.and_then(Json::as_f64).filter(|n| n.is_finite() && *n >= 0.0)
}

fn code_of(v: Option<&Json>) -> Option<String> {
    v.and_then(Json::as_str).map(|c| if is_code(c) { c.to_owned() } else { "other".to_owned() })
}

fn name_of(v: Option<&Json>) -> Option<String> {
    v.and_then(Json::as_str).filter(|n| !n.is_empty()).map(|n| n.chars().take(NAME_CHARS + 1).collect())
}

/// One file system under its warning mark, or one the manager could not look at.
#[derive(Clone, Debug, PartialEq)]
pub struct DiskPlace {
    /// `state` (the manager's state) or `backups` (where the backups go); anything else as a code.
    pub name: String,
    /// `warning` (under 15% free), `low` (under 5%) or `unknown`; anything else is `other`.
    pub state: String,
    /// Free space in percent.
    pub free_percent: Option<f64>,
    /// Free bytes.
    pub free_bytes: Option<u64>,
    /// Size in bytes.
    pub size_bytes: Option<u64>,
}

/// Free disk space (`disk`).
#[derive(Clone, Debug, PartialEq)]
pub struct Disk {
    /// When the manager last looked.
    pub checked_at: Option<f64>,
    /// Places under the warning mark or not known (a place with room enough is not listed).
    pub places: Vec<DiskPlace>,
    /// Looks that failed since the manager started.
    pub failures: Option<u64>,
}

/// The backup of the manager's state (`backup`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    /// A backup holds its destination's lock now.
    pub running: Option<bool>,
    /// Seconds since the last backup finished.
    pub finished_seconds_ago: Option<u64>,
}

/// One input waiting for room in the working store (`input_waiting.<input>`).
#[derive(Clone, Debug, PartialEq)]
pub struct InputWaiting {
    /// `main` (the alert file) or an input's name, as a code.
    pub input: String,
    /// It waits now.
    pub waiting: bool,
    /// Since when (manager clock).
    pub since: Option<f64>,
    /// How long so far.
    pub seconds: Option<u64>,
    /// The highest level waiting (`low` to `critical`, `unknown`); anything else is `other`.
    pub highest_level: Option<String>,
    /// High and critical cases stored ahead from the room kept for them, since start.
    pub urgent_ahead: Option<u64>,
}

impl InputWaiting {
    /// A high or critical case waits now.
    pub fn urgent(&self) -> bool {
        self.waiting && matches!(self.highest_level.as_deref(), Some("high" | "critical"))
    }
}

/// A machine or rule past a cap today.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Over {
    /// The machine or rule, as the manager names it.
    pub name: String,
    /// Would-close decisions of it today.
    pub would_close: Option<u64>,
}

/// The daily caps on closing (`closing.caps`). In practice they close nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Would-closes on one machine in one day past which a cap would hold the rest.
    pub per_machine: Option<u64>,
    /// Would-closes of one rule in one day past which a cap would hold the rest.
    pub per_rule: Option<u64>,
    /// Would-closes past either cap today.
    pub over_any: Option<u64>,
    /// Machines past their cap today.
    pub machines: Vec<Over>,
    /// Rules past their cap today.
    pub rules: Vec<Over>,
}

/// Folders the sensors cannot watch (`agent_devices.watch_holes`): a standing lack of coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    /// Sensors with such folders.
    pub sensors: u64,
    /// Folders by reason, in the manager's codes.
    pub by_reason: Vec<(String, u64)>,
    /// Sensors whose root reader is not working.
    pub readers_down: Option<u64>,
}

impl Coverage {
    /// All folders counted.
    pub fn folders(&self) -> u64 {
        self.by_reason.iter().map(|(_, n)| *n).fold(0, u64::saturating_add)
    }
}

/// A reason a folder is not watched, in plain words (the manager's own list).
pub fn hole_words(code: &str) -> &'static str {
    match code {
        "unresolvable" => "could not be opened",
        "failed" => "the watch could not be set",
        "capacity" => "too many folders to watch",
        "reader_missing" => "the root reader is missing",
        "reader_stale" => "the root reader's state is too old",
        "reader_refused" => "the root reader's state was refused",
        _ => "another reason",
    }
}

/// The root reader's state on one sensor, in plain words (`fim_reader`). `None` for `ok`.
pub fn reader_words(state: &str) -> Option<&'static str> {
    match state {
        "ok" => None,
        "missing" => Some("missing: the sensor cannot read the folders only root can read"),
        "stale" => Some("not current: its last report is too old to trust"),
        "refused" => Some("refused: the sensor did not accept its report"),
        _ => Some("in a state this console has no words for"),
    }
}

/// A source status in plain words, for the statuses the manager names.
pub fn source_status_words(status: &str) -> Option<&'static str> {
    match status {
        "journal_source_silent" => Some("journal source silent: the system journal was written but this source read nothing for 30 minutes"),
        "journal_native_no_files" => Some("no system journal file could be read"),
        "journal_native_live_set_aside" => Some("the live system journal file was set aside after failed re-checks"),
        _ => None,
    }
}

/// The newer health keys, each `None` (or empty) when the manager does not send it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HealthNotes {
    /// `disk`.
    pub disk: Option<Disk>,
    /// `backup`.
    pub backup: Option<Backup>,
    /// `input_waiting`, inputs that waited since the manager started.
    pub waiting: Vec<InputWaiting>,
    /// `pressure.paused_since`, when the manager stands back now.
    pub paused_since: Option<f64>,
    /// `pressure.paused_now`.
    pub paused_now: Option<bool>,
    /// `closing.caps`.
    pub caps: Option<Caps>,
    /// `agent_devices.watch_holes`, when a sensor lacks coverage or a root reader is down.
    pub coverage: Option<Coverage>,
    /// `agent_devices.watch_holes` as two totals, each read on its own (`sensors`,
    /// `root_readers_not_working`); `None` when the member is absent or not an object.
    pub watch_totals: Option<(Option<u64>, Option<u64>)>,
    /// `health_shortened.devices`: sensors whose detail was cut to keep the record small.
    pub shortened_devices: Option<u64>,
}

impl HealthNotes {
    /// Read the newer keys of a health record.
    pub fn from_health(h: &Json) -> Self {
        let disk = h.get("disk").and_then(Json::as_object).map(|d| Disk {
            checked_at: f64_of(d.get("checked_at")),
            places: d
                .get("places")
                .and_then(Json::as_object)
                .into_iter()
                .flatten()
                .take(MAX_ROWS)
                .filter_map(|(name, p)| {
                    let p = p.as_object()?;
                    let state = match p.get("state").and_then(Json::as_str) {
                        Some(s @ ("warning" | "low" | "unknown")) => s.to_owned(),
                        _ => "other".to_owned(),
                    };
                    Some(DiskPlace {
                        name: if is_code(name) { name.clone() } else { "other".to_owned() },
                        state,
                        free_percent: f64_of(p.get("free_percent")).filter(|p| *p <= 100.0),
                        free_bytes: u64_of(p.get("free_bytes")),
                        size_bytes: u64_of(p.get("size_bytes")),
                    })
                })
                .collect(),
            failures: u64_of(d.get("failures")),
        });
        let backup = h.get("backup").and_then(Json::as_object).filter(|b| b.get("known").and_then(Json::as_bool) == Some(true)).map(|b| Backup {
            running: b.get("running").and_then(Json::as_bool),
            finished_seconds_ago: u64_of(b.get("finished_seconds_ago")),
        });
        let waiting = h
            .get("input_waiting")
            .and_then(Json::as_object)
            .into_iter()
            .flatten()
            .take(MAX_ROWS)
            .filter_map(|(name, w)| {
                let w = w.as_object()?;
                Some(InputWaiting {
                    input: if is_code(name) { name.clone() } else { "other".to_owned() },
                    waiting: w.get("waiting").and_then(Json::as_bool) == Some(true),
                    since: f64_of(w.get("since")),
                    seconds: u64_of(w.get("seconds")),
                    highest_level: code_of(w.get("highest_level")),
                    urgent_ahead: u64_of(w.get("reserve_admitted")).or_else(|| u64_of(w.get("urgent_ahead_admitted"))),
                })
            })
            .collect();
        let pressure = h.get("pressure").and_then(Json::as_object);
        let caps = h.get("closing").and_then(|c| c.get("caps")).and_then(Json::as_object).map(|c| {
            let over = |key: &str, field: &str| -> Vec<Over> {
                c.get(key)
                    .and_then(Json::as_array)
                    .into_iter()
                    .flatten()
                    .take(MAX_ROWS)
                    .filter_map(|o| Some(Over { name: name_of(o.get(field))?, would_close: u64_of(o.get("would_close")) }))
                    .collect()
            };
            Caps {
                per_machine: u64_of(c.get("max_per_machine_per_day")),
                per_rule: u64_of(c.get("max_per_pattern_per_day")),
                over_any: u64_of(c.get("over_today").and_then(|o| o.get("any"))),
                machines: over("machines_over_today", "machine"),
                rules: over("rules_over_today", "rule"),
            }
        });
        let watch = h.get("agent_devices").and_then(|d| d.get("watch_holes")).and_then(Json::as_object);
        // Each total read on its own: a root reader down is not lost when no folder is a hole.
        let watch_totals = watch.map(|w| (u64_of(w.get("sensors")), u64_of(w.get("root_readers_not_working"))));
        let coverage = watch.and_then(|w| {
            let sensors = u64_of(w.get("sensors")).unwrap_or(0);
            let readers = u64_of(w.get("root_readers_not_working")).unwrap_or(0);
            if sensors == 0 && readers == 0 {
                return None;
            }
            let by_reason = w
                .get("folders_by_reason")
                .and_then(Json::as_object)
                .into_iter()
                .flatten()
                .take(MAX_ROWS)
                .filter_map(|(r, n)| Some((if is_code(r) { r.clone() } else { "other".to_owned() }, n.as_u64()?)))
                .collect();
            Some(Coverage { sensors, by_reason, readers_down: u64_of(w.get("root_readers_not_working")) })
        });
        HealthNotes {
            disk,
            backup,
            waiting,
            paused_since: pressure.and_then(|p| f64_of(p.get("paused_since"))),
            paused_now: pressure.and_then(|p| p.get("paused_now")).and_then(Json::as_bool),
            caps,
            coverage,
            watch_totals,
            shortened_devices: u64_of(h.get("health_shortened").and_then(|s| s.get("devices"))),
        }
    }

    /// Places with under 5% free.
    pub fn disk_low(&self) -> Vec<&DiskPlace> {
        self.disk.iter().flat_map(|d| d.places.iter()).filter(|p| p.state == "low").collect()
    }

    /// Inputs where a high or critical case waits now.
    pub fn urgent_waiting(&self) -> Vec<&InputWaiting> {
        self.waiting.iter().filter(|w| w.urgent()).collect()
    }
}

/// The quiet lines of a daily brief: each `None` (or empty) when the brief does not carry it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BriefNotes {
    /// The day it covers, `YYYY-MM-DD`.
    pub day: Option<String>,
    /// High cases that were changes done as announced: count and machines.
    pub done_as_announced: Option<(u64, Option<u64>)>,
    /// Announced changes that matched.
    pub announced_matched: Option<u64>,
    /// Announced changes that could not be compared, and of them, for want of content from the
    /// folder (the sensor sends no content for it).
    pub not_compared: Option<(u64, u64)>,
    /// Sensors silent for part of the day that deliver again, by site name.
    pub delivering_again: Vec<String>,
    /// Sensors that lost file-change records and read the folders again.
    pub recovered_losses: Option<u64>,
    /// Would-closes past a cap that day.
    pub caps_over: Option<u64>,
    /// The day's sample: `state`, chosen, candidates.
    pub sample: Option<(String, Option<u64>, Option<u64>)>,
    /// Seconds the manager stood back during a backup that day.
    pub stood_back_for_backup: Option<u64>,
}

impl BriefNotes {
    /// Read a brief (any schema check is the caller's: this reads what is there).
    pub fn from_brief(b: &Json) -> Self {
        let needs = b.get("needs_a_person");
        let done = needs.and_then(|n| n.get("done_as_announced"));
        let announced = b.get("what_happened").and_then(|w| w.get("announced_changes"));
        let caps = b.get("closing_caps");
        BriefNotes {
            day: b.get("day").and_then(Json::as_str).filter(|d| d.len() == 10).map(str::to_owned),
            // The machine count missing or unreadable is not known, never 0.
            done_as_announced: u64_of(done.and_then(|d| d.get("count"))).map(|n| (n, u64_of(done.and_then(|d| d.get("machines_count"))))),
            announced_matched: u64_of(announced.and_then(|a| a.get("matched"))),
            not_compared: u64_of(announced.and_then(|a| a.get("not_compared")))
                .map(|n| (n, u64_of(announced.and_then(|a| a.get("not_compared_by_status")).and_then(|s| s.get("metadata_only"))).unwrap_or(0).min(n))),
            delivering_again: needs
                .and_then(|n| n.get("silent_devices"))
                .and_then(|s| s.get("delivering_again"))
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .take(MAX_ROWS)
                .filter_map(|n| name_of(Some(n)))
                .collect(),
            recovered_losses: u64_of(b.get("sensor_faults").and_then(|f| f.get("recovered_file_change_losses"))),
            caps_over: u64_of(caps.and_then(|c| c.get("over")).and_then(|o| o.get("any"))),
            sample: caps.and_then(|c| c.get("sample")).and_then(|s| {
                let state = s.get("state").and_then(Json::as_str)?;
                let state = match state.split_once(':') {
                    Some(("not_drawn", why)) if is_code(why) => state.to_owned(),
                    _ if is_code(state) => state.to_owned(),
                    _ => "other".to_owned(),
                };
                Some((state, u64_of(s.get("chosen")), u64_of(s.get("candidates"))))
            }),
            stood_back_for_backup: u64_of(b.get("housekeeping").and_then(|h| h.get("pressure_paused_backup_seconds"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_older_record_and_brief_carry_none_of_it() {
        assert_eq!(HealthNotes::from_health(&json!({"closing": {"mode": "shadow"}, "pressure": {"enabled": false}})), HealthNotes::default());
        let brief = BriefNotes::from_brief(&json!({"day": "2026-11-26", "needs_a_person": {"count": 0}}));
        assert_eq!(brief, BriefNotes { day: Some("2026-11-26".into()), ..BriefNotes::default() });
    }

    #[test]
    fn the_newer_keys_are_read_bounded_with_odd_codes_as_other() {
        let h = json!({
            "disk": {"checked_at": 1000.0, "failures": 0, "places": {
                "state": {"free_bytes": 400, "size_bytes": 10_000, "free_percent": 4.0, "state": "low"},
                "<b>x</b>": {"state": "sideways"}}},
            "backup": {"known": true, "running": true, "finished_seconds_ago": 90_000},
            "input_waiting": {"main": {"waiting": true, "since": 900.0, "seconds": 100, "highest_level": "critical", "reserve_admitted": 2},
                              "unifi": {"waiting": false, "highest_level": null, "urgent_ahead_admitted": 1}},
            "pressure": {"enabled": true, "paused_now": true, "paused_since": 950.0},
            "closing": {"caps": {"max_per_machine_per_day": 20, "max_per_pattern_per_day": 10, "over_today": {"any": 4},
                                 "machines_over_today": [{"machine": "<script>x</script>", "would_close": 24}], "rules_over_today": [{"rule": "100200", "would_close": 12}]}},
            "agent_devices": {"watch_holes": {"sensors": 12, "folders_by_reason": {"capacity": 30, "reader_missing": 6}, "root_readers_not_working": 2}},
            "health_shortened": {"devices": 3},
        });
        let n = HealthNotes::from_health(&h);
        assert_eq!(n.disk_low().len(), 1);
        assert!(n.disk.as_ref().unwrap().places.iter().any(|p| p.name == "other" && p.state == "other"));
        assert_eq!(n.backup, Some(Backup { running: Some(true), finished_seconds_ago: Some(90_000) }));
        assert_eq!(n.urgent_waiting().iter().map(|w| w.input.as_str()).collect::<Vec<_>>(), vec!["main"]);
        assert_eq!((n.paused_now, n.paused_since), (Some(true), Some(950.0)));
        let caps = n.caps.unwrap();
        assert_eq!((caps.over_any, caps.machines[0].name.as_str()), (Some(4), "<script>x</script>"));
        let cov = n.coverage.unwrap();
        assert_eq!((cov.sensors, cov.folders(), cov.readers_down), (12, 36, Some(2)));
        assert_eq!(n.shortened_devices, Some(3));
        // No sensor lacking coverage: no standing line.
        assert!(HealthNotes::from_health(&json!({"agent_devices": {"watch_holes": {"sensors": 0, "folders_by_reason": {}}}})).coverage.is_none());
    }

    #[test]
    fn the_briefs_quiet_lines_are_read() {
        let b = json!({"day": "2026-11-26",
            "needs_a_person": {"done_as_announced": {"count": 4, "machines_count": 2}, "silent_devices": {"delivering_again": ["host-a", "host-b"]}},
            "what_happened": {"announced_changes": {"matched": 9, "not_compared": 3, "not_compared_by_status": {"metadata_only": 2}}},
            "sensor_faults": {"recovered_file_change_losses": 1},
            "closing_caps": {"over": {"any": 0}, "sample": {"state": "drawn", "chosen": 5, "candidates": 40}},
            "housekeeping": {"pressure_paused_backup_seconds": 300}});
        let n = BriefNotes::from_brief(&b);
        assert_eq!(n.done_as_announced, Some((4, Some(2))));
        assert_eq!((n.announced_matched, n.not_compared), (Some(9), Some((3, 2))));
        assert_eq!(n.delivering_again, vec!["host-a".to_owned(), "host-b".to_owned()]);
        assert_eq!((n.recovered_losses, n.caps_over, n.stood_back_for_backup), (Some(1), Some(0), Some(300)));
        assert_eq!(n.sample, Some(("drawn".into(), Some(5), Some(40))));
    }
}
