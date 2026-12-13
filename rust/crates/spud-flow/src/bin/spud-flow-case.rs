//! Count retained flow observations compatible with one selected gateway IPS event and, when a
//! daily network summary is named, say which inside sweeps it lists for the event's two addresses.
#![forbid(unsafe_code)]

use spud_flow::output::case_lookup::{Incident, MAX_INCIDENT_BYTES, Matches, WINDOW_SECONDS};
use spud_flow::output::case_sweeps::{CaseSweeps, MAX_SUMMARY_BYTES};
use spud_proto::digest::Sha256Hex;
use spud_store::fs::{LeasedFile, ModeRule, ReaderDirectory, check_private_meta};
use std::ffi::OsString;
use std::fs::Metadata;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const DEFAULT_BYTES: u64 = 256 * 1024;
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_LINES: u64 = 8192;
const USAGE: &str =
    "spud-flow-case --incident FILE --incident-sha256 SHA256 --records FILE --offset BYTES [--bytes MAX_BYTES] [--network-summary FILE]";

struct Args {
    incident: PathBuf,
    digest: Sha256Hex,
    records: PathBuf,
    offset: u64,
    bytes: u64,
    network_summary: Option<PathBuf>,
}

impl Args {
    fn parse(mut it: impl Iterator<Item = OsString>) -> Result<Self, &'static str> {
        let (mut incident, mut digest, mut records, mut offset, mut bytes) = (None, None, None, None, None);
        let mut network_summary = None;
        while let Some(flag) = it.next() {
            let value = it.next().ok_or(USAGE)?;
            let number = || value.to_str().and_then(|s| s.parse::<u64>().ok()).ok_or(USAGE);
            match flag.to_str() {
                Some("--incident") if incident.is_none() => incident = Some(PathBuf::from(value)),
                Some("--incident-sha256") if digest.is_none() => {
                    digest = Some(Sha256Hex::parse(value.to_str().ok_or(USAGE)?).map_err(|_| USAGE)?)
                }
                Some("--records") if records.is_none() => records = Some(PathBuf::from(value)),
                Some("--network-summary") if network_summary.is_none() => network_summary = Some(PathBuf::from(value)),
                Some("--offset") if offset.is_none() => offset = Some(number()?),
                Some("--bytes") if bytes.is_none() => bytes = Some(number()?),
                _ => return Err(USAGE),
            }
        }
        let bytes = bytes.unwrap_or(DEFAULT_BYTES);
        if !(1..=MAX_BYTES).contains(&bytes) {
            return Err(USAGE);
        }
        Ok(Self {
            incident: incident.ok_or(USAGE)?,
            digest: digest.ok_or(USAGE)?,
            records: records.ok_or(USAGE)?,
            offset: offset.ok_or(USAGE)?,
            bytes,
            network_summary,
        })
    }
}

fn open_private(root: &ReaderDirectory, path: &Path) -> Result<(LeasedFile, Metadata), &'static str> {
    let rel = path.strip_prefix("/").map_err(|_| "absolute_path_required")?;
    let file = root.member(rel).map_err(|_| "private_input_unavailable")?;
    let meta = file.metadata().map_err(|_| "input_stat_failed")?;
    check_private_meta(&meta, ModeRule::OwnerOnly).map_err(|_| "private_input_required")?;
    Ok((file, meta))
}

/// The whole of one private file of at most `max` bytes. `codes`: too large, unreadable, short.
fn read_private(
    root: &ReaderDirectory,
    path: &Path,
    max: usize,
    [too_large, failed, short]: [&'static str; 3],
) -> Result<(Vec<u8>, Metadata), &'static str> {
    let (mut file, meta) = open_private(root, path)?;
    if meta.len() > max as u64 {
        return Err(too_large);
    }
    let mut raw = Vec::new();
    (&mut file).take(meta.len()).read_to_end(&mut raw).map_err(|_| failed)?;
    if raw.len() as u64 != meta.len() {
        return Err(short);
    }
    verify_snapshot(&file, &meta)?;
    Ok((raw, meta))
}

fn verify_snapshot(file: &LeasedFile, before: &Metadata) -> Result<(), &'static str> {
    let after = file.metadata().map_err(|_| "input_stat_failed")?;
    let stamp = |s: &Metadata| (s.len(), s.mtime(), s.mtime_nsec(), s.ctime(), s.ctime_nsec());
    if stamp(before) != stamp(&after) {
        return Err("source_changed_during_read");
    }
    Ok(())
}

fn run(args: Args) -> Result<serde_json::Value, &'static str> {
    let root = ReaderDirectory::open(Path::new("/")).map_err(|_| "input_open_failed")?;
    let (raw, event_meta) =
        read_private(&root, &args.incident, MAX_INCIDENT_BYTES, ["incident_too_large", "incident_read_failed", "incident_truncated"])?;
    let incident = Incident::read(&raw, &args.digest)?;
    // Read and dropped before the records, so the two are never held together.
    let sweeps = match &args.network_summary {
        None => None,
        Some(path) => {
            let (raw, meta) =
                read_private(&root, path, MAX_SUMMARY_BYTES, ["summary_too_large", "summary_read_failed", "summary_truncated"])?;
            Some((CaseSweeps::read(&raw, &incident)?, (meta.dev(), meta.ino())))
        }
    };

    let (mut file, meta) = open_private(&root, &args.records)?;
    let ids = [Some((event_meta.dev(), event_meta.ino())), sweeps.as_ref().map(|(_, id)| *id)];
    if ids.contains(&Some((meta.dev(), meta.ino()))) || ids[0] == ids[1] {
        return Err("inputs_alias");
    }
    if args.offset > meta.len() {
        return Err("extent_beyond_retained_file");
    }
    let count = args.bytes.min(meta.len() - args.offset);
    let start = args.offset.saturating_sub(1);
    file.seek(SeekFrom::Start(start)).map_err(|_| "extent_seek_failed")?;
    let mut previous = *b"\n";
    if args.offset != 0 {
        file.read_exact(&mut previous).map_err(|_| "extent_short_read")?;
    }
    let mut extent = Vec::new();
    (&mut file).take(count).read_to_end(&mut extent).map_err(|_| "extent_read_failed")?;
    if extent.len() as u64 != count {
        return Err("extent_short_read");
    }
    verify_snapshot(&file, &meta)?;

    let mut lines = extent.split_inclusive(|c| *c == b'\n');
    let leading_fragment = previous != *b"\n" && !extent.is_empty();
    if leading_fragment {
        lines.next();
    }
    let mut matches = Matches::default();
    let mut whole_rows = 0;
    let mut row_limit_hit = false;
    for line in lines {
        let Some(body) = line.strip_suffix(b"\n") else { break };
        if whole_rows >= MAX_LINES {
            row_limit_hit = true;
            break;
        }
        matches.observe(body, &incident);
        whole_rows += 1;
    }
    let mut report = serde_json::json!({
        "schema":"spudguard.ips_flow_lookup/v1",
        "capture_coverage":"unknown_from_retained_records",
        "time_basis":"gateway_event_and_flow_collector_receipt_seconds",
        "receive_window_each_side_seconds":WINDOW_SECONDS,
        "extent":{"bytes_read":count,"earlier_file_bytes_omitted":args.offset>0,
                  "later_file_bytes_omitted":count < meta.len()-args.offset,
                  "leading_fragment":leading_fragment, "unterminated_end":!extent.is_empty() && !extent.ends_with(b"\n"),
                  "whole_rows_examined":whole_rows,"row_limit_hit":row_limit_hit},
        "observations":matches
    });
    // Only when a summary was named: without one the report is the same as before.
    if let Some((sweeps, _)) = sweeps
        && let Some(report) = report.as_object_mut()
    {
        report.insert("lateral_sweeps".to_owned(), serde_json::to_value(sweeps).map_err(|_| "report_encode_failed")?);
    }
    Ok(report)
}

fn main() {
    match Args::parse(std::env::args_os().skip(1)).and_then(run) {
        Ok(report) => println!("{report}"),
        Err(code) => {
            eprintln!("{code}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use spud_proto::digest::sha256_hex;
    use std::os::unix::fs::PermissionsExt;

    // A genuine ambiguity in the normal entry: the service's reverse detector row lacks
    // its source port, time and sampling, while rich reverse and late records can be distinguished.
    #[test]
    fn retained_reply_and_partial_extent_keep_their_evidence_limits() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../spud-feeds/tests/fixtures/unifi-class-200.json")).unwrap();
        let incident = fixture["canonical"].as_str().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let event_path = dir.path().join("incident");
        let record_path = dir.path().join("records");
        let private = |path: &Path, body: &[u8]| {
            std::fs::write(path, body).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        private(&event_path, incident.as_bytes());
        let pin = sha256_hex(incident.as_bytes()).to_string();
        let lookup = |offset: u64, bytes: u64, hash: &str| {
            let args = [
                "--incident",
                event_path.to_str().unwrap(),
                "--incident-sha256",
                hash,
                "--records",
                record_path.to_str().unwrap(),
                "--offset",
                &offset.to_string(),
                "--bytes",
                &bytes.to_string(),
            ]
            .map(OsString::from);
            Args::parse(args.into_iter()).and_then(run)
        };
        let weak = json!({"src_addr":"198.51.100.2","dst_addr":"192.0.2.1","dst_port":123,
                          "bytes":50,"proto":"TCP","src_mac":"02:00:00:00:00:01"});
        let mut rich = weak.clone();
        rich.as_object_mut().unwrap().extend(
            json!({
                "src_port":443,"proto_num":6,"packets":1,"dst_mac":"00:00:00:00:00:00",
                "in_if":1,"out_if":2,"tcp_flags":16,"sequence_num":0,"observation_domain_id":1,
                "sampling_rate":8,"sampling_rate_ie":34,"scoped_sampling_interval":null,"sampler_address":"192.0.2.254",
                "time_received_ns":1767225600000000000_u64,"time_flow_start_ns":0,"time_flow_end_ns":0
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let mut forward = rich.clone();
        forward["src_addr"] = weak["dst_addr"].clone();
        forward["dst_addr"] = weak["src_addr"].clone();
        forward["src_port"] = json!(123);
        forward["dst_port"] = json!(443);
        let mut late = rich.clone();
        late["time_received_ns"] = json!(1767225661000000000_u64);
        let mut wrong = rich.clone();
        wrong["src_port"] = json!(444);
        let rows = format!("old fragment\n{weak}\n{rich}\n{forward}\n{wrong}\n{late}\ninvalid\n{rich}");
        private(&record_path, rows.as_bytes());
        let result = lookup(1, MAX_BYTES, &pin).unwrap();
        let m = &result["observations"];
        assert_eq!(m["compatible_rows"], 3);
        assert_eq!(m["in_reverse_direction"]["within_receive_window_both_ports"], 1);
        assert_eq!(m["in_reverse_direction"]["time_unknown_ports_incomplete"], 1);
        assert_eq!(m["in_alert_direction"]["within_receive_window_both_ports"], 1);
        assert_eq!(m["compatible_sampling_reported_above_one"], 2);
        assert_eq!(m["compatible_sampling_unknown"], 1);
        assert_eq!(m["tuple_compatible_outside_receive_window"], 1);
        assert_eq!(m["unreadable_rows"], 1);
        assert_eq!(result["capture_coverage"], "unknown_from_retained_records");
        assert_eq!(result["extent"]["leading_fragment"], true);
        assert_eq!(result["extent"]["unterminated_end"], true);
        let public = result.to_string();
        for secret in ["192.0.2.", "198.51.100.", "02:00:", "evt-", "time_received_ns", "incident.json"] {
            assert!(!public.contains(secret));
        }
        private(&record_path, format!("{wrong}\n").as_bytes());
        let none = lookup(0, MAX_BYTES, &pin).unwrap();
        assert_eq!(none["observations"]["compatible_rows"], 0);
        assert_eq!(none["capture_coverage"], "unknown_from_retained_records");
        assert!(lookup(0, MAX_BYTES, &"0".repeat(64)).is_err());
        assert!(lookup(0, MAX_BYTES + 1, &pin).is_err());
    }
}
