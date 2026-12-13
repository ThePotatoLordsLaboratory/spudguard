//! Explicit, file-only daily network summary. Reads the conversation summary (and its rotated file),
//! the site, and optionally the collector's alert file, its door alert file, the door-table file and
//! a file of gateway events; writes one JSON document atomically, owner-only. Never opens a
//! listener, never looks an address up, never takes an action.
//!
//! Before anything is read or written, the output must not name the same file as any input, the
//! rotated summary file, or any file of the collector's configuration (by spelling, by resolved
//! parent, or by the file itself). The two summary files are opened as one stable pair (a rotation
//! between the opens is retried), their lengths are pinned, and both passes read exactly those
//! bytes; a file that shrinks or changes under the reader stops the run.
//!
//! Optional, off unless named: `--geo-country-mmdb` / `--geo-asn-mmdb` (local MaxMind DB files,
//! root-owned, optionally pinned with `--geo-country-sha256` / `--geo-asn-sha256`; a refused file
//! is named in `geo_summary.geo_status` and the run goes on without it), and
//! `--device-profiles-state` (the profile state, read and then saved after the document; with
//! `--device-labels`, `--dns-hours` and `--device-profiles-utc-offset-mins`). Without these flags the
//! document is the same as before, byte for byte.
//!
//! Standard output is an interface: a daily producer reads it and refuses a line it does not know.
//! It is the `network_summary_written` line and, with profiles, the `device_profiles_saved` line;
//! `--print-lateral-sweeps` adds a third on a day with inside sweeps. The document has them either
//! way.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

use spud_flow::conversation::MAX_SUMMARY_LINE_BYTES;
use spud_flow::device_profile::sweeps::Pattern;
use spud_flow::device_profile::{self, ProfileConfig, ProfileEngine, ProfileState};
use spud_flow::geoip::{self, Custody, Geo, GeoKind, OwnerRule, ScopeRules};
use spud_flow::network_summary::{
    Builder, Line, MAX_ALERT_LINE_BYTES, MAX_GATEWAY_LINE_BYTES, MAX_INPUT_FILE_BYTES, NetworkSummary, Options, Period,
    encode, for_each_line, for_each_line_end,
};
use spud_flow::paths::{clashes, rotated, state_family_clashes};
use spud_flow::service::{MAX_CONFIG_BYTES, ServiceConfig};
use spud_flow::site::FlowSite;
use spud_store::fs::LeasedFile;
use std::ffi::OsString;
use std::hash::Hasher;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
struct Args {
    summary: Option<PathBuf>,
    site: Option<PathBuf>,
    flowd_config: Option<PathBuf>,
    alerts: Option<PathBuf>,
    door_alerts: Option<PathBuf>,
    doors: Option<PathBuf>,
    gateway_events: Option<PathBuf>,
    output: Option<PathBuf>,
    from: Option<u64>,
    to: Option<u64>,
    top: Option<usize>,
    door_min_outside: Option<usize>,
    door_window_secs: Option<u64>,
    slot_secs: Option<u64>,
    geo_country_mmdb: Option<PathBuf>,
    geo_asn_mmdb: Option<PathBuf>,
    geo_country_sha256: Option<String>,
    geo_asn_sha256: Option<String>,
    device_profiles_state: Option<PathBuf>,
    device_labels: Option<PathBuf>,
    dns_hours: Option<PathBuf>,
    utc_offset_mins: Option<i32>,
    /// Also print the counts line of a day with inside sweeps.
    print_lateral_sweeps: bool,
    /// Test seams, never set from the command line: accept database files this account owns,
    /// treat documentation ranges as internet addresses, and use other profile settings.
    geo_owner_self: bool,
    geo_documentation_public: bool,
    profile_config: Option<ProfileConfig>,
}

impl Args {
    fn inputs(&self) -> impl Iterator<Item = &PathBuf> {
        [
            &self.summary,
            &self.site,
            &self.flowd_config,
            &self.alerts,
            &self.door_alerts,
            &self.doors,
            &self.gateway_events,
            &self.geo_country_mmdb,
            &self.geo_asn_mmdb,
            &self.device_profiles_state,
            &self.device_labels,
            &self.dns_hours,
        ]
        .into_iter()
        .flatten()
    }
}

/// Largest device-labels file read.
const MAX_LABELS_FILE_BYTES: u64 = 256 * 1024;

fn number<T: std::str::FromStr>(v: &OsString) -> Result<T, &'static str> {
    v.to_str().ok_or("network_summary_argument_invalid")?.parse().map_err(|_| "network_summary_argument_invalid")
}

fn set<T>(slot: &mut Option<T>, v: T) -> Result<(), &'static str> {
    if slot.is_some() {
        return Err("network_summary_argument_repeated");
    }
    *slot = Some(v);
    Ok(())
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Args, &'static str> {
    let mut a = Args::default();
    while let Some(flag) = args.next() {
        // The one flag without a value.
        if flag == "--print-lateral-sweeps" {
            if std::mem::replace(&mut a.print_lateral_sweeps, true) {
                return Err("network_summary_argument_repeated");
            }
            continue;
        }
        let value = args.next().ok_or("network_summary_argument_missing")?;
        match flag.to_str() {
            Some("--summary") => set(&mut a.summary, PathBuf::from(value))?,
            Some("--site") => set(&mut a.site, PathBuf::from(value))?,
            Some("--flowd-config") => set(&mut a.flowd_config, PathBuf::from(value))?,
            Some("--alerts") => set(&mut a.alerts, PathBuf::from(value))?,
            Some("--door-alerts") => set(&mut a.door_alerts, PathBuf::from(value))?,
            Some("--doors") => set(&mut a.doors, PathBuf::from(value))?,
            Some("--gateway-events") => set(&mut a.gateway_events, PathBuf::from(value))?,
            Some("--output") => set(&mut a.output, PathBuf::from(value))?,
            Some("--from") => set(&mut a.from, number(&value)?)?,
            Some("--to") => set(&mut a.to, number(&value)?)?,
            Some("--top") => set(&mut a.top, number(&value)?)?,
            Some("--door-min-outside") => set(&mut a.door_min_outside, number(&value)?)?,
            Some("--door-window-secs") => set(&mut a.door_window_secs, number(&value)?)?,
            Some("--slot-secs") => set(&mut a.slot_secs, number(&value)?)?,
            Some("--geo-country-mmdb") => set(&mut a.geo_country_mmdb, PathBuf::from(value))?,
            Some("--geo-asn-mmdb") => set(&mut a.geo_asn_mmdb, PathBuf::from(value))?,
            Some("--geo-country-sha256") => set(&mut a.geo_country_sha256, number::<String>(&value)?)?,
            Some("--geo-asn-sha256") => set(&mut a.geo_asn_sha256, number::<String>(&value)?)?,
            Some("--device-profiles-state") => set(&mut a.device_profiles_state, PathBuf::from(value))?,
            Some("--device-labels") => set(&mut a.device_labels, PathBuf::from(value))?,
            Some("--dns-hours") => set(&mut a.dns_hours, PathBuf::from(value))?,
            Some("--device-profiles-utc-offset-mins") => set(&mut a.utc_offset_mins, number(&value)?)?,
            _ => return Err("network_summary_argument_invalid"),
        }
    }
    // A pin needs its file and must be 64 lower-case hex characters.
    for (pin, file) in [(&a.geo_country_sha256, &a.geo_country_mmdb), (&a.geo_asn_sha256, &a.geo_asn_mmdb)] {
        if let Some(pin) = pin
            && (file.is_none() || !geoip::pin_ok(pin))
        {
            return Err("network_summary_argument_invalid");
        }
    }
    // Labels, DNS rows and the offset belong to the profiles.
    if a.device_profiles_state.is_none() && (a.device_labels.is_some() || a.dns_hours.is_some() || a.utc_offset_mins.is_some()) {
        return Err("network_summary_argument_invalid");
    }
    if a.utc_offset_mins.is_some_and(|m| !(-14 * 60..=14 * 60).contains(&m)) {
        return Err("network_summary_argument_invalid");
    }
    if a.site.is_some() == a.flowd_config.is_some() {
        return Err("network_summary_site_or_config_required");
    }
    if a.flowd_config.is_some() && a.slot_secs.is_some() {
        // The collector's own setting is the slot length; it is never second-guessed.
        return Err("network_summary_argument_invalid");
    }
    if a.output.is_none() || (a.from.is_some() != a.to.is_some()) {
        return Err("network_summary_argument_missing");
    }
    let output = a.output.as_ref();
    for p in a.inputs().chain(output) {
        if !p.is_absolute() {
            return Err("network_summary_path_invalid");
        }
    }
    if output.is_some_and(|o| a.inputs().any(|i| i == o)) {
        return Err("network_summary_output_names_an_input");
    }
    if let Some(st) = &a.device_profiles_state
        && a.inputs().filter(|i| *i == st).count() > 1
    {
        return Err("network_summary_profile_state_names_an_input");
    }
    Ok(a)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The files the output may never be: every input, the summary file and its rotated file, and
/// every file of the collector's configuration (its rotations and the configuration itself).
fn protected(args: &Args, summary: &Path, cfg: Option<&ServiceConfig>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = args.inputs().cloned().collect();
    out.push(summary.to_path_buf());
    out.extend(rotated(summary, 1));
    if let Some(c) = cfg {
        out.extend(c.all_paths());
    }
    out
}

/// One input file, opened once, its identity and length pinned.
struct Snapshot {
    file: LeasedFile,
    len: u64,
    id: (u64, u64),
}

/// How often the summary pair is opened before the run gives up, and the wait between two tries
/// (long enough for the collector's directory sync in the middle of a rotation).
const OPEN_TRIES: u32 = 3;
const OPEN_RETRY_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

type Opener<'a> = &'a mut dyn FnMut(&Path) -> Result<LeasedFile, &'static str>;

fn open_reader(path: &Path) -> Result<LeasedFile, &'static str> {
    spud_store::fs::open_regular_reader(path).map_err(|_| "network_summary_input_open_failed")
}

fn pin(file: LeasedFile) -> Result<Snapshot, &'static str> {
    let meta = file.metadata().map_err(|_| "network_summary_input_read_failed")?;
    if meta.len() > MAX_INPUT_FILE_BYTES {
        return Err("network_summary_input_too_large");
    }
    Ok(Snapshot { file, len: meta.len(), id: (meta.dev(), meta.ino()) })
}

fn id_at(path: &Path) -> Option<(u64, u64)> {
    std::fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// The rotated summary file (when present) and the current one, as one stable pair: after both are
/// open each name still holds the file opened, and the two differ. A rotation between the opens
/// (which could skip or repeat a generation, or find no current file) is retried; a pair that never
/// holds still is refused.
fn open_summary_pair(current: &Path, open: Opener<'_>) -> Result<(Option<Snapshot>, Snapshot), &'static str> {
    let old = rotated(current, 1).ok_or("network_summary_path_invalid")?;
    let mut refusal = "network_summary_input_unstable";
    for attempt in 0..OPEN_TRIES {
        if attempt > 0 {
            std::thread::sleep(OPEN_RETRY_WAIT);
        }
        // The collector renames the current file, syncs the directory and only then makes the new
        // one: for that moment there is no current file, which is a rotation like any other.
        let mut take = |path: &Path| open(path).inspect_err(|code| refusal = code);
        let r = match id_at(&old) {
            Some(_) => match take(&old) {
                Ok(file) => Some(pin(file)?),
                Err(_) => continue,
            },
            None => None,
        };
        let Ok(file) = take(current) else { continue };
        let c = pin(file)?;
        refusal = "network_summary_input_unstable";
        let still = id_at(current) == Some(c.id) && id_at(&old) == r.as_ref().map(|s| s.id);
        if still && r.as_ref().is_none_or(|s| s.id != c.id) {
            return Ok((r, c));
        }
    }
    Err(refusal)
}

/// Counts and hashes what passes through, so the two passes can be compared.
struct Tally<R> {
    inner: R,
    hasher: std::hash::DefaultHasher,
    bytes: u64,
}

impl<R: Read> Read for Tally<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        let got = buf.get(..n).unwrap_or_default();
        self.hasher.write(got);
        self.bytes = self.bytes.saturating_add(n as u64);
        Ok(n)
    }
}

/// Read exactly the pinned bytes of `s`, line by line; returns their hash. A file that gave fewer
/// bytes than pinned (it shrank) stops the run.
fn read_pinned(s: &Snapshot, max_line: usize, f: &mut dyn FnMut(Line<'_>)) -> Result<u64, &'static str> {
    let mut file = &s.file;
    file.seek(SeekFrom::Start(0)).map_err(|_| "network_summary_input_read_failed")?;
    let tally = Tally { inner: file.take(s.len), hasher: std::hash::DefaultHasher::new(), bytes: 0 };
    let mut reader = BufReader::with_capacity(64 * 1024, tally);
    for_each_line_end(&mut reader, max_line, f).map_err(|_| "network_summary_input_read_failed")?;
    let tally = reader.into_inner();
    if tally.bytes != s.len {
        return Err("network_summary_input_changed");
    }
    Ok(tally.hasher.finish())
}

/// Both passes over the summary files. The second pass must see the bytes the first one saw.
fn read_summary(b: &mut Builder, files: &[Snapshot]) -> Result<(), &'static str> {
    let mut first = Vec::new();
    for s in files {
        first.push(read_pinned(s, MAX_SUMMARY_LINE_BYTES, &mut |l| b.summary_line(l))?);
        b.end_of_file();
    }
    let repeat = |builder: &mut Builder| -> Result<(), &'static str> {
        for (s, h) in files.iter().zip(&first) {
            if read_pinned(s, MAX_SUMMARY_LINE_BYTES, &mut |l| builder.summary_line(l))? != *h {
                return Err("network_summary_input_changed");
            }
            builder.end_of_file();
        }
        Ok(())
    };
    if b.restart_if_conflicted() { repeat(b)?; }
    b.start_second_pass();
    repeat(b)
}

fn read_lines(path: &Path, max_line: usize, code: &'static str, f: &mut dyn FnMut(Option<&[u8]>)) -> Result<(u64, u64), &'static str> {
    let s = pin(open_reader(path).map_err(|_| code)?)?;
    Ok((s.len, read_ancillary_pinned(&s, max_line, f).map_err(|_| code)?))
}

fn read_ancillary_pinned(s: &Snapshot, max_line: usize, f: &mut dyn FnMut(Option<&[u8]>)) -> std::io::Result<u64> {
    let mut reader = BufReader::with_capacity(64 * 1024, (&s.file).take(s.len));
    for_each_line(&mut reader, max_line, f)?;
    Ok(s.len - reader.into_inner().limit())
}

#[cfg(test)]
fn build(args: &Args, now: u64, open: Opener<'_>) -> Result<NetworkSummary, &'static str> {
    build_with_state(args, now, open).map(|b| b.document)
}

/// What one run built: the document, the profile state to save, and whether a state file was
/// refused (it is set aside only after the document is written, never before every input and
/// output name was checked).
struct Built {
    document: NetworkSummary,
    state: Option<ProfileState>,
    state_refused: bool,
}

/// The optional geo databases, under the site's inside networks.
fn geo_for(args: &Args, site: &FlowSite) -> Result<Option<Geo>, &'static str> {
    if args.geo_country_mmdb.is_none() && args.geo_asn_mmdb.is_none() {
        return Ok(None);
    }
    let inside = site.network.iter().filter_map(|n| n.cidr.parse().ok()).collect();
    let mut rules = ScopeRules::new(inside)?;
    if args.geo_documentation_public {
        rules = rules.testing_documentation_is_public();
    }
    let mut geo = Geo::new(rules);
    let owner = if args.geo_owner_self { OwnerRule::RootOrSelf } else { OwnerRule::Root };
    for (kind, path, pin) in [
        (GeoKind::Country, &args.geo_country_mmdb, &args.geo_country_sha256),
        (GeoKind::Asn, &args.geo_asn_mmdb, &args.geo_asn_sha256),
    ] {
        if let Some(path) = path {
            geo.set(kind, geoip::load(path, kind, &Custody { owner, pinned_sha256: pin.clone() }));
        }
    }
    Ok(Some(geo))
}

fn build_with_state(args: &Args, now: u64, open: Opener<'_>) -> Result<Built, &'static str> {
    let output = args.output.as_ref().ok_or("network_summary_argument_missing")?;
    let (site, summary_path, cfg) = match (&args.site, &args.flowd_config) {
        (Some(path), None) => {
            let (bytes, _) =
                spud_store::fs::read_trusted_config(path, MAX_CONFIG_BYTES).map_err(|_| "network_summary_site_read_failed")?;
            let site: FlowSite = spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::EVENT)
                .map_err(|_| "network_summary_site_invalid")?;
            site.validate().map_err(|e| e.reason)?;
            (site, args.summary.clone(), None)
        }
        (None, Some(path)) => {
            let cfg = ServiceConfig::load(path).map_err(|e| e.code())?;
            let summary = args.summary.clone().or_else(|| cfg.conversation_summary.as_ref().map(|s| s.path.clone()));
            (cfg.site.clone(), summary, Some(cfg))
        }
        _ => return Err("network_summary_site_or_config_required"),
    };
    let summary_path = summary_path.ok_or("network_summary_argument_missing")?;
    if cfg.as_ref().is_some_and(|cfg| cfg.protects_path(output)) || clashes(output, &protected(args, &summary_path, cfg.as_ref())) {
        return Err("network_summary_output_names_an_input");
    }
    if let Some(state) = &args.device_profiles_state {
        // Neither the state nor any name its atomic writer or quarantine may create
        // (`.<name>.tmp-*`, `<name>.rejected.*`) may be an input, the output, a collector file, or
        // a temporary name of the output; and its parent must be a private directory of this
        // account before anything is read.
        let mut others = protected(args, &summary_path, cfg.as_ref());
        others.retain(|p| p != state);
        others.push(output.clone());
        if cfg.as_ref().is_some_and(|cfg| cfg.protects_path(state))
            || state_family_clashes(state, &others, std::slice::from_ref(output))
        {
            return Err("network_summary_profile_state_names_an_input");
        }
        let parent = state.parent().ok_or("network_summary_path_invalid")?;
        spud_store::fs::check_private_dir(parent).map_err(|_| "network_summary_profile_state_parent_not_private")?;
    }
    let period = match (args.from, args.to) {
        (Some(f), Some(t)) => Period::new(f, t)?,
        _ => Period::last_whole_day(now),
    };
    let mut o = Options::new(period);
    if let Some(c) = &cfg {
        if let Some(s) = &c.conversation_summary {
            o.slot_secs = s.slot_secs;
        }
        if let Some(d) = &c.doors {
            o.door_min_outside = d.min_outside_addresses;
            o.door_window_secs = d.window_secs;
        }
    }
    if let Some(s) = args.slot_secs {
        o.slot_secs = s;
    }
    if let Some(top) = args.top {
        o.top = top;
    }
    if let Some(n) = args.door_min_outside {
        o.door_min_outside = n;
    }
    if let Some(w) = args.door_window_secs {
        o.door_window_secs = w;
    }
    let mut b = Builder::new(&site, o)?;
    // Read only; a refused file is set aside by `run` after the document is written. Read before
    // the GeoIP tables are loaded, so the file's bytes (up to 24 MiB) are freed before the tables
    // are held: on a full state this lowers the peak by the size of the file.
    let loaded = args.device_profiles_state.as_deref().map(device_profile::state::read);
    if let Some(geo) = geo_for(args, &site)? {
        b.enable_geo(geo);
    }
    let mut state_refused = false;
    if let Some(mut loaded) = loaded {
        state_refused = loaded.state == "rejected";
        let mut pc = args.profile_config.clone().unwrap_or_default();
        if let Some(m) = args.utc_offset_mins {
            pc.utc_offset_secs = m * 60;
        }
        if let Some(state) = &mut loaded.snapshot {
            // `--from`/`--to` may name a period later than this clock; what is learned of it is no
            // mistake.
            state.discard_future_marks(now.max(period.to_unix), period.from_unix, pc.utc_offset_secs);
        }
        let mut engine = ProfileEngine::new(pc, &site, loaded.snapshot, now)?;
        engine.note_state(loaded.state, loaded.reason);
        if let Some(path) = &args.device_labels {
            let (bytes, _) = spud_store::fs::read_trusted_config(path, MAX_LABELS_FILE_BYTES).map_err(|_| "network_summary_device_labels_read_failed")?;
            engine.set_labels(device_profile::parse_labels(&bytes)?);
        }
        b.enable_profiles(engine);
        // DNS rows wait in the engine for their device's hour, so they are read first.
        if let Some(path) = &args.dns_hours {
            let (pinned, read) =
                read_lines(path, device_profile::dns::MAX_DNS_ROW_BYTES, "network_summary_dns_hours_read_failed", &mut |l| b.dns_hour_line(l))?;
            b.ancillary_read("dns_hours", pinned, read);
        }
    }

    let (old, current) = open_summary_pair(&summary_path, open)?;
    if old.is_some() {
        b.note_rotated_file();
    }
    let files: Vec<Snapshot> = old.into_iter().chain([current]).collect();
    read_summary(&mut b, &files)?;
    drop(files);

    if let Some(path) = &args.doors {
        // Owner-only and owned by this account: run as the collector's account.
        let bytes = spud_store::fs::read_private_file_bounded(
            path,
            spud_flow::doors::MAX_DOOR_FILE_BYTES,
            spud_store::fs::ModeRule::OwnerOnly,
        )
        .map_err(|_| "network_summary_doors_read_failed")?;
        let (_, table) = spud_flow::doors::parse_door_file(&bytes)?;
        drop(bytes);
        b.door_table(table);
    }
    for (name, path, code) in [("alerts", &args.alerts, "network_summary_alerts_read_failed"), ("door_alerts", &args.door_alerts, "network_summary_door_alerts_read_failed")] {
        if let Some(path) = path {
            let (pinned, read) = read_lines(path, MAX_ALERT_LINE_BYTES, code, &mut |l| b.alert_line(l))?;
            b.ancillary_read(name, pinned, read);
        }
    }
    if let Some(path) = &args.gateway_events {
        let (pinned, read) = read_lines(path, MAX_GATEWAY_LINE_BYTES, "network_summary_gateway_read_failed", &mut |l| b.gateway_line(l))?;
        b.ancillary_read("gateway_events", pinned, read);
    }
    let (document, state) = b.finish_with_state(now)?;
    Ok(Built { document, state, state_refused })
}

/// Write the document, then (with profiles) set a refused state file aside and save the state.
fn persist(args: &Args, built: Built, now: u64) -> Result<NetworkSummary, &'static str> {
    let Built { document: summary, state: profile_state, state_refused } = built;
    let bytes = encode(&summary)?;
    let output = args.output.as_ref().ok_or("network_summary_argument_missing")?;
    spud_store::fs::write_private_file_atomic(output, &bytes).map_err(|_| "network_summary_output_write_failed")?;
    drop(bytes);
    // The state is saved after the document: a failed save repeats the period's learning on the
    // next run, never loses the document. A refused state file is set aside first (never
    // overwritten); if that is refused too, it stays where it is and nothing is saved over it.
    if let (Some(path), Some(state)) = (&args.device_profiles_state, &profile_state) {
        if state_refused {
            device_profile::state::set_aside(path, now).map_err(|_| "network_summary_profile_state_quarantine_failed")?;
        }
        device_profile::state::save(path, state, now).map_err(|_| "network_summary_profile_state_write_failed")?;
    }
    Ok(summary)
}

fn run() -> Result<(), &'static str> {
    let args = parse_args(std::env::args_os().skip(1))?;
    let now = now_unix();
    let built = build_with_state(&args, now, &mut open_reader)?;
    let summary = persist(&args, built, now)?;
    let c = &summary.coverage;
    println!(
        "network_summary_written from={} to={} slots_expected={} slots_complete={} slots_partial={} slots_without_verified_coverage={} doors={} caps_hit={}",
        summary.period.from_unix,
        summary.period.to_unix,
        c.slots_expected,
        c.slots_complete,
        c.slots_partial,
        c.slots_without_verified_coverage,
        summary.doors.found,
        summary.caps_hit.len(),
    );
    if let Some(p) = &summary.device_profiles {
        println!(
            "device_profiles_saved devices={} established={} deviations={} folded={}",
            p.devices_tracked,
            p.established,
            summary.device_deviations.as_ref().map_or(0, Vec::len),
            p.folded_repeats,
        );
    }
    // Only when asked for: the daily producer accepts the two lines above and no other.
    if args.print_lateral_sweeps
        && let Some(s) = &summary.lateral_sweeps
    {
        let devices = |p: Pattern| s.by_pattern.get(p.label()).copied().unwrap_or(0);
        println!(
            "lateral_sweeps devices={} internal_sweep_on_management_ports={} internal_peer_fanout={} management_port_sweep={} severity={} basis={} authority={}",
            s.devices,
            devices(Pattern::ManagementSweep),
            devices(Pattern::PeerFanout),
            devices(Pattern::PortSweep),
            s.items.first().map_or("low", |i| i.severity),
            s.basis,
            s.authority,
        );
    }
    Ok(())
}

fn main() {
    if std::env::args_os().skip(1).eq([OsString::from("--help")]) {
        println!(concat!(
            "Usage: spud-network-summary (--site ABSOLUTE_SITE_JSON [--slot-secs N] | --flowd-config ABSOLUTE_CONFIG) ",
            "[--summary ABSOLUTE_SUMMARY_FILE] --output ABSOLUTE_DOCUMENT ",
            "[--from UNIX --to UNIX] [--top N] [--door-min-outside N] [--door-window-secs N] ",
            "[--alerts FILE] [--door-alerts FILE] [--doors FILE] [--gateway-events FILE] ",
            "[--geo-country-mmdb FILE [--geo-country-sha256 HEX]] [--geo-asn-mmdb FILE [--geo-asn-sha256 HEX]] ",
            "[--device-profiles-state FILE [--device-labels FILE] [--dns-hours FILE] [--device-profiles-utc-offset-mins N]] ",
            "[--print-lateral-sweeps]",
        ));
        println!("Geo databases are local MaxMind DB files (root-owned, not group/world-writable); nothing is fetched.");
        println!("A refused database is named in geo_summary.geo_status; the document is still written.");
        println!("The profile state is read at start and saved after the document (owner-only, atomic, in a private");
        println!("directory); a refused state file is set aside as <state>.rejected.<secs> after the document is written.");
        println!("--print-lateral-sweeps also prints one line of counts on a day with inside sweeps (the document");
        println!("has them either way); without it the output lines are the ones a daily producer expects.");
        println!("Default period: the last whole UTC day. --from/--to must be whole slots of the summary.");
        println!("The slot length is the collector's (from its configuration, or --slot-secs with --site; default 300).");
        println!("The rotated summary file (<summary>.1) is read when present. The output may name no input or");
        println!("collector file; its parent must be a private directory. --doors must be owned by this account.");
        return;
    }
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1);
    }
}

#[cfg(test)]
#[path = "../../tests/support/geo_dir.rs"]
mod geo_dir;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn arguments_are_explicit_absolute_and_never_repeated() {
        let base = ["--site", "/p/site.json", "--summary", "/p/c.jsonl", "--output", "/p/out.json"];
        assert!(parse_args(args(&base).into_iter()).is_ok());
        let mut both = base.to_vec();
        both.extend(["--flowd-config", "/p/flowd.json"]);
        assert_eq!(parse_args(args(&both).into_iter()).unwrap_err(), "network_summary_site_or_config_required");
        let mut half = base.to_vec();
        half.extend(["--from", "1800057600"]);
        assert_eq!(parse_args(args(&half).into_iter()).unwrap_err(), "network_summary_argument_missing");
        let mut rep = base.to_vec();
        rep.extend(["--top", "5", "--top", "6"]);
        assert_eq!(parse_args(args(&rep).into_iter()).unwrap_err(), "network_summary_argument_repeated");
        let relative = ["--site", "site.json", "--summary", "/p/c.jsonl", "--output", "/p/out.json"];
        assert_eq!(parse_args(args(&relative).into_iter()).unwrap_err(), "network_summary_path_invalid");
        let same = ["--site", "/p/site.json", "--summary", "/p/c.jsonl", "--output", "/p/c.jsonl"];
        assert_eq!(parse_args(args(&same).into_iter()).unwrap_err(), "network_summary_output_names_an_input");
        let door_alerts = ["--site", "/p/site.json", "--door-alerts", "/p/d.jsonl", "--output", "/p/d.jsonl"];
        assert_eq!(parse_args(args(&door_alerts).into_iter()).unwrap_err(), "network_summary_output_names_an_input");
        let slot = ["--flowd-config", "/p/flowd.json", "--slot-secs", "60", "--output", "/p/out.json"];
        assert_eq!(parse_args(args(&slot).into_iter()).unwrap_err(), "network_summary_argument_invalid");
    }

    #[test]
    fn the_sweeps_line_is_off_unless_asked_for_and_the_flag_takes_no_value() {
        let base = ["--site", "/p/site.json", "--summary", "/p/c.jsonl", "--output", "/p/out.json"];
        assert!(!parse_args(args(&base).into_iter()).unwrap().print_lateral_sweeps);
        // First, between two flags, and last.
        for at in [0, 2, base.len()] {
            let mut list = base.to_vec();
            list.insert(at, "--print-lateral-sweeps");
            let a = parse_args(args(&list).into_iter()).unwrap();
            assert!(a.print_lateral_sweeps);
            assert_eq!(
                (a.site.as_deref(), a.summary.as_deref(), a.output.as_deref()),
                (Some(Path::new("/p/site.json")), Some(Path::new("/p/c.jsonl")), Some(Path::new("/p/out.json")))
            );
        }
        let mut rep = base.to_vec();
        rep.extend(["--print-lateral-sweeps", "--print-lateral-sweeps"]);
        assert_eq!(parse_args(args(&rep).into_iter()).unwrap_err(), "network_summary_argument_repeated");
        let mut valued = base.to_vec();
        valued.extend(["--print-lateral-sweeps", "true"]);
        assert!(parse_args(args(&valued).into_iter()).is_err());
    }

    struct Files {
        _dir: tempfile::TempDir,
        root: PathBuf,
        args: Args,
    }

    fn files() -> Files {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        files_in(dir)
    }

    /// A private directory with a site file, a summary file and its rotated file, a door alert file
    /// and a link `alias` to the directory itself.
    fn files_in(dir: tempfile::TempDir) -> Files {
        let root = dir.path().to_path_buf();
        let site = root.join("site.json");
        std::fs::write(&site, br#"{"network":[{"cidr":"192.0.2.0/24","name":"LAN"}],"admins":[]}"#).unwrap();
        std::fs::set_permissions(&site, std::fs::Permissions::from_mode(0o600)).unwrap();
        for (name, body) in [("c.jsonl", "current\n"), ("c.jsonl.1", "rotated\n"), ("d.jsonl", "door alerts\n")] {
            std::fs::write(root.join(name), body).unwrap();
        }
        std::os::unix::fs::symlink(&root, root.join("alias")).unwrap();
        let args = Args {
            site: Some(site),
            summary: Some(root.join("c.jsonl")),
            door_alerts: Some(root.join("d.jsonl")),
            output: Some(root.join("out.json")),
            ..Args::default()
        };
        Files { _dir: dir, root, args }
    }

    fn contents(root: &Path) -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file() && !p.is_symlink())
            .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(&p).unwrap()))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn the_output_never_names_an_input_by_any_spelling_and_nothing_is_touched() {
        let f = files();
        let before = contents(&f.root);
        let cases = [
            f.root.join("c.jsonl.1"),           // the rotated file, never named on the command line
            f.root.join("alias/c.jsonl"),       // the summary through an aliased parent
            f.root.join("alias/d.jsonl"),       // another input through the alias
            f.root.join("alias/./site.json"),   // a second spelling of the site's parent
        ];
        for out in cases {
            let mut a = Args { output: Some(out.clone()), ..Args::default() };
            a.site.clone_from(&f.args.site);
            a.summary.clone_from(&f.args.summary);
            a.door_alerts.clone_from(&f.args.door_alerts);
            assert_eq!(build(&a, 1_800_057_600, &mut open_reader).unwrap_err(), "network_summary_output_names_an_input", "{out:?}");
        }
        // implicit: no --summary; the summary path comes from somewhere else and its rotation too
        let mut a = Args { output: Some(f.root.join("alias/c.jsonl.1")), ..Args::default() };
        a.site.clone_from(&f.args.site);
        assert!(clashes(a.output.as_ref().unwrap(), &protected(&a, &f.root.join("c.jsonl"), None)));
        // an unset destination reached by two spellings of its parent
        let mut a = Args { output: Some(f.root.join("alias/new.json")), ..Args::default() };
        a.site.clone_from(&f.args.site);
        a.gateway_events = Some(f.root.join("new.json"));
        assert!(clashes(a.output.as_ref().unwrap(), &protected(&a, &f.root.join("c.jsonl"), None)));
        assert_eq!(contents(&f.root), before, "every protected file is unchanged");
        assert!(!f.root.join("new.json").exists());
    }

    fn summary_file(root: &Path, lines: &[Vec<u8>]) {
        let mut body = Vec::new();
        for l in lines {
            body.extend_from_slice(l);
            body.push(b'\n');
        }
        std::fs::write(root.join("c.jsonl"), body).unwrap();
    }

    fn one_block(slot: u64) -> Vec<Vec<u8>> {
        use spud_flow::conversation::{ConversationKey, PairLine, SamplingFact, SlotCounts, SlotLine, SummaryLine, encode_line};
        use spud_flow::model::SamplingMeta;
        let (src, dst) = ("192.0.2.10".parse().unwrap(), "203.0.113.5".parse().unwrap());
        let pair = SummaryLine::Pair(PairLine {
            slot_start_unix: slot,
            slot_secs: 300,
            key: ConversationKey { src, dst, dst_port: 443, proto: 6 },
            counts: SlotCounts { flows: 1, bytes: 10, packets: 1, ..SlotCounts::default() },
            sampling: SamplingFact::Uniform(SamplingMeta::UNKNOWN),
            vantage: spud_flow::vantage::GatewayVantage::none().classify(src, dst),
        });
        let trailer = SummaryLine::Slot(SlotLine {
            finality: spud_flow::conversation::SlotFinality::Legacy,
            kernel_poll_bounds: None,
            block: Some(spud_flow::conversation::BlockIdentity {
                segment: spud_flow::conversation::Segment { started_unix_ns: DAY * 1_000_000_000, pid: 1 },
                sequence: (slot - DAY) / 300 + 1,
            }),
            slot_start_unix: slot,
            slot_secs: 300,
            complete: true,
            gaps: spud_flow::conversation::Gaps::NONE,
            keys_cap: 4_096,
            pair_lines: 1,
            flows: 1,
            flows_folded: 0,
            late_records: 0,
        });
        vec![encode_line(&pair).unwrap(), encode_line(&trailer).unwrap()]
    }

    const DAY: u64 = 1_800_057_600;

    #[test]
    fn conflicting_rotated_witnesses_exclude_both_bodies_and_their_certification_in_either_order() {
        use spud_flow::conversation::{SlotFinality, SummaryLine, encode_line, parse_summary_line};
        let block = |slot, previous: Option<u64>, bytes| {
            let mut raw = one_block(slot);
            let SummaryLine::Pair(mut pair) = parse_summary_line(&raw[0]).unwrap() else { panic!() };
            pair.counts.bytes = bytes;
            raw[0] = encode_line(&SummaryLine::Pair(pair)).unwrap();
            let SummaryLine::Slot(mut trailer) = parse_summary_line(&raw[1]).unwrap() else { panic!() };
            trailer.finality = previous.map_or(SlotFinality::Provisional, SlotFinality::FinalizesPrevious);
            trailer.kernel_poll_bounds = previous.map(|t| spud_flow::conversation::KernelPollBounds {
                from_ns: t * 1_000_000_000, through_ns: (t + 300) * 1_000_000_000,
            });
            raw[1] = encode_line(&SummaryLine::Slot(trailer)).unwrap();
            raw
        };
        for (old_bytes, new_bytes) in [(100, 300), (300, 100)] {
            let f = files();
            let mut first = block(DAY, None, 7);
            first.extend(block(DAY + 300, Some(DAY), old_bytes));
            summary_file(&f.root, &first);
            std::fs::rename(f.root.join("c.jsonl"), f.root.join("c.jsonl.1")).unwrap();
            let mut second = block(DAY + 300, Some(DAY), new_bytes);
            second.extend(block(DAY + 600, Some(DAY + 300), 5));
            summary_file(&f.root, &second);
            let args = Args { site: f.args.site.clone(), summary: f.args.summary.clone(),
                output: f.args.output.clone(), from: Some(DAY), to: Some(DAY + 900), ..Args::default() };
            let report = build(&args, DAY + 86_400, &mut open_reader).unwrap();
            assert_eq!(report.inputs.blocks_not_counted.get("conflicting_identity"), Some(&2));
            assert_eq!((report.coverage.slots_complete, report.coverage.slots_partial, report.coverage.slots_without_verified_coverage), (0, 2, 1));
            assert_eq!((report.coverage.trailer_flows, report.coverage.keyed.bytes_no_sampling_stated), (2, 12));
        }
    }

    #[test]
    fn old_v3_witnesses_and_short_poll_intervals_preserve_counts_without_certifying() {
        use spud_flow::conversation::{KernelPollBounds, SlotFinality, SummaryLine, encode_line, parse_summary_line};
        let ns = |n| (DAY + n) * 1_000_000_000u64;
        for bounds in [None, Some(KernelPollBounds { from_ns: ns(0), through_ns: ns(299) }),
            Some(KernelPollBounds { from_ns: ns(1), through_ns: ns(300) }),
            Some(KernelPollBounds { from_ns: ns(0), through_ns: ns(300) })] {
            let f = files();
            std::fs::remove_file(f.root.join("c.jsonl.1")).unwrap();
            let mut blocks = Vec::new();
            for i in 0..2 {
                let mut raw = one_block(DAY + i * 300);
                let SummaryLine::Slot(mut slot) = parse_summary_line(&raw[1]).unwrap() else { panic!() };
                slot.finality = if i == 1 { SlotFinality::FinalizesPrevious(DAY) } else { SlotFinality::Provisional };
                slot.kernel_poll_bounds = if i == 1 { bounds } else { None };
                raw[1] = encode_line(&SummaryLine::Slot(slot)).unwrap();
                blocks.extend(raw);
            }
            summary_file(&f.root, &blocks);
            let args = Args { site: f.args.site.clone(), summary: f.args.summary.clone(),
                output: f.args.output.clone(), from: Some(DAY), to: Some(DAY + 600), ..Args::default() };
            let report = build(&args, DAY + 86_400, &mut open_reader).unwrap();
            let witnessed = u64::from(bounds.is_some_and(|b| b.from_ns == ns(0) && b.through_ns == ns(300)));
            assert_eq!((report.coverage.slots_complete, report.coverage.slots_partial), (witnessed, 2 - witnessed));
            assert_eq!((report.coverage.trailer_flows, report.coverage.keyed.bytes_no_sampling_stated), (2, 20));
        }
    }

    #[test]
    fn actual_writer_requires_a_later_witness_even_when_amendment_io_fails() {
        use spud_flow::conversation::{BlockSink, ConversationSummary, ConversationTable, TailState};
        use spud_flow::vantage::GatewayVantage;
        use std::io::Write;

        struct SlotFile { file: std::fs::File, fail_amendment: bool }
        impl BlockSink for SlotFile {
            fn append(&mut self, bytes: &[u8]) -> Result<u64, &'static str> {
                if self.fail_amendment && bytes.windows(9).any(|s| s == b"clock_gap") {
                    return Err("fixture_amendment_failed");
                }
                self.file.write_all(bytes).map_err(|_| "fixture_write_failed")?;
                Ok(bytes.len() as u64)
            }
            fn bytes_current(&self) -> u64 { self.file.metadata().unwrap().len() }
        }
        for fail_amendment in [false, true] {
            let f = files();
            std::fs::remove_file(f.root.join("c.jsonl.1")).unwrap();
            let ns = |offset| (DAY + offset) * 1_000_000_000u64;
            let sink = SlotFile { file: std::fs::File::create(f.root.join("c.jsonl")).unwrap(), fail_amendment };
            let mut recorder = ConversationSummary::new(ConversationTable::new(300, 8, ns(0)), Some(sink), GatewayVantage::none());
            recorder.begin(TailState::NewFile, None, ns(0));
            let args = Args { site: f.args.site.clone(), summary: f.args.summary.clone(), output: f.args.output.clone(), ..Args::default() };
            let report = || build(&args, DAY + 86_401, &mut open_reader).unwrap();
            // The synthetic source supplies a successful cumulative-zero poll through each tick.
            for t in 1..=306 {
                recorder.kernel_observations(ns(0), ns(t));
                recorder.tick(ns(t));
            }
            let lines = std::fs::read_to_string(f.root.join("c.jsonl")).unwrap();
            let trailer: serde_json::Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
            assert_eq!(trailer["schema"], spud_flow::conversation::SLOT_SCHEMA);
            let provisional = report();
            assert_eq!((provisional.coverage.slots_complete, provisional.coverage.slots_partial), (0, 1));
            assert_eq!(provisional.coverage.partial_reasons.get("finality_unconfirmed"), Some(&1));
            if fail_amendment {
                recorder.tick(ns(305));
                assert_eq!(recorder.facts().last_error, Some("fixture_amendment_failed"));
                assert!(!recorder.is_on());
                assert_eq!((report().coverage.slots_complete, report().coverage.slots_partial), (0, 1));
            } else {
                for t in 307..=606 {
                    recorder.kernel_observations(ns(0), ns(t));
                    recorder.tick(ns(t));
                }
                let final_day = report();
                assert_eq!((final_day.coverage.slots_complete, final_day.coverage.slots_partial), (1, 1));
            }
        }
    }

    #[test]
    fn both_passes_read_one_pinned_snapshot() {
        let f = files();
        std::fs::remove_file(f.root.join("c.jsonl.1")).unwrap();
        summary_file(&f.root, &one_block(DAY));
        let a = Args { site: f.args.site.clone(), summary: f.args.summary.clone(), output: f.args.output.clone(), ..Args::default() };
        let s = build(&a, DAY + 86_400 + 5, &mut open_reader).unwrap();
        assert_eq!((s.coverage.slots_complete, s.coverage.slots_partial, s.inputs.rotated_file_read), (0, 1, false));

        // bytes appended after the pin are not read in either pass
        let path = f.root.join("c.jsonl");
        let (old, cur) = open_summary_pair(&path, &mut open_reader).unwrap();
        assert!(old.is_none());
        let mut more = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        for l in one_block(DAY + 300) {
            std::io::Write::write_all(&mut more, &l).unwrap();
            std::io::Write::write_all(&mut more, b"\n").unwrap();
        }
        let period = Period::last_whole_day(DAY + 86_400 + 5);
        let mut b = Builder::new(&spud_site(), Options::new(period)).unwrap();
        read_summary(&mut b, std::slice::from_ref(&cur)).unwrap();
        let pinned = b.finish(DAY + 86_400 + 5).unwrap();
        assert_eq!((pinned.coverage.slots_complete, pinned.coverage.slots_partial, pinned.inputs.blocks_checked), (0, 1, 1), "the appended block is after the pin");

        // the same length with other bytes, or fewer bytes, between the passes stops the run
        let (_, cur) = open_summary_pair(&path, &mut open_reader).unwrap();
        let first = read_pinned(&cur, MAX_SUMMARY_LINE_BYTES, &mut |_| {}).unwrap();
        std::os::unix::fs::FileExt::write_at(&std::fs::OpenOptions::new().write(true).open(&path).unwrap(), b"X", 3).unwrap();
        assert_ne!(read_pinned(&cur, MAX_SUMMARY_LINE_BYTES, &mut |_| {}).unwrap(), first, "read_summary refuses a changed hash");
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(10).unwrap();
        assert_eq!(read_pinned(&cur, MAX_SUMMARY_LINE_BYTES, &mut |_| {}).unwrap_err(), "network_summary_input_changed");
    }

    fn spud_site() -> FlowSite {
        spud_proto::from_slice(br#"{"network":[{"cidr":"192.0.2.0/24","name":"LAN"}],"admins":[]}"#, &spud_proto::strict::Limits::EVENT)
            .unwrap()
    }

    #[test]
    fn a_rotation_between_the_opens_is_retried_and_an_unsettled_pair_is_refused() {
        let f = files();
        let path = f.root.join("c.jsonl");
        // the first open of the current file rotates it first: the pair read would skip a generation
        let mut rotations = 0;
        let mut rotating = |p: &Path| {
            if p == path && rotations < 1 {
                rotations += 1;
                std::fs::rename(&path, f.root.join("c.jsonl.1")).unwrap();
                std::fs::write(&path, b"newer\n").unwrap();
            }
            open_reader(p)
        };
        let (old, cur) = open_summary_pair(&path, &mut rotating).unwrap();
        let read = |s: &Snapshot| {
            let mut v = Vec::new();
            (&s.file).seek(SeekFrom::Start(0)).unwrap();
            (&s.file).read_to_end(&mut v).unwrap();
            v
        };
        assert_eq!((read(&old.unwrap()), read(&cur)), (b"current\n".to_vec(), b"newer\n".to_vec()), "the settled pair");
        // a pair that rotates at every open is refused
        let mut n = 0u32;
        let mut always = |p: &Path| {
            if p == path {
                n += 1;
                std::fs::rename(&path, f.root.join("c.jsonl.1")).unwrap();
                std::fs::write(&path, format!("gen {n}\n")).unwrap();
            }
            open_reader(p)
        };
        assert_eq!(open_summary_pair(&path, &mut always).err(), Some("network_summary_input_unstable"));
    }

    /// In the middle of a rotation the collector has renamed the current file and not yet made the
    /// new one. That must not fail the day's summary.
    #[test]
    fn a_rotation_caught_between_the_rename_and_the_new_file_is_retried() {
        let f = files();
        let path = f.root.join("c.jsonl");
        let old = f.root.join("c.jsonl.1");
        std::fs::rename(&path, &old).unwrap();
        let mut tries = 0;
        let mut open = |p: &Path| {
            let opened = open_reader(p);
            if p == path {
                tries += 1;
                // The collector's next step, just too late for this open.
                std::fs::OpenOptions::new().append(true).create(true).open(&path).unwrap();
            }
            opened
        };
        let (rotated, current) = open_summary_pair(&path, &mut open).unwrap();
        assert_eq!((rotated.map(|s| s.len), current.len, tries), (Some(8), 0, 2));
        // A file that stays away is still refused with the same code.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(open_summary_pair(&path, &mut open_reader).err(), Some("network_summary_input_open_failed"));
    }

    /// A profile state saved by a run made while the clock was ahead: the next run, with the clock
    /// right again, learns its day instead of taking every line for already learned.
    #[test]
    fn profile_marks_from_a_clock_that_was_ahead_do_not_stop_the_learning() {
        let f = files();
        std::fs::remove_file(f.root.join("c.jsonl.1")).unwrap();
        summary_file(&f.root, &one_block(DAY));
        let state_path = f.root.join("profiles.json");
        let a = Args {
            site: f.args.site.clone(),
            summary: f.args.summary.clone(),
            output: f.args.output.clone(),
            device_profiles_state: Some(state_path.clone()),
            ..Args::default()
        };
        let now = DAY + 86_400 + 60;
        let run = || build_with_state(&a, now, &mut open_reader).unwrap();
        let mut state = run().state.unwrap();
        let ahead = DAY + 365 * 86_400;
        state.high_water_slot_unix = ahead;
        state.dns_high_water_hour_unix = ahead - ahead % 3_600;
        state.last_global_day = i64::try_from(ahead / 86_400).unwrap();
        for d in &mut state.devices {
            (d.last_slot_unix, d.last_seen_unix, d.last_active_hour_unix) = (ahead, ahead, ahead);
            d.last_active_day = state.last_global_day;
        }
        device_profile::state::save(&state_path, &state, now).unwrap();
        let Built { document, state: after, .. } = run();
        let p = document.device_profiles.unwrap();
        assert_eq!((p.state_loaded, p.lines_already_learned, p.lines_considered), ("loaded", 0, 1));
        let after = after.unwrap();
        assert!(after.high_water_slot_unix <= now && after.dns_high_water_hour_unix <= now);
        assert!(after.devices.iter().all(|d| d.last_seen_unix <= now && d.last_slot_unix <= now));
        // A state with no such mark is left exactly as it was.
        device_profile::state::save(&state_path, &after, now).unwrap();
        let Built { document, state: again, .. } = run();
        assert_eq!(document.device_profiles.unwrap().lines_already_learned, 1);
        assert_eq!(again.unwrap(), after);
    }

    #[test]
    fn a_short_ancillary_snapshot_marks_its_totals_partial() {
        let fixture = files();
        let path = fixture.root.join("events.jsonl");
        let original = b"{}\n{}\n";
        std::fs::write(&path, original).unwrap();
        let snapshot = pin(open_reader(&path).unwrap()).unwrap();
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(3).unwrap();
        let site: FlowSite = serde_json::from_str(r#"{"network":[],"admins":[]}"#).unwrap();
        let mut builder = Builder::new(&site, Options::new(Period::new(DAY, DAY + 86_400).unwrap())).unwrap();
        let bytes = read_ancillary_pinned(&snapshot, 128, &mut |line| builder.gateway_line(line)).unwrap();
        assert_eq!(bytes, 3);
        builder.ancillary_read("gateway_events", snapshot.len, bytes);
        let report = builder.finish(DAY + 86_400).unwrap();
        let events = report.gateway_events.unwrap();
        assert!(events.partial);
        assert_eq!(events.lines, 1);
        assert_eq!(report.inputs.ancillary_short_reads["gateway_events"].pinned_bytes, original.len() as u64);
    }


    fn enriched_files(f: &Files) -> (PathBuf, PathBuf, PathBuf) {
        let write = |name: &str, bytes: &[u8], mode: u32| {
            let p = f.root.join(name);
            std::fs::write(&p, bytes).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            p
        };
        let country = write("country.mmdb", &spud_flow::geoip::testing::country_db(), 0o644);
        let asn = write("asn.mmdb", &spud_flow::geoip::testing::asn_db(), 0o644);
        (country, asn, f.root.join("profiles.json"))
    }

    #[test]
    fn new_flags_are_optional_checked_and_kept_apart_from_other_files() {
        let base = ["--site", "/p/site.json", "--summary", "/p/c.jsonl", "--output", "/p/out.json"];
        let with = |extra: &[&str]| {
            let mut v = base.to_vec();
            v.extend_from_slice(extra);
            parse_args(args(&v).into_iter())
        };
        let plain = with(&[]).unwrap();
        assert!(plain.geo_country_mmdb.is_none() && plain.device_profiles_state.is_none() && !plain.geo_owner_self);
        let pin = "a".repeat(64);
        assert!(with(&["--geo-country-mmdb", "/p/c.mmdb", "--geo-country-sha256", &pin]).is_ok());
        assert_eq!(with(&["--geo-country-sha256", &pin]).unwrap_err(), "network_summary_argument_invalid", "a pin needs its file");
        assert_eq!(with(&["--geo-asn-mmdb", "/p/a.mmdb", "--geo-asn-sha256", "XYZ"]).unwrap_err(), "network_summary_argument_invalid");
        assert_eq!(with(&["--dns-hours", "/p/dns.jsonl"]).unwrap_err(), "network_summary_argument_invalid", "rows need the profiles");
        assert_eq!(with(&["--device-labels", "/p/l.json"]).unwrap_err(), "network_summary_argument_invalid");
        assert_eq!(with(&["--device-profiles-state", "/p/s.json", "--device-profiles-utc-offset-mins", "900"]).unwrap_err(), "network_summary_argument_invalid");
        assert!(with(&["--device-profiles-state", "/p/s.json", "--device-profiles-utc-offset-mins", "-360"]).is_ok());
        assert_eq!(with(&["--geo-asn-mmdb", "relative.mmdb"]).unwrap_err(), "network_summary_path_invalid");
        assert_eq!(with(&["--device-profiles-state", "/p/out.json"]).unwrap_err(), "network_summary_output_names_an_input");
        assert_eq!(with(&["--device-profiles-state", "/p/c.jsonl"]).unwrap_err(), "network_summary_profile_state_names_an_input");
        // Through a second spelling, the state may not be the summary or its rotated file either.
        let f = files();
        let mut a = Args { output: f.args.output.clone(), site: f.args.site.clone(), summary: f.args.summary.clone(), ..Args::default() };
        a.device_profiles_state = Some(f.root.join("alias/c.jsonl.1"));
        assert_eq!(build(&a, DAY + 86_400, &mut open_reader).unwrap_err(), "network_summary_profile_state_names_an_input");
    }

    #[test]
    fn without_the_new_flags_the_document_has_no_new_member() {
        let f = files();
        std::fs::remove_file(f.root.join("c.jsonl.1")).unwrap();
        summary_file(&f.root, &one_block(DAY));
        let a = Args { site: f.args.site.clone(), summary: f.args.summary.clone(), output: f.args.output.clone(), ..Args::default() };
        let doc = build(&a, DAY + 86_400, &mut open_reader).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&encode(&doc).unwrap()).unwrap();
        for key in ["geo_summary", "device_profiles", "device_deviations"] {
            assert!(json.get(key).is_none(), "{key}");
        }
        assert!(json["upload_destinations_top"][0].get("geo").is_none());
        assert_eq!(json["limits"].as_array().unwrap().len(), 9, "the limits list is unchanged");
        let built = build_with_state(&a, DAY + 86_400, &mut open_reader).unwrap();
        assert!(built.state.is_none() && !built.state_refused);
    }

    #[test]
    fn geo_and_profiles_enrich_the_document_and_the_state_is_used_once() {
        let f = files_in(geo_dir::private_dir().unwrap());
        std::fs::remove_file(f.root.join("c.jsonl.1")).unwrap();
        summary_file(&f.root, &one_block(DAY));
        let (country, asn, state_path) = enriched_files(&f);
        let dns = f.root.join("dns.jsonl");
        let row = spud_flow::device_profile::dns::encode_dns_hour(&spud_flow::device_profile::dns::DnsHour {
            device: "192.0.2.10".parse().unwrap(),
            hour_start_unix: DAY,
            queries: 10,
            unique_registrable: 3,
            nxdomain: 1,
            long_labels: 0,
            high_entropy_labels: 0,
            txt_null: 0,
            doh_queries: 0,
            first_seen_domains: 0,
            first_seen_top: vec![],
        });
        std::fs::write(&dns, [row, b"\n{\"not\":\"a row\"}\n".to_vec()].concat()).unwrap();
        let a = Args {
            site: f.args.site.clone(),
            summary: f.args.summary.clone(),
            output: f.args.output.clone(),
            geo_country_mmdb: Some(country.clone()),
            geo_asn_mmdb: Some(asn),
            device_profiles_state: Some(state_path.clone()),
            dns_hours: Some(dns),
            geo_owner_self: true,
            geo_documentation_public: true,
            ..Args::default()
        };
        let Built { document: doc, state, state_refused } = build_with_state(&a, DAY + 86_400, &mut open_reader).unwrap();
        assert!(!state_refused);
        let geo = doc.geo_summary.as_ref().unwrap();
        assert_eq!(geo.top_countries.first().map(|c| c.country.as_str()), Some("JP"));
        assert_eq!(geo.top_asns.first().map(|x| (x.asn, x.org.as_deref())), Some((64_502, Some("Example Hosting"))));
        assert_eq!((geo.top_countries[0].traffic.bytes_to, geo.lines_with_outside_peer), (10, 1));
        let up = doc.upload_destinations_top[0].geo.as_ref().unwrap();
        assert_eq!(up.country_iso.map(|c| c.as_str().to_owned()).as_deref(), Some("JP"));
        let prof = doc.device_profiles.as_ref().unwrap();
        assert_eq!((prof.state_loaded, prof.devices_tracked, prof.lines_considered), ("none", 1, 1));
        assert_eq!(prof.cards[0].address, "192.0.2.10");
        assert_eq!((prof.cards[0].maturity, prof.cards[0].top_countries[0].key.as_str()), ("learning", "JP"));
        let dnsf = prof.dns.as_ref().unwrap();
        assert_eq!((dnsf.rows_read, dnsf.rows_used, dnsf.rows_refused.get("dns_row_invalid")), (2, 1, Some(&1)));
        assert_eq!(doc.device_deviations.as_ref().map(Vec::len), Some(0));
        assert_eq!(doc.limits.len(), 11);
        // Saved, then a rerun of the same day learns nothing twice.
        let state = state.unwrap();
        device_profile::state::save(&state_path, &state, DAY + 86_400).unwrap();
        let Built { document: again, state: after, .. } = build_with_state(&a, DAY + 86_400 + 60, &mut open_reader).unwrap();
        let prof = again.device_profiles.unwrap();
        assert_eq!((prof.state_loaded, prof.lines_already_learned), ("loaded", 1));
        assert_eq!(prof.dns.unwrap().rows_already_learned, 1);
        assert_eq!(after.unwrap(), state);
        // A database in a directory this account owns is refused under the production rule (its
        // parent first); the run goes on.
        if spud_store::fs::current_uid() != 0 {
            let strict = Args { geo_owner_self: false, device_profiles_state: None, dns_hours: None, ..a };
            let doc = build(&strict, DAY + 86_400, &mut open_reader).unwrap();
            let st = &doc.geo_summary.unwrap().geo_status;
            assert_eq!((st.country.reason, st.asn.reason), (Some("geo_parent_directory"), Some("geo_parent_directory")));
            assert!(doc.upload_destinations_top[0].geo.as_ref().is_some_and(|g| g.country_iso.is_none()));
        }
    }

    fn rejected_names(root: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".rejected"))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn the_profile_state_family_and_parent_are_checked_and_nothing_changes_before_the_document() {
        let f = files();
        std::fs::remove_file(f.root.join("c.jsonl.1")).unwrap();
        summary_file(&f.root, &one_block(DAY));
        let with_state = |state: PathBuf| Args {
            site: f.args.site.clone(),
            summary: f.args.summary.clone(),
            output: f.args.output.clone(),
            device_profiles_state: Some(state),
            ..Args::default()
        };
        // The state may not be a temporary name of the output, and no input may be one of the
        // state's set-aside or temporary names; nor may the output.
        assert_eq!(build(&with_state(f.root.join(".out.json.tmp-12-34")), DAY + 86_400, &mut open_reader).unwrap_err(), "network_summary_profile_state_names_an_input");
        let mut a = with_state(f.root.join("s.json"));
        a.gateway_events = Some(f.root.join("s.json.rejected.5"));
        assert_eq!(build(&a, DAY + 86_400, &mut open_reader).unwrap_err(), "network_summary_profile_state_names_an_input");
        let mut a = with_state(f.root.join("s.json"));
        a.alerts = Some(f.root.join(".s.json.tmp-1-2"));
        assert_eq!(build(&a, DAY + 86_400, &mut open_reader).unwrap_err(), "network_summary_profile_state_names_an_input");
        let mut a = with_state(f.root.join("s.json"));
        a.output = Some(f.root.join("s.json.rejected.7-1"));
        assert_eq!(build(&a, DAY + 86_400, &mut open_reader).unwrap_err(), "network_summary_profile_state_names_an_input");
        // A state in a directory others may read is refused before anything is read.
        let open_dir = f.root.join("shared");
        std::fs::create_dir(&open_dir).unwrap();
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(open_dir.join("s.json"), b"garbage").unwrap();
        assert_eq!(build(&with_state(open_dir.join("s.json")), DAY + 86_400, &mut open_reader).unwrap_err(), "network_summary_profile_state_parent_not_private");
        assert!(rejected_names(&open_dir).is_empty());
        // A damaged state and an input that fails: the run stops and the state is untouched.
        let state = f.root.join("s.json");
        std::fs::write(&state, b"garbage").unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut a = with_state(state.clone());
        a.gateway_events = Some(f.root.join("absent.jsonl"));
        assert_eq!(build(&a, DAY + 86_400, &mut open_reader).unwrap_err(), "network_summary_gateway_read_failed");
        assert_eq!(std::fs::read(&state).unwrap(), b"garbage");
        assert!(rejected_names(&f.root).is_empty());
        // With good inputs the refusal is reported, the file is still in place until the document
        // is written, then set aside (never overwritten) and the fresh state saved.
        let a = with_state(state.clone());
        let built = build_with_state(&a, DAY + 86_400, &mut open_reader).unwrap();
        assert!(built.state_refused);
        assert_eq!(built.document.device_profiles.as_ref().unwrap().state_loaded, "rejected");
        assert_eq!(std::fs::read(&state).unwrap(), b"garbage");
        assert!(rejected_names(&f.root).is_empty());
        persist(&a, built, DAY + 86_400).unwrap();
        assert!(f.root.join("out.json").exists());
        assert_eq!(rejected_names(&f.root), [format!("s.json.rejected.{}", DAY + 86_400)]);
        assert_eq!(std::fs::read(f.root.join(format!("s.json.rejected.{}", DAY + 86_400))).unwrap(), b"garbage");
        assert_eq!(device_profile::state::read(&state).state, "loaded");
        // A refused state with a second name is not set aside and nothing is saved over it.
        std::fs::write(&state, b"garbage 2").unwrap();
        std::fs::hard_link(&state, f.root.join("other-name")).unwrap();
        let built = build_with_state(&a, DAY + 86_400 + 1, &mut open_reader).unwrap();
        assert!(built.state_refused);
        assert_eq!(persist(&a, built, DAY + 86_400 + 1).unwrap_err(), "network_summary_profile_state_quarantine_failed");
        assert_eq!(std::fs::read(&state).unwrap(), b"garbage 2");
        assert_eq!(rejected_names(&f.root).len(), 1);
    }

    #[test]
    fn a_short_dns_rows_snapshot_marks_the_dns_facts_partial_not_the_alerts() {
        let fixture = files();
        let path = fixture.root.join("dns.jsonl");
        let original = b"{}\n{}\n";
        std::fs::write(&path, original).unwrap();
        let snapshot = pin(open_reader(&path).unwrap()).unwrap();
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(3).unwrap();
        let site = spud_site();
        let mut builder = Builder::new(&site, Options::new(Period::new(DAY, DAY + 86_400).unwrap())).unwrap();
        builder.enable_profiles(ProfileEngine::new(ProfileConfig::default(), &site, None, DAY).unwrap());
        let bytes = read_ancillary_pinned(&snapshot, 128, &mut |line| builder.dns_hour_line(line)).unwrap();
        assert_eq!(bytes, 3);
        builder.ancillary_read("dns_hours", snapshot.len, bytes);
        let report = builder.finish(DAY + 86_400).unwrap();
        assert_eq!(report.inputs.ancillary_short_reads["dns_hours"].pinned_bytes, original.len() as u64);
        let dns = report.device_profiles.unwrap().dns.unwrap();
        assert!(dns.partial);
        assert_eq!(dns.rows_read, 1);
        assert!(report.alerts.is_none(), "no alert totals are invented");
    }

    /// `spud-dns-hours` (its library run, the code the binary calls) over nine days of a
    /// synthetic query log, then this summary with `--dns-hours` day by day: the eight learning
    /// days and every ordinary device stay quiet, and on the ninth day generated names, a tunnel,
    /// a volume spike and a DNS-over-HTTPS endpoint are each seen.
    #[test]
    fn dns_hours_from_the_producer_drive_d6_and_ordinary_dns_stays_quiet() {
        d6_round_trip(false);
    }

    /// The same with rows that name no domain: the rules read counts only.
    #[test]
    fn counts_only_dns_hours_raise_the_same_deviations() {
        d6_round_trip(true);
    }

    fn d6_round_trip(counts_only: bool) {
        use spud_flow::device_profile::dns_ingest::testing::{Log, Rng};
        use spud_flow::device_profile::dns_ingest::{self as ingest, InputFormat, InputSource, ProducerConfig, RunOptions};
        let f = files();
        std::fs::remove_file(f.root.join("c.jsonl.1")).unwrap();
        let (normal, dga, tunnel, spike, doh) = ("192.0.2.10", "192.0.2.21", "192.0.2.22", "192.0.2.23", "192.0.2.24");
        let dns_dir = f.root.join("dns");
        std::fs::create_dir(&dns_dir).unwrap();
        std::fs::set_permissions(&dns_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let log_path = f.root.join("query-log.jsonl");
        let rows_path = dns_dir.join("dns-hours.jsonl");
        let state_path = f.root.join("profiles.json");
        let mut rng = Rng(2027);
        let mut runs = Vec::new();
        for day in 0..9u64 {
            let start = DAY + day * 86_400;
            let mut log = Log::default();
            for hour in 8..18 {
                let h = start + hour * 3_600;
                log.normal_hour(&mut rng, normal, h, 30);
                for d in [dga, tunnel, doh] {
                    log.normal_hour(&mut rng, d, h, 20);
                }
                match (day, hour) {
                    (8, 12) => log.dga_hour(&mut rng, dga, h, 600, 450),
                    (8, 13) => log.tunnel_hour(&mut rng, tunnel, h, 60),
                    (8, 15) => log.doh(doh, h, 5),
                    _ => {}
                }
                log.normal_hour(&mut rng, spike, h, if (day, hour) == (8, 14) { 900 } else { 30 });
            }
            std::fs::write(&log_path, log.bytes()).unwrap();
            std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let produced = ingest::run(
                &RunOptions {
                    input: InputSource::File(log_path.clone()),
                    format: InputFormat::Jsonl,
                    state: dns_dir.join("producer.state"),
                    output: rows_path.clone(),
                    cfg: ProducerConfig::new(start + 86_400 + 180),
                    keep_hours: 48,
                    max_input_bytes: 64 << 20,
                    counts_only,
                },
                &mut std::io::empty(),
                7,
            )
            .unwrap();
            assert_eq!((produced.status, produced.producer.rows_made), ("ok", 50), "day {day}");
            summary_file(&f.root, &one_block(start));
            let a = Args {
                site: f.args.site.clone(),
                summary: f.args.summary.clone(),
                output: f.args.output.clone(),
                from: Some(start),
                to: Some(start + 86_400),
                device_profiles_state: Some(state_path.clone()),
                dns_hours: Some(rows_path.clone()),
                ..Args::default()
            };
            let Built { document, state, state_refused } = build_with_state(&a, start + 86_400 + 600, &mut open_reader).unwrap();
            assert!(!state_refused);
            device_profile::state::save(&state_path, &state.unwrap(), start + 86_400 + 600).unwrap();
            runs.push((a, document));
        }
        let (learning, last) = runs.split_at(8);
        for (_, doc) in learning {
            let p = doc.device_profiles.as_ref().unwrap();
            assert!(doc.device_deviations.as_ref().unwrap().is_empty());
            assert!(p.suppressed_learning.keys().chain(p.information_only.keys()).all(|k| !k.starts_with("dns_")), "{p:?}");
            assert_eq!(p.dns.as_ref().map(|d| (d.rows_used, d.rows_refused.len())), Some((50, 0)));
        }
        let (a, doc) = &last[0];
        let p = doc.device_profiles.as_ref().unwrap();
        let devs = doc.device_deviations.as_ref().unwrap();
        let reasons = |who: &str| devs.iter().filter(|d| d.device == who).flat_map(|d| d.reasons.iter().copied()).collect::<Vec<_>>();
        assert_eq!(reasons(dga), ["dns_nxdomain_dga", "dns_volume_spike"], "{devs:?}");
        assert_eq!(reasons(tunnel), ["dns_tunnel_entropy"]);
        assert_eq!(devs.len(), 2, "only the two attacks are raised: {devs:?}");
        assert!(devs.iter().all(|d| d.evidence.iter().all(|e| !e.observed.contains(".t.tunnel.example"))));
        let named = devs.iter().any(|d| d.evidence.iter().any(|e| e.observed.contains("first seen:")));
        assert_eq!(named, !counts_only, "evidence names domains only when the rows carry them");
        assert_eq!(p.information_only.get("dns_volume_spike"), Some(&1));
        assert_eq!(p.information_only.get("dns_doh_bypass"), Some(&1));
        assert_eq!(p.information_only.keys().filter(|k| k.starts_with("dns_")).count(), 2);
        assert!(p.suppressed_learning.keys().all(|k| !k.starts_with("dns_")));
        // The previous day's rows are still in the file (48 hours kept) and fall outside the period.
        let dnsf = p.dns.as_ref().unwrap();
        assert_eq!((dnsf.rows_used, dnsf.rows_outside_period, dnsf.partial), (50, 50, false));
        let card = p.cards.iter().find(|c| c.address == normal).unwrap();
        assert_eq!(card.dns.as_ref().map(|d| d.maturity), Some("established"));
        // The ninth day again: everything already learned, nothing raised twice.
        let again = build(a, DAY + 9 * 86_400 + 900, &mut open_reader).unwrap();
        assert!(again.device_deviations.unwrap().is_empty());
        assert_eq!(again.device_profiles.unwrap().dns.unwrap().rows_already_learned, 50);
    }
}
