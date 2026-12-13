//! Offline inventory collector. No filesystem access, commands, privileges, timers,
//! listeners or runtime registration. All inputs must be approved metadata exports.
//! Synthetic exports do not prove dpkg/RPM, /proc, sock_diag or live coverage.
//!
//! Package TSV: name<TAB>version<TAB>arch<TAB>source-or--<TAB>source-version-or--.
//! Listener TSV: tcp-or-udp<TAB>port<TAB>bind-scope<TAB>package-or--.
//! These are our fixture/export contracts, NOT qualified native tool formats.
//! A turn handles at most 128 lines / 64 KiB; only hashes and keys are retained.
//! Caller must durably accept each fragment, preserve order, and never apply a
//! partial census. A dropped session does not advance the last successful base.
use sha2::{Digest, Sha256};
use spud_wire::{
    error::WireError,
    inventory::{
        Change, Context, InventoryEvent, Listener, MAX_INPUT_BYTES, MAX_LISTENERS, MAX_ROW_BYTES, MAX_ROWS, Package,
        Row, SCHEMA,
    },
};
use std::{
    collections::BTreeMap,
    io::BufRead,
    ops::Bound::{Excluded, Unbounded},
};

pub const TURN_ROWS: usize = 128;
pub const TURN_BYTES: usize = 64 * 1024;
pub const LISTENER_INTERVAL_MS: u64 = 300_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Profile {
    #[default]
    Disabled,
    /// Explicit offline enable only. No native adapter has been qualified.
    InjectedReplay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    CompleteExport,
    Unsupported,
    Absent,
    Failed,
    Incomplete,
}

#[derive(Default)]
struct Baseline {
    scope: Option<String>,
    digest: Option<String>,
    hashes: BTreeMap<String, [u8; 32]>,
}

#[derive(Default)]
pub struct Collector {
    pub profile: Profile,
    packages: Baseline,
    listeners: Baseline,
    last_listener_ms: Option<u64>,
}

impl Collector {
    /// Start an injected census. Caller schedules package work on database generation
    /// changes; scanning identical input produces an empty delta. New enrollment
    /// requires a fresh Collector (a full baseline); restart also sends full.
    /// Profile changes may request a listener snapshot inside the 5 minute limit.
    pub fn begin<R: BufRead>(
        &mut self,
        context: Context,
        input: R,
        availability: Availability,
        now_ms: u64,
        profile_changed: bool,
    ) -> Result<Census<'_, R>, WireError> {
        let listeners = context.ecosystem == "listeners";
        self.admit(&context, now_ms, profile_changed)?;
        let baseline = if listeners { &mut self.listeners } else { &mut self.packages };
        Census::new(BaseRef::Borrowed(baseline), context, input, availability, now_ms)
    }
    /// Like [`Collector::begin`], but the census owns its baseline so it can be
    /// held across scheduler turns. Return it with [`Collector::reclaim`]; a
    /// census dropped without reclaim forgets the baseline, so the next census
    /// is a full one (never a delta against a base the receiver lacks).
    pub fn begin_owned<R: BufRead>(
        &mut self,
        context: Context,
        input: R,
        availability: Availability,
        now_ms: u64,
        profile_changed: bool,
    ) -> Result<Census<'static, R>, WireError> {
        let listeners = context.ecosystem == "listeners";
        self.admit(&context, now_ms, profile_changed)?;
        let baseline = std::mem::take(if listeners { &mut self.listeners } else { &mut self.packages });
        Census::new(BaseRef::Owned(baseline), context, input, availability, now_ms)
    }
    /// Return an owned census's baseline (advanced only by a delivered Complete).
    pub fn reclaim<R>(&mut self, census: Census<'static, R>) {
        let listeners = census.context.ecosystem == "listeners";
        if let BaseRef::Owned(b) = census.baseline {
            *(if listeners { &mut self.listeners } else { &mut self.packages }) = b;
        }
    }
    fn admit(&mut self, context: &Context, now_ms: u64, profile_changed: bool) -> Result<(), WireError> {
        if self.profile == Profile::Disabled {
            return Err(WireError::Rejected("inventory_disabled"));
        }
        let listeners = context.ecosystem == "listeners";
        let probe = InventoryEvent {
            schema: SCHEMA.into(),
            context: context.clone(),
            sequence: 0,
            source_kind: "injected_unqualified".into(),
            change: Change::Begin { base_digest: None },
        };
        probe.validate()?;
        if listeners {
            if !profile_changed
                && self.last_listener_ms.is_some_and(|t| now_ms.saturating_sub(t) < LISTENER_INTERVAL_MS)
            {
                return Err(WireError::Rejected("inventory_not_due"));
            }
            self.last_listener_ms = Some(now_ms);
        }
        Ok(())
    }
}

enum BaseRef<'a> {
    Borrowed(&'a mut Baseline),
    Owned(Baseline),
}
impl BaseRef<'_> {
    fn base(&self) -> &Baseline {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(b) => b,
        }
    }
    fn get(&mut self) -> &mut Baseline {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(b) => b,
        }
    }
}

impl<'a, R> Census<'a, R> {
    fn new(
        baseline: BaseRef<'a>,
        context: Context,
        input: R,
        availability: Availability,
        now_ms: u64,
    ) -> Result<Self, WireError> {
        // Epoch/identity/metadata changes cannot reuse a stale baseline.
        // Census ID deliberately excluded; it identifies this generation.
        let mut scope_context = context.clone();
        scope_context.census_id.clear();
        let scope = hex::encode(Sha256::digest(spud_proto::canonical::to_vec_serialize(&scope_context)?));
        let use_base = baseline.base().scope.as_ref() == Some(&scope);
        let reason = if context.ecosystem == "unknown" {
            Some("unsupported")
        } else {
            match availability {
                Availability::CompleteExport => None,
                Availability::Unsupported => Some("unsupported"),
                Availability::Absent => Some("absent"),
                Availability::Failed => Some("source_failed"),
                Availability::Incomplete => Some("incomplete"),
            }
        };
        Ok(Census {
            baseline,
            scope,
            use_base,
            context,
            input,
            reason,
            sequence: 0,
            hashes: BTreeMap::new(),
            bytes: 0,
            eof: false,
            finished: false,
            removal_cursor: None,
            digest_cursor: None,
            digest_state: Sha256::new(),
            observed_ms: i64::try_from(now_ms).map_err(|_| WireError::Rejected("inventory_time"))?,
        })
    }
}

pub struct Census<'a, R> {
    baseline: BaseRef<'a>,
    scope: String,
    use_base: bool,
    context: Context,
    input: R,
    reason: Option<&'static str>,
    sequence: u32,
    hashes: BTreeMap<String, [u8; 32]>,
    bytes: usize,
    eof: bool,
    finished: bool,
    removal_cursor: Option<String>,
    observed_ms: i64,
    digest_cursor: Option<String>,
    digest_state: Sha256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    Complete,
    Unknown,
}

impl<R: BufRead> Census<'_, R> {
    fn emit(
        &mut self,
        change: Change,
        sink: &mut impl FnMut(InventoryEvent, i64) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        let e = InventoryEvent {
            schema: SCHEMA.into(),
            context: self.context.clone(),
            sequence: self.sequence,
            source_kind: "injected_unqualified".into(),
            change,
        };
        e.validate()?;
        // A failed sink terminates this session: retry from a fresh census, never
        // skip a consumed row or replace a baseline after partial delivery.
        if let Err(e) = sink(e, self.observed_ms) {
            self.finished = true;
            return Err(e);
        }
        self.sequence += 1;
        Ok(())
    }
    /// Caller supplies a durable, backpressured sink. Each invocation is bounded;
    /// do not accumulate all emitted records into a giant in-memory batch.
    pub fn poll(
        &mut self,
        mut sink: impl FnMut(InventoryEvent, i64) -> Result<(), WireError>,
    ) -> Result<Progress, WireError> {
        if self.finished {
            return Err(WireError::Rejected("inventory_closed"));
        }
        if self.sequence == 0 {
            self.emit(
                Change::Begin { base_digest: if self.use_base { self.baseline.base().digest.clone() } else { None } },
                &mut sink,
            )?;
        }
        let start_bytes = self.bytes;
        for _ in 0..TURN_ROWS {
            if self.reason.is_some() || self.eof || self.bytes - start_bytes >= TURN_BYTES - MAX_ROW_BYTES {
                break;
            }
            match line(&mut self.input, &mut self.bytes) {
                Err(reason) => {
                    self.reason = Some(reason);
                    break;
                }
                Ok(None) => {
                    self.eof = true;
                    break;
                }
                Ok(Some(text)) => {
                    let cap = if self.context.ecosystem == "listeners" { MAX_LISTENERS } else { MAX_ROWS };
                    if self.hashes.len() == cap {
                        self.reason = Some("row_cap");
                        break;
                    }
                    let row = match parse(&text, &self.context.ecosystem) {
                        Ok(row) => row,
                        Err(_) => {
                            self.reason = Some("malformed");
                            break;
                        }
                    };
                    let key = row.key();
                    let hash: [u8; 32] = Sha256::digest(spud_proto::canonical::to_vec_serialize(&row)?).into();
                    if self.hashes.insert(key.clone(), hash).is_some() {
                        self.reason = Some("duplicate");
                        break;
                    }
                    if !self.use_base || self.baseline.base().hashes.get(&key) != Some(&hash) {
                        self.emit(Change::Upsert { row }, &mut sink)?;
                    }
                }
            }
        }
        if let Some(reason) = self.reason {
            self.emit(
                Change::Unknown {
                    reason: reason.into(),
                    rows: self.hashes.len() as u32,
                    input_bytes: self.bytes as u32,
                },
                &mut sink,
            )?;
            self.finished = true;
            return Ok(Progress::Unknown);
        }
        if !self.eof {
            return Ok(Progress::More);
        }
        // Removal traversal is bounded too, even for an unchanged full census.
        if self.use_base {
            for _ in 0..TURN_ROWS {
                let next = if let Some(k) = &self.removal_cursor {
                    self.baseline.base().hashes.range((Excluded(k.clone()), Unbounded)).next()
                } else {
                    self.baseline.base().hashes.first_key_value()
                };
                let Some((key, _)) = next else {
                    return self.complete(&mut sink);
                };
                let key = key.clone();
                self.removal_cursor = Some(key.clone());
                if !self.hashes.contains_key(&key) {
                    self.emit(Change::Remove { key }, &mut sink)?;
                }
            }
            Ok(Progress::More)
        } else {
            self.complete(&mut sink)
        }
    }
    fn complete(
        &mut self,
        sink: &mut impl FnMut(InventoryEvent, i64) -> Result<(), WireError>,
    ) -> Result<Progress, WireError> {
        // Final digest work yields after a bounded number of keys.
        for _ in 0..TURN_ROWS {
            let next = if let Some(k) = &self.digest_cursor {
                self.hashes.range((Excluded(k.clone()), Unbounded)).next()
            } else {
                self.hashes.first_key_value()
            };
            let Some((key, hash)) = next else {
                return self.commit(sink);
            };
            self.digest_state.update((key.len() as u32).to_be_bytes());
            self.digest_state.update(key);
            self.digest_state.update(hash);
            self.digest_cursor = Some(key.clone());
        }
        Ok(Progress::More)
    }
    fn commit(
        &mut self,
        sink: &mut impl FnMut(InventoryEvent, i64) -> Result<(), WireError>,
    ) -> Result<Progress, WireError> {
        let digest = hex::encode(self.digest_state.clone().finalize());
        self.emit(
            Change::Complete { digest: digest.clone(), rows: self.hashes.len() as u32, input_bytes: self.bytes as u32 },
            sink,
        )?;
        let hashes = std::mem::take(&mut self.hashes);
        let baseline = self.baseline.get();
        baseline.scope = Some(self.scope.clone());
        baseline.digest = Some(digest);
        baseline.hashes = hashes;
        self.finished = true;
        Ok(Progress::Complete)
    }
}

/// Bounded line reader: cap before copying; never calls unbounded read_line.
fn line<R: BufRead>(r: &mut R, bytes: &mut usize) -> Result<Option<String>, &'static str> {
    let mut out = Vec::with_capacity(MAX_ROW_BYTES);
    loop {
        let buf = r.fill_buf().map_err(|_| "source_failed")?;
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Err("incomplete"); // final newline is required by export contract
        }
        let take = buf.iter().position(|b| *b == b'\n').map_or(buf.len(), |n| n + 1);
        if bytes.saturating_add(take) > MAX_INPUT_BYTES {
            return Err("input_cap");
        }
        if out.len().saturating_add(take) > MAX_ROW_BYTES {
            return Err("malformed");
        }
        let part = buf.get(..take).ok_or("malformed")?;
        let end = part.last() == Some(&b'\n');
        out.extend_from_slice(part);
        r.consume(take);
        *bytes += take;
        if end {
            out.pop();
            return String::from_utf8(out).map(Some).map_err(|_| "malformed");
        }
    }
}

fn parse(line: &str, ecosystem: &str) -> Result<Row, WireError> {
    let mut fields = line.split('\t');
    let mut field = || fields.next().ok_or(WireError::Rejected("inventory_fields"));
    let row = if ecosystem == "listeners" {
        Row::Listener(Listener {
            proto: field()?.into(),
            port: field()?.parse().map_err(|_| WireError::Rejected("inventory_port"))?,
            bind: field()?.into(),
            package: optional(field()?),
        })
    } else {
        Row::Package(Package {
            name: field()?.into(),
            version: field()?.into(),
            arch: field()?.into(),
            source: optional(field()?),
            source_version: optional(field()?),
        })
    };
    if fields.next().is_some() {
        return Err(WireError::Rejected("inventory_fields"));
    }
    row.validate()?;
    Ok(row)
}
fn optional(s: &str) -> Option<String> {
    if s == "-" { None } else { Some(s.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    fn context(eco: &str) -> Context {
        Context {
            device_id: spud_wire::ids::DeviceId::from_bytes([1; 32]),
            boot_id: "boot1".into(),
            stream: "inventory".into(),
            policy_digest: "0".repeat(64),
            build_digest: "1".repeat(64),
            census_id: "c1".into(),
            release: "debian-12".into(),
            arch: "amd64".into(),
            ecosystem: eco.into(),
            namespace: "unknown".into(),
        }
    }
    fn run(c: &mut Collector, text: &str, eco: &str, availability: Availability) -> Vec<InventoryEvent> {
        let mut session = c.begin(context(eco), Cursor::new(text), availability, 1000, true).unwrap();
        let mut events = Vec::new();
        loop {
            let mut count = 0;
            let p = session
                .poll(|e, ms| {
                    count += 1;
                    let record = e.to_record(ms, ms).unwrap();
                    assert!(record.canonical_bytes(16 * 1024).unwrap().len() <= 16 * 1024);
                    assert_eq!(InventoryEvent::from_record(&record).unwrap(), e);
                    events.push(e);
                    Ok(())
                })
                .unwrap();
            assert!(count <= TURN_ROWS + 2);
            if p != Progress::More {
                break;
            }
        }
        events
    }
    fn collector() -> Collector {
        Collector { profile: Profile::InjectedReplay, ..Collector::default() }
    }
    #[test]
    fn disabled_and_census_delta_deletion_and_ecosystem_reset() {
        assert!(
            Collector::default()
                .begin(context("deb"), Cursor::new(""), Availability::CompleteExport, 0, false)
                .is_err()
        );
        let mut c = collector();
        let text = "foo\t1:2.3-1ubuntu0.1\tamd64\tsrc\t1:2.3-1\nbar\t2~bpo1\tamd64\t-\t-\n";
        // '~' is a valid distro version character (backport/pre-release).
        let full = run(&mut c, text, "deb", Availability::CompleteExport);
        assert!(matches!(full[0].change, Change::Begin { base_digest: None }));
        assert_eq!(full.iter().filter(|e| matches!(e.change, Change::Upsert { .. })).count(), 2);
        assert_eq!(run(&mut c, text, "deb", Availability::CompleteExport).len(), 2);
        let changed = run(&mut c, "foo\t1:2.4-1\tamd64\t-\t-\n", "deb", Availability::CompleteExport);
        assert!(changed.iter().any(|e| matches!(&e.change, Change::Remove { key } if key == "pkg:bar:amd64")));
        assert!(matches!(
            run(&mut c, "", "rpm", Availability::CompleteExport)[0].change,
            Change::Begin { base_digest: None }
        ));
    }
    #[test]
    fn unknown_never_erases_successful_baseline() {
        let mut c = collector();
        let text = "foo\t1\tamd64\t-\t-\n";
        run(&mut c, text, "deb", Availability::CompleteExport);
        for availability in
            [Availability::Unsupported, Availability::Absent, Availability::Failed, Availability::Incomplete]
        {
            assert!(matches!(run(&mut c, "", "deb", availability).last().unwrap().change, Change::Unknown { .. }));
        }
        let unsupported = run(&mut c, "", "unknown", Availability::CompleteExport);
        assert!(matches!(&unsupported.last().unwrap().change, Change::Unknown { reason, .. } if reason == "unsupported"));
        for bad in ["foo\t1\tamd64\t-\t-", "secret=value\n", &"x".repeat(1024), &(text.to_owned() + text)] {
            assert!(matches!(
                run(&mut c, bad, "deb", Availability::CompleteExport).last().unwrap().change,
                Change::Unknown { .. }
            ));
        }
        assert_eq!(run(&mut c, text, "deb", Availability::CompleteExport).len(), 2);
    }
    #[test]
    fn sink_failure_does_not_advance_base() {
        let mut c = collector();
        let mut session = c
            .begin(context("deb"), Cursor::new("foo\t1\tamd64\t-\t-\n"), Availability::CompleteExport, 0, false)
            .unwrap();
        assert!(session.poll(|_, _| Err(WireError::Store("full"))).is_err());
        assert!(session.poll(|_, _| Ok(())).is_err());
        drop(session);
        assert!(c.packages.digest.is_none());
    }
    #[test]
    fn listener_namespace_rate_limit_and_denial() {
        let mut c = collector();
        let events =
            run(&mut c, "tcp\t443\twildcard\t-\nudp\t53\tloopback\tdns\n", "listeners", Availability::CompleteExport);
        assert_eq!(events.iter().filter(|e| matches!(e.change, Change::Upsert { .. })).count(), 2);
        assert!(c.begin(context("listeners"), Cursor::new(""), Availability::CompleteExport, 1001, false).is_err());
        assert!(matches!(
            run(&mut c, "", "listeners", Availability::Incomplete).last().unwrap().change,
            Change::Unknown { .. }
        ));
        let many = (1..=MAX_LISTENERS + 1).map(|i| format!("tcp\t{i}\twildcard\t-\n")).collect::<String>();
        assert!(
            matches!(run(&mut c, &many, "listeners", Availability::CompleteExport).last().unwrap().change, Change::Unknown { ref reason, .. } if reason == "row_cap")
        );
    }
    #[test]
    fn bounded_turns_row_cap_and_byte_cap() {
        let mut c = collector();
        let text = (0..=MAX_ROWS).map(|i| format!("p{i}\t1\tamd64\t-\t-\n")).collect::<String>();
        let mut session = c.begin(context("deb"), Cursor::new(text), Availability::CompleteExport, 0, false).unwrap();
        let mut last = None;
        loop {
            let mut count = 0;
            let p = session
                .poll(|e, _| {
                    count += 1;
                    last = Some(e.change);
                    Ok(())
                })
                .unwrap();
            assert!(count <= TURN_ROWS + 2);
            if p != Progress::More {
                assert_eq!(p, Progress::Unknown);
                break;
            }
        }
        assert!(matches!(last, Some(Change::Unknown { reason, .. }) if reason == "row_cap"));
        let mut bytes = MAX_INPUT_BYTES;
        assert_eq!(line(&mut Cursor::new("x\n"), &mut bytes), Err("input_cap"));
    }
}

#[cfg(test)]
mod owned_tests {
    use super::*;
    use std::io::Cursor;
    fn context(census: &str) -> Context {
        Context {
            device_id: spud_wire::ids::DeviceId::from_bytes([1; 32]),
            boot_id: "boot1".into(),
            stream: "inventory".into(),
            policy_digest: "0".repeat(64),
            build_digest: "1".repeat(64),
            census_id: census.into(),
            release: "unknown".into(),
            arch: "amd64".into(),
            ecosystem: "deb".into(),
            namespace: "unknown".into(),
        }
    }
    fn drain(c: &mut Census<'static, Cursor<&'static str>>) -> Vec<InventoryEvent> {
        let mut out = Vec::new();
        while c
            .poll(|e, _| {
                out.push(e);
                Ok(())
            })
            .unwrap()
            == Progress::More
        {}
        out
    }
    #[test]
    fn owned_census_returns_baseline_only_when_reclaimed() {
        let mut c = Collector { profile: Profile::InjectedReplay, ..Collector::default() };
        let text = "foo\t1\tamd64\t-\t-\n";
        let mut s = c.begin_owned(context("c1"), Cursor::new(text), Availability::CompleteExport, 0, true).unwrap();
        assert_eq!(drain(&mut s).len(), 3);
        c.reclaim(s);
        // Same input against the reclaimed base: Begin(base) + Complete only.
        let mut s = c.begin_owned(context("c2"), Cursor::new(text), Availability::CompleteExport, 0, false).unwrap();
        let events = drain(&mut s);
        assert!(matches!(&events[0].change, Change::Begin { base_digest: Some(_) }));
        assert_eq!(events.len(), 2);
        // An abandoned (dropped) owned census forgets the base: next is full.
        drop(s);
        let mut s = c.begin_owned(context("c3"), Cursor::new(text), Availability::CompleteExport, 0, false).unwrap();
        assert!(matches!(&drain(&mut s)[0].change, Change::Begin { base_digest: None }));
    }
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    #[test]
    fn read_error_is_unknown_without_a_host_read() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        }
        impl BufRead for Broken {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
            fn consume(&mut self, _: usize) {}
        }
        let mut bytes = 0;
        assert_eq!(line(&mut Broken, &mut bytes), Err("source_failed"));
        assert_eq!(bytes, 0);
    }
}
