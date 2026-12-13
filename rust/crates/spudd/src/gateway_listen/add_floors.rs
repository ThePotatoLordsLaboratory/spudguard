//! Offline operator transaction across the gateway's registry and SQLite store.
use super::{
    AUDIT_NAME, Config, LOCK_NAME, MARKER, MARKER_NAME, PRIVATE_NAME, REGISTRY_NAME, RegistryFile, RegistryHome,
    STORE_NAME, StoredDevice, allowed_child, atomic_leftover, check_shared_dir, operator_ids, parse_level,
    read_registry, registry_sha, scan_children, unix_now,
};
use crate::{Error, Result};

pub(super) mod audit;
pub(super) mod store;
use serde::{Deserialize, Serialize};
use spud_proto::Sha256Hex;
use spud_store::StoreError;
use spud_store::fs::{
    LeasedFile, ModeRule, check_private_dir, check_private_file, current_uid, inode_of, open_regular_reader_at,
    read_private_file_bounded, sync_dir, write_private_file_atomic,
};
use spud_wire::ids::DeviceId;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Read, Write},
    os::fd::{AsFd, AsRawFd},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(super) const INTENT: &str = "gateway-floors.intent";
pub(super) const FENCE_STAGE: &str = ".gateway-floors.intent.stage";
const MAX_DOCUMENT: usize = 1024 * 1024;
// Bound the companion history and its atomic replacement.
const MAX_AUDIT: u64 = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    devices: Vec<Addition>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Addition {
    device: String,
    expected_sha256: Option<String>,
    sources: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Intent {
    request_sha256: String,
    before: Vec<StoredDevice>,
    pub(super) audit_dir: audit::Identity,
    audit_offset: usize,
    audit_before_sha256: String,
    pub(super) audit: String,
}

#[derive(Serialize, Deserialize)]
struct Audit<'a> {
    time: i64,
    action: &'a str,
    device: &'a str,
    uid: u32,
    login_uid: Option<u64>,
    sudo_uid: Option<u64>,
    fingerprint: &'a str,
    old_sha256: &'a str,
    new_sha256: &'a str,
    request_sha256: &'a str,
    outcome: &'a str,
}

struct Change {
    before: StoredDevice,
    after: StoredDevice,
    old_sha256: String,
    new_sha256: String,
}

pub(super) fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::new("floor_encoding"))
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], code: &'static str) -> Result<T> {
    let limits = spud_proto::strict::Limits {
        max_bytes: MAX_DOCUMENT,
        max_depth: 8,
        max_string_bytes: MAX_DOCUMENT,
        max_container_items: 64,
        max_total_values: 4096,
        allow_floats: false,
    };
    spud_proto::from_slice(bytes, &limits).map_err(|_| Error::new(code))
}

fn validate_request(request: &Request, apply: bool) -> Result<()> {
    if request.devices.is_empty() || request.devices.len() > 64 {
        return Err(Error::new("floor_request"));
    }
    let mut seen = BTreeSet::new();
    for entry in &request.devices {
        DeviceId::parse(&entry.device).map_err(|_| Error::new("floor_request_device"))?;
        if !seen.insert(&entry.device) || entry.sources.is_empty() {
            return Err(Error::new("floor_request"));
        }
        match &entry.expected_sha256 {
            Some(sha) if Sha256Hex::parse(sha).is_ok() => (),
            None if !apply => (),
            _ => return Err(Error::new("floor_expected_sha256")),
        }
        for (name, level) in &entry.sources {
            if !crate::gateway::known_source(name) {
                return Err(Error::new("floor_unknown_source"));
            }
            parse_level(level)?;
        }
    }
    Ok(())
}

impl Change {
    fn new(before: &StoredDevice, entry: &Addition) -> Result<Self> {
        if before.status != "active" {
            return Err(Error::new("floor_device_inactive"));
        }
        let mut after = before.clone();
        for (name, level) in &entry.sources {
            if let Some(old) = after.sources.get(name)
                && old != level
            {
                return Err(Error::new("floor_level_conflict"));
            }
            after.sources.insert(name.clone(), level.clone());
        }
        let old_sha256 = registry_sha(&json(before)?);
        let new_sha256 = registry_sha(&json(&after)?);
        Ok(Self { before: before.clone(), after, old_sha256, new_sha256 })
    }

    fn changed(&self) -> bool {
        self.old_sha256 != self.new_sha256
    }
}

fn read_optional(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    match read_private_file_bounded(path, max, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(StoreError::Missing) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn audit_lines(changes: &[Change], request_sha256: &str) -> Result<String> {
    let (login_uid, sudo_uid) = operator_ids();
    let time = unix_now()?;
    let mut lines = String::new();
    // Include approved no-ops in a mixed application for the exact-replay check.
    for change in changes {
        let line = Audit {
            time,
            action: "add_floors",
            device: &change.before.device,
            uid: current_uid(),
            login_uid,
            sudo_uid,
            fingerprint: &change.before.fingerprint,
            old_sha256: &change.old_sha256,
            new_sha256: &change.new_sha256,
            request_sha256,
            outcome: if change.changed() { "applied" } else { "already_applied" },
        };
        lines.push_str(&serde_json::to_string(&line).map_err(|_| Error::new("floor_encoding"))?);
        lines.push('\n');
    }
    Ok(lines)
}

fn validate_stale(request: &Request, changes: &[Change], request_sha: &str, trail: &[u8]) -> Result<()> {
    let receipts: BTreeMap<_, _> = trail
        .split_inclusive(|&b| b == b'\n')
        .filter(|line| line.ends_with(b"\n"))
        .filter_map(|line| serde_json::from_slice::<Audit<'_>>(line).ok())
        .filter(|line| line.action == "add_floors" && line.request_sha256 == request_sha && line.outcome == "applied")
        .map(|line| (line.device, line))
        .collect();
    let any_changed = changes.iter().any(Change::changed);
    for (entry, change) in request.devices.iter().zip(changes) {
        if entry.expected_sha256.as_deref() == Some(&change.old_sha256) {
            continue;
        }
        let replay = receipts.get(entry.device.as_str()).is_some_and(|line| {
            entry.expected_sha256.as_deref() == Some(line.old_sha256)
                && line.new_sha256 == change.new_sha256
                && line.fingerprint == change.before.fingerprint
        });
        if any_changed || !replay {
            return Err(Error::new("floor_stale_preview"));
        }
    }
    Ok(())
}

fn changes_for(file: &RegistryFile, request: &Request, intent: Option<&Intent>) -> Result<(RegistryFile, Vec<Change>)> {
    if intent.is_some_and(|i| i.before.len() != request.devices.len()) {
        return Err(Error::new("floor_intent_invalid"));
    }
    let mut next = file.clone();
    let mut changes = Vec::new();
    for (index, entry) in request.devices.iter().enumerate() {
        let current =
            next.devices.iter_mut().find(|row| row.device == entry.device).ok_or(Error::new("floor_device_unknown"))?;
        let before = intent.and_then(|i| i.before.get(index)).unwrap_or(current);
        let change = Change::new(before, entry)?;
        if intent.is_some() {
            if entry.expected_sha256.as_deref() != Some(&change.old_sha256) {
                return Err(Error::new("floor_intent_invalid"));
            }
            if *current != change.before && *current != change.after {
                return Err(Error::new("floor_registry_conflict"));
            }
        }
        *current = change.after.clone();
        changes.push(change);
    }
    next.check()?;
    Ok((next, changes))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    FenceStaged,
    Intent,
    Store,
    Registry,
    AuditBefore,
    AuditStaged,
    AuditPublished,
}

/// Preview by default. A confirmed invocation can also resume its durable intent.
pub fn gateway_add_floors(config: &Path, request: &Path, request_sha256: Option<&str>) -> Result<()> {
    let (settings, settings_file) = read_trusted_input(config, 65_536)?;
    let cfg = Config::parse(std::str::from_utf8(&settings).map_err(|_| Error::new("gateway_config"))?)?;
    let addr = cfg.listen_addr()?;
    if addr.port() == 0 {
        return Err(Error::new("floor_fixed_port_required"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build()?;
    // Same socket options as the serving path, including SO_REUSEADDR for
    // stopped connections in TIME_WAIT. No accept task is installed here.
    let _listener = runtime.block_on(tokio::net::TcpListener::bind(addr)).map_err(|_| Error::new("gateway_running"))?;
    migrate(&cfg, Some(settings_file), request, request_sha256, |_| Ok(()))
}

// Keep the actual read descriptor through the cleanup preflight. Use the
// trusted-config ownership and mode rules with the store's leased reader.
fn read_trusted_input(path: &Path, max: u64) -> Result<(Vec<u8>, LeasedFile)> {
    let me = current_uid();
    let trusted_owner = |uid| uid == 0 || uid == me;
    let lstat = |path: &Path| {
        path.symlink_metadata().map_err(|error| match error.kind() {
            ErrorKind::NotFound => StoreError::Missing,
            _ => error.into(),
        })
    };
    let parent = path.parent().ok_or(StoreError::InvalidPath)?;
    let meta = lstat(parent)?;
    if meta.is_symlink() {
        return Err(StoreError::Symlink.into());
    }
    if !meta.is_dir() || !trusted_owner(meta.uid()) || meta.mode() & 0o022 != 0 {
        return Err(StoreError::ParentDirectory.into());
    }
    let dir = audit::pin_dir(parent).map_err(StoreError::from)?;
    if inode_of(&dir.metadata().map_err(StoreError::from)?) != inode_of(&meta) {
        return Err(StoreError::PathChanged.into());
    }
    if lstat(path)?.is_symlink() {
        return Err(StoreError::Symlink.into());
    }
    let name = path.file_name().ok_or(StoreError::InvalidPath)?;
    let file = open_regular_reader_at(dir.as_fd(), name)?;
    let meta = file.metadata().map_err(StoreError::from)?;
    if !trusted_owner(meta.uid()) {
        return Err(StoreError::WrongOwner.into());
    }
    if meta.mode() & 0o7022 != 0 {
        return Err(StoreError::BadMode.into());
    }
    if meta.nlink() != 1 {
        return Err(StoreError::HardLinked.into());
    }
    if meta.len() > max {
        return Err(StoreError::TooLarge.into());
    }
    let mut bytes = Vec::new();
    (&file).take(max + 1).read_to_end(&mut bytes).map_err(StoreError::from)?;
    if bytes.len() as u64 > max {
        return Err(StoreError::TooLarge.into());
    }
    Ok((bytes, file))
}

pub(super) fn migrate(
    cfg: &Config,
    settings_file: Option<LeasedFile>,
    request_path: &Path,
    expected_sha: Option<&str>,
    step: impl Fn(Step) -> Result<()>,
) -> Result<()> {
    let apply = expected_sha.is_some();
    let (bytes, request_file) = read_trusted_input(request_path, MAX_DOCUMENT as u64)?;
    let request_sha = registry_sha(&bytes);
    if expected_sha.is_some_and(|sha| sha != request_sha) {
        return Err(Error::new("request_sha256_mismatch"));
    }
    let request: Request = decode(&bytes, "floor_request")?;
    validate_request(&request, apply)?;
    let home = RegistryHome::of(cfg);
    let companion = audit::companion_path(&home.dir)?;
    let audit_dir = audit::directory(&companion)?;
    audit_dir.check_unoccupied(cfg, &home)?;
    let owner = store::StateOwner::of(&cfg.state_dir)?;
    if home.shared {
        check_shared_dir(&home.dir)?;
        scan_children(&home.dir, |name| {
            name == REGISTRY_NAME || name == PRIVATE_NAME || atomic_leftover(name, &[REGISTRY_NAME])
        })?;
        check_private_dir(&home.private_dir())?;
    }
    // Enrollment has already created this file. Avoid creating anything during preview
    // or when a request is refused, and use the existing exclusive operator lock.
    check_private_file(&home.private_dir().join(LOCK_NAME), ModeRule::ExactlyOwnerRw)?;
    let _registry_lock = home.lock()?;
    audit_dir.check_identity()?;
    let private = home.private_dir();
    let state = owner.state_path();
    let fence = state.join(INTENT);
    let fence_stage = state.join(FENCE_STAGE);
    let intent_dir = if home.shared { private.as_path() } else { state };
    let intent_path = intent_dir.join(INTENT);
    scan_children(state, |name| {
        allowed_child(name) || name == INTENT || name == FENCE_STAGE || (!home.shared && intent_temp(name))
    })?;
    if home.shared {
        scan_children(&private, |name| name == AUDIT_NAME || name == LOCK_NAME || name == INTENT || intent_temp(name))?;
    }
    let temps = matching_temps(intent_dir, INTENT)?;
    let mut inputs = BTreeSet::from([inode_of(&request_file.metadata()?)]);
    if let Some(file) = &settings_file {
        inputs.insert(inode_of(&file.metadata()?));
    }
    let Config { ca_file, certificate_file, private_key_file, consumer, .. } = cfg;
    let ack_file = consumer.as_ref().map(|consumer| &consumer.ack_file);
    for path in [ca_file, certificate_file, private_key_file].into_iter().chain(ack_file) {
        if let Some(meta) = optional_metadata(fs::metadata(path))? {
            inputs.insert(inode_of(&meta));
        }
    }
    let guard = |path: &Path| -> Result<()> {
        if optional_metadata(fs::symlink_metadata(path))?.is_some_and(|meta| inputs.contains(&inode_of(&meta))) {
            return Err(Error::new("floor_cleanup_is_input"));
        }
        Ok(())
    };
    for path in temps.iter().chain([&fence_stage, &intent_path, &fence, &home.dir.join(REGISTRY_NAME)]) {
        guard(path)?;
    }
    for path in matching_temps(&home.dir, REGISTRY_NAME)? {
        guard(&path)?;
    }
    guard(&companion.join(AUDIT_NAME))?;
    guard(&companion.join(".audit.log.stage"))?;
    audit_dir.check_identity()?;
    audit_dir.check_entries()?;
    let store_path = state.join(STORE_NAME);
    if optional_metadata(store_path.symlink_metadata())?.is_some_and(|meta| meta.is_dir()) {
        let store_dir = audit::pin_dir(&store_path)?;
        let store_path = PathBuf::from(format!("/proc/self/fd/{}", store_dir.as_raw_fd()));
        guard(&store_path.join("gateway-queue.sqlite"))?;
        guard(&store_path.join("gateway-queue.sqlite-journal"))?;
    }
    drop((settings_file, request_file));
    check_stage(&fence_stage, "floor_fence_stage_foreign")?;
    for path in &temps {
        check_stage(path, "floor_intent_temp_foreign")?;
    }
    let fenced = match check_private_file(&fence, ModeRule::ExactlyOwnerRw) {
        Ok(_) => true,
        Err(StoreError::Missing) => false,
        Err(e) => return Err(e.into()),
    };
    if fenced && !apply {
        return Err(Error::new("floor_pending_intent"));
    }
    let saved = read_optional(&intent_path, MAX_DOCUMENT as u64)?
        .map(|bytes| decode::<Intent>(&bytes, "floor_intent_invalid"))
        .transpose()?;
    if saved.as_ref().is_some_and(|i| expected_sha != Some(i.request_sha256.as_str())) {
        return Err(Error::new("floor_pending_intent"));
    }
    let (file, _) = read_registry(&home.dir)?.ok_or(Error::new("floor_device_unknown"))?;
    let (next, changes) = changes_for(&file, &request, saved.as_ref())?;
    let mut job = store::Job {
        phase: store::Phase::Check,
        state_identity: owner.identity(),
        rows: changes.iter().map(|c| (c.before.clone(), c.after.clone())).collect(),
    };
    let trail = audit_dir.bytes()?;
    let intent = if let Some(intent) = saved {
        if intent.audit_dir != audit_dir.identity {
            return Err(Error::new("floor_audit_identity"));
        }
        job.phase = store::Phase::Recover;
        intent
    } else {
        if apply {
            validate_stale(&request, &changes, &request_sha, &trail)?;
        }
        owner.run(&cfg.state_dir, &job)?;
        if !apply {
            for change in &changes {
                let mut identity = serde_json::to_value(&change.before).map_err(|_| Error::new("floor_encoding"))?;
                identity.as_object_mut().ok_or(Error::new("floor_encoding"))?.remove("sources");
                println!(
                    "{}",
                    serde_json::json!({
                        "identity": identity, "before": change.before.sources, "after": change.after.sources,
                        "row_sha256": change.old_sha256, "request_sha256": request_sha,
                    })
                );
            }
            return Ok(());
        }
        if !changes.iter().any(Change::changed) {
            finish_intent(&intent_path, &fence, state, &fence_stage, &temps)?;
            println!("already applied request_sha256={request_sha}");
            return Ok(());
        }
        if !trail.is_empty() && !trail.ends_with(b"\n") {
            return Err(Error::new("floor_audit_conflict"));
        }
        let audit = audit_lines(&changes, &request_sha)?;
        if (trail.len() + audit.len()) as u64 > MAX_AUDIT {
            return Err(Error::new("floor_audit_capacity"));
        }
        audit_dir.check_identity()?;
        let intent = Intent {
            request_sha256: request_sha.clone(),
            before: changes.iter().map(|c| c.before.clone()).collect(),
            audit_dir: audit_dir.identity.clone(),
            audit_offset: trail.len(),
            audit_before_sha256: registry_sha(&trail),
            audit,
        };
        let bytes = json(&intent)?;
        if home.shared {
            write_private_file_atomic(&intent_path, &bytes)?;
        } else {
            publish(&intent_path, &fence_stage, &bytes, || Ok(()))?;
        }
        job.phase = store::Phase::Apply;
        intent
    };

    // In the split layout the journal belongs to the registry operator and
    // only a sentinel enters service-owned state. Keep the journal durable
    // before publishing the sentinel and both durable before changing SQLite.
    if home.shared {
        sync_dir(&private)?;
        if !fenced {
            publish(&fence, &fence_stage, b"", || step(Step::FenceStaged))?;
        }
    }
    sync_dir(state)?;
    step(Step::Intent)?;
    if let Err(error) = owner.run(&cfg.state_dir, &job) {
        // A racing ordinary open can consume the reserve between check and apply.
        // Retire the unstarted migration only if both durable images are old.
        if error.code() == "floor_revision_headroom"
            && changes.iter().all(|change| file.devices.contains(&change.before))
        {
            finish_intent(&intent_path, &fence, state, &fence_stage, &temps)?;
        }
        return Err(error);
    }
    step(Step::Store)?;
    if file != next {
        home.write(&next)?;
    } else {
        sync_dir(&home.dir)?;
    }
    step(Step::Registry)?;
    audit_dir.finish(&intent, &step)?;
    finish_intent(&intent_path, &fence, state, &fence_stage, &temps)?;
    println!("applied request_sha256={request_sha}");
    Ok(())
}

fn intent_temp(name: &str) -> bool {
    atomic_leftover(name, &[INTENT])
}

fn matching_temps(dir: &Path, target: &str) -> Result<Vec<PathBuf>> {
    let mut temps = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(|name| atomic_leftover(name, &[target])) {
            temps.push(entry.path());
        }
    }
    Ok(temps)
}

fn optional_metadata(result: std::io::Result<fs::Metadata>) -> Result<Option<fs::Metadata>> {
    match result {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn check_stage(path: &Path, foreign: &'static str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.uid() == 0 && meta.nlink() == 1 => Ok(()),
        Ok(_) => Err(Error::new(foreign)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn parent(path: &Path) -> Result<&Path> {
    path.parent().ok_or(Error::new("floor_intent_invalid"))
}

fn remove(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

// The temporary is disposable until rename. Final mode and contents reach disk
// before publication, including when a restrictive umask removed owner bits.
fn publish(target: &Path, stage: &Path, bytes: &[u8], staged: impl FnOnce() -> Result<()>) -> Result<()> {
    remove(stage)?;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(stage)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    staged()?;
    fs::rename(stage, target)?;
    Ok(())
}

fn finish_intent(intent: &Path, fence: &Path, state: &Path, stage: &Path, temps: &[PathBuf]) -> Result<()> {
    let dir = if intent == fence { state } else { parent(intent)? };
    for path in temps {
        remove(path)?;
    }
    remove(stage)?;
    remove(intent)?;
    // Persist the private intent's retirement before the split fence can disappear,
    // including a retry after unlink succeeded but its directory sync did not.
    sync_dir(dir)?;
    if intent != fence {
        remove(fence)?;
        sync_dir(state)?;
    }
    Ok(())
}

pub(super) fn check_operator_intent(home: &RegistryHome, state: &Path) -> Result<()> {
    let private = home.private_dir();
    for (dir, optional) in std::iter::once((private.as_path(), false)).chain(home.shared.then_some((state, true))) {
        match fs::symlink_metadata(dir.join(INTENT)) {
            Ok(_) => return Err(Error::new("floor_pending_intent")),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(error) if optional && error.kind() == ErrorKind::NotADirectory => (),
            // Existing split-registry operators may not read the service
            // directory. In that case the private intent is the fence they can see.
            Err(error) if optional && current_uid() != 0 && error.kind() == ErrorKind::PermissionDenied => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub use store::gateway_add_floors_store_worker;
