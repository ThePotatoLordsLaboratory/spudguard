//! Existing wire bindings and detection checkpoint, edited only under the floor command's
//! SQLite transaction. Keep the detector build fingerprint independent of this command.
use crate::{Error, Result, durable, gateway::Enrollment};
use serde::Serialize;
use spud_proto::{Value, canonical, strict};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use spud_store::{
    DbPath,
    fs::{ModeRule, check_private_dir, check_private_meta, open_regular_reader, read_private_file_bounded, sync_dir},
};
use std::path::{Component, Path};

use super::{Addition, Change, MARKER, MARKER_NAME, MAX_DOCUMENT, STORE_NAME, StoredDevice, decode, json};
use serde::Deserialize;
use spud_store::fs::current_uid;
use spud_store::{Create, JournalMode, OpenOptions, open_ro, open_rw};
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            process::CommandExt,
        },
    },
    path::PathBuf,
    process::{Command, Stdio},
};

pub(in crate::gateway_listen) struct StateOwner {
    uid: u32,
    gid: u32,
    _dir: fs::File,
    identity: (u64, u64),
    path: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::gateway_listen) struct Job {
    pub(in crate::gateway_listen) phase: Phase,
    pub(in crate::gateway_listen) state_identity: (u64, u64),
    pub(in crate::gateway_listen) rows: Vec<(StoredDevice, StoredDevice)>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(in crate::gateway_listen) enum Phase {
    Check,
    Apply,
    Recover,
}

impl StateOwner {
    pub(in crate::gateway_listen) fn of(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir()
            || meta.mode() & 0o077 != 0
            || path.components().any(|part| matches!(part, Component::ParentDir))
        {
            return Err(Error::new("gateway_state_refused"));
        }
        if current_uid() != meta.uid() && current_uid() != 0 {
            return Err(Error::new("floor_state_owner"));
        }
        // Pin the inspected directory before the operator creates or removes
        // the sentinel. Never traverse names below service-owned state as root.
        let dir = super::audit::pin_dir(path)?;
        let opened = dir.metadata()?;
        if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
            return Err(Error::new("gateway_state_refused"));
        }
        let path = PathBuf::from(format!("/proc/self/fd/{}/.", dir.as_raw_fd()));
        Ok(Self { uid: opened.uid(), gid: opened.gid(), identity: (opened.dev(), opened.ino()), _dir: dir, path })
    }

    pub(in crate::gateway_listen) fn state_path(&self) -> &Path {
        &self.path
    }

    pub(in crate::gateway_listen) fn identity(&self) -> (u64, u64) {
        self.identity
    }

    pub(in crate::gateway_listen) fn run(&self, state: &Path, job: &Job) -> Result<()> {
        if self.uid == current_uid() {
            return execute(state, &checked_state(state, job)?, job);
        }
        let input = json(job)?;
        // The worker has the store owner's credentials only. It receives no
        // registry path or descriptors, and the operator retains both locks.
        let mut worker = Command::new(std::env::current_exe()?)
            .arg("gateway-add-floors")
            .arg("--store-worker")
            .arg("--config")
            .arg(state)
            .args(["--request", "/dev/stdin"])
            .current_dir("/")
            .env_clear()
            .uid(self.uid)
            .gid(self.gid)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let sent = worker
            .stdin
            .take()
            .ok_or(Error::new("floor_store_worker"))
            .and_then(|mut pipe| Ok(pipe.write_all(&input)?));
        let output = worker.wait_with_output()?;
        sent?;
        if output.status.success() && output.stdout == b"ok\n" {
            return Ok(());
        }
        Err(Error::new(match output.stdout.as_slice() {
            b"floor_binding_missing\n" => "floor_binding_missing",
            b"enrollment_binding_conflict\n" => "enrollment_binding_conflict",
            b"detection_checkpoint_binding\n" => "detection_checkpoint_binding",
            b"floor_revision_headroom\n" => "floor_revision_headroom",
            b"floor_revision_headroom_partial\n" => "floor_revision_headroom_partial",
            b"floor_state_changed\n" => "floor_state_changed",
            b"floor_store_wal\n" => "floor_store_wal",
            b"floor_store_hot_journal\n" => "floor_store_hot_journal",
            b"floor_store_sync\n" => "floor_store_sync",
            b"gateway_state_marker\n" => "gateway_state_marker",
            b"gateway_store_marker_mismatch\n" => "gateway_store_marker_mismatch",
            b"store_disk_full\n" => "store_disk_full",
            b"store_busy\n" => "store_busy",
            _ => "floor_store_worker",
        }))
    }
}

/// Internal child entry point. The normal CLI holds the network and registry locks.
#[doc(hidden)]
pub fn gateway_add_floors_store_worker(state: &Path) -> Result<()> {
    let input = fs::metadata("/proc/self/fd/0")?;
    if current_uid() == 0 || input.uid() != 0 || !input.file_type().is_fifo() || !root_parent()? {
        return Err(Error::new("floor_store_worker"));
    }
    let mut bytes = Vec::new();
    io::stdin().take(MAX_DOCUMENT as u64 + 1).read_to_end(&mut bytes)?;
    let job: Job = decode(&bytes, "floor_store_job")?;
    match checked_state(state, &job).and_then(|dir| {
        if !matches!(job.phase, Phase::Check) {
            let fence = fs::symlink_metadata(fd_path(&dir).join(super::INTENT))?;
            if !fence.is_file() || fence.uid() != 0 || fence.mode() & 0o7777 != 0o600 || fence.nlink() != 1 {
                return Err(Error::new("floor_pending_intent"));
            }
        }
        execute(state, &dir, &job)
    }) {
        Ok(()) => {
            println!("ok");
            Ok(())
        }
        Err(error) => {
            println!("{}", error.code());
            Err(error)
        }
    }
}

fn root_parent() -> Result<bool> {
    let status = fs::read_to_string("/proc/self/status")?;
    let ppid = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
        .ok_or(Error::new("floor_store_worker"))?;
    let parent = fs::read_to_string(format!("/proc/{ppid}/status"))?;
    Ok(parent
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .is_some_and(|uids| uids.split_ascii_whitespace().take(2).eq(["0", "0"])))
}

fn checked_state(state: &Path, job: &Job) -> Result<fs::File> {
    let dir = super::audit::pin_dir(state).map_err(|_| Error::new("floor_state_changed"))?;
    let meta = dir.metadata()?;
    if (meta.dev(), meta.ino()) != job.state_identity || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(Error::new("floor_state_changed"));
    }
    Ok(dir)
}

fn fd_path(dir: &fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn execute(state: &Path, pinned: &fs::File, job: &Job) -> Result<()> {
    let pinned_path = fd_path(pinned);
    if read_private_file_bounded(&pinned_path.join(MARKER_NAME), 128, ModeRule::ExactlyOwnerRw)? != MARKER {
        return Err(Error::new("gateway_state_marker"));
    }
    let store_dir = pinned_path.join(STORE_NAME);
    let pinned_db = path(&store_dir)?;
    check_journal(&pinned_db, job.phase)?;
    // The store always passes SQLITE_OPEN_NOFOLLOW. SQLite rejects procfs
    // descriptor links, so open via the checked configured name and verify
    // that it still names the pinned state and database before using it.
    let db_path = path(&state.join(STORE_NAME))?;
    let verify_path = || -> Result<()> {
        checked_state(state, job)?;
        let original = fs::symlink_metadata(pinned_db.as_path())?;
        let named = fs::symlink_metadata(db_path.as_path())?;
        if (original.dev(), original.ino()) != (named.dev(), named.ino()) {
            return Err(Error::new("floor_state_changed"));
        }
        Ok(())
    };
    verify_path()?;
    if job.rows.is_empty() || job.rows.len() > 64 {
        return Err(Error::new("floor_store_job"));
    }
    let mut peers = Vec::new();
    for (before, after) in &job.rows {
        // The helper runs with the service UID and cannot use the registry.
        // Require a forward-only change to an existing binding even there.
        let entry = Addition { device: after.device.clone(), expected_sha256: None, sources: after.sources.clone() };
        let change = Change::new(before, &entry)?;
        if change.after != *after {
            return Err(Error::new("floor_store_job"));
        }
        peers.push((before.to_enrollment()?, after.to_enrollment()?));
    }
    match job.phase {
        Phase::Check => {
            let db = open_ro(&db_path, &OpenOptions::read_only())?;
            verify_path()?;
            let tx = db.conn().unchecked_transaction()?;
            migrate_bindings(&tx, &peers, false, false)
        }
        Phase::Apply | Phase::Recover => {
            let opts = OpenOptions {
                create: Create::Never,
                journal_mode: JournalMode::Preserve,
                // Match the hard ceiling of the normal gateway store opener.
                max_bytes: Some(1024 * 1024 * 1024 + 4 * 1024 * 1024),
                ..OpenOptions::python_shared()
            };
            let mut db = open_rw(&db_path, &opts)?;
            verify_path()?;
            let tx = db.immediate()?;
            let result = migrate_bindings(&tx, &peers, matches!(job.phase, Phase::Recover), true)
                .and_then(move |()| Ok(tx.commit()?));
            drop(db);
            // DELETE commit at FULL syncs the database but may leave the
            // journal unlink unsynced. Do this even on no-update recovery.
            #[cfg(test)]
            tests::before_sync()?;
            sync_dir(&store_dir).map_err(|_| Error::new("floor_store_sync"))?;
            result
        }
    }
}

fn check_journal(path: &DbPath, phase: Phase) -> Result<()> {
    if path.companion("-wal").symlink_metadata().is_ok() || path.companion("-shm").symlink_metadata().is_ok() {
        return Err(Error::new("floor_store_wal"));
    }
    // SQLite can access writable WAL companions even on a read-only open.
    // Inspect the version bytes without entering SQLite or retaining a raw fd.
    let mut file = open_regular_reader(path.as_path())?;
    check_private_meta(&file.metadata()?, ModeRule::ExactlyOwnerRw)?;
    let mut header = [0; 20];
    file.read_exact(&mut header)?;
    if header[18] == 2 || header[19] == 2 {
        return Err(Error::new("floor_store_wal"));
    }
    if matches!(phase, Phase::Check) {
        match path.companion("-journal").symlink_metadata() {
            Ok(_) => return Err(Error::new("floor_store_hot_journal")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn path(dir: &Path) -> Result<DbPath> {
    if !dir.is_absolute() || dir.components().any(|part| matches!(part, Component::ParentDir)) {
        return Err(Error::new("gateway_absolute_path_required"));
    }
    check_private_dir(dir)?;
    if dir.join("SHADOW-LIVE").try_exists()? || dir.join("OFFLINE-ONLY").try_exists()? {
        return Err(Error::new("gateway_state_refused"));
    }
    // Existing GATEWAY_STORE paths and marker from runtime.rs.
    if read_private_file_bounded(&dir.join("GATEWAY-STORE"), 128, ModeRule::ExactlyOwnerRw)?
        != b"spudguard.gateway-store.v1\nwire-records\n"
    {
        return Err(Error::new("gateway_store_marker_mismatch"));
    }
    Ok(DbPath::new(dir.join("gateway-queue.sqlite"))?)
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    canonical::to_vec_serialize(value).map_err(|_| Error::new("detection_encode_failed"))
}

// The existing positional durable::binding encoding. Use canonical bytes to compare
// the entire prior identity and preserve all fields other than the reviewed additions.
fn binding(e: &Enrollment) -> Result<Vec<u8>> {
    encode(&(
        e.device,
        &e.asset,
        e.detector_device,
        e.enrollment,
        e.boot,
        e.target,
        e.vantage,
        e.epoch,
        &e.policy,
        e.generation,
        &e.sources,
    ))
}

fn aggregate(tx: &Connection) -> Result<String> {
    let mut statement =
        tx.prepare("SELECT device,binding,detector_id FROM manager_wire_peers ORDER BY device LIMIT 64")?;
    let mut rows = statement.query([])?;
    let mut bytes = Vec::new();
    while let Some(row) = rows.next()? {
        let item: (String, Vec<u8>, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
        bytes.extend(encode(&item)?);
    }
    Ok(super::registry_sha(&bytes))
}

fn migrate_bindings(tx: &Connection, peers: &[(Enrollment, Enrollment)], recovering: bool, write: bool) -> Result<()> {
    // Full readback through the installed-format validator, with no ordinary
    // open/restart, clock reset, or build adoption. A store last written by a
    // build with another detector fingerprint is refused as
    // detection_checkpoint_binding until this build's gateway has opened it.
    durable::read_detection(tx, 1)?;
    let mut updates = Vec::new();
    for (before, after) in peers {
        let device = before.device.to_string();
        let old = binding(before)?;
        let new = binding(after)?;
        let actual: Option<Vec<u8>> = tx
            .query_row(
                "SELECT binding FROM manager_wire_peers WHERE device=?1 AND length(binding)<=8192",
                [&device],
                |row| row.get(0),
            )
            .optional()?;
        let actual = actual.ok_or(Error::new("floor_binding_missing"))?;
        if actual == old {
            if old != new {
                updates.push((device, new));
            }
        } else if !recovering || actual != new {
            return Err(Error::new("enrollment_binding_conflict"));
        }
    }
    if updates.is_empty() {
        return Ok(());
    }
    let (revision, body): (i64, Vec<u8>) =
        tx.query_row("SELECT revision,body FROM detection_checkpoint WHERE id=1", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    const OPEN_HEADROOM: i64 = 16;
    if revision >= i64::MAX - OPEN_HEADROOM {
        let all_old = updates.len() == peers.iter().filter(|(before, after)| before.sources != after.sources).count();
        return Err(Error::new(if all_old { "floor_revision_headroom" } else { "floor_revision_headroom_partial" }));
    }
    if !write {
        return Ok(());
    }
    for (device, new) in updates {
        if tx.execute("UPDATE manager_wire_peers SET binding=?1 WHERE device=?2", params![new, device])? != 1 {
            return Err(Error::new("floor_binding_missing"));
        }
    }
    let limits = strict::Limits {
        max_bytes: durable::MAX_CHECKPOINT_BYTES,
        max_depth: 20,
        max_string_bytes: 128,
        max_container_items: spud_detect::MAX_KEYS,
        max_total_values: 1_001_000,
        allow_floats: false,
    };
    let mut checkpoint = strict::parse(&body, &limits).map_err(|_| Error::new("detection_checkpoint_invalid"))?;
    checkpoint
        .as_object_mut()
        .ok_or(Error::new("detection_checkpoint_invalid"))?
        .insert("wire_bindings".into(), Value::from(aggregate(tx)?));
    let next = canonical::to_vec(&checkpoint);
    let sha = super::registry_sha(&next);
    if tx.execute(
        "UPDATE detection_checkpoint SET revision=revision+1,body=?1,digest=?2 WHERE id=1 AND revision=?3",
        params![next, sha, revision],
    )? != 1
    {
        return Err(Error::new("detection_stale_writer"));
    }
    // Also re-projects old evidence against the new floors before commit.
    durable::read_detection(tx, 1)?;
    Ok(())
}

#[cfg(test)]
use crate::gateway_listen::tests::add_floors as tests;
