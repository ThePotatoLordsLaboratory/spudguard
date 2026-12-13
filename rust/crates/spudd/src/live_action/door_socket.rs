//! The harness door's one way in (stage 5, step 19, slice S4): a Unix stream socket in a folder
//! of the manager's own, the caller identified by the kernel's peer credentials, frames moved to
//! and from the manager's own thread (coordinator's decision 1, option (a)).
//!
//! **What this thread does.** It binds one socket, accepts one connection at a time, checks the
//! caller's user id before reading a byte, and moves frames: a 4-byte big-endian length, then
//! the message, bounded by the door library's sizes. It reads no message beyond its length and
//! decides nothing. Every request goes to the manager's own thread over a bounded channel, which
//! answers it through the door library ([`super::door`]) when its loop next looks
//! ([`crate::live::Live::door_pump`]); a stuck peer can hold up only this thread, never a pass.
//!
//! **What it refuses**, each counted by reason: a second connection while one is open
//! (`busy`); a caller that is root, the manager's own user, or any user other than the one set
//! (`root`, `manager_user`, `not_the_driver`; `no_credentials` when the kernel gives none); a
//! length over the request bound (`oversize`); a frame begun and not finished in time
//! (`half_frame`); no next frame within the session's idle bound plus a margin (`idle`); a reply
//! not taken in time (`slow_reader`); more frames than the session's call bound plus a margin
//! (`frames_per_connection`); more than [`MAX_UNREADABLE_PER_CONNECTION`] requests the library
//! could not read (`unreadable`); a connection older than the session's wall bound plus a margin
//! (`connection_life`); the manager not answering in time (`manager_slow`).
//!
//! **The folder.** The path's folder must exist already, be a real folder (not a link), belong
//! to the manager's own user and be writable by nobody else (no group or other write bit), or the
//! socket is not bound and the door reports the fault. At the path itself only a socket of this
//! user's that nobody listens on (left by an earlier run) is replaced; anything else is a fault.
//! The socket is made reachable by the folder's group (mode 0660), never by others.
use spud_ai::door::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES};
use std::collections::BTreeMap;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot};

/// Requests a connection may send that the library could not read, before it is closed.
pub const MAX_UNREADABLE_PER_CONNECTION: u32 = 4;
/// Frames a connection may carry beyond the session's own call bound (a `hello`, `next_case`
/// polls, replays).
pub const FRAMES_MARGIN: u32 = 8;
/// Seconds a connection may live beyond the session's own wall bound.
pub const LIFE_MARGIN_SECONDS: u64 = 60;
/// Seconds a peer may take beyond the session's idle bound to begin its next frame.
pub const IDLE_MARGIN_SECONDS: u64 = 5;
/// Seconds to finish a frame once its first byte came.
pub const FRAME_SECONDS: u64 = 10;
/// Seconds to take a reply.
pub const WRITE_SECONDS: u64 = 10;
/// Seconds the manager's own thread has to answer one request.
pub const ANSWER_SECONDS: u64 = 30;
/// Requests waiting for the manager's thread, at most (one connection, one request at a time).
const QUEUE: usize = 2;

/// The refusal reasons for a caller, in a fixed order (all shown in health, zero or not).
pub const PEER_REFUSALS: [&str; 5] = ["busy", "root", "manager_user", "not_the_driver", "no_credentials"];
/// Why a connection was dropped, in a fixed order.
pub const DROPS: [&str; 9] = [
    "oversize",
    "half_frame",
    "idle",
    "slow_reader",
    "frames_per_connection",
    "unreadable",
    "connection_life",
    "manager_slow",
    "io_error",
];

/// Whether a caller with the kernel-given user id `actual` may use the door: the id must be the
/// one set, and never root or the manager's own. `local` is the manager's user id; `expected`
/// the one the site file sets. The id is never taken from a message.
pub fn check_peer(local: u32, expected: u32, actual: u32) -> Result<(), &'static str> {
    if actual == 0 {
        return Err("root");
    }
    if actual == local {
        return Err("manager_user");
    }
    if matches!(expected, 0 | 65_534 | u32::MAX) || expected == local || actual != expected {
        return Err("not_the_driver");
    }
    Ok(())
}

/// Whether a folder may hold the socket: a real folder, of the manager's own user, writable by
/// nobody else. Pure, over the folder's facts.
pub fn check_folder(is_dir: bool, is_symlink: bool, owner: u32, mode: u32, local: u32) -> Result<(), &'static str> {
    if is_symlink || !is_dir {
        return Err("folder_not_a_folder");
    }
    if owner != local {
        return Err("folder_not_the_managers");
    }
    if mode & 0o022 != 0 {
        return Err("folder_writable_by_others");
    }
    Ok(())
}

/// The budgets of one connection. [`Limits::for_bounds`] derives them from the session's bounds;
/// tests shorten the times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Frames one connection may carry.
    pub frames: u32,
    /// The wait for the next frame's first byte.
    pub idle: Duration,
    /// The time to finish a frame once begun.
    pub frame: Duration,
    /// The time to take a reply.
    pub write: Duration,
    /// The time the manager's thread has to answer.
    pub answer: Duration,
    /// The longest one connection may live.
    pub life: Duration,
}

impl Limits {
    /// The budgets for the door's bounds.
    pub fn for_bounds(bounds: &spud_ai::door::Bounds) -> Self {
        Limits {
            frames: bounds.calls.saturating_add(FRAMES_MARGIN),
            idle: Duration::from_secs(u64::from(bounds.idle_s) + IDLE_MARGIN_SECONDS),
            frame: Duration::from_secs(FRAME_SECONDS),
            write: Duration::from_secs(WRITE_SECONDS),
            answer: Duration::from_secs(ANSWER_SECONDS),
            life: Duration::from_secs(u64::from(bounds.wall_s) + LIFE_MARGIN_SECONDS),
        }
    }
}

/// One request for the manager's thread: the frame's bytes, the caller's kernel-given user id,
/// and where its answer goes.
pub(crate) struct Pending {
    pub bytes: Vec<u8>,
    pub peer_uid: u32,
    pub reply: oneshot::Sender<Answered>,
}

/// The manager's answer to one request.
pub(crate) struct Answered {
    pub bytes: Vec<u8>,
    /// The library could not read the request.
    pub unreadable: bool,
}

/// What the socket did since the start (codes and numbers only).
#[derive(Debug, Default)]
struct Counts {
    connections: u64,
    frames: u64,
    unreadable_frames: u64,
    refused: BTreeMap<&'static str, u64>,
    dropped: BTreeMap<&'static str, u64>,
    open: bool,
    last_connection_at: Option<f64>,
}

/// The socket's state.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SocketState {
    /// Settings present; the manager's loop has not started it (a command other than `follow`).
    NotStarted,
    Listening,
    Fault(&'static str),
    Stopped,
}

/// The door's socket: the thread that moves frames, and the manager's end of its channel.
pub(crate) struct DoorSocket {
    path: PathBuf,
    expected_uid: u32,
    state: SocketState,
    counts: Arc<Mutex<Counts>>,
    requests: Option<mpsc::Receiver<Pending>>,
    wake: Arc<Notify>,
    stop: Arc<Notify>,
    stopping: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// A test may set the user id the socket believes is the manager's (a test runs the driver as
/// the manager's own user, which the real check refuses) and shorter budgets.
#[derive(Clone, Copy, Debug, Default)]
pub struct TestTransport {
    /// The manager's user id as the peer check sees it.
    pub local_uid: Option<u32>,
    /// Budgets in place of the ones the bounds give.
    pub limits: Option<Limits>,
}

impl DoorSocket {
    /// A socket not yet started: settings present, nothing bound, no thread.
    pub(crate) fn new(path: PathBuf, expected_uid: u32) -> Self {
        DoorSocket {
            path,
            expected_uid,
            state: SocketState::NotStarted,
            counts: Arc::new(Mutex::new(Counts::default())),
            requests: None,
            wake: Arc::new(Notify::new()),
            stop: Arc::new(Notify::new()),
            stopping: Arc::new(AtomicBool::new(false)),
            thread: None,
        }
    }

    /// Bind and start the thread. A fault is kept and shown in health; nothing is bound then.
    pub(crate) fn start(&mut self, bounds: &spud_ai::door::Bounds, test: TestTransport) {
        if self.state != SocketState::NotStarted {
            return;
        }
        let real_uid = spud_store::fs::current_uid();
        let local = test.local_uid.unwrap_or(real_uid);
        if self.expected_uid == local {
            self.state = SocketState::Fault("peer_uid_is_the_managers");
            return;
        }
        let listener = match bind(&self.path, real_uid) {
            Ok(listener) => listener,
            Err(code) => {
                eprintln!("spudd: the door's socket is not bound: {code}");
                self.state = SocketState::Fault(code);
                return;
            }
        };
        let limits = test.limits.unwrap_or_else(|| Limits::for_bounds(bounds));
        let (sender, receiver) = mpsc::channel(QUEUE);
        let ctx = Ctx {
            local,
            expected: self.expected_uid,
            limits,
            counts: Arc::clone(&self.counts),
            sender,
            wake: Arc::clone(&self.wake),
        };
        let stop = Arc::clone(&self.stop);
        let stopping = Arc::clone(&self.stopping);
        let spawned = std::thread::Builder::new().name("spudd-door".into()).spawn(move || serve(listener, ctx, stop, stopping));
        match spawned {
            Ok(handle) => {
                self.thread = Some(handle);
                self.requests = Some(receiver);
                self.state = SocketState::Listening;
            }
            Err(_) => {
                let _ = std::fs::remove_file(&self.path);
                self.state = SocketState::Fault("door_thread");
            }
        }
    }

    /// The next request waiting for the manager's thread, if any (never waits).
    pub(crate) fn next(&mut self) -> Option<Pending> {
        self.requests.as_mut().and_then(|r| r.try_recv().ok())
    }

    /// Wakes the manager's loop when a request arrives.
    pub(crate) fn wake(&self) -> Option<Arc<Notify>> {
        self.thread.as_ref().map(|_| Arc::clone(&self.wake))
    }

    /// Stop the thread (an open connection is closed) and remove the socket. Waits at most two
    /// seconds for the thread; a thread that does not end in time is left to end on its own.
    pub(crate) fn stop(&mut self) {
        let Some(handle) = self.thread.take() else { return };
        self.stopping.store(true, Ordering::SeqCst);
        self.stop.notify_one();
        let until = std::time::Instant::now() + Duration::from_secs(2);
        while !handle.is_finished() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        if handle.is_finished() {
            let _ = handle.join();
        }
        self.requests = None;
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
        {
            let _ = std::fs::remove_file(&self.path);
        }
        self.state = SocketState::Stopped;
    }

    /// The `socket` member of the door's health object.
    pub(crate) fn health(&self) -> serde_json::Value {
        let (state, fault) = match &self.state {
            SocketState::NotStarted => ("not_started", None),
            SocketState::Listening => ("listening", None),
            SocketState::Fault(code) => ("fault", Some(*code)),
            SocketState::Stopped => ("stopped", None),
        };
        let counts = match self.counts.lock() {
            Ok(c) => c,
            Err(poisoned) => poisoned.into_inner(),
        };
        let fixed = |known: &[&'static str], map: &BTreeMap<&'static str, u64>| {
            known.iter().map(|k| ((*k).to_owned(), serde_json::Value::from(map.get(k).copied().unwrap_or(0)))).collect::<serde_json::Map<_, _>>()
        };
        serde_json::json!({
            "state": state,
            "fault": fault,
            "connection_open": counts.open,
            "connections_since_start": counts.connections,
            "frames_since_start": counts.frames,
            "unreadable_frames_since_start": counts.unreadable_frames,
            "peers_refused": fixed(&PEER_REFUSALS, &counts.refused),
            "connections_dropped": fixed(&DROPS, &counts.dropped),
            "last_connection_at": counts.last_connection_at,
        })
    }
}

impl Drop for DoorSocket {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Check the folder and the path, and bind. The socket's mode is 0660.
fn bind(path: &Path, local: u32) -> Result<std::os::unix::net::UnixListener, &'static str> {
    let Some(folder) = path.parent().filter(|p| !p.as_os_str().is_empty()) else { return Err("socket_path_invalid") };
    let meta = std::fs::symlink_metadata(folder).map_err(|_| "folder_missing")?;
    check_folder(meta.is_dir(), meta.file_type().is_symlink(), meta.uid(), meta.mode(), local)?;
    match std::fs::symlink_metadata(path) {
        Ok(found) => {
            if !found.file_type().is_socket() || found.uid() != local {
                return Err("path_not_the_doors_socket");
            }
            // A socket of ours: replaced only when nobody listens on it (an earlier run's).
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err("socket_in_use");
            }
            std::fs::remove_file(path).map_err(|_| "stale_socket_not_removed")?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("path_unreadable"),
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(|_| "bind_failed")?;
    if std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).is_err() || listener.set_nonblocking(true).is_err() {
        let _ = std::fs::remove_file(path);
        return Err("socket_mode_not_set");
    }
    Ok(listener)
}

/// What the thread shares with each connection.
#[derive(Clone)]
struct Ctx {
    local: u32,
    expected: u32,
    limits: Limits,
    counts: Arc<Mutex<Counts>>,
    sender: mpsc::Sender<Pending>,
    wake: Arc<Notify>,
}

impl Ctx {
    fn count(&self, f: impl FnOnce(&mut Counts)) {
        let mut guard = match self.counts.lock() {
            Ok(c) => c,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(&mut guard);
    }
    fn refuse(&self, reason: &'static str) {
        self.count(|c| *c.refused.entry(reason).or_default() += 1);
    }
    fn drop_for(&self, reason: &'static str) {
        self.count(|c| *c.dropped.entry(reason).or_default() += 1);
    }
}

/// The thread: a single-threaded runtime that accepts one connection at a time until stopped.
fn serve(listener: std::os::unix::net::UnixListener, ctx: Ctx, stop: Arc<Notify>, stopping: Arc<AtomicBool>) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
    runtime.block_on(async move {
        let Ok(listener) = tokio::net::UnixListener::from_std(listener) else { return };
        let open = Arc::new(AtomicBool::new(false));
        loop {
            if stopping.load(Ordering::SeqCst) {
                return;
            }
            tokio::select! {
                biased;
                _ = stop.notified() => return,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    // Checked before one byte is read; the id comes from the kernel.
                    let uid = match stream.peer_cred() {
                        Ok(cred) => cred.uid(),
                        Err(_) => {
                            ctx.refuse("no_credentials");
                            continue;
                        }
                    };
                    if let Err(reason) = check_peer(ctx.local, ctx.expected, uid) {
                        ctx.refuse(reason);
                        continue;
                    }
                    if open.swap(true, Ordering::SeqCst) {
                        ctx.refuse("busy");
                        continue;
                    }
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).ok();
                    ctx.count(|c| {
                        c.connections += 1;
                        c.open = true;
                        c.last_connection_at = now;
                    });
                    let (ctx, open) = (ctx.clone(), Arc::clone(&open));
                    tokio::spawn(async move {
                        let life = ctx.limits.life;
                        match tokio::time::timeout(life, connection(stream, uid, &ctx)).await {
                            Ok(Some(reason)) => ctx.drop_for(reason),
                            Ok(None) => {}
                            Err(_) => ctx.drop_for("connection_life"),
                        }
                        ctx.count(|c| c.open = false);
                        open.store(false, Ordering::SeqCst);
                    });
                }
            }
        }
    });
    // Dropping the runtime closes an open connection.
}

/// One connection: frames until the peer closes, a bound is reached or a budget runs out. The
/// reason it was dropped, or `None` when the peer closed between frames.
async fn connection(mut stream: tokio::net::UnixStream, uid: u32, ctx: &Ctx) -> Option<&'static str> {
    let limits = ctx.limits;
    let mut frames = 0u32;
    let mut unreadable = 0u32;
    loop {
        let mut header = [0u8; 4];
        // The next frame's first byte, within the idle budget; a close here is the end.
        match tokio::time::timeout(limits.idle, stream.read(&mut header[..1])).await {
            Err(_) => return Some("idle"),
            Ok(Ok(0)) => return None,
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Some("io_error"),
        }
        let body_len = match tokio::time::timeout(limits.frame, stream.read_exact(&mut header[1..])).await {
            Err(_) => return Some("half_frame"),
            Ok(Err(_)) => return Some("half_frame"),
            Ok(Ok(_)) => u32::from_be_bytes(header) as usize,
        };
        if body_len > MAX_REQUEST_BYTES {
            return Some("oversize");
        }
        frames += 1;
        if frames > limits.frames {
            return Some("frames_per_connection");
        }
        let mut bytes = vec![0u8; body_len];
        match tokio::time::timeout(limits.frame, stream.read_exact(&mut bytes)).await {
            Err(_) | Ok(Err(_)) => return Some("half_frame"),
            Ok(Ok(_)) => {}
        }
        ctx.count(|c| c.frames += 1);
        // To the manager's own thread, and back.
        let (reply, answer) = oneshot::channel();
        let queued = tokio::time::timeout(limits.answer, ctx.sender.send(Pending { bytes, peer_uid: uid, reply })).await;
        if !matches!(queued, Ok(Ok(()))) {
            return Some("manager_slow");
        }
        ctx.wake.notify_one();
        let answered = match tokio::time::timeout(limits.answer, answer).await {
            Ok(Ok(answered)) => answered,
            _ => return Some("manager_slow"),
        };
        if answered.bytes.len() > MAX_REPLY_BYTES {
            return Some("io_error");
        }
        let mut out = Vec::with_capacity(4 + answered.bytes.len());
        out.extend_from_slice(&u32::try_from(answered.bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(&answered.bytes);
        match tokio::time::timeout(limits.write, async {
            stream.write_all(&out).await?;
            stream.flush().await
        })
        .await
        {
            Err(_) => return Some("slow_reader"),
            Ok(Err(_)) => return Some("io_error"),
            Ok(Ok(())) => {}
        }
        if answered.unreadable {
            ctx.count(|c| c.unreadable_frames += 1);
            unreadable += 1;
            if unreadable >= MAX_UNREADABLE_PER_CONNECTION {
                return Some("unreadable");
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The peer check, over made-up ids: only the one id set, never root or the manager's own.
    #[test]
    fn the_peer_check_accepts_only_the_driver_s_id() {
        let (manager, driver, other) = (2001, 3001, 4001);
        for (local, expected, actual, want) in [
            (manager, driver, driver, Ok(())),
            (manager, driver, 0, Err("root")),
            (manager, driver, manager, Err("manager_user")),
            (manager, driver, other, Err("not_the_driver")),
            (manager, 0, 0, Err("root")),
            (manager, manager, manager, Err("manager_user")),
            (manager, 65_534, 65_534, Err("not_the_driver")),
            (manager, u32::MAX, u32::MAX, Err("not_the_driver")),
            (0, driver, driver, Ok(())),
        ] {
            assert_eq!(check_peer(local, expected, actual), want, "{local} {expected} {actual}");
        }
    }

    /// The folder check, over made-up facts: a real folder of the manager's, no group or other
    /// write bit.
    #[test]
    fn the_folder_must_be_the_manager_s_and_writable_by_nobody_else() {
        let me = 2001;
        assert_eq!(check_folder(true, false, me, 0o750, me), Ok(()));
        assert_eq!(check_folder(true, false, me, 0o700, me), Ok(()));
        assert_eq!(check_folder(true, false, 3001, 0o750, me), Err("folder_not_the_managers"));
        assert_eq!(check_folder(true, false, 0, 0o750, me), Err("folder_not_the_managers"));
        assert_eq!(check_folder(true, false, me, 0o770, me), Err("folder_writable_by_others"));
        assert_eq!(check_folder(true, false, me, 0o757, me), Err("folder_writable_by_others"));
        assert_eq!(check_folder(true, true, me, 0o750, me), Err("folder_not_a_folder"));
        assert_eq!(check_folder(false, false, me, 0o750, me), Err("folder_not_a_folder"));
    }

    #[test]
    fn the_budgets_follow_the_session_s_bounds() {
        let l = Limits::for_bounds(&spud_ai::door::Bounds::DEFAULT);
        assert_eq!((l.frames, l.idle.as_secs(), l.life.as_secs()), (24, 305, 960));
        let l = Limits::for_bounds(&spud_ai::door::Bounds::CEILING);
        assert_eq!((l.frames, l.idle.as_secs(), l.life.as_secs()), (40, 305, 3660));
    }
}
