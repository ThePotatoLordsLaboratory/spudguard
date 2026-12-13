//! The manager's side of black-box clears in round 1 (D6, E1): an operator command only.
//!
//! The manager does not clear a box by itself in this round. A fill report is an alert and an
//! input; it never authorizes a deletion. One operator command, `clear-blackbox`, issues ONE
//! ticket after every check in [`check`] passes; with `--dry-run` it prints which checks pass
//! and issues nothing. The audit row and the ticket number's high-water mark are committed
//! before the ticket file is written; the result is recorded when it comes back
//! ([`crate::blackbox_pull::reconcile_results`]).
//!
//! The private key is a file in the manager's state area, mode 0600, made by
//! `blackbox-clear-key`; its contents are never printed or logged, and the gateway never reads
//! it (the gateway only carries signed tickets from the inbox).
//!
//! Signing controls deletion through the clear interface on an intact sensor. Nobody can clear
//! a box remotely or by posing as the manager. The chain exposes a change or a cut when it is
//! checked against the manager's own stored checkpoints or against pulled bytes. A person with
//! root on the machine can still delete or alter the files, and a compromised sensor can keep
//! reporting an old chain head; that is found at the next pull, not before. The mechanism that
//! preserves evidence is the early pull to the manager when a case names the machine.

use crate::{Error, Result};
use spud_store::{
    fs::{ModeRule, check_private_dir, read_private_file_bounded, write_private_file_atomic},
    rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params},
};
use spud_wire::{
    clear::{
        BlackboxClearTicket, CLEAR_TICKET_SCHEMA, ClearTicketBody, MAX_CLEAR_TICKET_LIFETIME_MS, SigningKey,
        clear_key_id, clear_public_key_hex, sign_clear_ticket,
    },
    ids::DeviceId,
};
use std::{io::Read, path::Path};

/// The key file's name in the manager's state directory.
pub const CLEAR_KEY_FILE: &str = "blackbox-clear.key";
/// The newest stretch a clear may never reach into, by default (E1), and its smallest setting.
pub const DEFAULT_KEEP_NEWEST_MS: i64 = 24 * 3_600_000;
pub const MIN_KEEP_NEWEST_MS: i64 = 3_600_000;
/// A heartbeat older than this (by the manager's own receipt time) is not recent.
pub const DEFAULT_HEARTBEAT_MAX_AGE_MS: i64 = 5 * 60_000;
/// How far ahead of now a heartbeat may be dated and still be recent: a small step of the clock.
const HEARTBEAT_AHEAD_MS: i64 = 60_000;
/// Heartbeats further apart than this inside the range are a gap.
pub const DEFAULT_CHECKPOINT_GAP_MS: i64 = 15 * 60_000;
/// The refusal of every clear until its proof is built (B-2): `clear-blackbox` issues nothing;
/// `blackbox-clear-key` and `blackbox-hold` work as before.
pub const CLEAR_UNPROVEN: &str = "clear_unavailable_unproven";

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut out))
        .map_err(|_| Error::new("random_unavailable"))?;
    Ok(out)
}

/// Make the clear key in `state` if there is none (mode 0600). Returns the public key and its
/// id, which go into each sensor's local `clear_key` setting. The private half is never shown.
pub fn make_key(state: &Path) -> Result<(String, String)> {
    check_private_dir(state).map_err(|e| Error::new(e.code()))?;
    let path = state.join(CLEAR_KEY_FILE);
    let key = match load_key(state) {
        Ok(k) => k,
        Err(e) if e.code() == "clear_key_missing" => {
            let seed = random::<32>()?;
            write_private_file_atomic(&path, &seed).map_err(|e| Error::new(e.code()))?;
            SigningKey::from_bytes(&seed)
        }
        Err(e) => return Err(e),
    };
    let public = clear_public_key_hex(&key);
    let id = clear_key_id(&public);
    Ok((public, id))
}

fn load_key(state: &Path) -> Result<SigningKey> {
    let raw = match read_private_file_bounded(&state.join(CLEAR_KEY_FILE), 32, ModeRule::ExactlyOwnerRw) {
        Ok(r) => r,
        Err(spud_store::StoreError::Missing) => return Err(Error::new("clear_key_missing")),
        Err(e) => return Err(Error::new(e.code())),
    };
    let seed: [u8; 32] = raw.try_into().map_err(|_| Error::new("clear_key_invalid"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// The id of the clear key in `state` (for `--dry-run`). Reads only; makes no key.
pub fn key_id(state: &Path) -> Result<String> {
    Ok(clear_key_id(&clear_public_key_hex(&load_key(state)?)))
}

/// Set or release an operator hold on a sensor's box (E1). A held box is never cleared.
pub fn set_hold(conn: &Connection, device: &DeviceId, reason: Option<&str>, now_ms: i64) -> Result<()> {
    crate::blackbox_pull::ensure_side_tables(conn)?;
    match reason {
        Some(r) => conn.execute(
            "INSERT INTO agent_blackbox_holds(device, reason, set_ms) VALUES(?1,?2,?3) \
             ON CONFLICT(device) DO UPDATE SET reason=excluded.reason, set_ms=excluded.set_ms",
            params![device.to_string(), r, now_ms],
        )?,
        None => conn.execute("DELETE FROM agent_blackbox_holds WHERE device=?1", [device.to_string()])?,
    };
    Ok(())
}

/// What the command is asked for.
#[derive(Debug, Clone)]
pub struct ClearRequest {
    pub device: DeviceId,
    pub through_segment: i64,
    pub lifetime_ms: i64,
    pub keep_newest_ms: i64,
    pub heartbeat_max_age_ms: i64,
    pub checkpoint_gap_ms: i64,
}

/// One check and its outcome; a failed check has its own fixed code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub passed: bool,
    pub code: &'static str,
}

/// What the checks found, and the ticket body they would allow.
#[derive(Debug, Clone)]
pub struct Plan {
    pub checks: Vec<Check>,
    pub body: Option<ClearTicketBody>,
}

impl Plan {
    pub fn passed(&self) -> bool {
        self.body.is_some() && self.checks.iter().all(|c| c.passed)
    }
}

/// Whether the proof of B-2 is built: never, in this build.
#[cfg(not(test))]
fn proof_built() -> bool {
    false
}

/// Tests of the issuing path stand the proof in with [`TEST_PROOF`]; it exists only in tests.
#[cfg(test)]
fn proof_built() -> bool {
    TEST_PROOF.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_PROOF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Every check before a ticket is issued (E1), each with its own refusal code. Reads only.
pub fn check(conn: &Connection, req: &ClearRequest, key_id: &str, now_ms: i64) -> Result<Plan> {
    if !proof_built() {
        return Ok(Plan {
            checks: vec![Check { name: "proof_built", passed: false, code: CLEAR_UNPROVEN }],
            body: None,
        });
    }
    crate::blackbox_pull::ensure_side_tables(conn)?;
    let dev = req.device.to_string();
    let mut checks = Vec::new();
    let mut push = |name: &'static str, passed: bool, code: &'static str| checks.push(Check { name, passed, code });

    // B-2: no ticket until the proof that the whole range is safe is real. Still to build, in
    // this order: enrollment read from the gateway's current registry at issuance and again at
    // delivery; coverage of the range verified independently (seals linked to checkpoints by
    // chain sequence and digest, trusted time bounds for every segment, reported loss and
    // scope gaps, cases and pulls found by the events' own times); holds, cases, pulls and
    // checkpoints re-checked inside the issuing transaction; a durable clear outbox; the
    // sensor's rehash of the terminal seal and its refusal of a range with a hole.
    push("proof_built", true, CLEAR_UNPROVEN);

    // The device is enrolled (it has stored records) and its last heartbeat is recent, by the
    // manager's own receipt time.
    let known: bool =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM agent_devices WHERE device=?1)", [&dev], |r| r.get(0))?;
    push("device_known", known, "clear_device_unknown");
    let last: Option<(i64, String, i64)> = conn
        .query_row(
            "SELECT received_ms, box_epoch, first_segment FROM agent_blackbox_checkpoints \
             WHERE device=?1 ORDER BY received_ms DESC, id DESC LIMIT 1",
            [&dev],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<i64>>(2)?.unwrap_or(0))),
        )
        .optional()?;
    // One dated ahead of now, by a clock since corrected, says nothing about how recent it is.
    let recent = last
        .as_ref()
        .is_some_and(|(at, _, _)| (-HEARTBEAT_AHEAD_MS..=req.heartbeat_max_age_ms).contains(&now_ms.saturating_sub(*at)));
    push("heartbeat_recent", recent, "clear_heartbeat_stale");

    // The seal of the last segment to clear, as the sensor reported it.
    let epoch = last.as_ref().map(|(_, e, _)| e.clone()).unwrap_or_default();
    let from_segment = last.as_ref().map_or(0, |(_, _, f)| *f);
    let seal: Option<(String, i64, Option<i64>)> = conn
        .query_row(
            "SELECT chain, received_ms, newest_ms FROM agent_blackbox_seals WHERE device=?1 AND box_epoch=?2 AND segment=?3",
            params![dev, epoch, req.through_segment],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    push("seal_known", seal.is_some(), "clear_seal_unknown");
    push("bounds", from_segment >= 1 && req.through_segment >= from_segment, "clear_bounds");
    let range_end = seal.as_ref().map_or(i64::MAX, |(_, at, newest)| newest.unwrap_or(*at));

    // The range does not reach into the newest stretch (at least an hour; a day by default).
    let keep = req.keep_newest_ms.max(MIN_KEEP_NEWEST_MS);
    push("not_newest", range_end <= now_ms.saturating_sub(keep), "clear_too_recent");

    // The stored checkpoints cover the range and agree: one epoch, a sequence that only rose,
    // no replayed or stalled head, no gap.
    let rows: Vec<(i64, String, i64, String, Option<i64>)> = {
        let mut st = conn.prepare(
            "SELECT received_ms, box_epoch, seq, head, newest_ms FROM agent_blackbox_checkpoints \
             WHERE device=?1 ORDER BY received_ms, id",
        )?;
        let mapped = st.query_map([&dev], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        mapped.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let mut consistent = !rows.is_empty();
    let mut covers = false;
    for pair in rows.windows(2) {
        let [(at0, e0, q0, h0, t0), (at1, e1, q1, h1, t1)] = pair else { continue };
        if e1 == &epoch && e0 == &epoch {
            let replay = q1 < q0 || (q1 == q0 && h1 != h0);
            let stalled = q1 == q0 && t1.unwrap_or(0) > t0.unwrap_or(0);
            let gap = at1.saturating_sub(*at0) > req.checkpoint_gap_ms;
            if replay || stalled || gap {
                consistent = false;
            }
        } else if e0 == &epoch && e1 != &epoch {
            // The box changed identity after the epoch the ticket would name.
            consistent = false;
        }
    }
    if let Some((first_at, e, ..)) = rows.iter().find(|(_, e, ..)| e == &epoch) {
        covers = e == &epoch && *first_at <= range_end;
    }
    push("checkpoints_consistent", consistent && covers, "clear_checkpoints");

    // No case and no would-be case names the device at or after the start of the range.
    let decide: bool = conn.query_row(
        "SELECT count(*)=2 FROM sqlite_master WHERE type='table' AND name IN ('agent_decisions','agent_decide_state')",
        [],
        |r| r.get(0),
    )?;
    let range_start = rows.iter().find(|(_, e, ..)| e == &epoch).map_or(0, |(at, ..)| *at);
    let named = decide
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_decisions WHERE device=?1 AND outcome IN ('case','would_be_case') \
             AND observed_ms>=?2)",
            params![dev, range_start],
            |r| r.get::<_, bool>(0),
        )?;
    push("no_case", decide && !named, if decide { "clear_case_names_device" } else { "clear_decisions_off" });

    // No record received before the end of the range is still undecided.
    let undecided = !decide
        || conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_records WHERE device=?1 AND stored*1000<=?2 \
             AND id>(SELECT coalesce((SELECT position FROM agent_decide_state WHERE id=1),0)))",
            params![dev, range_end],
            |r| r.get::<_, bool>(0),
        )?;
    push("decided", !undecided, "clear_undecided");

    // No pull pending or running, and none ended incomplete for an overlapping range.
    let pull_live: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_blackbox_pulls WHERE device=?1 AND state='pending')",
        [&dev],
        |r| r.get(0),
    )?;
    let pull_incomplete: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_blackbox_pulls WHERE device=?1 AND to_ms>=?2 AND from_ms<=?3 \
         AND (state IN ('refused','expired') OR truncated=1 OR reason IN ('partial','truncated')))",
        params![dev, range_start, range_end],
        |r| r.get(0),
    )?;
    push("no_pull", !pull_live && !pull_incomplete, "clear_pull_pending");

    // No operator hold.
    let held: bool =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM agent_blackbox_holds WHERE device=?1)", [&dev], |r| r.get(0))?;
    push("no_hold", !held, "clear_held");

    let mark: i64 = conn
        .query_row("SELECT high_ticket_no FROM agent_blackbox_clear_mark WHERE device=?1", [&dev], |r| r.get(0))
        .optional()?
        .unwrap_or(0);
    let lifetime = req.lifetime_ms.clamp(60_000, MAX_CLEAR_TICKET_LIFETIME_MS);
    let body = match (&seal, checks.iter().all(|c| c.passed)) {
        (Some((chain, ..)), true) => Some(ClearTicketBody {
            schema: CLEAR_TICKET_SCHEMA.to_owned(),
            key_id: key_id.to_owned(),
            device: req.device,
            box_epoch: epoch,
            from_segment,
            through_segment: req.through_segment,
            through_chain: chain.clone(),
            ticket_no: mark.saturating_add(1),
            request_id: String::new(),
            issued_ms: now_ms,
            expires_ms: now_ms.saturating_add(lifetime),
        }),
        _ => None,
    };
    Ok(Plan { checks, body })
}

/// Run the checks and, when every one passes, issue ONE ticket: the high-water mark and the
/// audit row are committed first, then the ticket file is written for the gateway.
pub fn issue(conn: &Connection, state: &Path, inbox: &Path, req: &ClearRequest, now_ms: i64) -> Result<(Plan, Option<BlackboxClearTicket>)> {
    let key = load_key(state)?;
    let key_id = clear_key_id(&clear_public_key_hex(&key));
    let mut plan = check(conn, req, &key_id, now_ms)?;
    if !plan.passed() {
        return Ok((plan, None));
    }
    let Some(mut body) = plan.body.take() else { return Ok((plan, None)) };
    body.request_id = hex(&random::<16>()?);
    let ticket = sign_clear_ticket(body, &key).map_err(|e| Error::new(e.code()))?;
    let bytes = spud_proto::canonical::to_vec_serialize(&ticket).map_err(|_| Error::new("clear_encode"))?;
    let dev = req.device.to_string();
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let mark: i64 = tx
        .query_row("SELECT high_ticket_no FROM agent_blackbox_clear_mark WHERE device=?1", [&dev], |r| r.get(0))
        .optional()?
        .unwrap_or(0);
    let pending: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_blackbox_clears WHERE device=?1 AND state='pending' AND expires_ms>?2)",
        params![dev, now_ms],
        |r| r.get(0),
    )?;
    if ticket.body.ticket_no <= mark || pending {
        return Err(Error::new(if pending { "clear_pending" } else { "clear_mark_moved" }));
    }
    tx.execute(
        "INSERT INTO agent_blackbox_clear_mark(device, high_ticket_no) VALUES(?1,?2) \
         ON CONFLICT(device) DO UPDATE SET high_ticket_no=max(high_ticket_no, excluded.high_ticket_no)",
        params![dev, ticket.body.ticket_no],
    )?;
    tx.execute(
        "INSERT INTO agent_blackbox_clears(request_id, device, ticket_no, box_epoch, from_segment, through_segment, ticket, \
         state, created_ms, expires_ms, updated_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,'pending',?8,?9,?8)",
        params![
            ticket.body.request_id,
            dev,
            ticket.body.ticket_no,
            ticket.body.box_epoch,
            ticket.body.from_segment,
            ticket.body.through_segment,
            bytes,
            now_ms,
            ticket.body.expires_ms
        ],
    )?;
    crate::blackbox_pull::notify_work(&tx)?;
    tx.commit()?;
    write_ticket(inbox, &dev, &bytes)?;
    plan.body = Some(ticket.body.clone());
    Ok((plan, Some(ticket)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn write_ticket(inbox: &Path, device: &str, bytes: &[u8]) -> Result<()> {
    let path = inbox.join(format!("{device}.clear.json"));
    if crate::exchange::is_private_dir(inbox).map_err(|_| Error::new("pull_inbox_dir"))? {
        check_private_dir(inbox).map_err(|_| Error::new("pull_inbox_dir"))?;
        write_private_file_atomic(&path, bytes).map_err(|_| Error::new("pull_inbox_write"))?;
    } else {
        crate::exchange::check_shared_dir(inbox).map_err(|_| Error::new("pull_inbox_dir"))?;
        crate::exchange::write_shared_atomic(&path, bytes, || Ok(())).map_err(|_| Error::new("pull_inbox_write"))?;
    }
    Ok(())
}

/// Remove `<inbox>/<device>.clear.json` when it holds the ticket `request_id` (settled).
pub fn remove_clear_ticket(inbox: &Path, device: &str, request_id: &str) {
    let name = format!("{device}.clear.json");
    let Some(raw) = crate::blackbox_pull::read_ticket(inbox, &name, 8 * 1024) else { return };
    let limits = spud_proto::strict::Limits::with_max_bytes(8 * 1024);
    if let Ok(t) = spud_proto::from_slice::<BlackboxClearTicket>(&raw, &limits)
        && t.body.request_id == request_id
    {
        let _ = std::fs::remove_file(inbox.join(name));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests;
