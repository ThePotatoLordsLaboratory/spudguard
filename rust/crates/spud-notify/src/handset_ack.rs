//! One-time handset acknowledgement codes: issue, verify once, and hand the verified receipts to
//! [`crate::backlog`] (TEST-PROGRAM I-13).
//!
//! ```text
//! issue_challenge ──code──▶ message ──▶ phone ──▶ ack channel ──▶ record_handset_receipt
//!        │ salted digest                                                   │ once
//!        └───────────────────────▶ handset_ack_challenges ◀────────────────┘
//!                                          │ verified_receipts
//!                                          ▼
//!                  VerifiedReceipts::to_ack_evidence ──▶ backlog::project
//! ```
//!
//! Rules:
//! - A code is 128 random bits, bound to one event, valid for a bounded time and accepted once.
//!   [`IssuedChallenge`] is the only place it exists; the database gets a salted SHA-256 digest.
//! - A provider's answer is never a receipt, whatever code it carries.
//! - Every refusal is one of [`ReceiptRefusal`], counted in the database. Neither the code received
//!   nor the one expected appears in an error, a counter or `Debug`.
//! - An acknowledgement is telemetry ([`Authority::None`]): never an approval, never an action.
//! - No network and no clock here: the caller delivers the code, polls the acknowledgement channel
//!   and passes its own `now`.
//! - Memory and rows are bounded: at most [`MAX_CHALLENGES`] challenges wait, and as many answered
//!   and as many retired ones are kept ([`MAX_ROWS`] in all). The counters outlive the rows.
//!
//! The ledger keeps its own two tables, created on first use in whatever database the caller opens.
//! It does not touch the outbox tables, so it does not know whether a notification was ever sent:
//! [`crate::backlog::project`] checks that, and refuses a verified receipt the outbox contradicts.

use crate::backlog::{
    AckChallenge, AckCode, AckEvidence, CLOCK_TOLERANCE_SECONDS, HandsetReceipt, MAX_CHALLENGES, ReceiptSource,
};
use crate::error::{NotifyError, Result};
use crate::outbox::MAX_ATTEMPTS;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest as _, Sha256};
use spud_proto::types::EventId;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Shortest life of a code.
pub const MIN_TTL_SECONDS: u32 = 30;
/// Life of a code unless the caller says otherwise.
pub const DEFAULT_TTL_SECONDS: u32 = 3_600;
/// Longest life of a code.
pub const MAX_TTL_SECONDS: u32 = 86_400;
/// Most codes waiting for one event: one for each time the outbox may send it. A code is not kept,
/// so a second attempt cannot repeat the first one's.
pub const MAX_PER_EVENT: i64 = MAX_ATTEMPTS;
/// Most rows the ledger ever holds.
pub const MAX_ROWS: usize = 3 * MAX_CHALLENGES;

/// The ledger's tables. `state` is `active`, `consumed` (answered) or `retired` (expired, or the
/// event was answered with another code).
pub const DDL: &str = "
      CREATE TABLE IF NOT EXISTS handset_ack_challenges(
        id INTEGER PRIMARY KEY, event_id TEXT NOT NULL,
        salt BLOB NOT NULL CHECK(typeof(salt)='blob' AND length(salt)=16),
        digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),
        issued_at REAL NOT NULL, expires_at REAL NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('active','consumed','retired')),
        received_at REAL, CHECK((state='consumed') = (received_at IS NOT NULL)));
      CREATE TABLE IF NOT EXISTS handset_ack_counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
    ";

const ISSUED: &str = "issued";
const ACKNOWLEDGED: &str = "acknowledged";

/// What an acknowledgement authorizes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Authority {
    /// Nothing.
    #[default]
    None,
}

/// Why a receipt does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptRefusal {
    /// The event has a challenge and this is not its code.
    WrongCode,
    /// A code of this ledger, issued for another event.
    WrongEvent,
    /// The right code, too late.
    Expired,
    /// The right code of an event that is already acknowledged.
    Replayed,
    /// It came from the publishing side.
    ProviderSourced,
    /// Its time is not a time, or lies before the challenge or in the future; or the clock cannot
    /// say.
    InvalidClock,
    /// The ledger has no challenge for the event.
    UnknownEvent,
}

impl ReceiptRefusal {
    /// Every refusal.
    pub const ALL: [ReceiptRefusal; 7] = [
        ReceiptRefusal::WrongCode,
        ReceiptRefusal::WrongEvent,
        ReceiptRefusal::Expired,
        ReceiptRefusal::Replayed,
        ReceiptRefusal::ProviderSourced,
        ReceiptRefusal::InvalidClock,
        ReceiptRefusal::UnknownEvent,
    ];

    /// Stable code; also the counter's name.
    pub fn code(self) -> &'static str {
        match self {
            ReceiptRefusal::WrongCode => "wrong_code",
            ReceiptRefusal::WrongEvent => "wrong_event",
            ReceiptRefusal::Expired => "expired",
            ReceiptRefusal::Replayed => "replayed",
            ReceiptRefusal::ProviderSourced => "provider_sourced",
            ReceiptRefusal::InvalidClock => "invalid_clock",
            ReceiptRefusal::UnknownEvent => "unknown_event",
        }
    }
}

/// What became of one receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptVerdict {
    /// It acknowledges its event; the code is now used up.
    Acknowledged {
        /// Whole seconds from issuing the code to receiving it.
        latency_seconds: u64,
    },
    /// It does not count.
    Refused(ReceiptRefusal),
}

/// A code to put into the notification of one event. Not stored anywhere else: once this is
/// dropped the code is gone. `Debug` does not print it.
#[derive(Clone, Debug, PartialEq)]
pub struct IssuedChallenge {
    /// The event.
    pub event_id: EventId,
    /// The code ([`AckCode::expose`] for the message).
    pub code: AckCode,
    /// When it was issued.
    pub issued_at: f64,
    /// From this time on it is refused.
    pub expires_at: f64,
}

// ---------------------------------------------------------------- secrets

/// The code comes from two v4 UUIDs: 244 bits from the operating system's generator, the only
/// source of random bytes the manifest offers. Hashed, because six bits of a UUID are fixed.
fn new_code() -> Result<AckCode> {
    let mut h = Sha256::new();
    h.update(b"spudguard.handset-ack.code.v1\0");
    for _ in 0..2 {
        h.update(Zeroizing::new(uuid::Uuid::new_v4().into_bytes()).as_slice());
    }
    let full: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
    let mut text = Zeroizing::new(hex::encode(full.as_slice()));
    text.truncate(32);
    Ok(AckCode::new(&text)?)
}

fn digest(salt: &[u8; 16], event_id: &str, code: &AckCode) -> [u8; 32] {
    let mut h = Sha256::new();
    // The salt has a fixed length and the others contain no NUL, so the split is unambiguous.
    h.update(b"spudguard.handset-ack.ledger.v1\0");
    h.update(salt);
    h.update(event_id.as_bytes());
    h.update([0]);
    h.update(code.expose().as_bytes());
    h.finalize().into()
}

/// Compares all 32 bytes whatever they hold (`subtle` is not a dependency of this crate).
fn same_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let difference = a.iter().zip(b).fold(0u8, |d, (x, y)| std::hint::black_box(d | (x ^ y)));
    difference == 0
}

// ----------------------------------------------------------------- storage

/// Create the ledger's tables. Idempotent; [`ChallengeLedger::issue_challenge`] and
/// [`record_handset_receipt`] do it themselves.
pub fn initialize(conn: &Connection) -> Result<()> {
    Ok(conn.execute_batch(DDL)?)
}

fn initialized(conn: &Connection) -> Result<bool> {
    let tables: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table' \
         AND name IN ('handset_ack_challenges','handset_ack_counters')",
        [],
        |r| r.get(0),
    )?;
    Ok(tables == 2)
}

fn count(conn: &Connection, name: &'static str) -> Result<()> {
    conn.execute(
        "INSERT INTO handset_ack_counters VALUES(?1,1) ON CONFLICT(name) DO UPDATE SET value=value+1",
        [name],
    )?;
    Ok(())
}

fn is_time(t: f64) -> bool {
    t.is_finite() && t >= 0.0
}

/// Expiry is recorded, so that a clock set back later does not revive a code.
fn retire_expired(tx: &Connection, now: f64) -> Result<()> {
    tx.execute("UPDATE handset_ack_challenges SET state='retired' WHERE state='active' AND expires_at<=?1", [now])?;
    Ok(())
}

// ----------------------------------------------------------------- issuing

/// How long codes live and how many may wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChallengeLedger {
    ttl_seconds: u32,
    max_active: usize,
}

impl Default for ChallengeLedger {
    fn default() -> Self {
        ChallengeLedger { ttl_seconds: DEFAULT_TTL_SECONDS, max_active: MAX_CHALLENGES }
    }
}

impl ChallengeLedger {
    /// `ttl_seconds` within [`MIN_TTL_SECONDS`]..=[`MAX_TTL_SECONDS`], `max_active` within
    /// 1..=[`MAX_CHALLENGES`]; otherwise `handset_ack_policy`.
    pub fn new(ttl_seconds: u32, max_active: usize) -> Result<Self> {
        if (MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl_seconds) && (1..=MAX_CHALLENGES).contains(&max_active) {
            Ok(ChallengeLedger { ttl_seconds, max_active })
        } else {
            Err(NotifyError::rejected("handset_ack_policy"))
        }
    }

    /// Issue a code for one notification of `event_id`.
    ///
    /// A waiting code is never dropped to make room. Errors: `invalid_notification_time`,
    /// `handset_ack_already_acknowledged`, `handset_ack_event_budget` ([`MAX_PER_EVENT`] codes of
    /// this event wait), `handset_ack_active_budget`, storage failures.
    pub fn issue_challenge(&self, conn: &mut Connection, event_id: &EventId, now: f64) -> Result<IssuedChallenge> {
        let expires_at = now + f64::from(self.ttl_seconds);
        // The second test refuses a time so large that the sum loses the addend.
        if !is_time(now) || expires_at <= now {
            return Err(NotifyError::rejected("invalid_notification_time"));
        }
        initialize(conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        retire_expired(&tx, now)?;
        // A challenge "from the future" was issued under a wrong clock. Keeping it would hold its
        // place until that future comes.
        tx.execute(
            "UPDATE handset_ack_challenges SET state='retired' WHERE state='active' AND issued_at>?1",
            [now + CLOCK_TOLERANCE_SECONDS],
        )?;
        let (active, of_event, answered): (i64, i64, i64) = tx.query_row(
            "SELECT count(*) FILTER (WHERE state='active'),\
             count(*) FILTER (WHERE state='active' AND event_id=?1),\
             count(*) FILTER (WHERE state='consumed' AND event_id=?1) FROM handset_ack_challenges",
            [event_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let refusal = if answered > 0 {
            Some("handset_ack_already_acknowledged")
        } else if of_event >= MAX_PER_EVENT {
            Some("handset_ack_event_budget")
        } else if usize::try_from(active).unwrap_or(usize::MAX) >= self.max_active {
            Some("handset_ack_active_budget")
        } else {
            None
        };
        if let Some(code) = refusal {
            // What was retired stays retired.
            tx.commit()?;
            return Err(NotifyError::rejected(code));
        }
        for state in ["consumed", "retired"] {
            tx.execute(
                "DELETE FROM handset_ack_challenges WHERE state=?1 AND id NOT IN \
                 (SELECT id FROM handset_ack_challenges WHERE state=?1 ORDER BY id DESC LIMIT ?2)",
                params![state, MAX_CHALLENGES as i64],
            )?;
        }
        let code = new_code()?;
        let salt = *uuid::Uuid::new_v4().as_bytes();
        tx.execute(
            "INSERT INTO handset_ack_challenges(event_id,salt,digest,issued_at,expires_at,state) \
             VALUES(?1,?2,?3,?4,?5,'active')",
            params![event_id.as_str(), salt, digest(&salt, event_id.as_str(), &code), now, expires_at],
        )?;
        count(&tx, ISSUED)?;
        tx.commit()?;
        Ok(IssuedChallenge { event_id: event_id.clone(), code, issued_at: now, expires_at })
    }
}

// --------------------------------------------------------------- verifying

struct Hit {
    id: i64,
    active: bool,
    issued_at: f64,
    expires_at: f64,
}

/// Judge one receipt, use up its code if it is right, and count what became of it.
///
/// `receipt.source` must be what the caller knows about the channel, never what the receipt says.
/// Text that is not a code at all ([`AckCode::new`] refuses it) cannot reach this function.
///
/// The code is compared with every challenge, so that a code of another event is told apart from a
/// guess; the caller must not answer the sender with the difference. Errors: storage failures only.
pub fn record_handset_receipt(conn: &mut Connection, receipt: &HandsetReceipt, now: f64) -> Result<ReceiptVerdict> {
    initialize(conn)?;
    // Immediate: two pollers with the same receipt must not both find the code unused.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let verdict = match judge(&tx, receipt, now)? {
        Ok(latency_seconds) => {
            count(&tx, ACKNOWLEDGED)?;
            ReceiptVerdict::Acknowledged { latency_seconds }
        }
        Err(why) => {
            count(&tx, why.code())?;
            ReceiptVerdict::Refused(why)
        }
    };
    tx.commit()?;
    Ok(verdict)
}

fn judge(tx: &Connection, receipt: &HandsetReceipt, now: f64) -> Result<std::result::Result<u64, ReceiptRefusal>> {
    if receipt.source != ReceiptSource::Handset {
        return Ok(Err(ReceiptRefusal::ProviderSourced));
    }
    let received_at = receipt.received_at;
    if !is_time(now) || !is_time(received_at) || received_at > now + CLOCK_TOLERANCE_SECONDS {
        return Ok(Err(ReceiptRefusal::InvalidClock));
    }
    retire_expired(tx, now)?;

    let (mut hit, mut other_event, mut event_known, mut answered) = (None, false, false, false);
    {
        let mut stmt = tx.prepare(
            "SELECT id,event_id,salt,digest,state,issued_at,expires_at FROM handset_ack_challenges ORDER BY id",
        )?;
        let mut rows = stmt.query([])?;
        // No early exit: the work does not depend on which challenge matches.
        while let Some(r) = rows.next()? {
            let event_id: String = r.get(1)?;
            let matches = same_digest(&digest(&r.get(2)?, &event_id, &receipt.code), &r.get(3)?);
            let state: String = r.get(4)?;
            let same_event = event_id == receipt.event_id;
            event_known |= same_event;
            answered |= same_event && state == "consumed";
            other_event |= matches && !same_event;
            if matches && same_event {
                hit =
                    Some(Hit { id: r.get(0)?, active: state == "active", issued_at: r.get(5)?, expires_at: r.get(6)? });
            }
        }
    }
    let Some(hit) = hit else {
        return Ok(Err(if other_event {
            ReceiptRefusal::WrongEvent
        } else if event_known {
            ReceiptRefusal::WrongCode
        } else {
            ReceiptRefusal::UnknownEvent
        }));
    };
    if answered {
        return Ok(Err(ReceiptRefusal::Replayed));
    }
    if !hit.active || received_at >= hit.expires_at {
        return Ok(Err(ReceiptRefusal::Expired));
    }
    if received_at < hit.issued_at || now + CLOCK_TOLERANCE_SECONDS < hit.issued_at {
        return Ok(Err(ReceiptRefusal::InvalidClock));
    }
    let used = tx.execute(
        "UPDATE handset_ack_challenges SET state='consumed',received_at=?1 WHERE id=?2 AND state='active'",
        params![received_at, hit.id],
    )?;
    if used != 1 {
        return Ok(Err(ReceiptRefusal::Replayed));
    }
    // The event is acknowledged; its other codes have nothing left to say.
    tx.execute(
        "UPDATE handset_ack_challenges SET state='retired' WHERE state='active' AND event_id=?1",
        [&receipt.event_id],
    )?;
    // The life of a code bounds the difference (at most MAX_TTL_SECONDS).
    Ok(Ok((received_at - hit.issued_at) as u64))
}

// -------------------------------------------------------------- projection

/// The receipts this ledger verified, in the form [`crate::backlog::project`] takes.
///
/// The ledger does not know the codes any more. Each verified receipt therefore gets a fresh random
/// stand-in, the same in its challenge and in its receipt: the two match by construction, because
/// the real match was made in [`record_handset_receipt`]. Event and times are the real ones.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VerifiedReceipts {
    challenges: Vec<AckChallenge>,
    receipts: Vec<HandsetReceipt>,
}

impl VerifiedReceipts {
    /// The evidence for [`crate::backlog::project`].
    pub fn to_ack_evidence(&self) -> AckEvidence<'_> {
        AckEvidence { challenges: &self.challenges, receipts: &self.receipts }
    }

    /// How many receipts.
    pub fn len(&self) -> usize {
        self.receipts.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.receipts.is_empty()
    }
}

/// The newest verified receipts, at most [`MAX_CHALLENGES`] (a projection takes no more). Reads
/// only; a database without a ledger has none.
pub fn verified_receipts(conn: &Connection) -> Result<VerifiedReceipts> {
    let mut out = VerifiedReceipts::default();
    if !initialized(conn)? {
        return Ok(out);
    }
    let mut stmt = conn.prepare(
        "SELECT event_id,issued_at,received_at FROM handset_ack_challenges WHERE state='consumed' \
         ORDER BY id DESC LIMIT ?1",
    )?;
    let mut rows = stmt.query([MAX_CHALLENGES as i64])?;
    while let Some(r) = rows.next()? {
        let event_id = EventId::parse(&r.get::<_, String>(0)?)?;
        let stand_in = new_code()?;
        out.challenges.push(AckChallenge::issue(&event_id, &stand_in, r.get(1)?)?);
        out.receipts.push(HandsetReceipt {
            source: ReceiptSource::Handset,
            event_id: event_id.as_str().to_owned(),
            code: stand_in,
            received_at: r.get(2)?,
        });
    }
    Ok(out)
}

/// What the ledger has seen since it was created.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LedgerCounts {
    /// Always [`Authority::None`].
    pub authority: Authority,
    /// Codes issued.
    pub issued: u64,
    /// Receipts that acknowledged an event (one per event).
    pub acknowledged: u64,
    /// Refused receipts by [`ReceiptRefusal::code`]; every refusal is present.
    pub refused: BTreeMap<&'static str, u64>,
}

/// Read the counters.
pub fn counts(conn: &Connection) -> Result<LedgerCounts> {
    let known = initialized(conn)?;
    let read = |name: &'static str| -> Result<u64> {
        if !known {
            return Ok(0);
        }
        let n: Option<i64> =
            conn.query_row("SELECT value FROM handset_ack_counters WHERE name=?1", [name], |r| r.get(0)).optional()?;
        Ok(n.and_then(|n| u64::try_from(n).ok()).unwrap_or(0))
    };
    let mut refused = BTreeMap::new();
    for why in ReceiptRefusal::ALL {
        refused.insert(why.code(), read(why.code())?);
    }
    Ok(LedgerCounts { authority: Authority::None, issued: read(ISSUED)?, acknowledged: read(ACKNOWLEDGED)?, refused })
}

#[cfg(test)]
mod tests;
