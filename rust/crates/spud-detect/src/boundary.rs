//! Strict proto boundary. Device/enrollment/arrival/delivery/native provenance
//! cannot be accepted from JSON. The parent supplies those trusted attributes.
use crate::{Delivery, Error, Event, Fact, Id, Level, MAX_EVENT_BYTES};
use serde::Deserialize;

pub const EVENT_SCHEMA: &str = "spudguard.detect.input.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEvent {
    schema: String,
    epoch: u64,
    boot: Id,
    sequence: u64,
    event_id: Id,
    event_seconds: u64,
    cursor: u64,
    dropped: u64,
    target: Id,
    vantage: Id,
    severity: Level,
    fact: Fact,
}

/// Fixed-size output; raw text is rejected, never logged, retained or reflected.
/// Strict parser budgets apply BEFORE its first allocation. Error strings are
/// fixed codes; proto errors (which may contain input) never escape.
pub fn parse_event(bytes: &[u8], delivery: Delivery, native_context_verified: bool) -> Result<Event, Error> {
    let limits = spud_proto::strict::Limits {
        max_bytes: MAX_EVENT_BYTES,
        max_depth: 6,
        max_string_bytes: 64,
        max_container_items: 32,
        max_total_values: 256,
        allow_floats: false,
    };
    let wire: WireEvent = spud_proto::from_slice(bytes, &limits).map_err(|_| Error::Boundary)?;
    if wire.schema != EVENT_SCHEMA {
        return Err(Error::Boundary);
    }
    let event = Event {
        epoch: wire.epoch,
        boot: wire.boot,
        sequence: wire.sequence,
        event_id: wire.event_id,
        event_seconds: wire.event_seconds,
        cursor: wire.cursor,
        dropped: wire.dropped,
        target: wire.target,
        vantage: wire.vantage,
        severity: wire.severity,
        fact: wire.fact,
        delivery,
        native_context_verified,
    };
    if matches!(event.fact, Fact::Heartbeat) && bytes.len() > crate::MAX_HEARTBEAT_BYTES {
        return Err(Error::Boundary);
    }
    validate_event(&event)?;
    Ok(event)
}

pub(crate) fn validate_event(event: &Event) -> Result<(), Error> {
    // Keep window arithmetic and time differences within the v2 integer domain.
    if event.sequence == 0 || event.event_seconds > i64::MAX as u64 {
        return Err(Error::Event);
    }
    Ok(())
}
