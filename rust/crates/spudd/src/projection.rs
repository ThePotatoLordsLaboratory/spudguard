//! Strict agent envelope projection. No native decoder exists here: endpoint
//! fields are retained as untrusted evidence, never elevated to native proof.
use crate::{Error, Result, gateway::Enrollment};
use serde::Deserialize;
use spud_detect::{Delivery, Event, Fact, Id};
use spud_proto::{Map, Value, types::EventId};
use spud_wire::msg::WireEvent;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    source: String,
    route: String,
    event_id: EventId,
    observed_ms: i64,
    data: Map,
}
pub(crate) struct Projection {
    pub event: Event,
    pub id: String,
    pub health: bool,
}
pub(crate) fn project(e: &Enrollment, wire: &WireEvent) -> Result<Projection> {
    let r = &wire.record;
    let bytes = spud_proto::canonical::v2::to_vec(
        &r.body,
        &spud_proto::canonical::v2::V2Limits { max_bytes: 16 * 1024, ..Default::default() },
    )
    .map_err(|_| Error::new("agent_envelope"))?;
    let env: Envelope = spud_proto::from_slice(
        &bytes,
        &spud_proto::strict::Limits {
            max_bytes: 16 * 1024,
            max_depth: 12,
            max_string_bytes: 8192,
            max_container_items: 256,
            max_total_values: 2048,
            allow_floats: false,
        },
    )
    .map_err(|_| Error::new("agent_envelope"))?;
    let health = env.source == "health";
    if env.schema != "spudguard.agent.event.v1"
        || !matches!(env.route.as_str(), "alert" | "retain_only")
        || env.source != r.source
        || env.observed_ms != r.observed_ms
        || r.observed_ms < 0
        || r.received_ms != r.observed_ms
        || r.cursor.as_deref() != Some(env.event_id.as_str())
        || r.boot_id.is_some()
        || r.truncated
        || r.gap != (env.source == "gap")
        || (health && env.route != "retain_only")
    {
        return Err(Error::new("agent_outer_provenance"));
    }
    let floor = *e.sources.get(&env.source).ok_or(Error::new("source_not_enrolled"))?;
    let basis = spud_proto::map_of([
        ("data", Value::Object(env.data.clone())),
        ("schema", Value::from(env.schema)),
        ("source", Value::from(env.source.as_str())),
    ]);
    if EventId::from_digest(&spud_proto::digest::digest_map(&basis)) != env.event_id {
        return Err(Error::new("agent_event_id"));
    }
    if health {
        let rich = env.data.get("rich") == Some(&Value::Bool(true));
        if bytes.len() > if rich { 4096 } else { 1024 } {
            return Err(Error::new("health_bytes"));
        }
        if let Some(channel) = env.data.get("channel")
            && channel.as_str() != Some("health")
        {
            return Err(Error::new("health_channel"));
        }
    } else if env.data.get("channel").and_then(Value::as_str) == Some("health") {
        return Err(Error::new("source_channel_conflict"));
    }
    // A digest reduced to 128 bits is only a detector-local correlation ID.
    // The full event ID and full record digest remain UNIQUE in durable evidence.
    let digest = spud_proto::digest::sha256_hex(env.event_id.as_str().as_bytes()).to_bytes();
    let mut short = [0u8; 16];
    short.copy_from_slice(digest.get(..16).ok_or(Error::new("agent_event_id"))?);
    Ok(Projection {
        id: env.event_id.as_str().to_owned(),
        health,
        event: Event {
            epoch: e.epoch as u64,
            boot: e.boot,
            sequence: wire.seq as u64,
            event_id: Id(short),
            event_seconds: (env.observed_ms / 1000) as u64,
            cursor: wire.seq as u64,
            dropped: 0,
            target: e.target,
            vantage: e.vantage,
            severity: floor,
            native_context_verified: false,
            delivery: Delivery::Spooled,
            fact: if health { Fact::Heartbeat } else { Fact::Context },
        },
    })
}
