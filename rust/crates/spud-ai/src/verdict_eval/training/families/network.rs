//! Network seeds: alerts of the flow collector (no machine answers for them) and events the
//! gateway device reports. Fixed codes and counts; neither carries free text beyond a list name.

use super::{Family, Scene, SeedFn, Seeded, Story, inside, port};
use crate::evidence_v2::{FlowAlert, GatewayEvent, MachineRole, SeedFacts, SeedKind};
use crate::verdict_eval::training::Ctx;
use std::net::{IpAddr, Ipv4Addr};

const NONE: &[MachineRole] = &[MachineRole::Gateway];
const GATEWAY: &[MachineRole] = &[MachineRole::Gateway];

fn f(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::FlowAlert, NONE, false, id, rule, seed, story, note)
}

fn g(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::GatewayEvent, GATEWAY, false, id, rule, seed, story, note)
}

/// The flow-alert families.
pub(super) fn flow_families() -> Vec<Family> {
    use Story::*;
    vec![
        f("flow-upload-backup-usual", 100706, large_upload, Usual, "A large upload to the same outside address every night: the backup; earlier cases closed."),
        f("flow-upload-first", 100706, large_upload, FirstTime, "A large upload to an outside address never seen: a person should look."),
        f("flow-upload-unshown", 100706, large_upload, Unshown, "A large upload with no baseline and no history shown: a person should look."),
        f("flow-new-device-usual", 100707, new_device, KnownNoise, "A phone joining the guest network, as several do each day; known noise."),
        f("flow-new-device-first", 100707, new_device, FirstTime, "A device never seen on the servers' network: a person should look."),
        f("flow-admin-path-first", 100705, admin_reach, FirstTime, "A new path to an administrative service: a person should look."),
        f("flow-admin-path-usual", 100705, admin_reach, Usual, "The administrator's machine reaches an administrative service as on most days."),
        f("flow-admin-from-untrusted", 100703, admin_reach, NetHarm, "A device on the guest network keeps trying an administrative service."),
        f("flow-sensitive-new-device", 100704, admin_reach, FirstTime, "A device never seen reaches a sensitive service: a person should look."),
        f("flow-scan-one-host", 100701, port_scan, NetHarm, "Many ports tried on one site machine in seconds."),
        f("flow-scan-one-port", 100702, host_sweep, NetHarm, "One port tried across many site machines in seconds."),
        f("flow-scan-checker-usual", 100702, host_sweep, Usual, "The site's own inventory checker sweeps one port every night; earlier cases closed."),
        f("flow-admin-sweep-first", 100708, host_sweep, FirstTime, "Something tried several administrative services in a row, never seen before: a person should look."),
        f("flow-listed-address", 100709, listed_address, NetHarm, "A site machine exchanged traffic with an address on a threat list."),
        f("flow-listed-address-reopened", 100709, listed_address, Reopened, "Earlier cases for this listed address were reopened: a person should look."),
        f("flow-odd-port-first", 100711, odd_port, FirstTime, "Outbound traffic on a port not used here before: a person should look."),
        f("flow-odd-port-untrusted", 100710, odd_port, NetHarm, "A device on the guest network sends steadily to an outside port not used here."),
    ]
}

/// The gateway-event families.
pub(super) fn gateway_families() -> Vec<Family> {
    use Story::*;
    vec![
        g("gw-blocked-known", 100760, blocked, KnownNoise, "The firewall blocks an incoming connection, as it does thousands of times a day; known noise."),
        g("gw-blocked-first", 100760, blocked, FirstTime, "The firewall blocks a connection to a port never tried before: a person should look."),
        g("gw-blocked-unshown", 100760, blocked, Unshown, "A blocked connection with no baseline and no history shown: a person should look."),
        g("gw-blocked-late-reply", 100760, late_reply, Explained, "The firewall blocks a packet shaped like a late reply between two of the site's machines."),
        g("gw-blocked-inside-try", 100760, inside_try, Unexplained, "The firewall blocks one site machine's try at another's service: a person should look."),
        g("gw-many-blocked-outside", 100761, blocked, Attack, "Many blocked tries between the same two hosts in seconds, from an outside address."),
        g("gw-many-blocked-reopened", 100761, blocked, Reopened, "Earlier cases of these blocked tries were reopened: a person should look."),
        g("gw-admin-try-first", 100703, admin_try, FirstTime, "The gateway reports a try at an administrative service from a device not trusted for it: a person should look."),
        g("gw-admin-try-differs", 100703, admin_try, Differs, "A try at an administrative service close to a usual binding, from another device: a person should look."),
        g("gw-rule-many-but-one", 100761, allowed_one, Usual, "The rule names many blocked tries but the event is one allowed connection seen every day.")
            .inconsistent(),
    ]
}

const NETS: [&str; 5] = ["office", "servers", "guests", "lab", "printers"];

fn net(ctx: &mut Ctx) -> String {
    NETS.get(ctx.rng.below(NETS.len())).copied().unwrap_or("office").to_owned()
}

fn count(ctx: &mut Ctx, lo: i64, hi: i64) -> u64 {
    u64::try_from(ctx.rng.range(lo, hi)).unwrap_or(1)
}

#[allow(clippy::too_many_arguments)]
fn flow(ctx: &mut Ctx, s: &Scene, kind: &str, words: &str, outbound: bool, port_no: Option<u16>, counts: Vec<(String, u64)>, list: Option<&str>) -> SeedFacts {
    let (src, dst) = if outbound { (s.inside, s.attacker) } else { (s.attacker, s.inside) };
    let list = list.map(|l| ctx.free("list", l));
    SeedFacts::FlowAlert(FlowAlert {
        kind: kind.into(),
        words: Some(words.into()),
        source_address: Some(src),
        destination_address: Some(dst),
        port: port_no,
        networks: vec![net(ctx)],
        counts,
        list,
        ..Default::default()
    })
}

/// A large upload leaving the site.
fn large_upload(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let counts = vec![("megabytes".into(), count(ctx, 800, 9000)), ("minutes".into(), count(ctx, 5, 60))];
    Seeded { facts: flow(ctx, s, "large_upload", "A large upload left the site.", true, Some(443), counts, None), phrase: "a large upload leaving the site".into() }
}

/// A device not seen before.
fn new_device(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let counts = vec![("connections".into(), count(ctx, 1, 40))];
    Seeded { facts: flow(ctx, s, "new_device", "A device not seen before appeared.", true, None, counts, None), phrase: "a device not seen before on the network".into() }
}

/// Something reaching an administrative service.
fn admin_reach(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let p = [22u16, 3389, 8006, 5900, 9090].get(ctx.rng.below(5)).copied().unwrap_or(22);
    let counts = vec![("connections".into(), count(ctx, 1, 30))];
    Seeded {
        facts: flow(ctx, s, "admin_service", "An administrative service was reached.", true, Some(p), counts, None),
        phrase: "a connection to an administrative service".into(),
    }
}

/// Many ports tried on one machine.
fn port_scan(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let counts = vec![("ports".into(), count(ctx, 60, 900)), ("seconds".into(), count(ctx, 5, 60))];
    Seeded { facts: flow(ctx, s, "port_scan", "Many ports were tried on one machine.", false, None, counts, None), phrase: "many ports tried on one machine".into() }
}

/// One port tried on many machines.
fn host_sweep(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let p = [22u16, 445, 80, 3389].get(ctx.rng.below(4)).copied().unwrap_or(22);
    let counts = vec![("machines".into(), count(ctx, 12, 200)), ("seconds".into(), count(ctx, 5, 90))];
    Seeded {
        facts: flow(ctx, s, "host_sweep", "One port was tried across many machines.", true, Some(p), counts, None),
        phrase: "one port tried across many machines".into(),
    }
}

/// Traffic with an address on a threat list.
fn listed_address(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let counts = vec![("connections".into(), count(ctx, 2, 300))];
    let list = ["threat-feed-a", "threat-feed-b", "site-blocklist"].get(ctx.rng.below(3)).copied().unwrap_or("threat-feed-a");
    Seeded {
        facts: flow(ctx, s, "listed_address", "Traffic touched an address on a threat list.", true, Some(443), counts, Some(list)),
        phrase: "traffic with an address on a threat list".into(),
    }
}

/// Outbound traffic on an unusual port.
fn odd_port(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let p = port(ctx);
    let counts = vec![("connections".into(), count(ctx, 3, 400)), ("minutes".into(), count(ctx, 5, 120))];
    Seeded { facts: flow(ctx, s, "unusual_port", "Outbound traffic used an unusual port.", true, Some(p), counts, None), phrase: "outbound traffic on an unusual port".into() }
}

fn gateway(ctx: &mut Ctx, s: &Scene, name: &str, action: &str, dport: u16) -> SeedFacts {
    SeedFacts::GatewayEvent(GatewayEvent {
        class: "firewall".into(),
        name: name.into(),
        category: Some("connection".into()),
        action: Some(action.into()),
        source_address: Some(s.source),
        destination_address: Some(if s.outside { s.inside } else { s.attacker }),
        source_port: Some(port(ctx)),
        destination_port: Some(dport),
        ips_signature_id: None,
        ..Default::default()
    })
}

/// A connection the firewall blocked.
fn blocked(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let p = [22u16, 23, 445, 3389, 8080].get(ctx.rng.below(5)).copied().unwrap_or(22);
    Seeded { facts: gateway(ctx, s, "block.inbound", "blocked", p), phrase: format!("a connection from {} blocked by the firewall", s.source) }
}

/// A block between two machines of the site.
fn between(ctx: &mut Ctx, s: &Scene, sport: u16, dport: u16) -> Seeded {
    let mut to = inside(ctx);
    if to == s.inside {
        // Below the range `inside` draws from.
        to = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    }
    let mut facts = gateway(ctx, s, "block.inbound", "blocked", dport);
    if let SeedFacts::GatewayEvent(e) = &mut facts {
        e.source_address = Some(s.inside);
        e.destination_address = Some(to);
        e.source_port = Some(sport);
    }
    Seeded { facts, phrase: "a connection between two inside addresses blocked by the firewall".into() }
}

/// A reply that came after the firewall forgot its connection: from a service to a client.
fn late_reply(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let service = [22u16, 443, 445].get(ctx.rng.below(3)).copied().unwrap_or(443);
    let client = port(ctx);
    between(ctx, s, service, client)
}

/// A client's try at another machine's service.
fn inside_try(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let service = [22u16, 443, 445].get(ctx.rng.below(3)).copied().unwrap_or(443);
    let client = port(ctx);
    between(ctx, s, client, service)
}

/// A try at an administrative service.
fn admin_try(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let p = [22u16, 8006, 9090].get(ctx.rng.below(3)).copied().unwrap_or(22);
    Seeded { facts: gateway(ctx, s, "admin.attempt", "blocked", p), phrase: format!("a try at an administrative service from {}", s.source) }
}

/// One allowed connection.
fn allowed_one(ctx: &mut Ctx, s: &Scene) -> Seeded {
    Seeded { facts: gateway(ctx, s, "allow.outbound", "allowed", 443), phrase: "one allowed outbound connection".into() }
}
