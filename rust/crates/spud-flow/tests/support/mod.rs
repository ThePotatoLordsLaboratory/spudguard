//! Shared helpers for the integration tests: a tiny independent packet builder and a collector rig.
//!
//! (`tests/common/vectors.rs` is another agent's golden-vector module; this file does not touch it.)
#![allow(dead_code)]

use spud_flow::collector::Outcome;
use spud_flow::config::FlowConfig;
use spud_flow::{Collector, Datagram};
use std::net::SocketAddr;

pub const EXPORT_SECS: u32 = 1_793_580_000;

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

pub fn peer() -> SocketAddr {
    addr("192.0.2.10:2055")
}

pub fn cfg() -> FlowConfig {
    FlowConfig {
        allowed_exporters: vec!["192.0.2.0/24".parse().unwrap(), "198.51.100.0/24".parse().unwrap(), "127.0.0.0/8".parse().unwrap()],
        ..Default::default()
    }
}

/// A collector plus an injected clock.
pub struct Rig {
    pub c: Collector,
    pub now: u64,
}

impl Rig {
    pub fn new() -> Self {
        Rig { c: Collector::new(cfg()).unwrap(), now: 10_000 }
    }

    pub fn with(cfg: FlowConfig) -> Self {
        Rig { c: Collector::new(cfg).unwrap(), now: 10_000 }
    }

    pub fn advance(&mut self, ms: u64) {
        self.now += ms;
    }

    pub fn send(&mut self, from: SocketAddr, bytes: &[u8]) -> Outcome {
        let dg = Datagram { payload: bytes, peer: from, listener: 0, mono_ms: self.now, wall_ns: self.now * 1_000_000 };
        self.c.process(&dg)
    }

    pub fn send_listener(&mut self, from: SocketAddr, listener: u32, bytes: &[u8]) -> Outcome {
        let dg = Datagram { payload: bytes, peer: from, listener, mono_ms: self.now, wall_ns: self.now * 1_000_000 };
        self.c.process(&dg)
    }

    pub fn go(&mut self, bytes: &[u8]) -> Outcome {
        self.send(peer(), bytes)
    }
}

#[derive(Clone, Copy)]
pub struct Fld {
    pub ie: u16,
    pub len: u16,
    pub pen: Option<u32>,
}

pub const fn f(ie: u16, len: u16) -> Fld {
    Fld { ie, len, pen: None }
}

pub const fn fe(ie: u16, len: u16, pen: u32) -> Fld {
    Fld { ie, len, pen: Some(pen) }
}

pub fn be16(v: u16) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn be32(v: u32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn set(id: u16, body: &[u8]) -> Vec<u8> {
    let mut s = be16(id);
    s.extend(be16((body.len() + 4) as u16));
    s.extend_from_slice(body);
    s
}

fn ipfix_fields(out: &mut Vec<u8>, fields: &[Fld]) {
    for fl in fields {
        match fl.pen {
            Some(pen) => {
                out.extend(be16(fl.ie | 0x8000));
                out.extend(be16(fl.len));
                out.extend(be32(pen));
            }
            None => {
                out.extend(be16(fl.ie));
                out.extend(be16(fl.len));
            }
        }
    }
}

pub fn ipfix_tpl_record(id: u16, fields: &[Fld]) -> Vec<u8> {
    let mut r = be16(id);
    r.extend(be16(fields.len() as u16));
    ipfix_fields(&mut r, fields);
    r
}

pub fn ipfix_tpl_set(id: u16, fields: &[Fld]) -> Vec<u8> {
    set(2, &ipfix_tpl_record(id, fields))
}

pub fn ipfix_opt_tpl_set(id: u16, scope: &[Fld], opts: &[Fld]) -> Vec<u8> {
    let mut r = be16(id);
    r.extend(be16((scope.len() + opts.len()) as u16));
    r.extend(be16(scope.len() as u16));
    ipfix_fields(&mut r, scope);
    ipfix_fields(&mut r, opts);
    set(3, &r)
}

pub fn ipfix(seq: u32, domain: u32, sets: &[Vec<u8>]) -> Vec<u8> {
    ipfix_at(EXPORT_SECS, seq, domain, sets)
}

pub fn ipfix_at(export: u32, seq: u32, domain: u32, sets: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = sets.concat();
    let mut m = be16(10);
    m.extend(be16((16 + body.len()) as u16));
    m.extend(be32(export));
    m.extend(be32(seq));
    m.extend(be32(domain));
    m.extend(body);
    m
}

pub fn v9_tpl_set(id: u16, fields: &[Fld]) -> Vec<u8> {
    let mut r = be16(id);
    r.extend(be16(fields.len() as u16));
    for fl in fields {
        r.extend(be16(fl.ie));
        r.extend(be16(fl.len));
    }
    set(0, &r)
}

/// v9 options template: scope descriptors then option descriptors, lengths in bytes.
pub fn v9_opt_tpl_set(id: u16, scope: &[(u16, u16)], opts: &[(u16, u16)]) -> Vec<u8> {
    let mut r = be16(id);
    r.extend(be16((scope.len() * 4) as u16));
    r.extend(be16((opts.len() * 4) as u16));
    for (t, l) in scope.iter().chain(opts.iter()) {
        r.extend(be16(*t));
        r.extend(be16(*l));
    }
    set(1, &r)
}

pub fn v9(count: u16, uptime: u32, export: u32, seq: u32, source: u32, sets: &[Vec<u8>]) -> Vec<u8> {
    let mut m = be16(9);
    m.extend(be16(count));
    m.extend(be32(uptime));
    m.extend(be32(export));
    m.extend(be32(seq));
    m.extend(be32(source));
    for s in sets {
        m.extend_from_slice(s);
    }
    m
}

/// The REA spec's canonical fixture layout: template 256 with IE 8,12,7,11,4,1,2,56.
pub fn canonical_fields() -> Vec<Fld> {
    vec![f(8, 4), f(12, 4), f(7, 2), f(11, 2), f(4, 1), f(1, 8), f(2, 8), f(56, 6)]
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_record(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, proto: u8, bytes: u64, pkts: u64, mac: [u8; 6]) -> Vec<u8> {
    let mut r = Vec::new();
    r.extend_from_slice(&src);
    r.extend_from_slice(&dst);
    r.extend(be16(sport));
    r.extend(be16(dport));
    r.push(proto);
    r.extend_from_slice(&bytes.to_be_bytes());
    r.extend_from_slice(&pkts.to_be_bytes());
    r.extend_from_slice(&mac);
    r
}

pub fn spec_record() -> Vec<u8> {
    canonical_record([198, 51, 100, 10], [203, 0, 113, 20], 12345, 443, 6, 1000, 10, [2, 0, 0, 0, 0, 1])
}

/// Template set (40 bytes) + one-record data set with one zero pad byte (40 bytes) = 96-byte message.
pub fn canonical_message(seq: u32) -> Vec<u8> {
    let mut rec = spec_record();
    rec.push(0);
    ipfix(seq, 1, &[ipfix_tpl_set(256, &canonical_fields()), set(256, &rec)])
}

/// Data-only message for the canonical template.
pub fn canonical_data(seq: u32, records: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = records.concat();
    ipfix(seq, 1, &[set(256, &body)])
}


#[allow(dead_code)]
pub fn optional_filesystem() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/dev/shm")
        .unwrap()
}
