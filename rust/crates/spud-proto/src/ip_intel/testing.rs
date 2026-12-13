//! Test-only MaxMind DB writer: builds small, valid synthetic databases from the format
//! specification so the reader is tested end to end without any real database file.

use std::net::IpAddr;

/// A value to encode.
#[derive(Clone, Debug)]
pub enum W {
    Str(&'static str),
    Double(f64),
    Float(f32),
    U16(u16),
    U32(u32),
    U64(u64),
    Bool(bool),
    Map(Vec<(&'static str, W)>),
    Array(Vec<W>),
    /// A pointer to a data-section offset, in the shortest form.
    Ptr(usize),
    /// A pointer in the 32-bit form.
    Ptr32(usize),
    /// Bytes written as they are (for hostile records).
    Raw(Vec<u8>),
}

fn ctrl(out: &mut Vec<u8>, ty: u8, size: usize) {
    let (bits, extra): (u8, Vec<u8>) = if size < 29 {
        (size as u8, vec![])
    } else if size < 285 {
        (29, vec![(size - 29) as u8])
    } else {
        let s = size - 285;
        (30, vec![(s >> 8) as u8, s as u8])
    };
    if ty <= 7 {
        out.push((ty << 5) | bits);
    } else {
        out.push(bits);
        out.push(ty - 7);
    }
    out.extend(extra);
}

fn uint_bytes(n: u64) -> Vec<u8> {
    let b = n.to_be_bytes();
    let skip = b.iter().take_while(|x| **x == 0).count();
    b[skip..].to_vec()
}

/// Encode `w` at the end of `out`.
pub fn encode(out: &mut Vec<u8>, w: &W) {
    match w {
        W::Str(s) => {
            ctrl(out, 2, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        W::Double(d) => {
            ctrl(out, 3, 8);
            out.extend_from_slice(&d.to_bits().to_be_bytes());
        }
        W::Float(f) => {
            ctrl(out, 15, 4);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        W::U16(n) => {
            let b = uint_bytes(u64::from(*n));
            ctrl(out, 5, b.len());
            out.extend(b);
        }
        W::U32(n) => {
            let b = uint_bytes(u64::from(*n));
            ctrl(out, 6, b.len());
            out.extend(b);
        }
        W::U64(n) => {
            let b = uint_bytes(*n);
            ctrl(out, 9, b.len());
            out.extend(b);
        }
        W::Bool(b) => ctrl(out, 14, usize::from(*b)),
        W::Map(members) => {
            ctrl(out, 7, members.len());
            for (k, v) in members {
                encode(out, &W::Str(k));
                encode(out, v);
            }
        }
        W::Array(items) => {
            ctrl(out, 11, items.len());
            for v in items {
                encode(out, v);
            }
        }
        W::Ptr(off) => {
            let off = *off;
            if off < 2048 {
                out.push(0x20 | ((off >> 8) as u8 & 7));
                out.push(off as u8);
            } else if off < 2048 + (1 << 19) {
                let v = off - 2048;
                out.push(0x20 | (1 << 3) | ((v >> 16) as u8 & 7));
                out.push((v >> 8) as u8);
                out.push(v as u8);
            } else {
                let v = off - 526_336;
                out.push(0x20 | (2 << 3) | ((v >> 24) as u8 & 7));
                out.extend_from_slice(&(v as u32).to_be_bytes()[1..]);
            }
        }
        W::Ptr32(off) => {
            out.push(0x20 | (3 << 3));
            out.extend_from_slice(&(*off as u32).to_be_bytes());
        }
        W::Raw(b) => out.extend_from_slice(b),
    }
}

#[derive(Clone, Copy, Debug)]
enum Child {
    Empty,
    Node(usize),
    Data(usize),
}

/// A database under construction.
pub struct Builder {
    ip_version: u16,
    record_size: u16,
    nodes: Vec<[Child; 2]>,
    /// The data section.
    pub data: Vec<u8>,
    database_type: &'static str,
}

impl Builder {
    pub fn new(ip_version: u16, record_size: u16, database_type: &'static str) -> Self {
        Builder { ip_version, record_size, nodes: vec![[Child::Empty, Child::Empty]], data: Vec::new(), database_type }
    }

    /// Append a value to the data section; returns its offset.
    pub fn add(&mut self, w: &W) -> usize {
        let at = self.data.len();
        encode(&mut self.data, w);
        at
    }

    /// Map the network `ip/prefix_len` (IPv4 networks go under `::/96` in an IPv6 tree) to the
    /// record at `data_offset`.
    pub fn insert(&mut self, ip: IpAddr, prefix_len: u8, data_offset: usize) {
        let (bits, len): (u128, u8) = match (ip, self.ip_version) {
            (IpAddr::V4(v4), 6) => (u128::from(u32::from(v4)), 96 + prefix_len),
            (IpAddr::V4(v4), _) => (u128::from(u32::from(v4)) << 96, prefix_len),
            (IpAddr::V6(v6), _) => (u128::from(v6), prefix_len),
        };
        // Bits are read from the top of the 128-bit number (IPv4 trees were shifted up above).
        let bit_at = |i: u8| -> usize { ((bits >> (127 - u32::from(i))) & 1) as usize };
        let mut node = 0usize;
        for i in 0..len {
            let b = bit_at(i);
            if i + 1 == len {
                self.nodes[node][b] = Child::Data(data_offset);
                return;
            }
            node = match self.nodes[node][b] {
                Child::Node(n) => n,
                _ => {
                    self.nodes.push([Child::Empty, Child::Empty]);
                    let n = self.nodes.len() - 1;
                    self.nodes[node][b] = Child::Node(n);
                    n
                }
            };
        }
    }

    /// The tree bytes alone.
    pub fn tree_bytes(&self) -> Vec<u8> {
        let n = self.nodes.len() as u64;
        let rec = |c: Child| -> u64 {
            match c {
                Child::Empty => n,
                Child::Node(i) => i as u64,
                Child::Data(off) => n + 16 + off as u64,
            }
        };
        let mut out = Vec::new();
        for [l, r] in &self.nodes {
            let (l, r) = (rec(*l), rec(*r));
            match self.record_size {
                24 => {
                    out.extend_from_slice(&l.to_be_bytes()[5..]);
                    out.extend_from_slice(&r.to_be_bytes()[5..]);
                }
                28 => {
                    out.extend_from_slice(&l.to_be_bytes()[5..]);
                    out.push((((l >> 24) & 0x0f) << 4) as u8 | ((r >> 24) & 0x0f) as u8);
                    out.extend_from_slice(&r.to_be_bytes()[5..]);
                }
                _ => {
                    out.extend_from_slice(&l.to_be_bytes()[4..]);
                    out.extend_from_slice(&r.to_be_bytes()[4..]);
                }
            }
        }
        out
    }

    /// The metadata map for this database.
    pub fn metadata(&self) -> W {
        W::Map(vec![
            ("binary_format_major_version", W::U16(2)),
            ("binary_format_minor_version", W::U16(0)),
            ("build_epoch", W::U64(1_765_000_000)),
            ("database_type", W::Str(self.database_type)),
            ("description", W::Map(vec![("en", W::Str("SpudGuard synthetic test database"))])),
            ("ip_version", W::U16(self.ip_version)),
            ("languages", W::Array(vec![W::Str("en")])),
            ("node_count", W::U32(self.nodes.len() as u32)),
            ("record_size", W::U16(self.record_size)),
        ])
    }

    /// The whole file with the given metadata.
    pub fn build_with_metadata(&self, meta: &W) -> Vec<u8> {
        let mut out = self.tree_bytes();
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&self.data);
        out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        encode(&mut out, meta);
        out
    }

    /// The whole file.
    pub fn build(&self) -> Vec<u8> {
        self.build_with_metadata(&self.metadata())
    }
}
