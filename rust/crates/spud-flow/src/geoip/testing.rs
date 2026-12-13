//! A small MaxMind DB writer for tests: real binary search trees, data sections and metadata,
//! made in memory so tests need no database file from anywhere. Not for production use: it
//! trusts its caller and checks only what keeps its own output well formed.
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::mmdb::{DATA_SEPARATOR_BYTES, METADATA_MARKER, Value};
use ipnet::IpNet;

fn minimal_be(n: u128) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

/// The control byte(s) of a value of type `ty` (1..=15) and `size`.
pub fn control(ty: u8, size: usize, out: &mut Vec<u8>) {
    let (bits, ext): (u8, Vec<u8>) = if size < 29 {
        (size as u8, vec![])
    } else if size < 285 {
        (29, vec![(size - 29) as u8])
    } else if size < 65_821 {
        let s = size - 285;
        (30, vec![(s >> 8) as u8, s as u8])
    } else {
        let s = size - 65_821;
        (31, vec![(s >> 16) as u8, (s >> 8) as u8, s as u8])
    };
    if ty <= 7 {
        out.push((ty << 5) | bits);
    } else {
        out.push(bits);
        out.push(ty - 7);
    }
    out.extend(ext);
}

/// A pointer to `target` (an offset in the same section), in its smallest form.
pub fn pointer(target: u32) -> Vec<u8> {
    let p = target;
    if p < 2_048 {
        vec![0x20 | ((p >> 8) & 0x7) as u8, p as u8]
    } else if p < 2_048 + (1 << 19) {
        let q = p - 2_048;
        vec![0x28 | ((q >> 16) & 0x7) as u8, (q >> 8) as u8, q as u8]
    } else if p < 526_336 + (1 << 27) {
        let q = p - 526_336;
        vec![0x30 | ((q >> 24) & 0x7) as u8, (q >> 16) as u8, (q >> 8) as u8, q as u8]
    } else {
        let mut v = vec![0x38];
        v.extend(p.to_be_bytes());
        v
    }
}

/// Encode one value.
pub fn encode(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Str(s) => {
            control(2, s.len(), out);
            out.extend(s.as_bytes());
        }
        Value::Double(d) => {
            control(3, 8, out);
            out.extend(d.to_bits().to_be_bytes());
        }
        Value::Bytes(b) => {
            control(4, b.len(), out);
            out.extend(b);
        }
        Value::U16(n) => {
            let b = minimal_be(u128::from(*n));
            control(5, b.len(), out);
            out.extend(b);
        }
        Value::U32(n) => {
            let b = minimal_be(u128::from(*n));
            control(6, b.len(), out);
            out.extend(b);
        }
        Value::Map(m) => {
            control(7, m.len(), out);
            for (k, v) in m {
                encode(&Value::Str(k.clone()), out);
                encode(v, out);
            }
        }
        Value::I32(n) => {
            let b = if *n < 0 { n.to_be_bytes().to_vec() } else { minimal_be(*n as u128) };
            control(8, b.len(), out);
            out.extend(b);
        }
        Value::U64(n) => {
            let b = minimal_be(u128::from(*n));
            control(9, b.len(), out);
            out.extend(b);
        }
        Value::U128(n) => {
            let b = minimal_be(*n);
            control(10, b.len(), out);
            out.extend(b);
        }
        Value::Array(a) => {
            control(11, a.len(), out);
            for v in a {
                encode(v, out);
            }
        }
        Value::Bool(b) => control(14, usize::from(*b), out),
        Value::Float(f) => {
            control(15, 4, out);
            out.extend(f.to_bits().to_be_bytes());
        }
    }
}

/// Encode one value into a new buffer.
pub fn encoded(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode(v, &mut out);
    out
}

/// A map value from `(key, value)` pairs.
pub fn map(members: &[(&str, Value)]) -> Value {
    Value::Map(members.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect())
}

/// A string value.
pub fn s(text: &str) -> Value {
    Value::Str(text.to_owned())
}

#[derive(Clone, Copy, Debug)]
enum Child {
    Empty,
    Node(usize),
    Data(usize),
}

/// Builds one database.
pub struct Builder {
    ip_version: u16,
    record_size: u16,
    database_type: String,
    nodes: Vec<[Child; 2]>,
    data: Vec<u8>,
    /// Extra metadata members (replacing defaults of the same name).
    pub metadata_overrides: Vec<(String, Value)>,
}

impl Builder {
    /// An empty database of `ip_version` (4 or 6) and `record_size` (24, 28 or 32).
    pub fn new(ip_version: u16, record_size: u16, database_type: &str) -> Self {
        Builder {
            ip_version,
            record_size,
            database_type: database_type.to_owned(),
            nodes: vec![[Child::Empty, Child::Empty]],
            data: Vec::new(),
            metadata_overrides: Vec::new(),
        }
    }

    /// Append raw bytes to the data section; returns their offset.
    pub fn raw_data(&mut self, bytes: &[u8]) -> usize {
        let off = self.data.len();
        self.data.extend_from_slice(bytes);
        off
    }

    /// Append an encoded value; returns its offset.
    pub fn value(&mut self, v: &Value) -> usize {
        let bytes = encoded(v);
        self.raw_data(&bytes)
    }

    /// Point `net` at the record at `data_offset`. IPv4 networks in an IPv6 tree go under
    /// `::/96`. Later, longer networks split earlier, shorter ones.
    pub fn insert_at(&mut self, net: IpNet, data_offset: usize) {
        let (bits, len): (u128, u8) = match net {
            IpNet::V4(n) => {
                let b = u128::from(u32::from(n.network()));
                if self.ip_version == 6 { (b, 96 + n.prefix_len()) } else { (b << 96, n.prefix_len()) }
            }
            IpNet::V6(n) => {
                assert_eq!(self.ip_version, 6, "IPv6 network in an IPv4 tree");
                (u128::from(n.network()), n.prefix_len())
            }
        };
        let bit_at = |i: u8| -> usize { ((bits >> (127 - u32::from(i))) & 1) as usize };
        assert!(len > 0, "a zero-length network is not supported by this writer");
        let mut node = 0usize;
        for i in 0..len - 1 {
            let b = bit_at(i);
            node = match self.nodes[node][b] {
                Child::Node(n) => n,
                other => {
                    let n = self.nodes.len();
                    self.nodes.push([other, other]);
                    self.nodes[node][b] = Child::Node(n);
                    n
                }
            };
        }
        let b = bit_at(len - 1);
        self.nodes[node][b] = Child::Data(data_offset);
    }

    /// [`Builder::value`] then [`Builder::insert_at`].
    pub fn insert(&mut self, net: &str, v: &Value) -> usize {
        let off = self.value(v);
        self.insert_at(net.parse().expect("test network"), off);
        off
    }

    /// Number of nodes so far.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// The whole file.
    pub fn build(&self) -> Vec<u8> {
        let n = self.nodes.len() as u64;
        let record = |c: Child| -> u64 {
            match c {
                Child::Empty => n,
                Child::Node(i) => i as u64,
                Child::Data(off) => n + DATA_SEPARATOR_BYTES as u64 + off as u64,
            }
        };
        let mut out = Vec::new();
        for [l, r] in &self.nodes {
            let (l, r) = (record(*l), record(*r));
            match self.record_size {
                24 => {
                    out.extend(&l.to_be_bytes()[5..]);
                    out.extend(&r.to_be_bytes()[5..]);
                }
                28 => {
                    out.extend(&l.to_be_bytes()[5..]);
                    out.push((((l >> 24) & 0xf) << 4) as u8 | ((r >> 24) & 0xf) as u8);
                    out.extend(&r.to_be_bytes()[5..]);
                }
                32 => {
                    out.extend(&l.to_be_bytes()[4..]);
                    out.extend(&r.to_be_bytes()[4..]);
                }
                _ => panic!("record size"),
            }
        }
        out.extend([0u8; DATA_SEPARATOR_BYTES]);
        out.extend(&self.data);
        out.extend(METADATA_MARKER);
        let mut meta: Vec<(String, Value)> = vec![
            ("binary_format_major_version".into(), Value::U16(2)),
            ("binary_format_minor_version".into(), Value::U16(0)),
            ("build_epoch".into(), Value::U64(1_800_000_000)),
            ("database_type".into(), Value::Str(self.database_type.clone())),
            ("description".into(), map(&[("en", s("synthetic test database"))])),
            ("ip_version".into(), Value::U16(self.ip_version)),
            ("languages".into(), Value::Array(vec![s("en")])),
            ("node_count".into(), Value::U32(self.nodes.len() as u32)),
            ("record_size".into(), Value::U16(self.record_size)),
        ];
        for (k, v) in &self.metadata_overrides {
            meta.retain(|(m, _)| m != k);
            meta.push((k.clone(), v.clone()));
        }
        encode(&Value::Map(meta), &mut out);
        out
    }
}

/// A country record in the GeoLite2 / DB-IP shape.
pub fn country(iso: &str) -> Value {
    map(&[
        ("continent", map(&[("code", s("EU")), ("names", map(&[("en", s("Example"))]))])),
        ("country", map(&[("geoname_id", Value::U32(1)), ("iso_code", s(iso)), ("names", map(&[("en", s("Example")), ("de", s("Beispiel"))]))])),
        ("registered_country", map(&[("iso_code", s(iso))])),
    ])
}

/// An ASN record in the GeoLite2-ASN / DB-IP ASN shape.
pub fn asn(number: u32, org: &str) -> Value {
    map(&[("autonomous_system_number", Value::U32(number)), ("autonomous_system_organization", s(org))])
}

/// A country database over documentation ranges (IPv6 tree, 28-bit records): `198.51.100.0/24`
/// is `NL`, `203.0.113.0/25` is `JP`, `203.0.113.128/25` is `BR`, `2001:db8:a::/48` is `DE`.
pub fn country_db() -> Vec<u8> {
    let mut b = Builder::new(6, 28, "GeoLite2-Country");
    b.insert("198.51.100.0/24", &country("NL"));
    b.insert("203.0.113.0/25", &country("JP"));
    b.insert("203.0.113.128/25", &country("BR"));
    b.insert("2001:db8:a::/48", &country("DE"));
    b.build()
}

/// An ASN database over the same ranges (IPv6 tree, 24-bit records).
pub fn asn_db() -> Vec<u8> {
    let mut b = Builder::new(6, 24, "GeoLite2-ASN");
    b.insert("198.51.100.0/25", &asn(64_500, "Example Transit"));
    b.insert("198.51.100.128/25", &asn(64_501, "Example CDN"));
    b.insert("203.0.113.0/24", &asn(64_502, "Example Hosting"));
    b.insert("2001:db8:a::/48", &asn(64_503, "Example V6"));
    b.build()
}
