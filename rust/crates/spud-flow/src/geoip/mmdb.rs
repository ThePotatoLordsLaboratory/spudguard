//! A bounded, panic-free reader for MaxMind DB files (binary format version 2).
//!
//! Written from the published "MaxMind DB File Format Specification" (version 2.0); no reader
//! implementation was read or copied. The same format is used by the free offline databases
//! `GeoLite2-Country`, `GeoLite2-ASN`, `dbip-country-lite` and `dbip-asn-lite`.
//!
//! Every byte of the file is untrusted:
//!
//! - **Size.** At most [`MAX_DB_BYTES`]; the metadata marker is looked for only in the last
//!   [`METADATA_SEARCH_WINDOW`] bytes.
//! - **Tree.** 24-, 28- and 32-bit records only; every node read is bounds-checked; a walk that
//!   runs out of address bits on a node, or a record pointing past the data section, is refused.
//!   IPv4 addresses are looked up under `::/96` in an IPv6 tree.
//! - **Data.** Pointers are followed only into the section they belong to, never to another
//!   pointer; nesting (maps, arrays and pointers together) is at most [`MAX_DEPTH`]; one decode
//!   makes at most [`MAX_VALUES_PER_DECODE`] values, strings and byte runs are at most
//!   [`MAX_STRING_BYTES`], and maps and arrays at most [`MAX_CONTAINER_ITEMS`] members, checked
//!   before anything is allocated. A pointer cycle therefore ends at the depth limit.
//! - **No panics.** Nothing here indexes without a check; every failure is a [`MmdbError`].
//!
//! The reader never opens a file, a socket or a name: the caller hands it bytes.
#![forbid(unsafe_code)]

use std::net::IpAddr;

/// Largest database accepted, bytes.
pub const MAX_DB_BYTES: usize = 64 * 1024 * 1024;
/// Deepest nesting of maps, arrays and pointers in one decode.
pub const MAX_DEPTH: usize = 16;
/// Most values made by one decode (one record or the metadata).
pub const MAX_VALUES_PER_DECODE: usize = 4_096;
/// Longest string or byte run decoded.
pub const MAX_STRING_BYTES: usize = 4_096;
/// Most members of one map or array.
pub const MAX_CONTAINER_ITEMS: usize = 1_024;
/// How far from the end the metadata marker may start.
pub const METADATA_SEARCH_WINDOW: usize = 128 * 1024;
/// The metadata marker.
pub const METADATA_MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
/// Zero bytes between the search tree and the data section.
pub const DATA_SEPARATOR_BYTES: usize = 16;

/// Why a database or a record was refused. Codes are fixed; no byte of the file is echoed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmdbError {
    /// The file is larger than [`MAX_DB_BYTES`].
    TooLarge,
    /// No metadata marker in the search window.
    NoMetadata,
    /// The metadata is missing a field or holds an unsupported value.
    BadMetadata(&'static str),
    /// A read ran past the end of its section.
    Truncated,
    /// An unknown or forbidden data type.
    BadType,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// More than [`MAX_VALUES_PER_DECODE`] values in one decode.
    TooManyValues,
    /// A string, byte run, map or array over its limit.
    TooBig,
    /// A pointer to a pointer, or out of its section.
    BadPointer,
    /// A string that is not UTF-8.
    BadUtf8,
    /// A size that does not fit its type.
    BadSize,
    /// A map key that is not a string.
    BadKey,
    /// The search tree is malformed (a node out of range, or deeper than the address).
    BadTree,
}

impl MmdbError {
    /// Stable snake_case code.
    pub fn code(self) -> &'static str {
        match self {
            MmdbError::TooLarge => "mmdb_too_large",
            MmdbError::NoMetadata => "mmdb_no_metadata",
            MmdbError::BadMetadata(why) => why,
            MmdbError::Truncated => "mmdb_truncated",
            MmdbError::BadType => "mmdb_bad_type",
            MmdbError::TooDeep => "mmdb_too_deep",
            MmdbError::TooManyValues => "mmdb_too_many_values",
            MmdbError::TooBig => "mmdb_value_too_big",
            MmdbError::BadPointer => "mmdb_bad_pointer",
            MmdbError::BadUtf8 => "mmdb_bad_utf8",
            MmdbError::BadSize => "mmdb_bad_size",
            MmdbError::BadKey => "mmdb_bad_key",
            MmdbError::BadTree => "mmdb_bad_tree",
        }
    }
}

/// A decoded data-section value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// UTF-8 string.
    Str(String),
    /// IEEE 754 double.
    Double(f64),
    /// Raw bytes.
    Bytes(Vec<u8>),
    /// Unsigned 16-bit.
    U16(u16),
    /// Unsigned 32-bit.
    U32(u32),
    /// Map, members in file order.
    Map(Vec<(String, Value)>),
    /// Signed 32-bit.
    I32(i32),
    /// Unsigned 64-bit.
    U64(u64),
    /// Unsigned 128-bit.
    U128(u128),
    /// Array.
    Array(Vec<Value>),
    /// Boolean.
    Bool(bool),
    /// IEEE 754 single.
    Float(f32),
}

impl Value {
    /// The member `key` of a map (the first, if a hostile file repeats it).
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// An unsigned integer value of any width that fits in `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::U16(v) => Some(u64::from(*v)),
            Value::U32(v) => Some(u64::from(*v)),
            Value::U64(v) => Some(*v),
            Value::U128(v) => u64::try_from(*v).ok(),
            Value::I32(v) => u64::try_from(*v).ok(),
            _ => None,
        }
    }

    /// A string value.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// The metadata fields this reader uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    /// Nodes in the search tree.
    pub node_count: u32,
    /// Bits per record: 24, 28 or 32.
    pub record_size: u16,
    /// 4 or 6.
    pub ip_version: u16,
    /// `database_type`, as written (the caller scrubs it before showing it).
    pub database_type: String,
    /// `build_epoch`, Unix seconds (0 when absent).
    pub build_epoch: u64,
    /// Always 2.
    pub binary_format_major_version: u16,
    /// Minor version, as written.
    pub binary_format_minor_version: u16,
}

/// One answer: the matched network's prefix length (in the address family asked) and its record.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    /// Prefix length of the matched network.
    pub prefix_len: u8,
    /// Offset of the record in the data section.
    pub data_offset: usize,
}

/// An opened database held in memory.
#[derive(Debug)]
pub struct Reader {
    buf: Vec<u8>,
    meta: Metadata,
    data_start: usize,
    data_end: usize,
    ipv4_start: u32,
}

fn be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

fn be128(bytes: &[u8]) -> u128 {
    bytes.iter().fold(0u128, |acc, b| (acc << 8) | u128::from(*b))
}

/// Decodes values from one section (the data section or the metadata), with one budget.
struct Decoder<'a> {
    section: &'a [u8],
    budget: usize,
}

impl Decoder<'_> {
    fn slice(&self, pos: usize, len: usize) -> Result<&[u8], MmdbError> {
        let end = pos.checked_add(len).ok_or(MmdbError::Truncated)?;
        self.section.get(pos..end).ok_or(MmdbError::Truncated)
    }

    fn byte(&self, pos: usize) -> Result<u8, MmdbError> {
        self.section.get(pos).copied().ok_or(MmdbError::Truncated)
    }

    /// The pointer at `pos` (its control byte `ctrl` already read): the target and the end.
    fn pointer(&self, ctrl: u8, pos: usize) -> Result<(usize, usize), MmdbError> {
        let ss = (ctrl >> 3) & 0x3;
        let vvv = u64::from(ctrl & 0x7);
        let len = usize::from(ss) + 1;
        let raw = be(self.slice(pos, len)?);
        let target = match ss {
            0 => (vvv << 8) | raw,
            1 => ((vvv << 16) | raw) + 2_048,
            2 => ((vvv << 24) | raw) + 526_336,
            _ => raw,
        };
        let target = usize::try_from(target).map_err(|_| MmdbError::BadPointer)?;
        if target >= self.section.len() {
            return Err(MmdbError::BadPointer);
        }
        Ok((target, pos + len))
    }

    /// Decode the value at `pos`; returns it and the offset just after it (after a pointer, the
    /// offset after the pointer itself).
    fn decode(&mut self, pos: usize, depth: usize) -> Result<(Value, usize), MmdbError> {
        self.budget = self.budget.checked_sub(1).ok_or(MmdbError::TooManyValues)?;
        let ctrl = self.byte(pos)?;
        let mut at = pos + 1;
        let mut ty = ctrl >> 5;
        if ty == 1 {
            if depth >= MAX_DEPTH {
                return Err(MmdbError::TooDeep);
            }
            let (target, end) = self.pointer(ctrl, at)?;
            if self.byte(target)? >> 5 == 1 {
                return Err(MmdbError::BadPointer);
            }
            let (v, _) = self.decode(target, depth + 1)?;
            return Ok((v, end));
        }
        if ty == 0 {
            let ext = self.byte(at)?;
            at += 1;
            ty = ext.checked_add(7).ok_or(MmdbError::BadType)?;
            if !(8..=15).contains(&ty) {
                return Err(MmdbError::BadType);
            }
        }
        let size_bits = usize::from(ctrl & 0x1f);
        let size = match size_bits {
            29 => {
                let s = 29 + usize::from(self.byte(at)?);
                at += 1;
                s
            }
            30 => {
                let s = 285 + usize::try_from(be(self.slice(at, 2)?)).map_err(|_| MmdbError::BadSize)?;
                at += 2;
                s
            }
            31 => {
                let s = 65_821 + usize::try_from(be(self.slice(at, 3)?)).map_err(|_| MmdbError::BadSize)?;
                at += 3;
                s
            }
            s => s,
        };
        match ty {
            2 => {
                if size > MAX_STRING_BYTES {
                    return Err(MmdbError::TooBig);
                }
                let raw = self.slice(at, size)?;
                let s = std::str::from_utf8(raw).map_err(|_| MmdbError::BadUtf8)?;
                Ok((Value::Str(s.to_owned()), at + size))
            }
            3 => {
                if size != 8 {
                    return Err(MmdbError::BadSize);
                }
                Ok((Value::Double(f64::from_bits(be(self.slice(at, 8)?))), at + 8))
            }
            4 => {
                if size > MAX_STRING_BYTES {
                    return Err(MmdbError::TooBig);
                }
                Ok((Value::Bytes(self.slice(at, size)?.to_vec()), at + size))
            }
            5 | 6 | 8 | 9 => {
                let max = match ty {
                    5 => 2,
                    6 | 8 => 4,
                    _ => 8,
                };
                if size > max {
                    return Err(MmdbError::BadSize);
                }
                let n = be(self.slice(at, size)?);
                let v = match ty {
                    5 => Value::U16(u16::try_from(n).map_err(|_| MmdbError::BadSize)?),
                    6 => Value::U32(u32::try_from(n).map_err(|_| MmdbError::BadSize)?),
                    // Shorter forms are zero-padded on the left; a full four bytes are two's complement.
                    8 => Value::I32(u32::try_from(n).map(|u| u as i32).map_err(|_| MmdbError::BadSize)?),
                    _ => Value::U64(n),
                };
                Ok((v, at + size))
            }
            10 => {
                if size > 16 {
                    return Err(MmdbError::BadSize);
                }
                Ok((Value::U128(be128(self.slice(at, size)?)), at + size))
            }
            7 | 11 => {
                if size > MAX_CONTAINER_ITEMS || size > self.budget {
                    return Err(MmdbError::TooBig);
                }
                if depth >= MAX_DEPTH {
                    return Err(MmdbError::TooDeep);
                }
                if ty == 7 {
                    let mut members = Vec::with_capacity(size.min(64));
                    for _ in 0..size {
                        let (k, next) = self.decode(at, depth + 1)?;
                        let Value::Str(k) = k else { return Err(MmdbError::BadKey) };
                        let (v, next) = self.decode(next, depth + 1)?;
                        members.push((k, v));
                        at = next;
                    }
                    Ok((Value::Map(members), at))
                } else {
                    let mut items = Vec::with_capacity(size.min(64));
                    for _ in 0..size {
                        let (v, next) = self.decode(at, depth + 1)?;
                        items.push(v);
                        at = next;
                    }
                    Ok((Value::Array(items), at))
                }
            }
            14 => match size {
                0 => Ok((Value::Bool(false), at)),
                1 => Ok((Value::Bool(true), at)),
                _ => Err(MmdbError::BadSize),
            },
            15 => {
                if size != 4 {
                    return Err(MmdbError::BadSize);
                }
                let n = u32::try_from(be(self.slice(at, 4)?)).map_err(|_| MmdbError::BadSize)?;
                Ok((Value::Float(f32::from_bits(n)), at + 4))
            }
            // 12 (data cache container) and 13 (end marker) never appear in a record.
            _ => Err(MmdbError::BadType),
        }
    }
}

fn find_marker(buf: &[u8]) -> Option<usize> {
    // The metadata (after the marker) lies in the last `METADATA_SEARCH_WINDOW` bytes, so the
    // marker itself may start up to its own length earlier.
    let from = buf.len().saturating_sub(METADATA_SEARCH_WINDOW + METADATA_MARKER.len());
    let window = buf.get(from..)?;
    window.windows(METADATA_MARKER.len()).rposition(|w| w == METADATA_MARKER).map(|p| from + p)
}

fn meta_uint(m: &Value, key: &'static str, why: &'static str) -> Result<u64, MmdbError> {
    m.get(key).and_then(Value::as_u64).ok_or(MmdbError::BadMetadata(why))
}

impl Reader {
    /// Open a database from its bytes. Checks the metadata, the tree's size against the file and
    /// the separator, and finds the IPv4 subtree; records are checked when they are looked up.
    pub fn from_bytes(buf: Vec<u8>) -> Result<Reader, MmdbError> {
        if buf.len() > MAX_DB_BYTES {
            return Err(MmdbError::TooLarge);
        }
        let marker = find_marker(&buf).ok_or(MmdbError::NoMetadata)?;
        let meta_start = marker + METADATA_MARKER.len();
        let section = buf.get(meta_start..).ok_or(MmdbError::NoMetadata)?;
        let mut d = Decoder { section, budget: MAX_VALUES_PER_DECODE };
        let (m, _) = d.decode(0, 0)?;
        if !matches!(m, Value::Map(_)) {
            return Err(MmdbError::BadMetadata("mmdb_metadata_not_a_map"));
        }
        let major = meta_uint(&m, "binary_format_major_version", "mmdb_metadata_version")?;
        if major != 2 {
            return Err(MmdbError::BadMetadata("mmdb_unsupported_version"));
        }
        let minor = meta_uint(&m, "binary_format_minor_version", "mmdb_metadata_version").unwrap_or(0);
        let node_count = meta_uint(&m, "node_count", "mmdb_metadata_node_count")?;
        let node_count = u32::try_from(node_count).map_err(|_| MmdbError::BadMetadata("mmdb_metadata_node_count"))?;
        let record_size = meta_uint(&m, "record_size", "mmdb_metadata_record_size")?;
        if !matches!(record_size, 24 | 28 | 32) {
            return Err(MmdbError::BadMetadata("mmdb_metadata_record_size"));
        }
        let ip_version = meta_uint(&m, "ip_version", "mmdb_metadata_ip_version")?;
        if !matches!(ip_version, 4 | 6) {
            return Err(MmdbError::BadMetadata("mmdb_metadata_ip_version"));
        }
        let database_type = m
            .get("database_type")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or(MmdbError::BadMetadata("mmdb_metadata_database_type"))?
            .to_owned();
        let build_epoch = m.get("build_epoch").and_then(Value::as_u64).unwrap_or(0);
        if node_count == 0 {
            return Err(MmdbError::BadMetadata("mmdb_metadata_node_count"));
        }
        // record_size * 2 bits per node, in bytes.
        let tree_bytes = u64::from(node_count) * record_size / 4;
        let tree_bytes = usize::try_from(tree_bytes).map_err(|_| MmdbError::BadTree)?;
        let data_start = tree_bytes.checked_add(DATA_SEPARATOR_BYTES).ok_or(MmdbError::BadTree)?;
        if data_start > marker {
            return Err(MmdbError::BadTree);
        }
        if buf.get(tree_bytes..data_start).is_none_or(|sep| sep.iter().any(|b| *b != 0)) {
            return Err(MmdbError::BadTree);
        }
        let meta = Metadata {
            node_count,
            record_size: record_size as u16,
            ip_version: ip_version as u16,
            database_type,
            build_epoch,
            binary_format_major_version: 2,
            binary_format_minor_version: u16::try_from(minor).unwrap_or(u16::MAX),
        };
        let mut r = Reader { buf, meta, data_start, data_end: marker, ipv4_start: 0 };
        if r.meta.ip_version == 6 {
            let mut node = 0u32;
            let mut depth = 0u8;
            while depth < 96 && node < r.meta.node_count {
                node = r.child(node, false)?;
                depth += 1;
            }
            r.ipv4_start = node;
        }
        Ok(r)
    }

    /// The metadata.
    pub fn metadata(&self) -> &Metadata {
        &self.meta
    }

    /// Size of the database in memory, bytes.
    pub fn len_bytes(&self) -> usize {
        self.buf.len()
    }

    fn child(&self, node: u32, right: bool) -> Result<u32, MmdbError> {
        let per_node = usize::from(self.meta.record_size) / 4;
        let off = usize::try_from(node).map_err(|_| MmdbError::BadTree)?.checked_mul(per_node).ok_or(MmdbError::BadTree)?;
        let b = self.buf.get(off..off + per_node).ok_or(MmdbError::BadTree)?;
        let v = match (self.meta.record_size, b) {
            (24, [a0, a1, a2, b0, b1, b2]) => {
                if right { be(&[*b0, *b1, *b2]) } else { be(&[*a0, *a1, *a2]) }
            }
            (28, [a0, a1, a2, mid, b0, b1, b2]) => {
                if right {
                    (u64::from(mid & 0x0f) << 24) | be(&[*b0, *b1, *b2])
                } else {
                    (u64::from(mid & 0xf0) << 20) | be(&[*a0, *a1, *a2])
                }
            }
            (32, [a0, a1, a2, a3, b0, b1, b2, b3]) => {
                if right { be(&[*b0, *b1, *b2, *b3]) } else { be(&[*a0, *a1, *a2, *a3]) }
            }
            _ => return Err(MmdbError::BadTree),
        };
        u32::try_from(v).map_err(|_| MmdbError::BadTree)
    }

    /// Find the network holding `ip`. IPv4-mapped IPv6 addresses are looked up as IPv4. An IPv6
    /// address in an IPv4-only database has no answer.
    pub fn find(&self, ip: IpAddr) -> Result<Option<Found>, MmdbError> {
        let ip = crate::model::normalize_ip(ip);
        let (bits, width, mut node): (u128, u8, u32) = match ip {
            IpAddr::V4(v4) => {
                let start = if self.meta.ip_version == 6 { self.ipv4_start } else { 0 };
                (u128::from(u32::from(v4)) << 96, 32, start)
            }
            IpAddr::V6(v6) => {
                if self.meta.ip_version == 4 {
                    return Ok(None);
                }
                (u128::from(v6), 128, 0)
            }
        };
        // An IPv4 start reached above ::/96 is already a record (or empty): the walk ends at once
        // and the whole IPv4 space shares it (prefix length 0).
        let mut depth: u8 = 0;
        while depth < width && node < self.meta.node_count {
            let bit = (bits >> (127 - u32::from(depth))) & 1 == 1;
            node = self.child(node, bit)?;
            depth += 1;
        }
        let n = self.meta.node_count;
        if node == n {
            return Ok(None);
        }
        if node < n {
            // Out of address bits on a node: the tree is deeper than the address.
            return Err(MmdbError::BadTree);
        }
        let rel = usize::try_from(node - n).map_err(|_| MmdbError::BadPointer)?;
        let data_offset = rel.checked_sub(DATA_SEPARATOR_BYTES).ok_or(MmdbError::BadPointer)?;
        if data_offset >= self.data_end - self.data_start {
            return Err(MmdbError::BadPointer);
        }
        Ok(Some(Found { prefix_len: depth, data_offset }))
    }

    /// Decode the record at `data_offset` (from [`Reader::find`]).
    pub fn decode(&self, data_offset: usize) -> Result<Value, MmdbError> {
        let section = self.buf.get(self.data_start..self.data_end).ok_or(MmdbError::Truncated)?;
        let mut d = Decoder { section, budget: MAX_VALUES_PER_DECODE };
        Ok(d.decode(data_offset, 0)?.0)
    }

    /// [`Reader::find`] then [`Reader::decode`].
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<(u8, Value)>, MmdbError> {
        match self.find(ip)? {
            None => Ok(None),
            Some(f) => Ok(Some((f.prefix_len, self.decode(f.data_offset)?))),
        }
    }
}
