//! A bounded, panic-free, I/O-free reader for MaxMind DB files (binary format version 2).
//!
//! Written from the published "MaxMind DB File Format Specification" 2.0, following the same
//! conventions as `spud-flow`'s reader; no outside reader implementation was read or copied. It
//! reads the free offline databases `GeoLite2-City`, `GeoLite2-Country`, `GeoLite2-ASN`,
//! `dbip-city-lite`, `dbip-country-lite`, `dbip-asn-lite` and the IPinfo Lite layout.
//!
//! Every byte is untrusted:
//!
//! - **Size.** At most [`MAX_DB_BYTES`]; the metadata marker is looked for only in the last
//!   [`METADATA_SEARCH_WINDOW`] bytes.
//! - **Tree.** 24-, 28- and 32-bit records only; every node read is bounds-checked; a walk that
//!   runs out of address bits on a node, or a record pointing past the data section, is refused.
//!   IPv4 addresses are looked up under `::/96` in an IPv6 tree.
//! - **Data.** A pointer never points at a pointer and never leaves its section; at most
//!   [`MAX_POINTER_DEPTH`] pointer hops on one path, at most [`MAX_DEPTH`] nested maps/arrays,
//!   at most [`MAX_ITEMS`] members in one map or array (checked before allocating), at most
//!   [`MAX_VALUES_PER_DECODE`] values and [`MAX_DECODE_BYTES`] string/byte payload in one decode.
//!   A pointer cycle must pass through a map or array, so it ends at the depth limit.
//! - **No panics, no `unsafe`, no indexing.** Every failure is an [`MmdbError`]; lookups that
//!   hit one return `None`.
//!
//! The reader never opens a file: the caller hands it bytes ([`MmdbReader::from_bytes`],
//! [`MmdbReader::from_shared`]).

use super::{AsnInfo, GeoLocation, MAX_GEO_TEXT, MAX_ORG_TEXT, MmdbInfo, sanitize_text};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

/// Largest database accepted, bytes (128 MiB).
pub const MAX_DB_BYTES: usize = 128 * 1024 * 1024;
/// How far from the end the metadata may start (128 KiB).
pub const METADATA_SEARCH_WINDOW: usize = 128 * 1024;
/// The metadata marker.
pub const METADATA_MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
/// Zero bytes between the search tree and the data section.
pub const DATA_SEPARATOR_BYTES: usize = 16;
/// Most pointer hops on one decode path.
pub const MAX_POINTER_DEPTH: usize = 16;
/// Deepest nesting of maps and arrays.
pub const MAX_DEPTH: usize = 8;
/// Most members of one map or array.
pub const MAX_ITEMS: usize = 256;
/// Most values made by one decode (one record or the metadata).
pub const MAX_VALUES_PER_DECODE: usize = 4_096;
/// Most string and byte payload made by one decode, bytes.
pub const MAX_DECODE_BYTES: usize = 64 * 1024;
/// Longest `database_type` kept, characters.
pub const MAX_DATABASE_TYPE: usize = 64;

/// Why a database or a record was refused. Codes are fixed; no byte of the file is echoed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmdbError {
    /// The file is larger than [`MAX_DB_BYTES`].
    TooLarge,
    /// No metadata marker in the search window.
    NoMetadata,
    /// The metadata is missing a field or holds an unsupported value (the static code says which).
    BadMetadata(&'static str),
    /// A read ran past the end of its section.
    Truncated,
    /// An unknown or forbidden data type.
    BadType,
    /// More than [`MAX_DEPTH`] nested maps/arrays.
    TooDeep,
    /// More than [`MAX_POINTER_DEPTH`] pointer hops on one path.
    TooManyPointers,
    /// More than [`MAX_VALUES_PER_DECODE`] values or [`MAX_DECODE_BYTES`] payload in one decode.
    TooManyValues,
    /// A map or array over [`MAX_ITEMS`].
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
            MmdbError::TooManyPointers => "mmdb_too_many_pointers",
            MmdbError::TooManyValues => "mmdb_too_many_values",
            MmdbError::TooBig => "mmdb_container_too_big",
            MmdbError::BadPointer => "mmdb_bad_pointer",
            MmdbError::BadUtf8 => "mmdb_bad_utf8",
            MmdbError::BadSize => "mmdb_bad_size",
            MmdbError::BadKey => "mmdb_bad_key",
            MmdbError::BadTree => "mmdb_bad_tree",
        }
    }
}

impl fmt::Display for MmdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for MmdbError {}

/// A decoded data-section value.
#[derive(Clone, Debug, PartialEq)]
pub enum MmdbValue {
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
    Map(Vec<(String, MmdbValue)>),
    /// Signed 32-bit.
    I32(i32),
    /// Unsigned 64-bit.
    U64(u64),
    /// Unsigned 128-bit.
    U128(u128),
    /// Array.
    Array(Vec<MmdbValue>),
    /// Boolean.
    Bool(bool),
    /// IEEE 754 single.
    Float(f32),
}

impl MmdbValue {
    /// The member `key` of a map (the first, if a hostile file repeats it).
    pub fn get(&self, key: &str) -> Option<&MmdbValue> {
        match self {
            MmdbValue::Map(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Item `i` of an array.
    pub fn item(&self, i: usize) -> Option<&MmdbValue> {
        match self {
            MmdbValue::Array(items) => items.get(i),
            _ => None,
        }
    }

    /// Follow a path of map keys.
    pub fn path(&self, keys: &[&str]) -> Option<&MmdbValue> {
        keys.iter().try_fold(self, |v, k| v.get(k))
    }

    /// An integer value of any width that fits in `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            MmdbValue::U16(v) => Some(u64::from(*v)),
            MmdbValue::U32(v) => Some(u64::from(*v)),
            MmdbValue::U64(v) => Some(*v),
            MmdbValue::U128(v) => u64::try_from(*v).ok(),
            MmdbValue::I32(v) => u64::try_from(*v).ok(),
            _ => None,
        }
    }

    /// A floating-point value (double or float).
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            MmdbValue::Double(v) => Some(*v),
            MmdbValue::Float(v) => Some(f64::from(*v)),
            _ => None,
        }
    }

    /// A string value.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            MmdbValue::Str(s) => Some(s),
            _ => None,
        }
    }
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
    values_left: usize,
    bytes_left: usize,
}

impl<'a> Decoder<'a> {
    fn new(section: &'a [u8]) -> Self {
        Decoder { section, values_left: MAX_VALUES_PER_DECODE, bytes_left: MAX_DECODE_BYTES }
    }

    fn slice(&self, pos: usize, len: usize) -> Result<&'a [u8], MmdbError> {
        let end = pos.checked_add(len).ok_or(MmdbError::Truncated)?;
        self.section.get(pos..end).ok_or(MmdbError::Truncated)
    }

    fn byte(&self, pos: usize) -> Result<u8, MmdbError> {
        self.section.get(pos).copied().ok_or(MmdbError::Truncated)
    }

    fn spend_bytes(&mut self, n: usize) -> Result<(), MmdbError> {
        self.bytes_left = self.bytes_left.checked_sub(n).ok_or(MmdbError::TooManyValues)?;
        Ok(())
    }

    /// The pointer whose control byte `ctrl` was at `pos - 1`: its target and the offset after it.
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
        let end = pos.checked_add(len).ok_or(MmdbError::Truncated)?;
        Ok((target, end))
    }

    /// Decode the value at `pos`; returns it and the offset just after it (after a pointer, the
    /// offset after the pointer itself). `depth` counts maps/arrays, `hops` pointers.
    fn decode(&mut self, pos: usize, depth: usize, hops: usize) -> Result<(MmdbValue, usize), MmdbError> {
        self.values_left = self.values_left.checked_sub(1).ok_or(MmdbError::TooManyValues)?;
        let ctrl = self.byte(pos)?;
        let mut at = pos.checked_add(1).ok_or(MmdbError::Truncated)?;
        let mut ty = ctrl >> 5;
        if ty == 1 {
            if hops >= MAX_POINTER_DEPTH {
                return Err(MmdbError::TooManyPointers);
            }
            let (target, end) = self.pointer(ctrl, at)?;
            if self.byte(target)? >> 5 == 1 {
                return Err(MmdbError::BadPointer);
            }
            let (v, _) = self.decode(target, depth, hops + 1)?;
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
        let size = match ctrl & 0x1f {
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
            s => usize::from(s),
        };
        match ty {
            2 => {
                self.spend_bytes(size)?;
                let raw = self.slice(at, size)?;
                let s = std::str::from_utf8(raw).map_err(|_| MmdbError::BadUtf8)?;
                Ok((MmdbValue::Str(s.to_owned()), at + size))
            }
            3 => {
                if size != 8 {
                    return Err(MmdbError::BadSize);
                }
                Ok((MmdbValue::Double(f64::from_bits(be(self.slice(at, 8)?))), at + 8))
            }
            4 => {
                self.spend_bytes(size)?;
                Ok((MmdbValue::Bytes(self.slice(at, size)?.to_vec()), at + size))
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
                    5 => MmdbValue::U16(u16::try_from(n).map_err(|_| MmdbError::BadSize)?),
                    6 => MmdbValue::U32(u32::try_from(n).map_err(|_| MmdbError::BadSize)?),
                    // Shorter forms are zero-padded on the left; four bytes are two's complement.
                    8 => {
                        let u = u32::try_from(n).map_err(|_| MmdbError::BadSize)?;
                        MmdbValue::I32(i32::from_be_bytes(u.to_be_bytes()))
                    }
                    _ => MmdbValue::U64(n),
                };
                Ok((v, at + size))
            }
            10 => {
                if size > 16 {
                    return Err(MmdbError::BadSize);
                }
                Ok((MmdbValue::U128(be128(self.slice(at, size)?)), at + size))
            }
            7 | 11 => {
                if size > MAX_ITEMS || size > self.values_left {
                    return Err(MmdbError::TooBig);
                }
                if depth >= MAX_DEPTH {
                    return Err(MmdbError::TooDeep);
                }
                if ty == 7 {
                    let mut members = Vec::with_capacity(size.min(32));
                    for _ in 0..size {
                        let (k, next) = self.decode(at, depth + 1, hops)?;
                        let MmdbValue::Str(k) = k else { return Err(MmdbError::BadKey) };
                        let (v, next) = self.decode(next, depth + 1, hops)?;
                        members.push((k, v));
                        at = next;
                    }
                    Ok((MmdbValue::Map(members), at))
                } else {
                    let mut items = Vec::with_capacity(size.min(32));
                    for _ in 0..size {
                        let (v, next) = self.decode(at, depth + 1, hops)?;
                        items.push(v);
                        at = next;
                    }
                    Ok((MmdbValue::Array(items), at))
                }
            }
            14 => match size {
                0 => Ok((MmdbValue::Bool(false), at)),
                1 => Ok((MmdbValue::Bool(true), at)),
                _ => Err(MmdbError::BadSize),
            },
            15 => {
                if size != 4 {
                    return Err(MmdbError::BadSize);
                }
                let n = u32::try_from(be(self.slice(at, 4)?)).map_err(|_| MmdbError::BadSize)?;
                Ok((MmdbValue::Float(f32::from_bits(n)), at + 4))
            }
            // 12 (data cache container) and 13 (end marker) never appear in a record.
            _ => Err(MmdbError::BadType),
        }
    }
}

fn find_marker(buf: &[u8]) -> Option<usize> {
    // The metadata (after the marker) lies in the last window, so the marker itself may start up
    // to its own length earlier.
    let from = buf.len().saturating_sub(METADATA_SEARCH_WINDOW + METADATA_MARKER.len());
    let window = buf.get(from..)?;
    window.windows(METADATA_MARKER.len()).rposition(|w| w == METADATA_MARKER).map(|p| from + p)
}

fn meta_uint(m: &MmdbValue, key: &'static str, why: &'static str) -> Result<u64, MmdbError> {
    m.get(key).and_then(MmdbValue::as_u64).ok_or(MmdbError::BadMetadata(why))
}

/// The database bytes, shared without copying.
#[derive(Clone)]
enum Storage {
    Owned(Arc<Vec<u8>>),
    Shared(Arc<[u8]>),
}

impl Storage {
    fn bytes(&self) -> &[u8] {
        match self {
            Storage::Owned(v) => v.as_slice(),
            Storage::Shared(s) => s,
        }
    }
}

/// An opened MaxMind DB held in memory. Cloning shares the bytes.
#[derive(Clone)]
pub struct MmdbReader {
    buf: Storage,
    info: MmdbInfo,
    data_start: usize,
    data_end: usize,
    ipv4_start: u32,
}

impl fmt::Debug for MmdbReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MmdbReader").field("info", &self.info).finish_non_exhaustive()
    }
}

/// The network holding an address: its prefix length and the record's data-section offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmdbHit {
    /// Prefix length of the matched network, in the address family asked.
    pub prefix_len: u8,
    /// Offset of the record in the data section.
    pub data_offset: usize,
}

impl MmdbReader {
    /// Open a database from owned bytes (no copy).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<MmdbReader, MmdbError> {
        if bytes.len() > MAX_DB_BYTES {
            return Err(MmdbError::TooLarge);
        }
        MmdbReader::open(Storage::Owned(Arc::new(bytes)))
    }

    /// Open a database from shared bytes (no copy; the caller may keep its own handle).
    pub fn from_shared(bytes: Arc<[u8]>) -> Result<MmdbReader, MmdbError> {
        if bytes.len() > MAX_DB_BYTES {
            return Err(MmdbError::TooLarge);
        }
        MmdbReader::open(Storage::Shared(bytes))
    }

    /// Open a database from borrowed bytes (copied once).
    pub fn from_slice(bytes: &[u8]) -> Result<MmdbReader, MmdbError> {
        if bytes.len() > MAX_DB_BYTES {
            return Err(MmdbError::TooLarge);
        }
        MmdbReader::open(Storage::Shared(Arc::from(bytes)))
    }

    /// Check the metadata, the tree's size against the file and the separator, and find the
    /// IPv4 subtree. Records are checked when they are looked up.
    fn open(buf: Storage) -> Result<MmdbReader, MmdbError> {
        let bytes = buf.bytes();
        let marker = find_marker(bytes).ok_or(MmdbError::NoMetadata)?;
        let meta_start = marker.checked_add(METADATA_MARKER.len()).ok_or(MmdbError::NoMetadata)?;
        let section = bytes.get(meta_start..).ok_or(MmdbError::NoMetadata)?;
        let (m, _) = Decoder::new(section).decode(0, 0, 0)?;
        if !matches!(m, MmdbValue::Map(_)) {
            return Err(MmdbError::BadMetadata("mmdb_metadata_not_a_map"));
        }
        let major = meta_uint(&m, "binary_format_major_version", "mmdb_metadata_version")?;
        if major != 2 {
            return Err(MmdbError::BadMetadata("mmdb_unsupported_version"));
        }
        let minor = m.get("binary_format_minor_version").and_then(MmdbValue::as_u64).unwrap_or(0);
        let node_count = meta_uint(&m, "node_count", "mmdb_metadata_node_count")?;
        let node_count = u32::try_from(node_count).map_err(|_| MmdbError::BadMetadata("mmdb_metadata_node_count"))?;
        if node_count == 0 {
            return Err(MmdbError::BadMetadata("mmdb_metadata_node_count"));
        }
        let record_size = match meta_uint(&m, "record_size", "mmdb_metadata_record_size")? {
            24 => 24u16,
            28 => 28,
            32 => 32,
            _ => return Err(MmdbError::BadMetadata("mmdb_metadata_record_size")),
        };
        let ip_version = match meta_uint(&m, "ip_version", "mmdb_metadata_ip_version")? {
            4 => 4u16,
            6 => 6,
            _ => return Err(MmdbError::BadMetadata("mmdb_metadata_ip_version")),
        };
        let database_type = m
            .get("database_type")
            .and_then(MmdbValue::as_str)
            .and_then(|s| sanitize_text(s, MAX_DATABASE_TYPE))
            .ok_or(MmdbError::BadMetadata("mmdb_metadata_database_type"))?;
        let build_epoch = m.get("build_epoch").and_then(MmdbValue::as_u64).unwrap_or(0);
        // Two records of `record_size` bits per node, in bytes.
        let tree_bytes = u64::from(node_count) * u64::from(record_size) / 4;
        let tree_bytes = usize::try_from(tree_bytes).map_err(|_| MmdbError::BadTree)?;
        let data_start = tree_bytes.checked_add(DATA_SEPARATOR_BYTES).ok_or(MmdbError::BadTree)?;
        if data_start > marker {
            return Err(MmdbError::BadTree);
        }
        if bytes.get(tree_bytes..data_start).is_none_or(|sep| sep.iter().any(|b| *b != 0)) {
            return Err(MmdbError::BadTree);
        }
        let info = MmdbInfo {
            node_count,
            record_size,
            ip_version,
            database_type,
            build_epoch,
            binary_format_major_version: 2,
            binary_format_minor_version: u16::try_from(minor).unwrap_or(u16::MAX),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        };
        let mut r = MmdbReader { buf, info, data_start, data_end: marker, ipv4_start: 0 };
        if r.info.ip_version == 6 {
            let mut node = 0u32;
            let mut depth = 0u8;
            while depth < 96 && node < r.info.node_count {
                node = r.child(node, false)?;
                depth += 1;
            }
            r.ipv4_start = node;
        }
        Ok(r)
    }

    /// The metadata.
    pub fn metadata(&self) -> &MmdbInfo {
        &self.info
    }

    /// Size of the database in memory, bytes.
    pub fn len_bytes(&self) -> usize {
        self.buf.bytes().len()
    }

    fn child(&self, node: u32, right: bool) -> Result<u32, MmdbError> {
        let per_node = usize::from(self.info.record_size) / 4;
        let off =
            usize::try_from(node).map_err(|_| MmdbError::BadTree)?.checked_mul(per_node).ok_or(MmdbError::BadTree)?;
        let end = off.checked_add(per_node).ok_or(MmdbError::BadTree)?;
        let b = self.buf.bytes().get(off..end).ok_or(MmdbError::BadTree)?;
        let v = match (self.info.record_size, b) {
            (24, [a0, a1, a2, b0, b1, b2]) => {
                if right {
                    be(&[*b0, *b1, *b2])
                } else {
                    be(&[*a0, *a1, *a2])
                }
            }
            (28, [a0, a1, a2, mid, b0, b1, b2]) => {
                if right {
                    (u64::from(mid & 0x0f) << 24) | be(&[*b0, *b1, *b2])
                } else {
                    (u64::from(mid & 0xf0) << 20) | be(&[*a0, *a1, *a2])
                }
            }
            (32, [a0, a1, a2, a3, b0, b1, b2, b3]) => {
                if right {
                    be(&[*b0, *b1, *b2, *b3])
                } else {
                    be(&[*a0, *a1, *a2, *a3])
                }
            }
            _ => return Err(MmdbError::BadTree),
        };
        u32::try_from(v).map_err(|_| MmdbError::BadTree)
    }

    /// Find the network holding `ip`. IPv4-mapped IPv6 addresses are looked up as IPv4; an IPv6
    /// address in an IPv4-only database has no answer.
    pub fn find(&self, ip: IpAddr) -> Result<Option<MmdbHit>, MmdbError> {
        let (bits, width, mut node): (u128, u8, u32) = match super::scope::unmap(ip) {
            IpAddr::V4(v4) => {
                let start = if self.info.ip_version == 6 { self.ipv4_start } else { 0 };
                (u128::from(u32::from(v4)) << 96, 32, start)
            }
            IpAddr::V6(v6) => {
                if self.info.ip_version == 4 {
                    return Ok(None);
                }
                (u128::from(v6), 128, 0)
            }
        };
        let mut depth: u8 = 0;
        while depth < width && node < self.info.node_count {
            let bit = (bits >> (127 - u32::from(depth))) & 1 == 1;
            node = self.child(node, bit)?;
            depth += 1;
        }
        let n = self.info.node_count;
        if node == n {
            return Ok(None);
        }
        if node < n {
            // Out of address bits on a node: the tree is deeper than the address.
            return Err(MmdbError::BadTree);
        }
        let rel = usize::try_from(node - n).map_err(|_| MmdbError::BadPointer)?;
        let data_offset = rel.checked_sub(DATA_SEPARATOR_BYTES).ok_or(MmdbError::BadPointer)?;
        if data_offset >= self.data_end.saturating_sub(self.data_start) {
            return Err(MmdbError::BadPointer);
        }
        Ok(Some(MmdbHit { prefix_len: depth, data_offset }))
    }

    /// Decode the record at `data_offset` (from [`MmdbReader::find`]).
    pub fn decode(&self, data_offset: usize) -> Result<MmdbValue, MmdbError> {
        let section = self.buf.bytes().get(self.data_start..self.data_end).ok_or(MmdbError::Truncated)?;
        Ok(Decoder::new(section).decode(data_offset, 0, 0)?.0)
    }

    /// [`MmdbReader::find`] then [`MmdbReader::decode`]: the prefix length and the record.
    pub fn lookup_value(&self, ip: IpAddr) -> Result<Option<(u8, MmdbValue)>, MmdbError> {
        match self.find(ip)? {
            None => Ok(None),
            Some(hit) => Ok(Some((hit.prefix_len, self.decode(hit.data_offset)?))),
        }
    }

    /// Location fields of `ip`, or why the record could not be read. `Ok(None)` when the
    /// database has no record, or the record has no location field.
    pub fn try_lookup_geo(&self, ip: IpAddr) -> Result<Option<GeoLocation>, MmdbError> {
        Ok(self.lookup_value(ip)?.and_then(|(_, rec)| geo_from_record(&rec)))
    }

    /// AS fields of `ip`, or why the record could not be read. `Ok(None)` when the database has
    /// no record, or the record has no usable AS number.
    pub fn try_lookup_asn(&self, ip: IpAddr) -> Result<Option<AsnInfo>, MmdbError> {
        Ok(self.lookup_value(ip)?.and_then(|(_, rec)| asn_from_record(&rec)))
    }

    /// Location of `ip` (City or Country database); `None` when absent or unreadable.
    pub fn lookup_geo(&self, ip: IpAddr) -> Option<GeoLocation> {
        self.try_lookup_geo(ip).ok().flatten()
    }

    /// Autonomous system of `ip` (ASN database); `None` when absent or unreadable.
    pub fn lookup_asn(&self, ip: IpAddr) -> Option<AsnInfo> {
        self.try_lookup_asn(ip).ok().flatten()
    }
}

fn text(v: Option<&MmdbValue>, max: usize) -> Option<String> {
    v.and_then(MmdbValue::as_str).and_then(|s| sanitize_text(s, max))
}

fn iso_code(v: Option<&MmdbValue>) -> Option<String> {
    let s = v.and_then(MmdbValue::as_str)?.trim();
    (s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic())).then(|| s.to_ascii_uppercase())
}

fn coordinate(v: Option<&MmdbValue>, limit: f64) -> Option<f64> {
    v.and_then(MmdbValue::as_f64).filter(|x| x.is_finite() && x.abs() <= limit)
}

/// The location fields of a City, Country or IPinfo Lite record.
pub(crate) fn geo_from_record(rec: &MmdbValue) -> Option<GeoLocation> {
    let country = rec.get("country").filter(|v| matches!(v, MmdbValue::Map(_)));
    let registered = rec.get("registered_country");
    let country_iso = iso_code(country.and_then(|c| c.get("iso_code")))
        .or_else(|| iso_code(registered.and_then(|c| c.get("iso_code"))))
        .or_else(|| iso_code(rec.get("country_code")));
    let country_name = text(country.and_then(|c| c.path(&["names", "en"])), MAX_GEO_TEXT)
        .or_else(|| text(registered.and_then(|c| c.path(&["names", "en"])), MAX_GEO_TEXT))
        .or_else(|| text(rec.get("country"), MAX_GEO_TEXT));
    let first_sub = rec.get("subdivisions").and_then(|s| s.item(0));
    let region = text(first_sub.and_then(|s| s.path(&["names", "en"])), MAX_GEO_TEXT)
        .or_else(|| text(first_sub.and_then(|s| s.get("iso_code")), MAX_GEO_TEXT))
        .or_else(|| text(rec.get("region"), MAX_GEO_TEXT));
    let city = text(rec.path(&["city", "names", "en"]), MAX_GEO_TEXT).or_else(|| text(rec.get("city"), MAX_GEO_TEXT));
    let location = rec.get("location");
    let latitude = coordinate(location.and_then(|l| l.get("latitude")).or_else(|| rec.get("latitude")), 90.0);
    let longitude = coordinate(location.and_then(|l| l.get("longitude")).or_else(|| rec.get("longitude")), 180.0);
    // A lone coordinate is not a position.
    let (latitude, longitude) = match (latitude, longitude) {
        (Some(a), Some(b)) => (Some(a), Some(b)),
        _ => (None, None),
    };
    let g = GeoLocation { country_iso, country_name, region, city, latitude, longitude };
    (!g.is_empty()).then_some(g)
}

/// The AS fields of an ASN or IPinfo Lite record.
pub(crate) fn asn_from_record(rec: &MmdbValue) -> Option<AsnInfo> {
    let asn = match rec.get("autonomous_system_number") {
        Some(v) => v.as_u64(),
        None => match rec.get("asn") {
            Some(MmdbValue::Str(s)) => {
                let t = s.trim();
                let digits = t.strip_prefix("AS").or_else(|| t.strip_prefix("as")).unwrap_or(t);
                (!digits.is_empty() && digits.len() <= 10 && digits.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| digits.parse::<u64>().ok())
                    .flatten()
            }
            Some(v) => v.as_u64(),
            None => None,
        },
    };
    let asn = asn.and_then(|n| u32::try_from(n).ok()).filter(|n| *n != 0)?;
    let org = text(rec.get("autonomous_system_organization"), MAX_ORG_TEXT)
        .or_else(|| text(rec.get("as_name"), MAX_ORG_TEXT));
    Some(AsnInfo { asn, org })
}
