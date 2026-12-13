//! The SHA-256 of a value's canonical v1 JSON ([`spud_proto::canonical`]), computed without
//! building it: no [`spud_proto::Value`] tree and no copy of the whole encoding.
//!
//! The bytes fed to the hasher are exactly those of
//! `spud_proto::canonical::to_vec_serialize(value)`: object members in byte order of their keys,
//! no whitespace, strings escaped by [`spud_proto::canonical::write_string`] itself (printable
//! ASCII kept, `\b \f \n \r \t \" \\` short, everything else `\uXXXX` with surrogate pairs),
//! integers in full decimal, floats as [`spud_proto::canonical::python_float_repr`], `None` and
//! unit as `null`, a unit variant as its name and a newtype variant as `{"Name":value}`.
//!
//! Members of a struct can only be written once every smaller key is known, so each struct's
//! members are encoded into small buffers of their own and written in key order, except the last
//! member: when it arrives every other key has been seen (the `len` serde passes counts exactly the
//! members it will write), so it is written straight through. A struct whose big member is
//! declared last (the device list of a state, the recent deviations of a device) therefore holds
//! at most one element's encoding at a time. Shapes the state never has (maps, tuple and struct
//! variants, the private big-integer newtype) are refused with an error rather than guessed.
#![forbid(unsafe_code)]

use serde::ser::{self, Impossible, Serialize};
use spud_proto::canonical::{python_float_repr, write_string};
use spud_proto::digest::{Sha256Hasher, Sha256Hex};

/// Why a value could not be digested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DigestError {
    /// NaN or infinity (canonical JSON has none).
    NonFinite,
    /// A shape this writer does not encode (map, tuple or struct variant, big integer).
    Unsupported,
    /// A struct named the same member twice, or more members than it announced.
    Members,
    /// An error raised by a `Serialize` impl.
    Custom,
}

impl std::fmt::Display for DigestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DigestError::NonFinite => "nonfinite_json",
            DigestError::Unsupported => "canonical_digest_unsupported",
            DigestError::Members => "canonical_digest_members",
            DigestError::Custom => "serialize_error",
        })
    }
}

impl std::error::Error for DigestError {}

impl ser::Error for DigestError {
    fn custom<T: std::fmt::Display>(_msg: T) -> Self {
        DigestError::Custom
    }
}

/// SHA-256 (lowercase hex) of the canonical v1 JSON of `value`.
pub(crate) fn canonical_sha256<T: Serialize + ?Sized>(value: &T) -> Result<Sha256Hex, DigestError> {
    let mut sink = HashSink { hasher: Sha256Hasher::new(), scratch: Vec::new() };
    value.serialize(Canon { out: &mut sink })?;
    Ok(sink.hasher.finish())
}

/// Where encoded bytes go.
trait Sink {
    fn raw(&mut self, bytes: &[u8]);
    fn string(&mut self, s: &str);
}

impl Sink for Vec<u8> {
    fn raw(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
    fn string(&mut self, s: &str) {
        write_string(s, self);
    }
}

struct HashSink {
    hasher: Sha256Hasher,
    /// One escaped string at a time (strings in the state are at most 4,096 bytes).
    scratch: Vec<u8>,
}

impl Sink for HashSink {
    fn raw(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }
    fn string(&mut self, s: &str) {
        self.scratch.clear();
        write_string(s, &mut self.scratch);
        self.hasher.update(&self.scratch);
    }
}

fn put_integer<S: Sink + ?Sized>(out: &mut S, negative: bool, mut magnitude: u128) {
    // u128::MAX has 39 digits; one more for the sign.
    let mut buf = [0u8; 40];
    let mut start = buf.len();
    loop {
        start -= 1;
        if let Some(slot) = buf.get_mut(start) {
            *slot = b'0' + (magnitude % 10) as u8;
        }
        magnitude /= 10;
        if magnitude == 0 {
            break;
        }
    }
    if negative {
        start -= 1;
        if let Some(slot) = buf.get_mut(start) {
            *slot = b'-';
        }
    }
    out.raw(buf.get(start..).unwrap_or_default());
}

fn put_signed<S: Sink + ?Sized>(out: &mut S, v: i128) {
    put_integer(out, v < 0, v.unsigned_abs());
}

fn put_float<S: Sink + ?Sized>(out: &mut S, v: f64) -> Result<(), DigestError> {
    if !v.is_finite() {
        return Err(DigestError::NonFinite);
    }
    out.raw(python_float_repr(v).as_bytes());
    Ok(())
}

/// The serializer: writes the canonical encoding of one value into `out`.
struct Canon<'a, S: Sink> {
    out: &'a mut S,
}

/// The private newtype name `spud_proto` gives big integers (encoded as a number, not a string).
fn is_private_newtype(name: &str) -> bool {
    name.starts_with("$spud_proto::")
}

impl<'a, S: Sink> ser::Serializer for Canon<'a, S> {
    type Ok = ();
    type Error = DigestError;
    type SerializeSeq = SeqCanon<'a, S>;
    type SerializeTuple = SeqCanon<'a, S>;
    type SerializeTupleStruct = SeqCanon<'a, S>;
    type SerializeTupleVariant = Impossible<(), DigestError>;
    type SerializeMap = Impossible<(), DigestError>;
    type SerializeStruct = StructCanon<'a, S>;
    type SerializeStructVariant = Impossible<(), DigestError>;

    fn serialize_bool(self, v: bool) -> Result<(), DigestError> {
        self.out.raw(if v { b"true" } else { b"false" });
        Ok(())
    }
    fn serialize_i8(self, v: i8) -> Result<(), DigestError> {
        put_signed(self.out, i128::from(v));
        Ok(())
    }
    fn serialize_i16(self, v: i16) -> Result<(), DigestError> {
        put_signed(self.out, i128::from(v));
        Ok(())
    }
    fn serialize_i32(self, v: i32) -> Result<(), DigestError> {
        put_signed(self.out, i128::from(v));
        Ok(())
    }
    fn serialize_i64(self, v: i64) -> Result<(), DigestError> {
        put_signed(self.out, i128::from(v));
        Ok(())
    }
    fn serialize_i128(self, v: i128) -> Result<(), DigestError> {
        put_signed(self.out, v);
        Ok(())
    }
    fn serialize_u8(self, v: u8) -> Result<(), DigestError> {
        put_integer(self.out, false, u128::from(v));
        Ok(())
    }
    fn serialize_u16(self, v: u16) -> Result<(), DigestError> {
        put_integer(self.out, false, u128::from(v));
        Ok(())
    }
    fn serialize_u32(self, v: u32) -> Result<(), DigestError> {
        put_integer(self.out, false, u128::from(v));
        Ok(())
    }
    fn serialize_u64(self, v: u64) -> Result<(), DigestError> {
        put_integer(self.out, false, u128::from(v));
        Ok(())
    }
    fn serialize_u128(self, v: u128) -> Result<(), DigestError> {
        put_integer(self.out, false, v);
        Ok(())
    }
    fn serialize_f32(self, v: f32) -> Result<(), DigestError> {
        put_float(self.out, f64::from(v))
    }
    fn serialize_f64(self, v: f64) -> Result<(), DigestError> {
        put_float(self.out, v)
    }
    fn serialize_char(self, v: char) -> Result<(), DigestError> {
        let mut buf = [0u8; 4];
        self.out.string(v.encode_utf8(&mut buf));
        Ok(())
    }
    fn serialize_str(self, v: &str) -> Result<(), DigestError> {
        self.out.string(v);
        Ok(())
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<(), DigestError> {
        self.out.raw(b"[");
        for (i, b) in v.iter().enumerate() {
            if i > 0 {
                self.out.raw(b",");
            }
            put_integer(self.out, false, u128::from(*b));
        }
        self.out.raw(b"]");
        Ok(())
    }
    fn serialize_none(self) -> Result<(), DigestError> {
        self.out.raw(b"null");
        Ok(())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), DigestError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), DigestError> {
        self.out.raw(b"null");
        Ok(())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), DigestError> {
        self.out.raw(b"null");
        Ok(())
    }
    fn serialize_unit_variant(self, _n: &'static str, _i: u32, variant: &'static str) -> Result<(), DigestError> {
        self.out.string(variant);
        Ok(())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, name: &'static str, value: &T) -> Result<(), DigestError> {
        if is_private_newtype(name) {
            return Err(DigestError::Unsupported);
        }
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _n: &'static str,
        _i: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), DigestError> {
        self.out.raw(b"{");
        self.out.string(variant);
        self.out.raw(b":");
        value.serialize(Canon { out: &mut *self.out })?;
        self.out.raw(b"}");
        Ok(())
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<SeqCanon<'a, S>, DigestError> {
        self.out.raw(b"[");
        Ok(SeqCanon { out: self.out, first: true })
    }
    fn serialize_tuple(self, len: usize) -> Result<SeqCanon<'a, S>, DigestError> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(self, _n: &'static str, len: usize) -> Result<SeqCanon<'a, S>, DigestError> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_variant(
        self,
        _n: &'static str,
        _i: u32,
        _v: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, DigestError> {
        Err(DigestError::Unsupported)
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, DigestError> {
        Err(DigestError::Unsupported)
    }
    fn serialize_struct(self, _n: &'static str, len: usize) -> Result<StructCanon<'a, S>, DigestError> {
        Ok(StructCanon { out: self.out, len, seen: 0, held: Vec::with_capacity(len.min(64)), done: false })
    }
    fn serialize_struct_variant(
        self,
        _n: &'static str,
        _i: u32,
        _v: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, DigestError> {
        Err(DigestError::Unsupported)
    }
}

/// An array: elements are written straight through.
struct SeqCanon<'a, S: Sink> {
    out: &'a mut S,
    first: bool,
}

impl<S: Sink> ser::SerializeSeq for SeqCanon<'_, S> {
    type Ok = ();
    type Error = DigestError;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), DigestError> {
        if !self.first {
            self.out.raw(b",");
        }
        self.first = false;
        value.serialize(Canon { out: &mut *self.out })
    }
    fn end(self) -> Result<(), DigestError> {
        self.out.raw(b"]");
        Ok(())
    }
}

impl<S: Sink> ser::SerializeTuple for SeqCanon<'_, S> {
    type Ok = ();
    type Error = DigestError;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), DigestError> {
        ser::SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<(), DigestError> {
        ser::SerializeSeq::end(self)
    }
}

impl<S: Sink> ser::SerializeTupleStruct for SeqCanon<'_, S> {
    type Ok = ();
    type Error = DigestError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), DigestError> {
        ser::SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<(), DigestError> {
        ser::SerializeSeq::end(self)
    }
}

/// An object: members held until every key is known (see the module notes).
struct StructCanon<'a, S: Sink> {
    out: &'a mut S,
    /// Members serde said it will write.
    len: usize,
    /// Members written so far.
    seen: usize,
    /// Encoded members not yet written.
    held: Vec<(&'static str, Vec<u8>)>,
    /// The object has been written.
    done: bool,
}

impl<S: Sink> StructCanon<'_, S> {
    /// Sort the held members and refuse a repeated key.
    fn sort_held(&mut self) -> Result<(), DigestError> {
        self.held.sort_unstable_by(|a, b| a.0.cmp(b.0));
        if self.held.windows(2).any(|w| matches!(w, [a, b] if a.0 == b.0)) {
            return Err(DigestError::Members);
        }
        Ok(())
    }

    fn put_member(out: &mut S, first: &mut bool, key: &str) {
        if !*first {
            out.raw(b",");
        }
        *first = false;
        out.string(key);
        out.raw(b":");
    }
}

impl<S: Sink> ser::SerializeStruct for StructCanon<'_, S> {
    type Ok = ();
    type Error = DigestError;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), DigestError> {
        if self.done {
            return Err(DigestError::Members);
        }
        self.seen += 1;
        if self.seen < self.len {
            let mut buf = Vec::new();
            value.serialize(Canon { out: &mut buf })?;
            self.held.push((key, buf));
            return Ok(());
        }
        // The last member: every other key is known, so the object is written now, this member
        // straight through.
        self.sort_held()?;
        if self.held.iter().any(|(k, _)| *k == key) {
            return Err(DigestError::Members);
        }
        let held = std::mem::take(&mut self.held);
        let split = held.partition_point(|(k, _)| *k < key);
        let mut first = true;
        self.out.raw(b"{");
        let mut rest = held.into_iter();
        for (k, bytes) in rest.by_ref().take(split) {
            Self::put_member(self.out, &mut first, k);
            self.out.raw(&bytes);
        }
        Self::put_member(self.out, &mut first, key);
        value.serialize(Canon { out: &mut *self.out })?;
        for (k, bytes) in rest {
            Self::put_member(self.out, &mut first, k);
            self.out.raw(&bytes);
        }
        self.out.raw(b"}");
        self.done = true;
        Ok(())
    }

    fn end(mut self) -> Result<(), DigestError> {
        if self.done {
            return Ok(());
        }
        // Fewer members than announced (or none): write what was held, in key order.
        self.sort_held()?;
        let mut first = true;
        self.out.raw(b"{");
        for (k, bytes) in std::mem::take(&mut self.held) {
            Self::put_member(self.out, &mut first, k);
            self.out.raw(&bytes);
        }
        self.out.raw(b"}");
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, DigestError> {
    let mut out = Vec::new();
    value.serialize(Canon { out: &mut out })?;
    Ok(out)
}
