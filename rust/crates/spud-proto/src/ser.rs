//! `serde::Serializer` that produces a [`Value`] (no serde_json needed).
//!
//! Rules (all match Python `canonical()` semantics):
//! - NaN/Infinity are errors (`allow_nan=False`);
//! - map keys must be strings (Python would sort int keys numerically and then
//!   stringify them, which a string-keyed map cannot reproduce, so we refuse);
//! - enums are externally tagged like serde_json (`"Unit"` / `{"Variant": ...}`);
//! - `Option::None` and unit are `null`; bytes become an array of integers.

use crate::value::{BIGINT_TOKEN, Map, Number, Value};
use serde::ser::{self, Serialize};

/// Error converting a typed value to a [`Value`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SerError {
    /// NaN or infinity (Python `allow_nan=False`).
    #[error("nonfinite_json")]
    NonFinite,
    /// A map key that is not a string.
    #[error("non_string_key")]
    NonStringKey,
    /// Error raised by a `Serialize` impl.
    #[error("serialize_error: {0}")]
    Custom(String),
}

impl SerError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            SerError::NonFinite => "nonfinite_json",
            SerError::NonStringKey => "non_string_key",
            SerError::Custom(_) => "serialize_error",
        }
    }
}

impl ser::Error for SerError {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        let mut s = msg.to_string();
        // On a character boundary: `truncate` panics inside a multi-byte character.
        s.truncate(s.floor_char_boundary(200));
        SerError::Custom(s)
    }
}

/// Convert any `Serialize` value into a [`Value`].
pub fn to_value<T: Serialize + ?Sized>(value: &T) -> Result<Value, SerError> {
    value.serialize(ValueSerializer)
}

/// The serializer. Usually used through [`to_value`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ValueSerializer;

fn float(v: f64) -> Result<Value, SerError> {
    Number::from_f64(v).map(Value::Number).ok_or(SerError::NonFinite)
}

impl ser::Serializer for ValueSerializer {
    type Ok = Value;
    type Error = SerError;
    type SerializeSeq = SeqSer;
    type SerializeTuple = SeqSer;
    type SerializeTupleStruct = SeqSer;
    type SerializeTupleVariant = TupleVariantSer;
    type SerializeMap = MapSer;
    type SerializeStruct = MapSer;
    type SerializeStructVariant = StructVariantSer;

    fn serialize_bool(self, v: bool) -> Result<Value, SerError> {
        Ok(Value::Bool(v))
    }
    fn serialize_i8(self, v: i8) -> Result<Value, SerError> {
        Ok(Value::from(v))
    }
    fn serialize_i16(self, v: i16) -> Result<Value, SerError> {
        Ok(Value::from(v))
    }
    fn serialize_i32(self, v: i32) -> Result<Value, SerError> {
        Ok(Value::from(v))
    }
    fn serialize_i64(self, v: i64) -> Result<Value, SerError> {
        Ok(Value::from(v))
    }
    fn serialize_i128(self, v: i128) -> Result<Value, SerError> {
        Ok(Value::Number(Number::from_i128(v)))
    }
    fn serialize_u8(self, v: u8) -> Result<Value, SerError> {
        Ok(Value::from(v))
    }
    fn serialize_u16(self, v: u16) -> Result<Value, SerError> {
        Ok(Value::from(v))
    }
    fn serialize_u32(self, v: u32) -> Result<Value, SerError> {
        Ok(Value::from(v))
    }
    fn serialize_u64(self, v: u64) -> Result<Value, SerError> {
        Ok(Value::from(v))
    }
    fn serialize_u128(self, v: u128) -> Result<Value, SerError> {
        Ok(Value::Number(Number::from_u128(v)))
    }
    fn serialize_f32(self, v: f32) -> Result<Value, SerError> {
        float(f64::from(v))
    }
    fn serialize_f64(self, v: f64) -> Result<Value, SerError> {
        float(v)
    }
    fn serialize_char(self, v: char) -> Result<Value, SerError> {
        Ok(Value::String(v.to_string()))
    }
    fn serialize_str(self, v: &str) -> Result<Value, SerError> {
        Ok(Value::String(v.to_owned()))
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<Value, SerError> {
        Ok(Value::Array(v.iter().map(|b| Value::from(*b)).collect()))
    }
    fn serialize_none(self) -> Result<Value, SerError> {
        Ok(Value::Null)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Value, SerError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<Value, SerError> {
        Ok(Value::Null)
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value, SerError> {
        Ok(Value::Null)
    }
    fn serialize_unit_variant(self, _n: &'static str, _i: u32, variant: &'static str) -> Result<Value, SerError> {
        Ok(Value::String(variant.to_owned()))
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, name: &'static str, value: &T) -> Result<Value, SerError> {
        if name == BIGINT_TOKEN {
            let text = value.serialize(self)?;
            return match text {
                Value::String(s) => Number::parse_integer(&s)
                    .map(Value::Number)
                    .map_err(|e| SerError::Custom(e.to_string())),
                _ => Err(SerError::Custom("invalid big integer".to_owned())),
            };
        }
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _n: &'static str,
        _i: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Value, SerError> {
        let mut m = Map::new();
        m.insert(variant.to_owned(), value.serialize(self)?);
        Ok(Value::Object(m))
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<SeqSer, SerError> {
        Ok(SeqSer(Vec::with_capacity(len.unwrap_or(0).min(4096))))
    }
    fn serialize_tuple(self, len: usize) -> Result<SeqSer, SerError> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(self, _n: &'static str, len: usize) -> Result<SeqSer, SerError> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_variant(
        self,
        _n: &'static str,
        _i: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<TupleVariantSer, SerError> {
        Ok(TupleVariantSer { variant, items: Vec::with_capacity(len.min(4096)) })
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<MapSer, SerError> {
        Ok(MapSer { map: Map::new(), key: None })
    }
    fn serialize_struct(self, _n: &'static str, _len: usize) -> Result<MapSer, SerError> {
        Ok(MapSer { map: Map::new(), key: None })
    }
    fn serialize_struct_variant(
        self,
        _n: &'static str,
        _i: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<StructVariantSer, SerError> {
        Ok(StructVariantSer { variant, map: Map::new() })
    }
}

#[doc(hidden)]
pub struct SeqSer(Vec<Value>);

impl ser::SerializeSeq for SeqSer {
    type Ok = Value;
    type Error = SerError;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
        self.0.push(to_value(value)?);
        Ok(())
    }
    fn end(self) -> Result<Value, SerError> {
        Ok(Value::Array(self.0))
    }
}

impl ser::SerializeTuple for SeqSer {
    type Ok = Value;
    type Error = SerError;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
        ser::SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<Value, SerError> {
        ser::SerializeSeq::end(self)
    }
}

impl ser::SerializeTupleStruct for SeqSer {
    type Ok = Value;
    type Error = SerError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
        ser::SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<Value, SerError> {
        ser::SerializeSeq::end(self)
    }
}

#[doc(hidden)]
pub struct TupleVariantSer {
    variant: &'static str,
    items: Vec<Value>,
}

impl ser::SerializeTupleVariant for TupleVariantSer {
    type Ok = Value;
    type Error = SerError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
        self.items.push(to_value(value)?);
        Ok(())
    }
    fn end(self) -> Result<Value, SerError> {
        let mut m = Map::new();
        m.insert(self.variant.to_owned(), Value::Array(self.items));
        Ok(Value::Object(m))
    }
}

#[doc(hidden)]
pub struct MapSer {
    map: Map,
    key: Option<String>,
}

impl ser::SerializeMap for MapSer {
    type Ok = Value;
    type Error = SerError;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), SerError> {
        self.key = Some(key.serialize(KeySerializer)?);
        Ok(())
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
        let key = self.key.take().ok_or_else(|| SerError::Custom("value without key".to_owned()))?;
        self.map.insert(key, to_value(value)?);
        Ok(())
    }
    fn end(self) -> Result<Value, SerError> {
        Ok(Value::Object(self.map))
    }
}

impl ser::SerializeStruct for MapSer {
    type Ok = Value;
    type Error = SerError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), SerError> {
        self.map.insert(key.to_owned(), to_value(value)?);
        Ok(())
    }
    fn end(self) -> Result<Value, SerError> {
        Ok(Value::Object(self.map))
    }
}

#[doc(hidden)]
pub struct StructVariantSer {
    variant: &'static str,
    map: Map,
}

impl ser::SerializeStructVariant for StructVariantSer {
    type Ok = Value;
    type Error = SerError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), SerError> {
        self.map.insert(key.to_owned(), to_value(value)?);
        Ok(())
    }
    fn end(self) -> Result<Value, SerError> {
        let mut m = Map::new();
        m.insert(self.variant.to_owned(), Value::Object(self.map));
        Ok(Value::Object(m))
    }
}

/// Map keys: strings (and chars / unit variants / string newtypes) only.
struct KeySerializer;

impl ser::Serializer for KeySerializer {
    type Ok = String;
    type Error = SerError;
    type SerializeSeq = ser::Impossible<String, SerError>;
    type SerializeTuple = ser::Impossible<String, SerError>;
    type SerializeTupleStruct = ser::Impossible<String, SerError>;
    type SerializeTupleVariant = ser::Impossible<String, SerError>;
    type SerializeMap = ser::Impossible<String, SerError>;
    type SerializeStruct = ser::Impossible<String, SerError>;
    type SerializeStructVariant = ser::Impossible<String, SerError>;

    fn serialize_str(self, v: &str) -> Result<String, SerError> {
        Ok(v.to_owned())
    }
    fn serialize_char(self, v: char) -> Result<String, SerError> {
        Ok(v.to_string())
    }
    fn serialize_unit_variant(self, _n: &'static str, _i: u32, variant: &'static str) -> Result<String, SerError> {
        Ok(variant.to_owned())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _n: &'static str, value: &T) -> Result<String, SerError> {
        value.serialize(self)
    }
    fn serialize_bool(self, _v: bool) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_i8(self, _v: i8) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_i16(self, _v: i16) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_i32(self, _v: i32) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_i64(self, _v: i64) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_u8(self, _v: u8) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_u16(self, _v: u16) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_u32(self, _v: u32) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_u64(self, _v: u64) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_f32(self, _v: f32) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_f64(self, _v: f64) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_none(self) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, _v: &T) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_unit(self) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_unit_struct(self, _n: &'static str) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _n: &'static str,
        _i: u32,
        _v: &'static str,
        _value: &T,
    ) -> Result<String, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_tuple_struct(self, _n: &'static str, _len: usize) -> Result<Self::SerializeTupleStruct, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_tuple_variant(
        self,
        _n: &'static str,
        _i: u32,
        _v: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_struct(self, _n: &'static str, _len: usize) -> Result<Self::SerializeStruct, SerError> {
        Err(SerError::NonStringKey)
    }
    fn serialize_struct_variant(
        self,
        _n: &'static str,
        _i: u32,
        _v: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, SerError> {
        Err(SerError::NonStringKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fails to serialize with this message, as a `Serialize` impl that quotes its input would.
    struct Fails(String);

    impl Serialize for Fails {
        fn serialize<S: ser::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(ser::Error::custom(&self.0))
        }
    }

    #[test]
    fn a_long_error_message_is_cut_between_characters() {
        // Every alignment of a 2, 3 and 4-byte character against the 200-byte bound.
        for c in ["é", "€", "😀"] {
            for lead in 0..4 {
                let text = "x".repeat(lead) + &c.repeat(200);
                let Err(SerError::Custom(cut)) = to_value(&Fails(text.clone())) else { panic!("no error") };
                assert!(text.starts_with(&cut) && cut.len() <= 200 && cut.len() > 196, "{c} {lead} {}", cut.len());
            }
        }
        assert_eq!(to_value(&Fails("short".into())), Err(SerError::Custom("short".into())));
    }
}
