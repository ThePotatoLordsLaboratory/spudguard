//! `serde::Deserializer` over an owned [`Value`] (typed decoding without serde_json).
//!
//! Integers are delivered with their exact type (`visit_i64`/`visit_u64`), so a
//! `u16` port field rejects `70000`, an `i64` field rejects `1.0`, and an `f64`
//! field accepts integers (Python `type(x) in (int, float)`). Use
//! `#[serde(deny_unknown_fields)]` on structs to mirror Python `exact_keys`.

use crate::value::{BIGINT_TOKEN, Map, N, Number, Value};
use serde::de::{self, DeserializeOwned, IntoDeserializer, Visitor};

/// Typed decoding failure. `Display` is bounded and printable; log [`DeError::code`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid_schema: {message}")]
pub struct DeError {
    message: String,
}

impl DeError {
    /// Stable, log-safe code (`invalid_schema`).
    pub fn code(&self) -> &'static str {
        "invalid_schema"
    }

    /// Human-readable detail. May quote fragments of untrusted input: never
    /// log it on a production path; use [`DeError::code`].
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl de::Error for DeError {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        let raw = msg.to_string();
        let message: String = raw
            .chars()
            .take(160)
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        DeError { message }
    }
}

/// Decode a typed value from a [`Value`].
pub fn from_value<T: DeserializeOwned>(value: Value) -> Result<T, DeError> {
    T::deserialize(value)
}

impl Value {
    fn invalid_type<E: de::Error>(&self, exp: &dyn de::Expected) -> E {
        let unexp = match self {
            Value::Null => de::Unexpected::Unit,
            Value::Bool(b) => de::Unexpected::Bool(*b),
            Value::Number(n) => match &n.0 {
                N::I(i) => de::Unexpected::Signed(*i),
                N::U(u) => de::Unexpected::Unsigned(*u),
                N::F(f) => de::Unexpected::Float(*f),
                N::Big(_) => de::Unexpected::Other("big integer"),
            },
            Value::String(_) => de::Unexpected::Other("string"),
            Value::Array(_) => de::Unexpected::Seq,
            Value::Object(_) => de::Unexpected::Map,
        };
        E::invalid_type(unexp, exp)
    }
}

fn visit_number<'de, V: Visitor<'de>>(n: Number, visitor: V) -> Result<V::Value, DeError> {
    match n.0 {
        N::I(i) => visitor.visit_i64(i),
        N::U(u) => visitor.visit_u64(u),
        N::F(f) => visitor.visit_f64(f),
        N::Big(s) => visitor.visit_newtype_struct(de::value::StringDeserializer::<DeError>::new(String::from(s))),
    }
}

impl<'de> de::Deserializer<'de> for Value {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self {
            Value::Null => visitor.visit_unit(),
            Value::Bool(b) => visitor.visit_bool(b),
            Value::Number(n) => visit_number(n, visitor),
            Value::String(s) => visitor.visit_string(s),
            Value::Array(a) => visit_array(a, visitor),
            Value::Object(m) => visit_object(m, visitor),
        }
    }

    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self {
            Value::Number(Number(N::Big(s))) => match s.parse::<i128>() {
                Ok(v) => visitor.visit_i128(v),
                Err(_) => Err(de::Error::custom("integer out of range for i128")),
            },
            Value::Number(Number(N::I(i))) => visitor.visit_i128(i128::from(i)),
            Value::Number(Number(N::U(u))) => visitor.visit_i128(i128::from(u)),
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self {
            Value::Number(Number(N::Big(s))) => match s.parse::<u128>() {
                Ok(v) => visitor.visit_u128(v),
                Err(_) => Err(de::Error::custom("integer out of range for u128")),
            },
            Value::Number(Number(N::U(u))) => visitor.visit_u128(u128::from(u)),
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self {
            Value::Null => visitor.visit_none(),
            other => visitor.visit_some(other),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value, DeError> {
        if name == BIGINT_TOKEN {
            return self.deserialize_any(visitor);
        }
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, DeError> {
        match self {
            Value::String(variant) => visitor.visit_enum(EnumDe { variant, value: None }),
            Value::Object(m) => {
                let mut iter = m.into_iter();
                let (Some((variant, value)), None) = (iter.next(), iter.next()) else {
                    return Err(de::Error::invalid_value(
                        de::Unexpected::Map,
                        &"map with a single key",
                    ));
                };
                visitor.visit_enum(EnumDe { variant, value: Some(value) })
            }
            other => Err(other.invalid_type(&"string or map")),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self {
            Value::Null => visitor.visit_unit(),
            other => Err(other.invalid_type(&visitor)),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        drop(self);
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string
        bytes byte_buf seq tuple tuple_struct map struct identifier
    }
}

impl IntoDeserializer<'_, DeError> for Value {
    type Deserializer = Value;
    fn into_deserializer(self) -> Value {
        self
    }
}

/// Visit an array and require the visitor to consume every element, as
/// serde's own `SeqDeserializer::end` and serde_json do. Without this a
/// fixed-length visitor (tuple, `[T; N]`, or a struct read positionally)
/// would silently drop trailing elements, so an array-form record could
/// carry members that `deny_unknown_fields` never sees.
fn visit_array<'de, V: Visitor<'de>>(items: Vec<Value>, visitor: V) -> Result<V::Value, DeError> {
    let len = items.len();
    let mut seq = SeqDe { iter: items.into_iter() };
    let out = visitor.visit_seq(&mut seq)?;
    let left = seq.iter.len();
    if left == 0 {
        Ok(out)
    } else {
        Err(de::Error::invalid_length(len, &ConsumedOf(len.saturating_sub(left), "elements in array")))
    }
}

/// Visit an object and require the visitor to consume every member (serde's
/// `MapDeserializer::end`): a visitor that stops early must not make the
/// remaining members, unknown ones included, disappear without an error.
fn visit_object<'de, V: Visitor<'de>>(map: Map, visitor: V) -> Result<V::Value, DeError> {
    let len = map.len();
    let mut access = MapDe { iter: map.into_iter(), value: None };
    let out = visitor.visit_map(&mut access)?;
    let left = access.iter.len().saturating_add(usize::from(access.value.is_some()));
    if left == 0 {
        Ok(out)
    } else {
        Err(de::Error::invalid_length(len, &ConsumedOf(len.saturating_sub(left), "members in object")))
    }
}

/// `Expected` text for [`visit_array`]/[`visit_object`]: how many were read.
struct ConsumedOf(usize, &'static str);

impl de::Expected for ConsumedOf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.0, self.1)
    }
}

struct SeqDe {
    iter: std::vec::IntoIter<Value>,
}

impl<'de> de::SeqAccess<'de> for SeqDe {
    type Error = DeError;
    fn next_element_seed<T: de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, DeError> {
        match self.iter.next() {
            Some(v) => seed.deserialize(v).map(Some),
            None => Ok(None),
        }
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct MapDe {
    iter: <Map as IntoIterator>::IntoIter,
    value: Option<Value>,
}

impl<'de> de::MapAccess<'de> for MapDe {
    type Error = DeError;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, DeError> {
        match self.iter.next() {
            Some((k, v)) => {
                self.value = Some(v);
                seed.deserialize(Value::String(k)).map(Some)
            }
            None => Ok(None),
        }
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, DeError> {
        match self.value.take() {
            Some(v) => seed.deserialize(v),
            None => Err(de::Error::custom("value missing")),
        }
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct EnumDe {
    variant: String,
    value: Option<Value>,
}

impl<'de> de::EnumAccess<'de> for EnumDe {
    type Error = DeError;
    type Variant = VariantDe;
    fn variant_seed<V: de::DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, VariantDe), DeError> {
        let variant = seed.deserialize(Value::String(self.variant))?;
        Ok((variant, VariantDe { value: self.value }))
    }
}

struct VariantDe {
    value: Option<Value>,
}

impl<'de> de::VariantAccess<'de> for VariantDe {
    type Error = DeError;
    fn unit_variant(self) -> Result<(), DeError> {
        match self.value {
            None | Some(Value::Null) => Ok(()),
            Some(other) => Err(other.invalid_type(&"unit variant")),
        }
    }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, DeError> {
        match self.value {
            Some(v) => seed.deserialize(v),
            None => Err(de::Error::invalid_type(de::Unexpected::UnitVariant, &"newtype variant")),
        }
    }
    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, DeError> {
        match self.value {
            Some(Value::Array(a)) => visit_array(a, visitor),
            Some(other) => Err(other.invalid_type(&"tuple variant")),
            None => Err(de::Error::invalid_type(de::Unexpected::UnitVariant, &"tuple variant")),
        }
    }
    fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, DeError> {
        match self.value {
            Some(Value::Object(m)) => visit_object(m, visitor),
            Some(other) => Err(other.invalid_type(&"struct variant")),
            None => Err(de::Error::invalid_type(de::Unexpected::UnitVariant, &"struct variant")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strict::Limits;
    use crate::types::TokenUsage;

    fn parse(text: &str) -> Value {
        crate::strict::parse_str(text, &Limits::default()).unwrap()
    }

    #[test]
    fn fixed_length_sequences_refuse_trailing_elements() {
        assert_eq!(from_value::<(u8, u8)>(parse("[1,2]")).unwrap(), (1, 2));
        assert_eq!(from_value::<[u8; 2]>(parse("[1,2]")).unwrap(), [1, 2]);
        let err = from_value::<(u8, u8)>(parse("[1,2,3]")).unwrap_err();
        assert_eq!(err.code(), "invalid_schema");
        assert!(from_value::<[u8; 2]>(parse("[1,2,3]")).is_err());
        assert!(from_value::<(u8, u8)>(parse("[1]")).is_err());
    }

    #[test]
    fn an_array_form_record_cannot_carry_members_deny_unknown_fields_never_sees() {
        // The object form with an unknown member is refused ...
        assert!(
            crate::from_slice::<TokenUsage>(br#"{"prompt":1,"completion":2,"extra":3}"#, &Limits::default()).is_err()
        );
        // ... and so is the same record written as an array with a trailing element.
        let err = crate::from_slice::<TokenUsage>(b"[1,2,3]", &Limits::default()).unwrap_err();
        assert_eq!(err.code(), "invalid_schema");
        assert!(crate::from_slice::<TokenUsage>(b"[1,2,{\"anything\":true}]", &Limits::default()).is_err());
    }

    #[derive(Debug, PartialEq, serde::Deserialize)]
    enum Shape {
        Pair(u8, u8),
    }

    #[test]
    fn tuple_variants_refuse_trailing_elements() {
        assert_eq!(from_value::<Shape>(parse(r#"{"Pair":[1,2]}"#)).unwrap(), Shape::Pair(1, 2));
        assert!(from_value::<Shape>(parse(r#"{"Pair":[1,2,3]}"#)).is_err());
    }

    /// A visitor that reads one member and stops.
    #[derive(Debug, PartialEq)]
    struct FirstMember(String, u8);

    impl<'de> serde::Deserialize<'de> for FirstMember {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = FirstMember;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("an object")
                }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<FirstMember, A::Error> {
                    let (k, v) = map.next_entry::<String, u8>()?.ok_or_else(|| de::Error::custom("empty"))?;
                    Ok(FirstMember(k, v))
                }
            }
            d.deserialize_map(V)
        }
    }

    #[test]
    fn objects_refuse_members_a_visitor_left_unread() {
        assert_eq!(from_value::<FirstMember>(parse(r#"{"a":1}"#)).unwrap(), FirstMember("a".into(), 1));
        assert!(from_value::<FirstMember>(parse(r#"{"a":1,"b":2}"#)).is_err());
    }

    #[test]
    fn complete_reads_are_unchanged() {
        let text = r#"{"a":[1,2.5,"x",null,true,{"b":[]}],"c":{}}"#;
        let value = parse(text);
        assert_eq!(from_value::<Value>(value.clone()).unwrap(), value);
        let usage: TokenUsage = crate::from_slice(br#"{"completion":2,"prompt":1}"#, &Limits::default()).unwrap();
        assert_eq!(usage, TokenUsage { prompt: 1, completion: 2 });
        assert_eq!(from_value::<Vec<u8>>(parse("[1,2,3]")).unwrap(), vec![1, 2, 3]);
        assert!(from_value::<serde::de::IgnoredAny>(parse(text)).is_ok());
    }
}
