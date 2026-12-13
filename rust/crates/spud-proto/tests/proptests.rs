//! Property tests for the parser, canonical writer, float repr and frames.

use proptest::prelude::*;
use spud_proto::canonical::{self, python_float_repr, v2};
use spud_proto::frame::{self, FrameDecoder};
use spud_proto::strict::{self, Limits};
use spud_proto::{Map, Number, Value};

fn arb_string() -> impl Strategy<Value = String> {
    prop_oneof![
        "[ -~]{0,12}",
        any::<String>().prop_map(|s| s.chars().take(12).collect()),
        proptest::collection::vec(prop_oneof![Just('"'), Just('\\'), Just('\u{0}'), Just('\u{7f}'), Just('\u{1F600}'), Just('\u{2028}')], 0..6)
            .prop_map(|v| v.into_iter().collect()),
    ]
}

fn arb_number() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<i128>().prop_map(|i| Value::Number(Number::from_i128(i))),
        "-?[1-9][0-9]{30,80}".prop_map(|s| Value::Number(Number::parse_integer(&s).expect("int"))),
        any::<f64>().prop_filter_map("finite", Value::from_f64),
    ]
}

fn arb_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        arb_number(),
        arb_string().prop_map(Value::String),
    ];
    leaf.prop_recursive(5, 64, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::btree_map(arb_string(), inner, 0..6).prop_map(|m: Map| Value::Object(m)),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn canonical_round_trips_and_is_a_fixed_point(v in arb_value()) {
        let text = canonical::to_string(&v);
        prop_assert!(text.bytes().all(|b| (0x20..=0x7e).contains(&b)), "canonical is printable ASCII");
        let parsed = strict::parse(text.as_bytes(), &Limits::default()).expect("canonical parses");
        prop_assert_eq!(&parsed, &v);
        prop_assert_eq!(canonical::to_string(&parsed), text);
    }

    #[test]
    fn parser_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = strict::parse(&bytes, &Limits::default());
    }

    #[test]
    fn parser_never_panics_on_json_like_text(s in r#"[\[\]{}",:0-9eE.+\-a-z\\ ]{0,64}"#) {
        let _ = strict::parse(s.as_bytes(), &Limits::default());
    }

    #[test]
    fn float_repr_round_trips(x in any::<f64>().prop_filter("finite", |x| x.is_finite())) {
        let text = python_float_repr(x);
        let back: f64 = text.parse().expect("repr parses");
        prop_assert_eq!(back.to_bits(), x.to_bits());
        let v = strict::parse(text.as_bytes(), &Limits::default()).expect("parses");
        prop_assert!(v.as_number().is_some_and(Number::is_f64), "float literal stays a float: {}", text);
    }

    #[test]
    fn typed_serde_round_trip_preserves_canonical_bytes(v in arb_value()) {
        // Value -> serde -> Value through our own serializer/deserializer.
        let through = spud_proto::to_value(&v).expect("to_value");
        prop_assert_eq!(&through, &v);
        let back: Value = spud_proto::from_value(through).expect("from_value");
        prop_assert_eq!(back, v);
    }

    #[test]
    fn frames_reassemble_under_any_chunking(
        payloads in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..300), 1..8),
        chunk in 1usize..97,
    ) {
        let mut stream = Vec::new();
        for p in &payloads {
            stream.extend(frame::encode_with_cap(p, 4096).expect("encode"));
        }
        let mut dec = FrameDecoder::new(4096);
        let mut out = Vec::new();
        for piece in stream.chunks(chunk) {
            dec.push(piece).expect("push");
            while let Some(f) = dec.next_frame().expect("frame") {
                out.push(f);
            }
        }
        prop_assert_eq!(out, payloads);
        prop_assert_eq!(dec.buffered(), 0);
    }

    #[test]
    fn v2_round_trips_integer_documents(
        fields in proptest::collection::btree_map("[a-z_]{1,8}", any::<i64>(), 0..10),
    ) {
        let mut m: Map = fields.into_iter().map(|(k, v)| (k, Value::from(v))).collect();
        m.insert("schema".into(), Value::from("spudguard.test.v2"));
        let v = Value::Object(m);
        let bytes = v2::to_vec(&v, &v2::V2Limits::default()).expect("v2");
        prop_assert_eq!(&bytes, &canonical::to_vec(&v));
        prop_assert_eq!(v2::parse(&bytes, &v2::V2Limits::default()).expect("parse"), v);
    }
}
