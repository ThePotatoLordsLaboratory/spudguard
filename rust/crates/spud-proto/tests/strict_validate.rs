//! Differential tests: `strict::validate` must return exactly what
//! `strict::parse(..).map(|_| ())` returns, error kind and offset included,
//! for every input and every limit.

use proptest::prelude::*;
use spud_proto::strict::{self, HARD_MAX_DEPTH, Limits, ParseError};
use spud_proto::Value;
use std::path::PathBuf;

fn vector(name: &str) -> Vec<u8> {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "vectors", name].iter().collect();
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Assert agreement and return the shared result.
fn same(input: &[u8], limits: &Limits) -> Result<(), ParseError> {
    let parsed = strict::parse(input, limits).map(|_| ());
    let checked = strict::validate(input, limits);
    assert_eq!(checked, parsed, "input {:?} limits {limits:?}", String::from_utf8_lossy(input));
    checked
}

fn kind(input: &[u8], limits: &Limits) -> Option<&'static str> {
    same(input, limits).err().map(|e| e.code())
}

/// Tight limits that make every budget reachable with short inputs.
fn tight() -> [Limits; 6] {
    let base = Limits::default();
    [
        base,
        Limits { max_depth: 2, ..base },
        Limits { max_string_bytes: 3, ..base },
        Limits { max_container_items: 2, ..base },
        Limits { max_total_values: 4, ..base },
        Limits { max_bytes: 8, allow_floats: false, ..base },
    ]
}

/// Hand-written inputs: grammar, escapes, numbers, budgets, duplicates, and
/// the order in which `parse` reports competing errors.
const HAND: &[&str] = &[
    "", " ", "null", " null ", "true", "false", "nul", "tru", "fals", "nulx", "truex", "n", "t", "f",
    "0", "-0", "1", "-1", "01", "-01", "1.", "1.5", ".5", "-", "--1", "+1", "1e", "1e+", "1e-5", "1E5", "1.5e3",
    "1e400", "-1e400", "1e-400", "0.0", "-0.0", "1.0e", "9223372036854775807", "9223372036854775808",
    "18446744073709551616", "-170141183460469231731687303715884105728", "123456789012345678901234567890123456789",
    "NaN", "Infinity", "-Infinity", "-Inf", "Nan", "Inf", "[NaN]", "{\"a\":-Infinity}",
    "\"\"", "\"a\"", "\"abc\"", "\"abcd\"", "\"\\u0061\"", "\"\\u00e9\"", "\"\u{e9}\"", "\"\u{1F600}\"",
    "\"\\ud83d\\ude00\"", "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\u0041\"", "\"\\ud800x\"", "\"\\ud800\\",
    "\"\\ud800\\u\"", "\"\\ud800\\udbff\"", "\"\\u12\"", "\"\\u12g4\"", "\"\\x\"", "\"\\", "\"\\\"\"", "\"a\tb\"",
    "\"a\nb\"", "\"\u{0}\"", "\"\\/\\b\\f\\n\\r\\t\"", "\"abc", "\"\u{7f}\"",
    "[]", "[ ]", "[1]", "[1,]", "[,1]", "[1,,2]", "[1 2]", "[", "[1", "[1,", "]", "[]]", "[[]]", "[[[]]]",
    "[1,2,3]", "[1,2,3,4,5]", "[[1,2],[3,4]]", "[{},{}]", "[\"abcd\"]",
    "{}", "{ }", "{\"a\":1}", "{\"a\":1,}", "{,}", "{\"a\"}", "{\"a\":}", "{\"a\" 1}", "{a:1}", "{1:1}", "{",
    "{\"a\"", "{\"a\":", "{\"a\":1", "{\"a\":1,", "}", "{}}", "{\"a\":{\"b\":{}}}",
    "{\"a\":1,\"b\":2,\"c\":3}", "{\"abcd\":1}", "{\"\":1}", "{\"\":1,\"\":2}",
    "{\"a\":1,\"a\":2}", "{\"a\":1,\"b\":2,\"a\":3}", "{\"a\":1,\"\\u0061\":2}", "{\"\\u0061\":1,\"a\":2}",
    "{\"\\ud83d\\ude00\":1,\"\u{1F600}\":2}", "{\"x\":{\"a\":1,\"a\":2}}", "[{\"a\":1},{\"a\":1}]",
    "{\"a\":{\"a\":1}}", "{\"a\":1,\"a\":[}", "{\"a\":1,\"a\":\"\\ud800\"}", "{\"a\":1,\"a\":NaN}",
    "{\"a\":1,\"a\":1e400}", "{\"a\":[1,2,3],\"a\":{}}", "{\"a\":1,\"a\":2,\"b\"}", "{\"a\":{},\"a\":2",
    "{\"a\":1 \"a\":2}", "[1] x", "{} {}", "1 2", "null,", "\"a\" \"b\"", "[1]\n", "\n\t\r [ 1 , { \"k\" : [ ] } ] \n",
    "\u{feff}1", "[1e5]", "{\"f\":1.5}", "[-1.0e-2]",
];

#[test]
fn hand_vectors_agree_under_every_limit() {
    let mut accepted = 0;
    for input in HAND {
        for limits in tight() {
            accepted += usize::from(same(input.as_bytes(), &limits).is_ok());
        }
    }
    assert!(accepted > 100, "{accepted}");
}

#[test]
fn raw_byte_inputs_agree() {
    for input in [
        &[0xEF, 0xBB, 0xBF, b'1'][..],
        &[0xEF, 0xBB][..],
        &[b'"', 0xFF, b'"'][..],
        &[b'"', 0xC3][..],
        &[b'"', 0xED, 0xA0, 0x80, b'"'][..], // UTF-8-encoded surrogate
        &[b'[', 0x80, b']'][..],
        &[b'"', 0xC3, 0xA9, b'"'][..],
    ] {
        for limits in tight() {
            same(input, &limits).ok();
        }
    }
}

#[test]
fn python_parity_cases_agree() {
    let doc = strict::parse(&vector("cases.json"), &Limits::with_max_bytes(64 * 1024 * 1024)).expect("cases");
    let cases = doc.get("cases").and_then(Value::as_array).expect("cases");
    assert!(cases.len() > 100);
    let wide = Limits::with_max_bytes(1 << 20);
    let (mut ok, mut rejected) = (0, 0);
    for case in cases {
        let hex = case.get("input_hex").and_then(Value::as_str).expect("input_hex");
        let input = hex::decode(hex).expect("hex");
        for limits in [wide, wide.no_floats(), wide.max_depth(4)].into_iter().chain(tight()) {
            match same(&input, &limits) {
                Ok(()) => ok += 1,
                Err(_) => rejected += 1,
            }
        }
    }
    assert!(ok > 0 && rejected > 0, "{ok} {rejected}");
}

#[test]
fn python_random_documents_and_floats_agree() {
    let wide = Limits::with_max_bytes(1 << 20);
    let text = String::from_utf8(vector("random.jsonl")).expect("utf8");
    let mut n = 0;
    for line in text.lines() {
        same(line.as_bytes(), &wide).expect("record line");
        let rec = strict::parse(line.as_bytes(), &wide).expect("record");
        let input = rec.get("input").and_then(Value::as_str).expect("input");
        same(input.as_bytes(), &wide).expect("random document");
        for limits in [wide.max_depth(3), Limits { max_container_items: 3, ..wide }, Limits { max_string_bytes: 5, ..wide }, Limits { max_total_values: 20, ..wide }, wide.no_floats()] {
            same(input.as_bytes(), &limits).ok();
        }
        n += 1;
    }
    assert_eq!(n, 4000);
    let floats = String::from_utf8(vector("float_parse.txt")).expect("utf8");
    for line in floats.lines() {
        let (literal, _) = line.split_once(' ').expect("line");
        same(literal.as_bytes(), &Limits::default()).expect("float literal");
        same(literal.as_bytes(), &Limits::default().no_floats()).ok();
    }
}

/// Every prefix and a set of one-byte substitutions of each seed: covers
/// truncation at every byte and most single-byte faults.
#[test]
fn truncations_and_byte_substitutions_agree() {
    let seeds = [
        r#"{"a":[1,-2.5e3,true,false,null,"x\u00e9\ud83d\ude00"],"b":{"c":{},"d":[]},"a2":"\n"}"#,
        r#"[{"k":1,"k2":[{"k":2}]},{"\u006b":0}]"#,
        r#"{"a":1,"b":2,"a":3}"#,
    ];
    let subs = b" \t\"\\,:[]{}0-1.eE+naftruelsxu\x01";
    let limits = [Limits::default(), Limits { max_container_items: 2, max_string_bytes: 4, max_total_values: 9, ..Limits::default() }];
    let mut runs = 0;
    for seed in seeds {
        let b = seed.as_bytes();
        for end in 0..=b.len() {
            for l in &limits {
                same(&b[..end], l).ok();
                runs += 1;
            }
        }
        for i in 0..b.len() {
            for &c in subs {
                let mut m = b.to_vec();
                m[i] = c;
                for l in &limits {
                    same(&m, l).ok();
                    runs += 1;
                }
            }
        }
    }
    assert!(runs > 5000, "{runs}");
}

#[test]
fn depth_boundary_is_exact() {
    for depth in [1usize, 2, 16, 64] {
        let limits = Limits::default().max_depth(depth);
        for (open, close) in [("[", "]"), ("{\"k\":", "}")] {
            let at = format!("{}0{}", open.repeat(depth), close.repeat(depth));
            let over = format!("{}0{}", open.repeat(depth + 1), close.repeat(depth + 1));
            assert_eq!(kind(at.as_bytes(), &limits), None, "{at}");
            assert_eq!(kind(over.as_bytes(), &limits), Some("json_too_deep"), "{over}");
        }
    }
    // The configured depth is clamped to the hard ceiling.
    let limits = Limits { max_bytes: usize::MAX, ..Limits::default() }.max_depth(usize::MAX);
    let at = format!("{}{}", "[".repeat(HARD_MAX_DEPTH), "]".repeat(HARD_MAX_DEPTH));
    let over = format!("{}{}", "[".repeat(HARD_MAX_DEPTH + 1), "]".repeat(HARD_MAX_DEPTH + 1));
    assert_eq!(kind(at.as_bytes(), &limits), None);
    assert_eq!(kind(over.as_bytes(), &limits), Some("json_too_deep"));
}

#[test]
fn very_deep_nesting_is_refused_without_recursion() {
    let n = 200_000;
    let limits = Limits { max_bytes: usize::MAX, ..Limits::default() }.max_depth(usize::MAX);
    for (open, close) in [("[", "]"), ("{\"k\":", "}"), ("[{\"k\":", "}]")] {
        let doc = format!("{}0{}", open.repeat(n), close.repeat(n));
        for l in [limits, limits.max_depth(16), Limits { max_bytes: usize::MAX, ..Limits::default() }] {
            assert_eq!(kind(doc.as_bytes(), &l), Some("json_too_deep"));
        }
        // Unclosed and truncated forms too.
        assert_eq!(kind(open.repeat(n).as_bytes(), &limits), Some("json_too_deep"));
    }
    // validate alone, on a thread with a small stack: it must not recurse.
    let doc = "[".repeat(n);
    let handle = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || strict::validate(doc.as_bytes(), &Limits { max_bytes: usize::MAX, ..Limits::default() }.max_depth(usize::MAX)))
        .expect("thread");
    assert_eq!(handle.join().expect("no overflow").map_err(|e| e.code()), Err("json_too_deep"));
}

#[test]
fn total_value_boundary_is_exact() {
    // [1,2,...,n] holds n + 1 values; {"k0":0,...} holds n + 1 values too.
    for n in [0usize, 1, 3, 10] {
        let arr = format!("[{}]", (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(","));
        let obj = format!("{{{}}}", (0..n).map(|i| format!("\"k{i}\":{i}")).collect::<Vec<_>>().join(","));
        for doc in [arr, obj] {
            let at = Limits { max_total_values: n + 1, ..Limits::default() };
            let under = Limits { max_total_values: n, ..Limits::default() };
            assert_eq!(kind(doc.as_bytes(), &at), None, "{doc}");
            assert_eq!(kind(doc.as_bytes(), &under), Some("json_budget"), "{doc}");
        }
    }
    let zero = Limits { max_total_values: 0, ..Limits::default() };
    for doc in ["", "1", "[", "{", "x"] {
        same(doc.as_bytes(), &zero).ok();
    }
}

#[test]
fn container_item_boundary_is_exact() {
    for n in [0usize, 1, 2, 5] {
        let arr = format!("[{}]", (0..n).map(|_| "0").collect::<Vec<_>>().join(","));
        let obj = format!("{{{}}}", (0..n).map(|i| format!("\"k{i}\":{{}}")).collect::<Vec<_>>().join(","));
        for doc in [arr, obj] {
            if n > 0 {
                assert_eq!(kind(doc.as_bytes(), &Limits { max_container_items: n, ..Limits::default() }), None, "{doc}");
                assert_eq!(kind(doc.as_bytes(), &Limits { max_container_items: n - 1, ..Limits::default() }), Some("json_budget"), "{doc}");
            } else {
                assert_eq!(kind(doc.as_bytes(), &Limits { max_container_items: 0, ..Limits::default() }), None, "{doc}");
            }
        }
    }
    // A zero item budget refuses a non-empty container before its first element is read.
    let zero = Limits { max_container_items: 0, ..Limits::default() };
    for doc in ["[x", "[", "[ ", "{\"a\"", "{x", "{"] {
        same(doc.as_bytes(), &zero).ok();
    }
}

#[test]
fn string_budget_counts_decoded_bytes_in_values_and_keys() {
    // Each of these decodes to exactly four bytes.
    for s in ["abcd", "\\u0061bcd", "\\n\\t\\\\\\\"", "\u{e9}\u{e9}", "\\u00e9\\u00e9", "\u{1F600}", "\\ud83d\\ude00"] {
        for doc in [format!("\"{s}\""), format!("{{\"{s}\":1}}"), format!("[\"x\",\"{s}\"]")] {
            assert_eq!(kind(doc.as_bytes(), &Limits { max_string_bytes: 4, ..Limits::default() }), None, "{doc}");
            assert_eq!(kind(doc.as_bytes(), &Limits { max_string_bytes: 3, ..Limits::default() }), Some("json_budget"), "{doc}");
        }
    }
}

#[test]
fn duplicate_keys_are_found_at_every_level_and_by_decoded_value() {
    for doc in [
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"\u0061":2}"#,
        r#"{"\u0061":1,"a":2}"#,
        r#"{"\ud83d\ude00":1,"😀":2}"#,
        r#"{"x":[{"a":1,"b":{"a":2},"a":3}]}"#,
        r#"[[{"k":{"k":{"k":1,"k":2}}}]]"#,
        r#"{"a":{"z":1},"b":[1],"a":{"z":1}}"#,
    ] {
        assert_eq!(kind(doc.as_bytes(), &Limits::default()), Some("duplicate_json_key"), "{doc}");
    }
    // Same key in sibling or nested objects is fine; the set is per object.
    for doc in [r#"{"a":{"a":{"a":1}}}"#, r#"[{"a":1},{"a":2}]"#, r#"{"a":1,"A":2,"a ":3}"#] {
        assert_eq!(kind(doc.as_bytes(), &Limits::default()), None, "{doc}");
    }
    // As in parse, an error inside the duplicate's value is reported first.
    assert_eq!(kind(br#"{"a":1,"a":[1,}"#, &Limits::default()), Some("invalid_json"));
    assert_eq!(kind(br#"{"a":1,"a":"\udc00"}"#, &Limits::default()), Some("json_lone_surrogate"));
}

#[test]
fn surrogates_and_trailing_data_agree() {
    for doc in [r#""\ud800""#, r#""\udfff""#, r#""\ud800\ud800""#, r#""\udbff\udfff""#, r#"{"\ud800":1}"#, r#""\ud800\"#] {
        same(doc.as_bytes(), &Limits::default()).ok();
    }
    for doc in ["1 x", "[] []", "{}x", "null null", "\"a\"\"b\"", "0 0", "[1]]", "{}}"] {
        assert_eq!(kind(doc.as_bytes(), &Limits::default()), Some("invalid_json"), "{doc}");
    }
}

#[test]
fn big_integers_agree_without_building_them() {
    let wide = Limits::with_max_bytes(1 << 20);
    for digits in [38usize, 39, 40, 100, 4300, 4301] {
        for sign in ["", "-"] {
            let doc = format!("{sign}{}", "9".repeat(digits));
            let expected = if digits > 4300 { Some("json_integer_too_long") } else { None };
            assert_eq!(kind(doc.as_bytes(), &wide), expected, "{digits}");
            assert_eq!(kind(format!("[{doc}]").as_bytes(), &wide), expected, "{digits}");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn validate_agrees_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        for limits in tight() {
            same(&bytes, &limits).ok();
        }
    }

    #[test]
    fn validate_agrees_on_json_like_text(s in r#"[\[\]{}",:0-9eE.+\-a-z\\ ]{0,64}"#) {
        for limits in tight() {
            same(s.as_bytes(), &limits).ok();
        }
    }

    #[test]
    fn validate_agrees_on_object_heavy_text(s in r#"(\{|\}|\[|\]|"a"|"b"|"\\u0061"|:|,|1|"\\ud800"| ){0,40}"#) {
        for limits in tight() {
            same(s.as_bytes(), &limits).ok();
        }
    }
}
