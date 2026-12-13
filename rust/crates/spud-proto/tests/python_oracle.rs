//! Live Python-oracle parity (opt-in; needs `/usr/bin/python3`, which the sandbox exposes).
//!
//! Run: `SPUD_ORACLE=1 SPUD_ORACLE_CASES=100000 sg-cargo test -p spud-proto --test python_oracle`
//! The oracle is a self-contained copy of Python `canonical()`/`strict_json()`
//! (`defense.py:26-48`), run with `python3 -I -B`.

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, TestRng, TestRunner, RngAlgorithm};
use spud_proto::canonical;
use spud_proto::digest::digest_value;
use spud_proto::{Number, Value};
use std::io::Write;
use std::process::{Command, Stdio};

const ORACLE: &str = r#"
import hashlib, json, sys
def pairs(items):
    out = {}
    for k, v in items:
        if k in out: raise ValueError('duplicate_json_key')
        out[k] = v
    return out
def bad(_): raise ValueError('nonfinite_json')
n = 0
for line in sys.stdin.buffer:
    text = line.rstrip(b'\n')
    value = json.loads(text, object_pairs_hook=pairs, parse_constant=bad)
    canon = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    sys.stdout.write(canon + ' ' + hashlib.sha256(canon.encode()).hexdigest() + '\n')
    n += 1
"#;

fn arb() -> impl Strategy<Value = Value> {
    use proptest::prelude::*;
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        "-?[1-9][0-9]{19,60}".prop_map(|s| Value::Number(Number::parse_integer(&s).expect("int"))),
        any::<f64>().prop_filter_map("finite", Value::from_f64),
        any::<String>().prop_map(|s| Value::String(s.chars().take(10).collect())),
    ];
    leaf.prop_recursive(4, 32, 5, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            proptest::collection::btree_map(any::<String>().prop_map(|s| s.chars().take(6).collect()), inner, 0..5)
                .prop_map(Value::Object),
        ]
    })
}

/// Enabled with `SPUD_ORACLE=1` (count via `SPUD_ORACLE_CASES`, default 20000).
#[test]
fn oracle_parity_on_generated_values() {
    if std::env::var("SPUD_ORACLE").ok().as_deref() != Some("1") {
        eprintln!("skipped: set SPUD_ORACLE=1 to run the live Python oracle");
        return;
    }
    let cases: usize = std::env::var("SPUD_ORACLE_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let mut runner = TestRunner::new_with_rng(Config::default(), TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]));
    let strategy = arb();
    let mut values = Vec::with_capacity(cases);
    let mut input = Vec::new();
    for _ in 0..cases {
        let v = strategy.new_tree(&mut runner).expect("tree").current();
        input.extend(canonical::to_vec(&v));
        input.push(b'\n');
        values.push(v);
    }
    let mut child = Command::new("/usr/bin/python3")
        .args(["-I", "-B", "-c", ORACLE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3");
    let mut stdin = child.stdin.take().expect("stdin");
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().expect("oracle output");
    writer.join().expect("join").expect("write");
    assert!(out.status.success(), "oracle failed");
    let text = String::from_utf8(out.stdout).expect("utf8");
    let mut n = 0;
    for (line, v) in text.lines().zip(&values) {
        let (canon, digest) = line.rsplit_once(' ').expect("line");
        assert_eq!(canonical::to_string(v), canon);
        assert_eq!(digest_value(v).as_str(), digest);
        n += 1;
    }
    assert_eq!(n, cases);
    eprintln!("python oracle agreed on {n} generated values");
}
