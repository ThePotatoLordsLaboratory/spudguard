use super::testing::{Log, Rng, api_line, table_line, time_text};
use super::*;
use std::os::unix::fs::PermissionsExt;

/// A Tuesday, 00:00 UTC.
const T0: u64 = 20_837 * 86_400;
const WS: &str = "192.0.2.10";
const CAM: &str = "192.0.2.70";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn cfg_at(until: u64) -> ProducerConfig {
    ProducerConfig { settle_secs: 0, ..ProducerConfig::new(until) }
}

fn produce(log: &[u8], cfg: ProducerConfig, state: ProducerState) -> (Vec<DnsHour>, ProducerState, ProducerFacts) {
    let mut p = Producer::new(cfg, state).unwrap();
    for line in log.split(|b| *b == b'\n') {
        p.line(Some(line), InputFormat::Jsonl).unwrap();
    }
    p.finish()
}

#[test]
fn times_are_utc_and_strict() {
    assert_eq!(parse_time("2027-01-19 00:00:00").unwrap(), T0);
    assert_eq!(parse_time("2027-01-19T01:02:03.1234567Z").unwrap(), T0 + 3_723);
    assert_eq!(parse_time("2027-01-19T01:02:03+00:00").unwrap(), T0 + 3_723);
    assert_eq!(parse_time("2028-02-29 12:00:00").unwrap(), parse_time("2028-03-01 00:00:00").unwrap() - 43_200);
    assert_eq!(parse_time(&time_text(T0 + 86_399, false)).unwrap(), T0 + 86_399);
    assert_eq!(parse_time(&time_text(T0 + 59, true)).unwrap(), T0 + 59);
    assert_eq!(parse_time("2027-01-19T01:02:03-06:00").unwrap_err(), "dns_in_time_zone");
    for bad in ["2027-02-29 00:00:00", "2027-01-19 24:00:00", "2027-01-19 00:00:60", "1999-12-31 23:59:59", "2027-01-19", "2027/01/19 00:00:00", "2027-01-19 00:00:00.", "2027-01-19 00:00:00 junk", "２027-01-19 00:00:00"] {
        assert!(parse_time(bad).is_err(), "{bad}");
    }
}

#[test]
fn both_json_spellings_are_read_and_anything_else_is_refused() {
    let q = parse_json_line(table_line(T0 + 5, "::ffff:192.0.2.10", Some("www.example.com"), 28, 0).as_bytes()).unwrap().unwrap();
    assert_eq!((q.time_unix, q.client, q.qname.as_deref(), q.qtype, q.rcode), (T0 + 5, ip(WS), Some("www.example.com"), 28, 0));
    let q = parse_json_line(api_line(T0 + 6, WS, "a.example.net", "TXT", "NxDomain").as_bytes()).unwrap().unwrap();
    assert_eq!((q.qtype, q.rcode), (dns::QTYPE_TXT, dns::RCODE_NXDOMAIN));
    let q = parse_json_line(api_line(T0, WS, "a.example.net", "TYPE10", "ServerFailure").as_bytes()).unwrap().unwrap();
    assert_eq!((q.qtype, q.rcode), (dns::QTYPE_NULL, 2));
    // sqlite3 -json framing; nulls; a whole-second number time.
    let framed = format!("[{},", table_line(T0, WS, None, 1, 0).replace("\"rcode\":0", "\"rcode\":null"));
    let q = parse_json_line(framed.as_bytes()).unwrap().unwrap();
    assert_eq!((q.qname, q.rcode), (None, 255));
    assert_eq!(parse_json_line(b"  ]").unwrap(), None);
    let n = format!(r#"{{"timestamp":{T0},"client_ip":"{WS}","qname":"x.example","qtype":1,"rcode":3}}"#);
    assert_eq!(parse_json_line(n.as_bytes()).unwrap().unwrap().rcode, 3);
    let edit = |from: &str, to: &str| parse_json_line(table_line(T0, WS, Some("x.example"), 1, 0).replacen(from, to, 1).as_bytes());
    assert_eq!(edit("\"qclass\"", "\"extra\":1,\"qclass\"").unwrap_err(), "dns_in_unknown_key");
    assert_eq!(edit("\"client_ip\"", "\"clientIpAddress\":\"192.0.2.1\",\"client_ip\"").unwrap_err(), "dns_in_key_twice");
    assert_eq!(edit("\"qtype\":1,", "").unwrap_err(), "dns_in_missing_key");
    assert_eq!(edit(WS, "192.0.2.300").unwrap_err(), "dns_in_client");
    assert_eq!(edit("\"rcode\":0", "\"rcode\":70000").unwrap_err(), "dns_in_rcode");
    assert_eq!(edit("\"qtype\":1", "\"qtype\":\"A A\"").unwrap_err(), "dns_in_qtype");
    assert_eq!(edit("\"qname\":\"x.example\"", "\"qname\":7").unwrap_err(), "dns_in_qname");
    assert_eq!(edit("\"rcode\":0", "\"rcode\":0,\"rcode\":0").unwrap_err(), "dns_in_json");
    assert_eq!(parse_json_line(b"{\"a\":{\"b\":{}}}").unwrap_err(), "dns_in_json");
    assert_eq!(parse_json_line(b"not json").unwrap_err(), "dns_in_json");
}

#[test]
fn csv_needs_its_header_and_five_plain_fields() {
    let q = parse_csv_line(format!("{},{WS},www.example.com,AAAA,NOERROR\r", time_text(T0, false)).as_bytes()).unwrap().unwrap();
    assert_eq!((q.time_unix, q.qtype, q.rcode), (T0, 0, 0));
    let q = parse_csv_line(format!("{T0},{CAM},,16,3").as_bytes()).unwrap().unwrap();
    assert_eq!((q.qname, q.qtype, q.rcode), (None, 16, 3));
    assert_eq!(parse_csv_line(format!("{T0},{CAM},\"a,b\",1,0").as_bytes()).unwrap_err(), "dns_in_csv");
    assert_eq!(parse_csv_line(format!("{T0},{CAM},a.example,1").as_bytes()).unwrap_err(), "dns_in_csv");
    let mut p = Producer::new(cfg_at(T0 + 7_200), ProducerState::fresh(1, T0)).unwrap();
    assert_eq!(p.line(Some(b"time,client"), InputFormat::Csv).unwrap_err(), "dns_hours_csv_header");
    let mut p = Producer::new(cfg_at(T0 + 7_200), ProducerState::fresh(1, T0)).unwrap();
    p.line(Some(CSV_HEADER.as_bytes()), InputFormat::Csv).unwrap();
    p.line(Some(format!("{T0},{CAM},a.example.com,1,0").as_bytes()), InputFormat::Csv).unwrap();
    let (rows, _, facts) = p.finish();
    assert_eq!((rows.len(), facts.queries_used), (1, 1));
}

#[test]
fn rows_keep_only_counts_and_registrable_domains() {
    let mut rng = Rng(7);
    let mut log = Log::default();
    log.normal_hour(&mut rng, WS, T0, 40);
    log.tunnel_hour(&mut rng, CAM, T0, 30);
    log.dga_hour(&mut rng, CAM, T0 + 3_600, 300, 250);
    log.doh(WS, T0 + 3_600, 3);
    let input = log.bytes();
    let (rows, _, facts) = produce(&input, cfg_at(T0 + 7_200), ProducerState::fresh(42, T0));
    assert_eq!((facts.queries_used, facts.rows_made, facts.devices), (373, 4, 2));
    let enc: Vec<u8> = rows.iter().flat_map(|r| [dns::encode_dns_hour(r), b"\n".to_vec()].concat()).collect();
    for line in enc.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let row = dns::parse_dns_hour(line).unwrap();
        assert!(row.first_seen_top.len() <= dns::MAX_FIRST_SEEN_TOP);
        assert!(row.first_seen_top.iter().all(|d| dns::registrable_domain(d).as_deref() == Some(d.as_str())));
    }
    // No query name below the registrable domain, no label, no answer, no other input field.
    let text = String::from_utf8(enc).unwrap();
    for leak in ["www.", "api.", ".t.tunnel.example", "printer", "home.arpa", "192.0.2.200", "Recursive", "dlid", "answer"] {
        assert!(!text.contains(leak), "{leak} leaked: {text}");
    }
    let tunnel = rows.iter().find(|r| r.device == ip(CAM) && r.hour_start_unix == T0).unwrap();
    assert_eq!((tunnel.queries, tunnel.txt_null, tunnel.long_labels, tunnel.high_entropy_labels), (30, 30, 30, 30));
    assert_eq!(tunnel.first_seen_top, ["tunnel.example"]);
    let dga = rows.iter().find(|r| r.device == ip(CAM) && r.hour_start_unix == T0 + 3_600).unwrap();
    assert_eq!((dga.queries, dga.nxdomain, dga.first_seen_top.len()), (300, 250, 3));
    let ws = rows.iter().find(|r| r.device == ip(WS) && r.hour_start_unix == T0 + 3_600).unwrap();
    assert_eq!(ws.doh_queries, 3);
}

#[test]
fn only_finished_hours_of_the_window_are_made_and_each_once() {
    let mut rng = Rng(1);
    let mut log = Log::default();
    for h in 0..5 {
        log.normal_hour(&mut rng, WS, T0 + h * 3_600, 10);
    }
    let input = log.bytes();
    // Run at 03:01:30 with two minutes to settle: hours 00 and 01 are finished, 02 is not.
    let cfg = ProducerConfig { until_unix: T0 + 3 * 3_600 + 90, lookback_hours: 2, ..ProducerConfig::new(0) };
    let (rows, state, facts) = produce(&input, cfg.clone(), ProducerState::fresh(3, T0));
    assert_eq!(rows.iter().map(|r| r.hour_start_unix).collect::<Vec<_>>(), [T0, T0 + 3_600]);
    assert_eq!((facts.records_unfinished_hour, state.high_water_hour_unix), (30, T0 + 2 * 3_600));
    // The same run again learns nothing twice; the next run picks up where this one stopped.
    let (again, state2, f2) = produce(&input, cfg, state.clone());
    assert!(again.is_empty());
    assert_eq!((f2.records_already_done, f2.queries_used), (20, 0));
    assert_eq!(state2.encode(), state.encode());
    let later = ProducerConfig { until_unix: T0 + 5 * 3_600 + 120, lookback_hours: 3, ..ProducerConfig::new(0) };
    let (next, _, f3) = produce(&input, later, state);
    assert_eq!(next.iter().map(|r| r.hour_start_unix).collect::<Vec<_>>(), [T0 + 2 * 3_600, T0 + 3 * 3_600, T0 + 4 * 3_600]);
    assert_eq!(f3.records_already_done, 20);
    // A short look-back skips older records without learning them.
    let short = ProducerConfig { lookback_hours: 1, ..cfg_at(T0 + 3 * 3_600) };
    let (rows, _, f4) = produce(&input, short, ProducerState::fresh(3, T0));
    assert_eq!((rows.len(), f4.records_too_old), (1, 20));
}

#[test]
fn out_of_order_input_stops_the_run_and_one_hour_of_slack_is_allowed() {
    let mut p = Producer::new(cfg_at(T0 + 10 * 3_600), ProducerState::fresh(1, T0)).unwrap();
    let q = |t: u64| Query { time_unix: t, client: ip(WS), qname: Some("www.example.com".into()), qtype: 1, rcode: 0 };
    p.query(q(T0 + 3 * 3_600)).unwrap();
    p.query(q(T0 + 2 * 3_600 + 5)).unwrap();
    p.query(q(T0 + 4 * 3_600)).unwrap();
    assert_eq!(p.query(q(T0 + 2 * 3_600 + 6)).unwrap_err(), "dns_hours_input_out_of_order");
}

#[test]
fn open_device_hours_are_capped_and_counted() {
    let cfg = ProducerConfig { max_open: 3, unique_cap: 2, ..cfg_at(T0 + 3_600) };
    let mut p = Producer::new(cfg, ProducerState::fresh(1, T0)).unwrap();
    for i in 0..5u8 {
        for name in ["a.example.com", "b.example.net", "c.example.org", "c.example.org"] {
            p.query(Query { time_unix: T0 + u64::from(i), client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, i + 1)), qname: Some(name.into()), qtype: 1, rcode: 0 }).unwrap();
        }
    }
    let (rows, _, f) = p.finish();
    assert_eq!((rows.len(), f.records_over_cap, f.open_peak, f.held_domains_peak), (3, 8, 3, 6));
    // Past the cap the unique count is approximate, as the format says; the first-seen filter
    // still names each new domain once.
    assert_eq!((rows[0].unique_registrable, rows[0].first_seen_domains), (4, 3));
    assert_eq!((rows[1].first_seen_domains, rows[1].first_seen_top.len()), (0, 0));
}

#[test]
fn the_state_round_trips_and_damage_is_refused() {
    let mut s = ProducerState::fresh(99, T0);
    assert!(s.bloom.first_seen("example.com", 20_837));
    s.high_water_hour_unix = T0 + 3_600;
    let bytes = s.encode();
    assert_eq!(bytes.len(), STATE_BYTES);
    let mut back = ProducerState::decode(&bytes).unwrap();
    assert_eq!(back.high_water_hour_unix, T0 + 3_600);
    assert!(!back.bloom.first_seen("example.com", 20_837), "the filter came back");
    let mut flipped = bytes.clone();
    flipped[STATE_MAGIC.len() + 20] ^= 1;
    assert_eq!(ProducerState::decode(&flipped).unwrap_err(), "dns_hours_state_digest");
    assert_eq!(ProducerState::decode(&bytes[1..]).unwrap_err(), "dns_hours_state_size");
    let mut odd = ProducerState::fresh(1, T0);
    odd.high_water_hour_unix = T0 + 1;
    assert_eq!(ProducerState::decode(&odd.encode()).unwrap_err(), "dns_hours_state_format");
}

#[test]
fn the_output_keeps_its_window_and_refuses_foreign_lines() {
    let row = |d: &str, h: u64| DnsHour {
        device: ip(d),
        hour_start_unix: h,
        queries: 5,
        unique_registrable: 1,
        nxdomain: 0,
        long_labels: 0,
        high_entropy_labels: 0,
        txt_null: 0,
        doh_queries: 0,
        first_seen_domains: 0,
        first_seen_top: vec![],
    };
    let (first, f) = merge_output(BTreeMap::new(), vec![row(WS, T0), row(CAM, T0 + 3_600)], T0);
    assert_eq!((f.rows_added, f.rows_total), (2, 2));
    let existing = parse_output(&first).unwrap();
    let (second, f) = merge_output(existing, vec![DnsHour { queries: 9, ..row(CAM, T0 + 3_600) }, row(WS, T0 + 7_200)], T0 + 3_600);
    assert_eq!((f.rows_kept, f.rows_added, f.rows_pruned_age, f.rows_conflict, f.rows_total), (1, 1, 1, 1, 2));
    let back = parse_output(&second).unwrap();
    assert_eq!(back.get(&(T0 + 3_600, ip(CAM))).map(|r| r.queries), Some(5), "the row already written stays");
    assert_eq!(parse_output(b"{\"not\":\"a row\"}\n").unwrap_err(), "dns_hours_output_invalid");
    assert_eq!(parse_output(&[first.clone(), first].concat()).unwrap_err(), "dns_hours_output_invalid");
}

struct Dir {
    _t: tempfile::TempDir,
    root: PathBuf,
}

fn private_dir() -> Dir {
    let t = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let root = t.path().to_path_buf();
    Dir { _t: t, root }
}

fn opts(d: &Dir, until: u64) -> RunOptions {
    RunOptions {
        input: InputSource::File(d.root.join("log.jsonl")),
        format: InputFormat::Jsonl,
        state: d.root.join("state.bin"),
        output: d.root.join("dns-hours.jsonl"),
        cfg: ProducerConfig::new(until),
        keep_hours: DEFAULT_KEEP_HOURS,
        max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        counts_only: false,
    }
}

fn write_input(d: &Dir, bytes: &[u8], mode: u32) {
    let p = d.root.join("log.jsonl");
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[test]
fn a_run_writes_private_files_once_and_a_rerun_changes_no_byte() {
    let d = private_dir();
    let mut rng = Rng(5);
    let mut log = Log::default();
    for h in 0..3 {
        log.normal_hour(&mut rng, WS, T0 + h * 3_600, 20);
        log.normal_hour(&mut rng, CAM, T0 + h * 3_600, 4);
    }
    write_input(&d, &log.bytes(), 0o600);
    let o = opts(&d, T0 + 2 * 3_600 + 200);
    let s = run(&o, &mut std::io::empty(), 11).unwrap();
    assert_eq!((s.status, s.state, s.producer.rows_made, s.output.rows_total), ("ok", "fresh", 4, 4));
    assert_eq!((s.producer.records_unfinished_hour, s.high_water_after_unix), (24, T0 + 2 * 3_600));
    assert!(s.output_written && s.state_written);
    assert_eq!((mode(&o.output), mode(&o.state)), (0o600, 0o600));
    let (out1, st1) = (std::fs::read(&o.output).unwrap(), std::fs::read(&o.state).unwrap());
    for line in out1.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        dns::parse_dns_hour(line).unwrap();
    }
    let again = run(&o, &mut std::io::empty(), 12).unwrap();
    assert_eq!((again.state, again.producer.records_already_done, again.output.rows_added), ("loaded", 48, 0));
    assert!(!again.output_written && !again.state_written);
    assert_eq!((std::fs::read(&o.output).unwrap(), std::fs::read(&o.state).unwrap()), (out1.clone(), st1));
    // An hour later the third hour is added to the same file.
    let later = run(&opts(&d, T0 + 3 * 3_600 + 200), &mut std::io::empty(), 13).unwrap();
    assert_eq!((later.output.rows_kept, later.output.rows_added), (4, 2));
    // Standard input reads the same way.
    let d2 = private_dir();
    let o2 = RunOptions { input: InputSource::Stdin, ..opts(&d2, T0 + 2 * 3_600 + 200) };
    run(&o2, &mut &log.bytes()[..], 11).unwrap();
    assert_eq!(std::fs::read(&o2.output).unwrap(), out1);
    let tiny = RunOptions { max_input_bytes: 10, ..o2 };
    assert_eq!(run(&tiny, &mut &log.bytes()[..], 11).unwrap_err(), "dns_hours_input_too_large");
}

#[test]
fn unsafe_files_and_bad_input_are_refused_and_nothing_is_written() {
    let d = private_dir();
    let mut log = Log::default();
    log.normal_hour(&mut Rng(2), WS, T0, 5);
    let o = opts(&d, T0 + 7_200);
    let nothing_written = |d: &Dir| assert!(!d.root.join("dns-hours.jsonl").exists() && !d.root.join("state.bin").exists());
    write_input(&d, &log.bytes(), 0o620);
    assert_eq!(run(&o, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_input_unsafe");
    nothing_written(&d);
    std::fs::remove_file(d.root.join("log.jsonl")).unwrap();
    std::fs::write(d.root.join("real.jsonl"), log.bytes()).unwrap();
    std::os::unix::fs::symlink(d.root.join("real.jsonl"), d.root.join("log.jsonl")).unwrap();
    assert_eq!(run(&o, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_input_unsafe");
    std::fs::remove_file(d.root.join("log.jsonl")).unwrap();
    // Out of order: nothing written.
    let mut late = Log::default();
    late.normal_hour(&mut Rng(2), WS, T0 + 3 * 3_600, 2);
    let bytes = [late.bytes(), log.bytes()].concat();
    write_input(&d, &bytes, 0o600);
    assert_eq!(run(&opts(&d, T0 + 5 * 3_600), &mut std::io::empty(), 1).unwrap_err(), "dns_hours_input_out_of_order");
    nothing_written(&d);
    // The state and the output may not be one file, nor the input.
    write_input(&d, &log.bytes(), 0o600);
    let same = RunOptions { output: o.state.clone(), ..o.clone() };
    assert_eq!(run(&same, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_paths_clash");
    let over_input = RunOptions { output: d.root.join("log.jsonl"), ..o.clone() };
    assert_eq!(run(&over_input, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_paths_clash");
    // An output directory others can read.
    let open_dir = d.root.join("open");
    std::fs::create_dir(&open_dir).unwrap();
    std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let exposed = RunOptions { output: open_dir.join("rows.jsonl"), ..o.clone() };
    assert_eq!(run(&exposed, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_output_parent_not_private");
    // A damaged state or a foreign output stops the run; neither is replaced.
    std::fs::write(&o.state, b"damaged").unwrap();
    std::fs::set_permissions(&o.state, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(run(&o, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_state_size");
    assert_eq!(std::fs::read(&o.state).unwrap(), b"damaged");
    std::fs::remove_file(&o.state).unwrap();
    std::fs::write(&o.output, b"{\"other\":1}\n").unwrap();
    std::fs::set_permissions(&o.output, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(run(&o, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_output_invalid");
    assert_eq!(std::fs::read(&o.output).unwrap(), b"{\"other\":1}\n");
    assert!(!o.state.exists());
    // Refused lines are counted and make the run partial.
    std::fs::remove_file(&o.output).unwrap();
    write_input(&d, &[log.bytes(), b"{\"bad\":1}\n".to_vec(), vec![b'x'; MAX_INPUT_LINE + 1], b"\n".to_vec()].concat(), 0o600);
    let s = run(&o, &mut std::io::empty(), 1).unwrap();
    assert_eq!(s.status, "partial");
    assert_eq!(s.producer.lines_refused, BTreeMap::from([("dns_in_line_too_long", 1), ("dns_in_unknown_key", 1)]));
}

#[test]
fn counts_only_rows_name_no_domain_and_keep_every_count() {
    let mut rng = Rng(3);
    let mut log = Log::default();
    log.dga_hour(&mut rng, CAM, T0, 300, 250);
    log.tunnel_hour(&mut rng, WS, T0, 30);
    log.doh(WS, T0, 2);
    let (with, without) = (private_dir(), private_dir());
    for (d, counts_only) in [(&with, false), (&without, true)] {
        write_input(d, &log.bytes(), 0o600);
        run(&RunOptions { counts_only, ..opts(d, T0 + 3_600 + 200) }, &mut std::io::empty(), 4).unwrap();
    }
    let named = parse_output(&std::fs::read(with.root.join("dns-hours.jsonl")).unwrap()).unwrap();
    let bare_bytes = std::fs::read(without.root.join("dns-hours.jsonl")).unwrap();
    assert!(!String::from_utf8_lossy(&bare_bytes).contains("example") && !String::from_utf8_lossy(&bare_bytes).contains(".test"));
    let bare = parse_output(&bare_bytes).unwrap();
    assert_eq!(bare.len(), 2);
    for (k, r) in &bare {
        let n = &named[k];
        assert!(r.first_seen_top.is_empty() && !n.first_seen_top.is_empty());
        assert_eq!(DnsHour { first_seen_top: vec![], ..n.clone() }, *r);
    }
}

#[test]
fn an_input_that_changes_while_read_is_refused() {
    let d = private_dir();
    let mut log = Log::default();
    log.normal_hour(&mut Rng(4), WS, T0, 20);
    let path = d.root.join("log.jsonl");
    // Unchanged: read in full.
    write_input(&d, &log.bytes(), 0o600);
    let mut lines = 0;
    assert_eq!(read_input_file(&path, DEFAULT_MAX_INPUT_BYTES, &mut |_| lines += 1).unwrap(), log.bytes().len() as u64);
    assert!(lines > 0);
    // Grows during the read (the pinned length hides the new bytes; the size check sees them).
    let mut first = true;
    let mut grow = |_: Option<&[u8]>| {
        if std::mem::take(&mut first) {
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            std::io::Write::write_all(&mut f, b"{\"late\":1}\n").unwrap();
        }
    };
    assert_eq!(read_input_file(&path, DEFAULT_MAX_INPUT_BYTES, &mut grow).unwrap_err(), "dns_hours_input_changed");
    // Rewritten in place with the same length (times change).
    write_input(&d, &log.bytes(), 0o600);
    let same_len = vec![b'\n'; log.bytes().len()];
    let mut first = true;
    let mut rewrite = |_: Option<&[u8]>| {
        if std::mem::take(&mut first) {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            std::io::Write::write_all(&mut f, &same_len).unwrap();
        }
    };
    assert_eq!(read_input_file(&path, DEFAULT_MAX_INPUT_BYTES, &mut rewrite).unwrap_err(), "dns_hours_input_changed");
    // Its name moved to another file during the read.
    write_input(&d, &log.bytes(), 0o600);
    let other = d.root.join("other.jsonl");
    std::fs::write(&other, log.bytes()).unwrap();
    let mut first = true;
    let mut swap = |_: Option<&[u8]>| {
        if std::mem::take(&mut first) {
            std::fs::rename(&other, &path).unwrap();
        }
    };
    assert_eq!(read_input_file(&path, DEFAULT_MAX_INPUT_BYTES, &mut swap).unwrap_err(), "dns_hours_input_changed");
    // Its mode changed during the read (ctime).
    write_input(&d, &log.bytes(), 0o600);
    let mut first = true;
    let mut chmod = |_: Option<&[u8]>| {
        if std::mem::take(&mut first) {
            std::thread::sleep(std::time::Duration::from_millis(5));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
    };
    assert_eq!(read_input_file(&path, DEFAULT_MAX_INPUT_BYTES, &mut chmod).unwrap_err(), "dns_hours_input_changed");
}

#[test]
fn set_id_bits_and_parent_steps_are_refused() {
    let d = private_dir();
    let mut log = Log::default();
    log.normal_hour(&mut Rng(2), WS, T0, 5);
    let o = opts(&d, T0 + 7_200);
    for m in [0o4600, 0o2600, 0o1600] {
        write_input(&d, &log.bytes(), m);
        assert_eq!(mode(&d.root.join("log.jsonl")) & 0o7000, m & 0o7000, "{m:o} not set");
        assert_eq!(run(&o, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_input_unsafe", "{m:o}");
        assert!(!o.output.exists() && !o.state.exists());
    }
    write_input(&d, &log.bytes(), 0o600);
    std::fs::create_dir(d.root.join("sub")).unwrap();
    let dotted = RunOptions { input: InputSource::File(d.root.join("sub/../log.jsonl")), ..o.clone() };
    assert_eq!(run(&dotted, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_path_not_absolute");
    let dotted_out = RunOptions { output: d.root.join("sub/../rows.jsonl"), ..o.clone() };
    assert_eq!(run(&dotted_out, &mut std::io::empty(), 1).unwrap_err(), "dns_hours_path_not_absolute");
    // The directories above a readable input are the same before and after the open.
    let p = d.root.join("log.jsonl");
    assert_eq!(ancestry(&p).unwrap(), ancestry(&p).unwrap());
    assert_eq!(ancestry(&p).unwrap().len(), d.root.ancestors().count());
}

#[test]
fn a_long_replay_holds_at_most_one_output_of_rows_and_still_learns_old_domains() {
    let end = T0 + 40 * 86_400;
    let cfg = ProducerConfig { lookback_hours: MAX_LOOKBACK_HOURS, ..cfg_at(end) };
    let keep_from = end - 48 * 3_600;
    let devices = 50u8;
    let q = |t: u64, dev: u8, name: &str| Query { time_unix: t, client: IpAddr::V4(Ipv4Addr::new(198, 51, 100, dev)), qname: Some(name.into()), qtype: 1, rcode: 0 };
    for keep in [keep_from, 0] {
        let mut p = Producer::new(cfg.clone(), ProducerState::fresh(5, cfg.start_hour())).unwrap().keep_rows_from(keep);
        let mut most = 0;
        for h in 0..MAX_LOOKBACK_HOURS {
            let t = cfg.start_hour() + h * 3_600;
            for dev in 1..=devices {
                p.query(q(t, dev, "www.example.com")).unwrap();
            }
            // Seen only in an hour that is dropped before output (60 hours before the end).
            if t == end - 60 * 3_600 {
                p.query(q(t, 1, "only.example.org")).unwrap();
            }
            if t == end - 3_600 {
                p.query(q(t, 2, "only.example.org")).unwrap();
                p.query(q(t, 3, "never.example.net")).unwrap();
            }
            most = most.max(p.done.len());
        }
        assert!(most <= MAX_OUTPUT_ROWS, "{most}");
        let (rows, state, f) = p.finish();
        let made = MAX_LOOKBACK_HOURS * u64::from(devices);
        assert_eq!(f.rows_made, made);
        assert_eq!(f.rows_made - f.rows_pruned_before_emit, rows.len() as u64);
        assert!(rows.len() <= MAX_OUTPUT_ROWS);
        if keep == keep_from {
            assert_eq!(rows.len(), 48 * usize::from(devices));
            assert!(most <= 49 * usize::from(devices), "rows before the keep window were held: {most}");
            assert!(rows.iter().all(|r| r.hour_start_unix >= keep_from));
        } else {
            assert_eq!(rows.len(), MAX_OUTPUT_ROWS);
        }
        let last = |dev: u8| rows.iter().find(|r| r.hour_start_unix == end - 3_600 && r.device == IpAddr::V4(Ipv4Addr::new(198, 51, 100, dev))).unwrap().clone();
        assert_eq!(last(2).first_seen_domains, 0, "a domain of a dropped row reached the filter");
        assert_eq!(last(3).first_seen_domains, 1);
        assert_eq!(state.high_water_hour_unix, end);
    }
}

#[test]
fn counts_only_strips_the_domains_already_in_the_output() {
    let d = private_dir();
    let mut rng = Rng(8);
    let mut log = Log::default();
    log.dga_hour(&mut rng, CAM, T0, 100, 50);
    log.tunnel_hour(&mut rng, WS, T0 + 3_600, 20);
    write_input(&d, &log.bytes(), 0o600);
    run(&opts(&d, T0 + 3_600 + 200), &mut std::io::empty(), 4).unwrap();
    let named = std::fs::read(d.root.join("dns-hours.jsonl")).unwrap();
    assert!(parse_output(&named).unwrap().values().any(|r| !r.first_seen_top.is_empty()));
    let s = run(&RunOptions { counts_only: true, ..opts(&d, T0 + 2 * 3_600 + 200) }, &mut std::io::empty(), 4).unwrap();
    assert_eq!((s.output.rows_kept, s.output.rows_added), (1, 1));
    let bare = std::fs::read(d.root.join("dns-hours.jsonl")).unwrap();
    assert!(!String::from_utf8_lossy(&bare).contains("example"), "{}", String::from_utf8_lossy(&bare));
    assert!(parse_output(&bare).unwrap().values().all(|r| r.first_seen_top.is_empty()));
}

#[test]
fn an_empty_csv_is_refused_and_moves_nothing() {
    let d = private_dir();
    let o = RunOptions { input: InputSource::Stdin, format: InputFormat::Csv, ..opts(&d, T0 + 7_200) };
    assert_eq!(run(&o, &mut &b""[..], 1).unwrap_err(), "dns_hours_csv_header");
    assert_eq!(run(&o, &mut &b"\n\n"[..], 1).unwrap_err(), "dns_hours_csv_header");
    assert!(!o.state.exists() && !o.output.exists());
    let header_only = format!("{CSV_HEADER}\n");
    assert_eq!(run(&o, &mut header_only.as_bytes(), 1).unwrap().status, "ok");
}

#[test]
fn json_numbers_in_strings_are_numbers() {
    let line = |qt: &str, rc: &str| format!(r#"{{"timestamp":{T0},"client_ip":"{WS}","qname":"x.example","qtype":{qt},"rcode":{rc}}}"#);
    let q = parse_json_line(line("\"16\"", "\"3\"").as_bytes()).unwrap().unwrap();
    assert_eq!((q.qtype, q.rcode), (dns::QTYPE_TXT, dns::RCODE_NXDOMAIN));
    let q = parse_json_line(line("\"10\"", "\"0\"").as_bytes()).unwrap().unwrap();
    assert_eq!((q.qtype, q.rcode), (dns::QTYPE_NULL, 0));
    assert_eq!(parse_json_line(line("\"70000\"", "\"0\"").as_bytes()).unwrap_err(), "dns_in_qtype");
    assert_eq!(parse_json_line(line("\"1\"", "\"70000\"").as_bytes()).unwrap_err(), "dns_in_rcode");
    // As the CSV reads them.
    let c = parse_csv_line(format!("{T0},{WS},x.example,16,3").as_bytes()).unwrap().unwrap();
    let j = parse_json_line(line("\"16\"", "\"3\"").as_bytes()).unwrap().unwrap();
    assert_eq!((c.qtype, c.rcode), (j.qtype, j.rcode));
}

/// A run made while the clock was a year ahead moves the mark there. With the clock right again the
/// producer makes rows again instead of taking every record for done (and saying `ok`) for a year.
#[test]
fn a_mark_saved_while_the_clock_was_ahead_does_not_stop_the_rows() {
    let d = private_dir();
    let mut log = Log::default();
    log.normal_hour(&mut Rng(6), WS, T0, 10);
    write_input(&d, &log.bytes(), 0o600);
    run(&opts(&d, T0 + 365 * 86_400), &mut std::io::empty(), 1).unwrap();
    let o = opts(&d, T0 + 3_600 + 200);
    let s = run(&o, &mut std::io::empty(), 1).unwrap();
    assert_eq!((s.status, s.producer.records_already_done, s.output.rows_added), ("ok", 0, 1));
    assert_eq!(s.high_water_after_unix, T0 + 3_600);
    assert!(s.window_from_unix < s.window_to_unix);
    // A rerun for an earlier hour within the window is still no reason to read anything twice.
    let earlier = run(&opts(&d, T0 + 200), &mut std::io::empty(), 1).unwrap();
    assert_eq!((earlier.output.rows_added, earlier.high_water_after_unix), (0, T0 + 3_600));
}

#[test]
fn a_wholly_refused_export_keeps_the_high_water_mark() {
    let d = private_dir();
    let mut log = Log::default();
    log.normal_hour(&mut Rng(6), WS, T0, 10);
    let broken: Vec<u8> = log.bytes().split(|b| *b == b'\n').filter(|l| !l.is_empty()).flat_map(|l| [l, b",\"extra\":1}\n"].concat().into_iter()).collect();
    write_input(&d, &broken, 0o600);
    let o = opts(&d, T0 + 3_600 + 200);
    let s = run(&o, &mut std::io::empty(), 1).unwrap();
    assert_eq!((s.status, s.producer.queries_used, s.producer.high_water_held), ("partial", 0, true));
    assert_eq!((s.high_water_before_unix, s.high_water_after_unix), (0, 0));
    // The fixed export is then read for the same hour.
    write_input(&d, &log.bytes(), 0o600);
    let fixed = run(&o, &mut std::io::empty(), 1).unwrap();
    assert_eq!((fixed.status, fixed.producer.rows_made, fixed.producer.high_water_held), ("ok", 1, false));
    assert_eq!(fixed.high_water_after_unix, T0 + 3_600);
    // A run with no records at all, refused or used, still moves the mark.
    let mut p = Producer::new(cfg_at(T0 + 7_200), ProducerState::fresh(1, T0)).unwrap();
    p.line(Some(b""), InputFormat::Jsonl).unwrap();
    let (_, st, f) = p.finish();
    assert_eq!((f.high_water_held, st.high_water_hour_unix), (false, T0 + 7_200));
}
