//! Endpoints named from the console: what is refused, what a name is pinned to, and the probe
//! against a made-up server on loopback. No name is looked up here: every lookup is given.
use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;

/// An address written from its parts, so no private one stands in the source.
fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::from([a, b, c, d])
}

fn at(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(ip, 443)
}

/// The endpoint of a host name that the lookup finds at these addresses.
fn found(text: &str, addresses: &[IpAddr]) -> Result<CustomEndpoint, &'static str> {
    endpoint_for_custom_with(text, true, true, |_, port| Ok(addresses.iter().map(|ip| SocketAddr::new(*ip, port)).collect())).map_err(|e| e.code())
}

#[test]
fn a_name_with_any_address_that_is_not_public_is_refused() {
    let public = v4(8, 8, 8, 8);
    let refused: Vec<IpAddr> = vec![
        v4(169, 254, 169, 254),
        v4(127, 0, 0, 1),
        v4(10, 0, 0, 1),
        v4(172, 16, 0, 1),
        v4(192, 168, 0, 1),
        v4(100, 64, 0, 1),
        v4(100, 127, 255, 254),
        v4(0, 0, 0, 0),
        v4(255, 255, 255, 255),
        v4(224, 0, 0, 1),
        v4(240, 0, 0, 1),
        v4(198, 18, 0, 1),
        v4(192, 0, 0, 1),
        v4(203, 0, 113, 5),
        "::1".parse().unwrap(),
        "::".parse().unwrap(),
        "fc00::1".parse().unwrap(),
        "fd12::1".parse().unwrap(),
        "fe80::1".parse().unwrap(),
        "ff02::1".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
        // IPv4 inside IPv6: mapped, translated, 6to4, Teredo.
        "::ffff:127.0.0.1".parse().unwrap(),
        "64:ff9b::7f00:1".parse().unwrap(),
        "2002:7f00:1::".parse().unwrap(),
        "2001:0:1::1".parse().unwrap(),
    ];
    for ip in refused {
        assert!(!is_public_address(ip), "{ip}");
        assert_eq!(found("https://model.example.test/v1", &[ip]).unwrap_err(), "model_endpoint_not_public", "{ip}");
        // One among public ones is enough, first or last.
        assert_eq!(found("https://model.example.test/v1", &[public, ip]).unwrap_err(), "model_endpoint_not_public", "{ip}");
        assert_eq!(found("https://model.example.test/v1", &[ip, public]).unwrap_err(), "model_endpoint_not_public", "{ip}");
    }
    assert_eq!(found("https://model.example.test/v1", &[]).unwrap_err(), "model_endpoint_not_found");
    for ip in [public, v4(1, 1, 1, 1), v4(100, 63, 0, 1), v4(100, 128, 0, 1), "2606:4700:4700::1111".parse().unwrap()] {
        assert!(is_public_address(ip), "{ip}");
    }
}

#[test]
fn a_public_name_is_pinned_to_the_addresses_found() {
    let (a, b) = (v4(8, 8, 8, 8), v4(8, 8, 4, 4));
    let e = found("https://model.example.test/api/v1", &[a, b]).unwrap();
    assert_eq!(e.pinned(), [at(a), at(b)]);
    assert_eq!(e.chat_url().as_str(), "https://model.example.test/api/v1/chat/completions");
    assert!(e.may_carry_key());
    for (path, asked) in [("", "/v1/chat/completions"), ("/v1", "/v1/chat/completions"), ("/v1/chat/completions", "/v1/chat/completions")] {
        assert_eq!(found(&format!("https://model.example.test{path}"), &[a]).unwrap().chat_url().path(), asked);
    }
    // The port of the URL is the one looked up for.
    let other = endpoint_for_custom_with("https://model.example.test:8443/v1", true, false, |host, port| {
        assert_eq!((host, port), ("model.example.test", 8443));
        Ok(vec![SocketAddr::new(a, port)])
    });
    assert_eq!(other.unwrap().pinned().first().map(SocketAddr::port), Some(8443));
}

#[test]
fn a_name_is_only_for_https_outside_and_only_when_allowed() {
    let never = |_: &str, _: u16| -> AiResult<Vec<SocketAddr>> { panic!("looked a name up") };
    // Not allowed outside: refused before any lookup.
    let off = endpoint_for_custom_with("https://model.example.test/v1", false, true, never);
    assert_eq!(off.unwrap_err().code(), "model_endpoint_external_not_allowed");
    let long = format!("https://model.example.test/{}", "v".repeat(256));
    for bad in [
        "http://model.example.test/v1",
        "ftp://model.example.test/v1",
        "https://user@model.example.test/v1",
        "https://user:word@model.example.test/v1",
        "https://model.example.test/v1?key=x",
        "https://model.example.test/v1#x",
        "https://model.example.test/admin",
        "https://model.example.test/v1/../admin",
        "https://localhost/v1",
        "https://model.localhost/v1",
        "https://model.example.test./v1",
        "https://-model.example.test/v1",
        "https://model example.test/v1",
        "model.example.test/v1",
        "",
        long.as_str(),
    ] {
        assert!(endpoint_for_custom_with(bad, true, true, never).is_err(), "{bad}");
    }
}

#[test]
fn a_cloud_machine_s_own_service_addresses_are_never_a_model() {
    let never = |_: &str, _: u16| -> AiResult<Vec<SocketAddr>> { panic!("looked a name up") };
    for host in ["fd00:ec2::254", "fd00:ec2::23", "FD00:0EC2:0:0::254", "fd00:ec2:ffff::1"] {
        for scheme in ["http", "https"] {
            let text = format!("{scheme}://[{host}]/v1");
            for (external, plain) in [(false, false), (false, true), (true, false), (true, true)] {
                let custom = endpoint_for_custom_with(&text, external, plain, never);
                assert_eq!(custom.unwrap_err().code(), "invalid_model_endpoint", "{text} {external} {plain}");
                let listed = super::super::endpoint_with(&text, external, plain);
                assert_eq!(listed.unwrap_err().code(), "invalid_model_endpoint", "{text} {external} {plain}");
            }
        }
        assert_eq!(found("https://model.example.test/v1", &[host.parse().unwrap()]).unwrap_err(), "model_endpoint_not_public");
    }
    // Its neighbours are a private network's own.
    for host in ["fd00:ec1::254", "fd00:ec3::254", "fd01:ec2::254"] {
        assert!(endpoint_for_custom_with(&format!("http://[{host}]/v1"), false, true, never).is_ok(), "{host}");
    }
}

#[test]
fn looking_a_name_up_is_taken_off_the_probe_s_time() {
    let probe = || ModelProbe { endpoint: "https://model.example.test/v1", allow_external: true, plain_http: false, model: "m", key: None };
    let slow = |took: u64| {
        move |_: &str, port: u16| {
            std::thread::sleep(Duration::from_millis(took));
            Ok(vec![SocketAddr::new(v4(8, 8, 8, 8), port)])
        }
    };
    let mut given = None;
    let total = Duration::from_secs(10);
    let began = Instant::now();
    let result = probe_model_with(probe(), total, slow(120), |target, left| {
        given = Some((target.model, left));
        ProbeResult::refused("asked")
    });
    let spent = began.elapsed();
    assert_eq!(result.error_code.as_deref(), Some("asked"));
    let (model, left) = given.unwrap();
    assert!(model == "m" && left <= total - Duration::from_millis(120) && left >= total - spent, "{left:?}");
    // One that took it all leaves nothing to ask in.
    let result = probe_model_with(probe(), Duration::from_millis(20), slow(60), |_, _| panic!("asked"));
    assert_eq!(result.error_code.as_deref(), Some("inference_deadline"));
    // In all it is less than the console gives one request, and a lookup only part of it.
    const { assert!(LOOKUP_SECONDS < PROBE_SECONDS && PROBE_SECONDS <= 10) };
    // However much time it is given.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let quick = ModelProbe { endpoint: &endpoint, ..probe() };
    let result = probe_model_with(quick, Duration::from_millis(200), |_, _| panic!("looked up"), probe_chat_model);
    assert_eq!(result.error_code.as_deref(), Some("inference_deadline"));
}

#[test]
fn no_more_than_two_names_are_looked_up_at_once() {
    static RUNNING: AtomicUsize = AtomicUsize::new(0);
    let wait = Duration::from_millis(30);
    let mut held = vec![];
    for _ in 0..MAX_LOOKUPS {
        let (go, gate) = std::sync::mpsc::channel::<()>();
        held.push(go);
        // Given up on, and still running.
        let gone = lookup_by(&RUNNING, wait, move || {
            let _ = gate.recv();
            Ok(vec![])
        });
        assert_eq!(gone.unwrap_err().code(), "model_endpoint_not_found");
    }
    for _ in 0..5 {
        assert_eq!(lookup_by(&RUNNING, wait, || panic!("one more thread")).unwrap_err().code(), "model_lookup_busy");
    }
    assert_eq!(RUNNING.load(Ordering::SeqCst), 2);
    // They end, and their places are free again.
    drop(held);
    let began = Instant::now();
    while RUNNING.load(Ordering::SeqCst) > 0 && began.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(5));
    }
    for _ in 0..3 {
        assert_eq!(lookup_by(&RUNNING, Duration::from_secs(5), || Ok(vec![at(v4(8, 8, 8, 8))])).unwrap().len(), 1);
    }
    assert_eq!(RUNNING.load(Ordering::SeqCst), 0);
}

#[test]
fn a_literal_address_keeps_the_local_rules_whatever_is_allowed_outside() {
    let never = |_: &str, _: u16| -> AiResult<Vec<SocketAddr>> { panic!("looked a name up") };
    let code = |text: &str, external: bool, plain: bool| endpoint_for_custom_with(text, external, plain, never).err().map(|e| e.code());
    let lan = v4(172, 16, 0, 0);
    assert_eq!(code("http://127.0.0.1:8080/v1", false, false), None);
    assert_eq!(code("http://[::1]:8080/v1", false, false), None);
    assert_eq!(code(&format!("http://{lan}:8080/v1"), false, true), None);
    assert_eq!(code(&format!("http://{lan}:8080/v1"), true, false), Some("model_endpoint_plain_http"));
    assert_eq!(code(&format!("https://{lan}:8443/v1"), false, false), None);
    for bad in ["https://169.254.169.254/v1", "http://169.254.169.254/v1", "https://8.8.8.8/v1", "https://[fe80::1]/v1", "https://[2606:4700::1]/v1"] {
        assert!(code(bad, true, true).is_some(), "{bad}");
    }
    // A number that is an address is read as one: never a name to look up.
    assert!(code("https://2852039166/v1", true, true).is_some());
    // A key only where it is protected.
    let keyed = |text: &str| CustomModel {
        endpoint: endpoint_for_custom_with(text, false, true, never).unwrap(),
        model: "fixture".into(),
        key: Some(Zeroizing::new("made-up".into())),
    };
    assert!(keyed("http://127.0.0.1:8080/v1").check().is_ok());
    assert_eq!(keyed(&format!("http://{lan}:8080/v1")).check().unwrap_err().code(), "model_key_needs_protected_link");
}

/// A made-up server that answers one request with `status` and `body` and hands back what it read.
fn server(status: u16, body: String) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut read = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = socket.read(&mut chunk).unwrap_or(0);
            read.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&read);
            let whole = text.split_once("\r\n\r\n").is_some_and(|(head, rest)| {
                let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()));
                rest.len() >= length.unwrap_or(0)
            });
            if n == 0 || whole {
                break;
            }
        }
        let _ = write!(socket, "HTTP/1.1 {status} Test\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        String::from_utf8_lossy(&read).into_owned()
    });
    (endpoint, worker)
}

fn target(endpoint: &str, key: Option<&str>) -> CustomModel {
    CustomModel {
        endpoint: endpoint_for_custom(endpoint, false, false).unwrap(),
        model: "maker/fixture-1:free".into(),
        key: key.map(|k| Zeroizing::new(k.to_owned())),
    }
}

const REPLY: &str = r#"{"model":"fixture-served","choices":[{"index":0,"finish_reason":"length","message":{"role":"assistant","content":"OK"}}]}"#;

#[test]
fn a_probe_says_how_long_it_took_and_which_model_answered() {
    let (endpoint, worker) = server(200, REPLY.into());
    let result = probe_chat_model(target(&endpoint, Some("made-up-key-1")), Duration::from_secs(5));
    assert!(result.ok, "{result:?}");
    assert_eq!((result.served_model.as_deref(), result.error_code.as_deref()), (Some("fixture-served"), None));
    assert!(result.latency_ms < 5_000);
    let asked = worker.join().unwrap();
    assert!(asked.starts_with("POST /v1/chat/completions "), "{asked}");
    assert!(asked.to_ascii_lowercase().contains("authorization: bearer made-up-key-1"));
    assert!(asked.ends_with(r#"{"max_tokens":8,"messages":[{"content":"Reply OK","role":"user"}],"model":"maker/fixture-1:free"}"#), "{asked}");
}

#[test]
fn a_refused_key_a_redirect_and_a_strange_reply_are_codes_and_nothing_more() {
    for (status, body, code) in [
        (401, "made-up-key-2 SECRET_REPLY", "model_key_refused"),
        (403, "SECRET_REPLY", "model_key_refused"),
        (302, "SECRET_REPLY", "model_endpoint_redirects"),
        (404, "SECRET_REPLY", "model_not_found"),
        (429, "SECRET_REPLY", "inference_rate_limited"),
        (500, "SECRET_REPLY", "inference_backend_unavailable"),
        (200, "SECRET_REPLY", "inference_response_invalid"),
        (200, r#"{"model":"SECRET_REPLY"}"#, "inference_response_invalid"),
    ] {
        let (endpoint, worker) = server(status, body.into());
        let result = probe_chat_model(target(&endpoint, Some("made-up-key-2")), Duration::from_secs(5));
        worker.join().unwrap();
        assert!(!result.ok && result.served_model.is_none());
        assert_eq!(result.error_code.as_deref(), Some(code), "{status}");
        let said = format!("{result:?}");
        assert!(!said.contains("made-up-key") && !said.contains("SECRET"), "{said}");
    }
}

#[test]
fn a_probe_of_a_silent_server_ends_in_time() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let began = Instant::now();
    let result = probe_chat_model(target(&endpoint, None), Duration::from_millis(300));
    assert_eq!(result.error_code.as_deref(), Some("inference_deadline"));
    assert!(began.elapsed() < Duration::from_secs(5));
    // Nobody there at all.
    drop(listener);
    let result = probe_chat_model(target(&endpoint, None), Duration::from_secs(3));
    assert_eq!(result.error_code.as_deref(), Some("inference_transport_failed"));
}

#[test]
fn a_probe_may_be_made_from_inside_a_runtime() {
    let (endpoint, worker) = server(200, REPLY.into());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    assert!(runtime.block_on(async { probe_chat_model(target(&endpoint, None), Duration::from_secs(5)) }).ok);
    worker.join().unwrap();
}

#[test]
fn a_model_named_from_the_console_is_asked_in_plain_json_with_the_schema_in_words() {
    use crate::budget::Message;
    let messages = [
        Message::system("You review."),
        Message::user(crate::inference::router::gate_user_message("{}", "event-1")),
    ];
    let body = plain_body("m", &messages, 640, Some(spud_proto::types::ContractVersion::V1)).unwrap();
    assert!(body.contains(r#""response_format":{"type":"json_object"}"#) && !body.contains("chat_template_kwargs"), "{body}");
    assert!(body.contains("It must match this JSON schema:") && body.contains("You review."), "{body}");
    let plain = plain_body("m", &messages, 640, None).unwrap();
    assert!(!plain.contains("JSON schema"));
}

#[test]
fn line_1_over_a_chat_model_answers_in_the_gate_s_form() {
    use crate::inference::transport::InferenceTransport;
    let said = r#"{"disposition":{"expected_activity":0.1,"needs_review":0.6,"suspicious":0.25,"insufficient_evidence":0.05},"rule_assessment":{"consistent":1,"inconsistent":0,"not_assessed":0}}"#;
    let reply = |said: &str| serde_json::json!({"model": "m", "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": said}}]}).to_string();
    let ask = |said: &str| {
        let (endpoint, worker) = server(200, reply(said));
        let http = super::super::BlockingHttp::from_custom(target(&endpoint, None), "custom-front", 5).unwrap();
        let got = FrontChat::new(http, "custom-front").exchange(br#"{"form":"evidence_v2","kind":"decision","model":"custom-front","state":"{}","version":1}"#);
        worker.join().unwrap();
        got
    };
    let answer = spud_proto::strict::parse(&ask(said).unwrap(), &spud_proto::strict::Limits::with_max_bytes(128_000)).unwrap();
    let read = crate::front_line::parse_answer(&answer, "custom-front").unwrap();
    assert_eq!(read.disposition.choice, spud_proto::types::Disposition::NeedsReview);
    for bad in [r#"{"disposition":{}}"#, &said.replace("0.6", "6"), &said.replace("\"needs_review\":0.6,", "")] {
        assert_eq!(ask(bad).unwrap_err().code(), crate::front_line::ANSWER_INVALID, "{bad}");
    }
}

#[test]
fn system_roots_come_from_the_bundle_s_usable_certificates() {
    let pem = include_bytes!("../../../tests/fixtures/model-test-root.pem");
    assert_eq!(roots_of(pem).len(), 1);
    assert!(roots_of(b"not a bundle").is_empty());
}

#[test]
fn a_profile_and_a_name_for_a_model_from_the_console() {
    let profile = custom_profile("custom-second", 30).unwrap();
    assert_eq!((profile.timeout_seconds, profile.mode), (30, crate::profiles::Mode::Shadow));
    for good in ["gpt-4o-mini", "maker/model-7b:free", "a"] {
        assert!(is_model_name(good), "{good}");
    }
    for bad in ["", "a b", "x\ny", "<b>", &"x".repeat(129)] {
        assert!(!is_model_name(bad), "{bad}");
    }
    assert!(is_model_key("sk-abc") && !is_model_key("") && !is_model_key("a b") && !is_model_key("a\nb"));
}
