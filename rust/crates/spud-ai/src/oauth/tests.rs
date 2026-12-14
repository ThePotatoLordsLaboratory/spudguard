//! Tests of signing in: both flows against a small server on this machine, the token store, and
//! every refusal. Every token here is made up.

use super::*;
use crate::outbound::testing::{Answer, Server, answer, some_roots};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

const NOW: i64 = 1_790_000_000;
const REDIRECT: &str = "http://127.0.0.1:8443/oauth/callback";

/// A provider whose addresses are a test's own server.
fn provider(base: &str, flow: OAuthFlow, dialect: Dialect) -> OAuthProvider {
    OAuthProvider {
        id: "example".into(),
        label: "Example".into(),
        flow,
        dialect,
        client_id: Some("client-1".into()),
        start_url: format!("{base}/start"),
        token_url: format!("{base}/token"),
        api_base: Some("https://models.example.org/v1".into()),
        redirect_uri: None,
        resource: None,
        scopes: vec!["models:read".into(), "openid".into()],
        ca_file: None,
        endpoints: OAuthUrlUse::TestServer,
    }
}

fn client(server: &Server, flow: OAuthFlow) -> OAuthClient {
    OAuthClient::new(provider(&server.base, flow, Dialect::Standard), some_roots()).unwrap()
}

fn tokens(expires_at: Option<i64>, refresh: Option<&str>) -> OAuthTokens {
    OAuthTokens {
        provider_id: "example".into(),
        access_token: Zeroizing::new("ACCESS-ONE".into()),
        refresh_token: refresh.map(|r| Zeroizing::new(r.to_owned())),
        expires_at,
        obtained_at: NOW,
    }
}

fn granted() -> Answer {
    answer(
        200,
        r#"{"access_token":"ACCESS-TWO","token_type":"Bearer","expires_in":3600,"refresh_token":"REFRESH-TWO"}"#,
    )
}

fn said(error: &str) -> Answer {
    answer(400, format!("{{\"error\":\"{error}\"}}"))
}

fn code_of<T: fmt::Debug>(result: AiResult<T>) -> &'static str {
    result.unwrap_err().code()
}

fn query(url: &str, name: &str) -> Option<String> {
    let url = reqwest::Url::parse(url).unwrap();
    url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
}

// ---------------------------------------------------------------------- URLs

#[test]
fn an_endpoint_is_https_and_public() {
    let endpoint = |url: &str| validate_oauth_url(url, OAuthUrlUse::Endpoint);
    for fine in ["https://openrouter.ai/auth", "https://id.example.org:8443/a?b=c", "https://203.0.113.5/token"] {
        assert!(endpoint(fine).is_ok(), "{fine}");
    }
    for bad in [
        "http://id.example.org/",
        "ftp://id.example.org/",
        "https://user@id.example.org/",
        "https://user:pw@id.example.org/",
        "https://id.example.org/#x",
        "https://169.254.169.254/latest/meta-data",
        "https://[fe80::1]/",
        "https://[::ffff:169.254.169.254]/",
        // The same address, spelled otherwise.
        "https://2852039166/",
        "https://0xa9fea9fe/",
        "https://169.254.169.254./",
        "https://0.0.0.0/",
        "https://224.0.0.1/",
        "https://[ff02::1]/",
        "https://10.0.0.0/",
        "https://172.16.0.0/",
        "https://192.168.0.0/",
        "https://[fd00::5]/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "http://127.0.0.1/",
        "https://localhost/",
        "https://localhost./",
        "https://a.localhost/",
        "https://metadata.example.internal/",
        "https://intranet/",
        "https://id.example.org\\@127.0.0.1/",
        "https://id.exa\nmple.org/",
        " https://id.example.org/",
        "https://",
        "",
        &format!("https://id.example.org/{}", "x".repeat(500)),
    ] {
        assert_eq!(code_of(endpoint(bad)), "invalid_oauth_url", "{bad}");
    }
}

#[test]
fn only_a_redirect_comes_back_to_this_machine() {
    let redirect = |url: &str| validate_oauth_url(url, OAuthUrlUse::RedirectUri);
    for fine in [REDIRECT, "http://[::1]:8443/callback", "https://console.example.org/callback"] {
        assert!(redirect(fine).is_ok(), "{fine}");
    }
    for bad in [
        "http://localhost:8443/callback",
        "http://127.0.0.2/callback",
        "http://10.0.0.0/callback",
        "http://console.example.org/callback",
        "http://u@127.0.0.1/callback",
        "http://127.0.0.1/callback#x",
        "https://169.254.169.254/callback",
    ] {
        assert_eq!(code_of(redirect(bad)), "invalid_oauth_url", "{bad}");
    }
}

// ---------------------------------------------------------------------- providers

fn catalog(text: &str) -> AiResult<Vec<OAuthProvider>> {
    OAuthProvidersConfig::parse(text)?.catalog()
}

const CUSTOM: &str = r#"
[[providers]]
id = "my_idp"
label = "My sign-in"
flow = "device"
client_id = "client-2"
device_authorization_url = "https://id.example.org/device"
token_url = "https://id.example.org/token"
api_base = "https://models.example.org/v1/"
scopes = ["models:read"]
"#;

#[test]
fn two_providers_are_built_in_and_hold_no_secret() {
    let all = catalog("").unwrap();
    assert_eq!(all.iter().map(OAuthProvider::id).collect::<Vec<_>>(), [OPENROUTER_PKCE, GITHUB_DEVICE]);
    for p in &all {
        assert_eq!(p.client_id, None);
        assert_eq!(p.endpoints, OAuthUrlUse::Endpoint);
        p.check_urls().unwrap();
        assert!(OAuthClient::new(p.clone(), some_roots()).is_ok());
    }
    assert!(all[0].is_ready() && !all[1].is_ready());
    let set = catalog("[[providers]]\nid = \"github_device\"\nclient_id = \"mine\"\n").unwrap();
    assert!(set.len() == 2 && set[1].is_ready());
}

#[test]
fn the_operators_own_provider_is_checked() {
    let all = catalog(CUSTOM).unwrap();
    let mine = &all[2];
    assert_eq!((mine.id(), mine.label(), mine.flow()), ("my_idp", "My sign-in", OAuthFlow::Device));
    assert_eq!(mine.api_base(), Some("https://models.example.org/v1"));
    for (from, to, code) in [
        ("my_idp", "../up", "invalid_oauth_provider_id"),
        ("my_idp", "Mine", "invalid_oauth_provider_id"),
        ("my_idp", "", "invalid_oauth_provider_id"),
        ("\"device\"", "\"password\"", "invalid_oauth_config"),
        ("flow = \"device\"", "", "invalid_oauth_provider"),
        ("flow = \"device\"", "flow = \"pkce\"", "invalid_oauth_provider"),
        ("client_id = \"client-2\"", "", "oauth_client_id_missing"),
        ("client-2", "cli ent", "invalid_oauth_client_id"),
        ("client_id = ", "client_secret = \"x\"\nclient_id = ", "invalid_oauth_config"),
        ("https://id.example.org/token", "http://id.example.org/token", "invalid_oauth_url"),
        ("https://id.example.org/token", "http://127.0.0.1/token", "invalid_oauth_url"),
        ("https://id.example.org/device", "https://169.254.169.254/device", "invalid_oauth_url"),
        ("https://id.example.org/token", "https://id.example.org/token?foo=bar", "invalid_oauth_url"),
        ("https://id.example.org/token", "https://id.example.org/token?", "invalid_oauth_url"),
        ("https://id.example.org/device", "https://id.example.org/device?foo=bar", "invalid_oauth_url"),
        ("https://models.example.org/v1/", "https://10.0.0.0/v1", "invalid_oauth_url"),
        ("models:read", "models read", "invalid_oauth_scope"),
        ("My sign-in", "My\\u0007sign-in", "invalid_oauth_provider"),
        ("scopes", "ca_file = \"ca.pem\"\nscopes", "invalid_ca_file"),
    ] {
        assert!(CUSTOM.contains(from), "{from}");
        assert_eq!(code_of(catalog(&CUSTOM.replacen(from, to, 1))), code, "{to}");
    }
    assert_eq!(code_of(catalog(&format!("{CUSTOM}{CUSTOM}"))), "duplicate_oauth_provider");
    let many: String = (0..17).map(|i| CUSTOM.replace("my_idp", &format!("idp-{i}"))).collect();
    assert_eq!(code_of(catalog(&many)), "too_many_oauth_providers");
    assert_eq!(code_of(OAuthProvidersConfig::parse(&"#".repeat(MAX_OAUTH_RESPONSE + 1))), "invalid_oauth_config");
}

#[test]
fn an_authorization_url_brings_nothing_a_sign_in_adds() {
    let with = |query: &str| {
        let text = CUSTOM
            .replacen("\"device\"", "\"pkce\"", 1)
            .replacen("device_authorization_url", "authorize_url", 1)
            .replacen("id.example.org/device", &format!("id.example.org/authorize{query}"), 1);
        catalog(&text)
    };
    for fine in ["", "?", "?audience=models", "?prompt=login&states=2"] {
        assert!(with(fine).is_ok(), "{fine}");
    }
    let names = RESERVED_PARAMETERS.iter().map(|name| format!("?audience=models&{name}=x"));
    let odd = [
        "?code_challenge_method=plain",
        "?CODE_CHALLENGE_METHOD=plain",
        "?code%5Fchallenge%5fmethod=plain",
        "?Redirect_Uri=https://id.example.org/",
        "?state",
    ];
    for bad in names.chain(odd.map(String::from)) {
        assert_eq!(code_of(with(&bad)), "invalid_oauth_url", "{bad}");
    }
}

#[test]
fn a_built_in_provider_cannot_be_led_elsewhere() {
    for (id, line) in [
        (GITHUB_DEVICE, "token_url = \"https://id.example.org/token\""),
        (GITHUB_DEVICE, "device_authorization_url = \"https://id.example.org/device\""),
        (GITHUB_DEVICE, "flow = \"pkce\""),
        (GITHUB_DEVICE, "label = \"Other\""),
        (OPENROUTER_PKCE, "authorize_url = \"https://id.example.org/auth\""),
        (OPENROUTER_PKCE, "api_base = \"https://id.example.org/v1\""),
        (OPENROUTER_PKCE, "client_id = \"x\""),
    ] {
        let got = catalog(&format!("[[providers]]\nid = \"{id}\"\n{line}\n"));
        assert_eq!(code_of(got), "oauth_built_in_provider_is_fixed", "{id} {line}");
    }
}

#[test]
fn the_config_file_is_read_only_where_it_is_safe() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oauth-providers.toml");
    assert_eq!(OAuthProvidersConfig::load(&path).unwrap(), OAuthProvidersConfig::default());
    std::fs::write(&path, CUSTOM).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(OAuthProvidersConfig::load(&path).unwrap().providers.len(), 1);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(OAuthProvidersConfig::load(&path).is_err());
}

#[test]
fn without_a_certificate_check_there_is_no_client() {
    for p in catalog("").unwrap() {
        let got = OAuthClient::new(p, rustls::RootCertStore::empty());
        assert_eq!(code_of(got), "oauth_needs_certificate_check");
    }
}

// ---------------------------------------------------------------------- PKCE

#[test]
fn the_challenge_is_the_standards_own() {
    // RFC 7636, appendix B.
    assert_eq!(
        challenge_of("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn a_session_sends_the_browser_off_with_a_fresh_challenge() {
    let p = provider("http://127.0.0.1:1", OAuthFlow::Pkce, Dialect::Standard);
    let one = PkceSession::start(&p, REDIRECT, NOW).unwrap();
    let two = PkceSession::start(&p, REDIRECT, NOW).unwrap();
    assert!(one.verifier != two.verifier && one.state != two.state);
    // 32 and 24 bytes, without padding.
    assert_eq!((one.verifier.len(), one.state.len()), (43, 32));
    let url = one.authorize_url();
    let of = |name| query(url, name);
    assert_eq!(of("response_type").as_deref(), Some("code"));
    assert_eq!(of("client_id").as_deref(), Some("client-1"));
    assert_eq!(of("redirect_uri").as_deref(), Some(REDIRECT));
    assert_eq!(of("scope").as_deref(), Some("models:read openid"));
    assert_eq!(of("state").as_deref(), Some(one.state.as_str()));
    assert_eq!(of("code_challenge_method").as_deref(), Some("S256"));
    assert_eq!(of("code_challenge"), Some(challenge_of(&one.verifier)));
    assert!(!url.contains(one.verifier.as_str()));
    assert_eq!(one.expires_at(), NOW + 600);

    let device = provider("http://127.0.0.1:1", OAuthFlow::Device, Dialect::Standard);
    assert_eq!(code_of(PkceSession::start(&device, REDIRECT, NOW)), "oauth_wrong_flow");
    for bad in ["https://169.254.169.254/cb", "http://127.0.0.1/cb?state=mine", "http://10.0.0.0/cb"] {
        assert_eq!(code_of(PkceSession::start(&p, bad, NOW)), "invalid_oauth_url", "{bad}");
    }
}

#[test]
fn openrouter_carries_the_state_in_its_callback() {
    let p = catalog("").unwrap().remove(0);
    let session = PkceSession::start(&p, REDIRECT, NOW).unwrap();
    let url = session.authorize_url();
    assert!(url.starts_with("https://openrouter.ai/auth?"));
    let callback = query(url, "callback_url").unwrap();
    assert!(callback.starts_with(REDIRECT));
    assert_eq!(query(&callback, "state").as_deref(), Some(session.state.as_str()));
    assert_eq!(query(url, "code_challenge_method").as_deref(), Some("S256"));
    assert_eq!(query(url, "client_id"), None);
}

#[tokio::test]
async fn a_code_is_changed_for_tokens_once_the_state_is_right() {
    let server = Server::start(vec![granted()]).await;
    let client = client(&server, OAuthFlow::Pkce);
    let session = || PkceSession::start(client.provider(), REDIRECT, NOW).unwrap();

    // Nothing is sent for a state that is not the session's.
    let whole = session().state.to_string();
    for wrong in ["", "x", &whole, &whole[..31]] {
        let got = client.finish_pkce(session(), wrong, "CODE", NOW).await;
        assert_eq!(code_of(got), "oauth_state_mismatch", "{wrong}");
    }
    let s = session();
    let state = s.state.clone();
    assert_eq!(code_of(client.finish_pkce(s, &state[..31], "CODE", NOW).await), "oauth_state_mismatch");
    // Nor too late, nor for a code no provider would give.
    let s = session();
    let state = s.state.clone();
    assert_eq!(code_of(client.finish_pkce(s, &state, "CODE", NOW + 600).await), "oauth_session_expired");
    for bad in ["", "a b", "a\r\nb", &"x".repeat(MAX_CODE + 1)] {
        let s = session();
        let state = s.state.clone();
        assert_eq!(code_of(client.finish_pkce(s, &state, bad, NOW).await), "invalid_oauth_code");
    }
    // Nor with another provider's session.
    let mut s = session();
    s.provider_id = "other".into();
    let state = s.state.clone();
    assert_eq!(code_of(client.finish_pkce(s, &state, "CODE", NOW).await), "oauth_wrong_provider");
    assert!(server.asked().is_empty());

    let s = session();
    let (state, verifier) = (s.state.clone(), s.verifier.clone());
    let got = client.finish_pkce(s, &state, "CODE/+&=", NOW + 599).await.unwrap();
    assert_eq!(got.access_token.as_str(), "ACCESS-TWO");
    assert_eq!(got.refresh_token.as_ref().unwrap().as_str(), "REFRESH-TWO");
    assert_eq!(got.expires_at(), Some(NOW + 599 + 3600));
    let [asked] = &server.asked()[..] else { panic!("one request") };
    assert_eq!((asked.method.as_str(), asked.path.as_str()), ("POST", "/token"));
    assert_eq!(asked.header("content-type"), "application/x-www-form-urlencoded");
    assert_eq!(asked.header("accept"), "application/json");
    for (name, want) in [
        ("grant_type", "authorization_code"),
        ("client_id", "client-1"),
        ("code", "CODE/+&="),
        ("code_verifier", verifier.as_str()),
        ("redirect_uri", REDIRECT),
    ] {
        assert_eq!(asked.form(name).as_deref(), Some(want), "{name}");
    }
}

#[tokio::test]
async fn openrouter_gives_a_lasting_key() {
    let server = Server::start(vec![answer(200, r#"{"key":"KEY-ONE","user_id":"u"}"#), said("invalid_grant")]).await;
    let p = provider(&server.base, OAuthFlow::Pkce, Dialect::OpenRouter);
    let client = OAuthClient::new(p, some_roots()).unwrap();
    let s = PkceSession::start(client.provider(), REDIRECT, NOW).unwrap();
    let (state, verifier) = (s.state.clone(), s.verifier.clone());
    let got = client.finish_pkce(s, &state, "a\"b\\c", NOW).await.unwrap();
    assert_eq!((got.access_token.as_str(), got.expires_at(), got.can_refresh()), ("KEY-ONE", None, false));
    let sent: serde_json::Value = serde_json::from_str(&server.asked()[0].body).unwrap();
    let want = serde_json::json!({
        "code": "a\"b\\c", "code_verifier": verifier.as_str(), "code_challenge_method": "S256",
    });
    assert_eq!(sent, want);

    let s = PkceSession::start(client.provider(), REDIRECT, NOW).unwrap();
    let state = s.state.clone();
    assert_eq!(code_of(client.finish_pkce(s, &state, "CODE", NOW).await), "oauth_refused");
}

#[test]
fn the_longest_code_fits_without_growing() {
    let verifier = random_text::<32>().unwrap();
    let room = Zeroizing::new(String::with_capacity(OPENROUTER_BODY)).capacity();
    for c in ["\"", "\\", "x"] {
        let body = openrouter_body(&c.repeat(MAX_CODE), &verifier);
        assert!(body.len() <= OPENROUTER_BODY);
        assert_eq!(body.capacity(), room, "it grew, and left a copy behind");
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["code"], c.repeat(MAX_CODE));
    }
}

#[tokio::test]
async fn an_answer_that_is_not_one_gives_no_token() {
    let big = format!("{{\"access_token\":\"{}\"}}", "x".repeat(MAX_OAUTH_RESPONSE));
    for (reply, code) in [
        (answer(200, "not json"), "invalid_oauth_reply"),
        (answer(200, "{}"), "oauth_unknown_token_type"),
        (answer(200, r#"{"token_type":"bearer"}"#), "invalid_oauth_reply"),
        (answer(200, r#"{"access_token":"T","token_type":"mac"}"#), "oauth_unknown_token_type"),
        (answer(200, r#"{"access_token":"two words","token_type":"bearer"}"#), "invalid_oauth_reply"),
        (answer(200, r#"{"access_token":"T","access_token":"U","token_type":"bearer"}"#), "invalid_oauth_reply"),
        (answer(200, r#"{"access_token":"T","token_type":"bearer","expires_in":-1}"#), "invalid_oauth_reply"),
        (answer(403, "no"), "oauth_refused"),
        (answer(200, big), "oauth_reply_too_large"),
        (answer(503, "{}"), "oauth_transport_failed"),
        ((302, vec![("location", "https://id.example.org/elsewhere".into())], String::new()), "oauth_redirect_refused"),
    ] {
        let server = Server::start(vec![reply.clone()]).await;
        let client = client(&server, OAuthFlow::Pkce);
        let s = PkceSession::start(client.provider(), REDIRECT, NOW).unwrap();
        let state = s.state.clone();
        assert_eq!(code_of(client.finish_pkce(s, &state, "CODE", NOW).await), code, "{:?}", reply.0);
        assert_eq!(server.asked().len(), 1);
    }
}

// ---------------------------------------------------------------------- the device code

fn device_answer() -> Answer {
    answer(
        200,
        r#"{"device_code":"DEVICE-ONE","user_code":"ABCD-1234","verification_uri":"https://id.example.org/device",
            "verification_uri_complete":"https://id.example.org/device?user_code=ABCD-1234","expires_in":900,"interval":5}"#,
    )
}

#[tokio::test]
async fn a_device_code_is_asked_about_until_the_owner_answers() {
    let server = Server::start(vec![
        device_answer(),
        said("authorization_pending"),
        // As GitHub does it: status 200, and the new interval.
        answer(200, r#"{"error":"slow_down","interval":12}"#),
        said("slow_down"),
        granted(),
    ])
    .await;
    let client = client(&server, OAuthFlow::Device);
    let mut start = client.start_device(NOW).await.unwrap();
    assert_eq!(start.user_code(), "ABCD-1234");
    assert_eq!(start.verification_uri(), "https://id.example.org/device");
    assert!(start.verification_uri_complete().is_some());
    assert_eq!((start.expires_at(), start.interval_secs()), (NOW + 900, 5));
    let asked = server.asked();
    assert_eq!(asked[0].path, "/start");
    assert_eq!(asked[0].form("client_id").as_deref(), Some("client-1"));
    assert_eq!(asked[0].form("scope").as_deref(), Some("models:read openid"));

    // Too early: the provider is not asked.
    let mut now = NOW + 4;
    let got = client.poll_device_token(&mut start, now).await.unwrap();
    assert_eq!(got, DevicePoll::Pending { retry_in: 1 });
    assert_eq!(server.asked().len(), 1);

    for (at, wait) in [(NOW + 5, 5), (NOW + 10, 12), (NOW + 22, 17)] {
        now = at;
        let got = client.poll_device_token(&mut start, now).await.unwrap();
        assert_eq!(got, DevicePoll::Pending { retry_in: wait }, "{}", at - NOW);
        let early = client.poll_device_token(&mut start, now + wait - 1).await.unwrap();
        assert_eq!(early, DevicePoll::Pending { retry_in: 1 });
    }
    now += 17;
    let DevicePoll::Granted(got) = client.poll_device_token(&mut start, now).await.unwrap() else { panic!() };
    assert_eq!(got.access_token.as_str(), "ACCESS-TWO");
    let asked = server.asked();
    assert_eq!(asked.len(), 5);
    assert_eq!(asked[4].form("grant_type").as_deref(), Some(DEVICE_GRANT));
    assert_eq!(asked[4].form("device_code").as_deref(), Some("DEVICE-ONE"));
    // It is over: nothing is asked again.
    assert_eq!(code_of(client.poll_device_token(&mut start, now + 60).await), "oauth_sign_in_over");
    assert_eq!(server.asked().len(), 5);
}

#[tokio::test]
async fn a_device_code_ends_with_a_no_or_with_time() {
    for (reply, want) in [
        (said("access_denied"), Ok(DevicePoll::Denied)),
        (said("expired_token"), Ok(DevicePoll::Expired)),
        (said("invalid_client"), Err("oauth_refused")),
        (answer(200, "<html>"), Err("invalid_oauth_reply")),
    ] {
        let server = Server::start(vec![device_answer(), reply]).await;
        let client = client(&server, OAuthFlow::Device);
        let mut start = client.start_device(NOW).await.unwrap();
        let got = client.poll_device_token(&mut start, NOW + 5).await;
        assert_eq!(got.map_err(|e| e.code()), want);
        assert_eq!(code_of(client.poll_device_token(&mut start, NOW + 60).await), "oauth_sign_in_over");
        assert_eq!(server.asked().len(), 2);
    }

    // Its own end, and the most polls.
    let server = Server::start(vec![device_answer(), device_answer()]).await;
    let client = client(&server, OAuthFlow::Device);
    let mut start = client.start_device(NOW).await.unwrap();
    assert_eq!(client.poll_device_token(&mut start, NOW + 900).await.unwrap(), DevicePoll::Expired);
    let mut start = client.start_device(NOW).await.unwrap();
    start.polls = MAX_DEVICE_POLLS;
    assert_eq!(client.poll_device_token(&mut start, NOW + 5).await.unwrap(), DevicePoll::Expired);
    assert_eq!(server.asked().len(), 2);
}

#[tokio::test]
async fn a_clock_that_goes_far_back_only_waits() {
    let server = Server::start(vec![device_answer()]).await;
    let client = client(&server, OAuthFlow::Device);
    let mut start = client.start_device(NOW).await.unwrap();
    let got = client.poll_device_token(&mut start, i64::MIN).await.unwrap();
    assert_eq!(got, DevicePoll::Pending { retry_in: i64::MAX });
    assert_eq!(server.asked().len(), 1);
}

#[tokio::test]
async fn a_provider_in_trouble_is_left_alone_for_longer() {
    let server = Server::start(vec![device_answer(), answer(502, "busy"), granted()]).await;
    let client = client(&server, OAuthFlow::Device);
    let mut start = client.start_device(NOW).await.unwrap();
    assert_eq!(code_of(client.poll_device_token(&mut start, NOW + 5).await), "oauth_transport_failed");
    let got = client.poll_device_token(&mut start, NOW + 14).await.unwrap();
    assert_eq!(got, DevicePoll::Pending { retry_in: 1 });
    let got = client.poll_device_token(&mut start, NOW + 15).await.unwrap();
    assert!(matches!(got, DevicePoll::Granted(_)));
}

#[tokio::test]
async fn a_device_answer_is_checked_before_the_owner_sees_it() {
    let good = device_answer().2;
    for (from, to, code) in [
        ("https://id.example.org/device\"", "http://id.example.org/device\"", "invalid_oauth_url"),
        ("https://id.example.org/device\"", "https://169.254.169.254/\"", "invalid_oauth_url"),
        ("https://id.example.org/device\"", "javascript:alert(1)\"", "invalid_oauth_url"),
        ("ABCD-1234\",\"ver", "<b>X</b>\",\"ver", "invalid_oauth_reply"),
        ("ABCD-1234\",\"ver", "\",\"ver", "invalid_oauth_reply"),
        ("DEVICE-ONE", "", "invalid_oauth_reply"),
        ("\"expires_in\":900,", "", "invalid_oauth_reply"),
    ] {
        assert!(good.contains(from), "{from}");
        let server = Server::start(vec![answer(200, good.replacen(from, to, 1))]).await;
        let got = client(&server, OAuthFlow::Device).start_device(NOW).await;
        assert_eq!(code_of(got), code, "{to}");
    }
    let server = Server::start(vec![answer(404, good.clone())]).await;
    assert_eq!(code_of(client(&server, OAuthFlow::Device).start_device(NOW).await), "oauth_refused");
    // A doubtful link with the code in it is left out, and the plain one stays.
    let odd = good.replace("https://id.example.org/device?", "http://id.example.org/device?");
    let server = Server::start(vec![answer(200, odd)]).await;
    let start = client(&server, OAuthFlow::Device).start_device(NOW).await.unwrap();
    assert_eq!(start.verification_uri_complete(), None);
    // Without a client id nothing is asked.
    let github = OAuthClient::new(catalog("").unwrap().remove(1), some_roots()).unwrap();
    assert_eq!(code_of(github.start_device(NOW).await), "oauth_client_id_missing");
}

#[test]
fn the_interval_is_neither_rude_nor_endless() {
    for (asked, want) in [(None, 5), (Some(0), 5), (Some(1), 5), (Some(7), 7), (Some(u32::MAX), 300)] {
        assert_eq!(interval(asked), want);
    }
}

// ---------------------------------------------------------------------- the store

fn store() -> (tempfile::TempDir, OAuthTokenStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = OAuthTokenStore::open(&dir.path().join("keys")).unwrap();
    (dir, store)
}

#[test]
fn tokens_are_kept_for_the_owner_alone() {
    let (dir, store) = store();
    assert_eq!(store.load("example").unwrap(), None);
    let want = tokens(Some(NOW + 60), Some("REFRESH-ONE"));
    store.save(&want).unwrap();
    assert_eq!(store.load("example").unwrap(), Some(want));
    let mode = |p: PathBuf| std::fs::symlink_metadata(p).unwrap().mode() & 0o7777;
    let keys = dir.path().join("keys");
    assert_eq!(mode(keys.clone()), 0o700);
    assert_eq!(mode(keys.join("example.oauth.json")), 0o600);
    // Another save takes its place and leaves nothing else behind.
    let want = tokens(None, None);
    store.save(&want).unwrap();
    assert_eq!(store.load("example").unwrap(), Some(want));
    assert_eq!(std::fs::read_dir(&keys).unwrap().count(), 1);
}

#[test]
fn an_id_names_no_other_file() {
    let (_dir, store) = store();
    for bad in ["", "..", "../x", "a/b", "A", "a.b", "a\0", &"x".repeat(49)] {
        assert_eq!(code_of(store.load(bad)), "invalid_oauth_provider_id", "{bad:?}");
        assert_eq!(code_of(store.disconnect(bad)), "invalid_oauth_provider_id", "{bad:?}");
        let mut t = tokens(None, None);
        t.provider_id = bad.into();
        assert_eq!(code_of(store.save(&t)), "invalid_oauth_provider_id", "{bad:?}");
    }
    assert_eq!(code_of(OAuthTokenStore::open(Path::new("keys"))), "invalid_model_keys_dir");
}

#[test]
fn a_place_others_can_reach_is_refused() {
    let (dir, store) = store();
    let keys = dir.path().join("keys");
    let file = keys.join("example.oauth.json");
    store.save(&tokens(None, None)).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(store.load("example").is_err() && store.disconnect("example").is_err());
    std::fs::remove_file(&file).unwrap();

    // A link is never followed: not to read, to write or to wipe.
    let elsewhere = dir.path().join("elsewhere");
    std::fs::write(&elsewhere, "keep me").unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&elsewhere, &file).unwrap();
    assert!(store.load("example").is_err());
    assert!(store.save(&tokens(None, None)).is_err());
    assert!(store.disconnect("example").is_err());
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "keep me");
    std::fs::remove_file(&file).unwrap();

    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(OAuthTokenStore::open(&keys).is_err());
    assert!(store.save(&tokens(None, None)).is_err());
}

#[test]
fn tokens_are_read_only_from_a_private_directory() {
    let (dir, store) = store();
    let keys = dir.path().join("keys");
    let want = tokens(None, None);
    store.save(&want).unwrap();
    let mode = |mode| std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(mode)).unwrap();
    for wide in [0o755, 0o750, 0o770, 0o777, 0o701] {
        mode(wide);
        assert_eq!(code_of(store.load("example")), "ai_store_failure", "{wide:o}");
    }
    mode(0o700);
    assert_eq!(store.load("example").unwrap(), Some(want));
    // A link to a directory that would do is refused, too.
    let real = dir.path().join("real");
    std::fs::rename(&keys, &real).unwrap();
    symlink(&real, &keys).unwrap();
    assert_eq!(code_of(store.load("example")), "ai_store_failure");
}

#[test]
fn a_file_is_opened_for_wiping_only_as_what_it_was() {
    use nix::{fcntl, sys::stat, unistd};
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str, mode| {
        let path = dir.path().join(name);
        std::fs::write(&path, "keep me").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    };
    let meta = |path: &Path| std::fs::metadata(path).unwrap();
    let kept = file("kept", 0o600);
    assert!(open_to_wipe(&kept, &meta(&kept)).is_ok());

    // Swapped after it was looked at: for a link to the very same file, ...
    let link = dir.path().join("link");
    symlink(&kept, &link).unwrap();
    assert_eq!(code_of(open_to_wipe(&link, &meta(&kept))), "ai_io_failure");
    // ... for another file, ...
    let other = file("other", 0o600);
    assert_eq!(code_of(open_to_wipe(&other, &meta(&kept))), "oauth_token_file_changed");
    // ... or for one that others can read.
    let wide = file("wide", 0o640);
    assert_eq!(code_of(open_to_wipe(&wide, &meta(&wide))), "ai_store_failure");

    // A pipe holds nobody up, whether or not somebody reads from it.
    let pipe = dir.path().join("pipe");
    unistd::mkfifo(&pipe, stat::Mode::from_bits_truncate(0o600)).unwrap();
    let in_time = || {
        let (pipe, before) = (pipe.clone(), meta(&pipe));
        let (done, waits) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(code_of(open_to_wipe(&pipe, &before))));
        waits.recv_timeout(Duration::from_secs(10)).unwrap()
    };
    assert_eq!(in_time(), "ai_io_failure");
    let reader = fcntl::open(&pipe, OFlag::O_RDONLY | OFlag::O_NONBLOCK, stat::Mode::empty()).unwrap();
    assert_eq!(in_time(), "ai_store_failure");
    drop(reader);
    for path in [kept, other, wide] {
        assert_eq!(std::fs::read_to_string(path).unwrap(), "keep me");
    }
}

#[test]
fn disconnecting_refuses_what_is_no_file() {
    let (dir, store) = store();
    let place = dir.path().join("keys/example.oauth.json");
    nix::unistd::mkfifo(&place, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    assert_eq!(code_of(store.disconnect("example")), "ai_store_failure");
    std::fs::remove_file(&place).unwrap();
    std::fs::create_dir(&place).unwrap();
    assert_eq!(code_of(store.disconnect("example")), "ai_store_failure");
    assert!(place.exists());
}

#[test]
fn a_file_that_is_not_the_providers_is_refused() {
    let (dir, store) = store();
    store.save(&tokens(None, None)).unwrap();
    let file = dir.path().join("keys/example.oauth.json");
    let good = std::fs::read_to_string(&file).unwrap();
    for (from, to) in [
        (TOKEN_SCHEMA, "spudguard.oauth-token.v2"),
        ("\"provider_id\":\"example\"", "\"provider_id\":\"other\""),
        ("ACCESS-ONE", "ACCESS\\r\\nONE"),
        ("{", "{\"more\":1,"),
        ("}", ""),
    ] {
        assert!(good.contains(from));
        std::fs::write(&file, good.replacen(from, to, 1)).unwrap();
        assert_eq!(code_of(store.load("example")), "invalid_oauth_token_file", "{to}");
    }
}

#[test]
fn disconnecting_wipes_and_removes_the_file() {
    let (dir, store) = store();
    assert!(!store.disconnect("example").unwrap());
    store.save(&tokens(Some(NOW), Some("REFRESH-ONE"))).unwrap();
    let file = dir.path().join("keys/example.oauth.json");
    // Held open, so that what is left of it can be seen.
    let mut open = std::fs::File::open(&file).unwrap();
    assert!(store.disconnect("example").unwrap());
    assert!(!file.exists());
    let mut left = Vec::new();
    std::io::Read::read_to_end(&mut open, &mut left).unwrap();
    assert!(!left.is_empty() && left.iter().all(|b| *b == 0));
    assert_eq!(store.load("example").unwrap(), None);
    assert!(!store.disconnect("example").unwrap());
}

// ---------------------------------------------------------------------- renewing

#[tokio::test]
async fn a_token_is_renewed_shortly_before_it_ends() {
    let server = Server::start(vec![
        granted(),
        // No new refresh token: the old one still works.
        answer(200, r#"{"access_token":"ACCESS-THREE","token_type":"bearer","expires_in":60}"#),
    ])
    .await;
    let client = client(&server, OAuthFlow::Device);
    let (_dir, store) = store();
    let renew = |now| client.refresh_token_if_needed(&store, now);
    assert_eq!(renew(NOW).await.unwrap(), RefreshOutcome::NotSignedIn);

    let first = tokens(Some(NOW + 1000), Some("REFRESH-ONE"));
    store.save(&first).unwrap();
    assert_eq!(renew(NOW + 1000 - 121).await.unwrap(), RefreshOutcome::Valid(first));
    assert!(server.asked().is_empty());

    let RefreshOutcome::Refreshed(second) = renew(NOW + 1000 - 120).await.unwrap() else { panic!() };
    assert_eq!(store.load("example").unwrap().as_ref(), Some(&second));
    assert_eq!(second.access_token.as_str(), "ACCESS-TWO");
    let asked = &server.asked()[0];
    assert_eq!(asked.form("grant_type").as_deref(), Some("refresh_token"));
    assert_eq!(asked.form("refresh_token").as_deref(), Some("REFRESH-ONE"));
    assert_eq!(asked.form("client_id").as_deref(), Some("client-1"));

    let RefreshOutcome::Refreshed(third) = renew(NOW + 10_000).await.unwrap() else { panic!() };
    assert_eq!(third.access_token.as_str(), "ACCESS-THREE");
    assert_eq!(third.refresh_token.as_ref().unwrap().as_str(), "REFRESH-TWO");
    assert_eq!(store.load("example").unwrap().as_ref(), Some(&third));
}

#[tokio::test]
async fn a_token_that_cannot_be_renewed_is_the_owners_again() {
    let server = Server::start(vec![said("invalid_grant"), answer(500, "")]).await;
    let client = client(&server, OAuthFlow::Device);
    let (_dir, store) = store();
    let renew = |now| client.refresh_token_if_needed(&store, now);

    let lasting = tokens(None, None);
    store.save(&lasting).unwrap();
    assert_eq!(renew(i64::MAX).await.unwrap(), RefreshOutcome::Valid(lasting));
    let short = tokens(Some(NOW + 60), None);
    store.save(&short).unwrap();
    assert_eq!(renew(NOW).await.unwrap(), RefreshOutcome::Valid(short));
    assert_eq!(renew(NOW + 60).await.unwrap(), RefreshOutcome::SignInAgain);
    assert!(server.asked().is_empty());

    let refused = tokens(Some(NOW), Some("REFRESH-ONE"));
    store.save(&refused).unwrap();
    assert_eq!(renew(NOW).await.unwrap(), RefreshOutcome::SignInAgain);
    // Trouble at the provider loses nothing.
    assert_eq!(code_of(renew(NOW).await), "oauth_transport_failed");
    assert_eq!(store.load("example").unwrap(), Some(refused));
}

#[tokio::test]
async fn two_at_once_renew_once() {
    let server = Server::start(vec![granted()]).await;
    let client = client(&server, OAuthFlow::Device);
    let (_dir, store) = store();
    store.save(&tokens(Some(NOW), Some("REFRESH-ONE"))).unwrap();
    let renew = || client.refresh_token_if_needed(&store, NOW);
    let (one, two) = tokio::join!(renew(), renew());
    assert!(matches!(one.unwrap(), RefreshOutcome::Refreshed(_)));
    assert!(matches!(two.unwrap(), RefreshOutcome::Valid(_)));
    assert_eq!(server.asked().len(), 1);
}

#[test]
fn only_what_was_renewed_is_replaced() {
    let (_dir, store) = store();
    let old = tokens(Some(NOW), Some("REFRESH-ONE"));
    let new = tokens(Some(NOW + 3600), Some("REFRESH-TWO"));
    let anew = tokens(Some(NOW + 7200), Some("REFRESH-THREE"));
    store.save(&old).unwrap();
    store.save_if_unchanged(&old, &new).unwrap();
    assert_eq!(store.load("example").unwrap(), Some(new.clone()));
    // Signed in anew: that stands.
    store.save(&anew).unwrap();
    assert_eq!(code_of(store.save_if_unchanged(&new, &old)), "oauth_sign_in_changed");
    assert_eq!(store.load("example").unwrap(), Some(anew.clone()));
    // Disconnected: nothing comes back.
    assert!(store.disconnect("example").unwrap());
    assert_eq!(code_of(store.save_if_unchanged(&anew, &new)), "oauth_sign_in_changed");
    assert_eq!(store.load("example").unwrap(), None);
    // One provider's are never put in another's place.
    let mut other = new;
    other.provider_id = "other".into();
    store.save(&anew).unwrap();
    assert_eq!(code_of(store.save_if_unchanged(&anew, &other)), "oauth_wrong_provider");
    assert_eq!(store.load("other").unwrap(), None);
}

#[test]
fn looking_and_saving_are_one_step() {
    let (dir, store) = store();
    let (old, new) = (tokens(Some(NOW), Some("REFRESH-ONE")), tokens(Some(NOW + 3600), Some("REFRESH-TWO")));
    store.save(&old).unwrap();
    let held = store.disk.lock().unwrap();
    std::thread::scope(|s| {
        let renewing = s.spawn(|| store.save_if_unchanged(&old, &new));
        let wait = Duration::from_millis(200);
        std::thread::sleep(wait);
        assert!(!renewing.is_finished());
        // The owner disconnects first.
        std::fs::remove_file(dir.path().join("keys/example.oauth.json")).unwrap();
        drop(held);
        assert_eq!(code_of(renewing.join().unwrap()), "oauth_sign_in_changed");
    });
    assert_eq!(store.load("example").unwrap(), None);

    // Every change waits for the one before.
    store.save(&old).unwrap();
    let held = store.disk.lock().unwrap();
    std::thread::scope(|s| {
        let others = [s.spawn(|| store.save(&new).is_ok()), s.spawn(|| store.disconnect("example").is_ok())];
        std::thread::sleep(Duration::from_millis(200));
        assert!(others.iter().all(|o| !o.is_finished()));
        drop(held);
        assert!(others.into_iter().all(|o| o.join().unwrap()));
    });
}

#[test]
fn a_store_whose_change_broke_off_changes_nothing_more() {
    let (_dir, store) = store();
    let (old, new) = (tokens(Some(NOW), None), tokens(None, None));
    store.save(&old).unwrap();
    let broke = std::thread::scope(|s| {
        let it = s.spawn(|| {
            let _held = store.disk.lock().unwrap();
            panic!("on purpose");
        });
        it.join()
    });
    assert!(broke.is_err());
    assert_eq!(code_of(store.save(&new)), "oauth_token_store_failed");
    assert_eq!(code_of(store.save_if_unchanged(&old, &new)), "oauth_token_store_failed");
    assert_eq!(code_of(store.disconnect("example")), "oauth_token_store_failed");
    assert_eq!(store.load("example").unwrap(), Some(old));
}

/// What the owner does while the provider is still being asked stands.
#[tokio::test]
async fn a_renewal_under_way_brings_nothing_back() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let anew = tokens(Some(NOW + 9000), Some("REFRESH-THREE"));
    for (signs_in_anew, want) in [(false, None), (true, Some(anew.clone()))] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let client = OAuthClient::new(provider(&base, OAuthFlow::Device, Dialect::Standard), some_roots()).unwrap();
        let (_dir, store) = store();
        store.save(&tokens(Some(NOW), Some("REFRESH-ONE"))).unwrap();
        let meanwhile = async {
            let (mut link, _) = listener.accept().await.unwrap();
            let mut asked = Vec::new();
            while !asked.ends_with(b"REFRESH-ONE") {
                assert!(link.read_buf(&mut asked).await.unwrap() > 0);
            }
            if signs_in_anew {
                store.save(&anew).unwrap();
            } else {
                assert!(store.disconnect("example").unwrap());
            }
            let body = granted().2;
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            link.write_all(format!("{head}{body}").as_bytes()).await.unwrap();
        };
        let (got, ()) = tokio::join!(client.refresh_token_if_needed(&store, NOW), meanwhile);
        assert_eq!(code_of(got), "oauth_sign_in_changed");
        assert_eq!(store.load("example").unwrap(), want);
    }
}

// ---------------------------------------------------------------------- what comes of it

#[test]
fn what_is_bound_is_for_advice_only() {
    let p = provider("http://127.0.0.1:1", OAuthFlow::Device, Dialect::Standard);
    let bound = p.bind(&tokens(Some(NOW), None)).unwrap();
    assert_eq!(bound.execution_authority(), "none");
    assert_eq!(bound.api_base(), "https://models.example.org/v1");
    assert_eq!(bound.authorization().as_str(), "Bearer ACCESS-ONE");
    let mut other = tokens(None, None);
    other.provider_id = "other".into();
    assert_eq!(code_of(p.bind(&other)), "oauth_wrong_provider");
    let mut nowhere = p;
    nowhere.api_base = None;
    assert_eq!(code_of(nowhere.bind(&tokens(None, None))), "oauth_api_base_missing");
}

#[tokio::test]
async fn nothing_printed_for_debugging_holds_a_secret() {
    let server = Server::start(vec![device_answer()]).await;
    let client = client(&server, OAuthFlow::Device);
    let start = client.start_device(NOW).await.unwrap();
    let p = provider("http://127.0.0.1:1", OAuthFlow::Pkce, Dialect::Standard);
    let session = PkceSession::start(&p, REDIRECT, NOW).unwrap();
    let t = tokens(Some(NOW), Some("REFRESH-ONE"));
    let text = format!(
        "{start:?} {session:?} {t:?} {:?} {:?} {:?} {client:?}",
        p.bind(&t).unwrap(),
        DevicePoll::Granted(t.clone()),
        RefreshOutcome::Refreshed(t.clone())
    );
    for secret in ["DEVICE-ONE", "ABCD-1234", "ACCESS-ONE", "REFRESH-ONE", &session.verifier, &session.state] {
        assert!(!text.contains(secret), "{text}");
    }
    assert!(text.contains("execution_authority: \"none\""));
}

#[test]
fn a_form_is_escaped() {
    assert_eq!(form(&[("a", "b c"), ("d", "\u{e9}&=+/~")]).as_str(), "a=b%20c&d=%C3%A9%26%3D%2B%2F~");
    assert_eq!(form(&[]).as_str(), "");
}
