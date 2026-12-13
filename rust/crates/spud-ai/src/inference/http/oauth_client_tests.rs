//! Tests of a signed-in provider's model against a small server on this machine: a call with a
//! valid token, a token renewed first, signed out, refused, redirected, addresses that reach
//! inside, advice only, and no token anywhere it could be read. Every token here is made up.

use super::*;
use crate::budget::Message;
use crate::oauth::OAuthTokens;
use crate::outbound::testing::{Answer, Server, answer, some_roots};

const NOW: i64 = 1_790_000_000;
const MODEL: &str = "example/model-1";

fn fixed() -> i64 {
    NOW
}

fn messages() -> Vec<Message> {
    vec![Message::system("Answer with one JSON object."), Message::user("{\"case\":1}")]
}

fn completion() -> Answer {
    answer(
        200,
        r#"{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"advice\":\"look\"}"}}],"model":"example/model-1"}"#,
    )
}

fn granted() -> Answer {
    answer(
        200,
        r#"{"access_token":"ACCESS-TWO","token_type":"Bearer","expires_in":3600,"refresh_token":"REFRESH-TWO"}"#,
    )
}

struct Rig {
    _dir: tempfile::TempDir,
    store: Arc<OAuthTokenStore>,
    server: Server,
}

async fn start(answers: Vec<Answer>) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(OAuthTokenStore::open(&dir.path().join("keys")).unwrap());
    Rig { _dir: dir, store, server: Server::start(answers).await }
}

impl Rig {
    fn provider(&self) -> OAuthProvider {
        OAuthProvider::for_test("example", &self.server.base, Some(&format!("{}/v1", self.server.base)))
    }

    fn model(&self) -> LocalModel {
        let target = OAuthChatTarget { provider: self.provider(), store: Arc::clone(&self.store), model: MODEL.into() };
        let mut model = LocalModel::from_oauth(target, some_roots(), "oauth-example", 30).unwrap();
        model.oauth.as_mut().unwrap().clock = fixed;
        model
    }

    fn sign_in(&self, expires_at: Option<i64>, refresh: Option<&str>) {
        self.store.save(&OAuthTokens::for_test("example", "ACCESS-ONE", refresh, expires_at, NOW - 60)).unwrap();
    }
}

fn code_of<T>(result: AiResult<T>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

#[tokio::test]
async fn a_valid_token_asks_the_providers_model_for_advice() {
    let rig = start(vec![completion()]).await;
    rig.sign_in(Some(NOW + 3600), Some("REFRESH-ONE"));
    let model = rig.model();
    let reply = model.complete(&messages()).await.unwrap();
    assert_eq!(reply.get("advice").and_then(spud_proto::Value::as_str), Some("look"));
    let asked = rig.server.asked();
    assert_eq!(asked.len(), 1);
    let call = asked.first().unwrap();
    assert_eq!((call.method.as_str(), call.path.as_str()), ("POST", "/v1/chat/completions"));
    assert_eq!(call.header("authorization"), "Bearer ACCESS-ONE");
    assert!(call.body.contains(MODEL) && call.body.contains("\"stream\":false"));
    assert_eq!(model.served_model().as_deref(), Some(MODEL));
}

#[tokio::test]
async fn a_token_that_ends_soon_is_renewed_first_and_the_new_one_is_sent() {
    let rig = start(vec![granted(), completion()]).await;
    // Ten seconds left: inside the renewal margin.
    rig.sign_in(Some(NOW + 10), Some("REFRESH-ONE"));
    let model = rig.model();
    assert!(model.complete(&messages()).await.is_ok());
    let asked = rig.server.asked();
    assert_eq!(asked.len(), 2);
    let (renewal, call) = (asked.first().unwrap(), asked.get(1).unwrap());
    assert_eq!(renewal.path, "/token");
    assert_eq!(renewal.form("grant_type").as_deref(), Some("refresh_token"));
    assert_eq!(renewal.form("refresh_token").as_deref(), Some("REFRESH-ONE"));
    assert_eq!(call.header("authorization"), "Bearer ACCESS-TWO");
    // The renewed token is the one kept.
    assert_eq!(rig.store.load("example").unwrap().unwrap().expires_at(), Some(NOW + 3600));
    // A token that has already ended is renewed the same way.
    let rig = rig_ended().await;
    assert!(rig.model().complete(&messages()).await.is_ok());
    assert_eq!(rig.server.asked().get(1).unwrap().header("authorization"), "Bearer ACCESS-TWO");
}

async fn rig_ended() -> Rig {
    let rig = start(vec![granted(), completion()]).await;
    rig.sign_in(Some(NOW - 1), Some("REFRESH-ONE"));
    rig
}

#[tokio::test]
async fn signed_out_or_ended_sends_nothing_to_the_model() {
    // Never signed in.
    let rig = start(vec![completion()]).await;
    let model = rig.model();
    assert_eq!(code_of(model.complete(&messages()).await), "oauth_not_signed_in");
    // Signed in, then disconnected.
    rig.sign_in(Some(NOW + 3600), None);
    assert!(rig.store.disconnect("example").unwrap());
    assert_eq!(code_of(model.complete(&messages()).await), "oauth_not_signed_in");
    // Ended, with nothing to renew it with.
    rig.sign_in(Some(NOW - 1), None);
    assert_eq!(code_of(model.complete(&messages()).await), "oauth_sign_in_again");
    assert!(rig.server.asked().is_empty(), "no request without a token");

    // A renewal the provider refuses: only the renewal was asked.
    let rig = start(vec![answer(400, r#"{"error":"invalid_grant"}"#), completion()]).await;
    rig.sign_in(Some(NOW - 1), Some("REFRESH-ONE"));
    assert_eq!(code_of(rig.model().complete(&messages()).await), "oauth_sign_in_again");
    let asked = rig.server.asked();
    assert_eq!(asked.iter().map(|a| a.path.as_str()).collect::<Vec<_>>(), ["/token"]);
    // A provider in trouble while renewing: still nothing sent to the model.
    let rig = start(vec![answer(503, ""), completion()]).await;
    rig.sign_in(Some(NOW + 5), Some("REFRESH-ONE"));
    assert_eq!(code_of(rig.model().complete(&messages()).await), "oauth_transport_failed");
    assert_eq!(rig.server.asked().len(), 1);
}

#[tokio::test]
async fn a_refused_token_and_a_redirect_are_refused_and_never_followed() {
    let rig = start(vec![answer(401, "{}")]).await;
    rig.sign_in(Some(NOW + 3600), None);
    assert_eq!(code_of(rig.model().complete(&messages()).await), "oauth_token_refused");

    let moved = (302, vec![("location", "http://169.254.169.254/latest/meta-data".to_owned())], String::new());
    let rig = start(vec![moved, completion()]).await;
    rig.sign_in(Some(NOW + 3600), None);
    assert_eq!(code_of(rig.model().complete(&messages()).await), "model_endpoint_redirects");
    assert_eq!(rig.server.asked().len(), 1, "the redirect is not followed");

    let rig = start(vec![answer(429, "{}")]).await;
    rig.sign_in(Some(NOW + 3600), None);
    assert_eq!(code_of(rig.model().complete(&messages()).await), "inference_rate_limited");
}

#[tokio::test]
async fn an_api_base_that_reaches_inside_or_is_not_checked_is_refused() {
    let rig = start(vec![]).await;
    let build = |api_base: Option<&str>, model: &str, roots: rustls::RootCertStore| {
        let provider = OAuthProvider::for_test("example", &rig.server.base, api_base);
        let target = OAuthChatTarget { provider, store: Arc::clone(&rig.store), model: model.into() };
        code_of(LocalModel::from_oauth(target, roots, "oauth-example", 30))
    };
    for inside in [
        "https://169.254.169.254/v1",
        "https://10.0.0.0/v1",
        "https://[fd00:ec2::254]/v1",
        "https://metadata.internal/v1",
        "https://models.localhost/v1",
        "http://203.0.113.5/v1",
        "https://user:pw@models.example.org/v1",
        "https://models.example.org/v1?x=1",
        "https://models.example.org/v1#x",
    ] {
        assert_ne!(build(Some(inside), MODEL, some_roots()), "ok", "{inside}");
    }
    assert_eq!(build(None, MODEL, some_roots()), "oauth_api_base_missing");
    assert_eq!(build(Some("https://models.example.org/v1"), "bad model name", some_roots()), "invalid_model_name");
    assert_eq!(
        build(Some("https://models.example.org/v1"), MODEL, rustls::RootCertStore::empty()),
        "oauth_needs_certificate_check"
    );
    assert_eq!(build(Some("https://models.example.org/v1"), MODEL, some_roots()), "ok");
}

#[tokio::test]
async fn an_api_base_with_a_trailing_slash_gets_one_slash_before_the_path() {
    let rig = start(vec![]).await;
    for api_base in ["https://models.example.org/v1", "https://models.example.org/v1/"] {
        let provider = OAuthProvider::for_test("example", &rig.server.base, Some(api_base));
        let target = OAuthChatTarget { provider, store: Arc::clone(&rig.store), model: MODEL.into() };
        let model = LocalModel::from_oauth(target, some_roots(), "oauth-example", 30).unwrap();
        assert_eq!(model.endpoint.as_str(), "https://models.example.org/v1/chat/completions", "{api_base}");
        // The binding is still checked against the provider's own api_base, as written.
        assert_eq!(model.oauth.as_ref().unwrap().api_base, api_base);
    }
}

#[tokio::test]
async fn the_model_is_for_advice_only() {
    let rig = start(vec![]).await;
    let model = rig.model();
    assert_eq!(model.profile.mode, Mode::Shadow);
    assert_eq!(model.profile.tokenizer, TokenizerMode::Conservative);
    assert!(model.profile.key_file.is_none() && model.authorization.is_none());
    assert!(model.advice_only());
    assert_eq!(model.execution_authority(), "none");
    let profile = oauth_profile("oauth-example", 30).unwrap();
    assert_eq!((profile.mode, profile.tokenizer), (Mode::Shadow, TokenizerMode::Conservative));
    // A profile that could act, or would send the prompt elsewhere to be counted, is refused.
    let mut active = profile.clone();
    active.mode = Mode::Active;
    assert_eq!(code_of(advice_only(&active)), "oauth_model_not_advisory");
    let mut remote = profile;
    remote.tokenizer = TokenizerMode::Remote;
    assert_eq!(code_of(advice_only(&remote)), "oauth_model_not_advisory");
    // A binding for another address is refused; the right one is advice only.
    let tokens = OAuthTokens::for_test("example", "ACCESS-ONE", None, None, NOW);
    let binding = rig.provider().bind(&tokens).unwrap();
    assert_eq!(binding.execution_authority(), "none");
    let base = format!("{}/v1", rig.server.base);
    assert!(check_binding(&binding, &base).is_ok());
    assert_eq!(code_of(check_binding(&binding, "https://elsewhere.example.org/v1")), "oauth_wrong_api_base");
}

#[tokio::test]
async fn no_token_is_in_debug_or_in_an_error() {
    let rig = start(vec![answer(500, r#"{"error":"echo Bearer ACCESS-ONE"}"#), granted()]).await;
    rig.sign_in(Some(NOW + 3600), Some("REFRESH-ONE"));
    let model = rig.model();
    let error = model.complete(&messages()).await.unwrap_err();
    assert_eq!(error.code(), "inference_backend_unavailable");
    let target = OAuthChatTarget { provider: rig.provider(), store: Arc::clone(&rig.store), model: MODEL.into() };
    let printed = [
        format!("{error:?} {error}"),
        format!("{target:?}"),
        format!("{:?}", model.oauth.as_ref().unwrap()),
        format!("{:?}", rig.store.load("example").unwrap()),
        format!("{:?}", rig.provider().bind(&rig.store.load("example").unwrap().unwrap()).unwrap()),
    ];
    for text in printed {
        assert!(!text.contains("ACCESS") && !text.contains("REFRESH") && !text.contains("Bearer"), "{text}");
    }
    // The header goes out marked sensitive.
    let header = super::super::secret_header("Bearer ACCESS-ONE").unwrap();
    assert!(header.is_sensitive());
    assert!(!format!("{header:?}").contains("ACCESS"));
}
