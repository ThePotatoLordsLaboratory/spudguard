//! An in-process peer records requests. No cloud name is ever resolved.
use super::*;
use crate::outbound::testing::{Server, answer, some_roots};
use VerifyOutcome::*;

const KEY: &str = "synthetic-private-value";
const MODELS: &str = r#"{"data":[{"id":"org/model:1","context_length":8192,"supported_efforts":["medium"]}]}"#;

fn local(server: &Server, id: &str) -> ProviderConnection {
    let fields = ProviderFields::from([("base_url".into(), format!("{}/v1", server.base))]);
    ProviderConnection::new(id, &fields, Some(Zeroizing::new(KEY.to_owned())), NetworkAccess::default(), some_roots())
        .unwrap()
}

#[tokio::test]
async fn statuses_are_distinct_and_no_reply_or_key_enters_an_error() {
    let server = Server::start(vec![]).await;
    let mut c = local(&server, "custom");
    for (status, expected) in [(401, RejectedInvalidKey), (403, RejectedPermissionOrQuota), (429, RateLimited)] {
        server.then(answer(status, KEY));
        assert_eq!(verify_provider_connection(&c).await.unwrap(), expected);
    }
    server.then(answer(404, KEY));
    assert!(matches!(verify_provider_connection(&c).await.unwrap(), VerifiedNoModelList { .. }));
    server.then(answer(404, KEY));
    assert!(discover_models(&c).await.unwrap_err().is("provider_no_model_list"));
    for id in ["gemini", "xai"] {
        c.mode = provider(id).unwrap().verify_mode;
        server.then(answer(400, KEY));
        assert_eq!(verify_provider_connection(&c).await.unwrap(), RejectedInvalidKey);
    }
    c.mode = KeyVerifyMode::ModelsEndpoint;
    for (status, body, code) in [
        (400, KEY.into(), HTTP),
        (200, KEY.into(), BAD),
        (200, format!(r#"{{"data":[{{"id":"{KEY}"}}]}}"#), BAD),
        (200, "{}".into(), BAD),
        (503, KEY.into(), "provider_unavailable"),
        (200, "x".repeat(MAX_DISCOVERY_BYTES + 1), LARGE),
    ] {
        server.then(answer(status, body));
        let error = verify_provider_connection(&c).await.unwrap_err();
        assert!(error.is(code), "{error:?}");
        assert!(!format!("{error:?} {error}").contains(KEY));
    }
    let auth = c.authorize(c.client.get(c.route("/models"))).unwrap().build().unwrap();
    assert!(auth.headers()["authorization"].is_sensitive());
    assert!(!format!("{auth:?}").contains(KEY));
    server.then((302, vec![("location", format!("{}/elsewhere", server.base))], KEY.into()));
    assert!(verify_provider_connection(&c).await.unwrap_err().is(HTTP));
    assert!(
        server.asked().iter().all(|r| r.path == "/v1/models" && r.header("authorization") == format!("Bearer {KEY}"))
    );
}

#[tokio::test]
async fn public_list_never_verifies_a_key() {
    let server = Server::start(vec![answer(200, MODELS)]).await;
    let mut c = local(&server, "custom");
    c.mode = provider("nvidia").unwrap().verify_mode;
    assert_eq!(verify_provider_connection(&c).await.unwrap(), UnverifiableUntilFirstCall);
    assert!(server.asked().is_empty());
    assert_eq!(discover_models(&c).await.unwrap().len(), 1);
}

#[test]
fn cloud_and_local_routes_do_not_cross() {
    let all = NetworkAccess { allow_lan: true, allow_external: true };
    for host in ["169.254.169.254", "127.0.0.1", "[::1]", "[::ffff:127.0.0.1]"] {
        assert!(destination(&format!("https://{host}/v1"), ProviderCategory::ApiKey, all).unwrap_err().is(BLOCKED));
    }
    assert!(destination("https://example.org/v1", ProviderCategory::LocalServer, all).is_err());
    assert!(destination("https://example.org/v1", ProviderCategory::Custom, NetworkAccess::default()).is_err());
    assert!(destination("http://example.org/v1", ProviderCategory::Custom, all).is_err());
    assert!(destination("http://10.0.0.0/v1", ProviderCategory::LocalServer, all).is_err());
    assert!(destination("https://10.0.0.0/v1", ProviderCategory::LocalServer, all).is_ok());
    for id in ["openai", "opencode", "nvidia"] {
        let result = ProviderConnection::new(
            id,
            &ProviderFields::new(),
            Some(Zeroizing::new(KEY.into())),
            all,
            rustls::RootCertStore::empty(),
        );
        assert!(matches!(result,Err(e) if e.is(TLS)));
    }
    assert!(
        ProviderConnection::new(
            "azure",
            &ProviderFields::from([("resource".into(), "test".into())]),
            Some(Zeroizing::new("bad\nvalue".into())),
            all,
            some_roots()
        )
        .is_err()
    );
}

#[tokio::test]
async fn dedicated_checks_precede_lists_and_use_sensitive_headers() {
    let server =
        Server::start(vec![answer(401, KEY), answer(200, r#"{"data":{"ok":true}}"#), answer(200, MODELS)]).await;
    let mut c = local(&server, "custom");
    c.check = Some(c.route("/key"));
    assert_eq!(verify_provider_connection(&c).await.unwrap(), RejectedInvalidKey);
    assert_eq!(server.asked().len(), 1);
    let Verified { discovered_models, .. } = verify_provider_connection(&c).await.unwrap() else { panic!() };
    assert_eq!(discovered_models[0].context_window, Some(8192));
    assert!(discovered_models[0].supports_reasoning);
    assert_eq!(
        server.asked().iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        ["/v1/key", "/v1/key", "/v1/models"]
    );
    for (id, header) in [("anthropic", "x-api-key"), ("azure", "api-key")] {
        c.id = id;
        let req = c.authorize(c.client.get(c.route("/models"))).unwrap().build().unwrap();
        assert!(req.headers()[header].is_sensitive());
        assert!(!req.headers().contains_key("authorization"));
    }
}

#[tokio::test]
async fn local_formats_fallback_and_selected_model_details() {
    let server = Server::start(vec![
        answer(200, r#"{"models":[{"name":"model:latest"}]}"#),
        answer(200, r#"{"model_info":{"model.context_length":2048},"capabilities":["thinking"]}"#),
        answer(200, r#"{"models":[{"key":"test-id","display_name":"Test 1","max_context_length":4096}]}"#),
        answer(404, ""),
        answer(200, MODELS),
        answer(401, ""),
        answer(404, ""),
    ])
    .await;
    let ollama = local(&server, "ollama");
    let lm = local(&server, "lmstudio");
    let model = discover_models(&ollama).await.unwrap().remove(0);
    let details = ollama.ollama_details(&model.id).await.unwrap();
    assert!(details.supports_reasoning);
    assert_eq!(details.context_window, Some(2048));
    assert_eq!(server.asked()[1].method, "POST");
    assert_eq!(server.asked()[1].body, r#"{"model":"model:latest"}"#);
    let native = discover_models(&lm).await.unwrap().remove(0);
    assert_eq!(native.display_name, "Test 1");
    assert_eq!(native.context_window, Some(4096));
    assert_eq!(discover_models(&lm).await.unwrap()[0].id, "org/model:1");
    assert_eq!(verify_provider_connection(&lm).await.unwrap(), RejectedInvalidKey);
    assert!(verify_provider_connection(&ollama).await.is_err());
    assert_eq!(
        server.asked().iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        ["/api/tags", "/api/show", "/api/v1/models", "/api/v1/models", "/v1/models", "/api/v1/models", "/api/tags"]
    );
}

#[tokio::test]
async fn model_ids_are_clean_unique_and_bounded() {
    let mut rows = vec![
        serde_json::json!({"id":"invisible\u{200b}"}),
        serde_json::json!({"id":"control\n"}),
        serde_json::json!({"id":"abc","display_name":"bad\u{202e}"}),
        serde_json::json!({"id":"abc"}),
    ];
    rows.extend((1..300).map(|i| serde_json::json!({"id":format!("model-{i}")})));
    let body = serde_json::json!({"data":rows}).to_string();
    let server = Server::start(vec![answer(200, body), answer(200, r#"{"data":[{"id":"\t"}]}"#)]).await;
    let mut c = local(&server, "custom");
    c.context = Some(12345);
    let models = discover_models(&c).await.unwrap();
    assert_eq!(models.len(), 256);
    assert_eq!(models[0].display_name, "abc");
    assert_eq!(models[1].id, "model-1");
    assert_eq!(models[1].context_window, Some(12345));
    assert!(discover_models(&c).await.unwrap_err().is(BAD));
}

#[tokio::test]
async fn cache_reuses_only_a_fresh_list_and_reports_refresh_failure() {
    let server = Server::start(vec![answer(200, MODELS), answer(503, ""), answer(403, ""), answer(503, "")]).await;
    let mut c = local(&server, "custom");
    let first = c.cached_models().await.unwrap();
    assert!(!first.stale);
    assert_eq!(c.cached_models().await.unwrap(), first);
    assert_eq!(server.asked().len(), 1);
    c.cache.entry.as_mut().unwrap().0 -= Duration::from_secs(300);
    let old = c.cached_models().await.unwrap();
    assert!(old.stale);
    assert_eq!(old.models, first.models);
    assert_eq!(old.refresh_error, Some("provider_unavailable"));
    assert!(c.cached_models().await.unwrap_err().is("provider_permission_or_quota"));
    assert!(c.cache.entry.is_none());
    let mut replacement = local(&server, "custom");
    assert!(replacement.cached_models().await.unwrap_err().is("provider_unavailable"));
}

#[test]
fn oauth_does_not_retarget_credentials_or_use_an_expired_sign_in() {
    let access = NetworkAccess { allow_external: true, allow_lan: false };
    let provider = crate::oauth::OAuthProvidersConfig::default().catalog().unwrap().remove(0);
    let tokens = OAuthTokens::for_test(provider.id(), KEY, None, Some(60), 1);
    let connect = |now, fields: &ProviderFields| {
        ProviderConnection::from_oauth(&provider, &tokens, fields, now, access, some_roots())
    };
    let c = connect(1, &ProviderFields::new()).unwrap();
    assert_eq!(c.base.as_str(), "https://openrouter.ai/api/v1");
    assert!(c.check.is_none());
    assert!(connect(60, &ProviderFields::new()).is_err());
    assert!(connect(1, &ProviderFields::from([("base_url".into(), "https://other.example.org".into())])).is_err());
}

#[test]
fn vercel_team_is_a_header_and_authorization_stays_sensitive() {
    let configured = crate::oauth::OAuthProvidersConfig::parse("[[providers]]\nid=\"vercel\"\nclient_id=\"mine\"")
        .unwrap()
        .catalog()
        .unwrap();
    let p = provider("vercel").unwrap().sign_in(&configured).unwrap();
    let tokens = OAuthTokens::for_test(p.id(), KEY, None, None, 1);
    let access = NetworkAccess { allow_external: true, allow_lan: false };
    let connect = |team: &str| {
        ProviderConnection::from_oauth(
            p,
            &tokens,
            &ProviderFields::from([("team".into(), team.into())]),
            1,
            access,
            some_roots(),
        )
    };
    assert!(connect("contains spaces").is_err());
    let c = connect("team_example").unwrap();
    let request = c.authorize(c.client.get(c.route("/models"))).unwrap().build().unwrap();
    assert_eq!(request.url().as_str(), "https://ai-gateway.vercel.sh/v1/models");
    assert_eq!(request.headers()["x-vercel-ai-gateway-team"], "team_example");
    assert!(request.headers()["authorization"].is_sensitive());
    assert!(!format!("{request:?}").contains(KEY));
}

#[tokio::test]
async fn a_connection_failure_is_an_error_even_with_an_empty_cache() {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fields = ProviderFields::from([("base_url".into(), format!("http://{}/v1", socket.local_addr().unwrap()))]);
    let mut c =
        ProviderConnection::new("custom", &fields, None, NetworkAccess::default(), rustls::RootCertStore::empty())
            .unwrap();
    drop(socket);
    assert!(c.cached_models().await.unwrap_err().is(HTTP));
    assert!(c.cache.entry.is_none());
}

/// Point a connection, credential unchanged, at the in-process peer.
fn retarget(c: &mut ProviderConnection, server: &Server) {
    c.base = Url::parse(&format!("{}{}", server.base, c.base.path())).unwrap();
    c.client = local(server, "custom").client;
}

#[tokio::test]
async fn an_oauth_session_is_checked_only_below_its_api_base() {
    let access = NetworkAccess { allow_external: true, allow_lan: false };
    let openrouter = crate::oauth::OAuthProvidersConfig::default().catalog().unwrap().remove(0);
    let tokens = OAuthTokens::for_test(openrouter.id(), KEY, None, None, 1);
    let mut c =
        ProviderConnection::from_oauth(&openrouter, &tokens, &ProviderFields::new(), 1, access, some_roots()).unwrap();
    assert_eq!((c.id, c.mode), ("openrouter", KeyVerifyMode::OAuthSession));
    assert!(c.check.is_none());
    let server = Server::start(vec![
        answer(401, KEY),
        answer(403, ""),
        answer(200, r#"{"data":{"label":"session"}}"#),
        answer(200, MODELS),
        answer(200, MODELS),
    ])
    .await;
    retarget(&mut c, &server);
    assert_eq!(verify_provider_connection(&c).await.unwrap(), RejectedInvalidKey);
    assert_eq!(verify_provider_connection(&c).await.unwrap(), RejectedPermissionOrQuota);
    assert!(matches!(verify_provider_connection(&c).await.unwrap(), Verified { .. }));
    assert_eq!(discover_models(&c).await.unwrap().len(), 1);
    let asked = server.asked();
    assert_eq!(
        asked.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        ["/api/v1/key", "/api/v1/key", "/api/v1/key", "/api/v1/models", "/api/v1/models"]
    );
    assert!(asked.iter().all(|r| r.header("authorization") == format!("Bearer {KEY}")));

    let configured = crate::oauth::OAuthProvidersConfig::parse(
        "[[providers]]\nid=\"huggingface\"\nclient_id=\"mine\"\n\
         device_authorization_url=\"https://huggingface.co/oauth/device\"\n\
         token_url=\"https://huggingface.co/oauth/token\"",
    )
    .unwrap()
    .catalog()
    .unwrap();
    let hf = provider("huggingface").unwrap().sign_in(&configured).unwrap();
    let tokens = OAuthTokens::for_test(hf.id(), KEY, None, None, 1);
    let mut c = ProviderConnection::from_oauth(hf, &tokens, &ProviderFields::new(), 1, access, some_roots()).unwrap();
    assert_eq!((c.id, c.base.as_str()), ("huggingface", "https://router.huggingface.co/v1"));
    assert!(c.check.is_none());
    let server = Server::start(vec![answer(200, MODELS)]).await;
    retarget(&mut c, &server);
    assert_eq!(verify_provider_connection(&c).await.unwrap(), UnverifiableUntilFirstCall);
    assert!(server.asked().is_empty());
    assert_eq!(discover_models(&c).await.unwrap().len(), 1);
    assert_eq!(server.asked()[0].path, "/v1/models");
}

#[tokio::test]
async fn an_ended_sign_in_on_another_site_asks_to_sign_in_again() {
    // Wave 26B round 2: an expired session whose check lies on another site (Hugging Face)
    // gives the same error as every other route, not "only a model call can confirm".
    let access = NetworkAccess { allow_external: true, allow_lan: false };
    let configured = crate::oauth::OAuthProvidersConfig::parse(
        "[[providers]]\nid=\"huggingface\"\nclient_id=\"mine\"\n\
         device_authorization_url=\"https://huggingface.co/oauth/device\"\n\
         token_url=\"https://huggingface.co/oauth/token\"",
    )
    .unwrap()
    .catalog()
    .unwrap();
    let hf = provider("huggingface").unwrap().sign_in(&configured).unwrap();
    let tokens = OAuthTokens::for_test(hf.id(), KEY, None, None, 1);
    let mut c = ProviderConnection::from_oauth(hf, &tokens, &ProviderFields::new(), 1, access, some_roots()).unwrap();
    let server = Server::start(vec![answer(200, MODELS)]).await;
    retarget(&mut c, &server);
    assert_eq!(session_check(&c), SessionCheck::OtherSite);
    c.expires = Some(Instant::now() - Duration::from_millis(1));
    assert!(verify_provider_connection(&c).await.unwrap_err().is("oauth_sign_in_again"));
    // A first-call-only key has no expiry and keeps its answer.
    let mut key = local(&server, "custom");
    key.mode = KeyVerifyMode::FirstCallOnly;
    assert_eq!(verify_provider_connection(&key).await.unwrap(), UnverifiableUntilFirstCall);
    assert!(server.asked().is_empty());
}

#[tokio::test]
async fn a_sign_in_that_ends_during_a_failed_refresh_leaves_no_stale_list() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = Server::start(vec![answer(200, MODELS)]).await;
    let mut c = local(&server, "custom");
    c.mode = KeyVerifyMode::OAuthSession;
    c.cached_models().await.unwrap();
    c.cache.entry.as_mut().unwrap().0 -= MODEL_LIST_TTL;
    // A peer that answers 503 only after the sign-in has ended.
    let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = slow.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = slow.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        let reply = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
        let _ = socket.write_all(reply).await;
    });
    c.base = Url::parse(&format!("http://{address}/v1")).unwrap();
    c.expires = Some(Instant::now() + Duration::from_millis(200));
    assert!(c.cached_models().await.unwrap_err().is("oauth_sign_in_again"));
    assert!(c.cache.entry.is_none());
}

#[tokio::test]
async fn ollama_details_refuse_an_error_reply() {
    let server = Server::start(vec![answer(200, r#"{"error":"missing"}"#)]).await;
    let ollama = local(&server, "ollama");
    assert!(ollama.ollama_details("model:latest").await.unwrap_err().is(BAD));
    assert_eq!(server.asked()[0].path, "/api/show");
}

#[tokio::test]
async fn lm_studio_without_either_list_is_an_error() {
    let server = Server::start(vec![answer(404, ""), answer(404, ""), answer(404, ""), answer(404, "")]).await;
    let lm = local(&server, "lmstudio");
    assert!(verify_provider_connection(&lm).await.unwrap_err().is(HTTP));
    assert!(discover_models(&lm).await.unwrap_err().is(HTTP));
    assert_eq!(
        server.asked().iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        ["/api/v1/models", "/v1/models", "/api/v1/models", "/v1/models"]
    );
}

#[test]
fn a_blank_team_name_falls_back_to_its_id() {
    let server_less = crate::oauth::OAuthProvidersConfig::parse("[[providers]]\nid=\"vercel\"\nclient_id=\"mine\"")
        .unwrap()
        .catalog()
        .unwrap();
    let p = provider("vercel").unwrap().sign_in(&server_less).unwrap();
    let tokens = OAuthTokens::for_test(p.id(), KEY, None, None, 1);
    let access = NetworkAccess { allow_external: true, allow_lan: false };
    let c = ProviderConnection::from_oauth(p, &tokens, &ProviderFields::new(), 1, access, some_roots()).unwrap();
    let body = br#"{"teams":[{"id":"team_a","name":"   "},{"id":"team_b","name":""},{"id":"team_c","name":"Team C"},{"id":"team_d"}]}"#;
    let teams = c.teams(&strict::parse(body, &strict::Limits::with_max_bytes(4096)).unwrap()).unwrap();
    assert_eq!(teams.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["team_a", "team_b", "Team C", "team_d"]);
}

#[tokio::test]
async fn a_short_local_key_blocks_only_itself() {
    let server = Server::start(vec![
        answer(200, r#"{"models":[{"name":"llama3:latest"},{"name":"test-model"}]}"#),
        answer(200, r#"{"models":[{"name":"test"}]}"#),
        answer(200, format!(r#"{{"data":[{{"id":"org/{KEY}-x"}}]}}"#)),
    ])
    .await;
    let fields = ProviderFields::from([("base_url".into(), format!("{}/v1", server.base))]);
    let dummy = Some(Zeroizing::new("test".to_owned()));
    let ollama = ProviderConnection::new("ollama", &fields, dummy, NetworkAccess::default(), some_roots()).unwrap();
    assert_eq!(discover_models(&ollama).await.unwrap().len(), 2);
    assert!(discover_models(&ollama).await.unwrap_err().is(BAD));
    assert!(ollama.check_label("llama3:latest", "Llama 3 test", BAD).is_ok());
    assert!(ollama.check_label("test", "x", BAD).is_err());
    assert!(ollama.check_label("x", "test", BAD).is_err());
    let long = local(&server, "custom");
    assert!(discover_models(&long).await.unwrap_err().is(BAD));
    assert!(long.check_label(&format!("org/{KEY}-x"), "x", BAD).is_err());
    assert!(long.check_label("x", &format!("{KEY} copy"), BAD).is_err());
}
