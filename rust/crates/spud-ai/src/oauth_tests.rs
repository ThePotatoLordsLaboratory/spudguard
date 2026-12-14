//! Extra browser, device and replacement cases. The HTTP peer is always loopback.
use super::*;
use crate::outbound::testing::{Server, answer, some_roots};
const CALLBACK: &str = "http://127.0.0.1:8342/finish";

#[tokio::test]
async fn paste_requires_this_callback_and_its_state_once() {
    let server = Server::start(vec![answer(200, r#"{"access_token":"ok","token_type":"Bearer"}"#)]).await;
    let mut p = OAuthProvider::for_test("example", &server.base, None);
    p.flow = OAuthFlow::Pkce;
    let client = OAuthClient::new(p, some_roots()).unwrap();
    let begin = || PkceSession::start_with_mode(client.provider(), CALLBACK, PkceMode::PasteCode, 1).unwrap();
    for input in [
        "only-code",
        "?code=one",
        "?code=one&state=no",
        "?code=a&state=no&code=b",
        "?code=a&state=no&error=x",
        "#code=one",
    ] {
        let result = client.finish_pkce_paste(begin(), &format!("{CALLBACK}{input}"), 2).await;
        assert!(result.is_err());
    }
    let session = begin();
    let wrong = format!("{CALLBACK}2?code=a&state={}", session.state.as_str());
    assert!(client.finish_pkce_paste(session, &wrong, 2).await.is_err());
    let s = begin();
    let pasted = format!("{CALLBACK}?state={}&code=abc", s.state.as_str());
    assert!(client.finish_pkce_paste(s, &pasted, 601).await.unwrap_err().is("oauth_session_expired"));
    let s = begin();
    let state = s.state.clone();
    assert!(client.finish_pkce(s, &state, "abc", 2).await.unwrap_err().is("oauth_wrong_mode"));
    assert!(server.asked().is_empty());
    let s = begin();
    let pasted = format!("{CALLBACK}?state={}&code=abc%2B123", s.state.as_str());
    client.finish_pkce_paste(s, &pasted, 2).await.unwrap();
    assert_eq!(server.asked().len(), 1);
    assert_eq!(server.asked()[0].form("code").as_deref(), Some("abc+123"));
}

#[tokio::test]
async fn device_pins_both_sites_and_cancel_stops_polling() {
    let text = r#"[[providers]]
id="company"
flow="device"
client_id="operator"
device_authorization_url="https://login.example.org/start"
token_url="https://login.example.org/token"
allowed_verification_hosts=["verify.example.org"]
"#;
    let mut p = OAuthProvidersConfig::parse(text).unwrap().catalog().unwrap().pop().unwrap();
    p.check_verification_uri("https://login.example.org/ok").unwrap();
    p.check_verification_uri("https://verify.example.org/ok").unwrap();
    for url in ["https://verify.example.org.other.example/a", "http://verify.example.org", "https://other.example.org"]
    {
        assert!(p.check_verification_uri(url).is_err());
    }
    assert!(
        OAuthProvidersConfig::parse(&text.replace("verify.example.org", "*.example.org")).unwrap().catalog().is_err()
    );
    let reply = |host: &str| {
        answer(
            200,
            format!(
                r#"{{"device_code":"abc","user_code":"123","verification_uri":"https://{host}/code","verification_uri_complete":"https://other.example.org/complete","expires_in":60}}"#
            ),
        )
    };
    let server = Server::start(vec![reply("other.example.org"), reply("verify.example.org")]).await;
    p.endpoints = OAuthUrlUse::TestServer;
    p.start_url = format!("{}/start", server.base);
    let client = OAuthClient::new(p, some_roots()).unwrap();
    assert!(client.start_device(1).await.unwrap_err().is("oauth_verification_host_mismatch"));
    let mut start = client.start_device(1).await.unwrap();
    assert!(start.verification_uri_complete().is_none());
    start.cancel();
    assert!(client.poll_device_token(&mut start, 10).await.unwrap_err().is("oauth_sign_in_over"));
    assert_eq!(server.asked().len(), 2);
}

#[test]
fn reconnect_preserves_old_tokens_until_commit_and_blocks_late_completion() {
    let dir = tempfile::tempdir().unwrap();
    let store = OAuthTokenStore::open(&dir.path().join("tokens")).unwrap();
    let p = built_in().remove(0);
    let old = OAuthTokens::for_test(p.id(), "old", None, Some(1), 0);
    let new = OAuthTokens::for_test(p.id(), "new", None, None, 2);
    store.save(&old).unwrap();
    let a = store.begin_sign_in(&p).unwrap();
    let b = store.begin_sign_in(&p).unwrap();
    assert!(!store.cancel(&a).unwrap());
    assert!(store.complete_sign_in(a, &new).is_err());
    assert!(store.cancel(&b).unwrap());
    assert!(store.complete_sign_in(b, &new).is_err());
    assert_eq!(store.load(p.id()).unwrap(), Some(old));
    let c = store.begin_sign_in(&p).unwrap();
    store.complete_sign_in(c.clone(), &new).unwrap();
    assert!(store.complete_sign_in(c, &new).is_err());
    assert_eq!(store.load(p.id()).unwrap(), Some(new.clone()));
    let d = store.begin_sign_in(&p).unwrap();
    store.disconnect(p.id()).unwrap();
    assert!(store.complete_sign_in(d, &new).is_err());
    assert!(store.load(p.id()).unwrap().is_none());
}

#[test]
fn reasoning_only_steps_down() {
    use ReasoningEffort::*;
    assert_eq!(High.clamp_to(&[Low, Medium, Default]), Medium);
    assert_eq!(Medium.clamp_to(&[High, Low]), Low);
    assert_eq!(Low.clamp_to(&[High]), Default);
    assert_eq!(Default.clamp_to(&[High]), Default);
}

#[tokio::test]
async fn paste_compares_the_callback_in_canonical_form() {
    const BARE: &str = "http://127.0.0.1:8342";
    let server = Server::start(vec![answer(200, r#"{"access_token":"ok","token_type":"Bearer"}"#)]).await;
    let mut p = OAuthProvider::for_test("example", &server.base, None);
    p.flow = OAuthFlow::Pkce;
    let client = OAuthClient::new(p, some_roots()).unwrap();
    let begin = || PkceSession::start_with_mode(client.provider(), BARE, PkceMode::PasteCode, 1).unwrap();
    for target in ["http://127.0.0.1:8342/other", "http://127.0.0.1:8343/", "http://127.0.0.1:8342/#x"] {
        let s = begin();
        let pasted = format!("{target}?state={}&code=abc", s.state.as_str());
        assert!(client.finish_pkce_paste(s, &pasted, 2).await.unwrap_err().is("invalid_oauth_callback"), "{target}");
    }
    assert!(server.asked().is_empty());
    let s = begin();
    let pasted = format!("{BARE}/?state={}&code=abc", s.state.as_str());
    client.finish_pkce_paste(s, &pasted, 2).await.unwrap();
    assert_eq!(server.asked().len(), 1);
    assert_eq!(server.asked()[0].form("redirect_uri").as_deref(), Some(BARE));
    assert_eq!(server.asked()[0].form("code").as_deref(), Some("abc"));
}

#[test]
fn device_verification_links_keep_the_default_port() {
    let text = r#"[[providers]]
id="company"
flow="device"
client_id="operator"
device_authorization_url="https://login.example.org/start"
token_url="https://login.example.org/token"
allowed_verification_hosts=["verify.example.org"]
"#;
    let p = OAuthProvidersConfig::parse(text).unwrap().catalog().unwrap().pop().unwrap();
    for url in ["https://verify.example.org:443/ok", "https://login.example.org:443/ok"] {
        p.check_verification_uri(url).unwrap();
    }
    for url in
        ["https://verify.example.org:8443/ok", "https://verify.example.org:0/ok", "https://login.example.org:8443/ok"]
    {
        assert!(p.check_verification_uri(url).is_err(), "{url}");
    }
    for url in ["https://id.example.org:0/a", "http://127.0.0.1:0/callback"] {
        assert!(validate_oauth_url(url, OAuthUrlUse::RedirectUri).unwrap_err().is("invalid_oauth_url"), "{url}");
    }
}

#[tokio::test]
async fn paste_accepts_standard_oidc_metadata_and_sends_resource_indicator() {
    let server = Server::start(vec![
        answer(200, r#"{"access_token":"ok-1","token_type":"Bearer","expires_in":60,"refresh_token":"ref-1"}"#),
        answer(200, r#"{"access_token":"ok-2","token_type":"Bearer","expires_in":3600,"refresh_token":"ref-2"}"#),
    ])
    .await;
    let mut p = OAuthProvider::for_test("chatgpt", &server.base, Some("https://api.openai.com/v1"));
    p.flow = OAuthFlow::Pkce;
    p.resource = Some("https://api.openai.com/v1".into());
    p.scopes = vec!["openid".into(), "chatgpt.tokens.use.direct".into()];
    let client = OAuthClient::new(p.clone(), some_roots()).unwrap();
    let s = PkceSession::start_with_mode(client.provider(), CALLBACK, PkceMode::PasteCode, 1).unwrap();
    assert!(s.authorize_url().contains("resource=https%3A%2F%2Fapi.openai.com%2Fv1"));
    // OpenAI and Google return standard OIDC metadata beside code and state.
    let pasted = format!(
        "{CALLBACK}?code=oaicode&state={}&client_id=oaiapp_demo&iss=https%3A%2F%2Fauth.openai.com&scope=openid%20profile",
        s.state.as_str()
    );
    let tokens = client.finish_pkce_paste(s, &pasted, 2).await.unwrap();
    assert_eq!(server.asked()[0].form("resource").as_deref(), Some("https://api.openai.com/v1"));
    // Unknown extra params and error params are still rejected.
    let bad_s = PkceSession::start_with_mode(client.provider(), CALLBACK, PkceMode::PasteCode, 1).unwrap();
    let bad = format!("{CALLBACK}?code=x&state={}&rogue=1", bad_s.state.as_str());
    assert!(client.finish_pkce_paste(bad_s, &bad, 2).await.unwrap_err().is("invalid_oauth_callback"));
    // Refresh also carries RFC 8707 resource.
    let dir = tempfile::tempdir().unwrap();
    let store = OAuthTokenStore::open(&dir.path().join("keys")).unwrap();
    store.save(&tokens).unwrap();
    let refreshed = client.refresh_token_if_needed(&store, 10).await.unwrap();
    assert!(matches!(refreshed, RefreshOutcome::Refreshed(_)));
    assert_eq!(server.asked()[1].form("resource").as_deref(), Some("https://api.openai.com/v1"));
}

#[test]
fn console_saved_apps_merge_validate_and_write_atomically() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let keys = dir.path().join("keys");
    let static_path = dir.path().join("oauth-providers.toml");
    std::fs::write(&static_path, "[[providers]]\nid = \"github_device\"\nclient_id = \"gh-static\"\n").unwrap();
    std::fs::set_permissions(&static_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Save ChatGPT / OpenAI OAuth app with just a public client_id -> uses official OpenAI PKCE defaults.
    let entry = OAuthProviderConfig {
        id: "chatgpt".into(),
        client_id: Some("oaiapp_example123".into()),
        redirect_uri: Some("http://127.0.0.1:3000/spudguard/callback".into()),
        ..Default::default()
    };
    let catalog = OAuthProvidersConfig::save_console_app(&keys, Some(&static_path), entry).unwrap();
    let chatgpt = catalog.iter().find(|p| p.id() == "chatgpt").unwrap();
    assert_eq!(chatgpt.flow(), OAuthFlow::Pkce);
    assert_eq!(chatgpt.start_url(), "https://auth.openai.com/api/accounts/authorize");
    assert_eq!(chatgpt.token_url(), "https://auth.openai.com/api/accounts/oauth/token");
    assert_eq!(chatgpt.api_base(), Some("https://api.openai.com/v1"));
    assert_eq!(chatgpt.resource(), Some("https://api.openai.com/v1"));
    assert_eq!(chatgpt.redirect_uri(), Some("http://127.0.0.1:3000/spudguard/callback"));
    assert!(chatgpt.scopes().iter().any(|s| s == "chatgpt.tokens.use.direct"));
    // Static github_device is still present and merged.
    assert!(catalog.iter().any(|p| p.id() == GITHUB_DEVICE && p.is_ready()));
    // Saved file is strictly 0600.
    let mode = std::fs::metadata(keys.join(CONSOLE_OAUTH_APPS_FILE)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // Rejects modifying openrouter_pkce or supplying a ca_file or private URL.
    assert_eq!(
        OAuthProvidersConfig::save_console_app(
            &keys,
            Some(&static_path),
            OAuthProviderConfig { id: OPENROUTER_PKCE.into(), client_id: Some("x".into()), ..Default::default() }
        )
        .unwrap_err()
        .code(),
        "oauth_built_in_provider_is_fixed"
    );
    assert_eq!(
        OAuthProvidersConfig::save_console_app(
            &keys,
            Some(&static_path),
            OAuthProviderConfig {
                id: "my_oidc".into(),
                flow: Some(OAuthFlow::Pkce),
                client_id: Some("cid".into()),
                authorize_url: Some("https://127.0.0.1/auth".into()),
                token_url: Some("https://id.example.org/token".into()),
                api_base: Some("https://api.example.org/v1".into()),
                ..Default::default()
            }
        )
        .unwrap_err()
        .code(),
        "invalid_oauth_url"
    );
    // Rejects overriding github_device's pinned api_base.
    assert_eq!(
        OAuthProvidersConfig::save_console_app(
            &keys,
            Some(&static_path),
            OAuthProviderConfig {
                id: GITHUB_DEVICE.into(),
                client_id: Some("gh-cid".into()),
                api_base: Some("https://attacker.example/v1".into()),
                ..Default::default()
            }
        )
        .unwrap_err()
        .code(),
        "oauth_built_in_provider_is_fixed"
    );
    // Rejects saving an incomplete preset (no endpoints for requested flow) rather than silently dropping it.
    assert_eq!(
        OAuthProvidersConfig::save_console_app(
            &keys,
            Some(&static_path),
            OAuthProviderConfig {
                id: "chatgpt".into(),
                flow: Some(OAuthFlow::Device),
                client_id: Some("oaiapp_device_only".into()),
                ..Default::default()
            }
        )
        .unwrap_err()
        .code(),
        "oauth_endpoints_required"
    );
    assert_eq!(
        OAuthProvidersConfig::save_console_app(
            &keys,
            Some(&static_path),
            OAuthProviderConfig {
                id: "grok".into(),
                flow: Some(OAuthFlow::Pkce),
                client_id: Some("grok_cid".into()),
                authorize_url: Some("https://169.254.169.254/auth".into()),
                ..Default::default()
            }
        )
        .unwrap_err()
        .code(),
        "invalid_oauth_provider"
    );
    // Rejects any pre-existing ca_file smuggled into console-saved oauth-apps.toml.
    let bad_dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let bad_keys = bad_dir.path().join("keys");
    std::fs::create_dir(&bad_keys).unwrap();
    std::fs::set_permissions(&bad_keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    let bad_file = bad_keys.join(CONSOLE_OAUTH_APPS_FILE);
    std::fs::write(
        &bad_file,
        "[[providers]]\nid = \"chatgpt\"\nclient_id = \"oaiapp_1\"\nca_file = \"/etc/ssl/custom.pem\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&bad_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        OAuthProvidersConfig::save_console_app(
            &bad_keys,
            None,
            OAuthProviderConfig { id: "gemini".into(), client_id: Some("g_cid".into()), ..Default::default() }
        )
        .unwrap_err()
        .code(),
        "invalid_ca_file"
    );
}
