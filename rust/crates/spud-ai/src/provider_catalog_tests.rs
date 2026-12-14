use super::*;
use crate::oauth::OAuthProvidersConfig;
use std::collections::BTreeSet;

fn values(pairs: &[(&str, &str)]) -> ProviderFields {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn picker_preserves_every_id_and_separates_account_readiness_from_keys() {
    let ids = "openrouter github vercel huggingface orcarouter chatgpt grok openai anthropic gemini xai deepseek gateway mistral groq together fireworks deepinfra baseten cerebras nvidia nous opencode opencode-go zai minimax qwen kimi bedrock azure cloudflare vertex ollama lmstudio llamacpp vllm litellm custom";
    assert_eq!(ids.split_whitespace().collect::<BTreeSet<_>>(), PROVIDERS.iter().map(|s| s.id).collect());
    assert_eq!(PROVIDERS.len(), 38);
    let all = OAuthProvidersConfig::default().catalog().unwrap();
    let choices = sign_in_choices(&all);
    assert_eq!(choices.len(), 8);
    let without_id = OAuthProvidersConfig::parse("[[providers]]\nid = \"vercel\"").unwrap().catalog().unwrap();
    assert!(provider("vercel").unwrap().sign_in(&without_id).is_none());
    assert_eq!(choices.iter().filter(|p| p.ready).map(|p| p.id).collect::<Vec<_>>(), ["openrouter"]);
    for s in PROVIDERS {
        assert_eq!(s.execution_authority, "none");
        assert!(!s.key_help_hint.is_empty() && !s.auth_methods.is_empty());
        if !s.fields.iter().any(|f| f.required) && !s.default_base_url.is_empty() {
            assert_eq!(s.resolve_base_url(&ProviderFields::new()).unwrap(), s.default_base_url);
        }
        assert!(s.resolve_base_url(&values(&[("unexpected", "ignored")])).is_err());
    }
    let configured = OAuthProvidersConfig::parse(
        r#"
[[providers]]
id="github_device"
client_id="mine"
[[providers]]
id="vercel"
client_id="mine"
[[providers]]
id="chatgpt"
client_id="mine"
[[providers]]
id="gemini"
client_id="mine"
[[providers]]
id="private_app"
flow="pkce"
client_id="mine"
authorize_url="https://login.example.org/start"
token_url="https://login.example.org/token"
api_base="https://model.example.org/v1"
"#,
    )
    .unwrap()
    .catalog()
    .unwrap();
    let choices = sign_in_choices(&configured);
    assert_eq!(choices.iter().filter(|p| p.ready).count(), 6);
    assert_eq!(provider("chatgpt").unwrap().sign_in(&configured).unwrap().flow(), OAuthFlow::Pkce);
    assert_eq!(provider("gemini").unwrap().sign_in(&configured).unwrap().flow(), OAuthFlow::Pkce);
    assert!(provider("vercel").unwrap().auth_methods.contains(&ApiKey));
    assert!(provider("vercel").unwrap().sign_in(&configured).is_some());
    assert!(provider("vercel").unwrap().resolve_base_url(&values(&[("team", "my team")])).is_err());
    assert_eq!(provider("opencode-go").unwrap().verify_url, Some("https://opencode.ai/inference/go/v1/models"));
}

#[test]
fn templates_accept_only_the_exact_fields() {
    for (id, name, value, url) in [
        ("qwen", "endpoint", "dashscope-intl.aliyuncs.com", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"),
        ("kimi", "host", "api.moonshot.cn", "https://api.moonshot.cn/v1"),
        ("bedrock", "region", "us-east-2", "https://bedrock-runtime.us-east-2.amazonaws.com/openai/v1"),
        ("azure", "resource", "res-1", "https://res-1.openai.azure.com/openai/v1"),
        (
            "cloudflare",
            "account",
            "0123456789abcdef0123456789abcdef",
            "https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/v1",
        ),
        (
            "vertex",
            "project",
            "sample-id",
            "https://aiplatform.googleapis.com/v1/projects/sample-id/locations/us-east1/endpoints/openapi",
        ),
        (
            "vertex",
            "location",
            "us-east1",
            "https://aiplatform.googleapis.com/v1/projects/sample-id/locations/us-east1/endpoints/openapi",
        ),
    ] {
        let spec = provider(id).unwrap();
        let mut input = if id == "vertex" {
            values(&[("project", "sample-id"), ("location", "us-east1")])
        } else {
            ProviderFields::new()
        };
        input.insert(name.into(), value.into());
        assert_eq!(spec.resolve_base_url(&input).unwrap(), url);
        input.remove(name);
        assert!(spec.resolve_base_url(&input).is_err());
        for bad in ["../", "%2e", "/", "?a", "#", "@", "https://", " ", "\n", "\\", ".invalid"] {
            input.insert(name.into(), format!("{value}{bad}"));
            assert!(spec.resolve_base_url(&input).is_err(), "{id} {name} {bad}");
        }
    }
}

#[test]
fn server_paths_and_context_windows_are_bounded() {
    let s = provider("custom").unwrap();
    for bad in [
        "http://127.0.0.1/../v1",
        "http://127.0.0.1/%2e",
        "https://a.example.org/@",
        "https://a.example.org/?q",
        "https://a.example.org/#q",
        "https://a.example.org/ x",
    ] {
        assert!(s.resolve_base_url(&values(&[(BASE, bad)])).is_err());
    }
    let s = provider("ollama").unwrap();
    for bad in ["0", "-1", "1234567890", "1.1"] {
        assert!(s.resolve_base_url(&values(&[(CONTEXT, bad)])).is_err());
    }
}

#[test]
fn presets_with_official_oidc_work_from_client_id_while_grok_requires_endpoints() {
    let setup = |text: &str| OAuthProvidersConfig::parse(text).unwrap().catalog().unwrap();
    for (id, expected_flow, expected_base) in [
        ("chatgpt", OAuthFlow::Pkce, "https://api.openai.com/v1"),
        ("huggingface", OAuthFlow::Pkce, "https://router.huggingface.co/v1"),
        ("orcarouter", OAuthFlow::Pkce, "https://api.orcarouter.ai/v1"),
        ("gemini", OAuthFlow::Pkce, "https://generativelanguage.googleapis.com/v1beta/openai"),
        ("vercel", OAuthFlow::Device, "https://ai-gateway.vercel.sh/v1"),
    ] {
        let spec = provider(id).unwrap();
        let skeleton = format!("[[providers]]\nid = \"{id}\"\nclient_id = \"operator\"\n");
        let configured = setup(&skeleton);
        let login = spec.sign_in(&configured).unwrap();
        assert_eq!(login.flow(), expected_flow, "{id}");
        assert_eq!(login.api_base(), Some(expected_base), "{id}");
        let unregistered = format!("[[providers]]\nid = \"{id}\"\n");
        assert!(spec.sign_in(&setup(&unregistered)).is_none(), "{id}");
    }
    // Explicit device override still works on presets that allow device flow.
    for id in ["grok", "chatgpt", "huggingface", "orcarouter"] {
        let spec = provider(id).unwrap();
        let skeleton = format!("[[providers]]\nid = \"{id}\"\nclient_id = \"operator\"\n");
        if id == "grok" {
            assert!(spec.sign_in(&setup(&skeleton)).is_none());
        }
        let full = format!(
            r#"{skeleton}
device_authorization_url="https://sign.example.org/device"
token_url="https://sign.example.org/token"
allowed_verification_hosts=["verify.example.org"]
"#
        );
        let configured = setup(&full);
        let login = spec.sign_in(&configured).unwrap();
        assert_eq!(login.api_base(), Some(spec.default_base_url), "{id}");
        assert_eq!(login.flow(), OAuthFlow::Device, "{id}");
        let unregistered = full.replace("client_id = \"operator\"", "");
        assert!(spec.sign_in(&setup(&unregistered)).is_none(), "{id}");
    }
}

#[test]
fn azure_resource_fits_one_dns_label() {
    let azure = provider("azure").unwrap();
    for len in [3, 63] {
        assert!(azure.check_fields(&values(&[("resource", &"a".repeat(len))])).is_ok(), "{len}");
    }
    for len in [2, 64] {
        let error = azure.check_fields(&values(&[("resource", &"a".repeat(len))])).unwrap_err();
        assert!(error.is(BAD_FIELD), "{len}");
    }
}
