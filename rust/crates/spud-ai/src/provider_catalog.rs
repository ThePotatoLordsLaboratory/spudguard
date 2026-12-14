//! Read-only picker metadata. A caller passes an id and the fields, never a rebuilt
//! spec or a replacement cloud URL. Account readiness is separate from key support.
use crate::error::{AiError, AiResult, ensure, reject};
use crate::oauth::{EXECUTION_AUTHORITY, GITHUB_DEVICE, OAuthFlow, OAuthProvider, OPENROUTER_PKCE};
use crate::outbound;
use serde::Serialize;
use std::collections::BTreeMap;

#[cfg(test)]
#[path = "provider_catalog_tests.rs"]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderCategory {
    AccountSignIn,
    ApiKey,
    EnterpriseCloud,
    LocalServer,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    DeviceCode,
    Pkce,
    PkcePasteCode,
    ApiKey,
    LocalUrl,
    ServiceAccount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyVerifyMode {
    ModelsEndpoint,
    ModelsEndpointReject400,
    OllamaTags,
    LmStudioModels,
    FirstCallOnly,
    OAuthSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProviderField {
    pub name: &'static str,
    pub label: &'static str,
    pub options: &'static [&'static str],
    /// Full-match ASCII regular expression. A base URL also passes structural validation.
    pub pattern: Option<&'static str>,
    pub required: bool,
}

const fn field(name: &'static str, label: &'static str, pattern: &'static str, required: bool) -> ProviderField {
    ProviderField { name, label, pattern: Some(pattern), options: &[], required }
}
const fn choice(name: &'static str, label: &'static str, options: &'static [&'static str]) -> ProviderField {
    ProviderField { name, label, pattern: None, options, required: true }
}

#[derive(Debug, Serialize)]
pub struct ProviderSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub category: ProviderCategory,
    pub auth_methods: &'static [AuthMethod],
    pub fields: &'static [ProviderField],
    /// Empty for operator-defined addresses. Braces denote required fields.
    pub default_base_url: &'static str,
    /// Only an override. Otherwise use the model list for the selected mode.
    pub verify_url: Option<&'static str>,
    pub verify_mode: KeyVerifyMode,
    /// Conservative for Custom. The connection also reports the actual destination class.
    pub leaves_local_network: bool,
    pub key_help_hint: &'static str,
    pub supports_reasoning_effort: bool,
    pub execution_authority: &'static str,
    /// The existing token-store name, independent of the picker's id.
    pub oauth_id: Option<&'static str>,
}

pub type ProviderFields = BTreeMap<String, String>;
const BAD_FIELD: &str = "invalid_provider_field";
const BASE: &str = "base_url";
const CONTEXT: &str = "context_window_override";
const LOCAL_FIELDS: &[ProviderField] = &[
    field(BASE, "Server base URL", r"https?://[!-~]{1,504}", false),
    field(CONTEXT, "Context window in tokens", "[1-9][0-9]{0,8}", false),
];
const CUSTOM_FIELDS: &[ProviderField] = &[
    field(BASE, "Server base URL", r"https?://[!-~]{1,504}", true),
    field(CONTEXT, "Context window in tokens", "[1-9][0-9]{0,8}", false),
];

impl ProviderSpec {
    fn check_fields(&self, values: &ProviderFields) -> AiResult<()> {
        ensure(values.len() <= self.fields.len(), BAD_FIELD)?;
        for key in values.keys() {
            ensure(self.fields.iter().any(|f| f.name == key), BAD_FIELD)?;
        }
        for f in self.fields {
            let Some(value) = values.get(f.name) else {
                ensure(!f.required, "missing_provider_field")?;
                continue;
            };
            ensure(!value.is_empty() && value.len() <= outbound::MAX_URL, BAD_FIELD)?;
            if let Some(pattern) = f.pattern {
                let re = regex::Regex::new(&format!(r"\A(?:{pattern})\z")).map_err(|_| AiError::rejected(BAD_FIELD))?;
                ensure(re.is_match(value), BAD_FIELD)?;
            } else {
                ensure(f.options.contains(&value.as_str()), BAD_FIELD)?;
            }
        }
        Ok(())
    }

    pub fn resolve_base_url(&self, fields: &BTreeMap<String, String>) -> AiResult<String> {
        self.check_fields(fields)?;
        let url = if let Some(base) = fields.get(BASE) { base.clone() } else { expand(self.default_base_url, fields) };
        if url.is_empty() {
            return reject("oauth_api_base_missing");
        }
        validate_base(&url)?;
        Ok(url.trim_end_matches('/').to_owned())
    }

    /// Call only with the fields already checked by resolve_base_url.
    pub(crate) fn verification_url(&self, fields: &ProviderFields) -> Option<String> {
        self.verify_url.map(|url| expand(url, fields))
    }

    /// A disabled account button still allows a separately listed API key method.
    pub fn sign_in<'a>(&self, configured: &'a [OAuthProvider]) -> Option<&'a OAuthProvider> {
        let id = self.oauth_id?;
        configured.iter().find(|p| {
            p.id() == id
                && p.is_ready()
                && p.api_base().is_some()
                && match p.flow() {
                    OAuthFlow::Pkce => self.auth_methods.contains(&AuthMethod::Pkce),
                    OAuthFlow::Device => self.auth_methods.contains(&AuthMethod::DeviceCode),
                }
        })
    }
}

fn expand(template: &str, fields: &ProviderFields) -> String {
    fields.iter().fold(template.to_owned(), |text, (name, value)| text.replace(&format!("{{{name}}}"), value))
}

fn validate_base(text: &str) -> AiResult<()> {
    ensure(!text.contains(['@', '%', '?', '#', '\\', '{', '}']), BAD_FIELD)?;
    let url = outbound::plain_url(text).ok_or(AiError::rejected(BAD_FIELD))?;
    ensure(matches!(url.scheme(), "http" | "https") && url.port() != Some(0), BAD_FIELD)?;
    if let Some(host) = url.domain() {
        ensure(host.len() <= 253 && host.split('.').all(|label| (1..=63).contains(&label.len())), BAD_FIELD)?;
    }
    let (_, rest) = text.split_once("://").ok_or(AiError::rejected(BAD_FIELD))?;
    ensure(
        !rest.starts_with('/') && !rest.contains("//") && !rest.split('/').any(|s| matches!(s, "." | "..")),
        BAD_FIELD,
    )?;
    ensure(url.path().bytes().all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b)), BAD_FIELD)
}

/// The view of an OAuth option. Custom entries are addressed by their token-store id,
/// separately from API-key presets, so a custom name never changes a preset destination.
#[derive(Debug, Serialize)]
pub struct SignInChoice<'a> {
    pub id: &'a str,
    pub display_name: &'a str,
    pub oauth_id: &'a str,
    pub ready: bool,
    pub methods: &'static [AuthMethod],
    pub setup: &'static str,
    pub execution_authority: &'static str,
}

pub fn sign_in_choices(configured: &[OAuthProvider]) -> Vec<SignInChoice<'_>> {
    let mut choices = Vec::new();
    for spec in PROVIDERS {
        if let Some(oauth_id) = spec.oauth_id {
            choices.push(SignInChoice {
                id: spec.id,
                display_name: spec.display_name,
                oauth_id,
                ready: spec.sign_in(configured).is_some(),
                methods: spec.auth_methods,
                setup: spec.key_help_hint,
                execution_authority: EXECUTION_AUTHORITY,
            });
        }
    }
    for p in configured {
        if !PROVIDERS.iter().any(|s| s.oauth_id == Some(p.id())) {
            choices.push(SignInChoice {
                id: p.id(),
                display_name: p.label(),
                oauth_id: p.id(),
                ready: p.is_ready() && p.api_base().is_some(),
                methods: match p.flow() {
                    OAuthFlow::Device => &[DeviceCode],
                    OAuthFlow::Pkce => &[Pkce, PkcePasteCode],
                },
                setup: "Set the client ID, sign-in endpoints and model API base in oauth-providers.toml.",
                execution_authority: EXECUTION_AUTHORITY,
            });
        }
    }
    choices
}

pub fn provider(id: &str) -> AiResult<&'static ProviderSpec> {
    PROVIDERS.iter().find(|p| p.id == id).ok_or(AiError::rejected("unknown_provider"))
}

pub fn provider_catalog() -> &'static [ProviderSpec] {
    PROVIDERS
}

use AuthMethod::{ApiKey, DeviceCode, LocalUrl, Pkce, PkcePasteCode, ServiceAccount};
use KeyVerifyMode::{FirstCallOnly, LmStudioModels, ModelsEndpoint, ModelsEndpointReject400, OAuthSession, OllamaTags};
use ProviderCategory::{AccountSignIn, EnterpriseCloud, LocalServer};

const fn cloud(
    id: &'static str,
    display_name: &'static str,
    default_base_url: &'static str,
    key_help_hint: &'static str,
) -> ProviderSpec {
    ProviderSpec {
        id,
        display_name,
        default_base_url,
        key_help_hint,
        category: ProviderCategory::ApiKey,
        auth_methods: &[ApiKey],
        fields: &[],
        verify_url: None,
        verify_mode: ModelsEndpoint,
        leaves_local_network: true,
        supports_reasoning_effort: false,
        execution_authority: EXECUTION_AUTHORITY,
        oauth_id: None,
    }
}
const fn local(id: &'static str, name: &'static str, url: &'static str, mode: KeyVerifyMode) -> ProviderSpec {
    ProviderSpec {
        category: LocalServer,
        auth_methods: &[LocalUrl, ApiKey],
        fields: LOCAL_FIELDS,
        leaves_local_network: false,
        verify_mode: mode,
        supports_reasoning_effort: matches!(mode, OllamaTags | LmStudioModels),
        ..cloud(
            id,
            name,
            url,
            "Use the server address as seen by the manager. Supply a key only if the server requires one.",
        )
    }
}
const ACCOUNT_HELP: &str = "Save your registered public client ID below (or in oauth-providers.toml) with provider-approved PKCE or device-code endpoints.";
const DEVICE_HELP: &str = "Sign in with your public OAuth client ID (official provider endpoints are built in) or use an API key.";

pub static PROVIDERS: &[ProviderSpec] = &[
    ProviderSpec {
        category: AccountSignIn,
        oauth_id: Some(OPENROUTER_PKCE),
        auth_methods: &[Pkce, PkcePasteCode, ApiKey],
        verify_url: Some("https://openrouter.ai/api/v1/key"),
        supports_reasoning_effort: true,
        ..cloud(
            "openrouter",
            "OpenRouter",
            "https://openrouter.ai/api/v1",
            "Sign in with the browser, paste the returned callback URL on another device, or enter an OpenRouter key.",
        )
    },
    ProviderSpec {
        category: AccountSignIn,
        oauth_id: Some(GITHUB_DEVICE),
        auth_methods: &[DeviceCode],
        verify_mode: OAuthSession,
        ..cloud(
            "github",
            "GitHub Models",
            "https://models.github.ai/inference",
            "Set your GitHub device app client ID under github_device in oauth-providers.toml. Grant model read access.",
        )
    },
    ProviderSpec {
        category: AccountSignIn,
        oauth_id: Some("vercel"),
        auth_methods: &[DeviceCode, Pkce, PkcePasteCode, ApiKey],
        supports_reasoning_effort: true,
        fields: &[field("team", "Team ID", "[A-Za-z0-9_-]{1,64}", false)],
        ..cloud(
            "vercel",
            "Vercel AI Gateway",
            "https://ai-gateway.vercel.sh/v1",
            "Save your Vercel OAuth client ID below (device code or browser PKCE, endpoints built in) or use a Gateway key. Select a team if needed.",
        )
    },
    ProviderSpec {
        category: AccountSignIn,
        oauth_id: Some("huggingface"),
        auth_methods: &[Pkce, PkcePasteCode, DeviceCode, ApiKey],
        verify_url: Some("https://huggingface.co/api/whoami-v2"),
        ..cloud("huggingface", "Hugging Face", "https://router.huggingface.co/v1", DEVICE_HELP)
    },
    ProviderSpec {
        category: AccountSignIn,
        oauth_id: Some("orcarouter"),
        auth_methods: &[Pkce, PkcePasteCode, DeviceCode, ApiKey],
        ..cloud("orcarouter", "OrcaRouter", "https://api.orcarouter.ai/v1", DEVICE_HELP)
    },
    ProviderSpec {
        category: AccountSignIn,
        oauth_id: Some("chatgpt"),
        auth_methods: &[Pkce, PkcePasteCode, DeviceCode],
        verify_mode: OAuthSession,
        supports_reasoning_effort: true,
        ..cloud(
            "chatgpt",
            "ChatGPT / OpenAI Account",
            "https://api.openai.com/v1",
            "Sign in with ChatGPT (OpenAI OAuth PKCE endpoints and plan-usage scopes are built in). Save your OpenAI OAuth app client ID below to connect your ChatGPT Plus or Pro subscription.",
        )
    },
    ProviderSpec {
        category: AccountSignIn,
        oauth_id: Some("grok"),
        auth_methods: &[Pkce, PkcePasteCode, DeviceCode],
        verify_mode: OAuthSession,
        supports_reasoning_effort: true,
        ..cloud("grok", "Grok / xAI Account", "https://api.x.ai/v1", ACCOUNT_HELP)
    },
    ProviderSpec {
        supports_reasoning_effort: true,
        ..cloud(
            "openai",
            "OpenAI",
            "https://api.openai.com/v1",
            "Use an OpenAI project API key, or open ChatGPT / OpenAI Account above to sign in with your ChatGPT subscription.",
        )
    },
    cloud(
        "anthropic",
        "Anthropic",
        "https://api.anthropic.com/v1",
        "Use a Claude API key from the Claude Console (Anthropic restricts consumer Claude Pro/Max OAuth to its own apps; official Platform OAuth can be added under Custom OAuth / OIDC).",
    ),
    ProviderSpec {
        oauth_id: Some("gemini"),
        auth_methods: &[Pkce, PkcePasteCode, DeviceCode, ApiKey],
        verify_mode: ModelsEndpointReject400,
        ..cloud(
            "gemini",
            "Google Gemini",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "Sign in with your Google OAuth client ID (official PKCE and device-code endpoints built in) or use a Gemini API key from AI Studio.",
        )
    },
    ProviderSpec {
        verify_mode: ModelsEndpointReject400,
        supports_reasoning_effort: true,
        ..cloud("xai", "xAI", "https://api.x.ai/v1", "Use a key from your xAI API account.")
    },
    cloud("deepseek", "DeepSeek", "https://api.deepseek.com", "Use a DeepSeek platform API key."),
    ProviderSpec {
        supports_reasoning_effort: true,
        ..cloud(
            "gateway",
            "AI Gateway",
            "https://ai-gateway.vercel.sh/v1",
            "Use a Vercel AI Gateway key for the desired team.",
        )
    },
    cloud("mistral", "Mistral", "https://api.mistral.ai/v1", "Use a key from your Mistral workspace."),
    cloud("groq", "Groq", "https://api.groq.com/openai/v1", "Use a GroqCloud API key."),
    cloud("together", "Together AI", "https://api.together.ai/v1", "Use a Together AI project key."),
    cloud("fireworks", "Fireworks AI", "https://api.fireworks.ai/inference/v1", "Use a Fireworks inference key."),
    cloud("deepinfra", "DeepInfra", "https://api.deepinfra.com/v1/openai", "Use a DeepInfra API token."),
    cloud("baseten", "Baseten", "https://inference.baseten.co/v1", "Use a Baseten inference key."),
    cloud("cerebras", "Cerebras", "https://api.cerebras.ai/v1", "Use a Cerebras Cloud API key."),
    ProviderSpec {
        verify_mode: FirstCallOnly,
        ..cloud(
            "nvidia",
            "NVIDIA NIM",
            "https://integrate.api.nvidia.com/v1",
            "The public model list cannot confirm your key. The first model call checks it.",
        )
    },
    cloud("nous", "Nous Portal", "https://inference-api.nousresearch.com/v1", "Use a Nous Portal inference key."),
    ProviderSpec {
        verify_url: Some("https://opencode.ai/inference/v1/models"),
        ..cloud("opencode", "OpenCode Zen", "https://opencode.ai/inference/openai/v1", "Use your OpenCode Zen key.")
    },
    ProviderSpec {
        verify_url: Some("https://opencode.ai/inference/go/v1/models"),
        ..cloud("opencode-go", "OpenCode Go", "https://opencode.ai/inference/go/openai/v1", "Use your OpenCode Go key.")
    },
    cloud("zai", "Z.ai", "https://api.z.ai/api/paas/v4", "Use a Z.ai platform API key."),
    cloud("minimax", "MiniMax", "https://api.minimax.io/v1", "Use a MiniMax inference key."),
    ProviderSpec {
        category: EnterpriseCloud,
        fields: &[choice("endpoint", "Region endpoint", &["dashscope-intl.aliyuncs.com", "dashscope.aliyuncs.com"])],
        ..cloud(
            "qwen",
            "Qwen",
            "https://{endpoint}/compatible-mode/v1",
            "Select the region where the DashScope key was issued.",
        )
    },
    ProviderSpec {
        category: EnterpriseCloud,
        fields: &[choice("host", "Region endpoint", &["api.moonshot.ai", "api.moonshot.cn"])],
        ..cloud("kimi", "Kimi", "https://{host}/v1", "Select the Moonshot endpoint for this account.")
    },
    ProviderSpec {
        category: EnterpriseCloud,
        fields: &[field("region", "AWS region", "[a-z]{2}-[a-z]+-[0-9]{1,2}", true)],
        verify_url: Some("https://bedrock-mantle.{region}.api.aws/v1/models"),
        ..cloud(
            "bedrock",
            "AWS Bedrock",
            "https://bedrock-runtime.{region}.amazonaws.com/openai/v1",
            "Use a Bedrock API key for this region.",
        )
    },
    ProviderSpec {
        category: EnterpriseCloud,
        fields: &[field("resource", "Resource name", "[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", true)],
        ..cloud(
            "azure",
            "Azure OpenAI",
            "https://{resource}.openai.azure.com/openai/v1",
            "Enter the resource name and its key. Use the deployment name as the model ID.",
        )
    },
    ProviderSpec {
        category: EnterpriseCloud,
        fields: &[field("account", "Account ID", "[0-9A-Fa-f]{32}", true)],
        verify_url: Some("https://api.cloudflare.com/client/v4/accounts/{account}/ai/models/search?per_page=1"),
        ..cloud(
            "cloudflare",
            "Cloudflare Workers AI",
            "https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1",
            "Use a token with Workers AI access to this account.",
        )
    },
    ProviderSpec {
        category: EnterpriseCloud,
        auth_methods: &[ApiKey, ServiceAccount],
        fields: &[
            field("project", "Project ID", "[a-z][a-z0-9-]{4,28}[a-z0-9]", true),
            field("location", "Location", "global|[a-z]+(?:-[a-z]+)+[0-9]{1,2}", true),
        ],
        ..cloud(
            "vertex",
            "Vertex AI",
            "https://aiplatform.googleapis.com/v1/projects/{project}/locations/{location}/endpoints/openapi",
            "Supply a short-lived bearer token from your service account. Refresh it outside the console. Do not paste private key JSON.",
        )
    },
    local("ollama", "Ollama", "http://127.0.0.1:11434/v1", OllamaTags),
    local("lmstudio", "LM Studio", "http://127.0.0.1:1234/v1", LmStudioModels),
    local("llamacpp", "llama.cpp", "http://127.0.0.1:9931/v1", ModelsEndpoint),
    local("vllm", "vLLM", "http://127.0.0.1:8000/v1", ModelsEndpoint),
    local("litellm", "LiteLLM", "http://127.0.0.1:4000/v1", ModelsEndpoint),
    ProviderSpec {
        category: ProviderCategory::Custom,
        auth_methods: &[LocalUrl, ApiKey],
        fields: CUSTOM_FIELDS,
        ..cloud(
            "custom",
            "Custom",
            "",
            "Enter an OpenAI-compatible API base URL. A key is optional. External servers require HTTPS and permission.",
        )
    },
];
