//! Token-budgeted prompt building (SPUDGUARD-PLAN.md §4.6 AI-1).
//!
//! Budget = context − max completion tokens − reserve (128). Token counts come
//! from a pluggable [`Tokenizer`]; the default [`CharEstimate`] is a deliberately
//! conservative `ceil(chars / 3.2)` until an offline tokenizer built from the
//! deployed GGUF (or the gate's `/tokenize` kind) is qualified (I-9).
//!
//! The forced-command gate's character limits (12 messages, 12,000 characters
//! per message, 16,000 in total, 48,000 request bytes) are enforced here too, so
//! an oversized prompt is refused locally with `inference_context_overflow`
//! instead of surfacing later as an opaque gate or backend failure.
//!
//! Optional prompt items that do not fit are dropped **and reported**
//! ([`DroppedItem`]) so the caller can audit them; required items that do not
//! fit are an error, never a silent truncation.

use crate::error::{AiError, AiResult};
use crate::util::char_len;
use serde::{Deserialize, Serialize};
use spud_proto::Value;

/// Gate limit: messages per request (`inference_gate.validate`).
pub const GATE_MAX_MESSAGES: usize = 12;
/// Gate limit: characters per message.
pub const GATE_MAX_MESSAGE_CHARS: usize = 12_000;
/// Gate limit: characters across all messages.
pub const GATE_MAX_TOTAL_CHARS: usize = 16_000;
/// Gate limit: request bytes (`MAX_INPUT`; also the client-side `ssh_model` check).
pub const GATE_MAX_REQUEST_BYTES: usize = 48_000;
/// Default reserve between prompt + completion and the context size (AI-1).
pub const DEFAULT_RESERVE_TOKENS: u32 = 128;
/// Conservative per-message chat-template overhead in tokens.
pub const DEFAULT_MESSAGE_OVERHEAD_TOKENS: u32 = 8;

/// Chat role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// system
    System,
    /// user
    User,
    /// assistant
    Assistant,
}

impl Role {
    /// Wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
        }
    }
}

/// One chat message. Serializes as `{"content": ..., "role": ...}` (canonical order).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    /// Role.
    pub role: Role,
    /// Text content.
    pub content: String,
}

impl Message {
    /// New message.
    pub fn new(role: Role, content: impl Into<String>) -> Self {
        Message { role, content: content.into() }
    }
    /// System message.
    pub fn system(content: impl Into<String>) -> Self {
        Self::new(Role::System, content)
    }
    /// User message.
    pub fn user(content: impl Into<String>) -> Self {
        Self::new(Role::User, content)
    }
    /// Assistant message.
    pub fn assistant(content: impl Into<String>) -> Self {
        Self::new(Role::Assistant, content)
    }
    /// As a JSON value (`{"content","role"}`).
    pub fn to_value(&self) -> Value {
        crate::util::obj([("content", Value::from(self.content.as_str())), ("role", Value::from(self.role.as_str()))])
    }
}

/// Canonical JSON of a message list (Python `canonical(messages)`).
pub fn messages_value(messages: &[Message]) -> Value {
    Value::Array(messages.iter().map(Message::to_value).collect())
}

/// SHA-256 of the canonical message list: the `prompt_sha256` of a verdict.
pub fn prompt_sha256(messages: &[Message]) -> String {
    crate::util::digest(&messages_value(messages))
}

/// A token counter. Implementations must be deterministic: the same text must
/// always count the same (replay parity, ST1).
pub trait Tokenizer: Sync {
    /// Stable identifier recorded with budgets (for example `chars/3.2`).
    fn id(&self) -> &str;
    /// Token count for `text`.
    fn count(&self, text: &str) -> usize;
}

/// Conservative estimate: `ceil(code points / 3.2)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CharEstimate;

impl Tokenizer for CharEstimate {
    fn id(&self) -> &str {
        "chars/3.2"
    }
    fn count(&self, text: &str) -> usize {
        // ceil(chars * 10 / 32) in integer arithmetic.
        char_len(text).saturating_mul(10).div_ceil(32)
    }
}

/// Context arithmetic for one model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenBudget {
    /// Model context size (`--ctx-size`; 4096 for Foundation-Sec today).
    pub context_tokens: u32,
    /// Completion budget sent as `max_tokens`.
    pub max_completion_tokens: u32,
    /// Safety reserve (AI-1: 128).
    pub reserve_tokens: u32,
    /// Per-message chat-template overhead.
    pub message_overhead_tokens: u32,
}

impl TokenBudget {
    /// The deployed Foundation-Sec configuration: ctx 4096, `max_tokens` 640.
    pub const FOUNDATION_SEC_4K: TokenBudget = crate::profiles::LEGACY_BUDGET;

    /// Tokens available to the prompt: ctx − max_tokens − reserve (saturating at 0).
    pub fn prompt_tokens_available(&self) -> usize {
        let used = u64::from(self.max_completion_tokens) + u64::from(self.reserve_tokens);
        usize::try_from(u64::from(self.context_tokens).saturating_sub(used)).unwrap_or(0)
    }
}

impl Default for TokenBudget {
    fn default() -> Self {
        Self::FOUNDATION_SEC_4K
    }
}

/// Measured size of a prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PromptSize {
    /// Estimated prompt tokens (content + per-message overhead).
    pub tokens: usize,
    /// Total characters across messages.
    pub total_chars: usize,
    /// Largest single message in characters.
    pub max_message_chars: usize,
    /// Message count.
    pub messages: usize,
}

/// A tokenizer plus a budget: measures and checks prompts.
pub struct PromptGuard<'t> {
    tokenizer: &'t dyn Tokenizer,
    budget: TokenBudget,
    gate_limits: bool,
}

impl std::fmt::Debug for PromptGuard<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptGuard").field("tokenizer", &self.tokenizer.id()).field("budget", &self.budget).finish()
    }
}

/// The default conservative tokenizer instance.
pub static CHAR_ESTIMATE: CharEstimate = CharEstimate;
/// Default guard for the installed 4096-token model. Counts remain estimates until tokenizer qualification.
pub static DEFAULT_GUARD: PromptGuard<'static> =
    PromptGuard { tokenizer: &CHAR_ESTIMATE, budget: crate::profiles::LEGACY_BUDGET, gate_limits: true };

/// Compatibility name for existing callers.
pub use DEFAULT_GUARD as FOUNDATION_GUARD;

impl<'t> PromptGuard<'t> {
    /// New guard.
    pub fn new(tokenizer: &'t dyn Tokenizer, budget: TokenBudget) -> Self {
        PromptGuard { tokenizer, budget, gate_limits: true }
    }

    /// HTTP requests retain a byte cap, while context determines character capacity.
    pub fn http(tokenizer: &'t dyn Tokenizer, budget: TokenBudget) -> Self {
        PromptGuard { tokenizer, budget, gate_limits: false }
    }

    /// The tokenizer's identifier.
    pub fn tokenizer_id(&self) -> &str {
        self.tokenizer.id()
    }

    /// The budget.
    pub fn budget(&self) -> TokenBudget {
        self.budget
    }

    /// Measure a message list.
    pub fn measure(&self, messages: &[Message]) -> PromptSize {
        let mut size = PromptSize { tokens: 0, total_chars: 0, max_message_chars: 0, messages: messages.len() };
        for m in messages {
            let chars = char_len(&m.content);
            size.total_chars = size.total_chars.saturating_add(chars);
            size.max_message_chars = size.max_message_chars.max(chars);
            size.tokens = size
                .tokens
                .saturating_add(self.tokenizer.count(&m.content))
                .saturating_add(self.budget.message_overhead_tokens as usize);
        }
        size
    }

    /// Check a message list against the token budget and the gate's limits.
    /// Overflow is `inference_context_overflow` (AI-1), never `backend_unavailable`.
    pub fn check(&self, messages: &[Message]) -> AiResult<PromptSize> {
        let size = self.measure(messages);
        let available = self.prompt_tokens_available();
        if size.tokens > available
            || size.messages > GATE_MAX_MESSAGES
            || (self.gate_limits
                && (size.max_message_chars > GATE_MAX_MESSAGE_CHARS || size.total_chars > GATE_MAX_TOTAL_CHARS))
            || messages.iter().map(|m| m.content.len()).sum::<usize>() > GATE_MAX_REQUEST_BYTES
        {
            return Err(AiError::ContextOverflow { needed: size.tokens, available });
        }
        Ok(size)
    }

    /// Tokens available to the prompt.
    pub fn prompt_tokens_available(&self) -> usize {
        self.budget.prompt_tokens_available()
    }

    /// Fit as many leading `items` as possible into one message appended to
    /// `base`. `wrap` renders a message from a prefix of the items. Returns the
    /// message and how many items it carries. Fails with overflow if even the
    /// empty prefix does not fit.
    pub fn fit_prefix<F>(&self, base: &[Message], items: &[Value], wrap: F) -> AiResult<(Message, usize)>
    where
        F: Fn(&[Value]) -> Message,
    {
        let mut candidate: Vec<Message> = base.to_vec();
        // Largest prefix first: lists here are small (<= 20 items).
        for keep in (0..=items.len()).rev() {
            let prefix = items.get(..keep).unwrap_or(&[]);
            let message = wrap(prefix);
            candidate.push(message);
            let fits = self.check(&candidate).is_ok();
            let message = candidate.pop();
            if fits && let Some(message) = message {
                return Ok((message, keep));
            }
        }
        let mut all = base.to_vec();
        all.push(wrap(&[]));
        Err(AiError::ContextOverflow { needed: self.measure(&all).tokens, available: self.prompt_tokens_available() })
    }
}

/// An optional prompt item that was dropped to fit the budget (audited by the caller).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DroppedItem {
    /// Caller label (for example `protocol_context`).
    pub label: String,
    /// sha256 of the dropped content (never the content itself).
    pub content_sha256: String,
    /// Estimated tokens of the dropped item.
    pub tokens: usize,
}

/// A built prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prompt {
    /// Messages in order.
    pub messages: Vec<Message>,
    /// Measured size.
    pub size: PromptSize,
    /// Optional items left out, in the order they were offered.
    pub dropped: Vec<DroppedItem>,
    /// `prompt_sha256` of `messages`.
    pub sha256: String,
}

impl Prompt {
    /// Audit body describing budget use and dropped items (digests and counts only).
    pub fn audit_value(&self, guard: &PromptGuard<'_>) -> Value {
        use crate::util::obj;
        obj([
            ("tokenizer", Value::from(guard.tokenizer_id())),
            ("prompt_tokens", Value::from(self.size.tokens)),
            ("prompt_tokens_available", Value::from(guard.prompt_tokens_available())),
            ("prompt_sha256", Value::from(self.sha256.as_str())),
            (
                "dropped",
                Value::Array(
                    self.dropped
                        .iter()
                        .map(|d| {
                            obj([
                                ("label", Value::from(d.label.as_str())),
                                ("content_sha256", Value::from(d.content_sha256.as_str())),
                                ("tokens", Value::from(d.tokens)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

/// Builds a prompt from required items (constant text first, for prompt-cache
/// reuse, AI-2) and optional items offered in priority order.
pub struct PromptBuilder<'g, 't> {
    guard: &'g PromptGuard<'t>,
    required: Vec<Message>,
    optional: Vec<(String, Message)>,
}

impl<'g, 't> PromptBuilder<'g, 't> {
    /// New builder.
    pub fn new(guard: &'g PromptGuard<'t>) -> Self {
        PromptBuilder { guard, required: Vec::new(), optional: Vec::new() }
    }

    /// A required message (always included, or the build fails).
    pub fn required(mut self, message: Message) -> Self {
        self.required.push(message);
        self
    }

    /// An optional message, offered after every required one, in call order.
    pub fn optional(mut self, label: impl Into<String>, message: Message) -> Self {
        self.optional.push((label.into(), message));
        self
    }

    /// Build: required messages, then each optional message that still fits.
    /// Optional messages keep their relative order; a later smaller one may fit
    /// after an earlier larger one was dropped.
    pub fn build(self) -> AiResult<Prompt> {
        let mut messages = self.required;
        self.guard.check(&messages)?;
        let mut dropped = Vec::new();
        for (label, message) in self.optional {
            messages.push(message);
            if self.guard.check(&messages).is_err()
                && let Some(message) = messages.pop()
            {
                dropped.push(DroppedItem {
                    label,
                    content_sha256: crate::util::sha256_hex(message.content.as_bytes()),
                    tokens: self.guard.tokenizer.count(&message.content),
                });
            }
        }
        let size = self.guard.check(&messages)?;
        let sha256 = prompt_sha256(&messages);
        Ok(Prompt { messages, size, dropped, sha256 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn guard_with(budget: TokenBudget) -> PromptGuard<'static> {
        PromptGuard::new(&CHAR_ESTIMATE, budget)
    }

    #[test]
    fn char_estimate_is_conservative_ceiling() {
        assert_eq!(CharEstimate.count(""), 0);
        assert_eq!(CharEstimate.count("a"), 1);
        assert_eq!(CharEstimate.count(&"a".repeat(32)), 10);
        assert_eq!(CharEstimate.count(&"a".repeat(33)), 11);
        // Code points, not bytes.
        assert_eq!(CharEstimate.count(&"\u{e9}".repeat(32)), 10);
    }

    #[test]
    fn budget_is_ctx_minus_completion_minus_reserve() {
        assert_eq!(TokenBudget::FOUNDATION_SEC_4K.prompt_tokens_available(), 4096 - 640 - 128);
        let tiny = TokenBudget { context_tokens: 100, max_completion_tokens: 640, ..TokenBudget::default() };
        assert_eq!(tiny.prompt_tokens_available(), 0);
    }

    #[test]
    fn overflow_is_its_own_error_not_backend_unavailable() {
        let g = guard_with(TokenBudget { context_tokens: 1000, ..TokenBudget::default() });
        let err = g.check(&[Message::user("x".repeat(4000))]).unwrap_err();
        assert_eq!(err.code(), "inference_context_overflow");
        assert!(matches!(err, AiError::ContextOverflow { .. }));
    }

    #[test]
    fn gate_character_limits_are_enforced_locally() {
        let g = guard_with(TokenBudget { context_tokens: 1_000_000, ..TokenBudget::default() });
        assert!(g.check(&[Message::user("x".repeat(12_001))]).is_err());
        assert!(g.check(&[Message::user("x".repeat(9000)), Message::user("x".repeat(7001))]).is_err());
        assert!(g.check(&vec![Message::user("x"); 13]).is_err());
        assert!(g.check(&vec![Message::user("x"); 12]).is_ok());
    }

    #[test]
    fn optional_items_dropped_in_order_and_reported() {
        let g = guard_with(TokenBudget { context_tokens: 128 + 640 + 120, ..TokenBudget::default() });
        let prompt = PromptBuilder::new(&g)
            .required(Message::system("s".repeat(64)))
            .optional("big", Message::user("b".repeat(320)))
            .optional("small", Message::user("c".repeat(32)))
            .build()
            .unwrap();
        assert_eq!(prompt.messages.len(), 2);
        assert_eq!(prompt.dropped.len(), 1);
        assert_eq!(prompt.dropped[0].label, "big");
        assert_eq!(prompt.dropped[0].content_sha256, crate::util::sha256_hex("b".repeat(320).as_bytes()));
        assert!(prompt.size.tokens <= g.prompt_tokens_available());
        let audit = crate::util::canonical(&prompt.audit_value(&g));
        assert!(!audit.contains("bbbb"));
    }

    #[test]
    fn required_items_never_truncated() {
        let g = guard_with(TokenBudget { context_tokens: 128 + 640 + 10, ..TokenBudget::default() });
        let err = PromptBuilder::new(&g).required(Message::system("s".repeat(200))).build().unwrap_err();
        assert_eq!(err.code(), "inference_context_overflow");
    }

    #[test]
    fn fit_prefix_keeps_longest_fitting_prefix() {
        let g = guard_with(TokenBudget { context_tokens: 128 + 640 + 60, ..TokenBudget::default() });
        let items: Vec<Value> = (0..10).map(|i| Value::from(format!("item-{i:0>20}"))).collect();
        let (msg, kept) = g
            .fit_prefix(&[Message::system("sys")], &items, |p| {
                Message::user(crate::util::canonical(&Value::Array(p.to_vec())))
            })
            .unwrap();
        assert!(kept > 0 && kept < items.len());
        assert!(g.check(&[Message::system("sys"), msg]).is_ok());
    }

    #[test]
    fn prompt_sha256_is_digest_of_canonical_messages() {
        let m = vec![Message::system("a"), Message::user("b")];
        assert_eq!(
            crate::util::canonical(&messages_value(&m)),
            r#"[{"content":"a","role":"system"},{"content":"b","role":"user"}]"#
        );
        assert_eq!(prompt_sha256(&m).len(), 64);
    }

    proptest! {
        #[test]
        fn built_prompts_always_fit(sizes in proptest::collection::vec(0usize..3000, 0..8), ctx in 800u32..6000) {
            let g = guard_with(TokenBudget { context_tokens: ctx, ..TokenBudget::default() });
            let mut b = PromptBuilder::new(&g).required(Message::system("sys"));
            for (i, n) in sizes.iter().enumerate() {
                b = b.optional(format!("o{i}"), Message::user("y".repeat(*n)));
            }
            if let Ok(p) = b.build() {
                prop_assert!(p.size.tokens <= g.prompt_tokens_available());
                prop_assert_eq!(p.messages.len() + p.dropped.len(), sizes.len() + 1);
            }
        }
    }
}
