//! Strict, bounded JSON parser (Python `strict_json`, `defense.py:38`).
//!
//! Accepts exactly what Python `json.loads` accepts, minus these deliberate,
//! pre-registered tightenings (each is a rejection, never a silent change):
//! - duplicate object keys are rejected (`duplicate_json_key`, as in Python strict_json);
//! - `NaN`, `Infinity`, `-Infinity` are rejected (`nonfinite_json`, as in Python strict_json);
//! - float literals that overflow to infinity (e.g. `1e400`) are rejected
//!   (`nonfinite_json`; Python would produce `inf` and fail later in `canonical()`);
//! - lone UTF-16 surrogate escapes (`"\ud800"`) are rejected (`json_lone_surrogate`;
//!   RUST-AND-REA-PROGRAM.md 3.6.4 pre-registered divergence);
//! - input must be UTF-8 without a BOM (Python also auto-detects UTF-16/32 for bytes);
//! - explicit size, depth, string, container and total-value budgets.
//!
//! Integers keep arbitrary precision up to Python's 4300-digit `int()` limit.
//! Floats are parsed with correct rounding (same result as Python `float()`).
//! The parser never panics and never allocates more than the input size bound
//! allows.
//!
//! [`validate`] accepts and rejects exactly what [`parse`] does, with the same
//! error kind and offset, without building a [`Value`]: it walks the document
//! with an explicit stack and keeps only the keys of the objects still open
//! (for the duplicate-key check) and scalar counters.

use std::collections::BTreeSet;

use crate::value::{MAX_INT_DIGITS, Map, Number, NumberError, Value};

/// Hard ceiling on nesting depth regardless of configured limits (stack safety).
pub const HARD_MAX_DEPTH: usize = 512;

/// Parser budgets. Every entry point takes explicit limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum input size in bytes (checked before parsing).
    pub max_bytes: usize,
    /// Maximum container nesting depth (clamped to [`HARD_MAX_DEPTH`]).
    pub max_depth: usize,
    /// Maximum decoded bytes in any one string (keys included).
    pub max_string_bytes: usize,
    /// Maximum elements in one array or members in one object.
    pub max_container_items: usize,
    /// Maximum total number of values in the document.
    pub max_total_values: usize,
    /// Whether float literals (fraction or exponent) are allowed.
    pub allow_floats: bool,
}

impl Default for Limits {
    /// 1 MiB, depth 64, generous per-item budgets, floats allowed.
    fn default() -> Self {
        Limits {
            max_bytes: 1024 * 1024,
            max_depth: 64,
            max_string_bytes: 1024 * 1024,
            max_container_items: 100_000,
            max_total_values: 1_000_000,
            allow_floats: true,
        }
    }
}

impl Limits {
    /// Default limits with a different byte cap.
    pub const fn with_max_bytes(max_bytes: usize) -> Self {
        Limits {
            max_bytes,
            max_depth: 64,
            max_string_bytes: max_bytes,
            max_container_items: 100_000,
            max_total_values: 1_000_000,
            allow_floats: true,
        }
    }

    /// Single normalized event (`intake.MAX_EVENT_BYTES` = 64 KiB).
    pub const EVENT: Limits = Limits::with_max_bytes(64 * 1024);
    /// Operator import (`intake.MAX_IMPORT_BYTES` = 4 MiB).
    pub const IMPORT: Limits = Limits::with_max_bytes(4 * 1024 * 1024);
    /// Evidence fixture (`defense.Evidence.load`, 1,000,000 bytes).
    pub const FIXTURE: Limits = Limits::with_max_bytes(1_000_000);
    /// Ledger body (`ledger_history.MAX_BODY_BYTES` = 1 MiB).
    pub const LEDGER_BODY: Limits = Limits::with_max_bytes(1024 * 1024);
    /// Signed manifest admission (Q&R 5.5 step 1): 64 KiB, integers only.
    pub const MANIFEST: Limits = Limits {
        max_bytes: 64 * 1024,
        max_depth: 16,
        max_string_bytes: 64 * 1024,
        max_container_items: 1024,
        max_total_values: 16_384,
        allow_floats: false,
    };

    /// Same limits with floats forbidden.
    pub const fn no_floats(mut self) -> Self {
        self.allow_floats = false;
        self
    }

    /// Same limits with a different depth bound.
    pub const fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }
}

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// Input larger than `max_bytes`.
    TooLarge,
    /// Nesting deeper than `max_depth`.
    TooDeep,
    /// Not valid UTF-8.
    InvalidUtf8,
    /// UTF-8 byte-order mark at the start.
    Bom,
    /// Input ended early.
    UnexpectedEof,
    /// Unexpected byte.
    UnexpectedChar,
    /// Malformed number.
    InvalidNumber,
    /// Bad escape sequence.
    InvalidEscape,
    /// Unpaired UTF-16 surrogate escape.
    LoneSurrogate,
    /// Raw control character (< 0x20) inside a string.
    ControlCharacter,
    /// NaN/Infinity constant or a float that overflows.
    NonFinite,
    /// Duplicate object key.
    DuplicateKey,
    /// Integer literal longer than Python's 4300-digit limit.
    IntegerTooLong,
    /// Float literal while floats are not allowed.
    FloatNotAllowed,
    /// String, container or total-value budget exceeded.
    Budget,
    /// Non-whitespace after the document.
    TrailingData,
}

/// A parse failure with the byte offset where it was detected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{} at byte {offset}", kind.code())]
pub struct ParseError {
    /// What went wrong.
    pub kind: ParseErrorKind,
    /// Byte offset into the input.
    pub offset: usize,
}

impl ParseErrorKind {
    /// Stable, log-safe code. `duplicate_json_key` and `nonfinite_json` match the
    /// Python `Rejected` codes exactly.
    pub fn code(self) -> &'static str {
        match self {
            ParseErrorKind::TooLarge => "json_too_large",
            ParseErrorKind::TooDeep => "json_too_deep",
            ParseErrorKind::InvalidUtf8 | ParseErrorKind::Bom => "invalid_json_encoding",
            ParseErrorKind::LoneSurrogate => "json_lone_surrogate",
            ParseErrorKind::NonFinite => "nonfinite_json",
            ParseErrorKind::DuplicateKey => "duplicate_json_key",
            ParseErrorKind::IntegerTooLong => "json_integer_too_long",
            ParseErrorKind::FloatNotAllowed => "json_float_not_allowed",
            ParseErrorKind::Budget => "json_budget",
            ParseErrorKind::UnexpectedEof
            | ParseErrorKind::UnexpectedChar
            | ParseErrorKind::InvalidNumber
            | ParseErrorKind::InvalidEscape
            | ParseErrorKind::ControlCharacter
            | ParseErrorKind::TrailingData => "invalid_json",
        }
    }
}

impl ParseError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        self.kind.code()
    }
}

/// Whole-input checks shared by [`parse`] and [`validate`]: size, BOM, UTF-8.
fn check_input(input: &[u8], limits: &Limits) -> Result<(), ParseError> {
    if input.len() > limits.max_bytes {
        return Err(ParseError { kind: ParseErrorKind::TooLarge, offset: limits.max_bytes });
    }
    if input.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ParseError { kind: ParseErrorKind::Bom, offset: 0 });
    }
    if let Err(e) = std::str::from_utf8(input) {
        return Err(ParseError { kind: ParseErrorKind::InvalidUtf8, offset: e.valid_up_to() });
    }
    Ok(())
}

/// Parse one JSON document strictly.
pub fn parse(input: &[u8], limits: &Limits) -> Result<Value, ParseError> {
    check_input(input, limits)?;
    let mut p = Parser { b: input, pos: 0, depth: 0, values: 0, limits };
    p.skip_ws();
    let value = p.value()?;
    p.skip_ws();
    if p.pos != input.len() {
        return Err(p.err(ParseErrorKind::TrailingData));
    }
    Ok(value)
}

/// Check one JSON document strictly without building it.
///
/// Returns exactly what `parse(input, limits).map(|_| ())` returns (the same
/// [`ParseError`] kind and offset on failure), but holds no [`Value`]: memory
/// is the open-container stack (at most [`HARD_MAX_DEPTH`] frames), the
/// decoded keys of the objects still open, and the key being read. Use it
/// where the document is decoded some other way and only its strict validity
/// matters. The traversal is iterative, so nesting never grows the call stack.
pub fn validate(input: &[u8], limits: &Limits) -> Result<(), ParseError> {
    check_input(input, limits)?;
    let mut p = Parser { b: input, pos: 0, depth: 0, values: 0, limits };
    p.skip_ws();
    p.check_value()?;
    p.skip_ws();
    if p.pos != input.len() {
        return Err(p.err(ParseErrorKind::TrailingData));
    }
    Ok(())
}

/// Parse a `&str` document strictly.
pub fn parse_str(input: &str, limits: &Limits) -> Result<Value, ParseError> {
    parse(input.as_bytes(), limits)
}

/// Strictly parse and decode into a typed value (serde).
pub fn from_slice<T: serde::de::DeserializeOwned>(input: &[u8], limits: &Limits) -> Result<T, crate::Error> {
    let value = parse(input, limits)?;
    Ok(crate::de::from_value(value)?)
}

/// Strictly parse and decode a `&str` into a typed value (serde).
pub fn from_str<T: serde::de::DeserializeOwned>(input: &str, limits: &Limits) -> Result<T, crate::Error> {
    from_slice(input.as_bytes(), limits)
}

/// Where decoded string bytes go: the string itself ([`parse`], and keys in
/// [`validate`]) or only its length (string values in [`validate`]).
trait StrSink {
    fn sink_len(&self) -> usize;
    fn sink_push(&mut self, piece: &str);
}

impl StrSink for String {
    fn sink_len(&self) -> usize {
        self.len()
    }
    fn sink_push(&mut self, piece: &str) {
        self.push_str(piece);
    }
}

/// Counts decoded bytes without keeping them.
struct StrLen(usize);

impl StrSink for StrLen {
    fn sink_len(&self) -> usize {
        self.0
    }
    fn sink_push(&mut self, piece: &str) {
        self.0 = self.0.saturating_add(piece.len());
    }
}

/// One open container in [`validate`]'s explicit stack.
enum Frame {
    /// Elements completed so far.
    Array { items: usize },
    Object(ObjectFrame),
}

/// An open object: the keys of its completed members, and the key whose value
/// is being read (checked against `keys` once that value is complete, as in
/// [`parse`]).
#[derive(Default)]
struct ObjectFrame {
    keys: BTreeSet<String>,
    key: String,
    key_offset: usize,
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
    depth: usize,
    values: usize,
    limits: &'a Limits,
}

impl Parser<'_> {
    fn err(&self, kind: ParseErrorKind) -> ParseError {
        ParseError { kind, offset: self.pos }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.bump();
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ParseError> {
        let end = self.pos.saturating_add(lit.len());
        match self.b.get(self.pos..end) {
            Some(s) if s == lit => {
                self.pos = end;
                Ok(())
            }
            Some(_) => Err(self.err(ParseErrorKind::UnexpectedChar)),
            None => {
                // Distinguish truncation from a wrong literal.
                let rest = self.b.get(self.pos..).unwrap_or(&[]);
                if lit.starts_with(rest) {
                    Err(ParseError { kind: ParseErrorKind::UnexpectedEof, offset: self.b.len() })
                } else {
                    Err(self.err(ParseErrorKind::UnexpectedChar))
                }
            }
        }
    }

    fn count_value(&mut self) -> Result<(), ParseError> {
        self.values = self.values.saturating_add(1);
        if self.values > self.limits.max_total_values {
            return Err(self.err(ParseErrorKind::Budget));
        }
        Ok(())
    }

    fn value(&mut self) -> Result<Value, ParseError> {
        self.count_value()?;
        match self.peek() {
            None => Err(self.err(ParseErrorKind::UnexpectedEof)),
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.expect_literal(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false").map(|()| Value::Bool(false)),
            Some(b'n') => self.expect_literal(b"null").map(|()| Value::Null),
            // Python's parse_constant hook path: NaN / Infinity / -Infinity.
            Some(b'N') if self.b.get(self.pos..).is_some_and(|r| r.starts_with(b"NaN")) => {
                Err(self.err(ParseErrorKind::NonFinite))
            }
            Some(b'I') if self.b.get(self.pos..).is_some_and(|r| r.starts_with(b"Infinity")) => {
                Err(self.err(ParseErrorKind::NonFinite))
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.err(ParseErrorKind::UnexpectedChar)),
        }
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > self.limits.max_depth.min(HARD_MAX_DEPTH) {
            return Err(self.err(ParseErrorKind::TooDeep));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn array(&mut self) -> Result<Value, ParseError> {
        self.enter()?;
        self.bump(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            self.leave();
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            if items.len() >= self.limits.max_container_items {
                return Err(self.err(ParseErrorKind::Budget));
            }
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.bump(),
                Some(b']') => {
                    self.bump();
                    break;
                }
                None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
            }
        }
        self.leave();
        Ok(Value::Array(items))
    }

    fn object(&mut self) -> Result<Value, ParseError> {
        self.enter()?;
        self.bump(); // '{'
        let mut map = Map::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            self.leave();
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'"') => {}
                None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
            }
            if map.len() >= self.limits.max_container_items {
                return Err(self.err(ParseErrorKind::Budget));
            }
            let key_offset = self.pos;
            let key = self.string()?;
            self.skip_ws();
            match self.peek() {
                Some(b':') => self.bump(),
                None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
            }
            self.skip_ws();
            let value = self.value()?;
            if map.contains_key(&key) {
                return Err(ParseError { kind: ParseErrorKind::DuplicateKey, offset: key_offset });
            }
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.bump(),
                Some(b'}') => {
                    self.bump();
                    break;
                }
                None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
            }
        }
        self.leave();
        Ok(Value::Object(map))
    }

    fn hex4(&mut self) -> Result<u16, ParseError> {
        let end = self.pos.saturating_add(4);
        let Some(digits) = self.b.get(self.pos..end) else {
            return Err(ParseError { kind: ParseErrorKind::UnexpectedEof, offset: self.b.len() });
        };
        let mut v: u16 = 0;
        for &d in digits {
            let n = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                b'A'..=b'F' => d - b'A' + 10,
                _ => return Err(self.err(ParseErrorKind::InvalidEscape)),
            };
            v = (v << 4) | u16::from(n);
        }
        self.pos = end;
        Ok(v)
    }

    fn push_checked<S: StrSink>(&self, out: &mut S, piece: &str) -> Result<(), ParseError> {
        if out.sink_len().saturating_add(piece.len()) > self.limits.max_string_bytes {
            return Err(self.err(ParseErrorKind::Budget));
        }
        out.sink_push(piece);
        Ok(())
    }

    fn string(&mut self) -> Result<String, ParseError> {
        let mut out = String::new();
        self.string_into(&mut out)?;
        Ok(out)
    }

    /// Read one string literal (at its opening quote), decoding into `out`.
    fn string_into<S: StrSink>(&mut self, out: &mut S) -> Result<(), ParseError> {
        self.bump(); // opening quote
        loop {
            // Fast path: copy a run of plain bytes. Runs end only at ASCII bytes,
            // so they are always on UTF-8 boundaries (input was validated).
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.bump();
            }
            if self.pos > start {
                let run = self
                    .b
                    .get(start..self.pos)
                    .and_then(|r| std::str::from_utf8(r).ok())
                    .ok_or(ParseError { kind: ParseErrorKind::InvalidUtf8, offset: start })?;
                self.push_checked(out, run)?;
            }
            match self.peek() {
                None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
                Some(b'"') => {
                    self.bump();
                    return Ok(());
                }
                Some(b'\\') => {
                    self.bump();
                    let Some(esc) = self.peek() else {
                        return Err(self.err(ParseErrorKind::UnexpectedEof));
                    };
                    let simple = match esc {
                        b'"' => Some('"'),
                        b'\\' => Some('\\'),
                        b'/' => Some('/'),
                        b'b' => Some('\u{08}'),
                        b'f' => Some('\u{0c}'),
                        b'n' => Some('\n'),
                        b'r' => Some('\r'),
                        b't' => Some('\t'),
                        b'u' => None,
                        _ => return Err(self.err(ParseErrorKind::InvalidEscape)),
                    };
                    if let Some(c) = simple {
                        self.bump();
                        let mut buf = [0u8; 4];
                        let s = c.encode_utf8(&mut buf);
                        self.push_checked(out, s)?;
                        continue;
                    }
                    let esc_start = self.pos.saturating_sub(1);
                    self.bump(); // 'u'
                    let unit = self.hex4()?;
                    let c = match unit {
                        0xD800..=0xDBFF => {
                            // Must be followed by \uDC00..\uDFFF.
                            if self.b.get(self.pos..self.pos.saturating_add(2)) != Some(b"\\u") {
                                return Err(ParseError { kind: ParseErrorKind::LoneSurrogate, offset: esc_start });
                            }
                            self.pos = self.pos.saturating_add(2);
                            let low = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(ParseError { kind: ParseErrorKind::LoneSurrogate, offset: esc_start });
                            }
                            let code = 0x10000u32 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                            char::from_u32(code)
                                .ok_or(ParseError { kind: ParseErrorKind::LoneSurrogate, offset: esc_start })?
                        }
                        0xDC00..=0xDFFF => {
                            return Err(ParseError { kind: ParseErrorKind::LoneSurrogate, offset: esc_start });
                        }
                        _ => char::from_u32(u32::from(unit))
                            .ok_or(ParseError { kind: ParseErrorKind::InvalidEscape, offset: esc_start })?,
                    };
                    let mut buf = [0u8; 4];
                    let s = c.encode_utf8(&mut buf);
                    self.push_checked(out, s)?;
                }
                Some(_) => return Err(self.err(ParseErrorKind::ControlCharacter)),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.bump();
        }
        self.pos.saturating_sub(start)
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.pos;
        match self.number_literal()? {
            Some(float) => Ok(Value::Number(float)),
            None => {
                let text = self.number_text(start)?;
                Number::parse_integer(text).map(Value::Number).map_err(|e| integer_error(e, start))
            }
        }
    }

    /// [`Self::number`] without keeping the value (no big-integer allocation).
    fn check_number(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        if self.number_literal()?.is_none() {
            let text = self.number_text(start)?;
            Number::check_integer(text).map_err(|e| integer_error(e, start))?;
        }
        Ok(())
    }

    fn number_text(&self, start: usize) -> Result<&str, ParseError> {
        self.b
            .get(start..self.pos)
            .and_then(|r| std::str::from_utf8(r).ok())
            .ok_or(ParseError { kind: ParseErrorKind::InvalidNumber, offset: start })
    }

    /// Scan a number literal and run every check up to building it: `Some`
    /// holds a finite float; `None` is an integer literal of at most
    /// [`MAX_INT_DIGITS`] digits, now ending at `self.pos`.
    fn number_literal(&mut self) -> Result<Option<Number>, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
            if self.b.get(self.pos..).is_some_and(|r| r.starts_with(b"Infinity")) {
                return Err(ParseError { kind: ParseErrorKind::NonFinite, offset: start });
            }
        }
        match self.peek() {
            Some(b'0') => self.bump(),
            Some(b'1'..=b'9') => {
                self.digits();
            }
            None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
            Some(_) => return Err(self.err(ParseErrorKind::InvalidNumber)),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            self.bump();
            if self.digits() == 0 {
                return Err(self.err(ParseErrorKind::InvalidNumber));
            }
            is_float = true;
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.bump();
            if let Some(b'+' | b'-') = self.peek() {
                self.bump();
            }
            if self.digits() == 0 {
                return Err(self.err(ParseErrorKind::InvalidNumber));
            }
            is_float = true;
        }
        let text = self.number_text(start)?;
        if is_float {
            if !self.limits.allow_floats {
                return Err(ParseError { kind: ParseErrorKind::FloatNotAllowed, offset: start });
            }
            let f: f64 = text
                .parse()
                .map_err(|_| ParseError { kind: ParseErrorKind::InvalidNumber, offset: start })?;
            Number::from_f64(f)
                .map(Some)
                .ok_or(ParseError { kind: ParseErrorKind::NonFinite, offset: start })
        } else {
            let digits = text.trim_start_matches('-').len();
            if digits > MAX_INT_DIGITS {
                return Err(ParseError { kind: ParseErrorKind::IntegerTooLong, offset: start });
            }
            Ok(None)
        }
    }

    /// [`Self::value`] without building it. Same checks in the same order:
    /// each recursive step of `value`/`array`/`object` is a step of this loop
    /// over an explicit stack of open containers.
    fn check_value(&mut self) -> Result<(), ParseError> {
        let mut stack: Vec<Frame> = Vec::new();
        'value: loop {
            // At the start of a value (as `value`).
            self.count_value()?;
            match self.peek() {
                None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
                Some(b'{') => {
                    self.enter()?;
                    self.bump(); // '{'
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.bump();
                        self.leave();
                    } else {
                        let mut frame = ObjectFrame::default();
                        self.member_key(&mut frame)?;
                        stack.push(Frame::Object(frame));
                        continue 'value;
                    }
                }
                Some(b'[') => {
                    self.enter()?;
                    self.bump(); // '['
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.bump();
                        self.leave();
                    } else {
                        self.skip_ws();
                        if self.limits.max_container_items == 0 {
                            return Err(self.err(ParseErrorKind::Budget));
                        }
                        stack.push(Frame::Array { items: 0 });
                        continue 'value;
                    }
                }
                Some(b'"') => self.string_into(&mut StrLen(0))?,
                Some(b't') => self.expect_literal(b"true")?,
                Some(b'f') => self.expect_literal(b"false")?,
                Some(b'n') => self.expect_literal(b"null")?,
                Some(b'N') if self.b.get(self.pos..).is_some_and(|r| r.starts_with(b"NaN")) => {
                    return Err(self.err(ParseErrorKind::NonFinite));
                }
                Some(b'I') if self.b.get(self.pos..).is_some_and(|r| r.starts_with(b"Infinity")) => {
                    return Err(self.err(ParseErrorKind::NonFinite));
                }
                Some(b'-' | b'0'..=b'9') => self.check_number()?,
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
            }
            // A value is complete. Close every container it completes; stop at
            // the first one that continues with another element or member.
            while let Some(frame) = stack.last_mut() {
                match frame {
                    Frame::Array { items } => {
                        *items = items.saturating_add(1);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.bump();
                                self.skip_ws();
                                if *items >= self.limits.max_container_items {
                                    return Err(self.err(ParseErrorKind::Budget));
                                }
                                continue 'value;
                            }
                            Some(b']') => {}
                            None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
                            Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
                        }
                    }
                    Frame::Object(obj) => {
                        if obj.keys.contains(&obj.key) {
                            return Err(ParseError { kind: ParseErrorKind::DuplicateKey, offset: obj.key_offset });
                        }
                        obj.keys.insert(std::mem::take(&mut obj.key));
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.bump();
                                self.member_key(obj)?;
                                continue 'value;
                            }
                            Some(b'}') => {}
                            None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
                            Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
                        }
                    }
                }
                // Closing bracket or brace: the container is complete.
                self.bump();
                self.leave();
                stack.pop();
            }
            return Ok(());
        }
    }

    /// The head of one object member in [`Self::check_value`], as at the top
    /// of `object`'s loop: key, colon, and whitespace up to the value.
    fn member_key(&mut self, obj: &mut ObjectFrame) -> Result<(), ParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {}
            None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
            Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
        }
        if obj.keys.len() >= self.limits.max_container_items {
            return Err(self.err(ParseErrorKind::Budget));
        }
        obj.key_offset = self.pos;
        obj.key.clear();
        self.string_into(&mut obj.key)?;
        self.skip_ws();
        match self.peek() {
            Some(b':') => self.bump(),
            None => return Err(self.err(ParseErrorKind::UnexpectedEof)),
            Some(_) => return Err(self.err(ParseErrorKind::UnexpectedChar)),
        }
        self.skip_ws();
        Ok(())
    }
}

fn integer_error(e: NumberError, start: usize) -> ParseError {
    ParseError {
        kind: match e {
            NumberError::TooManyDigits => ParseErrorKind::IntegerTooLong,
            NumberError::NonFinite => ParseErrorKind::NonFinite,
            NumberError::InvalidInteger => ParseErrorKind::InvalidNumber,
        },
        offset: start,
    }
}
