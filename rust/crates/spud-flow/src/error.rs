//! Error types and the closed set of quality reasons.

use thiserror::Error;

/// Why a datagram, record or template was refused or flagged. Fixed set: these are the
/// only metric/log labels the collector emits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Header version is neither 9 nor 10.
    UnsupportedVersion,
    /// Structurally invalid datagram.
    Malformed,
    /// A Data Set named a template that is not cached.
    UnknownTemplate,
    /// A local resource budget was exhausted.
    LimitExceeded,
    /// An options scope could not be resolved to this domain/interface.
    ScopeUnresolved,
    /// No sampling descriptor applies to a flow.
    SamplingUnknown,
    /// Sequence continuity could not be established.
    SequenceUncertain,
    /// The in-process queue dropped a datagram.
    QueueDrop,
    /// The kernel dropped datagrams before delivery.
    SocketDrop,
    /// The output sink failed.
    OutputFailed,
    /// An exact duplicate datagram inside the dedup window.
    Duplicate,
    /// Dropped by the per-exporter or global rate limiter before parsing.
    RateLimited,
    /// Source address is not on the allowlist.
    NotAllowed,
    /// Datagram larger than the configured maximum (possibly truncated by the kernel).
    Oversized,
    /// Zero-length datagram.
    Empty,
    /// A reserved Set/FlowSet id was skipped.
    UnsupportedSet,
    /// A known field had an invalid width/value; the record was withheld.
    MappingError,
    /// A record lacked a source or destination address; withheld.
    IncompleteRecord,
    /// Source and destination address families differ; withheld.
    FamilyConflict,
    /// An IPFIX/UDP template withdrawal was ignored.
    TemplateWithdrawalIgnored,
    /// A cached template passed its refresh deadline.
    TemplateExpired,
    /// A cached template was replaced by a different layout.
    TemplateChanged,
    /// NetFlow v9 header Count disagreed with the decoded record count.
    CountMismatch,
    /// A timestamp was implausible; export time was used instead.
    TimeUncertain,
    /// Stream was idle and was evicted (an epoch change).
    StreamEvicted,
}

impl Reason {
    /// Every reason, in a fixed order (index = counter slot).
    pub const ALL: [Reason; 25] = [
        Reason::UnsupportedVersion,
        Reason::Malformed,
        Reason::UnknownTemplate,
        Reason::LimitExceeded,
        Reason::ScopeUnresolved,
        Reason::SamplingUnknown,
        Reason::SequenceUncertain,
        Reason::QueueDrop,
        Reason::SocketDrop,
        Reason::OutputFailed,
        Reason::Duplicate,
        Reason::RateLimited,
        Reason::NotAllowed,
        Reason::Oversized,
        Reason::Empty,
        Reason::UnsupportedSet,
        Reason::MappingError,
        Reason::IncompleteRecord,
        Reason::FamilyConflict,
        Reason::TemplateWithdrawalIgnored,
        Reason::TemplateExpired,
        Reason::TemplateChanged,
        Reason::CountMismatch,
        Reason::TimeUncertain,
        Reason::StreamEvicted,
    ];

    /// Stable snake_case code.
    pub fn code(self) -> &'static str {
        match self {
            Reason::UnsupportedVersion => "unsupported_version",
            Reason::Malformed => "malformed",
            Reason::UnknownTemplate => "unknown_template",
            Reason::LimitExceeded => "limit_exceeded",
            Reason::ScopeUnresolved => "scope_unresolved",
            Reason::SamplingUnknown => "sampling_unknown",
            Reason::SequenceUncertain => "sequence_uncertain",
            Reason::QueueDrop => "queue_drop",
            Reason::SocketDrop => "socket_drop",
            Reason::OutputFailed => "output_failed",
            Reason::Duplicate => "duplicate",
            Reason::RateLimited => "rate_limited",
            Reason::NotAllowed => "not_allowed",
            Reason::Oversized => "oversized",
            Reason::Empty => "empty",
            Reason::UnsupportedSet => "unsupported_set",
            Reason::MappingError => "mapping_error",
            Reason::IncompleteRecord => "incomplete_record",
            Reason::FamilyConflict => "family_conflict",
            Reason::TemplateWithdrawalIgnored => "template_withdrawal_ignored",
            Reason::TemplateExpired => "template_expired",
            Reason::TemplateChanged => "template_changed",
            Reason::CountMismatch => "count_mismatch",
            Reason::TimeUncertain => "time_uncertain",
            Reason::StreamEvicted => "stream_evicted",
        }
    }

    /// Counter slot.
    pub(crate) fn index(self) -> usize {
        Reason::ALL.iter().position(|r| *r == self).unwrap_or(0)
    }
}

/// Fine-grained structural failure detail (the "reason enum" in the spec's error offsets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// Header version unsupported.
    UnsupportedVersion,
    /// Fewer bytes than a fixed structure needs.
    Truncated,
    /// Datagram exceeds the configured payload limit.
    Oversized,
    /// IPFIX header length differs from the datagram length (or is < 16).
    BadMessageLength,
    /// A Set length is < 4 or runs past the message.
    BadSetLength,
    /// Template field count is invalid.
    BadFieldCount,
    /// Template id < 256 for a traffic layout.
    BadTemplateId,
    /// Field length invalid for the protocol (for example 65535 in v9).
    BadFieldLength,
    /// A layout whose minimum record size is zero.
    ZeroLengthLayout,
    /// Leftover bytes that are not a short all-zero padding suffix.
    TrailingBytes,
    /// Options template scope/option layout invalid.
    BadOptionsTemplate,
    /// A variable-length value ran past its Set.
    BadVariableLength,
    /// More than the allowed template definitions in one datagram.
    TooManyTemplates,
    /// More than the allowed Sets in one datagram.
    TooManySets,
    /// More than the allowed records in one datagram.
    TooManyRecords,
    /// Field-visit budget exhausted.
    TooManyFieldVisits,
    /// A value longer than the opaque-value cap.
    ValueTooLong,
}

impl ParseErrorKind {
    /// The coarse reason this detail maps to.
    pub fn reason(self) -> Reason {
        match self {
            ParseErrorKind::UnsupportedVersion => Reason::UnsupportedVersion,
            ParseErrorKind::Oversized => Reason::Oversized,
            ParseErrorKind::TooManyTemplates
            | ParseErrorKind::TooManySets
            | ParseErrorKind::TooManyRecords
            | ParseErrorKind::TooManyFieldVisits
            | ParseErrorKind::ValueTooLong => Reason::LimitExceeded,
            _ => Reason::Malformed,
        }
    }

    /// Stable snake_case detail code.
    pub fn code(self) -> &'static str {
        match self {
            ParseErrorKind::UnsupportedVersion => "unsupported_version",
            ParseErrorKind::Oversized => "oversized",
            ParseErrorKind::Truncated => "truncated",
            ParseErrorKind::BadMessageLength => "bad_message_length",
            ParseErrorKind::BadSetLength => "bad_set_length",
            ParseErrorKind::BadFieldCount => "bad_field_count",
            ParseErrorKind::BadTemplateId => "bad_template_id",
            ParseErrorKind::BadFieldLength => "bad_field_length",
            ParseErrorKind::ZeroLengthLayout => "zero_length_layout",
            ParseErrorKind::TrailingBytes => "trailing_bytes",
            ParseErrorKind::BadOptionsTemplate => "bad_options_template",
            ParseErrorKind::BadVariableLength => "bad_variable_length",
            ParseErrorKind::TooManyTemplates => "too_many_templates",
            ParseErrorKind::TooManySets => "too_many_sets",
            ParseErrorKind::TooManyRecords => "too_many_records",
            ParseErrorKind::TooManyFieldVisits => "too_many_field_visits",
            ParseErrorKind::ValueTooLong => "value_too_long",
        }
    }
}

/// A structural parse failure with the byte offset (from the datagram start) where it was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("{}@{offset}", kind.code())]
pub struct ParseError {
    /// What went wrong.
    pub kind: ParseErrorKind,
    /// Offset in the datagram.
    pub offset: usize,
}

impl ParseError {
    /// Build an error.
    pub fn new(kind: ParseErrorKind, offset: usize) -> Self {
        ParseError { kind, offset }
    }
}

/// Crate-level error (configuration, I/O and parse failures at API boundaries).
#[derive(Debug, Error)]
pub enum FlowError {
    /// A datagram failed structural parsing.
    #[error("parse: {0}")]
    Parse(#[from] ParseError),
    /// Configuration is invalid.
    #[error("config: {0}")]
    Config(&'static str),
    /// Socket or sink I/O failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// An output line exceeded its cap or could not be encoded.
    #[error("encode: {0}")]
    Encode(&'static str),
    /// An output file (alert, record or health) could not be written.
    #[error("output: {0}")]
    Output(&'static str),
}

impl FlowError {
    /// Stable snake_case code (never contains input text).
    pub fn code(&self) -> &'static str {
        match self {
            FlowError::Parse(e) => e.kind.code(),
            FlowError::Config(c) => c,
            FlowError::Io(_) => "io",
            FlowError::Encode(c) => c,
            FlowError::Output(c) => c,
        }
    }
}
