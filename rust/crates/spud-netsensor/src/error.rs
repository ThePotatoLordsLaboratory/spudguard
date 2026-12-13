//! The crate's single error enum. Messages are fixed codes; they never quote packet bytes.

use std::io::ErrorKind;

/// Errors from the sensor core. `Display` is the stable snake_case code.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum SensorError {
    /// I/O failure reading a capture file (only the error kind is kept).
    #[error("pcap_io")]
    PcapIo(ErrorKind),
    /// Not a supported classic pcap 2.4 file (bad magic, version, snaplen or reserved bits).
    #[error("pcap_bad_header")]
    PcapBadHeader,
    /// Link type is unsupported, or the strict reader was given a non-Ethernet capture.
    #[error("pcap_unsupported_link")]
    PcapUnsupportedLink,
    /// Non-Ethernet input lacks explicit supplied-capture scope, or a sensor with prior
    /// input/counters would mix strict own-MAC admission with an unverified replay vantage.
    #[error("capture_scope_invalid")]
    CaptureScopeInvalid,
    /// A record header is inconsistent (oversized caplen, caplen > origlen/snaplen, bad sub-second field).
    #[error("pcap_bad_record")]
    PcapBadRecord,
    /// The file ends inside a record (distinct from a clean end of file).
    #[error("pcap_truncated")]
    PcapTruncated,
    /// Reserved compatibility code for an unavailable platform/backend; Linux uses LiveCapture.
    #[error("live_backend_unavailable")]
    LiveBackendUnavailable,
    /// Live socket, interface identity, statistics or clock failure.
    #[error("live_capture_failure")]
    LiveCapture,
    /// A MAC string was not six lowercase hex octets.
    #[error("capture_interface_identity")]
    InvalidMac,
    /// A configuration value is out of range.
    #[error("config_invalid")]
    ConfigInvalid,
    /// The operating system random source failed; no new connection UID can be minted.
    #[error("entropy_unavailable")]
    EntropyUnavailable,
    /// A record could not be projected into a valid v1 record (internal invariant).
    #[error("projection_invalid")]
    ProjectionInvalid,
    /// The durable sink refused a record; the sensor stops admitting packets.
    #[error("store_failure")]
    StoreFailure,
    /// The sensor has already stopped or faulted and admits no more packets.
    #[error("sensor_not_running")]
    NotRunning,
    /// The sensor raised a sticky fault (the payload is the fixed fault code).
    #[error("sensor_fault")]
    Faulted(&'static str),
    /// A `spud-netsensord` service failure; the payload is the fixed code shown.
    #[error("{0}")]
    Service(&'static str),
}

impl SensorError {
    /// Stable snake_case code (identical to `Display`).
    pub fn code(&self) -> &'static str {
        match self {
            SensorError::PcapIo(_) => "pcap_io",
            SensorError::PcapBadHeader => "pcap_bad_header",
            SensorError::PcapUnsupportedLink => "pcap_unsupported_link",
            SensorError::CaptureScopeInvalid => "capture_scope_invalid",
            SensorError::PcapBadRecord => "pcap_bad_record",
            SensorError::PcapTruncated => "pcap_truncated",
            SensorError::LiveBackendUnavailable => "live_backend_unavailable",
            SensorError::LiveCapture => "live_capture_failure",
            SensorError::InvalidMac => "capture_interface_identity",
            SensorError::ConfigInvalid => "config_invalid",
            SensorError::EntropyUnavailable => "entropy_unavailable",
            SensorError::ProjectionInvalid => "projection_invalid",
            SensorError::StoreFailure => "store_failure",
            SensorError::NotRunning => "sensor_not_running",
            SensorError::Faulted(_) => "sensor_fault",
            SensorError::Service(code) => code,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_matches_code() {
        let all = [
            SensorError::PcapIo(ErrorKind::NotFound),
            SensorError::PcapBadHeader,
            SensorError::PcapUnsupportedLink,
            SensorError::CaptureScopeInvalid,
            SensorError::PcapBadRecord,
            SensorError::PcapTruncated,
            SensorError::LiveBackendUnavailable,
            SensorError::LiveCapture,
            SensorError::InvalidMac,
            SensorError::ConfigInvalid,
            SensorError::EntropyUnavailable,
            SensorError::ProjectionInvalid,
            SensorError::StoreFailure,
            SensorError::NotRunning,
            SensorError::Faulted("capture_packet_loss"),
            SensorError::Service("config_parse_failed"),
        ];
        for error in all {
            assert_eq!(error.to_string(), error.code());
        }
    }
}
