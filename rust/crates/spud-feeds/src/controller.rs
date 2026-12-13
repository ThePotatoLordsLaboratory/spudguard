//! The network controller's client inventory, read for the DNS fetcher's device claims
//! ([`crate::inventory`]).
//!
//! A port of the earlier Python transport (`unifi_api_v3.get`), read-only:
//!
//! - **GET only, fixed paths.** The only requests that can be made are `GET` of
//!   `/proxy/network/integration/v1` followed by a path from [`ApiPath`]: the site list or one
//!   site's clients, a page at a time. [`ApiPath`] can only be built for a well-formed site id and
//!   page, and every rendered path is checked again by [`allowed_path`] before it is sent.
//! - **Pages.** Clients are asked for 200 at a time (`offset`, `limit=200`), at most `max_pages`
//!   pages (default 2, at most 10) and [`crate::inventory::MAX_CLIENTS`] clients. Each page must
//!   be exactly `{offset, limit, count, totalCount, data}` with the offset asked for, `count`
//!   equal to the clients it holds, the same `totalCount` as the first page, and all of them must
//!   add up to `totalCount`. Anything less is an incomplete inventory and is refused, as the old
//!   code refused a partial one.
//! - **Bounds.** Every call has its own deadline (`timeout_secs`, connect to last byte), the
//!   answer's body is at most [`MAX_BODY_BYTES`] (2 MiB, as before) and its head at most
//!   [`MAX_HEAD_BYTES`], the JSON is parsed strictly (no repeated keys, bounded depth), and an
//!   answer other than `200` is a refusal.
//! - **TLS.** The configured address is connected to directly (no name lookup), optionally from a
//!   configured local address. The server must present exactly the certificate whose SHA-256
//!   (of the DER) is configured, and that certificate must carry the configured `tls_name`
//!   ([`crate::nas_api::pinned_name_config`]; the crate's TLS stack, TLS 1.3).
//! - **Key.** Read from the configured file for each inventory (in production a systemd
//!   credential), which must pass the credential file checks ([`crate::credential::load_key`]) and
//!   be 32 to 64 of `A-Z a-z 0-9 _ -`. It is sent only as the `X-API-Key` header, never put in
//!   arguments, the environment, an error, a log line or a file, and is overwritten with zeros
//!   once the request is written.
//!
//! The address, port, pin, TLS name, site and key file are configuration only.
//!
//! **Gateway settings (optional).** [`crate::gateway_settings`] also reads
//! three fixed lists of the controller's classic interface, `GET` only, through
//! [`SettingsPath`]: `/proxy/network/api/s/<site name>/rest/portforward`, `…/get/setting` and
//! `…/rest/networkconf`. [`allowed_settings_path`] checks every rendered path. Nothing is ever
//! written: there is no way to name a `PUT`, `POST`, `DELETE` or any other path.

use crate::credential::Secret;
use crate::inventory::{self, Snapshot};
use crate::nas_api;
use rustls::ClientConnection;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use spud_ingest::py;
use spud_proto::{Value, strict};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The interface's base path on the controller.
pub const BASE: &str = "/proxy/network/integration/v1";
/// Clients asked for per page (the interface's largest page).
pub const PAGE_LIMIT: usize = 200;
/// Largest answer body (`unifi_api_v3`'s 2 MiB).
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Largest answer head (status line and headers).
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Largest `max_pages`.
pub const MAX_PAGES: usize = inventory::MAX_CLIENTS / PAGE_LIMIT;

/// Every refusal code of this module (with [`crate::credential::CODES`], the TLS and connection
/// codes of [`crate::nas_api::CODES`] and [`crate::inventory::CODES`]).
pub const CODES: &[&str] = &[
    "controller_path_not_allowed",
    "controller_request_failed",
    "controller_http_invalid",
    "controller_http_unauthorized",
    "controller_http_not_found",
    "controller_http_rate_limited",
    "controller_http_server_error",
    "controller_http_status",
    "controller_response_limit",
    "controller_response_truncated",
    "controller_response_not_json",
    "controller_page_invalid",
    "controller_inventory_incomplete",
    "controller_inventory_changed",
    "controller_inventory_too_large",
    "controller_settings_invalid",
];

/// The classic interface's base on the controller (the gateway settings read).
pub const SETTINGS_BASE: &str = "/proxy/network/api/s/";
/// Most entries accepted in one classic list.
pub const MAX_SETTINGS_ENTRIES: usize = 1024;

/// A classic site name (`default` on most controllers): 1 to 32 of `a-z 0-9`.
pub fn is_site_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// The three lists of the gateway settings read. Nothing else of the classic interface can be named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsList {
    PortForwards,
    Settings,
    Networks,
}

impl SettingsList {
    fn tail(self) -> &'static str {
        match self {
            SettingsList::PortForwards => "rest/portforward",
            SettingsList::Settings => "get/setting",
            SettingsList::Networks => "rest/networkconf",
        }
    }
}

/// A classic path that may be asked for; built only for a well-formed site name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsPath {
    site: String,
    list: SettingsList,
}

impl SettingsPath {
    pub fn new(site: &str, list: SettingsList) -> Option<Self> {
        is_site_name(site).then(|| SettingsPath { site: site.to_owned(), list })
    }

    /// The whole path, from `/proxy`.
    pub fn render(&self) -> String {
        format!("{SETTINGS_BASE}{}/{}", self.site, self.list.tail())
    }
}

/// The settings allow-list, as text: `/proxy/network/api/s/<site name>/` followed by
/// `rest/portforward`, `get/setting` or `rest/networkconf`, nothing more.
pub fn allowed_settings_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(SETTINGS_BASE) else { return false };
    let Some((site, tail)) = rest.split_once('/') else { return false };
    is_site_name(site) && ["rest/portforward", "get/setting", "rest/networkconf"].contains(&tail)
}

/// The `data` list of a classic answer: `{"meta": {"rc": "ok", …}, "data": [...]}`.
pub fn classic_data(v: &Value) -> Result<&Vec<Value>, &'static str> {
    const BAD: &str = "controller_settings_invalid";
    let m = v.as_object().ok_or(BAD)?;
    let rc = m.get("meta").and_then(Value::as_object).and_then(|meta| meta.get("rc")).and_then(Value::as_str);
    if rc != Some("ok") {
        return Err(BAD);
    }
    let data = m.get("data").and_then(Value::as_array).ok_or(BAD)?;
    if data.len() > MAX_SETTINGS_ENTRIES {
        return Err(BAD);
    }
    Ok(data)
}

fn default_port() -> u16 {
    443
}
fn default_timeout() -> u64 {
    8
}
fn default_pages() -> usize {
    2
}
fn default_keep() -> usize {
    inventory::DEFAULT_KEEP
}

/// Where and how to read the controller's clients. Every value is site configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    /// The controller's address: connected to directly, never looked up.
    pub address: IpAddr,
    #[serde(default = "default_port")]
    pub port: u16,
    /// The name (or address) the pinned certificate must carry.
    pub tls_name: String,
    /// SHA-256 of the controller's certificate (DER), 64 lowercase hex digits.
    pub sha256: String,
    /// The controller's site id (a UUID) whose clients are read.
    pub site: String,
    /// The API key file (in production `/run/credentials/spud-dns-fetch.service/controller-key`).
    pub key_file: PathBuf,
    /// Optional local address to connect from.
    #[serde(default)]
    pub bind_address: Option<IpAddr>,
    /// Deadline for one call (connect, TLS, request and whole answer), seconds.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Most pages of 200 clients read for one inventory.
    #[serde(default = "default_pages")]
    pub max_pages: usize,
    /// Snapshots kept for brackets.
    #[serde(default = "default_keep")]
    pub keep_snapshots: usize,
    /// The optional file of who held which address, and when ([`crate::claims`]), made from the
    /// same inventory read; no further call. Off when absent.
    #[serde(default)]
    pub device_claims: Option<crate::claims::DeviceClaimsConfig>,
}

impl ControllerConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.validate_base()?;
        if let Some(d) = &self.device_claims {
            d.validate()?;
        }
        Ok(())
    }

    pub(crate) fn validate_base(&self) -> Result<(), &'static str> {
        let bytes = self.key_file.as_os_str().as_encoded_bytes();
        if !self.key_file.is_absolute()
            || bytes.iter().any(|b| *b == 0 || *b == b'\n')
            || self.key_file.file_name().is_none()
        {
            return Err("config_path_not_absolute");
        }
        if self.port == 0 {
            return Err("config_controller_port_invalid");
        }
        if self.tls_name.is_empty()
            || self.tls_name.len() > 253
            || ServerName::try_from(self.tls_name.as_str()).is_err()
        {
            return Err("config_controller_tls_name_invalid");
        }
        if nas_api::parse_pin(&self.sha256).is_none() {
            return Err("config_controller_pin_invalid");
        }
        if inventory::uuid(&self.site).as_deref() != Some(self.site.as_str()) {
            return Err("config_controller_site_invalid");
        }
        if !(1..=30).contains(&self.timeout_secs) {
            return Err("config_timeout_out_of_range");
        }
        if !(1..=MAX_PAGES).contains(&self.max_pages) {
            return Err("config_max_pages_out_of_range");
        }
        if !(2..=inventory::MAX_KEEP).contains(&self.keep_snapshots) {
            return Err("config_keep_snapshots_out_of_range");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Path {
    Sites,
    Clients { site: String, offset: usize },
}

/// A path that may be asked for. It can only be built by [`ApiPath::sites`] and
/// [`ApiPath::clients`]; there is no way to name any other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiPath(Path);

impl ApiPath {
    /// The site list (the first page).
    pub fn sites() -> Self {
        ApiPath(Path::Sites)
    }

    /// One page of one site's clients: `site` a lowercase hyphenated UUID, `offset` a multiple of
    /// 200 below [`inventory::MAX_CLIENTS`].
    pub fn clients(site: &str, offset: usize) -> Option<Self> {
        let canonical = inventory::uuid(site).filter(|s| s == site)?;
        (offset.is_multiple_of(PAGE_LIMIT) && offset < inventory::MAX_CLIENTS)
            .then_some(ApiPath(Path::Clients { site: canonical, offset }))
    }

    /// The path after [`BASE`].
    pub fn render(&self) -> String {
        match &self.0 {
            Path::Sites => format!("/sites?limit={PAGE_LIMIT}"),
            Path::Clients { site, offset } => format!("/sites/{site}/clients?offset={offset}&limit={PAGE_LIMIT}"),
        }
    }
}

/// The allow-list, as text: `/sites?limit=200` or
/// `/sites/<lowercase uuid>/clients?offset=<multiple of 200 below the client limit>&limit=200`.
pub fn allowed_path(p: &str) -> bool {
    if p == format!("/sites?limit={PAGE_LIMIT}") {
        return true;
    }
    let Some(rest) = p.strip_prefix("/sites/") else { return false };
    let Some((site, rest)) = rest.split_once("/clients?offset=") else { return false };
    let Some((offset, tail)) = rest.split_once('&') else { return false };
    let offset_ok = !offset.is_empty()
        && offset.len() <= 5
        && offset.bytes().all(|b| b.is_ascii_digit())
        && (offset == "0" || !offset.starts_with('0'))
        && offset.parse::<usize>().is_ok_and(|o| ApiPath::clients(site, o).is_some());
    offset_ok && tail == format!("limit={PAGE_LIMIT}")
}

/// A ready client for one controller.
pub struct Controller {
    cfg: ControllerConfig,
    tls: Arc<rustls::ClientConfig>,
    server_name: ServerName<'static>,
}

/// What one inventory read gave.
#[derive(Clone, Debug)]
pub struct InventoryRead {
    pub snapshot: Snapshot,
    /// The name and connection type of each client, from the same answer (no further call).
    pub labels: std::collections::BTreeMap<String, inventory::Label>,
    pub incomplete_addresses: std::collections::BTreeSet<String>,
    pub pages: u64,
    pub clients: u64,
}

impl Controller {
    pub fn new(cfg: &ControllerConfig) -> Result<Self, &'static str> {
        cfg.validate_base()?;
        let pin = nas_api::parse_pin(&cfg.sha256).ok_or("config_controller_pin_invalid")?;
        let server_name =
            ServerName::try_from(cfg.tls_name.clone()).map_err(|_| "config_controller_tls_name_invalid")?;
        Ok(Controller { cfg: cfg.clone(), tls: nas_api::pinned_name_config(pin)?, server_name })
    }

    pub fn config(&self) -> &ControllerConfig {
        &self.cfg
    }

    /// One `GET` of an allowed path, with the key read from the configured file.
    pub fn get(&self, path: &ApiPath) -> Result<Value, &'static str> {
        let key = crate::credential::load_key(&self.cfg.key_file)?;
        self.get_with(path, &key)
    }

    fn get_with(&self, path: &ApiPath, key: &Secret) -> Result<Value, &'static str> {
        let rendered = path.render();
        if !allowed_path(&rendered) {
            return Err("controller_path_not_allowed");
        }
        self.send(&format!("{BASE}{rendered}"), key)
    }

    /// One `GET` of a classic settings list, with the key read from the configured file.
    pub fn get_settings(&self, path: &SettingsPath) -> Result<Value, &'static str> {
        let rendered = path.render();
        if !allowed_settings_path(&rendered) {
            return Err("controller_path_not_allowed");
        }
        let key = crate::credential::load_key(&self.cfg.key_file)?;
        self.send(&rendered, &key)
    }

    /// One `GET` of a whole path already checked against an allow-list.
    fn send(&self, full: &str, key: &Secret) -> Result<Value, &'static str> {
        let deadline = Instant::now() + Duration::from_secs(self.cfg.timeout_secs);
        let addr = SocketAddr::new(self.cfg.address, self.cfg.port);
        let tcp =
            nas_api::connect_tcp(addr, self.cfg.bind_address, deadline.saturating_duration_since(Instant::now()))?;
        let conn =
            ClientConnection::new(Arc::clone(&self.tls), self.server_name.clone()).map_err(|_| "tls_setup_failed")?;
        let mut tls = rustls::StreamOwned::new(conn, nas_api::DeadlineStream::new(tcp, deadline));
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).map_err(|e| nas_api::tls_code(&e))?;
        }
        let host = nas_api::host_header(&self.cfg.address.to_string(), self.cfg.port);
        let mut request = Vec::with_capacity(256 + key.expose().len());
        request.extend_from_slice(format!("GET {full} HTTP/1.1\r\nHost: {host}\r\nX-API-Key: ").as_bytes());
        request.extend_from_slice(key.expose());
        request.extend_from_slice(
            b"\r\nAccept: application/json\r\nUser-Agent: spud-dns-fetch\r\nConnection: close\r\n\r\n",
        );
        let sent = tls.write_all(&request).and_then(|()| tls.flush());
        request.fill(0);
        std::hint::black_box(&request);
        sent.map_err(|e| nas_api::tls_code(&e))?;
        let body = read_response(&mut BufReader::new(&mut tls), MAX_BODY_BYTES);
        tls.conn.send_close_notify();
        let _ = tls.conn.complete_io(&mut tls.sock);
        let body = body?;
        let limits = strict::Limits::with_max_bytes(MAX_BODY_BYTES).max_depth(16);
        strict::parse(&body, &limits).map_err(|_| "controller_response_not_json")
    }

    /// Read the configured site's whole client list and sanitise it into a snapshot observed at
    /// `now()` (read after the last page, as the old job did).
    pub fn inventory(&self, now: &mut dyn FnMut() -> f64) -> Result<InventoryRead, &'static str> {
        self.inventory_with(now, false)
    }

    /// [`Controller::inventory`]; `labels` also reads each client's name and type from the same
    /// answer (for the device claims file). Off, nothing of it is computed.
    pub fn inventory_with(&self, now: &mut dyn FnMut() -> f64, labels: bool) -> Result<InventoryRead, &'static str> {
        let key = crate::credential::load_key(&self.cfg.key_file)?;
        let mut clients: Vec<Value> = Vec::new();
        let mut total: Option<i64> = None;
        for page in 0..self.cfg.max_pages {
            let offset = page * PAGE_LIMIT;
            let pages = page as u64 + 1;
            let path = ApiPath::clients(&self.cfg.site, offset).ok_or("controller_path_not_allowed")?;
            let answer = self.get_with(&path, &key)?;
            let (page_total, data) = check_page(&answer, offset)?;
            match total {
                None => {
                    if page_total as usize > self.cfg.max_pages * PAGE_LIMIT {
                        return Err("controller_inventory_too_large");
                    }
                    total = Some(page_total);
                }
                Some(t) if t != page_total => return Err("controller_inventory_changed"),
                Some(_) => {}
            }
            let got = data.len();
            clients.extend(data.iter().cloned());
            if clients.len() as i64 > page_total {
                return Err("controller_inventory_changed");
            }
            if clients.len() as i64 == page_total {
                let snapshot = inventory::snapshot(&clients, &self.cfg.site, now())?;
                let (labels, incomplete_addresses) = if labels {
                    (inventory::labels(&clients), inventory::incomplete_addresses(&clients))
                } else {
                    Default::default()
                };
                return Ok(InventoryRead { snapshot, labels, incomplete_addresses, pages, clients: clients.len() as u64 });
            }
            if got < PAGE_LIMIT {
                // A short page before the total: the list changed while it was read.
                return Err("controller_inventory_incomplete");
            }
        }
        Err("controller_inventory_incomplete")
    }
}

/// One page's checks: exactly `offset, limit, count, totalCount, data`, non-negative integers,
/// the offset asked for, `count` equal to the clients held, no more than the limit or 200.
fn check_page(v: &Value, offset: usize) -> Result<(i64, &Vec<Value>), &'static str> {
    const BAD: &str = "controller_page_invalid";
    let m = v.as_object().ok_or(BAD)?;
    let keys = ["offset", "limit", "count", "totalCount", "data"];
    if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
        return Err(BAD);
    }
    let int = |k: &str| py::int_in(m.get(k), 0, i64::MAX).ok_or(BAD);
    let (got_offset, limit, count, total) = (int("offset")?, int("limit")?, int("count")?, int("totalCount")?);
    let data = m.get("data").and_then(Value::as_array).ok_or(BAD)?;
    let n = data.len() as i64;
    if got_offset != offset as i64 || count != n || limit < n || n > PAGE_LIMIT as i64 || total < got_offset + n {
        return Err(BAD);
    }
    Ok((total, data))
}

fn io_code(e: &std::io::Error) -> &'static str {
    nas_api::tls_code(e)
}

/// One line ending in `\n`, at most `max` bytes, without the line end.
fn line(r: &mut impl BufRead, max: usize, budget: &mut usize) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    loop {
        let buf = r.fill_buf().map_err(|e| io_code(&e))?;
        if buf.is_empty() {
            return Err("controller_response_truncated");
        }
        let (take, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        out.extend_from_slice(buf.get(..take).unwrap_or_default());
        r.consume(take);
        if out.len() > max || out.len() > *budget {
            return Err("controller_http_invalid");
        }
        if done {
            *budget -= out.len();
            out.pop();
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(out);
        }
    }
}

fn read_exact_bounded(r: &mut impl Read, n: usize, out: &mut Vec<u8>) -> Result<(), &'static str> {
    let start = out.len();
    out.resize(start + n, 0);
    let mut filled = start;
    while filled < out.len() {
        match r.read(out.get_mut(filled..).unwrap_or_default()) {
            Ok(0) => return Err("controller_response_truncated"),
            Ok(k) => filled += k,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err("controller_response_truncated"),
            Err(e) => return Err(io_code(&e)),
        }
    }
    Ok(())
}

/// Read one HTTP/1.1 answer: a `200` status, then a body of at most `max_body` bytes delimited by
/// `Content-Length`, by chunks, or by the end of the connection. Any other status is a refusal.
pub fn read_response(r: &mut impl BufRead, max_body: usize) -> Result<Vec<u8>, &'static str> {
    const BAD: &str = "controller_http_invalid";
    let mut head_budget = MAX_HEAD_BYTES;
    let status_line = line(r, MAX_HEAD_BYTES, &mut head_budget)?;
    let status_line = std::str::from_utf8(&status_line).map_err(|_| BAD)?;
    let mut parts = status_line.splitn(3, ' ');
    let (version, code) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    let mut length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let h = line(r, MAX_HEAD_BYTES, &mut head_budget)?;
        if h.is_empty() {
            break;
        }
        let h = std::str::from_utf8(&h).map_err(|_| BAD)?;
        let (name, value) = h.split_once(':').ok_or(BAD)?;
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || value.len() > 12 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BAD);
            }
            let n: usize = value.parse().map_err(|_| BAD)?;
            if length.is_some_and(|l| l != n) {
                return Err(BAD);
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") || chunked {
                return Err(BAD);
            }
            chunked = true;
        }
    }
    match code {
        "200" => {}
        "401" | "403" => return Err("controller_http_unauthorized"),
        "404" => return Err("controller_http_not_found"),
        "429" => return Err("controller_http_rate_limited"),
        c if c.starts_with('5') => return Err("controller_http_server_error"),
        _ => return Err("controller_http_status"),
    }
    if chunked && length.is_some() {
        return Err(BAD);
    }
    let mut body = Vec::new();
    if let Some(n) = length {
        if n > max_body {
            return Err("controller_response_limit");
        }
        read_exact_bounded(r, n, &mut body)?;
    } else if chunked {
        let mut budget = MAX_HEAD_BYTES;
        loop {
            let size_line = line(r, 64, &mut budget)?;
            budget = MAX_HEAD_BYTES;
            let size_text = std::str::from_utf8(&size_line).map_err(|_| BAD)?;
            let size_text = size_text.split(';').next().unwrap_or_default().trim_matches([' ', '\t']);
            if size_text.is_empty() || size_text.len() > 8 {
                return Err(BAD);
            }
            let size = usize::from_str_radix(size_text, 16).map_err(|_| BAD)?;
            if size == 0 {
                // Trailers, then the empty line.
                while !line(r, MAX_HEAD_BYTES, &mut budget)?.is_empty() {}
                break;
            }
            if body.len() + size > max_body {
                return Err("controller_response_limit");
            }
            read_exact_bounded(r, size, &mut body)?;
            if !line(r, 2, &mut budget)?.is_empty() {
                return Err(BAD);
            }
        }
    } else {
        // Delimited by the end of the connection: a clean end (TLS close) only.
        let mut limited = r.take(max_body as u64 + 1);
        limited.read_to_end(&mut body).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => "controller_response_truncated",
            _ => io_code(&e),
        })?;
        if body.len() > max_body {
            return Err("controller_response_limit");
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "00000000-0000-4000-8000-000000000001";

    fn read(raw: &[u8], max: usize) -> Result<Vec<u8>, &'static str> {
        read_response(&mut BufReader::new(raw), max)
    }

    #[test]
    fn only_allowed_paths_can_be_named() {
        assert_eq!(ApiPath::sites().render(), "/sites?limit=200");
        let p = ApiPath::clients(SITE, 400).unwrap();
        assert_eq!(p.render(), format!("/sites/{SITE}/clients?offset=400&limit=200"));
        for ok in [ApiPath::sites(), ApiPath::clients(SITE, 0).unwrap(), p] {
            assert!(allowed_path(&ok.render()));
        }
        assert!(ApiPath::clients("00000000-0000-4000-8000-00000000000A", 0).is_none());
        assert!(ApiPath::clients("../../api/self", 0).is_none());
        assert!(ApiPath::clients(SITE, 7).is_none());
        assert!(ApiPath::clients(SITE, inventory::MAX_CLIENTS).is_none());
        for bad in [
            "/sites",
            "/sites?limit=201",
            "/sites/x/clients?offset=0&limit=200",
            &format!("/sites/{SITE}/clients?offset=00&limit=200"),
            &format!("/sites/{SITE}/clients?offset=1&limit=200"),
            &format!("/sites/{SITE}/clients?offset=0&limit=200&x=1"),
            &format!("/sites/{SITE}/devices?offset=0&limit=200"),
            &format!("/sites/{SITE}/clients/../../x?offset=0&limit=200"),
            "/api/auth/login",
        ] {
            assert!(!allowed_path(bad), "{bad}");
        }
    }

    #[test]
    fn only_the_three_settings_lists_can_be_named() {
        for (list, tail) in [
            (SettingsList::PortForwards, "rest/portforward"),
            (SettingsList::Settings, "get/setting"),
            (SettingsList::Networks, "rest/networkconf"),
        ] {
            let p = SettingsPath::new("default", list).unwrap();
            assert_eq!(p.render(), format!("/proxy/network/api/s/default/{tail}"));
            assert!(allowed_settings_path(&p.render()));
            assert!(!allowed_path(&p.render()));
        }
        for bad in ["Default", "de fault", "../x", "", &"a".repeat(33)] {
            assert!(SettingsPath::new(bad, SettingsList::Settings).is_none(), "{bad}");
        }
        for bad in [
            "/proxy/network/api/s/default/rest/portforward/1",
            "/proxy/network/api/s/default/set/setting/mgmt",
            "/proxy/network/api/s/default/rest/user",
            "/proxy/network/api/s/default/cmd/devmgr",
            "/proxy/network/api/s/default/get/setting?x=1",
            "/proxy/network/api/s/../rest/portforward",
            "/proxy/network/api/self",
            "/api/auth/login",
        ] {
            assert!(!allowed_settings_path(bad), "{bad}");
        }
        let v = |t: &str| strict::parse(t.as_bytes(), &strict::Limits::with_max_bytes(4096)).unwrap();
        assert_eq!(classic_data(&v(r#"{"meta":{"rc":"ok"},"data":[{}]}"#)).unwrap().len(), 1);
        for bad in [r#"{"meta":{"rc":"error","msg":"api.err.NoPermission"},"data":[]}"#, r#"{"data":[]}"#, r#"[]"#] {
            assert_eq!(classic_data(&v(bad)).unwrap_err(), "controller_settings_invalid");
        }
    }

    #[test]
    fn answers_are_read_within_bounds() {
        assert_eq!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", 10).unwrap(), b"{}");
        assert_eq!(
            read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1;x=y\r\n}\r\n0\r\n\r\n", 10)
                .unwrap(),
            b"{}"
        );
        assert_eq!(read(b"HTTP/1.1 200 OK\r\n\r\n[1]", 10).unwrap(), b"[1]");
        assert_eq!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n", 10), Err("controller_response_limit"));
        assert_eq!(read(b"HTTP/1.1 200 OK\r\n\r\n[1,2,3,4,5,6]", 10), Err("controller_response_limit"));
        assert_eq!(
            read(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n12345678\r\n8\r\n12345678\r\n0\r\n\r\n",
                10
            ),
            Err("controller_response_limit")
        );
        assert_eq!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}", 10), Err("controller_response_truncated"));
        assert_eq!(read(b"HTTP/1.1 401 Unauthorized\r\n\r\n", 10), Err("controller_http_unauthorized"));
        assert_eq!(read(b"HTTP/1.1 302 Found\r\n\r\n", 10), Err("controller_http_status"));
        assert_eq!(read(b"HTTP/1.1 502 Bad Gateway\r\n\r\n", 10), Err("controller_http_server_error"));
        assert_eq!(read(b"SSH-2.0-x\r\n\r\n", 10), Err("controller_http_invalid"));
        assert_eq!(
            read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}", 10),
            Err("controller_http_invalid")
        );
        let long = [b"HTTP/1.1 200 OK\r\nX: ".as_slice(), &[b'a'; MAX_HEAD_BYTES], b"\r\n\r\n"].concat();
        assert_eq!(read(&long, 10), Err("controller_http_invalid"));
    }

    #[test]
    fn pages_are_checked() {
        let page = |text: &str| strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(4096)).unwrap();
        let good = page(r#"{"offset":0,"limit":200,"count":1,"totalCount":3,"data":[{}]}"#);
        assert_eq!(check_page(&good, 0).unwrap().0, 3);
        assert!(check_page(&good, 200).is_err());
        for bad in [
            r#"{"offset":0,"limit":200,"count":2,"totalCount":3,"data":[{}]}"#,
            r#"{"offset":0,"limit":0,"count":1,"totalCount":3,"data":[{}]}"#,
            r#"{"offset":0,"limit":200,"count":1,"totalCount":0,"data":[{}]}"#,
            r#"{"offset":0,"limit":200,"count":1,"totalCount":true,"data":[{}]}"#,
            r#"{"offset":0,"limit":200,"count":1,"totalCount":3,"data":[{}],"x":1}"#,
            r#"{"offset":0,"limit":200,"count":1,"totalCount":3}"#,
        ] {
            assert_eq!(check_page(&page(bad), 0).unwrap_err(), "controller_page_invalid", "{bad}");
        }
    }

    #[test]
    fn configuration_is_checked() {
        let base = format!(
            r#"{{"address":"192.0.2.1","tls_name":"controller.example.test","sha256":"{}","site":"{SITE}","key_file":"/run/credentials/x/controller-key"}}"#,
            "ab".repeat(32)
        );
        let cfg: ControllerConfig = serde_json::from_str(&base).unwrap();
        cfg.validate().unwrap();
        assert_eq!((cfg.port, cfg.timeout_secs, cfg.max_pages, cfg.keep_snapshots), (443, 8, 2, 8));
        for (from, to, code) in [
            ("ab", "AB", "config_controller_pin_invalid"),
            (SITE, "site-a", "config_controller_site_invalid"),
            ("controller.example.test", "a b", "config_controller_tls_name_invalid"),
            ("/run/credentials/x/controller-key", "controller-key", "config_path_not_absolute"),
        ] {
            let cfg: ControllerConfig = serde_json::from_str(&base.replacen(from, to, 1)).unwrap();
            assert_eq!(cfg.validate(), Err(code));
        }
        assert!(serde_json::from_str::<ControllerConfig>(&base.replace("}", r#","password":"x"}"#)).is_err());
    }
}
