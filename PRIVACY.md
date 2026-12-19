# SpudGuard privacy and data-handling policy

SpudGuard is self-hosted, open-source Linux and home-network security monitoring software. It runs on hardware you control with **no cloud account, no telemetry, no analytics, and no automatic phone-home**.

## What stays local by default

With default settings, **zero data leaves your network**:

- **Sensor and manager state** is stored locally in SQLite databases and private files under owner-only permissions (`0700` directories, `0600` files, `O_NOFOLLOW` open checks).
- **Web dashboard (`spud-console`)** binds to loopback (`127.0.0.1`), requires a signed-in session, sets `Cache-Control: no-store` on private pages, and loads zero third-party scripts, fonts, or trackers.
- **No usage analytics or crash reporting** is built into any SpudGuard binary.
- **Secrets** (signing keys, API keys, OAuth tokens, notification tokens) are stored only in owner-only `0600` files referenced by path — never inline in shared config files or environment variables — and are redacted from logs, console exports, and OTLP telemetry.

## Encryption in transit and at rest

- **In transit:** Sensor-to-gateway uplinks use mutual TLS (TLS 1.3 via `rustls`), outbound notifications and webhooks require TLS 1.3 with redirects disabled, and optional remote repair doors use pinned OpenSSH forced commands.
- **At rest:** SQLite databases and backup bundles are protected by OS file permissions (`0600`/`0700`), **not application-level database encryption**. Enable OS full-disk encryption (such as LUKS) on your manager, gateway, sensor, and off-box backup storage if physical disk theft is in your threat model.

## Optional outbound connections (all off by default)

Data leaves your machine only when you explicitly configure or run one of these optional features:

| Optional feature | Destination | What is sent | Controls |
|---|---|---|---|
| **Cloud AI API / OAuth review** | The provider you choose (OpenAI, Gemini, Claude, OpenRouter, etc.) | Redacted security case summaries and prompts for advice only | Off by default; local-only models or No-AI mode send nothing |
| **Push notifications (`spud-notify`)** | `https://ntfy.sh` or your own self-hosted `ntfy` server | Short alert summaries over TLS 1.3 | Off by default; host labels are refused on public `ntfy.sh` |
| **Release update checks (`spudctl update`)** | GitHub Releases (`github.com`) | Read-only HTTPS version/tarball download requests | Manual by default (`auto_update` off); Ed25519 signature + SHA-256 verified |
| **Community case sharing** | Manual GitHub issue / PR you submit yourself | Locally scrubbed case bundle you inspect first | Never automatic; review every exported file before posting |

## Data retention and deletion

Because SpudGuard has no central server or user accounts, you control retention and deletion directly on your own machines:

- Configure manager case/archive retention and optional sensor black-box size caps in your local config files.
- To revoke dashboard access, lock Admin Mode, sign out, or revoke tickets/sessions in `operator.sqlite`.
- To delete all local data, stop the SpudGuard services and remove your local state directories (or follow [installer/README.md](installer/README.md) for receipt-checked removal).

See [SECURITY.md](SECURITY.md) for vulnerability reporting and trust boundaries, and [README.md](README.md) for architecture and setup.
