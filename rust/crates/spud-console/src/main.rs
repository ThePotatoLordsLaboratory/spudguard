//! Authenticated read-only loopback console. Integration supplies live stores separately.
#![forbid(unsafe_code)]
use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(long)]
    config: std::path::PathBuf,
    #[arg(long)]
    check: bool,
    /// Serve built-in sample data, labelled as such on every page. For previewing the screens only.
    /// No file of this machine's is shown: the config's are left out, a flag that names one is refused.
    #[arg(long, conflicts_with_all = ["shadow_dir", "traffic_snapshot"])]
    demo: bool,
    /// Show a `spudd --shadow` output directory (absolute path), read-only.
    /// Overrides `shadow_dir` in the config file.
    #[arg(long)]
    shadow_dir: Option<std::path::PathBuf>,
    /// Display a private spud-traffic-report snapshot; never starts a capture or listener.
    #[arg(long)]
    traffic_snapshot: Option<std::path::PathBuf>,
    /// Print one sign-in ticket for the phone (one use, three minutes) from the config's
    /// `operator_store`, then exit. Starts nothing and listens on nothing. Run it on the
    /// manager's machine, over SSH, as the console's account.
    #[arg(long, group = "drawn", conflicts_with_all = ["check", "demo", "shadow_dir", "traffic_snapshot", "sign_out_everywhere"])]
    mint_ticket: bool,
    /// With `--mint-ticket`: what to call the device this ticket signs in (1 to 40 characters).
    /// Settings lists the signed-in devices by these names. Without it: "device".
    #[arg(long, requires = "mint_ticket")]
    label: Option<String>,
    /// With `--mint-ticket`: also draw the sign-in page's address as a QR code, with the address,
    /// the device's name and how long the ticket lasts. The ticket itself is never in the code.
    /// With `--init-admin-totp`: draw the new secret as a code for an authenticator app to read.
    #[arg(long, requires = "drawn")]
    qr: bool,
    /// Set the admin key: read one from standard input (12 characters or more) and put its hash
    /// in the config's `admin_key_file`, then exit. Never over another without `--force`.
    #[arg(long, conflicts_with_all = ["check", "demo", "shadow_dir", "traffic_snapshot", "sign_out_everywhere", "mint_ticket", "init_admin_totp"])]
    init_admin_key: bool,
    /// Make a new authenticator secret in the config's `admin_totp_file`, show it once, then
    /// exit. Never over another without `--force`.
    #[arg(long, group = "drawn", conflicts_with_all = ["check", "demo", "shadow_dir", "traffic_snapshot", "sign_out_everywhere", "mint_ticket"])]
    init_admin_totp: bool,
    /// With `--init-admin-key`: make the key instead of reading one, and show it once.
    #[arg(long, requires = "init_admin_key")]
    generate: bool,
    /// With `--init-admin-key` or `--init-admin-totp`: replace the one there is.
    #[arg(long)]
    force: bool,
    /// End every phone sign-in in the config's `operator_store` (a lost phone), then exit.
    #[arg(long, conflicts_with_all = ["check", "demo", "shadow_dir", "traffic_snapshot"])]
    sign_out_everywhere: bool,
}
/// Completes when the console is asked to stop: Ctrl-C, or on Unix the SIGTERM of `systemctl stop`.
/// Call it inside the runtime before listening: the SIGTERM handler is set at the call. Without a
/// handler that signal keeps its own effect, and the other one still stops the console cleanly.
fn shutdown_signal() -> impl Future<Output = ()> + Send + 'static {
    #[cfg(unix)]
    let terminated = {
        use tokio::signal::unix::{SignalKind, signal};
        let handler = signal(SignalKind::terminate())
            .inspect_err(|_| tracing::warn!(code = "sigterm_handler_unavailable", "console_signals"))
            .ok();
        async move {
            if let Some(mut handler) = handler
                && handler.recv().await.is_some()
            {
                return;
            }
            std::future::pending().await
        }
    };
    #[cfg(not(unix))]
    let terminated = std::future::pending::<()>();
    async move {
        let interrupted = async {
            if tokio::signal::ctrl_c().await.is_err() {
                tracing::warn!(code = "interrupt_handler_unavailable", "console_signals");
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = interrupted => {}
            () = terminated => {}
        }
    }
}
fn main() -> std::process::ExitCode {
    if let Some(exit) = spud_console::network_reader_entry() {
        return exit;
    }
    let _ = tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let args = Args::parse();
    let result = (|| -> Result<(), spud_console::error::ConsoleError> {
        let cfg = spud_console::server::Config::load(&args.config)?;
        if args.mint_ticket || args.sign_out_everywhere {
            // The live console's operator store; nothing else is opened.
            let store = cfg.operator_store.as_ref().ok_or(spud_console::error::ConsoleError::new(400, "operator_store_not_set"))?;
            if args.mint_ticket {
                use spud_console::{operator, phone};
                let seconds = operator::TICKET_SECONDS;
                let label = args.label.as_deref().map(operator::device_label).transpose()?;
                let ticket = phone::mint_ticket_for(store, spud_console::api::system_clock(), seconds, label.as_deref())?;
                if args.qr {
                    let url = phone::sign_in_url(cfg.bind, cfg.public_host.as_deref());
                    let colour = std::io::IsTerminal::is_terminal(&std::io::stdout());
                    print!("{}", phone::ticket_sheet(&url, label.as_deref(), seconds, &ticket, colour).as_str());
                } else {
                    println!("{}", ticket.as_str());
                }
            } else {
                let ended = spud_console::phone::sign_out_everywhere_relayed(store, cfg.change_inbox.as_deref(), spud_console::api::system_clock())?;
                println!("{ended} sign-in(s) ended");
            }
            return Ok(());
        }
        if args.init_admin_key || args.init_admin_totp {
            use spud_console::admin;
            let colour = std::io::IsTerminal::is_terminal(&std::io::stdout());
            let said = if args.init_admin_totp {
                admin::init_totp(cfg.admin_totp_file.as_deref(), args.force, args.qr, colour)?
            } else if args.generate {
                admin::init_key(cfg.admin_key_file.as_deref(), args.force, admin::KeySource::Generate)?
            } else {
                admin::init_key_typed(cfg.admin_key_file.as_deref(), args.force)?
            };
            print!("{}", said.as_str());
            return Ok(());
        }
        // Sign-in serves the live console only (`spudd console`); this program serves the others.
        if cfg.operator_store.is_some() {
            return Err(spud_console::error::ConsoleError::new(400, "sign_in_is_for_the_live_console"));
        }
        let token = cfg.token()?;
        // Opening validates the directory too, so `--check` refuses a bad one.
        let shadow = match args.shadow_dir.as_ref().or(cfg.shadow_dir.as_ref()) {
            Some(dir) if !args.demo => Some(
                spud_console::shadow::ShadowDir::open(dir, cfg.census_file.clone())
                    .map_err(|e| spud_console::error::ConsoleError::new(503, e.code()))?,
            ),
            _ => None,
        };
        if let Some(path) = &args.traffic_snapshot {
            spud_console::traffic::TrafficFile(path.clone()).read()?;
        }
        if args.check {
            return Ok(());
        }
        // Never for the demo: these are the machine's own files.
        let with_file_sources = |mut views: spud_console::sources::Views| {
            views.network_summary_dir.clone_from(&cfg.network_summary_dir);
            // Offline IP databases, read once here; never a network lookup.
            views = views.with_geoip_dir(cfg.geoip_dir.as_deref());
            if let Some(path) = &args.traffic_snapshot {
                views.traffic = std::sync::Arc::new(spud_console::traffic::TrafficFile(path.clone()));
            }
            views
        };
        let router = if let Some(shadow) = shadow {
            // Recorded replay output only, behind the same guard, loopback bind and headers.
            let mut api = shadow.api(spud_console::api::system_clock());
            api.config = std::sync::Arc::new(cfg.opt_in((*api.config).clone()));
            spud_console::server::router_with_views(
                api,
                token,
                cfg.bind,
                spud_console::server::CasePageMode::OfflineSnapshot,
                with_file_sources(shadow.views()),
            )?
        } else if args.demo {
            // Sample data only, behind the same guard, loopback bind and headers. The opt-in pages,
            // the network summaries and the traffic snapshot stay off: they would show the owner's
            // own files under the sample-data banner.
            let api = spud_console::api::Api {
                config: std::sync::Arc::new(Default::default()),
                cases: std::sync::Arc::new(spud_console::fixtures::FixtureCaseStore::demo()),
                telemetry: std::sync::Arc::new(spud_console::telemetry::NoFeeds),
                clock: spud_console::api::system_clock(),
            };
            spud_console::server::router_with_views(
                api,
                token,
                cfg.bind,
                spud_console::server::CasePageMode::OfflineSnapshot,
                spud_console::fixtures::demo_views(),
            )?
        } else {
            let api = spud_console::api::Api {
                config: std::sync::Arc::new(cfg.opt_in(Default::default())),
                cases: std::sync::Arc::new(spud_console::cases::Unconfigured),
                telemetry: std::sync::Arc::new(spud_console::telemetry::NoFeeds),
                clock: spud_console::api::system_clock(),
            };
            // Everything not wired shows as unavailable. Only the rule census can be read today.
            let mut views = spud_console::sources::Views::unwired();
            if let Some(path) = &cfg.census_file {
                views.coverage = std::sync::Arc::new(spud_console::census::CensusFile::new(path.clone()));
            }
            spud_console::server::router_with_views(
                api,
                token,
                cfg.bind,
                spud_console::server::CasePageMode::Disabled,
                with_file_sources(views),
            )?
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(2)
            .enable_all()
            .build()
            .map_err(|_| spud_console::error::ConsoleError::new(503, "runtime_unavailable"))?;
        runtime.block_on(async {
            let shutdown = shutdown_signal();
            let listener = tokio::net::TcpListener::bind(cfg.bind)
                .await
                .map_err(|_| spud_console::error::ConsoleError::new(503, "bind_failed"))?;
            spud_console::server::serve_until(listener, router, shutdown).await
        })
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(code = e.code(), "console_failed");
            std::process::ExitCode::from(2)
        }
    }
}
