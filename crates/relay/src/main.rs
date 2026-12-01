//! The `snailfish-relay` command.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use snailfish_relay::core::{Config, OpenError, Quotas, Relay};
use snailfish_relay::http::router;
use snailfish_relay::logging::{self, Format};
use snailfish_relay::ops;

#[derive(Parser)]
#[command(name = "snailfish-relay", version)]
struct Cli {
    /// The data directory.
    #[arg(long, global = true, env = "SNAILFISH_DATA")]
    data: Option<PathBuf>,
    /// The authority that request signatures cover, for example
    /// `sync.example.net` or `relay.example.ts.net:8443`.
    #[arg(long, global = true, env = "SNAILFISH_AUTHORITY")]
    authority: Option<String>,
    /// The origin of the user page. The default is `https://` and the
    /// authority. Its host must be a domain name (`WebAuthn`).
    #[arg(long, global = true, env = "SNAILFISH_ORIGIN")]
    origin: Option<String>,
    /// The `secrets` directory with `session.key`. The default is the
    /// directory `secrets` beside the data directory. Backups do not copy it.
    #[arg(long, global = true, env = "SNAILFISH_SECRETS")]
    secrets: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the relay.
    Serve(ServeArgs),
    /// Set the quotas of one user. A value that is not given goes back to
    /// the default of `serve`.
    Quota {
        /// The user name.
        user: String,
        /// The most spaces of the tenant.
        #[arg(long)]
        spaces: Option<u64>,
        /// The most stored change bytes of each space.
        #[arg(long)]
        space_bytes: Option<u64>,
    },
    /// Check the health route of a running relay. Exit 0 if it answers
    /// 200. The container image has no curl, so its HEALTHCHECK uses this.
    Health {
        /// The health URL: `http://` with an IP address or host and a port.
        #[arg(long, default_value = "http://127.0.0.1:8080/v1/health")]
        url: String,
    },
    /// Manage users.
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Copy the data directory with the SQLite online backup API, while the
    /// relay runs. The relay refuses space creation until it ends.
    Backup {
        /// The backup directory. It must be empty or absent.
        dir: PathBuf,
    },
    /// Restore a backup into the data directory. Stop the relay first. Each
    /// restored space goes on restore hold.
    Restore {
        /// The backup directory.
        dir: PathBuf,
        /// Delete the relay data in the data directory first.
        #[arg(long)]
        replace: bool,
    },
    /// Print the restore hold of a space: the device reports and the repair
    /// sessions. Changes nothing.
    HoldStatus {
        /// The user name.
        user: String,
        /// The log ID text.
        log: String,
    },
    /// Print the storage of a space: the usage against the quota, the stub
    /// count and bytes, and the frontier. Changes nothing.
    SpaceStatus {
        /// The user name.
        user: String,
        /// The log ID text.
        log: String,
    },
    /// Manage spaces.
    Space {
        #[command(subcommand)]
        action: SpaceAction,
    },
    /// End the restore hold of a space.
    ReleaseHold {
        /// The user name.
        user: String,
        /// The log ID text.
        log: String,
        /// Release also while a device is "not repaired". The release can
        /// lose changes that only its app database holds.
        #[arg(long)]
        force: bool,
    },
}

/// The options of `serve`.
#[derive(clap::Args)]
struct ServeArgs {
    /// The address to listen on.
    #[arg(long, env = "SNAILFISH_LISTEN", default_value = "127.0.0.1:8080")]
    listen: String,
    /// The most spaces of each tenant ([QTA-5]).
    #[arg(long, env = "SNAILFISH_MAX_SPACES", default_value_t = Quotas::default().max_spaces)]
    max_spaces: u64,
    /// The most stored change bytes of each space ([QTA-1]).
    #[arg(long, env = "SNAILFISH_SPACE_BYTES", default_value_t = Quotas::default().space_bytes)]
    space_bytes: u64,
    /// The hosts that a user webhook may name, separated by commas.
    /// Empty turns webhooks off ([USR-8]).
    #[arg(
        long,
        env = "SNAILFISH_WEBHOOK_HOSTS",
        value_delimiter = ',',
        default_value = ""
    )]
    webhook_hosts: Vec<String>,
    /// The security record reserve of each space in bytes ([STO-15]).
    #[arg(long, env = "SNAILFISH_SECURITY_RESERVE", default_value_t = snailfish_relay::core::SECURITY_RESERVE)]
    security_reserve: u64,
    /// The reverse proxy addresses whose `X-Forwarded-For` header names
    /// the client address of the rate limit, separated by commas
    /// (`PROTOCOL.md` 12.6).
    #[arg(
        long,
        env = "SNAILFISH_TRUSTED_PROXY",
        value_delimiter = ',',
        default_value = ""
    )]
    trusted_proxy: Vec<String>,
    /// The address of the metrics listener, for example `127.0.0.1:9464`.
    /// Empty turns the metrics off. Do not expose it through the proxy
    /// (DESIGN.md "Monitoring and alerting").
    #[arg(long, env = "SNAILFISH_METRICS_LISTEN", default_value = "")]
    metrics_listen: String,
    /// The log filter in the `tracing` `EnvFilter` syntax, for example
    /// `debug` (DESIGN.md "Logging").
    #[arg(long, env = "SNAILFISH_LOG", default_value = logging::DEFAULT_FILTER)]
    log: String,
    /// The log line format.
    #[arg(long, env = "SNAILFISH_LOG_FORMAT", value_enum, default_value_t = Format::Text)]
    log_format: Format,
}

impl ServeArgs {
    /// Set the serve options in `c`.
    fn apply(self, c: &mut Config) -> Result<(), String> {
        c.quotas = Quotas {
            max_spaces: self.max_spaces,
            space_bytes: self.space_bytes,
        };
        c.webhook_hosts = self.webhook_hosts;
        c.security_reserve = self.security_reserve;
        c.trusted_proxies = parse_proxies(&self.trusted_proxy)?;
        Ok(())
    }
}

#[derive(Subcommand)]
enum SpaceAction {
    /// Delete a space of a user and keep its deletion marker. Devices keep
    /// their logs, and an import makes the space again.
    Delete {
        /// The user name.
        user: String,
        /// The log ID text.
        log: String,
    },
}

#[derive(Subcommand)]
enum UserAction {
    /// Create a user and its tenant, and print a one-time invite link.
    Add {
        /// The user name.
        name: String,
    },
    /// Print a new invite link for a user. It removes the passkeys and the
    /// browser sessions of the user, and an unused older link.
    Invite {
        /// The user name.
        name: String,
    },
    /// Print each user with its internal tenant ID, the label of the
    /// per-tenant storage metric.
    List,
}

/// `snailfish-relay space`: the operator commands of one space. They need
/// no authority.
fn space_command(cfg: Config, action: SpaceAction) -> ExitCode {
    match action {
        SpaceAction::Delete { user, log } => {
            match Relay::open(cfg).and_then(|r| r.operator_delete(&user, &log)) {
                Ok(true) => {
                    println!("deleted: {log}");
                    ExitCode::SUCCESS
                }
                Ok(false) => fail(&format!("{user} holds no space {log}")),
                Err(e) => fail(&e.to_string()),
            }
        }
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("snailfish-relay: {msg}");
    ExitCode::FAILURE
}

/// A failure of `serve`, after the log starts.
fn fatal(msg: &str) -> ExitCode {
    tracing::error!("{msg}");
    ExitCode::FAILURE
}

const NEED_AUTHORITY: &str =
    "set --authority or SNAILFISH_AUTHORITY: the relay does not start without it";

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Health { url } = &cli.command {
        return match health(url) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e),
        };
    }
    let Some(data) = cli.data else {
        return fail("set --data or SNAILFISH_DATA");
    };
    let authority = cli.authority.filter(|a| !a.is_empty());
    let config = |authority: &str| {
        let mut c = Config::new(data.clone(), authority);
        if let Some(o) = &cli.origin {
            c.origin.clone_from(o);
        }
        if let Some(s) = &cli.secrets {
            c.secrets_dir.clone_from(s);
        }
        c
    };
    match cli.command {
        Command::User { action } => user_command(authority.as_deref(), &config, action),
        Command::Quota {
            user,
            spaces,
            space_bytes,
        } => {
            // The quota command needs no authority.
            match Relay::open(config("unused.invalid"))
                .and_then(|r| r.set_quotas(&user, spaces, space_bytes))
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(&e.to_string()),
            }
        }
        Command::Space { action } => space_command(config("unused.invalid"), action),
        Command::Health { .. } => ExitCode::SUCCESS,
        Command::Backup { dir } => match ops::backup(&data, &dir) {
            Ok(s) => {
                println!("backup: {} tenants, {} spaces", s.tenants, s.spaces);
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e.to_string()),
        },
        Command::Restore { dir, replace } => {
            match ops::restore(&data, &dir, replace, snailfish_relay::core::system_time()) {
                Ok(s) => {
                    println!("restore: {} tenants", s.tenants);
                    for log in &s.held {
                        println!("on hold: {log}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        Command::HoldStatus { user, log } => match ops::hold_report(&data, &user, &log) {
            Ok(r) => {
                print!("{r}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e.to_string()),
        },
        Command::SpaceStatus { user, log } => match ops::space_status(&data, &user, &log) {
            Ok(r) => {
                print!("{r}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e.to_string()),
        },
        Command::ReleaseHold { user, log, force } => {
            match ops::release_hold(&data, &user, &log, force) {
                Ok(r) => {
                    print!("{r}");
                    println!("released: {log}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        Command::Serve(args) => {
            if let Err(e) = logging::init(&args.log, args.log_format) {
                return fail(&e);
            }
            let Some(a) = authority else {
                return fatal(NEED_AUTHORITY);
            };
            let mut c = config(&a);
            let listen = args.listen.clone();
            let metrics = args.metrics_listen.clone();
            if let Err(e) = args.apply(&mut c) {
                return fatal(&e);
            }
            serve(c, &listen, &metrics).await
        }
    }
}

/// The addresses of `--trusted-proxy`. Empty entries come from an empty
/// comma list.
fn parse_proxies(list: &[String]) -> Result<Vec<std::net::IpAddr>, String> {
    list.iter()
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.parse()
                .map_err(|_| format!("--trusted-proxy: {p} is not an IP address"))
        })
        .collect()
}

/// `user add` and `user invite`: print the invite link.
fn user_command(
    authority: Option<&str>,
    config: &dyn Fn(&str) -> Config,
    action: UserAction,
) -> ExitCode {
    // An invite link names the origin of the user page. `list` needs no
    // authority.
    let a = match (authority, &action) {
        (Some(a), _) => a,
        (None, UserAction::List) => "unused.invalid",
        (None, _) => {
            return fail(
                "set --authority or SNAILFISH_AUTHORITY: the relay does not start without it",
            );
        }
    };
    let made = Relay::open(config(a)).and_then(|r| match action {
        UserAction::Add { name } => r.add_user(&name).and_then(|_| r.invite(&name)),
        UserAction::Invite { name } => r.invite(&name),
        UserAction::List => r.users().map(|u| {
            u.iter()
                .map(|(name, id)| format!("{name} {id}"))
                .collect::<Vec<_>>()
                .join("\n")
        }),
    });
    match made {
        Ok(link) => {
            println!("{link}");
            ExitCode::SUCCESS
        }
        Err(OpenError::UserExists) => fail("a user with this name exists"),
        Err(e) => fail(&e.to_string()),
    }
}

async fn serve(config: Config, listen: &str, metrics: &str) -> ExitCode {
    // Held until the process ends, so `restore` cannot run beside it.
    let _lock = match ops::serve_lock(&config.data_dir) {
        Ok(l) => l,
        Err(e) => return fatal(&e.to_string()),
    };
    let relay = match Relay::open(config) {
        Ok(r) => r,
        Err(e) => return fatal(&e.to_string()),
    };
    if let Err(e) = relay.sweep() {
        return fatal(&e.to_string());
    }
    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => return fatal(&format!("cannot listen: {e}")),
    };
    // A container stop sends SIGTERM, and a terminal sends SIGINT.
    let shutdown = async {
        let term = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = term => {}
        }
    };
    if !metrics.is_empty() {
        let ml = match tokio::net::TcpListener::bind(metrics).await {
            Ok(l) => l,
            Err(e) => return fatal(&format!("cannot listen for metrics: {e}")),
        };
        let app = snailfish_relay::http::metrics_router(relay.clone());
        tokio::spawn(async move {
            if let Err(e) = axum::serve(ml, app).await {
                tracing::error!(error = %e, "the metrics listener failed");
            }
        });
    }
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        listen = %listener.local_addr().map_or_else(|_| listen.to_owned(), |a| a.to_string()),
        metrics_listen = metrics,
        webhooks = !relay.config().webhook_hosts.is_empty(),
        "relay started"
    );
    tokio::spawn(snailfish_relay::webhook::run(relay.clone()));
    let app = router(relay).into_make_service_with_connect_info::<std::net::SocketAddr>();
    match axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
    {
        Ok(()) => {
            tracing::info!("relay stopped");
            ExitCode::SUCCESS
        }
        Err(e) => fatal(&format!("server error: {e}")),
    }
}

/// One `GET` of a plain HTTP health URL, with a 5 second limit.
fn health(url: &str) -> Result<(), String> {
    use std::io::{Read as _, Write as _};
    let rest = url
        .strip_prefix("http://")
        .ok_or("the health URL must start with http://")?;
    let (host, path) = rest
        .split_once('/')
        .map_or((rest, "/"), |(h, _)| (h, &rest[h.len()..]));
    let timeout = std::time::Duration::from_secs(5);
    let addr = std::net::ToSocketAddrs::to_socket_addrs(host)
        .map_err(|e| format!("health: {e}"))?
        .next()
        .ok_or("health: no address")?;
    let mut s =
        std::net::TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("health: {e}"))?;
    s.set_read_timeout(Some(timeout))
        .map_err(|e| format!("health: {e}"))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| format!("health: {e}"))?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head)
        .map_err(|e| format!("health: {e}"))?;
    if head.starts_with(b"HTTP/1.1 200") {
        Ok(())
    } else {
        Err(format!("health: {}", String::from_utf8_lossy(&head)))
    }
}
