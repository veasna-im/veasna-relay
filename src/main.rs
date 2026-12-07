use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing_subscriber::{EnvFilter, prelude::*};
use veasna_relay::{Config, access::parse_endpoint_id, server};

/// A small, access-controlled iroh relay for Veasna apps and agents.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Cli {
    /// Path to the TOML config file.
    #[arg(long, short, env = "VEASNA_RELAY_CONFIG", global = true)]
    config: Option<PathBuf>,
    /// Local development mode: plain HTTP on 127.0.0.1:3340, open access (ignores --config).
    #[arg(long)]
    dev: bool,
    /// Log as JSON lines.
    #[arg(long, env = "VEASNA_RELAY_LOG_JSON")]
    log_json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the relay (the default).
    Run,
    /// Check the config file and endpoint list, then exit.
    CheckConfig,
    /// Normalize an endpoint ID (hex or base32) and print both forms.
    EndpointId { id: String },
    /// Query a running relay's /healthz and exit 0 when it answers (for container health checks).
    Healthcheck {
        #[arg(long, default_value = "127.0.0.1:9091")]
        addr: SocketAddr,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.log_json);
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging(json: bool) {
    let filter = EnvFilter::try_from_env("VEASNA_RELAY_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info,iroh_relay=warn"));
    let registry = tracing_subscriber::registry().with(filter);
    if json {
        registry
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(std::io::stderr),
            )
            .init();
    } else {
        registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
                    .with_writer(std::io::stderr),
            )
            .init();
    }
}

fn load_config(cli: &Cli) -> Result<Config> {
    if cli.dev {
        tracing::warn!("--dev: open relay on 127.0.0.1:3340 over plain HTTP; do not expose this");
        return Ok(Config::dev());
    }
    match &cli.config {
        Some(path) => Config::load(path),
        None => bail!("no config file: pass --config <file> (or --dev for local testing)"),
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Some(Command::EndpointId { ref id }) => {
            let id = parse_endpoint_id(id)?;
            let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
            println!("{id}\n{hex}");
            Ok(())
        }
        Some(Command::Healthcheck { addr }) => healthcheck(addr),
        Some(Command::CheckConfig) => {
            let cfg = load_config(&cli)?;
            veasna_relay::cert::check_config_certs(&cfg)?;
            veasna_relay::files::check_config_files(&cfg.files)?;
            let source = veasna_relay::reload::ListSource::from_access(&cfg.access);
            let n = source.load()?.len();
            println!(
                "config OK: access mode {}, {n} local listed endpoint(s), quic {}",
                cfg.access.mode,
                if cfg.quic_enabled() { "on" } else { "off" }
            );
            Ok(())
        }
        Some(Command::Run) | None => {
            let cfg = load_config(&cli)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("tokio runtime")?;
            rt.block_on(async {
                let relay = server::start(&cfg).await?;
                relay.run_until_shutdown().await
            })
        }
    }
}

/// Minimal HTTP/1.1 GET so distroless images need no curl.
fn healthcheck(addr: SocketAddr) -> Result<()> {
    let timeout = Duration::from_secs(3);
    let mut s = TcpStream::connect_timeout(&addr, timeout).with_context(|| format!("connect {addr}"))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut buf = Vec::new();
    s.take(64 * 1024).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    if text.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        bail!("unhealthy: {}", text.lines().next().unwrap_or("no response"))
    }
}
