use clap::Parser;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{signal, SignalKind};
use tracing_subscriber::EnvFilter;

mod auth;
mod call_store;
mod config;
mod db;
mod handoff;
mod lifecycle;
#[cfg(test)]
mod lifecycle_tests;
mod peers;
mod push;
#[cfg(test)]
mod restore_tests;
mod server;
mod sip;

#[derive(Parser)]
#[command(name = "aria-gateway", about = "Aria SIP Push Gateway")]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "gateway.toml")]
    config: String,

    /// Override listen address
    #[arg(long)]
    listen: Option<String>,

    /// Start even with a missing, placeholder or short JWT secret. For local
    /// development and tests only; never in production. Also enabled by
    /// ARIA_GATEWAY_INSECURE_DEV_SECRET=1.
    #[arg(long)]
    insecure_dev_secret: bool,
}

/// How long stopping waits for queued call state to be written.
const SHUTDOWN_FLUSH: Duration = Duration::from_secs(3);

/// Env var equivalent of `--insecure-dev-secret`.
const INSECURE_DEV_SECRET_ENV: &str = "ARIA_GATEWAY_INSECURE_DEV_SECRET";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    sip::transport::install_default_crypto_provider();

    // Installed first: as a container's PID 1 the process would otherwise
    // ignore SIGTERM and be killed with call state still unwritten.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let cli = Cli::parse();
    let config = config::GatewayConfig::load(&cli.config)?;

    if let Err(e) = config.auth.check_jwt_secret() {
        let override_env = std::env::var(INSECURE_DEV_SECRET_ENV)
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        if cli.insecure_dev_secret || override_env {
            tracing::warn!(
                "INSECURE: {e} — starting anyway because the dev override is set. \
                 Anyone who knows this secret can mint tokens for any user."
            );
        } else {
            anyhow::bail!(
                "refusing to start: {e}. Set auth.secret to a random value of at least \
                 {} characters (e.g. `openssl rand -hex 32`). For local development only, \
                 pass --insecure-dev-secret or set {INSECURE_DEV_SECRET_ENV}=1.",
                config::MIN_JWT_SECRET_LEN
            );
        }
    }

    let listen_addr = cli.listen.unwrap_or_else(|| config.server.listen.clone());

    tracing::info!("Aria Push Gateway v{}", env!("CARGO_PKG_VERSION"));
    tracing::info!("Public URL: {}", config.server.public_url);

    // Held for the life of the process, and taken before anything acts.
    let _database_lock = db::Database::lock_exclusive(&config.database.url)
        .map_err(|e| anyhow::anyhow!("refusing to start: {e}"))?;

    // Initialize database
    let db = db::Database::connect(&config.database.url).await?;
    tracing::info!("Database ready");

    let peers = config
        .peers
        .iter()
        .map(peers::Peer::open)
        .collect::<anyhow::Result<Vec<_>>>()
        .map_err(|e| anyhow::anyhow!("refusing to start: [[peers]]: {e}"))?;
    for peer in &peers {
        tracing::info!(url = %peer.url, "Peer gateway");
    }

    // Initialize SIP proxy manager
    let trusted_sources = config
        .sip
        .resolve_trusted_sources()
        .map_err(|e| anyhow::anyhow!("refusing to start: {e}"))?;
    if !trusted_sources.is_empty() {
        tracing::info!(?trusted_sources, "Extra trusted SIP sources");
    }
    let address_overrides = config
        .sip
        .resolve_address_overrides()
        .map_err(|e| anyhow::anyhow!("refusing to start: {e}"))?;
    if !address_overrides.is_empty() {
        tracing::info!(?address_overrides, "SIP address overrides");
    }
    let fallback_registrar = config
        .sip
        .resolve_fallback_registrar()
        .map_err(|e| anyhow::anyhow!("refusing to start: {e}"))?;
    if let Some(fallback) = &fallback_registrar {
        tracing::info!(%fallback, "Fallback SIP registrar for registrars unknown to DNS");
    }
    let sip_proxy = Arc::new(
        sip::SipProxyManager::new()
            .with_address_overrides(address_overrides)
            .with_fallback_registrar(fallback_registrar)
            .with_trusted_sources(trusted_sources)
            .with_local_targets(
                std::env::var("SIP_ALLOW_LOCAL_TARGETS")
                    .is_ok_and(|v| matches!(v.as_str(), "1" | "true")),
            ),
    );

    // Initialize push notification clients
    let push_manager = Arc::new(push::PushManager::new(&config.push)?);
    push_manager.spawn_credential_refresh();

    // Initialize call handoff manager
    let handoff =
        Arc::new(handoff::HandoffManager::new().with_store(call_store::CallStore::new(db.clone())));

    // Bound before anything is restored, so a taken port fails first; serving
    // starts once the calls are back.
    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;

    // Restore device registrations and the calls that were up
    let devices = db
        .list_active_devices()
        .await
        .map_err(|e| anyhow::anyhow!("refusing to start: cannot restore devices: {e}"))?;
    tracing::info!("Restoring {} device registrations", devices.len());
    tokio::select! {
        _ = sip_proxy.restore(&db, devices, push_manager.clone(), handoff.clone()) => {}
        _ = terminate.recv() => {
            tracing::info!("SIGTERM while starting — stopping");
            return Ok(());
        }
        _ = interrupt.recv() => {
            tracing::info!("SIGINT while starting — stopping");
            return Ok(());
        }
    }

    let token_issuer_key = config.auth.resolve_token_issuer_key();
    config
        .auth
        .check_issuer_key(token_issuer_key.as_deref())
        .map_err(|e| anyhow::anyhow!("refusing to start: {e}"))?;
    match &token_issuer_key {
        None => tracing::warn!(
            "TOKEN_ISSUER_KEY is not set — POST /v1/auth/token will refuse every request"
        ),
        Some(key) if key.len() < 32 => tracing::warn!(
            "TOKEN_ISSUER_KEY is shorter than 32 characters — use a long random value"
        ),
        Some(_) => {}
    }

    // Started once the calls are back, so none is taken for gone.
    let lifecycle = lifecycle::Lifecycle::new(
        db.clone(),
        sip_proxy.clone(),
        push_manager.clone(),
        handoff.clone(),
        peers,
        config.auth.secret.clone(),
        lifecycle::Timing::default(),
    );
    lifecycle.spawn();

    // Build and start HTTP server
    let app = server::build_router(
        lifecycle,
        config.auth.secret.clone(),
        config.auth.token_expiry_secs,
        token_issuer_key,
    );

    tracing::info!("Listening on {}", listen_addr);

    // No wait for calls or requests to finish: calls are picked up again by
    // the next process.
    tokio::select! {
        served = async { axum::serve(listener, app).await } => served?,
        _ = terminate.recv() => tracing::info!("SIGTERM — stopping"),
        _ = interrupt.recv() => tracing::info!("SIGINT — stopping"),
    }
    if tokio::time::timeout(SHUTDOWN_FLUSH, handoff.flush())
        .await
        .is_err()
    {
        tracing::error!("Call state was not written before stopping");
    }
    Ok(())
}
