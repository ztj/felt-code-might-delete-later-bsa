use std::{sync::Arc, time::Duration};

use anyhow::Context;
use notes_service::{AppState, MIGRATOR, auth::JwtVerifier, build_app, config::Config};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,notes_service=debug,tower_http=info".into()),
        )
        .init();

    let config = Config::from_env()?;

    let pem = std::fs::read(&config.jwt_public_key_path)
        .with_context(|| format!("reading JWT public key {}", config.jwt_public_key_path))?;
    let verifier = JwtVerifier::from_public_pem(&pem, &config.jwt_issuer, &config.jwt_audience)
        .context("loading JWT public key")?;

    let pool = PgPoolOptions::new()
        .max_connections(config.db_max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await
        .context("connecting to Postgres")?;

    if config.run_migrations {
        MIGRATOR.run(&pool).await.context("running migrations")?;
    }

    let app = build_app(AppState {
        pool,
        verifier: Arc::new(verifier),
    });

    let listener = tokio::net::TcpListener::bind(&config.bind_addr)
        .await
        .with_context(|| format!("binding {}", config.bind_addr))?;
    tracing::info!(addr = %config.bind_addr, "notes-service listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutting down");
}
