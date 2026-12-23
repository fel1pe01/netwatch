//! HTTP server loop for the API and the web UI: plain TCP, or TLS with rustls
//! (`tls.enabled`), HTTP/1.1 and HTTP/2 on the same port.
//!
//! Every request carries the peer address (`ConnectInfo<SocketAddr>`), which the rate
//! limiter keys on. The TLS handshake runs in the connection task with a timeout, so
//! a client that never finishes it cannot stall the accept loop, and HTTP/1.1 request
//! headers must arrive within [`HEADER_READ_TIMEOUT`]. The certificate is read through a
//! [`TlsReloader`] on every new connection: replacing it affects new connections only.

use anyhow::Result;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tower_service::Service;

/// Upper bound for a client to complete the TLS handshake.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound for a client to send the headers of an HTTP/1.1 request (slowloris).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The TLS configuration in use, replaceable while the server runs.
#[derive(Clone)]
pub struct TlsReloader {
    current: Arc<RwLock<Arc<ServerConfig>>>,
}

impl TlsReloader {
    pub fn new(config: Arc<ServerConfig>) -> Self {
        Self {
            current: Arc::new(RwLock::new(config)),
        }
    }

    /// Configuration for the next connections.
    pub fn replace(&self, config: Arc<ServerConfig>) {
        match self.current.write() {
            Ok(mut guard) => *guard = config,
            Err(poisoned) => *poisoned.into_inner() = config,
        }
    }

    fn acceptor(&self) -> TlsAcceptor {
        let config = match self.current.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        TlsAcceptor::from(config)
    }
}

/// Serves `app` on `listener` until `shutdown` is cancelled. With `tls` every
/// connection must complete a TLS handshake first (plain HTTP gets nothing back).
/// Connections already open when `shutdown` fires are left to finish on their own.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    tls: Option<TlsReloader>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut make_service = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    // EMFILE and similar: back off instead of spinning
                    tracing::warn!("accept failed: {}", e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = shutdown.cancelled() => return Ok(()),
        };
        let service = match make_service.call(peer).await {
            Ok(service) => service,
            Err(never) => match never {},
        };
        let hyper_service = TowerToHyperService::new(service);
        let acceptor = tls.as_ref().map(TlsReloader::acceptor);
        let builder = builder.clone();
        tokio::spawn(async move {
            let served = match acceptor {
                None => {
                    builder
                        .serve_connection_with_upgrades(TokioIo::new(stream), hyper_service)
                        .await
                }
                Some(acceptor) => {
                    let handshake =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
                    let tls_stream = match handshake {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!("TLS handshake with {} failed: {}", peer, e);
                            return;
                        }
                        Err(_) => {
                            tracing::debug!("TLS handshake with {} timed out", peer);
                            return;
                        }
                    };
                    builder
                        .serve_connection_with_upgrades(TokioIo::new(tls_stream), hyper_service)
                        .await
                }
            };
            if let Err(e) = served {
                tracing::debug!("connection with {} ended with an error: {}", peer, e);
            }
        });
    }
}
