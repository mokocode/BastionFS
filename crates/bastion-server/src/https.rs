//! Native TLS 1.3/1.2 HTTPS listener for the Auth, Admin & SCIM 2.0 Axum API.
//! Eliminates the need for an external reverse proxy in air-gapped or standalone deployments.

use anyhow::Result;
use axum::Router;
use hyper::Request;
use hyper::server::conn::http1::Builder as Http1Builder;
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::warn;

pub async fn serve_https(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    router: Router,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(%peer_addr, error = %e, "HTTPS TLS handshake failed");
                    return;
                }
            };
            let io = TokioIo::new(tls_stream);
            let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                let mut svc = router.clone();
                async move { svc.call(req).await }
            });
            if let Err(e) = Http1Builder::new().serve_connection(io, service).await {
                warn!(%peer_addr, error = %e, "HTTPS connection error");
            }
        });
    }
}
