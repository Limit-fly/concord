//! The TrustTunnel server: mihomo's `transport/trusttunnel/service.go`, and the official
//! endpoint's wire where its clients need it.

mod udp;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord_common::serve::{
    HANDSHAKE_TIMEOUT, InboundCx, OnUdp, Peer, Protocol, ServeFuture, StreamService,
};
use concord_common::{Address, InboundKind, basic};
use concord_config::listener::TrustTunnelServer;
use concord_quic::{ObfsSpec, SERVER_STREAMS, configure_datagrams, transport_config};
use concord_tls::server::TlsServer;
use concord_transport::connect::{
    Authenticated, ConnectLimits, Responder, limit_transport, serve_h2, serve_h3,
};
use concord_transport::server::MAX_REQUEST_HEAD;
use http::header::{PROXY_AUTHENTICATE, PROXY_AUTHORIZATION};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use quinn::{AsyncUdpSocket, IdleTimeout, Incoming, VarInt};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::certs::CertificateWatches;
use super::mux::Mux;
use super::quic::{self, BoundSocket, QuicServer};
use super::{ServerEnv, ServerError, TlsSetup, flows, user};
use crate::trusttunnel::wire::{CHECK_HOST, ICMP_HOST, UDP_HOST};
use crate::trusttunnel::{H3_NO_ERROR, QUIC_IDLE};
use crate::tuic::controller;

const IDLE: Duration = Duration::from_secs(30);
const CHALLENGE: HeaderValue = HeaderValue::from_static("Basic realm=Authorization Required");

fn limits() -> ConnectLimits {
    ConnectLimits {
        idle: IDLE,
        max_head: u32::try_from(MAX_REQUEST_HEAD).unwrap_or(u32::MAX),
    }
}

/// By the digest of its Basic token, so that a lookup tells nothing of how much of a guess fits.
struct Users(HashMap<[u8; 32], Option<Arc<str>>>);

impl Users {
    fn new(server: &TrustTunnelServer) -> Self {
        let entry = |(name, password): (&String, &String)| {
            let token = STANDARD.encode(format!("{name}:{password}"));
            (Sha256::digest(token).into(), user(name))
        };
        Users(server.users.iter().map(entry).collect())
    }

    fn check(&self, headers: &HeaderMap) -> Option<&Option<Arc<str>>> {
        let token = basic::token(headers.get(PROXY_AUTHORIZATION)?.as_bytes())?;
        self.0.get::<[u8; 32]>(&Sha256::digest(token).into())
    }
}

enum Service {
    Check,
    Udp,
    Tcp(Address),
}

/// One connection. Each of its requests authenticates for itself.
#[derive(Clone)]
struct Session {
    users: Arc<Users>,
    authed: Authenticated,
    peer: Peer,
    cx: Arc<InboundCx>,
}

impl Session {
    fn judge(&self, request: &Request<()>) -> Result<(Option<Arc<str>>, Service), StatusCode> {
        let user = self.users.check(request.headers());
        let user = user.ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        self.authed.mark();
        if request.method() != Method::CONNECT {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let target = request.uri().authority().ok_or(StatusCode::BAD_REQUEST)?;
        let service = match target.as_str() {
            CHECK_HOST => Service::Check,
            UDP_HOST => Service::Udp,
            ICMP_HOST => return Err(StatusCode::NOT_IMPLEMENTED),
            target => Service::Tcp(Address::parse(target).ok_or(StatusCode::BAD_REQUEST)?),
        };
        Ok((user.clone(), service))
    }

    async fn answer(self, request: Request<()>, responder: Responder) {
        let (user, service) = match self.judge(&request) {
            Ok(judged) => judged,
            Err(status) => {
                let mut headers = HeaderMap::new();
                if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                    headers.insert(PROXY_AUTHENTICATE, CHALLENGE);
                }
                let _ = responder.refuse(status, headers).await;
                return;
            }
        };
        let Ok(mut stream) = responder.accept(HeaderMap::new()).await else {
            return;
        };
        let (peer, cx) = (self.peer, &self.cx);
        let inbound = cx.inbound(InboundKind::TrustTunnel, peer.local, user);
        match service {
            // The official client redials on a stream that is reset rather than ended.
            Service::Check => {
                let _ = stream.shutdown().await;
            }
            Service::Udp => {
                let served = udp::serve(stream, inbound.over_tcp(), peer, cx.clone());
                cx.tasks.spawn(served);
            }
            Service::Tcp(dst) => flows::tcp(stream, dst, inbound, peer, cx, &Mux::UotOnly),
        }
    }
}

pub(super) fn build(
    server: &TrustTunnelServer,
    env: &mut ServerEnv<'_>,
) -> Result<Protocol, ServerError> {
    let users = Arc::new(Users::new(server));
    let mut protocol = Protocol {
        kind: InboundKind::TrustTunnel,
        stream: None,
        udp: None,
    };
    if server.networks.tcp {
        protocol.stream = Some(Arc::new(Tcp::new(server, users.clone(), env)?));
    }
    if server.networks.udp {
        let service = Quic::new(server, users, env)?;
        protocol.udp = Some(OnUdp::Endpoint(quic::endpoint(service)));
    }
    Ok(protocol)
}

struct Tcp {
    users: Arc<Users>,
    tls: TlsServer,
    _cert_watches: CertificateWatches,
}

impl Tcp {
    fn new(
        server: &TrustTunnelServer,
        users: Arc<Users>,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let setup = TlsSetup::new_tcp(&server.tls, env)?;
        Ok(Tcp {
            users,
            tls: TlsServer::new(&setup.options(vec![b"h2".to_vec()]))?,
            _cert_watches: setup.watches,
        })
    }
}

impl StreamService for Tcp {
    /// Lasts until the client authenticates: the listener bounds it, and with it the connection.
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let Ok(stream) = self.tls.accept(stream).await else {
                return;
            };
            let authed = Authenticated::default();
            let session = Session {
                users: self.users.clone(),
                authed: authed.clone(),
                peer,
                cx: cx.clone(),
            };
            let stop = cx.tasks.child_token();
            let tasks = cx.tasks.with_stop(stop.clone());
            let stranger = stop.drop_guard();
            let requests = tasks.clone();
            let connection = tasks.spawn(async move {
                let answer = |request, responder| session.clone().answer(request, responder);
                serve_h2(Box::new(stream), limits(), &requests, answer).await;
            });
            tokio::select! {
                () = authed.wait() => {
                    stranger.disarm();
                }
                _ = connection => {}
            }
        })
    }
}

struct Quic {
    users: Arc<Users>,
    config: Arc<quinn::ServerConfig>,
    _cert_watches: CertificateWatches,
}

impl Quic {
    fn new(
        server: &TrustTunnelServer,
        users: Arc<Users>,
        env: &mut ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let kept = env.kept();
        let tls = TlsSetup::new(&server.tls.tls, &kept.self_signed, env)?;
        let mut transport = transport_config();
        let streams = u32::try_from(SERVER_STREAMS).unwrap_or(u32::MAX);
        limit_transport(&mut transport, streams);
        configure_datagrams(&mut transport, 0);
        transport.max_idle_timeout(IdleTimeout::try_from(QUIC_IDLE).ok());
        if let Some(factory) = controller(&server.congestion, &server.bbr_profile, server.cwnd) {
            transport.congestion_controller_factory(factory);
        }
        let crypto = quic::crypto(&tls, &[], false)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(Quic {
            users,
            config: Arc::new(config),
            _cert_watches: tls.watches,
        })
    }
}

impl QuicServer for Quic {
    type SocketState = ();

    fn obfs(&self) -> &ObfsSpec {
        &ObfsSpec::None
    }

    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        _cx: &Arc<InboundCx>,
        _stop: CancellationToken,
    ) -> BoundSocket<()> {
        BoundSocket::plain(raw)
    }

    fn server_config(&self, _state: &()) -> quinn::ServerConfig {
        (*self.config).clone()
    }

    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        _state: (),
    ) -> ServeFuture {
        Box::pin(async move {
            let Ok(connecting) = incoming.accept_with(self.config.clone()) else {
                return;
            };
            let Ok(Ok(connection)) = timeout(quic::HANDSHAKE_LIMIT, connecting).await else {
                return;
            };
            let authed = Authenticated::default();
            let session = Session {
                users: self.users.clone(),
                authed: authed.clone(),
                peer,
                cx: cx.clone(),
            };
            let answer = move |request, responder| session.clone().answer(request, responder);
            let serving = serve_h3(connection.clone(), limits(), &authed, &cx.tasks, answer);
            tokio::pin!(serving);
            let admitted = tokio::select! {
                () = &mut serving => return,
                admitted = timeout(HANDSHAKE_TIMEOUT, authed.wait()) => admitted.is_ok(),
            };
            if admitted {
                serving.await;
            } else {
                connection.close(VarInt::from_u32(H3_NO_ERROR), b"");
            }
        })
    }
}

#[cfg(test)]
mod tests;
