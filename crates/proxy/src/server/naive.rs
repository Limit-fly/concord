//! The naive server: sing-box's `protocol/naive/inbound.go` on the wire, with the options of
//! mihomo's `listener/naive/server.go`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use concord_common::addr::split_host_port;
use concord_common::serve::{InboundCx, OnUdp, Peer, Protocol, ServeFuture, StreamService};
use concord_common::{Address, InboundKind, basic};
use concord_config::listener::NaiveServer;
use concord_quic::{MAX_IDLE, ObfsSpec, SERVER_STREAMS, configure_datagrams, transport_config};
use concord_tls::server::TlsServer;
use concord_transport::connect::{
    Authenticated, ConnectLimits, Responder, limit_transport, serve_h2, serve_h3,
};
use http::header::PROXY_AUTHORIZATION;
use http::{HeaderMap, Method, Request, StatusCode};
use quinn::{AsyncUdpSocket, Incoming};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::certs::CertificateWatches;
use super::mux::Mux;
use super::quic::{self, BoundSocket, QuicServer};
use super::{ServerEnv, ServerError, TlsSetup, flows};
use crate::naive::{Agreed, negotiate};
use crate::tuic::controller;

const IDLE: Duration = Duration::from_secs(180);
const MAX_HEAD: u32 = 64 << 10;
const LIMITS: ConnectLimits = ConnectLimits {
    idle: IDLE,
    max_head: MAX_HEAD,
};
/// cronet-go names the target here when `:authority` cannot carry it.
const CONNECT_AUTHORITY: &str = "-connect-authority";

struct Users(HashMap<Arc<str>, String>);

impl Users {
    fn new(users: &[(String, String)]) -> Self {
        let user = |(name, password): &(String, String)| (Arc::from(&**name), password.clone());
        Users(users.iter().map(user).collect())
    }

    fn check(&self, headers: &HeaderMap) -> Option<Arc<str>> {
        let given = headers.get(PROXY_AUTHORIZATION)?.as_bytes();
        let plain = basic::decode(basic::token(given)?)?;
        let (name, password) = basic::split(&plain)?;
        let (name, expected) = self.0.get_key_value(std::str::from_utf8(name).ok()?)?;
        verify_slices_are_equal(expected.as_bytes(), password).ok()?;
        Some(name.clone())
    }
}

struct Tunnel {
    user: Arc<str>,
    dst: Address,
    agreed: Agreed,
}

/// One connection. Each of its requests authenticates for itself.
#[derive(Clone)]
struct Session {
    users: Arc<Users>,
    /// Raises the limits of a QUIC connection; HTTP/2's are the same for all.
    authed: Option<Authenticated>,
    peer: Peer,
    cx: Arc<InboundCx>,
}

impl Session {
    async fn answer(self, request: Request<()>, responder: Responder) {
        let Tunnel { user, dst, agreed } = match self.judge(&request) {
            Ok(tunnel) => tunnel,
            Err(status) => {
                let _ = responder.refuse(status, HeaderMap::new()).await;
                return;
            }
        };
        let Ok(headers) = agreed.headers() else {
            return;
        };
        let Ok(stream) = responder.accept(headers).await else {
            return;
        };
        let stream = agreed.padding.wrap_server(stream);
        let (peer, cx) = (self.peer, &self.cx);
        let inbound = cx.inbound(InboundKind::Naive, peer.local, Some(user));
        flows::tcp(stream, dst, inbound, peer, cx, &Mux::UotOnly);
    }

    fn judge(&self, request: &Request<()>) -> Result<Tunnel, StatusCode> {
        if request.method() != Method::CONNECT {
            return Err(StatusCode::BAD_REQUEST);
        }
        let headers = request.headers();
        let user = self.users.check(headers);
        let user = user.ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        if let Some(authed) = &self.authed {
            authed.mark();
        }
        Ok(Tunnel {
            user,
            agreed: negotiate(headers).ok_or(StatusCode::BAD_REQUEST)?,
            dst: target(request).ok_or(StatusCode::BAD_REQUEST)?,
        })
    }
}

fn target(request: &Request<()>) -> Option<Address> {
    let named = match request.headers().get(CONNECT_AUTHORITY) {
        Some(value) => value.to_str().ok()?,
        None => request.uri().authority()?.as_str(),
    };
    let (host, port) = split_host_port(named)?;
    let digits = named
        .rsplit(':')
        .next()?
        .bytes()
        .all(|b| b.is_ascii_digit());
    let odd = |c: char| c.is_whitespace() || c.is_control() || "/\\?#@".contains(c);
    (digits && !host.is_empty() && !host.contains(odd)).then(|| Address::new(host, port))
}

pub(super) fn build(
    server: &NaiveServer,
    env: &mut ServerEnv<'_>,
) -> Result<Protocol, ServerError> {
    let users = Arc::new(Users::new(&server.users));
    let stream = if server.networks.tcp {
        let tcp: Arc<dyn StreamService> = Arc::new(Tcp::new(server, users.clone(), env)?);
        Some(tcp)
    } else {
        None
    };
    let udp = if server.networks.udp {
        Some(OnUdp::Endpoint(quic::endpoint(Quic::new(
            server, users, env,
        )?)))
    } else {
        None
    };
    Ok(Protocol {
        kind: InboundKind::Naive,
        stream,
        udp,
    })
}

struct Tcp {
    users: Arc<Users>,
    tls: TlsServer,
    _cert_watches: CertificateWatches,
}

impl Tcp {
    fn new(
        server: &NaiveServer,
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
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let Ok(stream) = self.tls.accept(stream).await else {
                return;
            };
            let session = Session {
                users: self.users.clone(),
                authed: None,
                peer,
                cx: cx.clone(),
            };
            let tasks = cx.tasks.clone();
            cx.tasks.spawn(async move {
                let answer = |request, responder| session.clone().answer(request, responder);
                serve_h2(Box::new(stream), LIMITS, &tasks, answer).await;
            });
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
        server: &NaiveServer,
        users: Arc<Users>,
        env: &mut ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let kept = env.kept();
        let tls = TlsSetup::new(&server.tls.tls, &kept.self_signed, env)?;
        let mut transport = transport_config();
        let streams = u32::try_from(SERVER_STREAMS).unwrap_or(u32::MAX);
        limit_transport(&mut transport, streams);
        configure_datagrams(&mut transport, 0);
        transport.max_idle_timeout(quinn::IdleTimeout::try_from(MAX_IDLE).ok());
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
                authed: Some(authed.clone()),
                peer,
                cx: cx.clone(),
            };
            let answer = move |request, responder| session.clone().answer(request, responder);
            serve_h3(connection, LIMITS, &authed, &cx.tasks, answer).await;
        })
    }
}

#[cfg(test)]
mod tests;
