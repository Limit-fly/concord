//! The accepting end of proxies that carry a flow per CONNECT request. It owns the connection
//! and its limits; the protocol judges each request and says when a client is authenticated.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, PeekedStream, Tasks};
use h2::server::SendResponse;
use h3::error::Code;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use quinn::VarInt;
use tokio::sync::watch;
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;

pub use crate::http1::canonical_key;

use crate::h2io::{H2Body, Incoming, h2_io_error};
use crate::h3io::{H3Body, H3Response, H3Upload, H3Writer, Keep, Receive, ServerRecv, ServerSend};
use crate::http1::HeadReader;
use crate::server::{
    self, Counted, H2Deadline, PREFACE, count_stream, read_preface, serve_h2_streams,
    server_builder, stamp_date,
};

const STREAM_WINDOW: u32 = 6 << 20;
const UNAUTHED_WINDOW: u32 = 3 << 20;
const AUTHED_WINDOW: u32 = 15 << 20;

/// What a stranger may use of a connection. [`serve_h3`] needs it set on its listener's
/// transport, and raises it once the client is authenticated.
pub fn limit_transport(config: &mut quinn::TransportConfig, streams: u32) {
    config
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(UNAUTHED_WINDOW))
        .max_concurrent_bidi_streams(VarInt::from_u32(streams))
        .max_concurrent_uni_streams(VarInt::from_u32(streams));
}

#[derive(Clone, Copy)]
pub struct ConnectLimits {
    pub idle: Duration,
    pub max_head: u32,
}

/// Whether a connection has authenticated. Only the protocol marks it; no answer does.
#[derive(Clone, Default)]
pub struct Authenticated(CancellationToken);

impl Authenticated {
    pub fn mark(&self) {
        self.0.cancel();
    }

    pub fn is_marked(&self) -> bool {
        self.0.is_cancelled()
    }

    pub async fn wait(&self) {
        self.0.cancelled().await;
    }
}

enum Exchange {
    H2(SendResponse<Bytes>, h2::RecvStream),
    H3(Box<(H3Upload<ServerSend>, ServerRecv)>),
}

pub struct Responder {
    exchange: Exchange,
    open: Counted,
}

impl Responder {
    pub async fn accept(self, headers: HeaderMap) -> io::Result<BoxStream> {
        let response = response(StatusCode::OK, headers);
        match self.exchange {
            Exchange::H2(mut respond, body) => {
                let send = respond
                    .send_response(response, false)
                    .map_err(h2_io_error)?;
                let tunnel = H2Body::new(send, Incoming::Body(body)).holding(self.open);
                Ok(Box::new(tunnel))
            }
            Exchange::H3(halves) => {
                let (mut send, recv) = *halves;
                send.respond(response).await?;
                let open: Keep = Arc::new(self.open);
                let read = H3Response::answered(recv, open.clone());
                Ok(Box::new(H3Body::new(read, H3Writer::over(send, open))))
            }
        }
    }

    /// The answer goes out whole before a client still sending its body is asked to stop.
    pub async fn refuse(self, status: StatusCode, mut headers: HeaderMap) -> io::Result<()> {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        let response = response(status, headers);
        match self.exchange {
            Exchange::H2(mut respond, _body) => {
                let sent = respond.send_response(response, true);
                sent.map(drop).map_err(h2_io_error)
            }
            Exchange::H3(halves) => {
                let (mut send, mut recv) = *halves;
                send.respond(response).await?;
                send.finish().await?;
                recv.stop_sending(Code::H3_NO_ERROR);
                Ok(())
            }
        }
    }
}

fn response(status: StatusCode, mut headers: HeaderMap) -> Response<()> {
    stamp_date(&mut headers);
    let mut response = Response::new(());
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

pub enum Opening {
    H2(BoxStream),
    H1 { head: Vec<u8>, stream: BoxStream },
}

/// The caller bounds the wait.
pub async fn open(mut stream: BoxStream, max_head: u32) -> io::Result<Opening> {
    let (is_h2, read) = read_preface(&mut stream).await?;
    if is_h2 {
        return Ok(Opening::H2(Box::new(PeekedStream::new(read, stream))));
    }
    let limit = usize::try_from(max_head).unwrap_or(usize::MAX);
    let mut reader = HeadReader::with_limit(limit).with_initial(read);
    let head = reader.read_head(&mut stream).await?;
    let stream = Box::new(PeekedStream::new(reader.into_rest(), stream));
    Ok(Opening::H1 { head, stream })
}

/// `on_request` has [`HANDSHAKE_TIMEOUT`] to answer, so a tunnel it accepts needs its own task.
pub async fn serve_h2<F, A>(stream: BoxStream, limits: ConnectLimits, tasks: &Tasks, on_request: F)
where
    F: Fn(Request<()>, Responder) -> A,
    A: Future<Output = ()> + Send + 'static,
{
    let mut builder = server_builder();
    builder.max_header_list_size(limits.max_head);
    let deadline = H2Deadline::Preface(Instant::now() + PREFACE);
    serve_h2_streams(
        builder,
        stream,
        deadline,
        limits.idle,
        |request, respond, count| {
            let (head, body) = request.into_parts();
            let responder = Responder {
                exchange: Exchange::H2(respond, body),
                open: count_stream(count),
            };
            let answer = on_request(Request::from_parts(head, ()), responder);
            tasks.spawn(async move {
                let _ = timeout(HANDSHAKE_TIMEOUT, answer).await;
            });
        },
    )
    .await;
}

/// As [`serve_h2`], but one request at a time until `authed` is marked: a stranger holds one head.
pub async fn serve_h3<F, A>(
    connection: quinn::Connection,
    limits: ConnectLimits,
    authed: &Authenticated,
    tasks: &Tasks,
    on_request: F,
) where
    F: Fn(Request<()>, Responder) -> A + Clone + Send + 'static,
    A: Future<Output = ()> + Send + 'static,
{
    let mut builder = h3::server::builder();
    builder.max_field_section_size(limits.max_head.into());
    let opening = builder.build::<_, Bytes>(h3_quinn::Connection::new(connection.clone()));
    let Ok(Ok(mut h3)) = timeout(HANDSHAKE_TIMEOUT, opening).await else {
        return;
    };
    let (count, mut open) = watch::channel(0usize);
    let count = Arc::new(count);
    let mut widened = false;
    loop {
        if !widened && authed.is_marked() {
            connection.set_receive_window(VarInt::from_u32(AUTHED_WINDOW));
            widened = true;
        }
        let accepted = tokio::select! {
            accepted = h3.accept() => accepted,
            () = server::idle(&mut open, limits.idle) => return,
            () = authed.wait(), if !widened => continue,
        };
        let Ok(Some(resolver)) = accepted else {
            return;
        };
        let open = count_stream(&count);
        let on_request = on_request.clone();
        let answer = timeout(HANDSHAKE_TIMEOUT, async move {
            let Ok((request, stream)) = resolver.resolve_request().await else {
                return;
            };
            let (send, recv) = stream.split();
            let exchange = Exchange::H3(Box::new((H3Upload::new(send), ServerRecv(recv))));
            on_request(request, Responder { exchange, open }).await;
        });
        if widened {
            tasks.spawn(async move {
                let _ = answer.await;
            });
        } else {
            let _ = answer.await;
        }
    }
}
