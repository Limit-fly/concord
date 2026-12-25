use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use concord_common::{BoxStream, CoreError, H2WindowLimit, Tasks};
use concord_quic::QuicConn;
use concord_transport::h2io::{
    Activity, H2Body, ResponseCheck, SafeSender, StreamGuard, client_builder_within, h2_io_error,
    reserve_stream, spawn_handshake,
};
use concord_transport::h3io::{H3Body, H3Response, H3Writer, h3_io_error};
use concord_transport::session_pool::Pooled;
use h2::client::SendRequest;
use http::{Request, StatusCode};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use crate::util::lock;

type H3Requests = ::h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
const PING_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HEALTH_INTERVAL: Duration = Duration::from_secs(7);
const MAX_FIELD_SECTION: u64 = 10 << 20;
pub(crate) const H3_NO_ERROR: u32 = 0x100;

enum Carrier {
    H2 {
        requests: Mutex<SafeSender>,
        activity: Arc<Activity>,
    },
    H3 {
        requests: H3Requests,
        quic: Box<QuicConn>,
        driver: JoinHandle<()>,
        /// Set by a refused request, which is how h3 tells of a GOAWAY.
        going_away: AtomicBool,
    },
}

/// One HTTP/2 or HTTP/3 connection to the server.
pub(super) struct Session {
    carrier: Carrier,
    streams: Arc<AtomicUsize>,
    /// Told of each 200, which puts the next health check off.
    answered: Arc<Notify>,
    /// Told of each stream that ends, which starts the idle time over.
    released: Arc<Notify>,
    tasks: Tasks,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Carrier::H3 { driver, .. } = &self.carrier {
            driver.abort();
        }
        self.wake_tending();
    }
}

/// What a stream holds until it is dropped.
struct Lease {
    session: Arc<Session>,
    _counted: StreamGuard,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.session.released.notify_one();
    }
}

async fn h2_sender(requests: &Mutex<SafeSender>) -> io::Result<SendRequest<Bytes>> {
    let sender = lock(requests).clone_sender();
    let sender = sender.ok_or(io::ErrorKind::BrokenPipe)?;
    sender.ready().await.map_err(h2_io_error)
}

fn judge(status: StatusCode) -> io::Result<()> {
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trusttunnel server refused the credentials (407)",
        )),
        other => {
            Err(CoreError::TargetRefused(format!("trusttunnel CONNECT failed: {other}")).into())
        }
    }
}

fn refused(going_away: &AtomicBool, err: ::h3::error::StreamError) -> io::Error {
    if matches!(err, ::h3::error::StreamError::RemoteClosing { .. }) {
        going_away.store(true, Ordering::Relaxed);
    }
    h3_io_error(err)
}

impl Session {
    pub(super) async fn over_h2(
        io: BoxStream,
        windows: Option<H2WindowLimit>,
        tasks: &Tasks,
        streams: Arc<AtomicUsize>,
    ) -> io::Result<Session> {
        let builder = client_builder_within(windows);
        let (requests, activity) =
            spawn_handshake(&builder, io, tasks, Some(PING_INTERVAL)).await?;
        let requests = Mutex::new(SafeSender::new(requests));
        let carrier = Carrier::H2 { requests, activity };
        Ok(Session::new(carrier, tasks, streams))
    }

    pub(super) async fn over_h3(
        quic: QuicConn,
        tasks: &Tasks,
        streams: Arc<AtomicUsize>,
    ) -> io::Result<Session> {
        let (mut driver, requests) = ::h3::client::builder()
            .send_grease(false)
            .max_field_section_size(MAX_FIELD_SECTION)
            .build(h3_quinn::Connection::new(quic.conn.clone()))
            .await
            .map_err(h3_io_error)?;
        let driver = tasks.spawn(async move {
            let _ = driver.wait_idle().await;
        });
        let carrier = Carrier::H3 {
            requests,
            quic: Box::new(quic),
            driver,
            going_away: AtomicBool::new(false),
        };
        Ok(Session::new(carrier, tasks, streams))
    }

    fn new(carrier: Carrier, tasks: &Tasks, streams: Arc<AtomicUsize>) -> Session {
        Session {
            carrier,
            streams,
            answered: Arc::default(),
            released: Arc::default(),
            tasks: tasks.clone(),
        }
    }

    /// Whether the connection takes another stream.
    pub(super) fn usable(&self) -> bool {
        if self.is_closed() {
            return false;
        }
        let (requests, activity) = match &self.carrier {
            Carrier::H2 { requests, activity } => (requests, activity),
            Carrier::H3 { going_away, .. } => return !going_away.load(Ordering::Relaxed),
        };
        let (sender, limit) = {
            let requests = lock(requests);
            (requests.clone_sender(), requests.max_streams())
        };
        let (Some(mut sender), Some(limit)) = (sender, limit) else {
            return false;
        };
        // A GOAWAY already read shows here before a stream is asked for.
        let mut cx = Context::from_waker(Waker::noop());
        let going_away = matches!(sender.poll_ready(&mut cx), Poll::Ready(Err(_)));
        !going_away && !activity.reset_unanswered() && self.streams() < limit
    }

    /// Opens a stream and returns it before the server has answered, as mihomo does; an answer
    /// other than 200 fails its reads.
    pub(super) async fn open(
        self: Arc<Self>,
        request: Request<()>,
        counted: StreamGuard,
    ) -> io::Result<BoxStream> {
        let answered = self.answered.clone();
        let check: ResponseCheck = Box::new(move |head| {
            judge(head.status)?;
            answered.notify_one();
            Ok(())
        });
        match &self.carrier {
            Carrier::H2 { requests, activity } => {
                let mut requests = h2_sender(requests).await?;
                let (response, send) =
                    requests.send_request(request, false).map_err(h2_io_error)?;
                let deadline = Instant::now() + ANSWER_TIMEOUT;
                let activity = activity.clone();
                let unanswered = move || activity.ping_for_reset();
                let (body, owner) = H2Body::opening(send, response, deadline, check, unanswered);
                drop(self.tasks.spawn(owner));
                Ok(Box::new(body.holding(Lease {
                    session: self,
                    _counted: counted,
                })))
            }
            Carrier::H3 {
                requests,
                going_away,
                ..
            } => {
                let stream = requests.clone().send_request(request).await;
                let (send, recv) = stream.map_err(|err| refused(going_away, err))?.split();
                let keep = Arc::new(Lease {
                    session: self,
                    _counted: counted,
                });
                let writer = H3Writer::new(send, keep.clone());
                let reader = H3Response::new(recv, check, keep);
                Ok(Box::new(H3Body::new(reader, writer)))
            }
        }
    }

    async fn check(&self, request: Request<()>) -> io::Result<()> {
        let status = match &self.carrier {
            Carrier::H2 { requests, .. } => {
                let mut requests = h2_sender(requests).await?;
                let (response, _) = requests.send_request(request, true).map_err(h2_io_error)?;
                response.await.map_err(h2_io_error)?.status()
            }
            Carrier::H3 {
                requests,
                going_away,
                ..
            } => {
                let stream = requests.clone().send_request(request).await;
                let mut stream = stream.map_err(|err| refused(going_away, err))?;
                stream.finish().await.map_err(h3_io_error)?;
                stream.recv_response().await.map_err(h3_io_error)?.status()
            }
        };
        judge(status)
    }

    /// Starts what looks after the connection while anything holds it: the health check, whose
    /// outcome mihomo ignores (`client.go:132`), or else what closes an HTTP/2 connection that has
    /// had no stream for a while (`client.go:112`). QUIC has an idle timeout of its own.
    pub(super) fn tend(self: &Arc<Self>, health: Option<Request<()>>) {
        let session = Arc::downgrade(self);
        let open = move || session.upgrade().filter(|session| !session.is_closed());
        if let Some(request) = health {
            let answered = self.answered.clone();
            self.tasks.spawn(async move {
                loop {
                    let due = timeout(HEALTH_INTERVAL, answered.notified()).await.is_err();
                    let Some(session) = open() else { return };
                    if due {
                        let _ = timeout(HEALTH_INTERVAL, session.check(request.clone())).await;
                    }
                }
            });
        } else if matches!(self.carrier, Carrier::H2 { .. }) {
            let released = self.released.clone();
            self.tasks.spawn(async move {
                loop {
                    let idle = timeout(IDLE_TIMEOUT, released.notified()).await.is_err();
                    let Some(session) = open() else { return };
                    if idle && session.streams() == 0 {
                        session.close();
                        return;
                    }
                }
            });
        }
    }

    /// Lets the task [`Self::tend`] started see that the connection is gone.
    fn wake_tending(&self) {
        self.answered.notify_one();
        self.released.notify_one();
    }
}

impl Pooled for Session {
    fn reserve(&self) -> StreamGuard {
        reserve_stream(&self.streams)
    }

    fn streams(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }

    fn is_closed(&self) -> bool {
        match &self.carrier {
            Carrier::H2 { requests, activity } => {
                !activity.running() || lock(requests).max_streams().is_none()
            }
            Carrier::H3 { quic, .. } => quic.conn.close_reason().is_some(),
        }
    }

    fn close(&self) {
        match &self.carrier {
            Carrier::H2 { activity, .. } => activity.close(),
            Carrier::H3 { quic, .. } => quic.conn.close(quinn::VarInt::from_u32(H3_NO_ERROR), b""),
        }
        self.wake_tending();
    }
}
