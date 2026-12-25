//! easytier-core's socket traits over Concord's sockets. Each socket belongs to one run of the
//! node and fails once that run has ended, whoever still holds it; a listener waits instead.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use concord_common::sync::lock;
use concord_common::waiters::{Ticket, Waiters};
use concord_common::{
    Address, BoxStream, PacketBuf, PacketSession, PacketSessionExt as _, Tasks, recv_packet,
};
use easytier_core::socket::tcp::{VirtualTcpListener, VirtualTcpSocket};
use easytier_core::socket::udp::VirtualUdpSocket;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;

use super::underlay::Reach;

/// Destinations one socket behind a `dialer-proxy` keeps a session for at once.
pub(super) const VIA_PATHS: usize = 256;
/// Datagrams received for one socket behind a `dialer-proxy` and not yet read by the node; more
/// are dropped, as a full socket buffer drops them.
const VIA_INBOX: usize = 256;

fn closed() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

/// Whether a run's sockets may still be used, and who is waiting on one.
#[derive(Default)]
pub(super) struct Life {
    over: AtomicBool,
    waiting: Waiters,
}

impl Life {
    pub(super) fn end(&self) {
        self.over.store(true, Ordering::SeqCst);
        self.waiting.wake_all();
    }

    pub(super) fn is_over(&self) -> bool {
        self.over.load(Ordering::SeqCst)
    }

    fn poll<T>(
        &self,
        cx: &mut Context<'_>,
        ticket: &mut Ticket,
        op: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if self.is_over() {
            return Poll::Ready(Err(closed()));
        }
        let polled = op(cx);
        if polled.is_pending() {
            self.waiting.register(Some(ticket), cx.waker());
            // The run may have ended between the first look and the registration.
            if self.is_over() {
                return Poll::Ready(Err(closed()));
            }
        }
        polled
    }

    /// `op`, given up when the run ends.
    pub(super) async fn hold<T>(&self, op: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let mut op = pin!(op);
        let mut ticket = Ticket::default();
        poll_fn(|cx| self.poll(cx, &mut ticket, |cx| op.as_mut().poll(cx))).await
    }
}

pub(super) struct Tcp {
    /// Absent once the run has ended.
    io: Option<BoxStream>,
    local: SocketAddr,
    peer: SocketAddr,
    life: Arc<Life>,
    reading: Ticket,
    writing: Ticket,
}

impl Tcp {
    fn new(io: BoxStream, local: SocketAddr, peer: SocketAddr, life: Arc<Life>) -> Tcp {
        Tcp {
            io: Some(io),
            local,
            peer,
            life,
            reading: Ticket::default(),
            writing: Ticket::default(),
        }
    }

    pub(super) async fn connect(
        reach: &Reach,
        life: Arc<Life>,
        peer: SocketAddr,
    ) -> io::Result<Tcp> {
        let io = life.hold(reach.connect(peer)).await?;
        let local = io
            .tcp()
            .and_then(|tcp| tcp.local_addr().ok())
            .unwrap_or_else(|| super::unspecified(peer.is_ipv6()));
        Ok(Tcp::new(io, local, peer, life))
    }

    fn poll_write_side<T>(
        &mut self,
        cx: &mut Context<'_>,
        op: impl FnOnce(Pin<&mut BoxStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        poll_open(&mut self.io, &self.life, &mut self.writing, cx, op)
    }
}

fn poll_open<T>(
    io: &mut Option<BoxStream>,
    life: &Life,
    ticket: &mut Ticket,
    cx: &mut Context<'_>,
    op: impl FnOnce(Pin<&mut BoxStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
) -> Poll<io::Result<T>> {
    let Some(open) = io else {
        return Poll::Ready(Err(closed()));
    };
    let polled = life.poll(cx, ticket, |cx| op(Pin::new(open), cx));
    if life.is_over() {
        *io = None;
    }
    polled
}

impl AsyncRead for Tcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_open(&mut this.io, &this.life, &mut this.reading, cx, |io, cx| {
            io.poll_read(cx, buf)
        })
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_write_side(cx, |io, cx| io.poll_write(cx, data))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_write_side(cx, |io, cx| io.poll_write_vectored(cx, data))
    }

    fn is_write_vectored(&self) -> bool {
        self.io.as_ref().is_some_and(|io| io.is_write_vectored())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_write_side(cx, |io, cx| io.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_write_side(cx, |io, cx| io.poll_shutdown(cx))
    }
}

impl VirtualTcpSocket for Tcp {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
}

pub(super) struct Listener {
    pub(super) socket: TcpListener,
    pub(super) life: Arc<Life>,
}

#[async_trait]
impl VirtualTcpListener for Listener {
    type Socket = Tcp;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// easytier-core's accept loops retry an error at once, without a point where they yield or can
    /// be aborted, so the end of the run is not reported to them.
    async fn accept(&self) -> io::Result<(Tcp, SocketAddr)> {
        let accepted = self.life.hold(self.socket.accept()).await;
        if self.life.is_over() {
            return std::future::pending().await;
        }
        let (stream, peer) = accepted?;
        let local = stream.local_addr()?;
        let _ = stream.set_nodelay(true);
        let tcp = Tcp::new(Box::new(stream), local, peer, self.life.clone());
        Ok((tcp, peer))
    }
}

pub(super) struct Udp {
    /// Behind a `dialer-proxy` it only holds the port the node was told it has.
    socket: UdpSocket,
    via: Option<Via>,
    reach: Arc<Reach>,
    life: Arc<Life>,
}

impl Udp {
    pub(super) fn bind(
        reach: Arc<Reach>,
        life: Arc<Life>,
        tasks: &Tasks,
        local: SocketAddr,
    ) -> io::Result<Udp> {
        let socket = reach.bind_udp(local)?;
        let via = reach
            .via()
            .then(|| Via::new(reach.clone(), life.clone(), tasks.clone()));
        Ok(Udp {
            socket,
            via,
            reach,
            life,
        })
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if let Some(via) = &self.via {
            return via.receive(buf).await;
        }
        loop {
            match self.socket.recv_from(buf).await {
                // An ICMP error for an earlier datagram is reported once, on a socket that goes on
                // receiving.
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                    ) => {}
                received => return received,
            }
        }
    }
}

#[async_trait]
impl VirtualUdpSocket for Udp {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        if let Some(via) = &self.via {
            return self.life.hold(via.send(data, to)).await;
        }
        self.reach.admits(to)?;
        self.life.hold(self.socket.send_to(data, to)).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.life.hold(self.receive(buf)).await
    }
}

/// The datagrams of a socket behind a `dialer-proxy`: one session of the proxy's per destination.
struct Via {
    reach: Arc<Reach>,
    life: Arc<Life>,
    tasks: Tasks,
    paths: Mutex<Paths>,
    arrived: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    inbox: tokio::sync::Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
}

#[derive(Default)]
struct Paths {
    open: HashMap<SocketAddr, Destination>,
    used: u64,
}

struct Destination {
    path: Arc<Path>,
    used: u64,
}

/// One destination's session, held by the task that opens it and reads its replies. The channel
/// closes when that task ends, which fails every send waiting here.
struct Path {
    session: watch::Receiver<Option<Arc<dyn PacketSession>>>,
    task: AbortHandle,
}

impl Drop for Path {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Path {
    async fn send(&self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        let mut opened = self.session.clone();
        let session = opened
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|session| session.clone())
            .ok_or_else(closed)?;
        let mut packet = PacketBuf::with_headroom(session.headroom());
        packet.extend_from_slice(data);
        let to = Address::Socket(to);
        tokio::select! {
            biased;
            sent = session.send(&mut packet, &to) => sent,
            () = async { while opened.changed().await.is_ok() {} } => Err(closed()),
        }
    }
}

impl Via {
    fn new(reach: Arc<Reach>, life: Arc<Life>, tasks: Tasks) -> Via {
        let (arrived, inbox) = mpsc::channel(VIA_INBOX);
        Via {
            reach,
            life,
            tasks,
            paths: Mutex::default(),
            arrived,
            inbox: tokio::sync::Mutex::new(inbox),
        }
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (from, data) = self.inbox.lock().await.recv().await.ok_or_else(closed)?;
        let len = data.len().min(buf.len());
        if let (Some(into), Some(data)) = (buf.get_mut(..len), data.get(..len)) {
            into.copy_from_slice(data);
        }
        Ok((len, from))
    }

    async fn send(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        let path = self.path(to);
        let sent = path.send(data, to).await;
        if sent.is_err() {
            self.forget(to, &path);
        }
        sent.map(|()| data.len())
    }

    fn path(&self, to: SocketAddr) -> Arc<Path> {
        let mut paths = lock(&self.paths);
        paths.used += 1;
        let used = paths.used;
        if let Some(open) = paths.open.get_mut(&to) {
            open.used = used;
            return open.path.clone();
        }
        let oldest = (paths.open.len() >= VIA_PATHS)
            .then(|| paths.open.iter().min_by_key(|(_, open)| open.used))
            .flatten()
            .map(|(peer, _)| *peer);
        if let Some(evicted) = oldest.and_then(|peer| paths.open.remove(&peer)) {
            evicted.path.task.abort();
        }
        let (opened, session) = watch::channel(None);
        let task = self.tasks.spawn(carry(
            self.reach.clone(),
            self.life.clone(),
            to,
            opened,
            self.arrived.clone(),
        ));
        let path = Arc::new(Path {
            session,
            task: task.abort_handle(),
        });
        let destination = Destination {
            path: path.clone(),
            used,
        };
        paths.open.insert(to, destination);
        path
    }

    /// The next send to `to` opens a session anew.
    fn forget(&self, to: SocketAddr, path: &Arc<Path>) {
        path.task.abort();
        let mut paths = lock(&self.paths);
        let current = paths.open.get(&to);
        if current.is_some_and(|open| Arc::ptr_eq(&open.path, path)) {
            paths.open.remove(&to);
        }
    }
}

/// Opens the session for one destination, then reads its replies until either is gone.
async fn carry(
    reach: Arc<Reach>,
    life: Arc<Life>,
    to: SocketAddr,
    opened: watch::Sender<Option<Arc<dyn PacketSession>>>,
    arrived: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) {
    let ended: io::Result<()> = life
        .hold(async {
            let session = reach.carrier(to).await?;
            opened.send_replace(Some(session.clone()));
            loop {
                let (data, from) = recv_packet(&*session).await?;
                let from = match from {
                    Address::Socket(from) => from,
                    Address::Domain(..) => to,
                };
                let _ = arrived.try_send((from, data.as_slice().to_vec()));
            }
        })
        .await;
    if let Err(err) = ended {
        tracing::debug!("[EasyTier]({}) UDP to {to}: {err}", reach.name());
    }
    opened.send_replace(None);
}
