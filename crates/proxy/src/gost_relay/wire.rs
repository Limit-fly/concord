use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::layered::{HeadRead, ReadLayer};
use concord_common::{Address, BoxStream, CoreError, PacketBuf};
use tokio::io::{AsyncRead, ReadBuf};

use crate::addr_codec::SOCKS;
use crate::dgram::{Decoded, Decoder, Encoder};

const VERSION: u8 = 1;
const CONNECT: u8 = 1;
const CONNECT_UDP: u8 = 0x81;
const FEATURE_AUTH: u8 = 1;
const FEATURE_ADDRESS: u8 = 2;
const FEATURE_NETWORK: u8 = 4;
const NETWORK_TCP: u16 = 0;
const NETWORK_UDP: u16 = 1;
const STATUS_FORBIDDEN: u8 = 3;
const STATUS_NETWORK_UNREACHABLE: u8 = 7;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn feature(out: &mut Vec<u8>, kind: u8, payload: &[u8]) -> io::Result<()> {
    let len = u16::try_from(payload.len()).map_err(|_| invalid("relay feature too large"))?;
    out.push(kind);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

pub(super) fn request(
    target: Option<&Address>,
    udp: bool,
    username: &str,
    password: &str,
) -> io::Result<Vec<u8>> {
    let mut features = Vec::new();
    if !username.is_empty() || !password.is_empty() {
        let user_len =
            u8::try_from(username.len()).map_err(|_| invalid("relay username too long"))?;
        let pass_len =
            u8::try_from(password.len()).map_err(|_| invalid("relay password too long"))?;
        let mut auth = vec![user_len];
        auth.extend_from_slice(username.as_bytes());
        auth.push(pass_len);
        auth.extend_from_slice(password.as_bytes());
        feature(&mut features, FEATURE_AUTH, &auth)?;
    }
    if let Some(target) = target {
        let mut address = Vec::new();
        match target {
            Address::Socket(socket) => SOCKS.write(&Address::from(*socket), &mut address)?,
            _ => SOCKS.write(target, &mut address)?,
        }
        feature(&mut features, FEATURE_ADDRESS, &address)?;
    }
    let network = if udp { NETWORK_UDP } else { NETWORK_TCP };
    feature(&mut features, FEATURE_NETWORK, &network.to_be_bytes())?;
    let len = u16::try_from(features.len()).map_err(|_| invalid("relay features too large"))?;
    let mut out = vec![VERSION, if udp { CONNECT_UDP } else { CONNECT }];
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&features);
    Ok(out)
}

/// The CONNECT response, read with the first payload: GOST sends it along with the target's
/// first bytes unless `nodelay` is set, so waiting for it would stall a client that speaks
/// first.
pub(super) enum Response {
    Head { buf: [u8; 4], have: usize },
    Skip(usize),
    Done,
}

pub(super) fn response_first(stream: BoxStream) -> BoxStream {
    let head = Response::Head {
        buf: [0; 4],
        have: 0,
    };
    Box::new(HeadRead::new(stream, head))
}

impl ReadLayer for Response {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut discard = [0; 256];
        loop {
            let want = match self {
                Response::Head { buf, have } => buf.get_mut(*have..).unwrap_or_default(),
                Response::Skip(left) => {
                    let count = (*left).min(discard.len());
                    discard.get_mut(..count).unwrap_or_default()
                }
                Response::Done => return Pin::new(&mut *inner).poll_read(cx, out),
            };
            let mut read = ReadBuf::new(want);
            ready!(Pin::new(&mut *inner).poll_read(cx, &mut read))?;
            let count = read.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let left = match self {
                Response::Head { buf, have } => {
                    *have += count;
                    if *have < buf.len() {
                        continue;
                    }
                    features_len(*buf)?
                }
                Response::Skip(left) => *left - count,
                Response::Done => 0,
            };
            *self = match left {
                0 => Response::Done,
                left => Response::Skip(left),
            };
        }
    }
}

fn features_len([version, status, hi, lo]: [u8; 4]) -> io::Result<usize> {
    if version != VERSION {
        return Err(invalid(format!("gost relay bad version: {version}")));
    }
    if status != 0 {
        let message = format!(
            "gost relay connect failed with status 0x{status:02x} ({})",
            status_text(status)
        );
        if (STATUS_FORBIDDEN..=STATUS_NETWORK_UNREACHABLE).contains(&status) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                CoreError::TargetRefused(message),
            ));
        }
        return Err(invalid(message));
    }
    Ok(usize::from(u16::from_be_bytes([hi, lo])))
}

fn status_text(status: u8) -> &'static str {
    match status {
        0 => "ok",
        1 => "bad request",
        2 => "unauthorized",
        3 => "forbidden",
        4 => "timeout",
        5 => "service unavailable",
        6 => "host unreachable",
        7 => "network unreachable",
        8 => "internal server error",
        _ => "unknown",
    }
}

pub(super) struct Frames(pub Address);

impl Encoder for Frames {
    fn headroom(&self) -> usize {
        2
    }

    fn encode(&self, packet: &mut PacketBuf, target: &Address) -> io::Result<()> {
        if target != &self.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gost relay UDP association is bound to another destination",
            ));
        }
        let len = u16::try_from(packet.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "gost relay UDP packet too large",
            )
        })?;
        packet.prepend(2).copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
}

impl Decoder for Frames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[hi, lo]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if input.len() < len + 2 {
            return Ok(Decoded::NeedMore);
        }
        Ok(Decoded::Packet {
            addr: None,
            payload: 2..len + 2,
            consumed: len + 2,
        })
    }
}
