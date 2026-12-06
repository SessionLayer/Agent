//! Enforces the frame bound where the bytes arrive (agent-gateway-v1.md §2.1).
//!
//! The WebSocket library takes its size limits once, at connect, and the bound
//! the Agent has to apply changes after that: the 1 MiB ceiling until it has
//! accepted `HELLO_ACK`, the negotiated `max_frame_bytes` from the next frame on.
//! [`FrameGuard`] sits between the TLS stream and the library and reads the
//! WebSocket frame headers itself. A frame that would take its message past
//! `6 +` the bound in force is refused at its header, before any of its payload
//! is read.
//!
//! The guard never reads ahead. It takes exactly a header from the stream, then
//! at most that frame's payload, and it checks a header only when the library
//! asks for the bytes behind the previous frame. The library hands a message
//! over before it asks for more, so a frame that follows `HELLO_ACK` is always
//! checked against the bound `HELLO_ACK` set, however the two arrived.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::gateway::wire::{FRAME_HEADER_LEN, MAX_FRAME_BYTES_CEILING};

/// RFC 6455 §5.5: a control frame carries at most 125 payload bytes.
const MAX_CONTROL_PAYLOAD: u64 = 125;

/// FIN/opcode, mask/length, an 8-byte extended length and a 4-byte masking key.
const MAX_WS_HEADER_LEN: usize = 14;

const UPGRADE_END: &[u8; 4] = b"\r\n\r\n";

/// The `max_frame_bytes` in force on one connection.
#[derive(Debug, Clone)]
pub struct FrameBound(Arc<AtomicUsize>);

impl FrameBound {
    fn ceiling() -> Self {
        Self(Arc::new(AtomicUsize::new(MAX_FRAME_BYTES_CEILING as usize)))
    }

    pub fn set(&self, max_frame_bytes: u32) {
        self.0.store(max_frame_bytes as usize, Ordering::Relaxed);
    }

    pub fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    fn message_limit(&self) -> u64 {
        (FRAME_HEADER_LEN + self.get()) as u64
    }
}

/// Why the guard refused a WebSocket frame at its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a WebSocket frame would bring its message to {len} bytes, above the {limit} allowed")]
pub struct FrameRefused {
    pub len: u64,
    pub limit: u64,
}

impl FrameRefused {
    /// The refusal behind an I/O error the guard raised, if that is what it is.
    pub fn in_error(err: &io::Error) -> Option<Self> {
        err.get_ref()?.downcast_ref::<Self>().copied()
    }
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// The HTTP upgrade response; `matched` bytes of its terminator seen so far.
    Upgrade {
        matched: usize,
    },
    /// Collecting a frame header; nothing of it has been handed out.
    Header,
    /// Handing out an admitted header, then `payload` bytes behind it.
    HeaderOut {
        sent: usize,
        payload: u64,
    },
    Payload {
        remaining: u64,
    },
    Refused(FrameRefused),
}

pub struct FrameGuard<S> {
    inner: S,
    bound: FrameBound,
    phase: Phase,
    header: [u8; MAX_WS_HEADER_LEN],
    have: usize,
    /// Payload bytes of the data message in progress, over all its fragments.
    message: u64,
}

impl<S> FrameGuard<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            bound: FrameBound::ceiling(),
            phase: Phase::Upgrade { matched: 0 },
            header: [0; MAX_WS_HEADER_LEN],
            have: 0,
            message: 0,
        }
    }

    pub fn bound(&self) -> &FrameBound {
        &self.bound
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// How long the header is, as far as the bytes collected so far can tell.
    fn header_len(&self) -> usize {
        if self.have < 2 {
            return 2;
        }
        let extended = match self.header[1] & 0x7F {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mask = if self.header[1] & 0x80 != 0 { 4 } else { 0 };
        2 + extended + mask
    }

    /// Checks a complete header against the bound in force and returns the
    /// payload length it declares.
    fn admit(&mut self) -> Result<u64, FrameRefused> {
        let fin = self.header[0] & 0x80 != 0;
        let control = self.header[0] & 0x08 != 0;
        let len = match self.header[1] & 0x7F {
            126 => u64::from(u16::from_be_bytes([self.header[2], self.header[3]])),
            127 => {
                let mut be = [0u8; 8];
                be.copy_from_slice(&self.header[2..10]);
                u64::from_be_bytes(be)
            }
            short => u64::from(short),
        };

        if control {
            if len > MAX_CONTROL_PAYLOAD {
                return Err(FrameRefused {
                    len,
                    limit: MAX_CONTROL_PAYLOAD,
                });
            }
            return Ok(len);
        }

        let limit = self.bound.message_limit();
        let total = self.message.saturating_add(len);
        if total > limit {
            return Err(FrameRefused { len: total, limit });
        }
        self.message = if fin { 0 } else { total };
        Ok(len)
    }
}

impl<S: AsyncRead + Unpin> FrameGuard<S> {
    /// Reads and discards until the peer closes. For the moments after an
    /// `ERROR` has been sent: closing a socket that still holds unread bytes
    /// resets the connection, and a reset can overtake the `ERROR`.
    pub async fn discard_to_eof(&mut self) {
        let mut scratch = [0u8; 4096];
        while matches!(self.inner.read(&mut scratch).await, Ok(n) if n > 0) {}
    }
}

/// Reads at most `limit` bytes from `inner` into `out`.
fn poll_read_limited<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    out: &mut ReadBuf<'_>,
    limit: usize,
) -> Poll<io::Result<usize>> {
    let limit = limit.min(out.remaining());
    let mut limited = ReadBuf::new(out.initialize_unfilled_to(limit));
    ready!(Pin::new(inner).poll_read(cx, &mut limited))?;
    let n = limited.filled().len();
    out.advance(n);
    Poll::Ready(Ok(n))
}

fn upgrade_progress(matched: usize, byte: u8) -> usize {
    if byte == UPGRADE_END[matched] {
        matched + 1
    } else if byte == b'\r' {
        1
    } else {
        0
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FrameGuard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.phase {
                Phase::Upgrade { matched } => {
                    // The terminator cannot end sooner than the bytes of it
                    // still missing, so this never takes a byte past it.
                    let before = out.filled().len();
                    let want = UPGRADE_END.len() - matched;
                    ready!(poll_read_limited(&mut this.inner, cx, out, want))?;
                    let matched = out.filled()[before..]
                        .iter()
                        .fold(matched, |m, b| upgrade_progress(m, *b));
                    this.phase = if matched == UPGRADE_END.len() {
                        Phase::Header
                    } else {
                        Phase::Upgrade { matched }
                    };
                    return Poll::Ready(Ok(()));
                }
                Phase::Header => {
                    while this.have < this.header_len() {
                        let need = this.header_len();
                        let mut rest = ReadBuf::new(&mut this.header[this.have..need]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rest))?;
                        let n = rest.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        this.have += n;
                    }
                    this.phase = match this.admit() {
                        Ok(payload) => Phase::HeaderOut { sent: 0, payload },
                        Err(refused) => Phase::Refused(refused),
                    };
                }
                Phase::HeaderOut { sent, payload } => {
                    let n = (this.have - sent).min(out.remaining());
                    out.put_slice(&this.header[sent..sent + n]);
                    let sent = sent + n;
                    this.phase = if sent < this.have {
                        Phase::HeaderOut { sent, payload }
                    } else {
                        this.have = 0;
                        if payload == 0 {
                            Phase::Header
                        } else {
                            Phase::Payload { remaining: payload }
                        }
                    };
                    return Poll::Ready(Ok(()));
                }
                Phase::Payload { remaining } => {
                    let want = usize::try_from(remaining).unwrap_or(usize::MAX);
                    let n = ready!(poll_read_limited(&mut this.inner, cx, out, want))?;
                    let remaining = remaining - n as u64;
                    this.phase = if remaining == 0 {
                        Phase::Header
                    } else {
                        Phase::Payload { remaining }
                    };
                    return Poll::Ready(Ok(()));
                }
                Phase::Refused(refused) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, refused)));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FrameGuard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
