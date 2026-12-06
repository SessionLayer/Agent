pub mod client;
pub mod guard;
pub mod splice;
pub mod transport;
pub mod wire;

#[cfg(test)]
mod tests;

pub use client::GatewayClient;

use std::time::Duration;

use futures_util::SinkExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

use crate::proto::wire::WireErrorCode;

/// The `message` of every `ERROR` this Agent sends. Fixed: an `ERROR` never
/// echoes anything the peer sent.
pub const PROTOCOL_ERROR_MESSAGE: &str = "protocol error";

/// How long the Agent spends delivering an `ERROR` and closing behind it.
const ERROR_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

pub fn default_failure_domain(endpoint: &str) -> Option<String> {
    transport::host_of(endpoint)
}

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("invalid Gateway endpoint {endpoint:?}: {reason}")]
    Endpoint { endpoint: String, reason: String },

    #[error("the credential's CA chain is unusable as a trust anchor: {0}")]
    TrustAnchor(String),

    #[error("the credential is unusable as a TLS client identity: {0}")]
    ClientIdentity(String),

    #[error("failed to connect to {endpoint}: {reason}")]
    Connect { endpoint: String, reason: String },

    #[error("TLS handshake with {endpoint} failed: {reason}")]
    Tls { endpoint: String, reason: String },

    #[error("WebSocket upgrade to {endpoint} failed: {reason}")]
    WebSocket { endpoint: String, reason: String },

    #[error("timed out connecting to {endpoint} after {after:?}")]
    Timeout { endpoint: String, after: Duration },

    #[error("wire protocol error: {0}")]
    Protocol(#[from] wire::CodecError),

    #[error(
        "Gateway rejected our protocol version (supports {gateway_min}-{gateway_max}); \
             failing closed - the Agent will not downgrade or guess"
    )]
    VersionRejected {
        gateway_min: String,
        gateway_max: String,
    },

    #[error("connection preface failed: {0}")]
    Preface(String),

    #[error("refusing the Gateway's HELLO_ACK: {0}")]
    HelloAck(String),

    #[error("expected {expected}, got {got:?}")]
    Unexpected {
        expected: &'static str,
        got: wire::MsgType,
    },

    #[error("frame bound: {0}")]
    FrameBound(#[from] guard::FrameRefused),

    #[error("the connection closed")]
    Closed,

    #[error("i/o error on the {what}: {reason}")]
    Io { what: &'static str, reason: String },
}

impl GatewayError {
    /// Whether this is a protocol error of agent-gateway-v1.md §2.2, which the
    /// Agent answers with `ERROR` before it closes. A transport failure, a
    /// timeout, or an `ERROR` or `VERSION_REJECT` from the Gateway is not.
    pub fn is_protocol_error(&self) -> bool {
        matches!(
            self,
            Self::Protocol(_) | Self::HelloAck(_) | Self::Unexpected { .. } | Self::FrameBound(_)
        )
    }

    /// A failed read. A frame the guard refused at its header surfaces from the
    /// WebSocket library as an I/O error; it is a protocol error, not a dead
    /// transport.
    pub(crate) fn from_read(what: &'static str, err: WsError) -> Self {
        if let WsError::Io(io) = &err {
            if let Some(refused) = guard::FrameRefused::in_error(io) {
                return Self::FrameBound(refused);
            }
        }
        Self::Io {
            what,
            reason: err.to_string(),
        }
    }
}

/// Sends `ERROR` with code `PROTOCOL`, then closes. Best effort: whatever fails
/// here, the caller drops the connection next.
pub(crate) async fn close_with_protocol_error<S>(
    ws: &mut WebSocketStream<guard::FrameGuard<S>>,
    version: u8,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let frame = wire::out::error(version, WireErrorCode::Protocol, PROTOCOL_ERROR_MESSAGE);
    let farewell = async {
        ws.send(Message::Binary(frame.into())).await.ok()?;
        ws.close(None).await.ok()?;
        let raw = ws.get_mut();
        raw.shutdown().await.ok()?;
        raw.discard_to_eof().await;
        Some(())
    };
    let _ = tokio::time::timeout(ERROR_CLOSE_TIMEOUT, farewell).await;
}

#[derive(Debug, Clone, Copy)]
pub struct Negotiated {
    pub version: u8,
    pub heartbeat_interval: Duration,
    pub max_frame_bytes: u32,
}
