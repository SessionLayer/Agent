//! **The splice target is never taken from the wire.**
//! `DIAL_BACK_REQUEST` carries no target by design; the destination comes only from
//! [`crate::config::GatewayConfig::splice_addr`], which is validated to be loopback
//! at startup. No Gateway - however compromised - can redirect the splice or use
//! the Agent as a network pivot.

use std::time::Duration;

use futures_util::{FutureExt, SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use crate::config::GatewayConfig;
use crate::gateway::client::{next_frame, preface};
use crate::gateway::transport::{self, GatewayWs, DIALBACK_PATH};
use crate::gateway::wire::{self, Inbound, Role};
use crate::gateway::{close_with_protocol_error, GatewayError, Negotiated};
use crate::identity::Credential;
use crate::proto::wire::{
    DialBackAuth, DialBackErrorCode, DialBackRequest, StreamClose, StreamCloseReason,
};

const CHUNK: usize = 16 * 1024;

const HALF_CLOSE_DRAIN: Duration = Duration::from_secs(10);

type Failure = (DialBackErrorCode, GatewayError);

fn configured_endpoint<'a>(
    config: &'a GatewayConfig,
    endpoint: &str,
) -> Option<&'a crate::config::GatewayEndpoint> {
    let wanted = transport::authority_of(endpoint).ok()?;
    config
        .endpoints
        .iter()
        .find(|e| transport::authority_of(&e.url).ok().as_deref() == Some(wanted.as_str()))
}

pub struct Live {
    ws: GatewayWs,
    tcp: TcpStream,
    negotiated: Negotiated,
}

impl Live {
    pub async fn run(self) -> StreamCloseReason {
        splice(self.ws, self.tcp, self.negotiated).await
    }
}

pub async fn dial_back(
    config: &GatewayConfig,
    cred: &Credential,
    mut req: DialBackRequest,
) -> Result<Live, Failure> {
    let token = Zeroizing::new(std::mem::take(&mut req.token));
    let request_id = req.request_id.clone();

    // The other wire-carried destination, `dial_back_endpoint`, MUST be a
    // configured Gateway. Otherwise a hostile authenticated Gateway could aim the
    // Agent's TCP connect and TLS ClientHello at any address the node reaches
    // (a weak network-pivot/recon primitive, though TLS then fails closed).
    let Some(gateway) = configured_endpoint(config, &req.dial_back_endpoint) else {
        tracing::warn!(
            request_id = %request_id.escape_debug(),
            endpoint = %req.dial_back_endpoint.escape_debug(),
            "refusing a dial-back to an endpoint this Agent was not configured to reach"
        );
        return Err((
            DialBackErrorCode::Refused,
            GatewayError::Endpoint {
                endpoint: req.dial_back_endpoint.clone(),
                reason: "not among the configured --gateway-endpoint set".to_string(),
            },
        ));
    };

    let mut ws = transport::connect(
        &req.dial_back_endpoint,
        &gateway.server_name,
        DIALBACK_PATH,
        cred,
        config.connect_timeout,
    )
    .await
    .map_err(|e| (DialBackErrorCode::TransportFailed, e))?;

    let negotiated = preface(&mut ws, Role::DialBack, config.connect_timeout)
        .await
        .map_err(|e| (DialBackErrorCode::TransportFailed, e))?;

    let auth = wire::out::dial_back_auth(
        negotiated.version,
        &DialBackAuth {
            token: token.to_string(),
            request_id: request_id.clone(),
        },
    );
    drop(token);
    ws.send(Message::Binary(auth.into())).await.map_err(|e| {
        (
            DialBackErrorCode::TransportFailed,
            GatewayError::Io {
                what: "dial-back connection",
                reason: e.to_string(),
            },
        )
    })?;

    if let Err(failure) = await_accept(&mut ws, negotiated, config.connect_timeout).await {
        if failure.1.is_protocol_error() {
            close_with_protocol_error(&mut ws, negotiated.version).await;
        }
        return Err(failure);
    }

    let tcp = match tokio::time::timeout(
        config.connect_timeout,
        TcpStream::connect(config.splice_addr),
    )
    .await
    {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => {
            return Err(local_dial_failed(&mut ws, negotiated, e.to_string()).await);
        }
        Err(_) => {
            let after = config.connect_timeout;
            return Err(local_dial_failed(
                &mut ws,
                negotiated,
                format!("timed out after {after:?}"),
            )
            .await);
        }
    };
    let _ = tcp.set_nodelay(true);

    // STREAM_OPEN tells the Gateway the loopback connection is up; it hands the
    // stream to the inner leg only then.
    ws.send(Message::Binary(
        wire::out::stream_open(negotiated.version).into(),
    ))
    .await
    .map_err(|e| {
        (
            DialBackErrorCode::TransportFailed,
            GatewayError::Io {
                what: "dial-back connection",
                reason: e.to_string(),
            },
        )
    })?;

    tracing::info!(
        request_id = %request_id.escape_debug(),
        session_id = %req.session_id.escape_debug(),
        splice_addr = %config.splice_addr,
        "splice live (opaque ciphertext; the Agent never reads it)"
    );

    Ok(Live {
        ws,
        tcp,
        negotiated,
    })
}

async fn await_accept(
    ws: &mut GatewayWs,
    negotiated: Negotiated,
    timeout: Duration,
) -> Result<(), Failure> {
    let bytes = match tokio::time::timeout(timeout, next_frame(ws, "dial-back connection")).await {
        Ok(Ok(bytes)) => bytes,
        // The Gateway refuses a token by closing.
        Ok(Err(GatewayError::Closed)) => {
            return Err((DialBackErrorCode::TokenRejected, GatewayError::Closed));
        }
        Ok(Err(e)) => return Err((DialBackErrorCode::TransportFailed, e)),
        Err(_) => {
            return Err((
                DialBackErrorCode::TransportFailed,
                GatewayError::Preface(format!("no DIAL_BACK_ACCEPT within {timeout:?}")),
            ))
        }
    };

    match wire::decode(
        &bytes,
        negotiated.version,
        negotiated.max_frame_bytes,
        Role::DialBack,
    ) {
        Ok(Inbound::DialBackAccept(_)) => Ok(()),
        Ok(Inbound::Error(err)) => {
            tracing::warn!(
                code = err.code,
                message = %err.message.escape_debug(),
                "Gateway refused the dial-back token"
            );
            Err((
                DialBackErrorCode::TokenRejected,
                GatewayError::Preface("dial-back token refused".to_string()),
            ))
        }
        Ok(other) => Err((
            DialBackErrorCode::TransportFailed,
            GatewayError::Unexpected {
                expected: "DIAL_BACK_ACCEPT",
                got: other.msg_type(),
            },
        )),
        Err(e) => Err((
            DialBackErrorCode::TransportFailed,
            GatewayError::Protocol(e),
        )),
    }
}

async fn local_dial_failed(ws: &mut GatewayWs, negotiated: Negotiated, reason: String) -> Failure {
    let close = wire::out::stream_close(
        negotiated.version,
        &StreamClose {
            reason: StreamCloseReason::LocalDialFailed as i32,
        },
    );
    let _ = ws.send(Message::Binary(close.into())).await;
    let _ = ws.close(None).await;
    (
        DialBackErrorCode::LocalDialFailed,
        GatewayError::Connect {
            endpoint: "the node's local sshd".to_string(),
            reason,
        },
    )
}

async fn splice(ws: GatewayWs, tcp: TcpStream, negotiated: Negotiated) -> StreamCloseReason {
    let (mut sink, mut stream) = ws.split();
    let (mut node_rd, mut node_wr) = tcp.into_split();
    let frame_cap = CHUNK.min(negotiated.max_frame_bytes as usize);
    let version = negotiated.version;

    // The reader sees a protocol error but the answering `ERROR` must go out
    // through the writer, so both tasks hand their half back and the connection
    // closes in one piece (no `ERROR` when the Gateway sent it).
    let (fatal_tx, fatal_rx) = oneshot::channel::<()>();
    let mut fatal_rx = fatal_rx.fuse();

    let to_node = tokio::spawn(async move {
        let fault = loop {
            let bytes = match stream.next().await {
                Some(Ok(Message::Binary(b))) => b,
                Some(Ok(Message::Text(_))) => {
                    break GatewayError::Protocol(wire::CodecError::TextMessage)
                }
                Some(Ok(Message::Close(_))) | None => {
                    let _ = node_wr.shutdown().await;
                    return (StreamCloseReason::Eof, None);
                }
                Some(Ok(_)) => continue,
                Some(Err(e)) => match GatewayError::from_read("dial-back connection", e) {
                    refused @ GatewayError::FrameBound(_) => break refused,
                    _ => {
                        let _ = node_wr.shutdown().await;
                        return (StreamCloseReason::Eof, None);
                    }
                },
            };
            match wire::decode(&bytes, version, negotiated.max_frame_bytes, Role::DialBack) {
                Ok(Inbound::StreamData(data)) => {
                    if node_wr.write_all(&data).await.is_err() {
                        return (StreamCloseReason::IoError, None);
                    }
                }
                Ok(Inbound::StreamClose(_)) => {
                    let _ = node_wr.shutdown().await;
                    return (StreamCloseReason::Eof, None);
                }
                Ok(Inbound::Error(err)) => {
                    tracing::warn!(
                        code = err.code,
                        message = %err.message.escape_debug(),
                        "Gateway reported a protocol error on the dial-back connection; closing"
                    );
                    let _ = fatal_tx.send(());
                    return (StreamCloseReason::IoError, Some((stream, false)));
                }
                Ok(other) => {
                    break GatewayError::Unexpected {
                        expected: "STREAM_DATA or STREAM_CLOSE",
                        got: other.msg_type(),
                    }
                }
                Err(e) => break GatewayError::Protocol(e),
            }
        };
        tracing::warn!(error = %fault, "protocol error on the dial-back connection");
        let _ = fatal_tx.send(());
        (StreamCloseReason::IoError, Some((stream, true)))
    });

    let to_gateway = tokio::spawn(async move {
        let mut buf = vec![0u8; frame_cap];
        let reason = loop {
            let read = tokio::select! {
                biased;
                Ok(()) = &mut fatal_rx => {
                    return (StreamCloseReason::IoError, Some(sink));
                }
                read = node_rd.read(&mut buf) => read,
            };
            match read {
                Ok(0) => break StreamCloseReason::Eof,
                Ok(n) => {
                    let frame = wire::encode(version, wire::MsgType::StreamData, &buf[..n]);
                    // `send` flushes, so a slow Gateway backpressures the node read
                    // rather than growing a buffer here.
                    if sink.send(Message::Binary(frame.into())).await.is_err() {
                        break StreamCloseReason::IoError;
                    }
                }
                Err(_) => break StreamCloseReason::IoError,
            }
        };
        let close = wire::out::stream_close(
            version,
            &StreamClose {
                reason: reason as i32,
            },
        );
        let _ = sink.send(Message::Binary(close.into())).await;
        let _ = sink.close().await;
        (reason, None)
    });

    // Clean half-close: the task that hit EOF has already shut its peer's write
    // half, so the OTHER direction drains in-flight bytes instead of being aborted,
    // bounded by HALF_CLOSE_DRAIN so a peer that never reciprocates cannot pin the
    // splice and its concurrency permit. The grace starts only after the first
    // direction ends.
    let (mut to_node, mut to_gateway) = (to_node, to_gateway);
    let (reason, fatal, sink) = tokio::select! {
        r = &mut to_node => {
            let (reason, fatal) = r.unwrap_or((StreamCloseReason::IoError, None));
            let other = tokio::time::timeout(HALF_CLOSE_DRAIN, &mut to_gateway).await;
            to_gateway.abort();
            let sink = other.ok().and_then(Result::ok).and_then(|(_, sink)| sink);
            (reason, fatal, sink)
        }
        r = &mut to_gateway => {
            let (reason, sink) = r.unwrap_or((StreamCloseReason::IoError, None));
            let other = tokio::time::timeout(HALF_CLOSE_DRAIN, &mut to_node).await;
            to_node.abort();
            let fatal = other.ok().and_then(Result::ok).and_then(|(_, fatal)| fatal);
            (reason, fatal, sink)
        }
    };

    if let (Some((stream, answer)), Some(sink)) = (fatal, sink) {
        if let Ok(mut ws) = sink.reunite(stream) {
            if answer {
                close_with_protocol_error(&mut ws, version).await;
            } else {
                let _ = ws.close(None).await;
            }
        }
    }
    reason
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_data_frames_never_exceed_the_negotiated_bound() {
        for max_frame_bytes in [wire::MIN_FRAME_BYTES, 8192, wire::PREFERRED_MAX_FRAME_BYTES] {
            let cap = CHUNK.min(max_frame_bytes as usize);
            assert!(cap <= max_frame_bytes as usize);
            let frame = wire::encode(1, wire::MsgType::StreamData, &vec![0u8; cap]);
            assert_eq!(frame.len(), wire::FRAME_HEADER_LEN + cap);
        }
    }

    fn config_with(endpoints: &[&str]) -> GatewayConfig {
        GatewayConfig {
            endpoints: endpoints
                .iter()
                .map(|s| crate::config::GatewayEndpoint {
                    url: s.to_string(),
                    failure_domain: s.to_string(),
                    server_name: "gateway".to_string(),
                })
                .collect(),
            splice_addr: "127.0.0.1:22".parse().unwrap(),
            max_concurrent_splices: 32,
            min_control_channels: 1,
            connect_timeout: Duration::from_secs(5),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            drain_deadline: Duration::from_secs(30),
        }
    }

    #[test]
    fn dial_back_endpoint_must_be_a_configured_gateway() {
        let config = config_with(&["wss://gw-a.example:8443", "wss://gw-b.example:8443"]);

        assert!(
            configured_endpoint(&config, "wss://gw-a.example:8443/agent/v1/dialback").is_some()
        );
        assert!(configured_endpoint(&config, "wss://gw-b.example:8443").is_some());

        assert!(
            configured_endpoint(&config, "wss://GW-A.Example:8443").is_some(),
            "a host differing only in case is the same Gateway"
        );

        for pivot in [
            "wss://gw-a.example:9999",
            "wss://evil.example:8443",
            "wss://10.0.0.5:8443",
            "wss://127.0.0.1:8443",
            "wss://169.254.169.254:80",
            "not-a-uri",
            "ws://gw-a.example:8443",
        ] {
            assert!(
                configured_endpoint(&config, pivot).is_none(),
                "{pivot} must not be treated as a configured Gateway"
            );
        }
    }
}
