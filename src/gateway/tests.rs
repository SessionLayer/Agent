//! The frame guard, the preface and the `ERROR` answer, against a real
//! tungstenite peer over an in-memory duplex.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, client_async_with_config, WebSocketStream};

use super::client::preface;
use super::guard::{FrameGuard, FrameRefused};
use super::wire::{self, MsgType, Role, FRAME_HEADER_LEN, MAX_FRAME_BYTES_CEILING};
use super::{close_with_protocol_error, transport, GatewayError, PROTOCOL_ERROR_MESSAGE};
use crate::proto::wire::{GatewayHelloAck, Ping, VersionReject, WireError, WireErrorCode};
use crate::proto::{ComponentInfo, ProtocolVersion};

const TIMEOUT: Duration = Duration::from_secs(10);

/// Counts every byte the guard takes from the transport.
struct Counted<S> {
    inner: S,
    read: Arc<AtomicUsize>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.read
            .fetch_add(buf.filled().len() - before, Ordering::SeqCst);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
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
}

type AgentWs = WebSocketStream<FrameGuard<Counted<DuplexStream>>>;
type PeerWs = WebSocketStream<DuplexStream>;

async fn connected() -> (AgentWs, PeerWs, Arc<AtomicUsize>) {
    let (agent_io, peer_io) = tokio::io::duplex(64 * 1024);
    let read = Arc::new(AtomicUsize::new(0));
    let guarded = FrameGuard::new(Counted {
        inner: agent_io,
        read: read.clone(),
    });
    let peer = tokio::spawn(accept_async(peer_io));
    let (agent, _) = client_async_with_config(
        "ws://gateway/agent/v1/control",
        guarded,
        Some(transport::ws_config()),
    )
    .await
    .expect("upgrade through the guard");
    (agent, peer.await.unwrap().expect("accept"), read)
}

/// An unmasked WebSocket frame header, as a server writes it.
fn ws_header(fin: bool, opcode: u8, len: u64) -> Vec<u8> {
    let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
    match len {
        0..=125 => out.push(len as u8),
        126..=65535 => {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(127);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
    out
}

fn ws_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = ws_header(fin, opcode, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

const BINARY: u8 = 0x2;
const CONTINUATION: u8 = 0x0;
const PING: u8 = 0x9;

fn refusal(result: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>) -> FrameRefused {
    match result {
        Some(Err(e)) => match GatewayError::from_read("test", e) {
            GatewayError::FrameBound(refused) => refused,
            other => panic!("expected a frame-bound refusal, got {other:?}"),
        },
        other => panic!("expected a frame-bound refusal, got {other:?}"),
    }
}

fn gateway_component() -> ComponentInfo {
    ComponentInfo {
        name: "SessionLayer Gateway".to_string(),
        semver: "1.0.0".to_string(),
        protocol_min: Some(ProtocolVersion { major: 1, minor: 0 }),
        protocol_max: Some(ProtocolVersion { major: 1, minor: 0 }),
    }
}

fn hello_ack(max_frame_bytes: u32) -> GatewayHelloAck {
    GatewayHelloAck {
        component: Some(gateway_component()),
        selected: Some(ProtocolVersion { major: 1, minor: 0 }),
        heartbeat_interval_secs: 15,
        max_frame_bytes,
    }
}

fn hello_ack_frame(ack: &GatewayHelloAck) -> Vec<u8> {
    wire::encode_msg(1, MsgType::HelloAck, ack)
}

async fn expect_hello(peer: &mut PeerWs) {
    match peer.next().await {
        Some(Ok(Message::Binary(b))) => assert_eq!(b[1], MsgType::Hello as u8),
        other => panic!("expected HELLO, got {other:?}"),
    }
}

/// Everything the peer receives until the Agent is gone.
async fn drain(peer: &mut PeerWs) -> Vec<Message> {
    let mut got = Vec::new();
    while let Some(Ok(msg)) = peer.next().await {
        got.push(msg);
    }
    got
}

fn assert_protocol_error_then_close(got: &[Message], version: u8) {
    let [Message::Binary(frame), Message::Close(_)] = got else {
        panic!("expected exactly ERROR then a close, got {got:?}");
    };
    assert_eq!(frame[0], version, "VER of the ERROR frame");
    assert_eq!(frame[1], MsgType::Error as u8);
    let declared = u32::from_be_bytes([frame[2], frame[3], frame[4], frame[5]]) as usize;
    assert_eq!(declared, frame.len() - FRAME_HEADER_LEN);
    let error = WireError::decode(&frame[FRAME_HEADER_LEN..]).expect("WireError");
    assert_eq!(error.code, WireErrorCode::Protocol as i32);
    assert_eq!(error.message, PROTOCOL_ERROR_MESSAGE);
}

#[tokio::test]
async fn frames_under_the_bound_pass_in_both_directions() {
    let (mut agent, mut peer, _) = connected().await;
    let ceiling = FRAME_HEADER_LEN + MAX_FRAME_BYTES_CEILING as usize;
    let sizes = [0usize, 1, 125, 126, 65535, 65536, ceiling];

    let sender = tokio::spawn(async move {
        for (i, size) in sizes.into_iter().enumerate() {
            peer.send(Message::Binary(vec![i as u8; size].into()))
                .await
                .unwrap();
        }
        peer.send(Message::Ping(vec![7; 125].into())).await.unwrap();
        let replies = [peer.next().await, peer.next().await];
        (peer, replies)
    });

    for (i, size) in sizes.into_iter().enumerate() {
        match agent.next().await {
            Some(Ok(Message::Binary(b))) => {
                assert_eq!(b.len(), size);
                assert!(
                    b.iter().all(|x| *x == i as u8),
                    "message {i} arrived intact"
                );
            }
            other => panic!("message {i} of {size} bytes: {other:?}"),
        }
    }
    assert!(matches!(agent.next().await, Some(Ok(Message::Ping(_)))));
    agent
        .send(Message::Binary(b"from the agent".to_vec().into()))
        .await
        .unwrap();

    let (_peer, replies) = sender.await.unwrap();
    assert!(
        replies
            .iter()
            .any(|m| matches!(m, Some(Ok(Message::Pong(_))))),
        "the library still answers a ping through the guard: {replies:?}"
    );
    assert!(
        replies
            .iter()
            .any(|m| matches!(m, Some(Ok(Message::Binary(b))) if &b[..] == b"from the agent")),
        "{replies:?}"
    );
}

#[tokio::test]
async fn an_oversized_frame_is_refused_at_its_header_and_its_payload_is_never_read() {
    for (bound, len) in [
        (4096u32, 4096 + 7),
        (4096, 70_000),
        (
            MAX_FRAME_BYTES_CEILING,
            u64::from(MAX_FRAME_BYTES_CEILING) + 7,
        ),
        (MAX_FRAME_BYTES_CEILING, u64::MAX >> 1),
        (MAX_FRAME_BYTES_CEILING, u64::MAX),
    ] {
        let (mut agent, mut peer, read) = connected().await;
        agent.get_ref().bound().set(bound);
        let before = read.load(Ordering::SeqCst);

        let header = ws_header(true, BINARY, len);
        let mut bytes = header.clone();
        bytes.extend_from_slice(&[0xAB; 4096]);
        peer.get_mut().write_all(&bytes).await.unwrap();

        let refused = refusal(agent.next().await);
        assert_eq!(
            refused,
            FrameRefused {
                len,
                limit: u64::from(bound) + FRAME_HEADER_LEN as u64
            }
        );
        assert_eq!(
            read.load(Ordering::SeqCst) - before,
            header.len(),
            "bound {bound}, frame of {len}: only the header left the transport"
        );
    }
}

#[tokio::test]
async fn a_frame_exactly_at_the_bound_passes_and_one_byte_more_does_not() {
    let (mut agent, mut peer, _) = connected().await;
    agent.get_ref().bound().set(4096);
    let limit = 4096 + FRAME_HEADER_LEN;

    peer.get_mut()
        .write_all(&ws_frame(true, BINARY, &vec![1; limit]))
        .await
        .unwrap();
    assert!(matches!(agent.next().await, Some(Ok(Message::Binary(b))) if b.len() == limit));

    peer.get_mut()
        .write_all(&ws_frame(true, BINARY, &vec![1; limit + 1]))
        .await
        .unwrap();
    refusal(agent.next().await);
}

#[tokio::test]
async fn fragments_accumulate_towards_the_bound() {
    let limit = 4096 + FRAME_HEADER_LEN;

    // 3000 + 1000 + the rest: exactly at the limit is one message.
    let (mut agent, mut peer, _) = connected().await;
    agent.get_ref().bound().set(4096);
    let mut bytes = ws_frame(false, BINARY, &[1; 3000]);
    bytes.extend(ws_frame(false, CONTINUATION, &[2; 1000]));
    // A control frame between fragments is not part of the message.
    bytes.extend(ws_frame(true, PING, &[9; 125]));
    bytes.extend(ws_frame(true, CONTINUATION, &vec![3; limit - 4000]));
    // The count starts again with the next message.
    bytes.extend(ws_frame(true, BINARY, &vec![4; limit]));
    peer.get_mut().write_all(&bytes).await.unwrap();

    assert!(matches!(agent.next().await, Some(Ok(Message::Ping(_)))));
    assert!(matches!(agent.next().await, Some(Ok(Message::Binary(b))) if b.len() == limit));
    assert!(matches!(agent.next().await, Some(Ok(Message::Binary(b))) if b.len() == limit));

    // One byte more, and the fragment that crosses the limit is refused at its
    // header: its payload stays in the transport.
    let (mut agent, mut peer, read) = connected().await;
    agent.get_ref().bound().set(4096);
    let mut bytes = ws_frame(false, BINARY, &[1; 3000]);
    bytes.extend(ws_frame(false, CONTINUATION, &[2; 1000]));
    let admitted = bytes.len();
    let last = ws_header(true, CONTINUATION, (limit - 4000 + 1) as u64);
    bytes.extend_from_slice(&last);
    bytes.extend_from_slice(&vec![3; limit - 4000 + 1]);
    let before = read.load(Ordering::SeqCst);
    peer.get_mut().write_all(&bytes).await.unwrap();

    let refused = refusal(agent.next().await);
    assert_eq!(
        refused,
        FrameRefused {
            len: limit as u64 + 1,
            limit: limit as u64
        }
    );
    assert_eq!(read.load(Ordering::SeqCst) - before, admitted + last.len());
}

#[tokio::test]
async fn an_oversized_control_frame_is_refused_at_its_header() {
    let (mut agent, mut peer, read) = connected().await;
    let before = read.load(Ordering::SeqCst);
    let header = ws_header(true, PING, 126);
    let mut bytes = header.clone();
    bytes.extend_from_slice(&[0; 126]);
    peer.get_mut().write_all(&bytes).await.unwrap();

    assert_eq!(
        refusal(agent.next().await),
        FrameRefused {
            len: 126,
            limit: 125
        }
    );
    assert_eq!(read.load(Ordering::SeqCst) - before, header.len());
}

/// The race the bound switch must not lose: `HELLO_ACK` and the frame behind it
/// arrive in one write. The second frame is held to the bound `HELLO_ACK` set,
/// not to the ceiling that was in force when its bytes arrived.
#[tokio::test]
async fn a_frame_pipelined_behind_hello_ack_is_checked_against_the_new_bound() {
    const PAYLOAD: usize = 8192;

    // 8192 is under the ceiling and over a negotiated 4096.
    let (mut agent, mut peer, read) = connected().await;
    let next_header = ws_header(true, BINARY, PAYLOAD as u64);
    let gateway = tokio::spawn(async move {
        expect_hello(&mut peer).await;
        let mut bytes = ws_frame(true, BINARY, &hello_ack_frame(&hello_ack(4096)));
        bytes.extend(ws_frame(true, BINARY, &[0x5A; PAYLOAD]));
        peer.get_mut().write_all(&bytes).await.unwrap();
        peer
    });

    let negotiated = preface(&mut agent, Role::Control, TIMEOUT).await.unwrap();
    assert_eq!(negotiated.max_frame_bytes, 4096);
    assert_eq!(agent.get_ref().bound().get(), 4096);
    let _peer = gateway.await.unwrap();

    let before = read.load(Ordering::SeqCst);
    assert_eq!(
        refusal(agent.next().await),
        FrameRefused {
            len: PAYLOAD as u64,
            limit: 4096 + FRAME_HEADER_LEN as u64
        }
    );
    assert_eq!(
        read.load(Ordering::SeqCst) - before,
        next_header.len(),
        "the guard had not read past HELLO_ACK, and then took only the next header"
    );

    // The same bytes behind a HELLO_ACK that negotiates 64 KiB are admitted.
    let (mut agent, mut peer, _) = connected().await;
    let gateway = tokio::spawn(async move {
        expect_hello(&mut peer).await;
        let mut bytes = ws_frame(true, BINARY, &hello_ack_frame(&hello_ack(65536)));
        bytes.extend(ws_frame(true, BINARY, &[0x5A; PAYLOAD]));
        peer.get_mut().write_all(&bytes).await.unwrap();
        peer
    });
    preface(&mut agent, Role::Control, TIMEOUT).await.unwrap();
    let _peer = gateway.await.unwrap();
    assert!(matches!(agent.next().await, Some(Ok(Message::Binary(b))) if b.len() == PAYLOAD));
}

#[tokio::test]
async fn the_bound_stays_at_the_ceiling_until_a_hello_ack_is_accepted() {
    let (mut agent, mut peer, _) = connected().await;
    assert_eq!(
        agent.get_ref().bound().get(),
        MAX_FRAME_BYTES_CEILING as usize
    );

    let gateway = tokio::spawn(async move {
        expect_hello(&mut peer).await;
        let mut refused = hello_ack(4096);
        refused.selected = Some(ProtocolVersion { major: 1, minor: 1 });
        peer.send(Message::Binary(hello_ack_frame(&refused).into()))
            .await
            .unwrap();
        drain(&mut peer).await
    });

    let err = preface(&mut agent, Role::Control, TIMEOUT)
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::HelloAck(_)), "{err:?}");
    assert_eq!(
        agent.get_ref().bound().get(),
        MAX_FRAME_BYTES_CEILING as usize,
        "a refused HELLO_ACK negotiates nothing"
    );
    drop(agent);
    assert_protocol_error_then_close(&gateway.await.unwrap(), 1);
}

/// After the guard has failed the read side, the write side still carries the
/// `ERROR` to the peer.
#[tokio::test]
async fn error_reaches_the_peer_after_the_guard_refused_a_frame() {
    let (mut agent, mut peer, _) = connected().await;
    agent.get_ref().bound().set(4096);

    let mut bytes = ws_header(true, BINARY, 60_000);
    bytes.extend_from_slice(&vec![0xEE; 60_000]);
    peer.get_mut().write_all(&bytes).await.unwrap();
    let gateway = tokio::spawn(async move { drain(&mut peer).await });

    let err = match agent.next().await {
        Some(Err(e)) => GatewayError::from_read("control channel", e),
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert!(err.is_protocol_error(), "{err:?}");
    assert!(agent.next().await.is_none(), "the read side is finished");

    close_with_protocol_error(&mut agent, 1).await;
    drop(agent);
    assert_protocol_error_then_close(&gateway.await.unwrap(), 1);
}

async fn preface_answered_with(replies: Vec<Message>) -> (GatewayError, Vec<Message>) {
    let (mut agent, mut peer, _) = connected().await;
    let gateway = tokio::spawn(async move {
        expect_hello(&mut peer).await;
        for reply in replies {
            peer.send(reply).await.unwrap();
        }
        drain(&mut peer).await
    });
    let err = preface(&mut agent, Role::Control, TIMEOUT)
        .await
        .expect_err("the preface must fail");
    drop(agent);
    (err, gateway.await.unwrap())
}

fn binary(frame: Vec<u8>) -> Message {
    Message::Binary(frame.into())
}

#[tokio::test]
async fn a_hello_ack_that_fails_its_checks_is_answered_with_error() {
    let mut no_selected = hello_ack(65536);
    no_selected.selected = None;
    let mut no_component = hello_ack(65536);
    no_component.component = None;
    let mut not_resolved = hello_ack(65536);
    not_resolved.selected = Some(ProtocolVersion { major: 1, minor: 1 });
    let mut other_major = hello_ack(65536);
    other_major.selected = Some(ProtocolVersion { major: 2, minor: 0 });
    let mut no_heartbeat = hello_ack(65536);
    no_heartbeat.heartbeat_interval_secs = 0;
    let mut hostile_name = hello_ack(4095);
    hostile_name.component.as_mut().unwrap().name = "ECHO-ME-BACK".to_string();

    for (what, ack) in [
        ("no selected", no_selected),
        ("no component", no_component),
        ("selected is not the resolved version", not_resolved),
        ("selected another major", other_major),
        ("heartbeat out of bounds", no_heartbeat),
        ("max_frame_bytes below its bounds", hostile_name),
        (
            "max_frame_bytes above its bounds",
            hello_ack(MAX_FRAME_BYTES_CEILING + 1),
        ),
    ] {
        let (err, got) = preface_answered_with(vec![binary(hello_ack_frame(&ack))]).await;
        assert!(matches!(err, GatewayError::HelloAck(_)), "{what}: {err:?}");
        // VER is protocol_max.major: nothing was negotiated.
        assert_protocol_error_then_close(&got, 1);
    }
}

#[tokio::test]
async fn codec_errors_and_text_in_the_preface_are_answered_with_error() {
    let mut wrong_ver = hello_ack_frame(&hello_ack(65536));
    wrong_ver[0] = 2;
    let mut trailing = hello_ack_frame(&hello_ack(65536));
    trailing.push(0);

    for (what, reply) in [
        ("a text message", Message::Text("ECHO-ME-BACK".into())),
        ("a short frame", binary(vec![1, 2, 0])),
        ("a wrong VER", binary(wrong_ver)),
        ("trailing bytes", binary(trailing)),
        (
            "a type only an Agent sends",
            binary(wire::encode(1, MsgType::Hello, b"")),
        ),
        ("a reserved type", binary(vec![1, 0x7F, 0, 0, 0, 0])),
        (
            "an undecodable payload",
            binary(wire::encode(1, MsgType::HelloAck, &[0xFF; 4])),
        ),
        (
            "a frame that is not legal in this state",
            binary(wire::encode_msg(1, MsgType::Ping, &Ping { nonce: 1 })),
        ),
    ] {
        let (err, got) = preface_answered_with(vec![reply]).await;
        assert!(err.is_protocol_error(), "{what}: {err:?}");
        assert_protocol_error_then_close(&got, 1);
    }
}

#[tokio::test]
async fn the_agent_never_answers_an_error_or_a_version_reject() {
    let error = wire::out::error(1, WireErrorCode::Protocol, "from the gateway");
    let reject = wire::encode_msg(
        1,
        MsgType::VersionReject,
        &VersionReject {
            gateway_min: Some(ProtocolVersion { major: 9, minor: 0 }),
            gateway_max: Some(ProtocolVersion { major: 9, minor: 9 }),
        },
    );

    for reply in [binary(error), binary(reject)] {
        let (err, got) = preface_answered_with(vec![reply]).await;
        assert!(!err.is_protocol_error(), "{err:?}");
        assert!(got.is_empty(), "the Agent closed without a frame: {got:?}");
    }
}

/// WebSocket Ping and Pong are transport liveness, not frames of this
/// protocol: the preface waits through them for `HELLO_ACK`, and the Ping is
/// answered with a Pong.
#[tokio::test]
async fn websocket_ping_and_pong_before_hello_ack_are_not_protocol_errors() {
    let (mut agent, mut peer, _) = connected().await;
    let gateway = tokio::spawn(async move {
        expect_hello(&mut peer).await;
        peer.send(Message::Ping(b"liveness".to_vec().into()))
            .await
            .unwrap();
        peer.send(Message::Pong(b"unsolicited".to_vec().into()))
            .await
            .unwrap();
        peer.send(binary(hello_ack_frame(&hello_ack(65536))))
            .await
            .unwrap();
        drain(&mut peer).await
    });

    let negotiated = preface(&mut agent, Role::DialBack, TIMEOUT)
        .await
        .expect("a ping before HELLO_ACK does not fail the preface");
    assert_eq!(negotiated.max_frame_bytes, 65536);
    drop(agent);

    let got = gateway.await.unwrap();
    assert!(
        matches!(&got[..], [Message::Pong(p)] if &p[..] == b"liveness"),
        "exactly the Pong, and no ERROR: {got:?}"
    );
}
