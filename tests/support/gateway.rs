#![allow(dead_code)]
#![allow(clippy::result_large_err)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use sessionlayer_agent::gateway::wire::{encode, encode_msg, MsgType, FRAME_HEADER_LEN};
use sessionlayer_agent::proto::wire::{
    AgentHello, DialBackAccept, DialBackAuth, DialBackRequest, DialBackResult, GatewayHelloAck,
    Ping, Pong, StreamClose, StreamCloseReason, VersionReject, WireError, WireErrorCode,
};
use sessionlayer_agent::proto::{ComponentInfo, ProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use super::MockCp;

pub const GATEWAY_SERVER_NAME: &str = "gateway";

const CONTROL_PATH: &str = "/agent/v1/control";
const DIALBACK_PATH: &str = "/agent/v1/dialback";

/// How long any one wait in this harness may take. Each helper takes its
/// deadline once, when the wait starts, so events or frames that are not the
/// one it wants cannot extend it: a test fails here instead of hanging.
const WAIT: Duration = Duration::from_secs(20);

fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + WAIT
}

type ServerWs = WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>;

#[derive(Debug, Clone)]
pub struct Frame {
    pub version: u8,
    pub ty: u8,
    pub payload: Vec<u8>,
}

fn decode_frame(bytes: &[u8]) -> Option<Frame> {
    if bytes.len() < FRAME_HEADER_LEN {
        return None;
    }
    let declared = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    let payload = &bytes[FRAME_HEADER_LEN..];
    if declared != payload.len() {
        return None;
    }
    Some(Frame {
        version: bytes[0],
        ty: bytes[1],
        payload: payload.to_vec(),
    })
}

#[derive(Debug, Clone)]
pub struct GwOptions {
    pub heartbeat_secs: u32,
    pub max_frame_bytes: u32,
    pub version_reject: bool,
    pub bogus_selected: Option<(u32, u32)>,
    pub ping: bool,
    pub expect_token: Option<String>,
    /// Send a WebSocket Ping in each handshake wait state: before `HELLO_ACK`
    /// on both roles, and before `DIAL_BACK_ACCEPT`.
    pub ws_ping_in_handshake: bool,
    pub server_name: Option<String>,
}

impl Default for GwOptions {
    fn default() -> Self {
        Self {
            heartbeat_secs: 1,
            max_frame_bytes: 64 * 1024,
            version_reject: false,
            bogus_selected: None,
            ping: false,
            expect_token: None,
            ws_ping_in_handshake: false,
            server_name: None,
        }
    }
}

#[derive(Debug)]
pub enum GwEvent {
    Registered(Box<AgentHello>),
    ControlClosed,
    Result(DialBackResult),
    Spliced(Box<DialBackConn>),
    DialBackFailed(String),
    /// The Agent sent `ERROR`; `version` is the frame's VER byte.
    AgentError {
        version: u8,
        error: WireError,
    },
}

enum Cmd {
    Send(Vec<u8>),
    Raw(Message),
    Close,
}

pub struct DialBackConn {
    ws: ServerWs,
    version: u8,
    ws_pongs: Arc<AtomicUsize>,
    pub token: String,
    pub request_id: String,
}

impl std::fmt::Debug for DialBackConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialBackConn")
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

impl DialBackConn {
    pub async fn write(&mut self, data: &[u8]) {
        let frame = encode(self.version, MsgType::StreamData, data);
        self.ws
            .send(Message::Binary(frame.into()))
            .await
            .expect("send STREAM_DATA");
    }

    pub async fn read(&mut self) -> Option<Vec<u8>> {
        self.read_by(deadline()).await
    }

    async fn read_by(&mut self, deadline: tokio::time::Instant) -> Option<Vec<u8>> {
        loop {
            let next = tokio::time::timeout_at(deadline, self.ws.next())
                .await
                .unwrap_or_else(|_| panic!("no frame on the splice within {WAIT:?}"));
            match next {
                Some(Ok(Message::Binary(b))) => {
                    let frame = decode_frame(&b).expect("well-formed frame");
                    assert_eq!(frame.version, self.version, "frame VER must be negotiated");
                    match frame.ty {
                        t if t == MsgType::StreamData as u8 => return Some(frame.payload),
                        t if t == MsgType::StreamClose as u8 => return None,
                        other => panic!("unexpected type {other:#04x} on a live splice"),
                    }
                }
                Some(Ok(Message::Pong(_))) => {
                    self.ws_pongs.fetch_add(1, Ordering::SeqCst);
                }
                Some(Ok(_)) => continue,
                Some(Err(_)) | None => return None,
            }
        }
    }

    /// Sends a WebSocket message as it is, well-formed frame or not.
    pub async fn send_raw(&mut self, msg: Message) {
        self.ws.send(msg).await.expect("send a raw message");
    }

    /// Everything the Agent sends from here until the connection is gone.
    pub async fn read_to_end(&mut self) -> Vec<Message> {
        let deadline = deadline();
        let mut got = Vec::new();
        while let Ok(Some(Ok(msg))) = tokio::time::timeout_at(deadline, self.ws.next()).await {
            got.push(msg);
        }
        got
    }

    pub async fn read_exactly(&mut self, want: usize) -> Vec<u8> {
        let deadline = deadline();
        let mut got = Vec::new();
        while got.len() < want {
            match self.read_by(deadline).await {
                Some(chunk) => got.extend_from_slice(&chunk),
                None => break,
            }
        }
        got
    }

    pub async fn bridge(self, tcp: TcpStream) {
        let (mut sink, mut stream) = self.ws.split();
        let (mut rd, mut wr) = tcp.into_split();
        let version = self.version;

        let to_client = tokio::spawn(async move {
            while let Some(Ok(msg)) = stream.next().await {
                let Message::Binary(b) = msg else { continue };
                let Some(frame) = decode_frame(&b) else { break };
                if frame.ty == MsgType::StreamData as u8 {
                    if wr.write_all(&frame.payload).await.is_err() {
                        break;
                    }
                } else if frame.ty == MsgType::StreamClose as u8 {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let to_node = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let frame = encode(version, MsgType::StreamData, &buf[..n]);
                        if sink.send(Message::Binary(frame.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let close = encode_msg(
                version,
                MsgType::StreamClose,
                &StreamClose {
                    reason: StreamCloseReason::Eof as i32,
                },
            );
            let _ = sink.send(Message::Binary(close.into())).await;
            let _ = sink.close().await;
        });

        let _ = tokio::join!(to_client, to_node);
    }

    pub async fn close(mut self) {
        let close = encode_msg(
            self.version,
            MsgType::StreamClose,
            &StreamClose {
                reason: StreamCloseReason::Eof as i32,
            },
        );
        let _ = self.ws.send(Message::Binary(close.into())).await;
        let _ = self.ws.close(None).await;
    }
}

pub struct TestGateway {
    addr: SocketAddr,
    server_name: String,
    opts: GwOptions,
    events: mpsc::UnboundedReceiver<GwEvent>,
    control: Arc<Mutex<Option<mpsc::Sender<Cmd>>>>,
    registrations: Arc<AtomicUsize>,
    dialback_attempts: Arc<AtomicUsize>,
    pongs: Arc<AtomicUsize>,
    ws_pongs: Arc<AtomicUsize>,
    wait: Duration,
    /// Events read from the channel while waiting for a *different* kind. The
    /// control-channel `DIAL_BACK_RESULT` and the dial-back `Spliced` arrive on
    /// separate connections and can interleave either way; buffering keeps an
    /// `await_result` from discarding a `Spliced` an `await_splice` still needs.
    buffered: std::collections::VecDeque<GwEvent>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestGateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestGateway {
    pub async fn start(cp: &MockCp) -> TestGateway {
        Self::start_with(cp, GwOptions::default()).await
    }

    pub async fn start_with(cp: &MockCp, opts: GwOptions) -> TestGateway {
        sessionlayer_agent::tls::install_ring_provider();

        let server_name = opts
            .server_name
            .clone()
            .unwrap_or_else(|| GATEWAY_SERVER_NAME.to_string());
        let (cert_pem, key_pem) = cp.issue_server_leaf(&[server_name.as_str(), "localhost"]);
        let certs: Vec<_> = pem::parse_many(&cert_pem)
            .unwrap()
            .into_iter()
            .filter(|p| p.tag() == "CERTIFICATE")
            .map(|p| rustls::pki_types::CertificateDer::from(p.into_contents()))
            .collect();
        let key = pem::parse_many(key_pem.as_bytes()).unwrap();
        let key = key
            .into_iter()
            .find(|p| p.tag().ends_with("PRIVATE KEY"))
            .expect("server key");
        let key = rustls::pki_types::PrivateKeyDer::try_from(key.into_contents()).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        for anchor in cp.bootstrap_anchors() {
            roots
                .add(rustls::pki_types::CertificateDer::from(anchor))
                .unwrap();
        }
        let provider = Arc::new(sessionlayer_agent::tls::ring_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            roots.into(),
            provider.clone(),
        )
        .build()
        .expect("client verifier");
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .expect("server tls config");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));

        let (events_tx, events) = mpsc::unbounded_channel();
        let control: Arc<Mutex<Option<mpsc::Sender<Cmd>>>> = Arc::new(Mutex::new(None));
        let registrations = Arc::new(AtomicUsize::new(0));
        let dialback_attempts = Arc::new(AtomicUsize::new(0));
        let pongs = Arc::new(AtomicUsize::new(0));
        let ws_pongs = Arc::new(AtomicUsize::new(0));

        let task = {
            let (opts, control, registrations, dialback_attempts, pongs, ws_pongs) = (
                opts.clone(),
                control.clone(),
                registrations.clone(),
                dialback_attempts.clone(),
                pongs.clone(),
                ws_pongs.clone(),
            );
            tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    let (
                        acceptor,
                        opts,
                        events_tx,
                        control,
                        registrations,
                        dialback_attempts,
                        pongs,
                        ws_pongs,
                    ) = (
                        acceptor.clone(),
                        opts.clone(),
                        events_tx.clone(),
                        control.clone(),
                        registrations.clone(),
                        dialback_attempts.clone(),
                        pongs.clone(),
                        ws_pongs.clone(),
                    );
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        // mTLS is enforced by rustls itself: no client certificate,
                        // no connection. Assert it here so the test cannot pass on a
                        // silently anonymous handshake.
                        assert!(
                            tls.get_ref()
                                .1
                                .peer_certificates()
                                .is_some_and(|c| !c.is_empty()),
                            "the Agent must present an mTLS client certificate"
                        );

                        let path = Arc::new(Mutex::new(String::new()));
                        let seen = path.clone();
                        let ws = tokio_tungstenite::accept_hdr_async(
                            tls,
                            move |req: &Request, res: Response| {
                                *seen.lock().unwrap() = req.uri().path().to_string();
                                Ok(res)
                            },
                        )
                        .await;
                        let Ok(ws) = ws else { return };
                        let path = path.lock().unwrap().clone();

                        match path.as_str() {
                            CONTROL_PATH => {
                                serve_control(
                                    ws,
                                    opts,
                                    events_tx,
                                    control,
                                    registrations,
                                    pongs,
                                    ws_pongs,
                                )
                                .await
                            }
                            DIALBACK_PATH => {
                                dialback_attempts.fetch_add(1, Ordering::SeqCst);
                                serve_dialback(ws, opts, events_tx, ws_pongs).await
                            }
                            other => panic!("Agent dialled an unknown path: {other}"),
                        }
                    });
                }
            })
        };

        TestGateway {
            addr,
            server_name,
            opts,
            events,
            control,
            registrations,
            dialback_attempts,
            pongs,
            ws_pongs,
            wait: WAIT,
            buffered: std::collections::VecDeque::new(),
            task,
        }
    }

    pub fn endpoint(&self) -> String {
        format!("wss://{}", self.addr)
    }

    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    pub fn registrations(&self) -> usize {
        self.registrations.load(Ordering::SeqCst)
    }

    pub fn dialback_attempts(&self) -> usize {
        self.dialback_attempts.load(Ordering::SeqCst)
    }

    /// Shortens every wait on this Gateway, for a test of the waits themselves.
    pub fn set_wait(&mut self, wait: Duration) {
        self.wait = wait;
    }

    fn deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::now() + self.wait
    }

    async fn recv_by(&mut self, deadline: tokio::time::Instant, what: &str) -> GwEvent {
        let wait = self.wait;
        tokio::time::timeout_at(deadline, self.events.recv())
            .await
            .unwrap_or_else(|_| panic!("no {what} from the Gateway within {wait:?}"))
            .expect("gateway event channel closed")
    }

    pub async fn next_event(&mut self) -> GwEvent {
        if let Some(e) = self.buffered.pop_front() {
            return e;
        }
        self.recv_by(self.deadline(), "event").await
    }

    pub async fn await_registration(&mut self) -> AgentHello {
        if let Some(pos) = self
            .buffered
            .iter()
            .position(|e| matches!(e, GwEvent::Registered(_)))
        {
            if let Some(GwEvent::Registered(h)) = self.buffered.remove(pos) {
                return *h;
            }
        }
        let deadline = self.deadline();
        loop {
            match self.recv_by(deadline, "registration").await {
                GwEvent::Registered(h) => return *h,
                other => self.buffered.push_back(other),
            }
        }
    }

    pub fn pongs(&self) -> usize {
        self.pongs.load(Ordering::SeqCst)
    }

    /// WebSocket Pongs received from the Agent, over every connection.
    pub fn ws_pongs(&self) -> usize {
        self.ws_pongs.load(Ordering::SeqCst)
    }

    pub async fn await_result(&mut self) -> DialBackResult {
        if let Some(pos) = self
            .buffered
            .iter()
            .position(|e| matches!(e, GwEvent::Result(_)))
        {
            if let Some(GwEvent::Result(r)) = self.buffered.remove(pos) {
                return r;
            }
        }
        let deadline = self.deadline();
        loop {
            match self.recv_by(deadline, "DIAL_BACK_RESULT").await {
                GwEvent::Result(r) => return r,
                // A `DialBackFailed` (the dial-back connection ended before
                // STREAM_OPEN) is EXPECTED alongside a failure `Result` - e.g. a
                // LocalDialFailed closes the dial-back and reports on the control
                // channel. It is not a test failure here; keep waiting for the Result.
                other => self.buffered.push_back(other),
            }
        }
    }

    pub async fn await_splice(&mut self) -> DialBackConn {
        if let Some(pos) = self
            .buffered
            .iter()
            .position(|e| matches!(e, GwEvent::Spliced(_)))
        {
            if let Some(GwEvent::Spliced(c)) = self.buffered.remove(pos) {
                return *c;
            }
        }
        let deadline = self.deadline();
        loop {
            match self.recv_by(deadline, "live splice").await {
                GwEvent::Spliced(conn) => return *conn,
                GwEvent::DialBackFailed(why) => panic!("dial-back failed: {why}"),
                other => self.buffered.push_back(other),
            }
        }
    }

    pub async fn send_dial_back(&self, req: DialBackRequest) {
        let frame = encode_msg(1, MsgType::DialBackRequest, &req);
        let tx = self.current_control().await;
        tx.send(Cmd::Send(frame)).await.expect("control channel up");
    }

    /// Sends a WebSocket message on the control channel as it is.
    pub async fn send_control_raw(&self, msg: Message) {
        let tx = self.current_control().await;
        tx.send(Cmd::Raw(msg)).await.expect("control channel up");
    }

    pub async fn await_agent_error(&mut self) -> (u8, WireError) {
        let deadline = self.deadline();
        loop {
            let event = match self.buffered.pop_front() {
                Some(event) => event,
                None => self.recv_by(deadline, "ERROR from the Agent").await,
            };
            if let GwEvent::AgentError { version, error } = event {
                return (version, error);
            }
        }
    }

    pub async fn drop_control(&self) {
        let tx = self.current_control().await;
        let _ = tx.send(Cmd::Close).await;
    }

    async fn current_control(&self) -> mpsc::Sender<Cmd> {
        for _ in 0..200 {
            if let Some(tx) = self.control.lock().unwrap().clone() {
                return tx;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no control channel registered");
    }

    pub fn dial_back_request(&self, node_name: &str, token: &str) -> DialBackRequest {
        DialBackRequest {
            request_id: "req-1".to_string(),
            node_name: node_name.to_string(),
            session_id: "sess-1".to_string(),
            principal: "deploy".to_string(),
            gateway_id: "gw-1".to_string(),
            dial_back_endpoint: self.endpoint(),
            token: token.to_string(),
            not_after_epoch_seconds: 0,
        }
    }
}

fn component() -> ComponentInfo {
    ComponentInfo {
        name: "SessionLayer Gateway (test)".to_string(),
        semver: "0.1.0".to_string(),
        protocol_min: Some(ProtocolVersion { major: 1, minor: 0 }),
        protocol_max: Some(ProtocolVersion { major: 1, minor: 0 }),
    }
}

/// The next binary message, counting the WebSocket Pongs that come before it.
async fn next_binary(ws: &mut ServerWs, ws_pongs: &AtomicUsize) -> Option<Vec<u8>> {
    loop {
        match ws.next().await? {
            Ok(Message::Binary(bytes)) => return Some(bytes.into()),
            Ok(Message::Pong(_)) => {
                ws_pongs.fetch_add(1, Ordering::SeqCst);
            }
            _ => return None,
        }
    }
}

async fn preface(ws: &mut ServerWs, opts: &GwOptions) -> Option<AgentHello> {
    let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .ok()??
        .ok()?;
    let Message::Binary(bytes) = msg else {
        return None;
    };
    let frame = decode_frame(&bytes)?;
    if frame.ty != MsgType::Hello as u8 {
        return None;
    }
    let hello = AgentHello::decode(&frame.payload[..]).ok()?;

    if opts.version_reject {
        let reject = encode_msg(
            frame.version,
            MsgType::VersionReject,
            &VersionReject {
                gateway_min: Some(ProtocolVersion { major: 9, minor: 0 }),
                gateway_max: Some(ProtocolVersion { major: 9, minor: 9 }),
            },
        );
        let _ = ws.send(Message::Binary(reject.into())).await;
        let _ = ws.close(None).await;
        return None;
    }

    if opts.ws_ping_in_handshake {
        ws.send(Message::Ping(b"before HELLO_ACK".to_vec().into()))
            .await
            .ok()?;
    }

    let selected = opts
        .bogus_selected
        .map(|(major, minor)| ProtocolVersion { major, minor })
        .unwrap_or(ProtocolVersion { major: 1, minor: 0 });
    let ack = encode_msg(
        frame.version,
        MsgType::HelloAck,
        &GatewayHelloAck {
            component: Some(component()),
            selected: Some(selected),
            heartbeat_interval_secs: opts.heartbeat_secs,
            max_frame_bytes: opts.max_frame_bytes,
        },
    );
    ws.send(Message::Binary(ack.into())).await.ok()?;
    Some(hello)
}

async fn serve_control(
    mut ws: ServerWs,
    opts: GwOptions,
    events: mpsc::UnboundedSender<GwEvent>,
    control: Arc<Mutex<Option<mpsc::Sender<Cmd>>>>,
    registrations: Arc<AtomicUsize>,
    pongs: Arc<AtomicUsize>,
    ws_pongs: Arc<AtomicUsize>,
) {
    let Some(hello) = preface(&mut ws, &opts).await else {
        return;
    };
    registrations.fetch_add(1, Ordering::SeqCst);
    let _ = events.send(GwEvent::Registered(Box::new(hello)));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Cmd>(16);
    *control.lock().unwrap() = Some(cmd_tx);

    let mut ping = tokio::time::interval(Duration::from_secs(opts.heartbeat_secs.max(1) as u64));
    ping.tick().await; // the immediate first tick
    let mut nonce = 0u64;

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                Some(Cmd::Send(frame)) => {
                    if ws.send(Message::Binary(frame.into())).await.is_err() {
                        break;
                    }
                }
                Some(Cmd::Raw(msg)) => {
                    if ws.send(msg).await.is_err() {
                        break;
                    }
                }
                Some(Cmd::Close) | None => break,
            },

            _ = ping.tick(), if opts.ping => {
                nonce += 1;
                let frame = encode_msg(1, MsgType::Ping, &Ping { nonce });
                if ws.send(Message::Binary(frame.into())).await.is_err() {
                    break;
                }
            }

            msg = ws.next() => {
                let Some(Ok(Message::Binary(bytes))) = msg else {
                    match msg {
                        Some(Ok(Message::Pong(_))) => {
                            ws_pongs.fetch_add(1, Ordering::SeqCst);
                            continue;
                        }
                        Some(Ok(_)) => continue,
                        _ => break,
                    }
                };
                let Some(frame) = decode_frame(&bytes) else { break };
                assert_eq!(frame.version, 1, "frame VER must be the negotiated major");
                match frame.ty {
                    t if t == MsgType::Pong as u8 => {
                        let p = Pong::decode(&frame.payload[..]).expect("PONG payload");
                        assert!(p.nonce > 0, "PONG must echo the PING nonce");
                        pongs.fetch_add(1, Ordering::SeqCst);
                    }
                    t if t == MsgType::DialBackResult as u8 => {
                        let r = DialBackResult::decode(&frame.payload[..])
                            .expect("DIAL_BACK_RESULT payload");
                        let _ = events.send(GwEvent::Result(r));
                    }
                    t if t == MsgType::Error as u8 => {
                        let error = WireError::decode(&frame.payload[..]).expect("ERROR payload");
                        let _ = events.send(GwEvent::AgentError {
                            version: frame.version,
                            error,
                        });
                        break;
                    }
                    other => panic!("unexpected type {other:#04x} on the control channel"),
                }
            }
        }
    }

    let _ = ws.close(None).await;
    *control.lock().unwrap() = None;
    let _ = events.send(GwEvent::ControlClosed);
}

async fn serve_dialback(
    mut ws: ServerWs,
    opts: GwOptions,
    events: mpsc::UnboundedSender<GwEvent>,
    ws_pongs: Arc<AtomicUsize>,
) {
    if preface(&mut ws, &opts).await.is_none() {
        let _ = events.send(GwEvent::DialBackFailed("preface failed".into()));
        return;
    }

    let Some(bytes) = next_binary(&mut ws, &ws_pongs).await else {
        let _ = events.send(GwEvent::DialBackFailed("no DIAL_BACK_AUTH".into()));
        return;
    };
    let Some(frame) = decode_frame(&bytes) else {
        let _ = events.send(GwEvent::DialBackFailed("malformed DIAL_BACK_AUTH".into()));
        return;
    };
    assert_eq!(
        frame.ty,
        MsgType::DialBackAuth as u8,
        "DIAL_BACK_AUTH must be the FIRST frame after the preface"
    );
    let auth = DialBackAuth::decode(&frame.payload[..]).expect("DIAL_BACK_AUTH payload");

    if let Some(expected) = &opts.expect_token {
        if &auth.token != expected {
            let err = encode_msg(
                1,
                MsgType::Error,
                &WireError {
                    code: WireErrorCode::Unauthorized as i32,
                    message: "dial-back token refused".to_string(),
                },
            );
            let _ = ws.send(Message::Binary(err.into())).await;
            let _ = ws.close(None).await;
            let _ = events.send(GwEvent::DialBackFailed("token refused".into()));
            return;
        }
    }

    if opts.ws_ping_in_handshake
        && ws
            .send(Message::Ping(b"before DIAL_BACK_ACCEPT".to_vec().into()))
            .await
            .is_err()
    {
        let _ = events.send(GwEvent::DialBackFailed("ping failed".into()));
        return;
    }

    let accept = encode_msg(1, MsgType::DialBackAccept, &DialBackAccept {});
    if ws.send(Message::Binary(accept.into())).await.is_err() {
        let _ = events.send(GwEvent::DialBackFailed("accept failed".into()));
        return;
    }

    let Some(bytes) = next_binary(&mut ws, &ws_pongs).await else {
        let _ = events.send(GwEvent::DialBackFailed("no STREAM_OPEN".into()));
        return;
    };
    let Some(frame) = decode_frame(&bytes) else {
        let _ = events.send(GwEvent::DialBackFailed("malformed STREAM_OPEN".into()));
        return;
    };
    if frame.ty == MsgType::StreamClose as u8 {
        let close = StreamClose::decode(&frame.payload[..]).expect("STREAM_CLOSE payload");
        let _ = events.send(GwEvent::DialBackFailed(format!(
            "stream closed before open: {:?}",
            close.reason
        )));
        return;
    }
    assert_eq!(
        frame.ty,
        MsgType::StreamOpen as u8,
        "expected STREAM_OPEN (0x30) once the node's sshd is connected"
    );

    let _ = events.send(GwEvent::Spliced(Box::new(DialBackConn {
        ws,
        version: 1,
        ws_pongs,
        token: auth.token,
        request_id: auth.request_id,
    })));
}
