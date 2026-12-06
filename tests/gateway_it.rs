mod support;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use sessionlayer_agent::config::{parse_splice_addr, GatewayConfig, GatewayEndpoint};
use sessionlayer_agent::gateway::wire::{self, MsgType};
use sessionlayer_agent::gateway::GatewayClient;
use sessionlayer_agent::gateway::PROTOCOL_ERROR_MESSAGE;
use sessionlayer_agent::identity::{
    self, IdentityStore, RenewAhead, RenewAheadConfig, RenewHandle, RenewOutcome,
};
use sessionlayer_agent::join::TokenJoin;
use sessionlayer_agent::proto::wire::{
    DialBackAccept, DialBackErrorCode, Ping, WireError, WireErrorCode,
};
use sessionlayer_agent::supervisor;
use support::gateway::{GwEvent, GwOptions, TestGateway, GATEWAY_SERVER_NAME};
use support::MockCp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;

const CT: Duration = Duration::from_secs(5);
const RT: Duration = Duration::from_secs(10);
const NODE: &str = "node-a";

fn spawn_echo_listener() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));

    let count = accepted.clone();
    tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).unwrap();
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, accepted)
}

fn gateway_config(gw: &TestGateway, splice_addr: SocketAddr) -> GatewayConfig {
    GatewayConfig {
        endpoints: vec![GatewayEndpoint {
            url: gw.endpoint(),
            failure_domain: "az-a".to_string(),
            server_name: GATEWAY_SERVER_NAME.to_string(),
        }],
        splice_addr,
        max_concurrent_splices: 32,
        min_control_channels: 1,
        connect_timeout: CT,
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        drain_deadline: Duration::from_secs(10),
    }
}

async fn enrolled_agent(cp: &MockCp, dir: &std::path::Path, node: &str) -> RenewAhead {
    let store = IdentityStore::open(dir).unwrap();
    let params = cp.channel_params(CT, RT);
    let cred = identity::enroll(
        &store,
        &params,
        &cp.bootstrap_anchors(),
        &TokenJoin::new(cp.mint_token()),
        node,
    )
    .await
    .expect("enrollment");

    RenewAhead::new(
        store,
        RenewAheadConfig {
            renew_ahead_fraction: 2.0 / 3.0,
            renew_jitter_fraction: 0.1,
            retry_backoff: Duration::from_secs(1),
            channel: params,
        },
        cred,
    )
}

fn spawn_client(
    config: GatewayConfig,
    renew: &RenewAhead,
) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let client = GatewayClient::new(config, renew.handle()).expect("valid gateway config");
    let (stop_tx, stop_rx) = watch::channel(false);
    (stop_tx, tokio::spawn(client.run(stop_rx)))
}

#[tokio::test]
async fn agent_dials_out_and_registers_on_the_gateway_control_channel() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (addr, _) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(gateway_config(&gw, addr), &renew);

    let hello = gw.await_registration().await;
    let component = hello.component.expect("HELLO carries ComponentInfo");
    assert_eq!(component.protocol_max.unwrap().major, 1);
    assert_eq!(component.protocol_min.unwrap().minor, 0);
    assert_eq!(gw.registrations(), 1);
}

#[tokio::test]
async fn agent_answers_ping_with_pong_echoing_the_nonce() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start_with(
        &cp,
        GwOptions {
            ping: true,
            heartbeat_secs: 1,
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (addr, _) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(gateway_config(&gw, addr), &renew);
    gw.await_registration().await;

    for _ in 0..40 {
        if gw.pongs() >= 2 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the Agent must answer PING with PONG (got {})", gw.pongs());
}

#[tokio::test]
async fn agent_reconnects_after_the_control_channel_drops() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (addr, _) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(gateway_config(&gw, addr), &renew);
    gw.await_registration().await;
    assert_eq!(gw.registrations(), 1);

    gw.drop_control().await;
    gw.await_registration().await;
    assert_eq!(
        gw.registrations(),
        2,
        "the Agent must re-register after the channel drops"
    );
}

#[tokio::test]
async fn version_reject_fails_closed_and_the_agent_never_registers() {
    let cp = MockCp::start().await;
    let gw = TestGateway::start_with(
        &cp,
        GwOptions {
            version_reject: true,
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (addr, _) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(gateway_config(&gw, addr), &renew);

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        gw.registrations(),
        0,
        "a VERSION_REJECT must fail closed - the Agent must not register"
    );
    assert_eq!(gw.dialback_attempts(), 0);
}

#[tokio::test]
async fn a_selected_version_we_never_advertised_is_refused() {
    let cp = MockCp::start().await;
    let gw = TestGateway::start_with(
        &cp,
        GwOptions {
            bogus_selected: Some((2, 0)),
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (addr, _) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(gateway_config(&gw, addr), &renew);

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        gw.registrations() >= 2,
        "the Agent must refuse the bogus version and keep redialling, not adopt the \
         channel (registrations={})",
        gw.registrations()
    );
    assert_eq!(gw.dialback_attempts(), 0);
}

#[tokio::test]
async fn agent_dials_back_and_splices_bytes_to_its_local_target() {
    let cp = MockCp::start().await;
    let token = "SLDB1.opaque-capability.signature";
    let mut gw = TestGateway::start_with(
        &cp,
        GwOptions {
            expect_token: Some(token.to_string()),
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, accepted) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(gateway_config(&gw, splice_addr), &renew);
    gw.await_registration().await;

    gw.send_dial_back(gw.dial_back_request(NODE, token)).await;
    let mut splice = gw.await_splice().await;

    assert_eq!(splice.token, token);

    // The fast-fail result arrives at splice-live, not at session end.
    let result = gw.await_result().await;
    assert!(result.accepted, "the dial-back must be reported accepted");
    assert_eq!(result.request_id, "req-1");

    let payload = b"SSH-2.0-SessionLayer\r\n";
    splice.write(payload).await;
    let echoed = splice.read_exactly(payload.len()).await;
    assert_eq!(
        echoed, payload,
        "the splice must be a live bidirectional pipe"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "the splice must land on the LOCALLY CONFIGURED target"
    );
}

#[tokio::test]
async fn agent_refuses_a_dial_back_for_a_node_that_is_not_its_own() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, accepted) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(gateway_config(&gw, splice_addr), &renew);
    gw.await_registration().await;

    // A Gateway must not be able to task this Agent for another node: the binding is
    // the dNSName SAN of the Agent's OWN certificate, which the CP stamped.
    gw.send_dial_back(gw.dial_back_request("some-other-node", "t"))
        .await;

    let result = gw.await_result().await;
    assert!(!result.accepted);
    assert_eq!(result.error, DialBackErrorCode::Refused as i32);
    assert_eq!(
        gw.dialback_attempts(),
        0,
        "a refusal must happen BEFORE anything is dialled"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "a refused request must never touch the node's sshd"
    );
}

#[tokio::test]
async fn a_failed_local_dial_fast_fails_so_the_gateway_need_not_wait() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = closed.local_addr().unwrap();
    drop(closed);

    let (_stop, _task) = spawn_client(gateway_config(&gw, dead_addr), &renew);
    gw.await_registration().await;

    gw.send_dial_back(gw.dial_back_request(NODE, "t")).await;

    let result = gw.await_result().await;
    assert!(!result.accepted);
    assert_eq!(
        result.error,
        DialBackErrorCode::LocalDialFailed as i32,
        "the Gateway must learn the node's sshd is down immediately ('node offline')"
    );
}

#[tokio::test]
async fn dial_backs_beyond_the_concurrency_cap_are_refused_not_queued() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, _) = spawn_echo_listener();

    let mut config = gateway_config(&gw, splice_addr);
    config.max_concurrent_splices = 1;
    let (_stop, _task) = spawn_client(config, &renew);
    gw.await_registration().await;

    gw.send_dial_back(gw.dial_back_request(NODE, "t1")).await;
    let _live = gw.await_splice().await;
    let first = gw.await_result().await;
    assert!(first.accepted);

    let mut second = gw.dial_back_request(NODE, "t2");
    second.request_id = "req-2".to_string();
    gw.send_dial_back(second).await;

    let result = gw.await_result().await;
    assert_eq!(result.request_id, "req-2");
    assert!(!result.accepted);
    assert_eq!(result.error, DialBackErrorCode::Refused as i32);
}

#[tokio::test]
async fn the_splice_target_is_never_taken_from_the_wire() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;

    let (configured, configured_hits) = spawn_echo_listener();
    let (victim, victim_hits) = spawn_echo_listener();
    assert_ne!(configured, victim);

    let (_stop, _task) = spawn_client(gateway_config(&gw, configured), &renew);
    gw.await_registration().await;

    gw.send_dial_back(gw.dial_back_request(NODE, "t")).await;
    let mut splice = gw.await_splice().await;
    splice.write(b"ping").await;
    assert_eq!(splice.read_exactly(4).await, b"ping");

    assert_eq!(configured_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        victim_hits.load(Ordering::SeqCst),
        0,
        "no Gateway may redirect the Agent's splice - it is not a network pivot"
    );
}

#[tokio::test]
async fn a_non_loopback_splice_target_refuses_to_start() {
    for bad in [
        "10.0.0.5:22",
        "0.0.0.0:22",
        "192.168.1.10:22",
        "localhost:22",
    ] {
        assert!(
            parse_splice_addr(bad).is_err(),
            "{bad} must be refused at startup"
        );
    }
    assert!(parse_splice_addr("127.0.0.1:22").is_ok());

    let cp = MockCp::start().await;
    let gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;

    let mut config = gateway_config(&gw, "127.0.0.1:22".parse().unwrap());
    config.splice_addr = "10.0.0.5:22".parse().unwrap();
    assert!(
        GatewayClient::new(config, renew.handle()).is_err(),
        "a non-loopback splice target must fail closed even if it skips the parser"
    );
}

#[tokio::test]
async fn a_hostile_dial_back_endpoint_cannot_be_used_as_a_pivot() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, splice_hits) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(gateway_config(&gw, splice_addr), &renew);
    gw.await_registration().await;

    let (victim, victim_hits) = spawn_echo_listener();
    let mut req = gw.dial_back_request(NODE, "t");
    req.dial_back_endpoint = format!("wss://{victim}");
    gw.send_dial_back(req).await;

    let result = gw.await_result().await;
    assert!(!result.accepted);
    assert_eq!(
        result.error,
        DialBackErrorCode::Refused as i32,
        "an endpoint outside the configured Gateway set must be refused before dialling"
    );
    assert_eq!(splice_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        victim_hits.load(Ordering::SeqCst),
        0,
        "an unconfigured dial-back endpoint must never be connected to"
    );
}

fn ha_gateway_config(gws: &[&TestGateway], splice_addr: SocketAddr) -> GatewayConfig {
    let endpoints = gws
        .iter()
        .enumerate()
        .map(|(i, gw)| GatewayEndpoint {
            url: gw.endpoint(),
            failure_domain: format!("az-{i}"),
            server_name: gw.server_name().to_string(),
        })
        .collect();
    GatewayConfig {
        endpoints,
        splice_addr,
        max_concurrent_splices: 32,
        min_control_channels: 2,
        connect_timeout: CT,
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        drain_deadline: Duration::from_secs(10),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_holds_two_diverse_channels_and_survives_losing_one_gateway() {
    let cp = MockCp::start().await;
    let token = "SLDB1.opaque";
    let mut gw_a = TestGateway::start_with(
        &cp,
        GwOptions {
            expect_token: Some(token.to_string()),
            server_name: Some("gw-a".to_string()),
            ..Default::default()
        },
    )
    .await;
    let mut gw_b = TestGateway::start_with(
        &cp,
        GwOptions {
            expect_token: Some(token.to_string()),
            server_name: Some("gw-b".to_string()),
            ..Default::default()
        },
    )
    .await;
    assert_ne!(gw_a.server_name(), gw_b.server_name());
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, _) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(ha_gateway_config(&[&gw_a, &gw_b], splice_addr), &renew);

    gw_a.await_registration().await;
    gw_b.await_registration().await;

    gw_b.send_dial_back(gw_b.dial_back_request(NODE, token))
        .await;
    let mut s1 = gw_b.await_splice().await;
    assert!(gw_b.await_result().await.accepted);
    s1.write(b"one").await;
    assert_eq!(s1.read_exactly(3).await, b"one");

    gw_a.drop_control().await;

    let mut req = gw_b.dial_back_request(NODE, token);
    req.request_id = "req-after-loss".to_string();
    gw_b.send_dial_back(req).await;
    let mut s2 = gw_b.await_splice().await;
    let r = gw_b.await_result().await;
    assert!(r.accepted, "gw-B must keep serving after gw-A is lost");
    assert_eq!(r.request_id, "req-after-loss");
    s2.write(b"still-here").await;
    assert_eq!(s2.read_exactly(10).await, b"still-here");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_back_is_refused_unless_its_endpoint_is_the_arriving_channels_gateway() {
    let cp = MockCp::start().await;
    let mut gw_a = TestGateway::start_with(
        &cp,
        GwOptions {
            server_name: Some("gw-a".to_string()),
            ..Default::default()
        },
    )
    .await;
    let mut gw_b = TestGateway::start_with(
        &cp,
        GwOptions {
            server_name: Some("gw-b".to_string()),
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, splice_hits) = spawn_echo_listener();

    let (_stop, _task) = spawn_client(ha_gateway_config(&[&gw_a, &gw_b], splice_addr), &renew);
    gw_a.await_registration().await;
    gw_b.await_registration().await;

    let mut req = gw_a.dial_back_request(NODE, "t");
    req.dial_back_endpoint = gw_b.endpoint();
    gw_a.send_dial_back(req).await;

    let result = gw_a.await_result().await;
    assert!(!result.accepted);
    assert_eq!(
        result.error,
        DialBackErrorCode::Refused as i32,
        "a dial-back naming a different Gateway than the arriving channel must be refused"
    );
    assert_eq!(gw_a.dialback_attempts(), 0);
    assert_eq!(gw_b.dialback_attempts(), 0);
    assert_eq!(splice_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_identity_outcome_drains_live_splices_instead_of_killing_them() {
    let cp = MockCp::start().await;
    let token = "SLDB1.opaque";
    let mut gw = TestGateway::start_with(
        &cp,
        GwOptions {
            expect_token: Some(token.to_string()),
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let handle: RenewHandle = renew.handle();
    let (splice_addr, _) = spawn_echo_listener();

    let config = gateway_config(&gw, splice_addr);
    let drain_deadline = config.drain_deadline;
    let client = GatewayClient::new(config, renew.handle()).unwrap();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let sup = tokio::spawn(supervisor::run(
        renew,
        Some(client),
        drain_deadline,
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    gw.await_registration().await;
    gw.send_dial_back(gw.dial_back_request(NODE, token)).await;
    let mut splice = gw.await_splice().await;
    splice.write(b"before").await;
    assert_eq!(splice.read_exactly(6).await, b"before");

    cp.lock_node(NODE);
    handle.trigger().await;

    for i in 0..5 {
        let msg = format!("still-alive-{i}");
        splice.write(msg.as_bytes()).await;
        assert_eq!(
            splice.read_exactly(msg.len()).await,
            msg.as_bytes(),
            "a terminal identity outcome must NOT tear down a live spliced session"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    splice.close().await;
    let outcome = tokio::time::timeout(Duration::from_secs(25), sup)
        .await
        .expect("the supervisor must finish once live splices have drained")
        .expect("supervisor task");
    assert_eq!(
        outcome,
        RenewOutcome::RepairNeeded,
        "the terminal exit-code contract must survive a supervisor restructure"
    );
    drop(shutdown_tx);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_shutdown_still_returns_the_s12_shutdown_outcome() {
    let cp = MockCp::start().await;
    let gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, _) = spawn_echo_listener();

    let config = gateway_config(&gw, splice_addr);
    let client = GatewayClient::new(config, renew.handle()).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let sup = tokio::spawn(supervisor::run(
        renew,
        Some(client),
        Duration::from_secs(5),
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = shutdown_tx.send(());

    let outcome = tokio::time::timeout(Duration::from_secs(15), sup)
        .await
        .expect("clean shutdown must not hang")
        .unwrap();
    assert_eq!(outcome, RenewOutcome::Shutdown);
}

#[tokio::test]
async fn an_unauthenticated_connection_cannot_reach_the_dial_back_role() {
    let cp = MockCp::start().await;
    let gw = TestGateway::start(&cp).await;
    let addr = gw.endpoint().replace("wss://", "");

    let mut tcp = TcpStream::connect(&addr).await.expect("tcp connects");
    let _ = tcp
        .write_all(b"GET /agent/v1/dialback HTTP/1.1\r\n\r\n")
        .await;
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).await.unwrap_or(0);
    let got = &buf[..n];
    assert!(
        n == 0 || got[0] == 0x15,
        "a non-TLS peer must get only a TLS alert or nothing - never an HTTP/WS \
         response (got {n} bytes: {got:02x?})"
    );
    assert!(
        !got.windows(4).any(|w| w == b"HTTP"),
        "the Gateway must not speak HTTP to a plaintext peer"
    );
    assert_eq!(
        gw.dialback_attempts(),
        0,
        "a non-mTLS peer must never reach the dial-back role"
    );
}

const SMALL_FRAMES: u32 = 4096;

fn stream_data(len: usize) -> Message {
    Message::Binary(wire::encode(1, MsgType::StreamData, &vec![0x5A; len]).into())
}

fn assert_protocol_error(version: u8, error: &WireError) {
    assert_eq!(version, 1, "ERROR carries the negotiated VER");
    assert_eq!(error.code, WireErrorCode::Protocol as i32);
    assert_eq!(
        error.message, PROTOCOL_ERROR_MESSAGE,
        "the message is fixed text, never bytes the Gateway sent"
    );
}

/// The last thing a peer sees of a connection the Agent ended on a protocol
/// error: `ERROR`, then the close.
fn assert_ends_with_protocol_error(got: &[Message]) {
    let [.., Message::Binary(frame), Message::Close(_)] = got else {
        panic!("expected the connection to end with ERROR and a close, got {got:?}");
    };
    assert_eq!(frame[1], MsgType::Error as u8, "{got:?}");
    let error = WireError::decode(&frame[6..]).expect("WireError");
    assert_protocol_error(frame[0], &error);
}

#[tokio::test]
async fn protocol_errors_on_the_control_channel_are_answered_with_error() {
    let cases: [(&str, Message); 4] = [
        (
            "a frame above the negotiated bound",
            Message::Binary(
                wire::encode_msg(1, MsgType::Ping, &Ping { nonce: 1 })
                    .into_iter()
                    .chain(std::iter::repeat_n(0, SMALL_FRAMES as usize + 1))
                    .collect::<Vec<u8>>()
                    .into(),
            ),
        ),
        ("a text message", Message::Text("ECHO-ME-BACK".into())),
        (
            "a reserved type",
            Message::Binary(vec![1, 0x7F, 0, 0, 0, 0].into()),
        ),
        ("a type that is not legal on this role", stream_data(16)),
    ];

    for (what, message) in cases {
        let cp = MockCp::start().await;
        let mut gw = TestGateway::start_with(
            &cp,
            GwOptions {
                max_frame_bytes: SMALL_FRAMES,
                ..Default::default()
            },
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let renew = enrolled_agent(&cp, dir.path(), NODE).await;
        let (addr, _) = spawn_echo_listener();
        let (_stop, _task) = spawn_client(gateway_config(&gw, addr), &renew);
        gw.await_registration().await;

        gw.send_control_raw(message).await;

        let (version, error) = gw.await_agent_error().await;
        assert_protocol_error(version, &error);
        gw.await_registration().await;
        assert!(gw.registrations() >= 2, "{what}: the Agent reconnects");
    }
}

#[tokio::test]
async fn a_hello_ack_that_does_not_select_the_resolved_version_is_answered_with_error() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start_with(
        &cp,
        GwOptions {
            bogus_selected: Some((1, 1)),
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (addr, _) = spawn_echo_listener();
    let (_stop, _task) = spawn_client(gateway_config(&gw, addr), &renew);

    let (version, error) = gw.await_agent_error().await;
    assert_protocol_error(version, &error);
    assert_eq!(gw.dialback_attempts(), 0);
}

/// What keeps a spliced Agent running. The control channel reconnects as soon
/// as the renew loop's credential feed goes away, so `RenewAhead` is held too.
struct Running {
    _renew: RenewAhead,
    _stop: watch::Sender<bool>,
    _task: tokio::task::JoinHandle<()>,
}

async fn live_splice(
    cp: &MockCp,
    gw: &mut TestGateway,
    dir: &std::path::Path,
) -> (support::gateway::DialBackConn, Running) {
    let renew = enrolled_agent(cp, dir, NODE).await;
    let (splice_addr, _) = spawn_echo_listener();
    let (stop, task) = spawn_client(gateway_config(gw, splice_addr), &renew);
    gw.await_registration().await;
    gw.send_dial_back(gw.dial_back_request(NODE, "token")).await;
    let splice = gw.await_splice().await;
    assert!(gw.await_result().await.accepted);
    let running = Running {
        _renew: renew,
        _stop: stop,
        _task: task,
    };
    (splice, running)
}

#[tokio::test]
async fn protocol_errors_on_a_dial_back_connection_are_answered_with_error() {
    let cases: [(&str, Message); 4] = [
        (
            "STREAM_DATA above the negotiated bound",
            stream_data(SMALL_FRAMES as usize + 1),
        ),
        ("a text message", Message::Text("ECHO-ME-BACK".into())),
        (
            "a type that is not legal on this role",
            Message::Binary(wire::encode_msg(1, MsgType::Ping, &Ping { nonce: 1 }).into()),
        ),
        (
            "a frame that is not legal in this state",
            Message::Binary(
                wire::encode_msg(1, MsgType::DialBackAccept, &DialBackAccept {}).into(),
            ),
        ),
    ];

    for (what, message) in cases {
        let cp = MockCp::start().await;
        let mut gw = TestGateway::start_with(
            &cp,
            GwOptions {
                max_frame_bytes: SMALL_FRAMES,
                ..Default::default()
            },
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let (mut splice, _running) = live_splice(&cp, &mut gw, dir.path()).await;

        // A frame at the bound still crosses the splice.
        splice.send_raw(stream_data(SMALL_FRAMES as usize)).await;
        assert_eq!(
            splice.read_exactly(SMALL_FRAMES as usize).await.len(),
            SMALL_FRAMES as usize,
            "{what}"
        );

        splice.send_raw(message).await;
        assert_ends_with_protocol_error(&splice.read_to_end().await);
    }
}

#[tokio::test]
async fn an_error_from_the_gateway_is_never_answered() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut splice, _running) = live_splice(&cp, &mut gw, dir.path()).await;

    splice
        .send_raw(Message::Binary(
            wire::out::error(1, WireErrorCode::Protocol, "from the gateway").into(),
        ))
        .await;

    let got = splice.read_to_end().await;
    assert!(
        got.iter().all(|m| matches!(m, Message::Close(_))),
        "the Agent closes without a frame: {got:?}"
    );

    let registrations = gw.registrations();
    gw.send_control_raw(Message::Binary(
        wire::out::error(1, WireErrorCode::Protocol, "from the gateway").into(),
    ))
    .await;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match gw.next_event().await {
                GwEvent::ControlClosed => break,
                GwEvent::AgentError { .. } => {
                    panic!("the Agent answered an ERROR with an ERROR")
                }
                _ => continue,
            }
        }
    })
    .await
    .expect("the Agent closes the control channel");
    gw.await_registration().await;
    assert!(gw.registrations() > registrations);
}

/// A WebSocket Ping is transport liveness, legal whenever the Agent is waiting
/// for a frame: in the preface of both roles, while it waits for
/// DIAL_BACK_ACCEPT, on the control channel and on a live splice. The Agent
/// answers with a Pong and carries on; none of it is a protocol error.
#[tokio::test]
async fn a_websocket_ping_is_answered_in_every_wait_state_and_never_an_error() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start_with(
        &cp,
        GwOptions {
            ws_ping_in_handshake: true,
            // Long enough that the control channel cannot go quiet for two
            // heartbeats and reconnect during the test.
            heartbeat_secs: 30,
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();

    // Pinged before HELLO_ACK on the control channel, before HELLO_ACK on the
    // dial-back connection and before DIAL_BACK_ACCEPT: the dial-back still
    // completes and splices.
    let (mut splice, _running) = tokio::time::timeout(
        Duration::from_secs(15),
        live_splice(&cp, &mut gw, dir.path()),
    )
    .await
    .expect("the dial-back completes although every handshake wait was pinged");

    gw.send_control_raw(Message::Ping(b"control".to_vec().into()))
        .await;
    gw.send_control_raw(Message::Pong(b"unsolicited".to_vec().into()))
        .await;
    splice
        .send_raw(Message::Ping(b"splice".to_vec().into()))
        .await;
    splice
        .send_raw(Message::Pong(b"unsolicited".to_vec().into()))
        .await;

    let payload = b"still a live pipe";
    splice.write(payload).await;
    let echoed = tokio::time::timeout(Duration::from_secs(10), splice.read_exactly(payload.len()))
        .await
        .expect("the splice still carries bytes");
    assert_eq!(echoed, payload);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while gw.ws_pongs() < 5 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "every Ping is answered with a Pong; saw {} of 5",
            gw.ws_pongs()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The control channel is still the one it registered on, and takes another
    // dial-back.
    gw.send_dial_back(gw.dial_back_request(NODE, "token")).await;
    let mut second = tokio::time::timeout(Duration::from_secs(15), gw.await_splice())
        .await
        .expect("a second dial-back over the same control channel");
    second.write(payload).await;
    assert_eq!(second.read_exactly(payload.len()).await, payload);
    assert_eq!(gw.registrations(), 1, "the control channel never dropped");
    assert_eq!(gw.dialback_attempts(), 2);
}

/// When the renew loop goes away, its credential feed closes. That is not a
/// rotation, and a closed feed reports "changed" every time it is asked: the
/// control channel must neither drop nor reconnect on it.
#[tokio::test]
async fn a_closed_credential_feed_does_not_make_the_control_channel_reconnect() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start_with(
        &cp,
        GwOptions {
            // No heartbeat falls due during the test, so nothing but the feed
            // could end the channel.
            heartbeat_secs: 30,
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, _) = spawn_echo_listener();
    let (_stop, _task) = spawn_client(gateway_config(&gw, splice_addr), &renew);
    gw.await_registration().await;

    drop(renew);

    // The reconnect backoff here starts at 50 ms. A channel that reconnected on
    // the closed feed would register many times in this window, backoff or not.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        gw.registrations(),
        1,
        "the control channel stays up on the credential it holds"
    );

    // And it still does its job.
    gw.send_dial_back(gw.dial_back_request(NODE, "token")).await;
    let mut splice = tokio::time::timeout(Duration::from_secs(15), gw.await_splice())
        .await
        .expect("a dial-back over the channel that outlived the feed");
    let payload = b"still reachable";
    splice.write(payload).await;
    assert_eq!(splice.read_exactly(payload.len()).await, payload);

    // A real fault still reconnects, once, with the credential in hand.
    gw.drop_control().await;
    tokio::time::timeout(Duration::from_secs(15), gw.await_registration())
        .await
        .expect("the channel reconnects after the Gateway dropped it");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(gw.registrations(), 2, "one reconnect, and no loop after it");
}

/// The same trap on the stop signal: once its sender is gone, waiting on it
/// returns at once, which used to cut every reconnect backoff to nothing.
#[tokio::test]
async fn a_dropped_stop_signal_ends_a_channel_that_cannot_connect() {
    let cp = MockCp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;

    // Nothing listens here, so every connect attempt is a fault.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let (splice_addr, _) = spawn_echo_listener();
    let config = GatewayConfig {
        endpoints: vec![GatewayEndpoint {
            url: format!("wss://{dead_addr}"),
            failure_domain: "az-a".to_string(),
            server_name: GATEWAY_SERVER_NAME.to_string(),
        }],
        splice_addr,
        max_concurrent_splices: 32,
        min_control_channels: 1,
        connect_timeout: CT,
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        drain_deadline: Duration::from_secs(10),
    };

    let (stop, task) = spawn_client(config, &renew);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !task.is_finished(),
        "it keeps retrying while it may be stopped"
    );

    drop(stop);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("with nothing left to stop it, the client ends instead of spinning")
        .unwrap();
}

/// The harness itself: a wait for one kind of event has one deadline, taken
/// when the wait starts. Here the control channel reconnects every two seconds
/// (the Gateway sends no heartbeat), so other events keep arriving more often
/// than the three-second wait; a wait that restarted on each of them would
/// never end.
#[tokio::test]
#[should_panic(expected = "no live splice from the Gateway within 3s")]
async fn a_wait_on_the_test_gateway_ends_at_its_deadline_whatever_else_arrives() {
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    gw.set_wait(Duration::from_secs(3));
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (addr, _) = spawn_echo_listener();
    let (_stop, _task) = spawn_client(gateway_config(&gw, addr), &renew);
    gw.await_registration().await;

    // No dial-back was requested, so no splice will ever come.
    let outcome = tokio::time::timeout(Duration::from_secs(15), gw.await_splice()).await;
    assert!(
        outcome.is_ok(),
        "the wait outlived its own deadline: it was still running after 15s"
    );
}

/// What the code under test logs on this thread, as plain text. The test runtime
/// is current-thread, so the client and the renew loop log here, and no other
/// test does.
struct LogCapture {
    buf: Arc<std::sync::Mutex<Vec<u8>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

#[derive(Clone)]
struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogCapture {
    fn start() -> Self {
        let buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = CaptureWriter(buf.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        Self { buf, _guard: guard }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.buf.lock().unwrap()).into_owned()
    }

    fn unreachable_errors(&self) -> usize {
        self.text()
            .lines()
            .filter(|l| l.contains("ERROR") && l.contains("UNREACHABLE"))
            .count()
    }
}

/// A renewal reconnects the control channel with the new certificate. That is
/// planned, and must not be reported as the node going unreachable: with 24 h
/// certificates it would be a false ERROR roughly every 16 h on every node. A
/// real loss of every channel is still reported, and so is a reconnect after a
/// renewal that fails.
#[tokio::test]
async fn a_renewal_reconnects_without_reporting_the_node_unreachable() {
    let logs = LogCapture::start();
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start_with(
        &cp,
        GwOptions {
            // No heartbeat falls due during the test, so only the renewal and
            // the Gateway's own drop end the channel.
            heartbeat_secs: 30,
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let handle = renew.handle();
    let (splice_addr, _) = spawn_echo_listener();
    let (_stop, _task) = spawn_client(gateway_config(&gw, splice_addr), &renew);
    let (_renew_stop, renew_stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(renew.run(Box::pin(async move {
        let _ = renew_stopped.await;
    })));
    gw.await_registration().await;

    let generation = handle.current().generation;
    handle.trigger().await;
    gw.await_registration().await;
    assert!(
        handle.current().generation > generation,
        "the identity renewed"
    );
    assert_eq!(
        gw.registrations(),
        2,
        "the renewal reconnected the channel once"
    );
    assert!(
        logs.text()
            .contains("credential rotated - reconnecting with the new certificate"),
        "{}",
        logs.text()
    );
    assert_eq!(
        logs.unreachable_errors(),
        0,
        "a renewal reported the node unreachable:\n{}",
        logs.text()
    );

    // The Gateway drops the only channel: the node is unreachable until it is back.
    gw.drop_control().await;
    gw.await_registration().await;
    assert_eq!(
        logs.unreachable_errors(),
        1,
        "losing the only channel is reported:\n{}",
        logs.text()
    );

    // A renewal whose reconnect fails gives up the place it held, and reports it.
    // Dropping the test Gateway stops it accepting; the channel already up stays
    // up until the renewal closes it.
    drop(gw);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        logs.unreachable_errors(),
        1,
        "the channel must outlive the accept loop, or this step proves nothing:\n{}",
        logs.text()
    );
    handle.trigger().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while logs.unreachable_errors() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a renewal whose reconnect failed was not reported:\n{}",
            logs.text()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Stopping the Agent closes every control channel on purpose. That is not the
/// node becoming unreachable: an ERROR there would page on every rollout and
/// node drain.
#[tokio::test]
async fn a_graceful_stop_does_not_report_the_node_unreachable() {
    let logs = LogCapture::start();
    let cp = MockCp::start().await;
    let mut gw = TestGateway::start(&cp).await;
    let dir = tempfile::tempdir().unwrap();
    let renew = enrolled_agent(&cp, dir.path(), NODE).await;
    let (splice_addr, _) = spawn_echo_listener();
    let (stop, task) = spawn_client(gateway_config(&gw, splice_addr), &renew);
    gw.await_registration().await;

    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("the client stops")
        .unwrap();

    assert_eq!(
        logs.unreachable_errors(),
        0,
        "a graceful stop reported the node unreachable:\n{}",
        logs.text()
    );
    assert!(
        logs.text().contains("the Agent is stopping"),
        "{}",
        logs.text()
    );
}
