use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::Instrument;

use crate::config::{GatewayConfig, GatewayEndpoint};
use crate::gateway::guard::FrameGuard;
use crate::gateway::transport::{self, GatewayWs, CONTROL_PATH};
use crate::gateway::wire::{self, Inbound, Role};
use crate::gateway::{close_with_protocol_error, GatewayError, Negotiated};
use crate::identity::{jittered_backoff, Credential, RenewHandle};
use crate::negotiation::{self, VersionRange};
use crate::proto::wire::{DialBackErrorCode, DialBackRequest, DialBackResult, GatewayHelloAck};
use crate::version;

const MIN_HEARTBEAT: Duration = Duration::from_secs(1);
const MAX_HEARTBEAT: Duration = Duration::from_secs(300);

enum Ended {
    Stopped,
    CredentialRotated,
    Fault(GatewayError),
}

struct Shared {
    config: Arc<GatewayConfig>,
    renew: RenewHandle,
    splices: Arc<Semaphore>,
    reachable: Arc<AtomicUsize>,
    total_channels: usize,
    feed_closed_logged: AtomicBool,
}

impl Shared {
    /// The renew loop has gone away, so no rotated credential will ever arrive.
    /// That is not a rotation: the channels stay up on the credential they hold
    /// until it expires. Logged once, not once per channel or reconnect.
    fn credential_feed_closed(&self) {
        if !self.feed_closed_logged.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "the identity renew loop has stopped publishing credentials - control \
                 channels keep the certificate they hold and will not pick up a renewal"
            );
        }
    }

    async fn drain(&self) {
        let permits = self.config.max_concurrent_splices as u32;
        let live = permits as usize - self.splices.available_permits();
        if live == 0 {
            tracing::info!("gateway control channels stopped; no live sessions to drain");
            return;
        }
        tracing::info!(
            live,
            deadline_secs = self.config.drain_deadline.as_secs(),
            "gateway control channels stopped; draining live spliced sessions"
        );
        match tokio::time::timeout(
            self.config.drain_deadline,
            self.splices.acquire_many(permits),
        )
        .await
        {
            Ok(_) => tracing::info!("all spliced sessions drained"),
            Err(_) => tracing::warn!(
                live = permits as usize - self.splices.available_permits(),
                "drain deadline reached - cutting remaining spliced sessions"
            ),
        }
    }
}

pub struct GatewayClient {
    shared: Arc<Shared>,
}

impl GatewayClient {
    pub fn new(
        config: GatewayConfig,
        renew: RenewHandle,
    ) -> Result<Self, crate::config::ConfigError> {
        config.validate()?;
        let splices = Arc::new(Semaphore::new(config.max_concurrent_splices));
        let total_channels = config.endpoints.len();
        Ok(Self {
            shared: Arc::new(Shared {
                config: Arc::new(config),
                renew,
                splices,
                reachable: Arc::new(AtomicUsize::new(0)),
                total_channels,
                feed_closed_logged: AtomicBool::new(false),
            }),
        })
    }

    pub async fn run(self, stop: watch::Receiver<bool>) {
        let shared = self.shared;
        tracing::info!(
            channels = shared.total_channels,
            failure_domains = shared.config.distinct_failure_domains(),
            splice_addr = %shared.config.splice_addr,
            max_concurrent_splices = shared.config.max_concurrent_splices,
            "gateway control channels starting (dial-out to diverse Gateways; no mesh)"
        );

        let mut tasks = Vec::with_capacity(shared.total_channels);
        for ep in shared.config.endpoints.clone() {
            let authority = match transport::authority_of(&ep.url) {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(endpoint = %ep.url, error = %e, "skipping an unusable endpoint");
                    continue;
                }
            };
            let channel = ControlChannel {
                shared: shared.clone(),
                endpoint: ep,
                authority,
            };
            let stop = stop.clone();
            tasks.push(tokio::spawn(async move { channel.run(stop).await }));
        }

        for task in tasks {
            let _ = task.await;
        }
        shared.drain().await;
    }
}

struct ControlChannel {
    shared: Arc<Shared>,
    endpoint: GatewayEndpoint,
    authority: String,
}

impl ControlChannel {
    async fn run(self, mut stop: watch::Receiver<bool>) {
        let mut backoff = self.shared.config.backoff_initial;
        // A rotation closes the channel on purpose to reconnect with the new
        // certificate. Its place in the reachable count is held over that
        // reconnect, so a renewal is not reported as the node going unreachable:
        // the new channel takes the place over once it registers, and a
        // reconnect that fails gives it up, which reports a real loss as before.
        let mut rotating: Option<Reachability<'_>> = None;
        while !*stop.borrow() {
            let cred = self.shared.renew.current();
            match self
                .serve_once(&cred, &mut stop, &mut backoff, &mut rotating)
                .await
            {
                Ended::Stopped => {
                    if let Some(held) = rotating.take() {
                        held.release_for_stop();
                    }
                    break;
                }
                Ended::CredentialRotated => {
                    tracing::info!(
                        endpoint = %self.endpoint.url,
                        "credential rotated - reconnecting with the new certificate"
                    );
                    continue;
                }
                Ended::Fault(err) => {
                    drop(rotating.take());
                    let delay = jittered_backoff(backoff, random_sample());
                    tracing::warn!(
                        endpoint = %self.endpoint.url,
                        error = %err,
                        retry_in_ms = delay.as_millis() as u64,
                        "gateway control channel down - reconnecting"
                    );
                    backoff = next_backoff(backoff, self.shared.config.backoff_max);
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        changed = stop.changed() => {
                            // The stop signal's sender is gone: nothing can
                            // ask for a stop later, and waiting on it again
                            // would return at once and skip every backoff.
                            if changed.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    async fn serve_once<'a>(
        &'a self,
        cred: &Credential,
        stop: &mut watch::Receiver<bool>,
        backoff: &mut Duration,
        rotating: &mut Option<Reachability<'a>>,
    ) -> Ended {
        let mut ws = match transport::connect(
            &self.endpoint.url,
            &self.endpoint.server_name,
            CONTROL_PATH,
            cred,
            self.shared.config.connect_timeout,
        )
        .await
        {
            Ok(ws) => ws,
            Err(e) => return Ended::Fault(e),
        };

        let negotiated =
            match preface(&mut ws, Role::Control, self.shared.config.connect_timeout).await {
                Ok(n) => n,
                Err(e) => return Ended::Fault(e),
            };

        *backoff = self.shared.config.backoff_initial;
        let registered = Reachability::register(&self.shared, &self.endpoint);
        // Registered first, so the place held over a rotation is handed over
        // without the count passing through zero.
        drop(rotating.take());
        tracing::info!(
            agent_id = %cred.agent_id,
            node_name = %cred.node_name,
            endpoint = %self.endpoint.url,
            failure_domain = %self.endpoint.failure_domain,
            generation = cred.generation,
            protocol = negotiated.version,
            heartbeat_secs = negotiated.heartbeat_interval.as_secs(),
            "registered on a Gateway control channel"
        );

        let ended = self.serve_frames(&mut ws, negotiated, cred, stop).await;
        if matches!(&ended, Ended::Fault(e) if e.is_protocol_error()) {
            close_with_protocol_error(&mut ws, negotiated.version).await;
        }
        if matches!(ended, Ended::Stopped) {
            registered.release_for_stop();
            return ended;
        }
        if matches!(ended, Ended::CredentialRotated) {
            *rotating = Some(registered);
        }
        ended
    }

    async fn serve_frames(
        &self,
        ws: &mut GatewayWs,
        negotiated: Negotiated,
        cred: &Credential,
        stop: &mut watch::Receiver<bool>,
    ) -> Ended {
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut rotated = self.shared.renew.subscribe();
        rotated.mark_unchanged();
        let mut feed_open = true;

        let liveness = negotiated.heartbeat_interval.saturating_mul(2);
        let mut deadline = tokio::time::Instant::now() + liveness;

        loop {
            tokio::select! {
                biased;

                _ = stop.changed() => return Ended::Stopped,

                changed = rotated.changed(), if feed_open => match changed {
                    Ok(()) => return Ended::CredentialRotated,
                    // A closed feed resolves at once, every time. Stop watching
                    // it instead of reconnecting on it in a loop.
                    Err(_) => {
                        feed_open = false;
                        self.shared.credential_feed_closed();
                    }
                },

                Some(frame) = out_rx.recv() => {
                    if let Err(e) = ws.send(Message::Binary(frame.into())).await {
                        return Ended::Fault(GatewayError::Io {
                            what: "control channel",
                            reason: e.to_string(),
                        });
                    }
                }

                _ = tokio::time::sleep_until(deadline) => {
                    return Ended::Fault(GatewayError::Io {
                        what: "control channel",
                        reason: format!(
                            "no frame from the Gateway for {liveness:?} (two missed heartbeats)"
                        ),
                    });
                }

                msg = ws.next() => {
                    let msg = match msg {
                        Some(Ok(m)) => m,
                        Some(Err(e)) => {
                            return Ended::Fault(GatewayError::from_read("control channel", e))
                        }
                        None => return Ended::Fault(GatewayError::Closed),
                    };

                    let bytes = match binary_payload(msg) {
                        Ok(Some(b)) => b,
                        Ok(None) => continue,
                        Err(e) => return Ended::Fault(e),
                    };

                    deadline = tokio::time::Instant::now() + liveness;

                    let inbound = match wire::decode(
                        &bytes,
                        negotiated.version,
                        negotiated.max_frame_bytes,
                        Role::Control,
                    ) {
                        Ok(f) => f,
                        Err(e) => return Ended::Fault(GatewayError::Protocol(e)),
                    };

                    match inbound {
                        Inbound::Ping(p) => {
                            let pong = wire::out::pong(negotiated.version, p.nonce);
                            if let Err(e) = ws.send(Message::Binary(pong.into())).await {
                                return Ended::Fault(GatewayError::Io {
                                    what: "control channel",
                                    reason: e.to_string(),
                                });
                            }
                        }
                        Inbound::Pong(_) => {}
                        Inbound::DialBackRequest(req) => {
                            self.on_dial_back_request(*req, negotiated, cred, &out_tx);
                        }
                        Inbound::Error(err) => {
                            tracing::warn!(
                                code = err.code,
                                message = %err.message.escape_debug(),
                                "Gateway reported a protocol error; closing"
                            );
                            return Ended::Fault(GatewayError::Closed);
                        }
                        other => {
                            return Ended::Fault(GatewayError::Protocol(
                                wire::CodecError::IllegalForRole {
                                    ty: other.msg_type() as u8,
                                    role: Role::Control,
                                },
                            ));
                        }
                    }
                }
            }
        }
    }

    fn on_dial_back_request(
        &self,
        req: DialBackRequest,
        negotiated: Negotiated,
        cred: &Credential,
        out_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        let request_id = req.request_id.clone();

        if req.node_name != cred.node_name {
            tracing::warn!(
                request_id = %request_id.escape_debug(),
                requested_node = %req.node_name.escape_debug(),
                own_node = %cred.node_name,
                "refusing a dial-back request for a node that is not ours"
            );
            refuse(
                out_tx,
                negotiated.version,
                &request_id,
                DialBackErrorCode::Refused,
            );
            return;
        }

        let affine = transport::authority_of(&req.dial_back_endpoint)
            .map(|a| a == self.authority)
            .unwrap_or(false);
        if !affine {
            tracing::warn!(
                request_id = %request_id.escape_debug(),
                requested_endpoint = %req.dial_back_endpoint.escape_debug(),
                channel = %self.authority,
                "refusing a dial-back whose endpoint is not this control channel's Gateway (affinity)"
            );
            refuse(
                out_tx,
                negotiated.version,
                &request_id,
                DialBackErrorCode::Refused,
            );
            return;
        }

        let permit: OwnedSemaphorePermit = match self.shared.splices.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(
                    request_id = %request_id.escape_debug(),
                    cap = self.shared.config.max_concurrent_splices,
                    "refusing a dial-back request: at the concurrent-splice cap"
                );
                refuse(
                    out_tx,
                    negotiated.version,
                    &request_id,
                    DialBackErrorCode::Refused,
                );
                return;
            }
        };

        let config = self.shared.config.clone();
        let cred = cred.clone();
        let out_tx = out_tx.clone();
        let version = negotiated.version;
        let session_id = req.session_id.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let request_id = req.request_id.clone();

            let dial_span = tracing::info_span!(
                "agent.dial_back",
                sessionlayer.session_id = %session_id.escape_debug(),
                request_id = %request_id.escape_debug(),
            );
            let live = match crate::gateway::splice::dial_back(&config, &cred, req)
                .instrument(dial_span)
                .await
            {
                Ok(live) => live,
                Err((code, err)) => {
                    tracing::warn!(
                        request_id = %request_id.escape_debug(),
                        error = %err,
                        code = ?code,
                        "dial-back failed"
                    );
                    let _ = out_tx
                        .send(wire::out::dial_back_result(
                            version,
                            &DialBackResult {
                                request_id,
                                accepted: false,
                                error: code as i32,
                            },
                        ))
                        .await;
                    return;
                }
            };

            let _ = out_tx
                .send(wire::out::dial_back_result(
                    version,
                    &DialBackResult {
                        request_id: request_id.clone(),
                        accepted: true,
                        error: DialBackErrorCode::Unspecified as i32,
                    },
                ))
                .await;

            let splice_span = tracing::info_span!(
                "agent.splice",
                sessionlayer.session_id = %session_id.escape_debug(),
                request_id = %request_id.escape_debug(),
            );
            let reason = live.run().instrument(splice_span).await;
            tracing::info!(
                request_id = %request_id.escape_debug(),
                reason = ?reason,
                "splice closed"
            );
        });
    }
}

struct Reachability<'a> {
    shared: &'a Shared,
    stopping: bool,
}

impl<'a> Reachability<'a> {
    fn register(shared: &'a Shared, endpoint: &GatewayEndpoint) -> Self {
        let now = shared.reachable.fetch_add(1, Ordering::SeqCst) + 1;
        if now == 1 {
            tracing::info!(
                endpoint = %endpoint.url,
                "node is reachable: a Gateway control channel is up"
            );
        }
        if now == shared.config.min_control_channels && shared.config.min_control_channels > 1 {
            tracing::info!(
                connected = now,
                "control-channel redundancy restored to the configured minimum"
            );
        }
        tracing::debug!(
            connected = now,
            of = shared.total_channels,
            "control channels up"
        );
        Self {
            shared,
            stopping: false,
        }
    }

    /// Gives this channel's place up because the Agent is stopping. Closing every
    /// channel is then the point, not an outage, so it raises no ERROR and no
    /// redundancy WARN: on every rollout and node drain those would page.
    fn release_for_stop(mut self) {
        self.stopping = true;
    }
}

impl Drop for Reachability<'_> {
    fn drop(&mut self) {
        let now = self.shared.reachable.fetch_sub(1, Ordering::SeqCst) - 1;
        if self.stopping {
            if now == 0 {
                tracing::info!("every Gateway control channel is closed: the Agent is stopping");
            }
            return;
        }
        if now == 0 {
            tracing::error!(
                "ALL Gateway control channels are down - this node is UNREACHABLE. \
                 Degrade to out-of-band tooling; new sessions get the \
                 'node offline / unreachable' outcome until a channel recovers"
            );
        } else if now < self.shared.config.min_control_channels {
            tracing::warn!(
                connected = now,
                min = self.shared.config.min_control_channels,
                "a control channel dropped below the configured minimum redundancy"
            );
        } else {
            tracing::debug!(
                connected = now,
                of = self.shared.total_channels,
                "a control channel dropped"
            );
        }
    }
}

fn refuse(out_tx: &mpsc::Sender<Vec<u8>>, version: u8, request_id: &str, code: DialBackErrorCode) {
    let frame = wire::out::dial_back_result(
        version,
        &DialBackResult {
            request_id: request_id.to_string(),
            accepted: false,
            error: code as i32,
        },
    );
    let _ = out_tx.try_send(frame);
}

fn binary_payload(msg: Message) -> Result<Option<Vec<u8>>, GatewayError> {
    match msg {
        Message::Binary(b) => Ok(Some(b.into())),
        Message::Text(_) => Err(GatewayError::Protocol(wire::CodecError::TextMessage)),
        Message::Close(_) => Err(GatewayError::Closed),
        Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => Ok(None),
    }
}

/// The next wire frame. A WebSocket Ping or Pong is transport liveness, legal
/// in every state: it is skipped here, and the library answers a Ping with a
/// Pong on the next read or write. A text message is a protocol error and a
/// close ends the connection.
pub(crate) async fn next_frame<S>(
    ws: &mut WebSocketStream<FrameGuard<S>>,
    what: &'static str,
) -> Result<Vec<u8>, GatewayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match ws.next().await {
            Some(Ok(msg)) => {
                if let Some(bytes) = binary_payload(msg)? {
                    return Ok(bytes);
                }
            }
            Some(Err(e)) => return Err(GatewayError::from_read(what, e)),
            None => return Err(GatewayError::Closed),
        }
    }
}

/// Runs the connection preface. A `HELLO_ACK` the Agent accepts moves the
/// frame bound from the ceiling to the negotiated `max_frame_bytes` before this
/// returns, so the next frame is already held to it. A protocol error is
/// answered with `ERROR` (carrying `protocol_max.major`, since no version has
/// been negotiated) and a close.
pub(crate) async fn preface<S>(
    ws: &mut WebSocketStream<FrameGuard<S>>,
    role: Role,
    timeout: Duration,
) -> Result<Negotiated, GatewayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ver = version::WIRE_PROTOCOL_MAX.major as u8;
    match exchange_preface(ws, ver, role, timeout).await {
        Ok(negotiated) => {
            ws.get_ref().bound().set(negotiated.max_frame_bytes);
            Ok(negotiated)
        }
        Err(e) => {
            if e.is_protocol_error() {
                close_with_protocol_error(ws, ver).await;
            }
            Err(e)
        }
    }
}

async fn exchange_preface<S>(
    ws: &mut WebSocketStream<FrameGuard<S>>,
    ver: u8,
    role: Role,
    timeout: Duration,
) -> Result<Negotiated, GatewayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let hello = wire::out::hello(ver, version::wire_component_info());
    ws.send(Message::Binary(hello.into()))
        .await
        .map_err(|e| GatewayError::Io {
            what: "preface",
            reason: e.to_string(),
        })?;

    let bytes = tokio::time::timeout(timeout, next_frame(ws, "preface"))
        .await
        .map_err(|_| GatewayError::Preface(format!("no HELLO_ACK within {timeout:?}")))??;

    match wire::decode(&bytes, ver, wire::MAX_FRAME_BYTES_CEILING, role)? {
        Inbound::HelloAck(ack) => check_hello_ack(&version::WIRE_PROTOCOL_RANGE, &ack),
        Inbound::VersionReject(rej) => Err(GatewayError::VersionRejected {
            gateway_min: rej.gateway_min.map(fmt_version).unwrap_or_default(),
            gateway_max: rej.gateway_max.map(fmt_version).unwrap_or_default(),
        }),
        Inbound::Error(err) => {
            tracing::warn!(
                code = err.code,
                message = %err.message.escape_debug(),
                "Gateway answered HELLO with a protocol error; closing"
            );
            Err(GatewayError::Closed)
        }
        other => Err(GatewayError::Unexpected {
            expected: "HELLO_ACK",
            got: other.msg_type(),
        }),
    }
}

fn fmt_version(v: crate::proto::ProtocolVersion) -> String {
    format!("{}.{}", v.major, v.minor)
}

/// The Agent's check of a `HELLO_ACK` (agent-gateway-v1.md §3), for an Agent
/// that advertised `own`. `selected` must be the version the resolution rule
/// picks from `own` and the range in `HELLO_ACK.component`; a missing
/// `component` or `selected` fails that check. Both negotiated parameters must
/// be inside their bounds. Every refusal is a protocol error.
pub fn check_hello_ack(
    own: &VersionRange,
    ack: &GatewayHelloAck,
) -> Result<Negotiated, GatewayError> {
    let Some(selected) = ack.selected else {
        return Err(GatewayError::HelloAck(
            "it carries no selected version".to_string(),
        ));
    };
    if ack.component.is_none() {
        return Err(GatewayError::HelloAck(
            "it carries no component, so the Gateway's range is unknown".to_string(),
        ));
    }
    let gateway = VersionRange::advertised_by(ack.component.as_ref());
    if !negotiation::selected_is_resolved(own, &gateway, Some(&selected)) {
        return Err(GatewayError::HelloAck(format!(
            "it selects protocol {}, which is not what this Agent's {own} and the \
             Gateway's {gateway} resolve to",
            fmt_version(selected)
        )));
    }

    let heartbeat = Duration::from_secs(u64::from(ack.heartbeat_interval_secs));
    if heartbeat < MIN_HEARTBEAT || heartbeat > MAX_HEARTBEAT {
        return Err(GatewayError::HelloAck(format!(
            "it proposes a {}s heartbeat, outside the accepted {}s-{}s \
             (a channel with no usable liveness probe would strand the node silently)",
            ack.heartbeat_interval_secs,
            MIN_HEARTBEAT.as_secs(),
            MAX_HEARTBEAT.as_secs()
        )));
    }

    if ack.max_frame_bytes < wire::MIN_FRAME_BYTES
        || ack.max_frame_bytes > wire::MAX_FRAME_BYTES_CEILING
    {
        return Err(GatewayError::HelloAck(format!(
            "it proposes max_frame_bytes {}, outside the accepted {}-{}",
            ack.max_frame_bytes,
            wire::MIN_FRAME_BYTES,
            wire::MAX_FRAME_BYTES_CEILING
        )));
    }

    Ok(Negotiated {
        version: selected.major as u8,
        heartbeat_interval: heartbeat,
        max_frame_bytes: ack.max_frame_bytes,
    })
}

fn next_backoff(current: Duration, max: Duration) -> Duration {
    current.saturating_mul(2).min(max)
}

fn random_sample() -> f64 {
    use rand_core::RngCore;
    let x = rand_core::OsRng.next_u32();
    (f64::from(x) / f64::from(u32::MAX)) * 2.0 - 1.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ProtocolVersion;

    fn negotiated_from(ack: GatewayHelloAck) -> Result<Negotiated, GatewayError> {
        check_hello_ack(&version::WIRE_PROTOCOL_RANGE, &ack)
    }

    fn ack(major: u32, minor: u32, heartbeat: u32, max_frame: u32) -> GatewayHelloAck {
        GatewayHelloAck {
            component: Some(crate::proto::ComponentInfo {
                name: "SessionLayer Gateway".to_string(),
                semver: "1.0.0".to_string(),
                protocol_min: Some(ProtocolVersion { major: 1, minor: 0 }),
                protocol_max: Some(ProtocolVersion { major: 1, minor: 0 }),
            }),
            selected: Some(ProtocolVersion { major, minor }),
            heartbeat_interval_secs: heartbeat,
            max_frame_bytes: max_frame,
        }
    }

    #[test]
    fn accepts_the_baseline_negotiation() {
        let n = negotiated_from(ack(1, 0, 15, wire::PREFERRED_MAX_FRAME_BYTES)).unwrap();
        assert_eq!(n.version, 1);
        assert_eq!(n.heartbeat_interval, Duration::from_secs(15));
        assert_eq!(n.max_frame_bytes, wire::PREFERRED_MAX_FRAME_BYTES);
    }

    #[test]
    fn refuses_a_version_we_never_advertised() {
        for (major, minor) in [(2, 0), (0, 9), (1, 7)] {
            assert!(
                negotiated_from(ack(major, minor, 15, wire::PREFERRED_MAX_FRAME_BYTES)).is_err(),
                "selected {major}.{minor} must be refused"
            );
        }
    }

    #[test]
    fn refuses_a_hello_ack_with_no_selected_version() {
        let mut a = ack(1, 0, 15, wire::PREFERRED_MAX_FRAME_BYTES);
        a.selected = None;
        assert!(negotiated_from(a).is_err());
    }

    #[test]
    fn refuses_an_unusable_heartbeat_including_none_at_all() {
        for hb in [0, 301, 3600] {
            assert!(
                negotiated_from(ack(1, 0, hb, wire::PREFERRED_MAX_FRAME_BYTES)).is_err(),
                "heartbeat {hb}s must be refused"
            );
        }
    }

    #[test]
    fn refuses_a_frame_bound_outside_what_we_will_allocate() {
        for max_frame in [
            0,
            64,
            wire::MIN_FRAME_BYTES - 1,
            wire::MAX_FRAME_BYTES_CEILING + 1,
        ] {
            assert!(
                negotiated_from(ack(1, 0, 15, max_frame)).is_err(),
                "max_frame_bytes {max_frame} must be refused"
            );
        }
        assert!(negotiated_from(ack(1, 0, 15, wire::MIN_FRAME_BYTES)).is_ok());
        assert!(negotiated_from(ack(1, 0, 15, wire::MAX_FRAME_BYTES_CEILING)).is_ok());
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let max = Duration::from_secs(30);
        let mut b = Duration::from_secs(1);
        let mut seen = vec![b];
        for _ in 0..8 {
            b = next_backoff(b, max);
            seen.push(b);
        }
        assert_eq!(
            seen,
            vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(16),
                Duration::from_secs(30),
                Duration::from_secs(30),
                Duration::from_secs(30),
                Duration::from_secs(30),
            ]
        );
    }

    #[test]
    fn backoff_jitter_spreads_reconnects_around_the_base() {
        let base = Duration::from_secs(10);
        assert_eq!(jittered_backoff(base, -1.0), Duration::from_secs(5));
        assert_eq!(jittered_backoff(base, 0.0), Duration::from_secs(10));
        assert_eq!(jittered_backoff(base, 1.0), Duration::from_secs(15));

        for _ in 0..64 {
            let d = jittered_backoff(base, random_sample());
            assert!(
                d >= Duration::from_secs(5) && d <= Duration::from_secs(15),
                "{d:?}"
            );
        }
    }
}
