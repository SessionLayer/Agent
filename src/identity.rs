use crate::join::{JoinError, JoinMethod, JoinProof};
use crate::mtls::{self, ChannelParams, ClientIdentity};
use crate::negotiation::{self, VersionRange};
use crate::proto::agent_identity_client::AgentIdentityClient;
use crate::proto::handshake_client::HandshakeClient;
use crate::proto::{
    enroll_agent_request, AgentIdentityRefusal, AgentIdentityRefusalReason, ClientHello,
    EnrollAgentRequest, MtlsJoinProof, NoCommonVersion, OidcJoinProof, ProtocolVersion,
    RenewAgentIdentityRequest, TokenJoinProof,
};
use crate::version;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const MANIFEST_VERSION: u32 = 1;
const MANIFEST_NAME: &str = "identity.json";
const MANIFEST_TMP: &str = "identity.json.tmp";
const LOCK_NAME: &str = ".agent-identity.lock";

/// The binary trailers the Control Plane attaches to a `FAILED_PRECONDITION`
/// (handshake.proto, agent.proto): the message's full name, lowercased, plus
/// `-bin`.
pub const NO_COMMON_VERSION_TRAILER: &str = "sessionlayer.controlplane.v1.nocommonversion-bin";
pub const AGENT_IDENTITY_REFUSAL_TRAILER: &str =
    "sessionlayer.controlplane.v1.agentidentityrefusal-bin";

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("identity store I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("data-dir {path} is locked by another Agent process")]
    AlreadyLocked { path: PathBuf },

    #[error("persisted identity manifest is corrupt: {0}")]
    Corrupt(String),

    #[error(transparent)]
    Mtls(#[from] mtls::MtlsError),

    #[error(transparent)]
    Join(#[from] JoinError),

    #[error("keypair/CSR generation failed: {0}")]
    Csr(#[from] rcgen::Error),

    #[error("Control Plane refused the identity RPC (gRPC status {:?})", .0.code())]
    Rpc(#[from] tonic::Status),

    #[error("generation mismatch: expected {expected}, Control Plane returned {got} (security event, refusing to adopt)")]
    GenerationMismatch { expected: u64, got: u64 },

    #[error("version negotiation with the Control Plane failed (gRPC status {:?})", .0.code())]
    Negotiate(tonic::Status),

    #[error("no common gRPC protocol version: this Agent supports {agent}, the Control Plane supports {control_plane}")]
    NoCommonVersion {
        agent: VersionRange,
        control_plane: VersionRange,
    },

    #[error("the Control Plane selected gRPC protocol version {}, outside this Agent's range {agent} (the Control Plane advertises {control_plane})", display_selected(.selected))]
    SelectedOutsideRange {
        selected: Option<ProtocolVersion>,
        agent: VersionRange,
        control_plane: VersionRange,
    },
}

fn display_selected(selected: &Option<ProtocolVersion>) -> String {
    match selected {
        Some(v) => version::display_version(v),
        None => "<unset>".to_string(),
    }
}

fn binary_trailer<M: prost::Message + Default>(status: &tonic::Status, key: &str) -> Option<M> {
    if status.code() != tonic::Code::FailedPrecondition {
        return None;
    }
    let bytes = status.metadata().get_bin(key)?.to_bytes().ok()?;
    M::decode(bytes).ok()
}

/// The Control Plane's range, when `status` is its "no common version" refusal.
fn no_common_version(status: &tonic::Status) -> Option<VersionRange> {
    let detail: NoCommonVersion = binary_trailer(status, NO_COMMON_VERSION_TRAILER)?;
    Some(VersionRange::new(
        detail.server_min.unwrap_or_default(),
        detail.server_max.unwrap_or_default(),
    ))
}

fn is_generation_mismatch_refusal(status: &tonic::Status) -> bool {
    binary_trailer::<AgentIdentityRefusal>(status, AGENT_IDENTITY_REFUSAL_TRAILER)
        .is_some_and(|r| r.reason == AgentIdentityRefusalReason::GenerationMismatch as i32)
}

/// EnrollAgent and RenewAgentIdentity check the advertised range again, so the
/// "no common version" refusal can come from them as well as from Negotiate.
fn identity_rpc_error(status: tonic::Status) -> IdentityError {
    match no_common_version(&status) {
        Some(control_plane) => IdentityError::NoCommonVersion {
            agent: version::PROTOCOL_RANGE,
            control_plane,
        },
        None => IdentityError::Rpc(status),
    }
}

/// Runs `Handshake.Negotiate` on `channel`. Every EnrollAgent and every
/// RenewAgentIdentity is preceded by it, and is not made unless this returns
/// `Ok` (fail closed).
async fn negotiate(channel: tonic::transport::Channel) -> Result<(), IdentityError> {
    let agent = version::PROTOCOL_RANGE;
    let hello = HandshakeClient::new(channel)
        .negotiate(tonic::Request::new(ClientHello {
            client: Some(version::component_info()),
        }))
        .await
        .map_err(|status| match no_common_version(&status) {
            Some(control_plane) => IdentityError::NoCommonVersion {
                agent,
                control_plane,
            },
            None => IdentityError::Negotiate(status),
        })?
        .into_inner();

    if !negotiation::selected_within(&agent, hello.selected.as_ref()) {
        return Err(IdentityError::SelectedOutsideRange {
            selected: hello.selected,
            agent,
            control_plane: VersionRange::advertised_by(hello.server.as_ref()),
        });
    }
    Ok(())
}

/// Deliberately NOT `Debug`/`Clone`: it carries the private key.
#[derive(Serialize, Deserialize)]
struct CredentialManifest {
    manifest_version: u32,
    agent_id: String,
    node_id: String,
    node_name: String,
    generation: u64,
    not_before_epoch_seconds: i64,
    not_after_epoch_seconds: i64,
    cert_pem: String,
    ca_chain_pem: Vec<String>,
    #[serde(with = "crate::secret::serde_zeroizing_string")]
    key_pem: Zeroizing<String>,
}

#[derive(Clone)]
pub struct Credential {
    pub agent_id: String,
    pub node_id: String,
    pub node_name: String,
    pub generation: u64,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    pub identity: ClientIdentity,
    pub ca_chain_der: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("agent_id", &self.agent_id)
            .field("node_id", &self.node_id)
            .field("node_name", &self.node_name)
            .field("generation", &self.generation)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("identity", &self.identity)
            .field("ca_chain_len", &self.ca_chain_der.len())
            .finish()
    }
}

impl Credential {
    fn from_manifest(m: CredentialManifest) -> Result<Self, IdentityError> {
        let ca_chain_der = m.ca_chain_pem.iter().try_fold(Vec::new(), |mut acc, pem| {
            acc.extend(mtls::pem_certs_to_der(pem.as_bytes())?);
            Ok::<_, mtls::MtlsError>(acc)
        })?;
        let (not_before, not_after) =
            validated_window(m.not_before_epoch_seconds, m.not_after_epoch_seconds)?;
        Ok(Self {
            agent_id: m.agent_id,
            node_id: m.node_id,
            node_name: m.node_name,
            generation: m.generation,
            not_before,
            not_after,
            identity: ClientIdentity {
                cert_pem: m.cert_pem.into_bytes(),
                key_pem: m.key_pem,
            },
            ca_chain_der,
        })
    }
}

struct IssuedCredential {
    agent_id: String,
    node_id: String,
    node_name: String,
    generation: u64,
    not_before_epoch_seconds: i64,
    not_after_epoch_seconds: i64,
    cert_der: Vec<u8>,
    ca_chain_der: Vec<Vec<u8>>,
    key_pem: Zeroizing<String>,
}

pub struct KeypairCsr {
    pub key_pem: Zeroizing<String>,
    pub csr_der: Vec<u8>,
}

impl std::fmt::Debug for KeypairCsr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeypairCsr")
            .field("key_pem", &"<redacted>")
            .field("csr_der_len", &self.csr_der.len())
            .finish()
    }
}

/// Generate keypair + CSR with CN and dNSName SAN. The CN is load-bearing: CP validates CN == node_name.
pub fn generate_keypair_and_csr(node_name: &str) -> Result<KeypairCsr, IdentityError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(vec![node_name.to_string()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, node_name);
    let csr = params.serialize_request(&key)?;
    Ok(KeypairCsr {
        key_pem: Zeroizing::new(key.serialize_pem()),
        csr_der: csr.der().to_vec(),
    })
}

/// The advisory lock is held for the lifetime of the process: the underlying
/// `RwLock<File>` is intentionally leaked to obtain a `'static` write guard (one
/// tiny allocation per process, released when the process exits). This guarantees
/// a second Agent process cannot open the same data-dir and race the generation
/// counter.
///
/// The lock is `flock`-based, which is per-open-file-description and works within
/// a single host; it is a no-op / unreliable on some network filesystems, so the
/// data-dir MUST be node-local.
pub struct IdentityStore {
    data_dir: PathBuf,
    _lock: fd_lock::RwLockWriteGuard<'static, std::fs::File>,
}

impl IdentityStore {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, IdentityError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&data_dir)?;

        let lock_path = data_dir.join(LOCK_NAME);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;

        let lock: &'static mut fd_lock::RwLock<std::fs::File> =
            Box::leak(Box::new(fd_lock::RwLock::new(file)));
        let guard = lock.try_write().map_err(|_| IdentityError::AlreadyLocked {
            path: data_dir.clone(),
        })?;

        Ok(Self {
            data_dir,
            _lock: guard,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn load(&self) -> Result<Option<Credential>, IdentityError> {
        let path = self.data_dir.join(MANIFEST_NAME);
        let mut bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let parsed = serde_json::from_slice::<CredentialManifest>(&bytes)
            .map_err(|e| IdentityError::Corrupt(format!("{path:?}: {e}")));
        bytes.zeroize();
        let manifest = parsed?;
        if manifest.manifest_version != MANIFEST_VERSION {
            return Err(IdentityError::Corrupt(format!(
                "unsupported manifest version {}",
                manifest.manifest_version
            )));
        }
        Ok(Some(Credential::from_manifest(manifest)?))
    }

    fn persist_issued(&self, issued: IssuedCredential) -> Result<Credential, IdentityError> {
        validated_window(
            issued.not_before_epoch_seconds,
            issued.not_after_epoch_seconds,
        )?;

        let ca_chain_pem: Vec<String> = issued
            .ca_chain_der
            .iter()
            .map(|der| String::from_utf8_lossy(&mtls::cert_der_to_pem(der)).into_owned())
            .collect();
        let cert_pem =
            String::from_utf8_lossy(&mtls::cert_der_to_pem(&issued.cert_der)).into_owned();

        let manifest = CredentialManifest {
            manifest_version: MANIFEST_VERSION,
            agent_id: issued.agent_id.clone(),
            node_id: issued.node_id.clone(),
            node_name: issued.node_name.clone(),
            generation: issued.generation,
            not_before_epoch_seconds: issued.not_before_epoch_seconds,
            not_after_epoch_seconds: issued.not_after_epoch_seconds,
            cert_pem,
            ca_chain_pem,
            key_pem: issued.key_pem,
        };

        let mut json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| IdentityError::Corrupt(format!("serialize manifest: {e}")))?;
        let write_result = atomic_write(&self.data_dir, MANIFEST_NAME, MANIFEST_TMP, &json);
        json.zeroize();
        write_result?;

        Credential::from_manifest(manifest)
    }
}

fn proof_to_proto(proof: JoinProof) -> enroll_agent_request::Proof {
    match proof {
        JoinProof::Token(t) => enroll_agent_request::Proof::Token(TokenJoinProof {
            join_token: (*t).clone(),
        }),
        JoinProof::Oidc(t) => enroll_agent_request::Proof::Oidc(OidcJoinProof {
            workload_token: (*t).clone(),
        }),
        JoinProof::Mtls {
            operator_certificate_der,
            pop_signature,
        } => enroll_agent_request::Proof::Mtls(MtlsJoinProof {
            operator_certificate: operator_certificate_der,
            pop_signature,
        }),
    }
}

#[tracing::instrument(
    name = "agent.enroll",
    skip_all,
    fields(
        node_name = %node_name,
        join_method = join.method_name(),
        agent_id = tracing::field::Empty,
        node_id = tracing::field::Empty,
        generation = tracing::field::Empty,
    )
)]
pub async fn enroll(
    store: &IdentityStore,
    params: &ChannelParams,
    bootstrap_trust_anchors_der: &[Vec<u8>],
    join: &dyn JoinMethod,
    node_name: &str,
) -> Result<Credential, IdentityError> {
    let kc = generate_keypair_and_csr(node_name)?;
    let proof = join.attest(&kc.csr_der)?;

    let channel = mtls::connect_bootstrap(params, bootstrap_trust_anchors_der).await?;
    negotiate(channel.clone()).await?;
    let mut client = AgentIdentityClient::new(channel);

    let resp = client
        .enroll_agent(tonic::Request::new(EnrollAgentRequest {
            pkcs10_csr: kc.csr_der.clone(),
            node_name: node_name.to_string(),
            client: Some(version::component_info()),
            proof: Some(proof_to_proto(proof)),
        }))
        .await
        .map_err(identity_rpc_error)?
        .into_inner();

    if resp.generation != 0 {
        return Err(IdentityError::GenerationMismatch {
            expected: 0,
            got: resp.generation,
        });
    }

    let span = tracing::Span::current();
    span.record("agent_id", tracing::field::display(&resp.agent_id));
    span.record("node_id", tracing::field::display(&resp.node_id));
    span.record("generation", resp.generation);

    store.persist_issued(IssuedCredential {
        agent_id: resp.agent_id,
        node_id: resp.node_id,
        node_name: node_name.to_string(),
        generation: resp.generation,
        not_before_epoch_seconds: resp.not_before_epoch_seconds,
        not_after_epoch_seconds: resp.not_after_epoch_seconds,
        cert_der: resp.certificate,
        ca_chain_der: resp.ca_chain,
        key_pem: kc.key_pem,
    })
}

pub async fn renew(
    store: &IdentityStore,
    params: &ChannelParams,
    current: &Credential,
) -> Result<Credential, IdentityError> {
    let kc = generate_keypair_and_csr(&current.node_name)?;
    renew_with_keypair(store, params, current, &kc).await
}

#[tracing::instrument(
    name = "agent.renew",
    skip_all,
    fields(
        node_name = %current.node_name,
        from_generation = current.generation,
        generation = tracing::field::Empty,
    )
)]
pub async fn renew_with_keypair(
    store: &IdentityStore,
    params: &ChannelParams,
    current: &Credential,
    kc: &KeypairCsr,
) -> Result<Credential, IdentityError> {
    let channel = mtls::connect_mtls(params, &current.ca_chain_der, &current.identity).await?;
    negotiate(channel.clone()).await?;
    let mut client = AgentIdentityClient::new(channel);

    let resp = client
        .renew_agent_identity(tonic::Request::new(RenewAgentIdentityRequest {
            pkcs10_csr: kc.csr_der.clone(),
            current_generation: current.generation,
            client: Some(version::component_info()),
        }))
        .await
        .map_err(identity_rpc_error)?
        .into_inner();

    let expected = current.generation + 1;
    if resp.generation != expected {
        return Err(IdentityError::GenerationMismatch {
            expected,
            got: resp.generation,
        });
    }
    tracing::Span::current().record("generation", resp.generation);

    store.persist_issued(IssuedCredential {
        agent_id: resp.agent_id,
        node_id: resp.node_id,
        node_name: current.node_name.clone(),
        generation: resp.generation,
        not_before_epoch_seconds: resp.not_before_epoch_seconds,
        not_after_epoch_seconds: resp.not_after_epoch_seconds,
        cert_der: resp.certificate,
        ca_chain_der: resp.ca_chain,
        key_pem: kc.key_pem.clone(),
    })
}

pub fn compute_renew_delay(
    now: SystemTime,
    not_before: SystemTime,
    not_after: SystemTime,
    fraction: f64,
    jitter_fraction: f64,
    jitter_sample: f64,
) -> Duration {
    let ttl = match not_after.duration_since(not_before) {
        Ok(d) => d,
        Err(_) => return Duration::ZERO,
    };
    let eff = (fraction + jitter_sample * jitter_fraction).clamp(0.0, 0.95);
    let trigger_offset = ttl.mul_f64(eff);
    match not_before.checked_add(trigger_offset) {
        Some(trigger_instant) => trigger_instant
            .duration_since(now)
            .unwrap_or(Duration::ZERO),
        None => Duration::ZERO,
    }
}

pub fn remaining_fraction(now: SystemTime, not_before: SystemTime, not_after: SystemTime) -> f64 {
    let ttl = match not_after.duration_since(not_before) {
        Ok(d) if !d.is_zero() => d,
        _ => return 0.0,
    };
    let remaining = not_after.duration_since(now).unwrap_or(Duration::ZERO);
    (remaining.as_secs_f64() / ttl.as_secs_f64()).clamp(0.0, 1.0)
}

fn random_jitter_sample() -> f64 {
    use rand_core::RngCore;
    let x = rand_core::OsRng.next_u32();
    (f64::from(x) / f64::from(u32::MAX)) * 2.0 - 1.0
}

fn atomic_write(
    data_dir: &Path,
    final_name: &str,
    tmp_name: &str,
    bytes: &[u8],
) -> Result<(), std::io::Error> {
    use std::io::Write;

    let tmp = data_dir.join(tmp_name);
    let final_path = data_dir.join(final_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);

    std::fs::rename(&tmp, &final_path)?;

    let dir = std::fs::File::open(data_dir)?;
    dir.sync_all()?;
    Ok(())
}

fn systemtime_from_epoch(epoch_seconds: i64) -> Option<SystemTime> {
    if epoch_seconds >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(epoch_seconds as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(epoch_seconds.unsigned_abs()))
    }
}

fn validated_window(nb: i64, na: i64) -> Result<(SystemTime, SystemTime), IdentityError> {
    if nb < 0 || na < 0 {
        return Err(IdentityError::Corrupt(format!(
            "certificate validity epoch is negative (not_before {nb}, not_after {na})"
        )));
    }
    let not_before = systemtime_from_epoch(nb)
        .ok_or_else(|| IdentityError::Corrupt(format!("not_before epoch {nb} out of range")))?;
    let not_after = systemtime_from_epoch(na)
        .ok_or_else(|| IdentityError::Corrupt(format!("not_after epoch {na} out of range")))?;
    if not_after < not_before {
        return Err(IdentityError::Corrupt(format!(
            "certificate validity window inverted (not_before {nb} > not_after {na})"
        )));
    }
    Ok((not_before, not_after))
}

const RENEW_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Why the renew-ahead loop stopped, so the caller can choose a distinct process
/// exit status. A terminal/security stop MUST NOT look like a clean shutdown:
/// otherwise an orchestrator sees exit 0 and silently restarts into a slow
/// crash-loop with no operator signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewOutcome {
    Shutdown,
    GenerationMismatch {
        expected: u64,
        got: u64,
    },
    /// The Control Plane refused the renewal as a generation mismatch: another
    /// holder of this credential has advanced the counter.
    CloneRefused,
    RepairNeeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalDisposition {
    Transient,
    RepairNeeded,
    Mismatch,
}

/// A `FAILED_PRECONDITION` is a clone detection only when it carries an
/// `AgentIdentityRefusal` naming the generation mismatch; with a
/// `NoCommonVersion` it changed nothing and the current certificate stays valid,
/// so it is retried. Every other one needs repair.
pub fn classify_renew_error(err: &IdentityError) -> RenewalDisposition {
    match err {
        IdentityError::GenerationMismatch { .. } => RenewalDisposition::Mismatch,
        IdentityError::Rpc(status) if is_generation_mismatch_refusal(status) => {
            RenewalDisposition::Mismatch
        }
        IdentityError::Rpc(status) if no_common_version(status).is_some() => {
            RenewalDisposition::Transient
        }
        IdentityError::Rpc(status)
            if matches!(
                status.code(),
                tonic::Code::FailedPrecondition
                    | tonic::Code::Unauthenticated
                    | tonic::Code::PermissionDenied
            ) =>
        {
            RenewalDisposition::RepairNeeded
        }
        _ => RenewalDisposition::Transient,
    }
}

fn floor_after_renew(base: Duration, remaining: Duration) -> Duration {
    let floor = if remaining.is_zero() {
        RENEW_MIN_INTERVAL
    } else {
        RENEW_MIN_INTERVAL.min(remaining / 2)
    };
    base.max(floor)
}

pub fn jittered_backoff(base: Duration, sample: f64) -> Duration {
    base.mul_f64(1.0 + 0.5 * sample.clamp(-1.0, 1.0))
}

pub struct RenewHandle {
    trigger_tx: tokio::sync::mpsc::Sender<()>,
    current_rx: tokio::sync::watch::Receiver<std::sync::Arc<Credential>>,
}

impl RenewHandle {
    pub async fn trigger(&self) {
        let _ = self.trigger_tx.send(()).await;
    }

    pub fn current(&self) -> std::sync::Arc<Credential> {
        self.current_rx.borrow().clone()
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<std::sync::Arc<Credential>> {
        self.current_rx.clone()
    }
}

#[derive(Debug, Clone)]
pub struct RenewAheadConfig {
    pub renew_ahead_fraction: f64,
    pub renew_jitter_fraction: f64,
    pub retry_backoff: Duration,
    pub channel: ChannelParams,
}

pub struct RenewAhead {
    store: IdentityStore,
    config: RenewAheadConfig,
    current_tx: tokio::sync::watch::Sender<std::sync::Arc<Credential>>,
    current_rx: tokio::sync::watch::Receiver<std::sync::Arc<Credential>>,
    trigger_rx: tokio::sync::mpsc::Receiver<()>,
    trigger_tx: tokio::sync::mpsc::Sender<()>,
}

impl RenewAhead {
    pub fn new(store: IdentityStore, config: RenewAheadConfig, initial: Credential) -> Self {
        let initial = std::sync::Arc::new(initial);
        let (current_tx, current_rx) = tokio::sync::watch::channel(initial);
        let (trigger_tx, trigger_rx) = tokio::sync::mpsc::channel(1);
        Self {
            store,
            config,
            current_tx,
            current_rx,
            trigger_rx,
            trigger_tx,
        }
    }

    pub fn handle(&self) -> RenewHandle {
        RenewHandle {
            trigger_tx: self.trigger_tx.clone(),
            current_rx: self.current_rx.clone(),
        }
    }

    pub async fn run(
        mut self,
        mut shutdown: impl std::future::Future<Output = ()> + Unpin,
    ) -> RenewOutcome {
        let mut just_renewed = false;
        let mut pending_kc: Option<(u64, KeypairCsr)> = None;
        // Set when an attempt failed transiently and its backoff has passed:
        // the next attempt is due now, whatever started the failed one. Without
        // it a renewal the operator triggered would go back to waiting for the
        // TTL fraction after one failure.
        let mut retry_due = false;
        loop {
            let current = self.current_rx.borrow().clone();
            let base = compute_renew_delay(
                SystemTime::now(),
                current.not_before,
                current.not_after,
                self.config.renew_ahead_fraction,
                self.config.renew_jitter_fraction,
                random_jitter_sample(),
            );
            let delay = if just_renewed {
                let remaining = current
                    .not_after
                    .duration_since(SystemTime::now())
                    .unwrap_or(Duration::ZERO);
                if remaining.is_zero() {
                    // The CP just issued a cert that is ALREADY expired against THIS
                    // node's clock (persistent skew / a TTL shorter than the skew
                    // backdate). Deliberate call - retry, NOT terminal (RepairNeeded):
                    // (1) it is usually transient (NTP recovery, a VM snapshot/clock
                    // settling), and exiting would turn a recoverable clock blip into a
                    // re-provision incident; (2) the cause may be the CP's clock, not
                    // this node's, so a terminal exit would take down healthy agents
                    // fleet-wide the moment a CP clock jumps ahead.
                    tracing::error!(
                        generation = current.generation,
                        floor_secs = RENEW_MIN_INTERVAL.as_secs(),
                        "RENEW-STORM GUARD: the Control Plane issued a certificate with \
                         no remaining validity against this node's clock (skew, or TTL < \
                         skew backdate); holding at the full renew floor instead of \
                         renewing back-to-back - fix the CP/node clock or the cert TTL. \
                         The generation counter is a clone-detection signal; a storm \
                         would corrupt it."
                    );
                }
                floor_after_renew(base, remaining)
            } else {
                base
            };
            just_renewed = false;

            if std::mem::take(&mut retry_due) {
                // A trigger that arrived during the backoff asks for the renewal
                // this retry is already making.
                let _ = self.trigger_rx.try_recv();
                tracing::info!(generation = current.generation, "renew-ahead: retrying");
            } else {
                tokio::select! {
                    biased;
                    _ = &mut shutdown => {
                        tracing::info!("renew-ahead loop shutting down");
                        return RenewOutcome::Shutdown;
                    }
                    _ = self.trigger_rx.recv() => {
                        tracing::info!("renew-ahead: manual trigger");
                    }
                    _ = tokio::time::sleep(delay) => {
                        tracing::info!(generation = current.generation, "renew-ahead: TTL fraction reached");
                    }
                }
            }

            let kc = match pending_kc.take() {
                Some((generation, kc)) if generation == current.generation => kc,
                _ => match generate_keypair_and_csr(&current.node_name) {
                    Ok(kc) => kc,
                    Err(e) => {
                        tracing::warn!(error = %e, "renew-ahead: keypair/CSR generation failed, will retry");
                        tokio::select! {
                            biased;
                            _ = &mut shutdown => return RenewOutcome::Shutdown,
                            _ = tokio::time::sleep(jittered_backoff(
                                self.config.retry_backoff,
                                random_jitter_sample(),
                            )) => {}
                        }
                        retry_due = true;
                        continue;
                    }
                },
            };

            match renew_with_keypair(&self.store, &self.config.channel, &current, &kc).await {
                Ok(new_cred) => {
                    tracing::info!(
                        agent_id = %new_cred.agent_id,
                        generation = new_cred.generation,
                        "renewed mTLS identity (persist-before-adopt)"
                    );
                    let _ = self.current_tx.send(std::sync::Arc::new(new_cred));
                    just_renewed = true;
                }
                Err(IdentityError::GenerationMismatch { expected, got }) => {
                    tracing::error!(
                        expected,
                        got,
                        "SECURITY: generation mismatch on renewal - the identity is auto-locked by the Control Plane (possible clone); stopping renew-ahead, operator re-provision required"
                    );
                    return RenewOutcome::GenerationMismatch { expected, got };
                }
                Err(e) => match classify_renew_error(&e) {
                    RenewalDisposition::Transient => {
                        if matches!(
                            e,
                            IdentityError::NoCommonVersion { .. }
                                | IdentityError::SelectedOutsideRange { .. }
                        ) {
                            tracing::error!(
                                error = %e,
                                "renew-ahead: version negotiation with the Control Plane found no usable version; nothing was renewed and the current certificate stays in use until it expires - upgrade the Agent or the Control Plane. Will retry"
                            );
                        } else {
                            tracing::warn!(error = %e, "renew-ahead: renewal failed transiently, will retry");
                        }
                        // Pin this CSR to the retry: the CP may already have committed
                        // this exact request (a lost/late response), and presenting a
                        // fresh key on the retry would look identical to a clone racing
                        // the old generation.
                        pending_kc = Some((current.generation, kc));
                        tokio::select! {
                            biased;
                            _ = &mut shutdown => return RenewOutcome::Shutdown,
                            _ = tokio::time::sleep(jittered_backoff(
                                self.config.retry_backoff,
                                random_jitter_sample(),
                            )) => {}
                        }
                        retry_due = true;
                    }
                    RenewalDisposition::Mismatch => {
                        tracing::error!(
                            error = %e,
                            "SECURITY: the Control Plane refused the renewal as a generation mismatch - the identity and its node are locked (possible clone); stopping renew-ahead, operator re-provision required"
                        );
                        return RenewOutcome::CloneRefused;
                    }
                    RenewalDisposition::RepairNeeded => {
                        tracing::error!(
                            error = %e,
                            "REPAIR-NEEDED: renewal rejected by the Control Plane (locked / unknown cert / stale generation) - stopping renew-ahead; re-provision required"
                        );
                        return RenewOutcome::RepairNeeded;
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;

    fn epoch(now: SystemTime) -> i64 {
        now.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
    }

    #[test]
    fn keypair_and_csr_are_generated_and_key_stays_local() {
        let kc = generate_keypair_and_csr("node-x").unwrap();
        assert!(kc.csr_der.len() > 64, "CSR should be a real DER structure");
        assert!(kc.key_pem.starts_with("-----BEGIN"));
        assert!(
            !kc.csr_der
                .windows(16)
                .any(|w| w == &kc.key_pem.as_bytes()[..16]),
            "no fragment of the private key may appear in the CSR"
        );
    }

    #[test]
    fn csr_carries_node_name_as_common_name() {
        let kc = generate_keypair_and_csr("web-01").unwrap();
        let typed = rustls::pki_types::CertificateSigningRequestDer::from(kc.csr_der.clone());
        let parsed = rcgen::CertificateSigningRequestParams::from_der(&typed).unwrap();
        let cn = parsed
            .params
            .distinguished_name
            .get(&rcgen::DnType::CommonName);
        assert!(
            matches!(cn, Some(rcgen::DnValue::Utf8String(s)) if s == "web-01"),
            "CSR subject CN must equal node_name, got {cn:?}"
        );
    }

    #[test]
    fn compute_renew_delay_two_thirds_no_jitter() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let delay = compute_renew_delay(
            now,
            now,
            now + Duration::from_secs(300),
            2.0 / 3.0,
            0.1,
            0.0,
        );
        assert_eq!(delay, Duration::from_secs(200));
    }

    #[test]
    fn compute_renew_delay_is_zero_when_past_trigger() {
        let not_before = UNIX_EPOCH + Duration::from_secs(1_000);
        let not_after = not_before + Duration::from_secs(300);
        let now = not_before + Duration::from_secs(250);
        assert_eq!(
            compute_renew_delay(now, not_before, not_after, 2.0 / 3.0, 0.0, 0.0),
            Duration::ZERO
        );
    }

    #[test]
    fn compute_renew_delay_jitter_is_bounded_before_expiry() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let delay = compute_renew_delay(now, now, now + Duration::from_secs(300), 0.9, 0.5, 1.0);
        assert!(
            delay <= Duration::from_secs(285),
            "must renew before expiry"
        );
    }

    #[test]
    fn store_single_writer_lock_rejects_second_holder() {
        let dir = tempfile::tempdir().unwrap();
        let _first = IdentityStore::open(dir.path()).expect("first holder acquires the lock");
        let second = IdentityStore::open(dir.path());
        assert!(
            matches!(second, Err(IdentityError::AlreadyLocked { .. })),
            "a second process must be refused the data-dir lock"
        );
    }

    #[test]
    fn load_is_none_when_unenrolled() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn persist_rejects_out_of_range_epoch_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let mut issued = sample_issued("agent-bad", 0, SystemTime::now());
        issued.not_before_epoch_seconds = i64::MIN;
        let err = store.persist_issued(issued).unwrap_err();
        assert!(matches!(err, IdentityError::Corrupt(_)));
        assert!(
            store.load().unwrap().is_none(),
            "a rejected credential must never reach disk"
        );
    }

    #[test]
    fn load_rejects_out_of_range_epoch_without_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(MANIFEST_NAME);
        {
            let store = IdentityStore::open(dir.path()).unwrap();
            store
                .persist_issued(sample_issued("agent-tamper", 0, SystemTime::now()))
                .unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        let mut manifest: CredentialManifest = serde_json::from_slice(&bytes).unwrap();
        manifest.not_before_epoch_seconds = i64::MIN;
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let store = IdentityStore::open(dir.path()).unwrap();
        assert!(matches!(store.load(), Err(IdentityError::Corrupt(_))));
    }

    #[test]
    fn rpc_error_does_not_leak_cp_message() {
        let hostile = "evil\n\u{1b}[2Jline";
        let err = IdentityError::Rpc(tonic::Status::permission_denied(hostile));

        let disp = format!("{err}");
        assert!(!disp.contains("evil"), "Display leaked CP message: {disp}");
        assert!(!disp.contains('\u{1b}'));
        assert!(disp.contains("PermissionDenied"));

        // (b) The `main.rs` enroll/renew boundary wrap MUST flatten to the
        // code-only Display (`anyhow!("… {e}")`) and carry NO `tonic::Status`
        // source. Using `.context(_)` instead would keep the Status as `source()`,
        // and the source-chain-walking Debug print would emit the CP message.
        let wrapped = anyhow::anyhow!("agent enrollment failed: {err}");
        let dbg = format!("{wrapped:?}");
        assert!(
            !dbg.contains("evil"),
            "anyhow Debug leaked the CP message via the source chain: {dbg}"
        );
        assert!(!dbg.contains('\u{1b}'));
        assert_eq!(
            wrapped.chain().count(),
            1,
            "wrap must carry no error source"
        );
    }

    #[test]
    fn classify_renew_error_unifies_startup_and_loop_dispositions() {
        use RenewalDisposition::*;
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(tonic::Status::permission_denied(
                "locked"
            ))),
            RepairNeeded
        );
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(tonic::Status::unauthenticated(
                "unknown"
            ))),
            RepairNeeded
        );
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(tonic::Status::failed_precondition(
                "stale"
            ))),
            RepairNeeded
        );
        assert_eq!(
            classify_renew_error(&IdentityError::GenerationMismatch {
                expected: 2,
                got: 5
            }),
            Mismatch
        );
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(tonic::Status::unavailable(
                "cp restarting"
            ))),
            Transient
        );
        assert_eq!(
            classify_renew_error(&IdentityError::Io(std::io::Error::other("x"))),
            Transient
        );
        assert_eq!(
            classify_renew_error(&IdentityError::Corrupt("bad window".to_string())),
            Transient
        );
    }

    fn failed_precondition_with(trailer: &'static str, value: &[u8]) -> tonic::Status {
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert_bin(trailer, tonic::metadata::MetadataValue::from_bytes(value));
        tonic::Status::with_metadata(tonic::Code::FailedPrecondition, "refused", metadata)
    }

    fn refusal(reason: AgentIdentityRefusalReason) -> Vec<u8> {
        AgentIdentityRefusal {
            reason: reason as i32,
        }
        .encode_to_vec()
    }

    fn no_common_version_detail() -> Vec<u8> {
        let v = |minor| Some(ProtocolVersion { major: 1, minor });
        NoCommonVersion {
            client_min: v(1),
            client_max: v(1),
            server_min: v(2),
            server_max: v(3),
        }
        .encode_to_vec()
    }

    #[test]
    fn the_generation_mismatch_trailer_is_what_makes_a_refusal_a_clone() {
        use RenewalDisposition::*;
        let mismatch = refusal(AgentIdentityRefusalReason::GenerationMismatch);

        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(failed_precondition_with(
                AGENT_IDENTITY_REFUSAL_TRAILER,
                &mismatch
            ))),
            Mismatch
        );
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(tonic::Status::failed_precondition(
                "generation mismatch (identity auto-locked)"
            ))),
            RepairNeeded,
            "the status text is not the signal"
        );
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(failed_precondition_with(
                AGENT_IDENTITY_REFUSAL_TRAILER,
                &refusal(AgentIdentityRefusalReason::Unspecified)
            ))),
            RepairNeeded
        );
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(failed_precondition_with(
                AGENT_IDENTITY_REFUSAL_TRAILER,
                &AgentIdentityRefusal { reason: 99 }.encode_to_vec()
            ))),
            RepairNeeded,
            "a reason this Agent does not know is not a clone"
        );
    }

    #[test]
    fn a_malformed_refusal_trailer_stays_repair_needed() {
        for garbage in [&[0xff][..], &[0x08][..], &[0x0a, 0x05, 0x01][..]] {
            assert_eq!(
                classify_renew_error(&IdentityError::Rpc(failed_precondition_with(
                    AGENT_IDENTITY_REFUSAL_TRAILER,
                    garbage
                ))),
                RenewalDisposition::RepairNeeded,
                "{garbage:02x?}"
            );
        }

        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert(
            "sessionlayer.controlplane.v1.agentidentityrefusal",
            "CAE".parse().unwrap(),
        );
        let ascii_twin =
            tonic::Status::with_metadata(tonic::Code::FailedPrecondition, "refused", metadata);
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(ascii_twin)),
            RenewalDisposition::RepairNeeded
        );
    }

    #[test]
    fn the_refusal_trailer_counts_only_on_failed_precondition() {
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert_bin(
            AGENT_IDENTITY_REFUSAL_TRAILER,
            tonic::metadata::MetadataValue::from_bytes(&refusal(
                AgentIdentityRefusalReason::GenerationMismatch,
            )),
        );
        let unavailable =
            tonic::Status::with_metadata(tonic::Code::Unavailable, "restarting", metadata);
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(unavailable)),
            RenewalDisposition::Transient
        );
    }

    #[test]
    fn no_common_version_is_transient_and_names_both_ranges() {
        let status =
            failed_precondition_with(NO_COMMON_VERSION_TRAILER, &no_common_version_detail());
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(status.clone())),
            RenewalDisposition::Transient
        );

        let err = identity_rpc_error(status);
        assert_eq!(classify_renew_error(&err), RenewalDisposition::Transient);
        assert_eq!(
            err.to_string(),
            "no common gRPC protocol version: this Agent supports [1.1, 1.1], \
             the Control Plane supports [1.2, 1.3]"
        );

        let selected = IdentityError::SelectedOutsideRange {
            selected: Some(ProtocolVersion { major: 1, minor: 0 }),
            agent: version::PROTOCOL_RANGE,
            control_plane: version::PROTOCOL_RANGE,
        };
        assert_eq!(
            classify_renew_error(&selected),
            RenewalDisposition::Transient
        );
        assert!(selected
            .to_string()
            .contains("selected gRPC protocol version 1.0"));

        assert_eq!(
            classify_renew_error(&IdentityError::Negotiate(
                tonic::Status::failed_precondition("x")
            )),
            RenewalDisposition::Transient,
            "a failed Negotiate changed nothing"
        );
    }

    #[test]
    fn a_malformed_no_common_version_trailer_is_an_ordinary_refusal() {
        let status = failed_precondition_with(NO_COMMON_VERSION_TRAILER, &[0xff]);
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(status.clone())),
            RenewalDisposition::RepairNeeded
        );
        assert!(matches!(identity_rpc_error(status), IdentityError::Rpc(_)));
    }

    #[test]
    fn a_clone_refusal_wins_over_a_version_trailer_on_the_same_status() {
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert_bin(
            AGENT_IDENTITY_REFUSAL_TRAILER,
            tonic::metadata::MetadataValue::from_bytes(&refusal(
                AgentIdentityRefusalReason::GenerationMismatch,
            )),
        );
        metadata.insert_bin(
            NO_COMMON_VERSION_TRAILER,
            tonic::metadata::MetadataValue::from_bytes(&no_common_version_detail()),
        );
        let both = tonic::Status::with_metadata(tonic::Code::FailedPrecondition, "x", metadata);
        assert_eq!(
            classify_renew_error(&IdentityError::Rpc(both)),
            RenewalDisposition::Mismatch
        );
    }

    #[test]
    fn negotiate_error_does_not_leak_cp_message() {
        let err = IdentityError::Negotiate(tonic::Status::unavailable("evil\n\u{1b}[2J"));
        let disp = err.to_string();
        assert!(!disp.contains("evil") && !disp.contains('\u{1b}'), "{disp}");
        assert!(disp.contains("Unavailable"));
    }

    #[test]
    fn remaining_fraction_tracks_the_window() {
        let not_before = UNIX_EPOCH + Duration::from_secs(1_000);
        let not_after = not_before + Duration::from_secs(300);
        assert!((remaining_fraction(not_before, not_before, not_after) - 1.0).abs() < 1e-6);
        let mid = not_before + Duration::from_secs(150);
        assert!((remaining_fraction(mid, not_before, not_after) - 0.5).abs() < 1e-6);
        assert_eq!(remaining_fraction(not_after, not_before, not_after), 0.0);
        assert_eq!(
            remaining_fraction(not_after + Duration::from_secs(10), not_before, not_after),
            0.0
        );
    }

    #[test]
    fn floor_after_renew_bounds_a_storm_but_never_delays_past_expiry() {
        assert_eq!(
            floor_after_renew(Duration::ZERO, Duration::from_secs(3600)),
            RENEW_MIN_INTERVAL
        );
        assert_eq!(
            floor_after_renew(Duration::ZERO, Duration::from_secs(20)),
            Duration::from_secs(10)
        );
        assert_eq!(
            floor_after_renew(Duration::from_secs(200), Duration::from_secs(3600)),
            Duration::from_secs(200)
        );
    }

    #[test]
    fn floor_after_renew_does_not_collapse_when_no_window_remains() {
        assert_eq!(
            floor_after_renew(Duration::ZERO, Duration::ZERO),
            RENEW_MIN_INTERVAL,
            "a zero-remaining cert must be floored to the FULL interval, not zero"
        );
        assert_eq!(
            floor_after_renew(Duration::from_secs(120), Duration::ZERO),
            Duration::from_secs(120)
        );
    }

    #[test]
    fn jittered_backoff_stays_within_half_bounds() {
        let base = Duration::from_secs(30);
        assert_eq!(jittered_backoff(base, 0.0), base);
        assert_eq!(jittered_backoff(base, -1.0), Duration::from_secs(15));
        assert_eq!(jittered_backoff(base, 1.0), Duration::from_secs(45));
        assert_eq!(jittered_backoff(base, 9.0), Duration::from_secs(45));
    }

    #[test]
    fn inverted_validity_window_is_rejected() {
        assert!(matches!(
            validated_window(1_000, 500),
            Err(IdentityError::Corrupt(_))
        ));
        assert!(validated_window(500, 1_000).is_ok());
    }

    #[test]
    fn persist_then_load_roundtrips_and_survives_simulated_crash() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let issued = sample_issued("agent-7", 0, now);
        let (want_id, want_gen, want_node) = (
            issued.agent_id.clone(),
            issued.generation,
            issued.node_id.clone(),
        );

        {
            let store = IdentityStore::open(dir.path()).unwrap();
            let adopted = store.persist_issued(issued).unwrap();
            assert_eq!(adopted.agent_id, want_id);
        }

        let store2 = IdentityStore::open(dir.path()).unwrap();
        let loaded = store2
            .load()
            .unwrap()
            .expect("credential recovered after crash");
        assert_eq!(loaded.agent_id, want_id);
        assert_eq!(loaded.node_id, want_node);
        assert_eq!(loaded.generation, want_gen);
        assert!(loaded
            .identity
            .cert_pem
            .starts_with(b"-----BEGIN CERTIFICATE"));
        assert!(!loaded.ca_chain_der.is_empty());
    }

    #[test]
    fn persist_increments_generation_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let store = IdentityStore::open(dir.path()).unwrap();

        let c0 = store
            .persist_issued(sample_issued("agent-9", 0, now))
            .unwrap();
        assert_eq!(c0.generation, 0);
        let c1 = store
            .persist_issued(sample_issued("agent-9", 1, now))
            .unwrap();
        assert_eq!(c1.generation, 1);
        assert_eq!(store.load().unwrap().unwrap().generation, 1);
    }

    #[test]
    fn corrupt_manifest_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        std::fs::write(dir.path().join(MANIFEST_NAME), b"{ not valid json").unwrap();
        assert!(matches!(store.load(), Err(IdentityError::Corrupt(_))));
    }

    #[cfg(unix)]
    #[test]
    fn persisted_manifest_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        store
            .persist_issued(sample_issued("agent-perm", 0, SystemTime::now()))
            .unwrap();
        let mode = std::fs::metadata(dir.path().join(MANIFEST_NAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "credential manifest must be owner-read/write only"
        );
    }

    fn sample_issued(agent_id: &str, generation: u64, now: SystemTime) -> IssuedCredential {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_params = rcgen::CertificateParams::new(vec!["test-ca".to_string()]).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params = rcgen::CertificateParams::new(vec!["cp.internal".to_string()]).unwrap();
        let leaf = leaf_params.self_signed(&leaf_key).unwrap();

        IssuedCredential {
            agent_id: agent_id.to_string(),
            node_id: "00000000-0000-0000-0000-0000000000aa".to_string(),
            node_name: "node-test".to_string(),
            generation,
            not_before_epoch_seconds: epoch(now),
            not_after_epoch_seconds: epoch(now + Duration::from_secs(3600)),
            cert_der: leaf.der().to_vec(),
            ca_chain_der: vec![ca_cert.der().to_vec()],
            key_pem: Zeroizing::new(leaf_key.serialize_pem()),
        }
    }
}
