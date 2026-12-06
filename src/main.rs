use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use clap::{ArgGroup, Parser, Subcommand};
use zeroize::Zeroizing;

use sessionlayer_agent::config::{
    parse_splice_addr, AgentConfig, GatewayConfig, GatewayEndpoint, JoinConfig, RenewConfig,
    DEFAULT_CP_ENDPOINT, DEFAULT_CP_SERVER_NAME, DEFAULT_DATA_DIR, DEFAULT_MAX_CONCURRENT_SPLICES,
    DEFAULT_MIN_CONTROL_CHANNELS, DEFAULT_SPLICE_ADDR,
};
use sessionlayer_agent::gateway::GatewayClient;
use sessionlayer_agent::identity::{self, IdentityStore, RenewAhead, RenewAheadConfig};
use sessionlayer_agent::mtls::ChannelParams;
use sessionlayer_agent::supply_chain::{self, Bundle, TrustRoot, VerificationPolicy};
use sessionlayer_agent::update::SelfUpdater;
use sessionlayer_agent::{
    hardening, init_process, privilege, supervisor, telemetry, version, LONG_VERSION,
};

const EXIT_CODES: &str = "\
Exit codes:
  0  run stopped cleanly or --once completed; verify printed VERIFIED; update installed.
  1  Any other failure: bad configuration, an unreadable file, a transient Control
     Plane error, or run --verify-self refusing this binary. Retrying is safe once
     the cause is fixed.
  2  verify or update refused the binary. A usage error (an unknown, missing or
     malformed flag) also exits 2; either way nothing was verified or installed.
  3  run: generation mismatch. The Control Plane has locked this identity as a
     possible clone. Terminal: do not restart into it.
  4  run: the Control Plane refused this identity and it needs repair. Terminal:
     do not restart into it.";

#[derive(Debug, Parser)]
#[command(
    name = "sessionlayer-agent",
    version = env!("CARGO_PKG_VERSION"),
    long_version = LONG_VERSION,
    about = "SessionLayer Agent - per-node outbound connector (join + renewable mTLS identity).",
    after_help = EXIT_CODES,
    disable_help_subcommand = true
)]
struct Cli {
    #[arg(long, global = true)]
    version_json: bool,

    #[arg(long, value_name = "FILTER", global = true)]
    log: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    Run(RunArgs),
    Verify(VerifyArgs),
    Update(UpdateArgs),
}

#[derive(Debug, Parser)]
#[command(group(ArgGroup::new("expect").multiple(true).args([
    "expect_source_repo",
    "expect_workflow_ref_prefix",
    "expect_oidc_issuer",
])))]
struct VerifyArgs {
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
    blob_bundle: PathBuf,
    #[arg(long)]
    provenance: PathBuf,
    #[arg(long)]
    trusted_root: PathBuf,
    #[arg(long)]
    expect_source_repo: Option<String>,
    #[arg(long)]
    expect_workflow_ref_prefix: Option<String>,
    #[arg(long)]
    expect_oidc_issuer: Option<String>,
    /// Accept a signing certificate without certificate-transparency proof, for
    /// a private Sigstore that runs no CT log. Only with an --expect-* identity:
    /// the pinned SessionLayer identity always requires CT, and overriding an
    /// --expect-* value does not relax it on its own.
    #[arg(long, requires = "expect")]
    no_require_ct: bool,
}

impl VerifyArgs {
    fn policy(&self) -> VerificationPolicy {
        let mut p = VerificationPolicy::sessionlayer_agent();
        if let Some(x) = &self.expect_source_repo {
            p.source_repo_uri = x.clone();
        }
        if let Some(x) = &self.expect_workflow_ref_prefix {
            p.workflow_ref_prefix = x.clone();
        }
        if let Some(x) = &self.expect_oidc_issuer {
            p.oidc_issuer = x.clone();
        }
        if self.no_require_ct {
            p.require_certificate_transparency = false;
        }
        p
    }
}

#[derive(Debug, Parser)]
struct UpdateArgs {
    #[arg(long)]
    candidate: PathBuf,
    #[arg(long)]
    blob_bundle: PathBuf,
    #[arg(long)]
    provenance: PathBuf,
    #[arg(long)]
    trusted_root: PathBuf,
    #[arg(long)]
    install_to: PathBuf,
    #[arg(long)]
    current_version: Option<String>,
    #[arg(long)]
    allow_downgrade: bool,
}

#[derive(Debug, Parser)]
struct RunArgs {
    #[arg(long)]
    node_name: String,

    #[arg(long, value_enum, default_value_t = JoinMethodArg::Token)]
    join_method: JoinMethodArg,

    /// Deprecated, removed in 2.0: the credential inline, where the process
    /// table and shell history show it. Use --join-token-file.
    #[arg(long)]
    join_token: Option<String>,
    #[arg(long)]
    join_token_file: Option<PathBuf>,
    #[arg(long)]
    operator_cert_file: Option<PathBuf>,
    #[arg(long)]
    operator_key_file: Option<PathBuf>,

    #[arg(long, default_value = DEFAULT_CP_ENDPOINT)]
    cp_endpoint: String,
    #[arg(long, default_value = DEFAULT_CP_SERVER_NAME)]
    cp_server_name: String,
    /// Operator-pinned CP bootstrap trust anchor (PEM path) - no TOFU.
    #[arg(long)]
    bootstrap_ca_file: PathBuf,
    #[arg(long, default_value = DEFAULT_DATA_DIR)]
    data_dir: PathBuf,

    #[arg(long, default_value_t = 10)]
    connect_timeout_secs: u64,
    #[arg(long, default_value_t = 30)]
    rpc_timeout_secs: u64,

    #[arg(long, value_name = "WSS_URL", requires = "gateway_server_name")]
    gateway_endpoint: Vec<String>,
    #[arg(long, value_name = "LABEL")]
    gateway_failure_domain: Vec<String>,
    /// The name the Gateway enrolled under, which its certificate carries: one
    /// per --gateway-endpoint, or one for all. Required with --gateway-endpoint.
    #[arg(long, value_name = "NAME")]
    gateway_server_name: Vec<String>,
    #[arg(long, default_value_t = DEFAULT_MIN_CONTROL_CHANNELS)]
    min_control_channels: usize,
    #[arg(long, default_value = DEFAULT_SPLICE_ADDR, value_parser = parse_splice_addr)]
    splice_addr: SocketAddr,
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_SPLICES)]
    max_concurrent_splices: usize,
    #[arg(long, default_value_t = 30)]
    drain_deadline_secs: u64,

    #[arg(long)]
    once: bool,

    #[arg(long)]
    require_full_landlock: bool,

    #[arg(long, requires_all = ["self_blob_bundle", "self_provenance", "self_trusted_root"])]
    verify_self: bool,
    #[arg(long)]
    self_blob_bundle: Option<PathBuf>,
    #[arg(long)]
    self_provenance: Option<PathBuf>,
    #[arg(long)]
    self_trusted_root: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum JoinMethodArg {
    Token,
    Oidc,
    Mtls,
}

impl RunArgs {
    fn into_config(self) -> anyhow::Result<AgentConfig> {
        let join = match self.join_method {
            JoinMethodArg::Token => JoinConfig::Token {
                token: self.join_token.map(Zeroizing::new),
                token_file: self.join_token_file,
            },
            JoinMethodArg::Oidc => JoinConfig::Oidc {
                token: self.join_token.map(Zeroizing::new),
                token_file: self.join_token_file,
            },
            JoinMethodArg::Mtls => JoinConfig::Mtls {
                certificate_file: self
                    .operator_cert_file
                    .context("MtlsJoin requires --operator-cert-file")?,
                key_file: self
                    .operator_key_file
                    .context("MtlsJoin requires --operator-key-file")?,
            },
        };
        Ok(AgentConfig {
            data_dir: self.data_dir,
            cp_endpoint: self.cp_endpoint,
            cp_server_name: self.cp_server_name,
            connect_timeout: Duration::from_secs(self.connect_timeout_secs),
            rpc_timeout: Duration::from_secs(self.rpc_timeout_secs),
            bootstrap_ca_file: self.bootstrap_ca_file,
            node_name: self.node_name,
            join,
            renew: RenewConfig::default(),
        })
    }

    fn gateway_config(&self) -> anyhow::Result<Option<GatewayConfig>> {
        if self.gateway_endpoint.is_empty() {
            return Ok(None);
        }
        let endpoints = build_endpoints(
            &self.gateway_endpoint,
            &self.gateway_failure_domain,
            &self.gateway_server_name,
        )?;
        Ok(Some(GatewayConfig {
            endpoints,
            splice_addr: self.splice_addr,
            max_concurrent_splices: self.max_concurrent_splices,
            min_control_channels: self.min_control_channels,
            connect_timeout: Duration::from_secs(self.connect_timeout_secs),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            drain_deadline: Duration::from_secs(self.drain_deadline_secs),
        }))
    }
}

fn build_endpoints(
    urls: &[String],
    domains: &[String],
    server_names: &[String],
) -> anyhow::Result<Vec<GatewayEndpoint>> {
    check_zip("--gateway-failure-domain", urls.len(), domains.len())?;
    check_zip("--gateway-server-name", urls.len(), server_names.len())?;

    let mut out = Vec::with_capacity(urls.len());
    for (i, url) in urls.iter().enumerate() {
        let failure_domain = match zipped(domains, i) {
            Some(label) => label.clone(),
            None => sessionlayer_agent::gateway::default_failure_domain(url).with_context(|| {
                format!("{url:?} is not a valid wss:// endpoint (needed to derive a failure domain)")
            })?,
        };
        let server_name = zipped(server_names, i).cloned().with_context(|| {
            format!("{url:?} has no --gateway-server-name, the name its certificate carries")
        })?;
        out.push(GatewayEndpoint {
            url: url.clone(),
            failure_domain,
            server_name,
        });
    }
    Ok(out)
}

fn check_zip(flag: &str, endpoints: usize, given: usize) -> anyhow::Result<()> {
    if given > 1 && given != endpoints {
        anyhow::bail!(
            "{endpoints} --gateway-endpoint but {given} {flag}: provide one per endpoint, \
             exactly one (applied to all), or none"
        );
    }
    Ok(())
}

fn zipped(values: &[String], i: usize) -> Option<&String> {
    match values.len() {
        0 => None,
        1 => Some(&values[0]),
        _ => values.get(i),
    }
}

fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();

    if cli.version_json {
        let json = serde_json::to_string_pretty(&version::version_info())
            .context("serialising version descriptor")?;
        println!("{json}");
        return Ok(ExitCode::SUCCESS);
    }

    let _telemetry = telemetry::init(cli.log.as_deref());

    init_process().context("process initialisation")?;

    match cli.command {
        Some(Command::Run(args)) => {
            privilege::require_non_root()?;
            if args.join_token.is_some() {
                tracing::warn!("{JOIN_TOKEN_DEPRECATED}");
            }
            if args.verify_self {
                verify_self(&args)?;
            }
            let once = args.once;
            let require_full_landlock = args.require_full_landlock;
            let gateway = args.gateway_config()?;
            let config = args.into_config()?;

            let otlp_port = telemetry::otlp_endpoint()
                .as_deref()
                .and_then(hardening::otlp_port);
            let report = hardening::apply(&config, &gateway, otlp_port)
                .context("applying Tier-0 runtime hardening")?;
            if require_full_landlock && report.landlock != hardening::Landlock::FullyEnforced {
                anyhow::bail!(
                    "--require-full-landlock is set but Landlock is {:?}, not FullyEnforced - \
                     refusing to run with degraded filesystem/network-egress confinement (the \
                     network ABI needs Linux ≥6.7). Deploy on a Landlock-capable kernel, or drop \
                     the flag to accept the documented degrade.",
                    report.landlock
                );
            }

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("building the tokio runtime")?;
            runtime.block_on(run(config, gateway, once))
        }
        Some(Command::Verify(args)) => run_verify(args),
        Some(Command::Update(args)) => run_update(args),
        None => {
            let info = version::component_info();
            tracing::info!(
                component = %info.name,
                semver = %info.semver,
                "SessionLayer Agent ready. Use the `run` subcommand to join and maintain identity."
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

const EXIT_VERIFY_REFUSED: u8 = 2;

const JOIN_TOKEN_DEPRECATED: &str = "--join-token is deprecated and will be removed in 2.0: \
     it puts the credential in the process table and shell history. Use --join-token-file.";

const CT_NOT_REQUIRED: &str = "ct=not-required";

/// The line scripts read. A relaxed certificate-transparency check is marked in
/// it, so a weaker verification can never pass for the default one.
fn verified_line(v: &supply_chain::VerifiedRelease, policy: &VerificationPolicy) -> String {
    let mut line = format!("VERIFIED sha256:{} identity={}", v.digest_hex, v.san);
    if !policy.require_certificate_transparency {
        line.push(' ');
        line.push_str(CT_NOT_REQUIRED);
    }
    line
}

fn load_trust(path: &std::path::Path) -> anyhow::Result<TrustRoot> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading pinned trusted root {}", path.display()))?;
    Ok(TrustRoot::from_trusted_root_json(&bytes)?)
}

fn verify_self(args: &RunArgs) -> anyhow::Result<()> {
    let blob = args.self_blob_bundle.as_ref().expect("clap requires it");
    let prov = args.self_provenance.as_ref().expect("clap requires it");
    let root = args.self_trusted_root.as_ref().expect("clap requires it");
    let exe = std::env::current_exe().context("resolving current executable for --verify-self")?;
    let trust = load_trust(root)?;
    let policy = VerificationPolicy::sessionlayer_agent();
    match supply_chain::verify_files(&exe, blob, prov, &trust, &policy) {
        Ok(v) => {
            tracing::info!(
                digest = %v.digest_hex,
                version = v.version.as_deref().unwrap_or("?"),
                "self-verification passed - running a verified binary"
            );
            Ok(())
        }
        Err(e) => {
            anyhow::bail!("self-verification failed - refusing to run (verify-before-run): {e}")
        }
    }
}

fn run_verify(args: VerifyArgs) -> anyhow::Result<ExitCode> {
    let policy = args.policy();
    if !policy.require_certificate_transparency {
        tracing::warn!(
            "--no-require-ct: a signing certificate without certificate-transparency proof will \
             be accepted, so a certificate the CA issued but never published passes"
        );
    }
    let outcome = load_trust(&args.trusted_root).and_then(|trust| {
        supply_chain::verify_files(
            &args.binary,
            &args.blob_bundle,
            &args.provenance,
            &trust,
            &policy,
        )
        .map_err(anyhow::Error::from)
    });
    match outcome {
        Ok(v) => {
            tracing::info!(digest = %v.digest_hex, identity = %v.san, "release verified");
            println!("{}", verified_line(&v, &policy));
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            tracing::error!(error = %e, "verification failed - refusing (fail closed)");
            eprintln!("REFUSED: {e}");
            Ok(ExitCode::from(EXIT_VERIFY_REFUSED))
        }
    }
}

fn run_update(args: UpdateArgs) -> anyhow::Result<ExitCode> {
    let outcome = (|| -> anyhow::Result<supply_chain::VerifiedRelease> {
        let floor = args
            .current_version
            .as_deref()
            .unwrap_or(env!("CARGO_PKG_VERSION"));
        let updater = SelfUpdater::from_trust_root_file(&args.trusted_root)?
            .with_rollback_floor(floor, args.allow_downgrade)?;
        let blob = Bundle::parse(&std::fs::read(&args.blob_bundle)?)?;
        let prov = Bundle::parse(&std::fs::read(&args.provenance)?)?;
        Ok(updater.install(&args.candidate, &blob, &prov, &args.install_to)?)
    })();
    match outcome {
        Ok(v) => {
            println!(
                "INSTALLED sha256:{} -> {}",
                v.digest_hex,
                args.install_to.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            tracing::error!(error = %e, "update refused - not installing (fail closed)");
            eprintln!("REFUSED update: {e}");
            Ok(ExitCode::from(EXIT_VERIFY_REFUSED))
        }
    }
}

fn exit_status(outcome: &identity::RenewOutcome) -> u8 {
    match outcome {
        identity::RenewOutcome::Shutdown => 0,
        identity::RenewOutcome::GenerationMismatch { .. }
        | identity::RenewOutcome::CloneRefused => 3,
        identity::RenewOutcome::RepairNeeded => 4,
    }
}

fn exit_code(outcome: identity::RenewOutcome) -> ExitCode {
    ExitCode::from(exit_status(&outcome))
}

async fn run(
    config: AgentConfig,
    gateway: Option<GatewayConfig>,
    once: bool,
) -> anyhow::Result<ExitCode> {
    let store = IdentityStore::open(&config.data_dir)
        .with_context(|| format!("opening credential data-dir {:?}", config.data_dir))?;
    let params = config.channel_params();

    let cred = match store.load().context("loading persisted identity")? {
        Some(existing) => {
            tracing::info!(
                agent_id = %existing.agent_id,
                generation = existing.generation,
                "loaded persisted mTLS identity"
            );
            match maybe_startup_renew(&store, &params, &config, existing).await {
                Ok(cred) => cred,
                Err(e) => return terminal_identity_result(e, "startup renewal"),
            }
        }
        None => {
            let join = config.join.build().context("building join method")?;
            tracing::info!(
                node_name = %config.node_name,
                join_method = join.method_name(),
                "no persisted identity - joining the platform"
            );
            let anchors = config.bootstrap_anchors_der().context("bootstrap CA")?;
            match identity::enroll(&store, &params, &anchors, join.as_ref(), &config.node_name)
                .await
            {
                Ok(cred) => cred,
                Err(e) => return terminal_identity_result(e, "agent enrollment"),
            }
        }
    };

    tracing::info!(
        agent_id = %cred.agent_id,
        node_id = %cred.node_id,
        generation = cred.generation,
        "mTLS identity active"
    );

    if once {
        return Ok(ExitCode::SUCCESS);
    }

    let renew = RenewAhead::new(
        store,
        RenewAheadConfig {
            renew_ahead_fraction: config.renew.renew_ahead_fraction,
            renew_jitter_fraction: config.renew.renew_jitter_fraction,
            retry_backoff: config.renew.retry_backoff,
            channel: params,
        },
        cred,
    );
    renew_on_sighup(renew.handle());

    let drain_deadline = gateway
        .as_ref()
        .map(|g| g.drain_deadline)
        .unwrap_or_default();
    let client = match gateway {
        Some(cfg) => Some(GatewayClient::new(cfg, renew.handle())?),
        None => {
            tracing::info!("no --gateway-endpoint configured - running identity-only");
            None
        }
    };

    let outcome = supervisor::run(renew, client, drain_deadline, shutdown_signal()).await;
    Ok(exit_code(outcome))
}

async fn maybe_startup_renew(
    store: &IdentityStore,
    params: &ChannelParams,
    config: &AgentConfig,
    existing: identity::Credential,
) -> Result<identity::Credential, identity::IdentityError> {
    let remaining =
        identity::remaining_fraction(SystemTime::now(), existing.not_before, existing.not_after);
    if remaining > config.renew.startup_renew_below_fraction {
        return Ok(existing);
    }
    tracing::info!(remaining, "identity near expiry at startup - renewing now");
    match identity::renew(store, params, &existing).await {
        Ok(renewed) => Ok(renewed),
        Err(e) if identity::classify_renew_error(&e) == identity::RenewalDisposition::Transient => {
            tracing::warn!(error = %e, "startup renew failed transiently - keeping current, loop will retry");
            Ok(existing)
        }
        Err(e) => Err(e),
    }
}

/// A fresh enrollment and a startup renewal can both hit the same terminal CP
/// refusal the renew-ahead loop already classifies via `classify_renew_error`
/// (locked identity, stale generation, possible clone). Route both through it
/// too, so the refusal exits 3/4 here exactly like it does mid-loop, instead of
/// collapsing into the generic "transient" exit 1 - that erasure is what let a
/// locked/cloned node crash-loop invisibly, indistinguishable from an ordinary
/// blip.
fn terminal_identity_result(
    error: identity::IdentityError,
    phase: &str,
) -> anyhow::Result<ExitCode> {
    use identity::RenewalDisposition;
    let outcome = match (&error, identity::classify_renew_error(&error)) {
        (identity::IdentityError::GenerationMismatch { expected, got }, _) => {
            Some(identity::RenewOutcome::GenerationMismatch {
                expected: *expected,
                got: *got,
            })
        }
        (_, RenewalDisposition::Mismatch) => Some(identity::RenewOutcome::CloneRefused),
        (_, RenewalDisposition::RepairNeeded) => Some(identity::RenewOutcome::RepairNeeded),
        (_, RenewalDisposition::Transient) => None,
    };
    match outcome {
        Some(outcome) => {
            tracing::error!(
                error = %error,
                phase,
                exit_code = exit_status(&outcome),
                "identity refused by the Control Plane - not transient, do not auto-restart into a loop"
            );
            Ok(exit_code(outcome))
        }
        None => Err(anyhow::anyhow!("{phase} failed: {error}")),
    }
}

/// SIGHUP renews the identity now instead of at the next TTL fraction: the
/// operator's lever after a change on the Control Plane side, or to prove the
/// renewal path end to end. It reloads nothing else. Unhandled, SIGHUP would
/// terminate the process.
fn renew_on_sighup(handle: identity::RenewHandle) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut hangup = match signal(SignalKind::hangup()) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGHUP; renewal stays on its TTL schedule");
                return;
            }
        };
        tokio::spawn(async move {
            while hangup.recv().await.is_some() {
                tracing::info!("SIGHUP: renewing the mTLS identity now");
                handle.trigger().await;
            }
        });
    }
    #[cfg(not(unix))]
    let _ = handle;
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_and_security_stops_are_distinct_non_zero_exit_codes() {
        assert_eq!(exit_status(&identity::RenewOutcome::Shutdown), 0);
        assert_eq!(
            exit_status(&identity::RenewOutcome::GenerationMismatch {
                expected: 3,
                got: 7
            }),
            3
        );
        assert_eq!(exit_status(&identity::RenewOutcome::CloneRefused), 3);
        assert_eq!(exit_status(&identity::RenewOutcome::RepairNeeded), 4);
    }

    #[test]
    fn terminal_identity_result_does_not_collapse_a_repair_needed_refusal_into_the_generic_error() {
        let error = identity::IdentityError::Rpc(tonic::Status::permission_denied("locked"));
        let result = terminal_identity_result(error, "agent enrollment");
        assert!(
            result.is_ok(),
            "a CP refusal must exit distinctly (4), not the generic anyhow path"
        );
    }

    #[test]
    fn terminal_identity_result_does_not_collapse_a_generation_mismatch_into_the_generic_error() {
        let error = identity::IdentityError::GenerationMismatch {
            expected: 3,
            got: 7,
        };
        let result = terminal_identity_result(error, "agent enrollment");
        assert!(
            result.is_ok(),
            "a possible-clone mismatch must exit distinctly (3), not the generic anyhow path"
        );
    }

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("sessionlayer-agent").chain(args.iter().copied()))
    }

    const RUN: &[&str] = &["run", "--node-name", "n1", "--bootstrap-ca-file", "/ca.pem"];

    fn run_args(extra: &[&str]) -> RunArgs {
        match parse(&[RUN, extra].concat()).expect("parses").command {
            Some(Command::Run(args)) => args,
            other => panic!("expected run, got {other:?}"),
        }
    }

    #[test]
    fn a_gateway_endpoint_without_a_server_name_is_a_usage_error() {
        let err = parse(&[RUN, &["--gateway-endpoint", "wss://gw-a.example.com:9444"]].concat())
            .expect_err("there is no default Gateway name to fall back on");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        assert!(err.to_string().contains("--gateway-server-name"), "{err}");
    }

    #[test]
    fn each_gateway_endpoint_takes_its_own_server_name() {
        let gateway = run_args(&[
            "--gateway-endpoint",
            "wss://gw-a.example.com:9444",
            "--gateway-endpoint",
            "wss://gw-b.example.com:9444",
            "--gateway-server-name",
            "gw-a",
            "--gateway-server-name",
            "gw-b",
        ])
        .gateway_config()
        .unwrap()
        .expect("endpoints were given");
        let names: Vec<_> = gateway
            .endpoints
            .iter()
            .map(|e| e.server_name.as_str())
            .collect();
        assert_eq!(names, ["gw-a", "gw-b"]);
    }

    #[test]
    fn one_server_name_applies_to_every_gateway_endpoint() {
        let gateway = run_args(&[
            "--gateway-endpoint",
            "wss://10.0.0.1:9444",
            "--gateway-endpoint",
            "wss://10.0.0.2:9444",
            "--gateway-server-name",
            "gw-pool",
        ])
        .gateway_config()
        .unwrap()
        .expect("endpoints were given");
        assert!(gateway.endpoints.iter().all(|e| e.server_name == "gw-pool"));
    }

    #[test]
    fn identity_only_needs_no_gateway_server_name() {
        assert!(run_args(&[]).gateway_config().unwrap().is_none());
    }

    #[test]
    fn building_endpoints_never_invents_a_server_name() {
        let err = build_endpoints(&["wss://gw-a.example.com:9444".to_string()], &[], &[])
            .expect_err("no name given");
        assert!(err.to_string().contains("--gateway-server-name"), "{err}");
    }

    #[test]
    fn the_shipped_env_example_parses_and_verifies_the_binary() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/systemd/agent.env.example"
        ))
        .unwrap();
        // As systemd reads an EnvironmentFile: comments dropped, a trailing
        // backslash continues the line, and the unit's unbraced
        // $SESSIONLAYER_AGENT_ARGS splits the value at whitespace.
        let joined = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
            .replace("\\\n", " ");
        let value = joined
            .lines()
            .find_map(|l| l.strip_prefix("SESSIONLAYER_AGENT_ARGS="))
            .expect("the example sets SESSIONLAYER_AGENT_ARGS");
        let args: Vec<&str> = std::iter::once("run")
            .chain(value.split_whitespace())
            .collect();
        let run = match parse(&args).expect("the example parses").command {
            Some(Command::Run(args)) => args,
            other => panic!("expected run, got {other:?}"),
        };

        assert!(run.verify_self, "the example must verify the binary");
        assert!(run.self_blob_bundle.is_some());
        assert!(run.self_provenance.is_some());
        assert!(run.self_trusted_root.is_some());
        assert!(
            run.join_token.is_none(),
            "no credential on the command line"
        );
        assert!(run.join_token_file.is_some());
        let gateway = run
            .gateway_config()
            .unwrap()
            .expect("the example has Gateways");
        assert!(gateway.endpoints.len() >= 2);
    }

    const VERIFY: &[&str] = &[
        "verify",
        "--binary",
        "agent",
        "--blob-bundle",
        "agent.cosign.sigstore.json",
        "--provenance",
        "agent.provenance.sigstore.json",
        "--trusted-root",
        "trusted_root.json",
    ];

    fn verify_args(extra: &[&str]) -> VerifyArgs {
        match parse(&[VERIFY, extra].concat()).expect("parses").command {
            Some(Command::Verify(args)) => args,
            other => panic!("expected verify, got {other:?}"),
        }
    }

    #[test]
    fn the_pinned_identity_requires_certificate_transparency() {
        assert!(verify_args(&[]).policy().require_certificate_transparency);
    }

    #[test]
    fn an_expect_override_keeps_certificate_transparency() {
        for flag in [
            "--expect-source-repo",
            "--expect-workflow-ref-prefix",
            "--expect-oidc-issuer",
        ] {
            let policy = verify_args(&[flag, "https://example.com/x"]).policy();
            assert!(
                policy.require_certificate_transparency,
                "{flag} on its own must not relax certificate transparency"
            );
        }
    }

    #[test]
    fn no_require_ct_relaxes_certificate_transparency_for_an_expect_identity() {
        let policy = verify_args(&[
            "--expect-oidc-issuer",
            "https://sigstore.internal",
            "--no-require-ct",
        ])
        .policy();
        assert!(!policy.require_certificate_transparency);
        assert_eq!(policy.oidc_issuer, "https://sigstore.internal");
    }

    #[test]
    fn no_require_ct_without_an_expect_identity_is_a_usage_error() {
        let err = parse(&[VERIFY, &["--no-require-ct"]].concat())
            .expect_err("the pinned identity always requires certificate transparency");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn the_verified_line_marks_a_relaxed_ct_check_and_only_that() {
        let release = supply_chain::VerifiedRelease {
            digest_hex: "ab".repeat(32),
            san: "https://github.com/SessionLayer/Agent/.github/workflows/release.yml@refs/tags/v1.0.0"
                .to_string(),
            source_repo: "https://github.com/SessionLayer/Agent".to_string(),
            version: Some("1.0.0".to_string()),
        };
        let strict = VerificationPolicy::sessionlayer_agent();
        let line = verified_line(&release, &strict);
        assert_eq!(
            line,
            format!(
                "VERIFIED sha256:{} identity={}",
                release.digest_hex, release.san
            )
        );

        let mut relaxed = strict.clone();
        relaxed.require_certificate_transparency = false;
        let line = verified_line(&release, &relaxed);
        assert!(line.ends_with(" ct=not-required"), "{line}");
    }

    #[test]
    fn terminal_identity_result_keeps_a_transient_refusal_on_the_generic_error_path() {
        let error = identity::IdentityError::Rpc(tonic::Status::unavailable("cp down"));
        let result = terminal_identity_result(error, "agent enrollment");
        assert!(
            result.is_err(),
            "a transient blip must stay the generic (retryable) exit-1 path"
        );
    }
}
