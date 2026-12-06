#![cfg(target_os = "linux")]

//! The exit status of the real binary on the Control Plane's refusals, against a
//! mock Control Plane serving the generated `Handshake` and `AgentIdentity`
//! services over mTLS. The shipped alert rules key on these statuses.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use sessionlayer_agent::identity::{self, IdentityStore};
use sessionlayer_agent::negotiation::VersionRange;
use sessionlayer_agent::proto::ProtocolVersion;
use support::{MockCp, Rpc};

const AGENT_BIN: &str = env!("CARGO_BIN_EXE_sessionlayer-agent");
const CT: Duration = Duration::from_secs(5);
const RT: Duration = Duration::from_secs(10);

struct Node {
    dir: tempfile::TempDir,
    name: &'static str,
}

impl Node {
    fn new(cp: &MockCp, name: &'static str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.pem"), cp.ca_pem()).unwrap();
        std::fs::write(dir.path().join("join-token"), cp.mint_token()).unwrap();
        std::fs::create_dir(dir.path().join("data")).unwrap();
        Self { dir, name }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn log_path(&self) -> PathBuf {
        self.dir.path().join("agent.log")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.log_path()).unwrap_or_default()
    }

    fn spawn(&self, cp: &MockCp, extra: &[&str]) -> Child {
        let out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path())
            .unwrap();
        let path = |p: &Path| p.to_str().unwrap().to_string();
        Command::new(AGENT_BIN)
            .args([
                "run",
                "--node-name",
                self.name,
                "--join-method",
                "token",
                "--join-token-file",
                &path(&self.dir.path().join("join-token")),
                "--cp-endpoint",
                cp.endpoint(),
                "--cp-server-name",
                "controlplane",
                "--bootstrap-ca-file",
                &path(&self.dir.path().join("ca.pem")),
                "--data-dir",
                &path(&self.data()),
            ])
            .args(extra)
            .env_remove("RUST_LOG")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .expect("spawn the agent binary")
    }

    /// Another holder of this node's credential renews it: the data directory is
    /// copied, and the copy advances the generation at the Control Plane.
    async fn renew_from_a_copy(&self, cp: &MockCp) {
        let copy = tempfile::tempdir().unwrap();
        std::fs::copy(
            self.data().join("identity.json"),
            copy.path().join("identity.json"),
        )
        .unwrap();
        let store = IdentityStore::open(copy.path()).unwrap();
        let cred = store.load().unwrap().expect("the copied credential");
        let renewed = identity::renew(&store, &cp.channel_params(CT, RT), &cred)
            .await
            .expect("the first holder to renew wins");
        assert_eq!(renewed.generation, cred.generation + 1);
    }
}

async fn wait(mut child: Child) -> ExitStatus {
    tokio::time::timeout(
        Duration::from_secs(60),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .expect("the agent to exit")
    .unwrap()
    .unwrap()
}

async fn wait_until(what: &str, node: &Node, child: &mut Child, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !done() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "the Agent exited ({status:?}) waiting for {what}; log:\n{}",
                node.log()
            );
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}; log:\n{}",
            node.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clone_refusal_in_the_renew_loop_exits_3() {
    let cp = MockCp::start().await;
    let node = Node::new(&cp, "node-clone-loop");

    let mut child = node.spawn(&cp, &[]);
    wait_until("the identity to go active", &node, &mut child, || {
        node.log().contains("mTLS identity active")
    })
    .await;

    node.renew_from_a_copy(&cp).await;

    // The certificate lives an hour, so the signal is what renews it here.
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGHUP) };
    assert_eq!(rc, 0);

    let status = wait(child).await;
    assert_eq!(
        status.code(),
        Some(3),
        "a generation mismatch refused by the Control Plane is the clone status; log:\n{}",
        node.log()
    );
    assert!(cp.is_node_locked(node.name));
    assert!(
        node.log().contains("generation mismatch"),
        "log:\n{}",
        node.log()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clone_refusal_at_startup_exits_3() {
    let cp = MockCp::start().await;
    // Short enough that the next start renews at once.
    cp.set_cert_ttl(Duration::from_secs(120));
    let node = Node::new(&cp, "node-clone-start");

    let status = wait(node.spawn(&cp, &["--once"])).await;
    assert_eq!(status.code(), Some(0), "enrollment; log:\n{}", node.log());

    node.renew_from_a_copy(&cp).await;

    let status = wait(node.spawn(&cp, &[])).await;
    assert_eq!(
        status.code(),
        Some(3),
        "a generation mismatch refused by the Control Plane is the clone status; log:\n{}",
        node.log()
    );
    assert!(cp.is_node_locked(node.name));
}

/// The other terminal refusal keeps its own status: a clone is told apart by
/// the trailer, not by FAILED_PRECONDITION or by being refused at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_identity_still_exits_4() {
    let cp = MockCp::start().await;
    cp.set_cert_ttl(Duration::from_secs(120));
    let node = Node::new(&cp, "node-locked");

    let status = wait(node.spawn(&cp, &["--once"])).await;
    assert_eq!(status.code(), Some(0), "enrollment; log:\n{}", node.log());

    cp.lock_node(node.name);

    let status = wait(node.spawn(&cp, &[])).await;
    assert_eq!(status.code(), Some(4), "log:\n{}", node.log());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_common_version_at_enrollment_exits_1_and_names_both_ranges() {
    let cp = MockCp::start().await;
    let v1_2 = ProtocolVersion { major: 1, minor: 2 };
    cp.set_protocol_range(VersionRange::new(v1_2, v1_2));
    let node = Node::new(&cp, "node-old");

    let status = wait(node.spawn(&cp, &[])).await;

    assert_eq!(status.code(), Some(1), "log:\n{}", node.log());
    let log = node.log();
    assert!(
        log.contains("this Agent supports [1.1, 1.1]")
            && log.contains("the Control Plane supports [1.2, 1.2]"),
        "the message names both ranges; log:\n{log}"
    );
    assert_eq!(cp.calls(), [Rpc::Negotiate], "EnrollAgent was never called");
    assert!(cp.active_agent(node.name).is_none());
    assert!(!node.data().join("identity.json").exists());
}
