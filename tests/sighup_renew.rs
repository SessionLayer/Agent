#![cfg(target_os = "linux")]

//! SIGHUP renews the identity now. Driven through the real binary against the
//! mock Control Plane, because the behaviour is the process's signal handling.

mod support;

use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use support::MockCp;

const AGENT_BIN: &str = env!("CARGO_BIN_EXE_sessionlayer-agent");
const NODE: &str = "node-hup";

fn signal(child: &Child, sig: libc::c_int) {
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, sig) };
    assert_eq!(rc, 0, "kill({}, {sig})", child.id());
}

fn log_of(path: &std::path::Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Polls `done` until it holds, failing with the Agent's log if the process
/// exits or the deadline passes first.
async fn wait_for(
    what: &str,
    child: &mut Child,
    log: &std::path::Path,
    mut done: impl FnMut() -> bool,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !done() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "the Agent exited ({status:?}, signal {:?}) waiting for {what}; log:\n{}",
                status.signal(),
                log_of(log)
            );
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}; log:\n{}",
            log_of(log)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sighup_renews_the_identity_ahead_of_its_schedule() {
    let cp = MockCp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, cp.ca_pem()).unwrap();
    let token = dir.path().join("join-token");
    std::fs::write(&token, cp.mint_token()).unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let log = dir.path().join("agent.log");
    let out = std::fs::File::create(&log).unwrap();

    let mut child = Command::new(AGENT_BIN)
        .args([
            "run",
            "--node-name",
            NODE,
            "--join-method",
            "token",
            "--join-token-file",
            token.to_str().unwrap(),
            "--cp-endpoint",
            cp.endpoint(),
            "--cp-server-name",
            "controlplane",
            "--bootstrap-ca-file",
            ca.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
        ])
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdin(Stdio::null())
        .stdout(out.try_clone().unwrap())
        .stderr(out)
        .spawn()
        .expect("spawn the agent binary");

    // The certificate lives an hour, so nothing but the signal renews it here.
    wait_for("the identity to go active", &mut child, &log, || {
        cp.active_agent(NODE).is_some() && log_of(&log).contains("mTLS identity active")
    })
    .await;
    let agent_id = cp.active_agent(NODE).unwrap();
    assert_eq!(cp.recorded_generation(&agent_id), Some(0));

    signal(&child, libc::SIGHUP);
    wait_for("the renewal SIGHUP asked for", &mut child, &log, || {
        cp.recorded_generation(&agent_id) == Some(1)
    })
    .await;
    wait_for("the renewal to be adopted", &mut child, &log, || {
        log_of(&log).contains("renewed mTLS identity")
    })
    .await;

    // A second signal is a second renewal, not a one-shot.
    signal(&child, libc::SIGHUP);
    wait_for("a second renewal", &mut child, &log, || {
        cp.recorded_generation(&agent_id) == Some(2)
    })
    .await;

    signal(&child, libc::SIGTERM);
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "SIGTERM after the renewals is still a clean shutdown; log:\n{}",
        log_of(&log)
    );
    assert!(
        log_of(&log).contains("SIGHUP: renewing the mTLS identity now"),
        "log:\n{}",
        log_of(&log)
    );
}
