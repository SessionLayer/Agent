//! The CLI surface as an operator meets it: the real binary, its exit status and
//! what it prints.

use std::path::{Path, PathBuf};
use std::process::Command;

const AGENT_BIN: &str = env!("CARGO_BIN_EXE_sessionlayer-agent");

const GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/supply_chain/testdata/golden"
);

const PINNED_REPO: &str = "https://github.com/SessionLayer/Agent";

fn agent(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(AGENT_BIN)
        .args(args)
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .output()
        .expect("spawn the agent binary");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code(), combined)
}

fn golden(name: &str) -> String {
    format!("{GOLDEN}/{name}")
}

/// The golden trusted root with its CT logs removed: what a private Sigstore
/// without a CT log hands an operator.
fn trusted_root_without_ct_logs(dir: &Path) -> PathBuf {
    let mut root: serde_json::Value =
        serde_json::from_slice(&std::fs::read(golden("trusted_root.json")).unwrap()).unwrap();
    root["ctlogs"] = serde_json::json!([]);
    let path = dir.join("trusted_root.no-ct.json");
    std::fs::write(&path, serde_json::to_vec(&root).unwrap()).unwrap();
    path
}

fn verify(trusted_root: &str, extra: &[&str]) -> (Option<i32>, String) {
    let binary = golden("agent-binary");
    let blob = golden("agent.cosign.sigstore.json");
    let prov = golden("agent.provenance.sigstore.json");
    let mut args = vec![
        "verify",
        "--binary",
        &binary,
        "--blob-bundle",
        &blob,
        "--provenance",
        &prov,
        "--trusted-root",
        trusted_root,
    ];
    args.extend_from_slice(extra);
    agent(&args)
}

fn verified_line(log: &str) -> &str {
    log.lines()
        .find(|l| l.starts_with("VERIFIED "))
        .unwrap_or_else(|| panic!("no VERIFIED line; output:\n{log}"))
}

#[test]
fn verify_accepts_the_pinned_release_and_prints_an_unmarked_line() {
    let (code, log) = verify(&golden("trusted_root.json"), &[]);
    assert_eq!(code, Some(0), "output:\n{log}");
    let line = verified_line(&log);
    assert!(!line.contains("ct="), "{line}");
}

#[test]
fn an_expect_override_does_not_silently_drop_certificate_transparency() {
    let dir = tempfile::tempdir().unwrap();
    let no_ct = trusted_root_without_ct_logs(dir.path());

    let (code, log) = verify(
        no_ct.to_str().unwrap(),
        &["--expect-source-repo", PINNED_REPO],
    );
    assert_eq!(
        code,
        Some(2),
        "an --expect-* value must not turn the CT requirement off; output:\n{log}"
    );
    assert!(log.contains("REFUSED"), "{log}");
    assert!(log.contains("certificate transparency"), "{log}");
}

#[test]
fn no_require_ct_accepts_a_ct_less_root_with_a_warning_and_a_marked_line() {
    let dir = tempfile::tempdir().unwrap();
    let no_ct = trusted_root_without_ct_logs(dir.path());

    let (code, log) = verify(
        no_ct.to_str().unwrap(),
        &["--expect-source-repo", PINNED_REPO, "--no-require-ct"],
    );
    assert_eq!(code, Some(0), "output:\n{log}");
    assert!(
        log.lines()
            .any(|l| l.contains("WARN") && l.contains("--no-require-ct")),
        "the relaxed check must be logged as a warning; output:\n{log}"
    );
    let line = verified_line(&log);
    assert!(line.ends_with(" ct=not-required"), "{line}");
}

#[test]
fn no_require_ct_with_the_pinned_identity_is_refused_as_a_usage_error() {
    let (code, log) = verify(&golden("trusted_root.json"), &["--no-require-ct"]);
    assert_eq!(code, Some(2), "output:\n{log}");
    assert!(log.contains("--expect"), "{log}");
    assert!(!log.contains("VERIFIED"), "{log}");
}

fn run_with_join(dir: &Path, join: &[&str]) -> (Option<i32>, String) {
    let ca = dir.join("ca.pem");
    std::fs::write(
        &ca,
        b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let mut args = vec!["run", "--node-name", "n1", "--join-method", "token"];
    args.extend_from_slice(join);
    args.extend_from_slice(&[
        "--cp-endpoint",
        "https://127.0.0.1:1",
        "--cp-server-name",
        "cp",
        "--bootstrap-ca-file",
        ca.to_str().unwrap(),
        "--data-dir",
        dir.to_str().unwrap(),
        "--once",
    ]);
    agent(&args)
}

#[test]
fn an_inline_join_token_is_deprecated_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let (_, log) = run_with_join(dir.path(), &["--join-token", "unused"]);
    assert!(
        log.lines()
            .any(|l| l.contains("WARN") && l.contains("--join-token is deprecated")),
        "output:\n{log}"
    );
}

#[test]
fn a_join_token_file_draws_no_deprecation_warning() {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("join-token");
    std::fs::write(&token, "unused").unwrap();
    let (_, log) = run_with_join(dir.path(), &["--join-token-file", token.to_str().unwrap()]);
    assert!(
        log.contains("Tier-0 runtime hardening applied"),
        "the run must get far enough to have warned; output:\n{log}"
    );
    assert!(!log.contains("deprecated"), "output:\n{log}");
}

#[test]
fn help_documents_every_exit_code() {
    let (code, out) = agent(&["--help"]);
    assert_eq!(code, Some(0), "{out}");
    for needle in ["Exit codes:", "  0  ", "  1  ", "  2  ", "  3  ", "  4  "] {
        assert!(out.contains(needle), "--help lacks {needle:?}:\n{out}");
    }
    assert!(out.contains("usage error"), "{out}");
}

/// The bare binary logs one event, `SessionLayer Agent ready`, and exits. Its log
/// goes to a pipe here, which is what journald, a container runtime and a log
/// shipper all give it.
fn ready_event(env: &[(&str, &str)]) -> String {
    let out = Command::new(AGENT_BIN)
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .envs(env.iter().copied())
        .output()
        .expect("spawn the agent binary");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    stdout
        .lines()
        .find(|l| l.contains("SessionLayer Agent ready"))
        .unwrap_or_else(|| panic!("no ready event in {stdout:?}"))
        .to_string()
}

#[test]
fn a_log_written_to_a_pipe_carries_no_ansi_escapes() {
    let line = ready_event(&[]);
    assert!(!line.contains('\x1b'), "escape sequences in {line:?}");
    assert!(
        line.contains(" component=") && line.contains(" semver="),
        "field names are not plain in {line:?}"
    );
}

#[test]
fn clicolor_force_turns_colour_on_when_no_terminal_would() {
    let line = ready_event(&[("CLICOLOR_FORCE", "1")]);
    assert!(line.contains("\x1b["), "no colour in {line:?}");
}
