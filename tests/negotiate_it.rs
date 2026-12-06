//! `Handshake.Negotiate` gates every EnrollAgent and every RenewAgentIdentity,
//! against a mock Control Plane that serves the real generated services.

mod support;

use sessionlayer_agent::identity::{
    self, IdentityError, IdentityStore, RenewAhead, RenewAheadConfig, RenewalDisposition,
};
use sessionlayer_agent::join::TokenJoin;
use sessionlayer_agent::negotiation::VersionRange;
use sessionlayer_agent::proto::ProtocolVersion;
use sessionlayer_agent::version;
use std::time::Duration;
use support::{MockCp, Rpc, MOCK_CP_RANGE};

const CT: Duration = Duration::from_secs(5);
const RT: Duration = Duration::from_secs(10);

fn v(major: u32, minor: u32) -> ProtocolVersion {
    ProtocolVersion { major, minor }
}

fn only(major: u32, minor: u32) -> VersionRange {
    VersionRange::new(v(major, minor), v(major, minor))
}

async fn enroll(
    cp: &MockCp,
    store: &IdentityStore,
    node: &str,
) -> Result<identity::Credential, IdentityError> {
    identity::enroll(
        store,
        &cp.channel_params(CT, RT),
        &cp.bootstrap_anchors(),
        &TokenJoin::new(cp.mint_token()),
        node,
    )
    .await
}

#[tokio::test]
async fn negotiate_precedes_every_enroll_and_every_renew() {
    let cp = MockCp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = IdentityStore::open(dir.path()).unwrap();

    let c0 = enroll(&cp, &store, "node-n").await.expect("enroll");
    assert_eq!(cp.calls(), [Rpc::Negotiate, Rpc::EnrollAgent]);

    let params = cp.channel_params(CT, RT);
    let c1 = identity::renew(&store, &params, &c0).await.expect("renew");
    identity::renew(&store, &params, &c1)
        .await
        .expect("second renew");
    assert_eq!(
        cp.calls(),
        [
            Rpc::Negotiate,
            Rpc::EnrollAgent,
            Rpc::Negotiate,
            Rpc::RenewAgentIdentity,
            Rpc::Negotiate,
            Rpc::RenewAgentIdentity,
        ]
    );
}

#[tokio::test]
async fn no_common_version_means_enroll_agent_is_never_called() {
    let cp = MockCp::start().await;
    cp.set_protocol_range(only(1, 2));
    let dir = tempfile::tempdir().unwrap();
    let store = IdentityStore::open(dir.path()).unwrap();

    let err = enroll(&cp, &store, "node-n")
        .await
        .expect_err("no common version");

    assert!(
        matches!(
            err,
            IdentityError::NoCommonVersion { agent, control_plane }
                if agent == version::PROTOCOL_RANGE && control_plane == only(1, 2)
        ),
        "{err:?}"
    );
    let message = err.to_string();
    assert!(message.contains("[1.1, 1.1]"), "{message}");
    assert!(message.contains("[1.2, 1.2]"), "{message}");
    assert_eq!(cp.calls(), [Rpc::Negotiate]);
    assert!(store.load().unwrap().is_none(), "nothing was persisted");
    assert_eq!(
        identity::classify_renew_error(&err),
        RenewalDisposition::Transient,
        "not a terminal identity outcome: the process exits 1"
    );
}

#[tokio::test]
async fn a_selected_version_outside_the_agents_range_is_refused_before_enroll() {
    for forced in [v(1, 0), v(1, 2), v(2, 1), v(0, 0)] {
        let cp = MockCp::start().await;
        cp.force_selected(forced);
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();

        let err = enroll(&cp, &store, "node-n")
            .await
            .expect_err("selected is outside [1.1, 1.1]");

        assert!(
            matches!(
                err,
                IdentityError::SelectedOutsideRange { selected: Some(s), agent, control_plane }
                    if s == forced && agent == version::PROTOCOL_RANGE && control_plane == MOCK_CP_RANGE
            ),
            "{forced:?}: {err:?}"
        );
        assert_eq!(cp.calls(), [Rpc::Negotiate], "{forced:?}");
    }
}

#[tokio::test]
async fn a_failed_negotiate_means_enroll_agent_is_never_called() {
    for code in [
        tonic::Code::Unavailable,
        tonic::Code::Unimplemented,
        tonic::Code::FailedPrecondition,
        tonic::Code::PermissionDenied,
    ] {
        let cp = MockCp::start().await;
        cp.fail_negotiate(code);
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();

        let err = enroll(&cp, &store, "node-n")
            .await
            .expect_err("Negotiate failed");

        assert!(
            matches!(&err, IdentityError::Negotiate(status) if status.code() == code),
            "{code:?}: {err:?}"
        );
        assert_eq!(cp.calls(), [Rpc::Negotiate], "{code:?}");
        assert_eq!(
            identity::classify_renew_error(&err),
            RenewalDisposition::Transient,
            "{code:?}: no state-changing call was made"
        );
    }
}

#[tokio::test]
async fn no_common_version_means_renew_agent_identity_is_never_called() {
    let cp = MockCp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = IdentityStore::open(dir.path()).unwrap();
    let c0 = enroll(&cp, &store, "node-n").await.expect("enroll");

    cp.set_protocol_range(only(1, 2));
    let err = identity::renew(&store, &cp.channel_params(CT, RT), &c0)
        .await
        .expect_err("no common version");

    assert!(
        matches!(err, IdentityError::NoCommonVersion { .. }),
        "{err:?}"
    );
    assert_eq!(cp.calls_of(Rpc::RenewAgentIdentity), 0);
    assert_eq!(cp.recorded_generation(&c0.agent_id), Some(0));
    assert_eq!(store.load().unwrap().unwrap().generation, 0);
    assert_eq!(
        identity::classify_renew_error(&err),
        RenewalDisposition::Transient
    );
}

/// EnrollAgent and RenewAgentIdentity check the range again. A Control Plane
/// that answers Negotiate but refuses the call itself is reported the same way.
#[tokio::test]
async fn no_common_version_from_the_identity_rpcs_themselves_is_recognised() {
    let cp = MockCp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = IdentityStore::open(dir.path()).unwrap();
    let c0 = enroll(&cp, &store, "node-n").await.expect("enroll");

    cp.set_protocol_range(only(1, 2));
    cp.force_selected(v(1, 1));

    let err = identity::renew(&store, &cp.channel_params(CT, RT), &c0)
        .await
        .expect_err("RenewAgentIdentity refuses the range");
    assert!(
        matches!(
            err,
            IdentityError::NoCommonVersion { control_plane, .. } if control_plane == only(1, 2)
        ),
        "{err:?}"
    );
    assert_eq!(cp.calls_of(Rpc::RenewAgentIdentity), 1);
    assert_eq!(cp.recorded_generation(&c0.agent_id), Some(0));

    let dir2 = tempfile::tempdir().unwrap();
    let store2 = IdentityStore::open(dir2.path()).unwrap();
    let err = enroll(&cp, &store2, "node-m")
        .await
        .expect_err("EnrollAgent refuses the range");
    assert!(
        matches!(err, IdentityError::NoCommonVersion { .. }),
        "{err:?}"
    );
    assert_eq!(cp.calls_of(Rpc::EnrollAgent), 2);
    assert!(cp.active_agent("node-m").is_none());
}

/// In the renew loop a missing common version is retried, not terminal: the
/// current certificate is still valid and nothing was changed. Once the Control
/// Plane speaks a common version again, the same loop renews.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_renew_loop_retries_through_no_common_version() {
    let cp = MockCp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = IdentityStore::open(dir.path()).unwrap();
    let c0 = enroll(&cp, &store, "node-n").await.expect("enroll");
    let agent_id = c0.agent_id.clone();

    cp.set_protocol_range(only(1, 2));

    let renew = RenewAhead::new(
        store,
        RenewAheadConfig {
            renew_ahead_fraction: 0.0,
            renew_jitter_fraction: 0.0,
            retry_backoff: Duration::from_millis(50),
            channel: cp.channel_params(CT, RT),
        },
        c0,
    );
    let handle = renew.handle();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(renew.run(Box::pin(async move {
        let _ = stop_rx.await;
    })));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while cp.calls_of(Rpc::Negotiate) < 4 {
        assert!(!task.is_finished(), "the loop stopped instead of retrying");
        assert!(tokio::time::Instant::now() < deadline, "no retries seen");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(cp.calls_of(Rpc::RenewAgentIdentity), 0);
    assert_eq!(handle.current().generation, 0);

    cp.set_protocol_range(MOCK_CP_RANGE);
    while handle.current().generation != 1 {
        assert!(!task.is_finished(), "the loop stopped instead of renewing");
        assert!(tokio::time::Instant::now() < deadline, "never renewed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(cp.recorded_generation(&agent_id), Some(1));

    let _ = stop_tx.send(());
    assert_eq!(task.await.unwrap(), identity::RenewOutcome::Shutdown);
}

/// The clone refusal over a real channel: the trailer survives the transport
/// and classifies as a mismatch, where a bare FAILED_PRECONDITION does not.
#[tokio::test]
async fn a_generation_mismatch_refusal_classifies_as_a_mismatch() {
    let cp = MockCp::start().await;
    let params = cp.channel_params(CT, RT);
    let dir = tempfile::tempdir().unwrap();
    let store = IdentityStore::open(dir.path()).unwrap();
    let c0 = enroll(&cp, &store, "node-n").await.expect("enroll");

    identity::renew(&store, &params, &c0).await.expect("renew");
    let err = identity::renew(&store, &params, &c0)
        .await
        .expect_err("generation 0 is stale");

    assert!(matches!(err, IdentityError::Rpc(_)), "{err:?}");
    assert_eq!(
        identity::classify_renew_error(&err),
        RenewalDisposition::Mismatch
    );
    assert!(cp.is_node_locked("node-n"));
}
