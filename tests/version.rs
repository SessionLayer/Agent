use sessionlayer_agent::proto::{ComponentInfo, ProtocolVersion};
use sessionlayer_agent::version;

#[test]
fn component_info_advertises_agent_identity() {
    let info: ComponentInfo = version::component_info();

    assert_eq!(info.name, "SessionLayer Agent");
    assert_eq!(info.semver, env!("CARGO_PKG_VERSION"));

    assert!(info.protocol_min.is_some(), "protocol_min must be set");
    assert!(info.protocol_max.is_some(), "protocol_max must be set");
}

#[test]
fn supported_protocol_range_is_exactly_1_1() {
    let min: ProtocolVersion = version::PROTOCOL_MIN;
    let max: ProtocolVersion = version::PROTOCOL_MAX;

    assert_eq!(min, ProtocolVersion { major: 1, minor: 1 });
    assert_eq!(max, ProtocolVersion { major: 1, minor: 1 });
    assert_eq!(min, max);

    let info = version::component_info();
    assert_eq!(info.protocol_min, Some(min));
    assert_eq!(info.protocol_max, Some(max));
}

#[test]
fn wire_protocol_range_is_exactly_1_0() {
    assert_eq!(
        version::WIRE_PROTOCOL_MIN,
        ProtocolVersion { major: 1, minor: 0 }
    );
    assert_eq!(
        version::WIRE_PROTOCOL_MAX,
        ProtocolVersion { major: 1, minor: 0 }
    );
    assert_eq!(version::WIRE_PROTOCOL_MIN, version::WIRE_PROTOCOL_MAX);

    let info = version::wire_component_info();
    assert_eq!(info.name, "SessionLayer Agent");
    assert_eq!(info.protocol_min, Some(version::WIRE_PROTOCOL_MIN));
    assert_eq!(info.protocol_max, Some(version::WIRE_PROTOCOL_MAX));
}

#[test]
fn display_version_formats_major_minor() {
    assert_eq!(
        version::display_version(&ProtocolVersion { major: 1, minor: 0 }),
        "1.0"
    );
    assert_eq!(
        version::display_version(&ProtocolVersion { major: 2, minor: 7 }),
        "2.7"
    );
}

#[test]
fn version_info_has_the_v1_version_shape() {
    let json = serde_json::to_value(version::version_info()).expect("serialise VersionInfo");

    assert_eq!(
        json,
        serde_json::json!({
            "component": "SessionLayer Agent",
            "version": env!("CARGO_PKG_VERSION"),
            "protocols": {
                "controlPlaneGatewayGrpc": { "min": "1.1", "max": "1.1" },
                "agentGatewayWire": { "min": "1.0", "max": "1.0" }
            }
        })
    );
}

#[test]
fn version_json_flag_prints_the_descriptor() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sessionlayer-agent"))
        .arg("--version-json")
        .output()
        .expect("spawn sessionlayer-agent");
    assert!(out.status.success(), "exit {:?}", out.status);

    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON on stdout");
    assert_eq!(
        printed,
        serde_json::to_value(version::version_info()).unwrap()
    );
}

#[test]
fn long_version_string_matches_numeric_constants() {
    let expected_range = format!(
        "{} - {}",
        version::display_version(&version::WIRE_PROTOCOL_MIN),
        version::display_version(&version::WIRE_PROTOCOL_MAX)
    );
    assert!(
        sessionlayer_agent::LONG_VERSION.contains(&expected_range),
        "LONG_VERSION ({:?}) must contain the numeric range {:?}",
        sessionlayer_agent::LONG_VERSION,
        expected_range
    );
    assert!(sessionlayer_agent::LONG_VERSION.contains(env!("CARGO_PKG_VERSION")));
}
