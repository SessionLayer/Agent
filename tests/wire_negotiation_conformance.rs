//! Runs the vendored wire negotiation vectors
//! (contracts/wire/conformance/negotiation-vectors.json) through the Agent's own
//! wire-version constants, its negotiation code and its `HELLO_ACK` check.

use prost::Message as _;
use serde_json::Value;
use sessionlayer_agent::gateway::client::check_hello_ack;
use sessionlayer_agent::gateway::wire::{self, FRAME_HEADER_LEN};
use sessionlayer_agent::gateway::GatewayError;
use sessionlayer_agent::negotiation::{self, VersionRange};
use sessionlayer_agent::proto::wire::{AgentHello, GatewayHelloAck};
use sessionlayer_agent::proto::{ComponentInfo, ProtocolVersion};
use sessionlayer_agent::version;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/conformance/negotiation-vectors.json"
));

const UNSET: ProtocolVersion = ProtocolVersion { major: 0, minor: 0 };

fn vectors() -> Value {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors parse");
    assert_eq!(doc["schema"], "sessionlayer.conformance.negotiation/v1");
    assert_eq!(doc["protocol"], "agent-gateway-wire");
    doc
}

fn rows<'a>(doc: &'a Value, section: &str) -> &'a [Value] {
    let rows = doc[section]
        .as_array()
        .unwrap_or_else(|| panic!("section {section} is missing"));
    assert!(!rows.is_empty(), "section {section} is empty");
    rows
}

fn parse_version(v: &Value) -> ProtocolVersion {
    let text = v.as_str().expect("a version is a string");
    let (major, minor) = text.split_once('.').expect("MAJOR.MINOR");
    ProtocolVersion {
        major: major.parse().expect("major"),
        minor: minor.parse().expect("minor"),
    }
}

fn parse_range(v: &Value) -> VersionRange {
    VersionRange::new(parse_version(&v["min"]), parse_version(&v["max"]))
}

/// A `HELLO_ACK` as a Gateway advertising `gateway` would send it. The vectors
/// write an absent `component` or `selected` as `0.0`; both spellings are built.
fn hello_acks(gateway: &VersionRange, selected: ProtocolVersion) -> Vec<GatewayHelloAck> {
    let component = ComponentInfo {
        name: "SessionLayer Gateway".to_string(),
        semver: "1.0.0".to_string(),
        protocol_min: Some(gateway.min),
        protocol_max: Some(gateway.max),
    };
    let ack =
        |component: Option<ComponentInfo>, selected: Option<ProtocolVersion>| GatewayHelloAck {
            component,
            selected,
            heartbeat_interval_secs: 15,
            max_frame_bytes: wire::PREFERRED_MAX_FRAME_BYTES,
        };

    let mut acks = vec![ack(Some(component.clone()), Some(selected))];
    if selected == UNSET {
        acks.push(ack(Some(component.clone()), None));
    }
    if gateway.min == UNSET && gateway.max == UNSET {
        acks.push(ack(None, Some(selected)));
    }
    acks
}

#[test]
fn advertised_wire_range_is_the_one_the_contract_pins_for_the_agent() {
    let doc = vectors();
    let mine: Vec<_> = rows(&doc, "advertised")
        .iter()
        .filter(|row| row["endpoint"] == "agent")
        .collect();
    assert_eq!(mine.len(), 1, "exactly one advertised row for the agent");
    let expect = parse_range(&mine[0]["expect"]);
    let name = &mine[0]["name"];

    assert_eq!(version::WIRE_PROTOCOL_RANGE, expect, "{name}");

    // The range as it goes out on the wire, in the HELLO frame itself.
    let frame = wire::out::hello(
        version::WIRE_PROTOCOL_MAX.major as u8,
        version::wire_component_info(),
    );
    let hello = AgentHello::decode(&frame[FRAME_HEADER_LEN..]).expect("AgentHello");
    assert_eq!(
        VersionRange::advertised_by(hello.component.as_ref()),
        expect,
        "{name}: the range in HELLO"
    );
}

#[test]
fn resolve_rows_hold_in_both_orders() {
    let doc = vectors();
    for row in rows(&doc, "resolve") {
        let name = &row["name"];
        let a = parse_range(&row["a"]);
        let b = parse_range(&row["b"]);
        let expect = match row["expect"].as_str().expect("expect") {
            "reject" => None,
            version => Some(parse_version(&Value::from(version))),
        };
        assert_eq!(negotiation::resolve(&a, &b), expect, "{name}: a, b");
        assert_eq!(negotiation::resolve(&b, &a), expect, "{name}: b, a");

        // The function the Agent checks HELLO_ACK with agrees, with either
        // side as the Agent: it accepts the resolved version and nothing else.
        for (agent, gateway) in [(&a, &b), (&b, &a)] {
            for minor in 0..=3 {
                for major in 0..=2 {
                    let selected = ProtocolVersion { major, minor };
                    let accepted = hello_acks(gateway, selected)
                        .iter()
                        .all(|ack| check_hello_ack(agent, ack).is_ok());
                    assert_eq!(
                        accepted,
                        expect == Some(selected),
                        "{name}: agent {agent}, gateway {gateway}, selected {major}.{minor}"
                    );
                }
            }
        }
    }
}

#[test]
fn agent_check_rows_accept_or_refuse_the_hello_ack() {
    let doc = vectors();
    for row in rows(&doc, "agent_checks") {
        let name = &row["name"];
        let agent = parse_range(&row["agent"]);
        let gateway = parse_range(&row["gateway"]);
        let selected = parse_version(&row["selected"]);
        let expect = match row["expect"].as_str().expect("expect") {
            "accept" => true,
            "refuse" => false,
            other => panic!("{name}: unknown expectation {other}"),
        };

        for ack in hello_acks(&gateway, selected) {
            match check_hello_ack(&agent, &ack) {
                Ok(negotiated) => {
                    assert!(expect, "{name}: accepted {ack:?}");
                    assert_eq!(u32::from(negotiated.version), selected.major, "{name}");
                }
                Err(err) => {
                    assert!(!expect, "{name}: refused {ack:?}: {err}");
                    assert!(
                        matches!(err, GatewayError::HelloAck(_)) && err.is_protocol_error(),
                        "{name}: a refusal is a protocol error, got {err:?}"
                    );
                }
            }
        }
    }
}
