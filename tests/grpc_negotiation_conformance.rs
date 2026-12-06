//! Runs the vendored gRPC negotiation vectors
//! (contracts/conformance/grpc-negotiation-vectors.json) through the Agent's own
//! version constants and negotiation code.

use serde_json::Value;
use sessionlayer_agent::negotiation::{self, VersionRange};
use sessionlayer_agent::proto::ProtocolVersion;
use sessionlayer_agent::version;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/conformance/grpc-negotiation-vectors.json"
));

fn vectors() -> Value {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors parse");
    assert_eq!(doc["schema"], "sessionlayer.conformance.negotiation/v1");
    assert_eq!(doc["protocol"], "controlplane-grpc");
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

/// How the vectors spell a version or range that was never set.
fn set_or_none(v: ProtocolVersion) -> Option<ProtocolVersion> {
    (v != ProtocolVersion { major: 0, minor: 0 }).then_some(v)
}

#[test]
fn advertised_range_is_the_one_the_contract_pins_for_the_agent() {
    let doc = vectors();
    let mine: Vec<_> = rows(&doc, "advertised")
        .iter()
        .filter(|row| row["endpoint"] == "agent")
        .collect();
    assert_eq!(mine.len(), 1, "exactly one advertised row for the agent");
    let expect = parse_range(&mine[0]["expect"]);

    let info = version::component_info();
    assert_eq!(
        VersionRange::advertised_by(Some(&info)),
        expect,
        "{}: the range in ComponentInfo",
        mine[0]["name"]
    );
    assert_eq!(version::PROTOCOL_RANGE, expect);
}

#[test]
fn protocol_min_follows_the_window_rule_for_the_current_version() {
    let doc = vectors();
    let current = version::display_version(&version::PROTOCOL_MAX);
    let mine: Vec<_> = rows(&doc, "window")
        .iter()
        .filter(|row| row["current"] == current.as_str())
        .collect();
    assert_eq!(mine.len(), 1, "exactly one window row for {current}");
    assert_eq!(
        version::PROTOCOL_MIN,
        parse_version(&mine[0]["expect_min"]),
        "{}",
        mine[0]["name"]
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
    }
}

#[test]
fn client_check_rows_accept_or_refuse_server_hello_selected() {
    let doc = vectors();
    for row in rows(&doc, "client_checks") {
        let name = &row["name"];
        let own = parse_range(&row["own"]);
        let selected = set_or_none(parse_version(&row["selected"]));
        let expect = match row["expect"].as_str().expect("expect") {
            "accept" => true,
            "refuse" => false,
            other => panic!("{name}: unknown expectation {other}"),
        };
        assert_eq!(
            negotiation::selected_within(&own, selected.as_ref()),
            expect,
            "{name}"
        );
        // A ServerHello that spells an unset `selected` as an explicit 0.0 is
        // refused the same way.
        assert_eq!(
            negotiation::selected_within(&own, Some(&parse_version(&row["selected"]))),
            expect,
            "{name}: selected as sent"
        );
    }
}
