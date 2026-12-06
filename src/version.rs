use serde::Serialize;

use crate::negotiation::VersionRange;
use crate::proto::{ComponentInfo, ProtocolVersion};

pub const COMPONENT_NAME: &str = "SessionLayer Agent";

pub const SEMVER: &str = env!("CARGO_PKG_VERSION");

pub const PROTOCOL_MAJOR: u32 = 1;
pub const PROTOCOL_MINOR: u32 = 1;

pub const PROTOCOL_MIN: ProtocolVersion = ProtocolVersion {
    major: PROTOCOL_MAJOR,
    minor: PROTOCOL_MINOR,
};

pub const PROTOCOL_MAX: ProtocolVersion = ProtocolVersion {
    major: PROTOCOL_MAJOR,
    minor: PROTOCOL_MINOR,
};

/// The gRPC range this Agent advertises to the Control Plane.
pub const PROTOCOL_RANGE: VersionRange = VersionRange::new(PROTOCOL_MIN, PROTOCOL_MAX);

pub const WIRE_PROTOCOL_MAJOR: u32 = 1;
pub const WIRE_PROTOCOL_MINOR: u32 = 0;

pub const WIRE_PROTOCOL_MIN: ProtocolVersion = ProtocolVersion {
    major: WIRE_PROTOCOL_MAJOR,
    minor: WIRE_PROTOCOL_MINOR,
};

pub const WIRE_PROTOCOL_MAX: ProtocolVersion = ProtocolVersion {
    major: WIRE_PROTOCOL_MAJOR,
    minor: WIRE_PROTOCOL_MINOR,
};

/// The wire range this Agent advertises to a Gateway. Independent of the gRPC
/// range above.
pub const WIRE_PROTOCOL_RANGE: VersionRange =
    VersionRange::new(WIRE_PROTOCOL_MIN, WIRE_PROTOCOL_MAX);

pub fn wire_component_info() -> ComponentInfo {
    ComponentInfo {
        name: COMPONENT_NAME.to_string(),
        semver: SEMVER.to_string(),
        protocol_min: Some(WIRE_PROTOCOL_MIN),
        protocol_max: Some(WIRE_PROTOCOL_MAX),
    }
}

pub fn display_version(v: &ProtocolVersion) -> String {
    format!("{}.{}", v.major, v.minor)
}

pub fn component_info() -> ComponentInfo {
    ComponentInfo {
        name: COMPONENT_NAME.to_string(),
        semver: SEMVER.to_string(),
        protocol_min: Some(PROTOCOL_MIN),
        protocol_max: Some(PROTOCOL_MAX),
    }
}

/// The descriptor `--version-json` prints. Its shape is the Control Plane's
/// `GET /v1/version` body (`VersionInfo` in the OpenAPI contract), so one parser
/// reads the version of every component. `controlPlaneGatewayGrpc` is the range
/// of the `sessionlayer.controlplane.v1` gRPC contract this binary speaks to the
/// Control Plane; `agentGatewayWire` is the Agent<->Gateway wire range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionInfo {
    pub component: &'static str,
    pub version: &'static str,
    pub protocols: ProtocolRanges,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolRanges {
    pub control_plane_gateway_grpc: ProtocolRange,
    pub agent_gateway_wire: ProtocolRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtocolRange {
    pub min: String,
    pub max: String,
}

impl ProtocolRange {
    fn of(min: &ProtocolVersion, max: &ProtocolVersion) -> Self {
        Self {
            min: display_version(min),
            max: display_version(max),
        }
    }
}

pub fn version_info() -> VersionInfo {
    VersionInfo {
        component: COMPONENT_NAME,
        version: SEMVER,
        protocols: ProtocolRanges {
            control_plane_gateway_grpc: ProtocolRange::of(&PROTOCOL_MIN, &PROTOCOL_MAX),
            agent_gateway_wire: ProtocolRange::of(&WIRE_PROTOCOL_MIN, &WIRE_PROTOCOL_MAX),
        },
    }
}
