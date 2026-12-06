//! Version negotiation, shared by the Control Plane gRPC plane and the
//! Agent<->Gateway wire (contracts/VERSIONING.md §3). Both resolve two
//! `[min, max]` ranges to the highest common version; they differ only in the
//! check the initiator runs on the answer.

use std::fmt;

use crate::proto::{ComponentInfo, ProtocolVersion};

const UNSET: ProtocolVersion = ProtocolVersion { major: 0, minor: 0 };

fn key(v: &ProtocolVersion) -> (u32, u32) {
    (v.major, v.minor)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRange {
    pub min: ProtocolVersion,
    pub max: ProtocolVersion,
}

impl VersionRange {
    pub const fn new(min: ProtocolVersion, max: ProtocolVersion) -> Self {
        Self { min, max }
    }

    /// The range a peer advertised. A missing `ComponentInfo`, or a missing
    /// bound, reads as `0.0`.
    pub fn advertised_by(component: Option<&ComponentInfo>) -> Self {
        let bound = |v: Option<ProtocolVersion>| v.unwrap_or(UNSET);
        match component {
            Some(c) => Self::new(bound(c.protocol_min), bound(c.protocol_max)),
            None => Self::new(UNSET, UNSET),
        }
    }

    /// A range that spans majors, is inverted, or has an unset bound holds no
    /// version at all.
    fn is_usable(&self) -> bool {
        self.min != UNSET
            && self.max != UNSET
            && self.min.major == self.max.major
            && key(&self.min) <= key(&self.max)
    }

    pub fn contains(&self, v: &ProtocolVersion) -> bool {
        self.is_usable() && key(&self.min) <= key(v) && key(v) <= key(&self.max)
    }
}

impl fmt::Display for VersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}.{}, {}.{}]",
            self.min.major, self.min.minor, self.max.major, self.max.minor
        )
    }
}

/// The highest version in both ranges, or `None` when they share none. A pure
/// function of the two ranges, in either order.
pub fn resolve(a: &VersionRange, b: &VersionRange) -> Option<ProtocolVersion> {
    if !a.is_usable() || !b.is_usable() {
        return None;
    }
    let low = if key(&a.min) >= key(&b.min) {
        a.min
    } else {
        b.min
    };
    let high = if key(&a.max) <= key(&b.max) {
        a.max
    } else {
        b.max
    };
    (key(&low) <= key(&high)).then_some(high)
}

/// The gRPC client's check of `ServerHello.selected`: it must be set and inside
/// the client's own range.
pub fn selected_within(own: &VersionRange, selected: Option<&ProtocolVersion>) -> bool {
    selected.is_some_and(|v| own.contains(v))
}

/// The Agent's check of `HELLO_ACK.selected` on the wire: it must be exactly
/// the version `resolve` picks from the two advertised ranges.
pub fn selected_is_resolved(
    own: &VersionRange,
    peer: &VersionRange,
    selected: Option<&ProtocolVersion>,
) -> bool {
    match (resolve(own, peer), selected) {
        (Some(expected), Some(selected)) => expected == *selected,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(major: u32, minor: u32) -> ProtocolVersion {
        ProtocolVersion { major, minor }
    }

    fn range(min: (u32, u32), max: (u32, u32)) -> VersionRange {
        VersionRange::new(v(min.0, min.1), v(max.0, max.1))
    }

    #[test]
    fn resolve_picks_the_highest_common_version_in_either_order() {
        let a = range((1, 1), (1, 3));
        let b = range((1, 2), (1, 5));
        assert_eq!(resolve(&a, &b), Some(v(1, 3)));
        assert_eq!(resolve(&b, &a), Some(v(1, 3)));
    }

    #[test]
    fn ranges_that_do_not_overlap_share_nothing() {
        assert_eq!(
            resolve(&range((1, 0), (1, 0)), &range((1, 1), (1, 1))),
            None
        );
        assert_eq!(
            resolve(&range((2, 0), (2, 0)), &range((1, 0), (1, 4))),
            None
        );
    }

    #[test]
    fn a_malformed_range_shares_nothing_even_with_itself() {
        for bad in [
            range((1, 0), (2, 0)),
            range((1, 2), (1, 1)),
            range((0, 0), (0, 0)),
            range((0, 0), (1, 1)),
            range((1, 1), (0, 0)),
        ] {
            assert_eq!(resolve(&bad, &bad), None, "{bad}");
            assert_eq!(resolve(&bad, &range((1, 1), (1, 1))), None, "{bad}");
            assert!(!bad.contains(&v(1, 1)), "{bad}");
        }
    }

    #[test]
    fn an_absent_component_or_bound_reads_as_unset() {
        assert_eq!(VersionRange::advertised_by(None), range((0, 0), (0, 0)));
        let half = ComponentInfo {
            protocol_max: Some(v(1, 1)),
            ..Default::default()
        };
        assert_eq!(
            VersionRange::advertised_by(Some(&half)),
            range((0, 0), (1, 1))
        );
    }

    #[test]
    fn the_grpc_check_wants_selected_inside_the_own_range() {
        let own = range((1, 1), (1, 2));
        assert!(selected_within(&own, Some(&v(1, 1))));
        assert!(selected_within(&own, Some(&v(1, 2))));
        assert!(!selected_within(&own, Some(&v(1, 0))));
        assert!(!selected_within(&own, Some(&v(1, 3))));
        assert!(!selected_within(&own, Some(&v(2, 1))));
        assert!(!selected_within(&own, Some(&v(0, 0))));
        assert!(!selected_within(&own, None));
    }

    #[test]
    fn the_wire_check_wants_exactly_the_resolved_version() {
        let own = range((1, 0), (1, 1));
        let peer = range((1, 0), (1, 1));
        assert!(selected_is_resolved(&own, &peer, Some(&v(1, 1))));
        assert!(!selected_is_resolved(&own, &peer, Some(&v(1, 0))));
        assert!(!selected_is_resolved(&own, &peer, None));
        assert!(!selected_is_resolved(
            &own,
            &range((0, 0), (0, 0)),
            Some(&v(1, 1))
        ));
    }

    #[test]
    fn a_range_displays_both_bounds() {
        assert_eq!(range((1, 1), (1, 2)).to_string(), "[1.1, 1.2]");
    }
}
