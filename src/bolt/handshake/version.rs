// Copyright 2026 Zeta4Lab
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bolt protocol version definitions.

use std::fmt;

/// An exact Bolt version, represented by its big-endian wire word.
/// Exact selections are `[0, 0, minor, major]`. Only offers can contain ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum BoltVersion {
    /// Bolt 4.0
    V4_0 = 0x0004,
    /// Bolt 4.1
    V4_1 = 0x0104,
    /// Bolt 4.2
    V4_2 = 0x0204,
    /// Bolt 4.3 introduced version ranges.
    V4_3 = 0x0304,
    /// Bolt 4.4
    V4_4 = 0x0404,
    /// Bolt 5.0 introduced element IDs. Authentication is still in HELLO.
    V5_0 = 0x0005,
    /// Bolt 5.1 separates HELLO and LOGON.
    V5_1 = 0x0105,
    /// Bolt 5.2
    V5_2 = 0x0205,
    /// Bolt 5.3 requires bolt_agent in HELLO.
    V5_3 = 0x0305,
    /// Bolt 5.4
    V5_4 = 0x0405,
}

impl BoltVersion {
    /// All supported versions in order of preference (newest first).
    pub const ALL: [Self; 10] = [
        Self::V5_4,
        Self::V5_3,
        Self::V5_2,
        Self::V5_1,
        Self::V5_0,
        Self::V4_4,
        Self::V4_3,
        Self::V4_2,
        Self::V4_1,
        Self::V4_0,
    ];

    /// Parse an exact selection from its wire word.
    pub fn from_u32(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_u32() == value)
    }

    /// Return the exact wire word.
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    /// Get the major version number.
    pub fn major(self) -> u16 {
        self.to_bytes()[3].into()
    }

    /// Get the minor version number.
    pub fn minor(self) -> u16 {
        self.to_bytes()[2].into()
    }

    /// Encode an exact selection.
    pub fn to_bytes(self) -> [u8; 4] {
        self.as_u32().to_be_bytes()
    }

    /// Parse an exact selection, rejecting ranges and nonzero reserved bits.
    pub fn from_bytes(bytes: [u8; 4]) -> Option<Self> {
        Self::from_u32(u32::from_be_bytes(bytes))
    }

    pub(crate) fn offered_by(self, [reserved, range, minor, major]: [u8; 4]) -> bool {
        reserved == 0
            && range <= minor
            && self.major() == u16::from(major)
            && (minor - range..=minor).contains(&self.to_bytes()[2])
    }

    /// Check whether the protocol defines ROUTE.
    pub fn supports_route(self) -> bool {
        self >= Self::V4_3
    }

    /// Check whether the protocol uses element IDs.
    pub fn uses_element_ids(self) -> bool {
        self >= Self::V5_0
    }

    /// Check whether authentication is separate from HELLO.
    pub fn supports_logon(self) -> bool {
        self >= Self::V5_1
    }
}

impl fmt::Display for BoltVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major(), self.minor())
    }
}

impl PartialOrd for BoltVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BoltVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major(), self.minor()).cmp(&(other.major(), other.minor()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_values() {
        assert_eq!(BoltVersion::V4_0 as u32, 0x0004);
        assert_eq!(BoltVersion::V4_1 as u32, 0x0104);
        assert_eq!(BoltVersion::V4_2 as u32, 0x0204);
        assert_eq!(BoltVersion::V4_3 as u32, 0x0304);
        assert_eq!(BoltVersion::V4_4 as u32, 0x0404);
        assert_eq!(BoltVersion::V5_0 as u32, 0x0005);
    }

    #[test]
    fn test_version_from_u32() {
        assert_eq!(BoltVersion::from_u32(0x0004), Some(BoltVersion::V4_0));
        assert_eq!(BoltVersion::from_u32(0x0005), Some(BoltVersion::V5_0));
        assert_eq!(BoltVersion::from_u32(0x0003_0000), None);
        assert_eq!(BoltVersion::from_u32(0x0000_0000), None);
    }

    #[test]
    fn test_version_major_minor() {
        assert_eq!(BoltVersion::V4_3.major(), 4);
        assert_eq!(BoltVersion::V4_3.minor(), 3);
        assert_eq!(BoltVersion::V5_0.major(), 5);
        assert_eq!(BoltVersion::V5_0.minor(), 0);
    }

    #[test]
    fn test_version_bytes() {
        let v43 = BoltVersion::V4_3;
        let bytes = v43.to_bytes();
        assert_eq!(bytes, [0, 0, 3, 4]);
        assert_eq!(BoltVersion::from_bytes(bytes), Some(BoltVersion::V4_3));
    }

    #[test]
    fn test_version_ordering() {
        assert!(BoltVersion::V5_0 > BoltVersion::V4_4);
        assert!(BoltVersion::V4_4 > BoltVersion::V4_3);
        assert!(BoltVersion::V4_3 > BoltVersion::V4_2);
        assert!(BoltVersion::V4_2 > BoltVersion::V4_1);
        assert!(BoltVersion::V4_1 > BoltVersion::V4_0);
    }

    #[test]
    fn test_version_display() {
        assert_eq!(BoltVersion::V4_0.to_string(), "4.0");
        assert_eq!(BoltVersion::V4_3.to_string(), "4.3");
        assert_eq!(BoltVersion::V5_0.to_string(), "5.0");
    }

    #[test]
    fn test_supports_route() {
        assert!(!BoltVersion::V4_0.supports_route());
        assert!(!BoltVersion::V4_1.supports_route());
        assert!(!BoltVersion::V4_2.supports_route());
        assert!(BoltVersion::V4_3.supports_route());
        assert!(BoltVersion::V4_4.supports_route());
        assert!(BoltVersion::V5_0.supports_route());
    }

    #[test]
    fn test_uses_element_ids() {
        assert!(!BoltVersion::V4_4.uses_element_ids());
        assert!(BoltVersion::V5_0.uses_element_ids());
    }

    #[test]
    fn test_supports_logon() {
        assert!(!BoltVersion::V4_4.supports_logon());
        assert!(!BoltVersion::V5_0.supports_logon());
        assert!(BoltVersion::V5_1.supports_logon());
    }

    #[test]
    fn test_all_versions() {
        assert!(BoltVersion::ALL.windows(2).all(|pair| pair[0] > pair[1]));
        for v in BoltVersion::ALL {
            assert_eq!(BoltVersion::from_bytes(v.to_bytes()), Some(v));
        }
    }
}
