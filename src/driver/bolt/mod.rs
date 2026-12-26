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

//! Direct Bolt client using this crate's PackStream and message codecs.

pub mod client;
pub mod connection;
pub(crate) mod tls;

pub use client::{BoltClient, RoutingInfo};
pub use connection::BoltConnection;

// Re-export protocol types for convenience
pub use crate::bolt::message::AuthToken as BoltAuthToken;
pub use crate::bolt::{
    handshake::BOLT_MAGIC, BeginMessage, BoltError, BoltRequest, BoltResponse, BoltResult,
    BoltVersion, DiscardMessage, FailureMessage, HelloMessage, PackStreamNode,
    PackStreamRelationship, PackStreamValue, PullMessage, RecordMessage, RouteMessage, RunMessage,
    SuccessMessage,
};

use super::driver::AuthToken;

/// Client user agent string
pub const CLIENT_USER_AGENT: &str = concat!("Zeta4G-Driver/", env!("CARGO_PKG_VERSION"));

/// Supported Bolt versions as (major, minor), highest first.
pub const SUPPORTED_VERSIONS: [(u8, u8); 10] = [
    (5, 4),
    (5, 3),
    (5, 2),
    (5, 1),
    (5, 0),
    (4, 4),
    (4, 3),
    (4, 2),
    (4, 1),
    (4, 0),
];

// Ranges are inclusive. Leave two exact fallback slots for older peers
// which predate range negotiation (Bolt 4.3).
const PROPOSALS: [[u8; 4]; 4] = [[0, 4, 4, 5], [0, 4, 4, 4], [0, 0, 1, 4], [0, 0, 0, 4]];

/// Convert driver AuthToken to Bolt AuthToken
pub fn to_bolt_auth(auth: &AuthToken) -> BoltAuthToken {
    match auth {
        AuthToken::None => BoltAuthToken::none(),
        AuthToken::Basic {
            username,
            password,
            realm,
        } => {
            let mut token = BoltAuthToken::basic(username, password);
            if let Some(r) = realm {
                token.realm = Some(r.clone());
            }
            token
        }
        AuthToken::Bearer { token } => BoltAuthToken {
            scheme: "bearer".to_string(),
            principal: None,
            credentials: Some(token.clone()),
            realm: None,
            parameters: std::collections::HashMap::new(),
        },
        AuthToken::Kerberos { ticket } => BoltAuthToken {
            scheme: "kerberos".to_string(),
            principal: None,
            credentials: Some(ticket.clone()),
            realm: None,
            parameters: std::collections::HashMap::new(),
        },
        AuthToken::Custom {
            principal,
            credentials,
            realm,
            scheme,
            parameters,
        } => {
            let mut params = std::collections::HashMap::new();
            if let Some(p) = parameters {
                for (k, v) in p {
                    params.insert(k.clone(), PackStreamValue::String(v.clone()));
                }
            }
            BoltAuthToken {
                scheme: scheme.clone(),
                principal: Some(principal.clone()),
                credentials: Some(credentials.clone()),
                realm: Some(realm.clone()),
                parameters: params,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_user_agent() {
        assert!(CLIENT_USER_AGENT.starts_with("Zeta4G-Driver"));
    }

    #[test]
    fn test_supported_versions() {
        assert_eq!(
            SUPPORTED_VERSIONS,
            BoltVersion::ALL.map(|v| (v.major() as u8, v.minor() as u8))
        );
        for version in BoltVersion::ALL {
            assert!(PROPOSALS.iter().any(|offer| version.offered_by(*offer)));
        }
    }
}
