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

//! 라우팅 모듈
//!
//! Legacy routing helpers. Cluster discovery and failover are outside
//! the scope of Base direct connection testing. Use [`crate::Driver`]
//! for a single Base endpoint.

mod driver;
mod policy;
mod table;

pub use driver::{is_routing_uri, parse_routing_uri, RoutingDriver, RoutingDriverMetrics};
pub use policy::{RoutingPolicy, ServerSelector};
pub use table::{RoutingTable, ServerRole};
