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

//! # Driver Module
//!
//! Core driver implementation for Zeta4G graph database.
//!
//! This module provides the primary API for connecting to and interacting with
//! Zeta4G databases using the Bolt protocol.
//!
//! ## Core Types
//!
//! - [`Driver`] - Main entry point for database connections
//! - [`Session`] - Logical container for database operations
//! - [`Transaction`] - Explicit transaction control
//! - [`Record`] - Single row in a query result
//! - [`Value`] - Type-safe representation of database values
//!
//! ## Direct queries and transactions
//!
//! See the [crate example](crate) for configuration and connection setup.
//! A session buffers the result of each query. End an explicit transaction
//! with [`Transaction::commit`] or [`Transaction::rollback`].
//!
//! ```rust,no_run
//! use zeta4g_driver::{params, DriverResult, Session};
//!
//! async fn query(session: &Session) -> DriverResult<i64> {
//!     let mut tx = session.begin_transaction(None).await?;
//!     let row = tx.run("RETURN $n AS n", Some(params! { "n" => 42 })).await?.single()?;
//!     let n = row.get_int("n")?;
//!     tx.rollback().await?;
//!     Ok(n)
//! }
//! ```
//!
//! [`bolt`] provides the protocol client. [`reactive`] and [`routing`]
//! are separate utilities outside the direct Base compatibility scope.

#[cfg(test)]
mod base_tests;
pub mod bolt;
#[expect(
    clippy::module_inception,
    reason = "private implementation behind the public driver module"
)]
mod driver;
mod error;
mod pool;
pub mod reactive;
mod record;
pub mod routing;
mod session;
mod transaction;
mod types;

// Re-exports
pub use driver::{
    AuthToken, Driver, DriverConfig, DriverConfigBuilder, DriverMetrics, ServerAddress, ServerInfo,
    TrustStrategy,
};
pub use error::{BoltError, DriverError, DriverResult};
pub use pool::{
    ConnectionPool, ConnectionState, PoolConfig, PoolConfigBuilder, PoolMetrics, PooledConnection,
};
pub use record::{Record, RecordStream};
pub use session::{
    AccessMode, Bookmark, Counters, InputPosition, Notification, Query, QueryResult, QueryType,
    ResultSummary, Session, SessionConfig, SessionConfigBuilder,
};
pub use transaction::{Transaction, TransactionConfig, TransactionState};
pub use types::{Duration, Node, Path, Point, Relationship, Value};

/// 파라미터 맵 생성 매크로
#[macro_export]
macro_rules! params {
    () => {
        std::collections::HashMap::new()
    };
    ($($key:expr => $value:expr),+ $(,)?) => {{
        let mut map = std::collections::HashMap::new();
        $(
            map.insert($key.into(), $crate::driver::Value::from($value));
        )+
        map
    }};
}
