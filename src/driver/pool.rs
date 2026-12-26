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

//! M9.2: Connection Pool
//!
//! 연결 풀링

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::bolt::{client::BoltClientState, tls, to_bolt_auth, BoltClient, CLIENT_USER_AGENT};
use super::driver::{AuthToken, DriverConfig, ServerAddress, ServerInfo};
use super::error::{DriverError, DriverResult};

// ============================================================================
// PoolConfig - 풀 설정
// ============================================================================

/// 연결 풀 설정
///
/// 연결 풀의 동작을 제어하는 설정입니다.
///
/// # 필드
///
/// | 필드 | 기본값 | 설명 |
/// |------|--------|------|
/// | `max_size` | 100 | 최대 연결 수 |
/// | `min_idle` | 1 | 최소 유휴 연결 수 |
/// | `warmup_on_init` | false | 초기화 시 워밍업 여부 |
/// | `warmup_size` | 0 | 워밍업 연결 수 (0이면 min_idle 사용) |
/// | `max_lifetime` | 1시간 | 연결 최대 수명 |
/// | `idle_timeout` | 5분 | 유휴 타임아웃 |
/// | `connection_timeout` | 30초 | 연결 타임아웃 |
/// | `validation_timeout` | 5초 | 검증 타임아웃 |
///
/// # 예시
///
/// ```rust,ignore
/// use zeta4g::driver::PoolConfig;
/// use std::time::Duration;
///
/// let config = PoolConfig {
///     max_size: 50,
///     min_idle: 5,
///     warmup_on_init: true,
///     warmup_size: 10, // 시작 시 10개 연결 미리 생성
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// 최대 연결 수
    pub max_size: usize,
    /// 최소 유휴 연결 수
    pub min_idle: usize,
    /// 초기화 시 워밍업 수행 여부
    pub warmup_on_init: bool,
    /// 워밍업 시 생성할 연결 수 (0이면 min_idle 사용)
    pub warmup_size: usize,
    /// 연결 최대 수명
    pub max_lifetime: Duration,
    /// 유휴 타임아웃
    pub idle_timeout: Duration,
    /// 연결 타임아웃
    pub connection_timeout: Duration,
    /// 검증 타임아웃
    pub validation_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_size: 100,
            min_idle: 1,
            warmup_on_init: false,
            warmup_size: 0,
            max_lifetime: Duration::from_secs(3600),
            idle_timeout: Duration::from_secs(300),
            connection_timeout: Duration::from_secs(30),
            validation_timeout: Duration::from_secs(5),
        }
    }
}

impl PoolConfig {
    /// 빌더 패턴으로 풀 설정 생성
    pub fn builder() -> PoolConfigBuilder {
        PoolConfigBuilder::default()
    }
}

/// 풀 설정 빌더
#[derive(Debug, Clone)]
pub struct PoolConfigBuilder {
    config: PoolConfig,
}

impl Default for PoolConfigBuilder {
    fn default() -> Self {
        Self {
            config: PoolConfig::default(),
        }
    }
}

impl PoolConfigBuilder {
    /// 최대 연결 수 설정
    pub fn max_size(mut self, size: usize) -> Self {
        self.config.max_size = size;
        self
    }

    /// 최소 유휴 연결 수 설정
    pub fn min_idle(mut self, size: usize) -> Self {
        self.config.min_idle = size;
        self
    }

    /// 워밍업 활성화 (min_idle 개수만큼)
    pub fn with_warmup(mut self) -> Self {
        self.config.warmup_on_init = true;
        self
    }

    /// 워밍업 활성화 (지정 개수)
    pub fn with_warmup_size(mut self, size: usize) -> Self {
        self.config.warmup_on_init = true;
        self.config.warmup_size = size;
        self
    }

    /// 연결 최대 수명 설정
    pub fn max_lifetime(mut self, duration: Duration) -> Self {
        self.config.max_lifetime = duration;
        self
    }

    /// 유휴 타임아웃 설정
    pub fn idle_timeout(mut self, duration: Duration) -> Self {
        self.config.idle_timeout = duration;
        self
    }

    /// 연결 타임아웃 설정
    pub fn connection_timeout(mut self, duration: Duration) -> Self {
        self.config.connection_timeout = duration;
        self
    }

    /// 검증 타임아웃 설정
    pub fn validation_timeout(mut self, duration: Duration) -> Self {
        self.config.validation_timeout = duration;
        self
    }

    /// 설정 빌드
    pub fn build(self) -> PoolConfig {
        self.config
    }
}

// ============================================================================
// ConnectionState - 연결 상태
// ============================================================================

/// 연결 상태
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// 연결됨
    Connected,
    /// 유휴 상태
    Idle,
    /// 사용 중
    InUse,
    /// 닫힘
    Closed,
    /// 오류
    Failed,
}

// ============================================================================
// PooledConnection - 풀링된 연결
// ============================================================================

/// 풀링된 연결
pub struct PooledConnection {
    /// 연결 ID
    id: u64,
    /// 서버 주소
    address: ServerAddress,
    /// 생성 시간
    created_at: Instant,
    /// 마지막 사용 시간
    last_used: Instant,
    /// 상태
    state: ConnectionState,
    /// 연결 풀 참조
    pool: Option<Arc<PoolState>>,
    permit: Option<OwnedSemaphorePermit>,
    /// Bolt 클라이언트 (실제 연결)
    pub(crate) bolt_client: Option<BoltClient>,
}

impl PooledConnection {
    /// 새 연결 생성
    pub(crate) fn new(id: u64, address: ServerAddress) -> Self {
        let now = Instant::now();
        Self {
            id,
            address,
            created_at: now,
            last_used: now,
            state: ConnectionState::Connected,
            pool: None,
            permit: None,
            bolt_client: None,
        }
    }

    /// Bolt 클라이언트와 함께 연결 생성
    pub(crate) fn with_bolt_client(id: u64, address: ServerAddress, client: BoltClient) -> Self {
        let mut connection = Self::new(id, address);
        connection.bolt_client = Some(client);
        connection
    }

    /// Bolt 클라이언트 참조 (가변)
    pub fn bolt_client_mut(&mut self) -> Option<&mut BoltClient> {
        self.bolt_client.as_mut()
    }

    /// Bolt 클라이언트 참조
    pub fn bolt_client(&self) -> Option<&BoltClient> {
        self.bolt_client.as_ref()
    }

    /// 연결 ID
    pub fn id(&self) -> u64 {
        self.id
    }

    /// 서버 주소
    pub fn address(&self) -> &ServerAddress {
        &self.address
    }

    /// 생성 시간
    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    /// 마지막 사용 시간
    pub fn last_used(&self) -> Instant {
        self.last_used
    }

    /// 연결 상태
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    /// 유효성 확인
    pub fn is_valid(&self, config: &PoolConfig) -> bool {
        if self.state == ConnectionState::Closed || self.state == ConnectionState::Failed {
            return false;
        }

        // 최대 수명 체크
        if self.created_at.elapsed() > config.max_lifetime {
            return false;
        }

        // 유휴 타임아웃 체크
        if self.state == ConnectionState::Idle && self.last_used.elapsed() > config.idle_timeout {
            return false;
        }

        true
    }

    /// 사용으로 표시
    pub fn mark_in_use(&mut self) {
        self.state = ConnectionState::InUse;
        self.last_used = Instant::now();
    }

    /// 유휴로 표시
    pub fn mark_idle(&mut self) {
        self.state = ConnectionState::Idle;
        self.last_used = Instant::now();
    }

    /// 닫힘으로 표시
    pub fn mark_closed(&mut self) {
        self.state = ConnectionState::Closed;
    }

    /// 실패로 표시
    pub fn mark_failed(&mut self) {
        self.state = ConnectionState::Failed;
    }

    /// 연결 닫기
    pub async fn close(&mut self) -> DriverResult<()> {
        self.mark_closed();
        // BoltClient 닫기
        if let Some(ref mut client) = self.bolt_client {
            let _ = client.close().await;
        }
        self.bolt_client = None;
        Ok(())
    }

    /// Acquired connections already know their pool. Never move an
    /// authenticated connection into a pool with different credentials.
    pub fn set_pool(&mut self, pool: Arc<ConnectionPool>) {
        if self.pool.is_none() {
            self.pool = Some(pool.state.clone());
        }
    }

    /// Return a clean connection, releasing its slot only after enqueueing.
    pub fn return_to_pool(mut self) {
        let Some(pool) = self.pool.take() else { return };
        let _permit = self.permit.take();
        let mut idle = pool.idle.lock();
        pool.in_use.fetch_sub(1, Ordering::Relaxed);
        if !pool.slots.is_closed()
            && self.state == ConnectionState::InUse
            && self
                .bolt_client()
                .is_some_and(|client| client.state() == BoltClientState::Ready)
        {
            self.mark_idle();
            idle.push_back(self);
        } else {
            pool.closed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl std::fmt::Debug for PooledConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledConnection")
            .field("id", &self.id)
            .field("address", &self.address)
            .field("state", &self.state)
            .field("age", &self.created_at.elapsed())
            .finish()
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        // Cancellation, errors and unfinished transactions discard the socket.
        if let Some(pool) = self.pool.take() {
            pool.in_use.fetch_sub(1, Ordering::Relaxed);
            pool.closed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// ============================================================================
// PoolMetrics - 풀 메트릭
// ============================================================================

/// 풀 메트릭
#[derive(Debug, Clone, Default)]
pub struct PoolMetrics {
    /// 현재 크기
    pub size: usize,
    /// 유휴 연결 수
    pub idle: usize,
    /// 사용 중인 연결 수
    pub in_use: usize,
    /// 총 획득 횟수
    pub total_acquisitions: u64,
    /// 총 생성 횟수
    pub total_created: u64,
    /// 총 닫힌 연결 수
    pub total_closed: u64,
    /// 총 타임아웃 횟수
    pub total_timeouts: u64,
}

// ============================================================================
// ConnectionPool - 연결 풀
// ============================================================================

// Only checked-out connections retain this state. Idle entries cannot
// form a cycle with their queue.
struct PoolState {
    idle: Mutex<VecDeque<PooledConnection>>,
    slots: Arc<Semaphore>,
    in_use: AtomicUsize,
    closed: AtomicU64,
}

/// 연결 풀
pub struct ConnectionPool {
    address: ServerAddress,
    config: PoolConfig,
    auth: AuthToken,
    tls: Option<TlsConnector>,
    user_agent: String,
    acquisition_timeout: Duration,
    server_info: Mutex<ServerInfo>,
    state: Arc<PoolState>,
    total_created: AtomicU64,
    total_acquisitions: AtomicU64,
    total_timeouts: AtomicU64,
}

impl ConnectionPool {
    /// Create a plaintext pool without authentication.
    pub fn new(address: ServerAddress, config: PoolConfig) -> Self {
        Self::with_auth(address, config, AuthToken::None)
    }

    /// Create a plaintext pool. For TLS use [`crate::Driver::with_config`].
    pub fn with_auth(address: ServerAddress, config: PoolConfig, auth: AuthToken) -> Self {
        Self {
            state: Arc::new(PoolState {
                idle: Mutex::new(VecDeque::new()),
                slots: Arc::new(Semaphore::new(config.max_size)),
                in_use: AtomicUsize::new(0),
                closed: AtomicU64::new(0),
            }),
            server_info: Mutex::new(ServerInfo {
                address: address.clone(),
                agent: String::new(),
                protocol_version: String::new(),
            }),
            acquisition_timeout: config.connection_timeout,
            address,
            config,
            auth,
            tls: None,
            user_agent: CLIENT_USER_AGENT.into(),
            total_created: AtomicU64::new(0),
            total_acquisitions: AtomicU64::new(0),
            total_timeouts: AtomicU64::new(0),
        }
    }

    pub(crate) fn for_driver(
        address: ServerAddress,
        config: PoolConfig,
        driver: &DriverConfig,
    ) -> DriverResult<Self> {
        if !(1..=Semaphore::MAX_PERMITS).contains(&config.max_size) {
            return Err(DriverError::configuration("Invalid connection pool size"));
        }
        let mut pool = Self::with_auth(address, config, driver.auth.clone());
        pool.tls = tls::connector(driver.encrypted, &driver.trust_strategy)?;
        pool.user_agent.clone_from(&driver.user_agent);
        pool.acquisition_timeout = driver.connection_acquisition_timeout;
        Ok(pool)
    }

    pub(crate) fn server_info(&self) -> ServerInfo {
        self.server_info.lock().clone()
    }

    /// Wait for a slot, then reuse an idle connection or open a new one.
    pub async fn acquire(&self) -> DriverResult<PooledConnection> {
        let permit = timeout(
            self.acquisition_timeout,
            self.state.slots.clone().acquire_owned(),
        )
        .await
        .map_err(|_| self.timed_out("Connection acquisition timeout"))?
        .map_err(|_| DriverError::pool("Pool is closed"))?;
        let (conn, _) = self.checkout(permit).await?;
        self.total_acquisitions.fetch_add(1, Ordering::Relaxed);
        Ok(conn)
    }

    fn timed_out(&self, message: &str) -> DriverError {
        self.total_timeouts.fetch_add(1, Ordering::Relaxed);
        DriverError::timeout(message)
    }

    async fn checkout(
        &self,
        permit: OwnedSemaphorePermit,
    ) -> DriverResult<(PooledConnection, bool)> {
        let (mut conn, created) = match self.get_idle_connection() {
            Some(conn) => (conn, false),
            None => {
                let conn = timeout(self.config.connection_timeout, self.create_connection())
                    .await
                    .map_err(|_| self.timed_out("Connection or login timeout"))??;
                (conn, true)
            }
        };
        if self.state.slots.is_closed() {
            self.state.closed.fetch_add(1, Ordering::Relaxed);
            return Err(DriverError::pool("Pool is closed"));
        }
        conn.mark_in_use();
        conn.pool = Some(self.state.clone());
        conn.permit = Some(permit);
        self.state.in_use.fetch_add(1, Ordering::Relaxed);
        Ok((conn, created))
    }

    fn get_idle_connection(&self) -> Option<PooledConnection> {
        let mut idle = self.state.idle.lock();
        while let Some(conn) = idle.pop_front() {
            if conn.is_valid(&self.config) {
                return Some(conn);
            }
            self.state.closed.fetch_add(1, Ordering::Relaxed);
        }
        None
    }

    async fn create_connection(&self) -> DriverResult<PooledConnection> {
        let tls = self
            .tls
            .as_ref()
            .map(|connector| (connector, self.address.host.as_str()));
        let mut client = BoltClient::connect_transport(&self.address.to_socket_addr(), tls).await?;
        client
            .hello_with_agent(to_bolt_auth(&self.auth), &self.user_agent)
            .await?;
        *self.server_info.lock() = ServerInfo {
            address: self.address.clone(),
            agent: client.server_agent().unwrap_or_default().to_owned(),
            protocol_version: client
                .protocol_version()
                .map(|v| v.to_string())
                .unwrap_or_default(),
        };
        let id = self.total_created.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(PooledConnection::with_bolt_client(
            id,
            self.address.clone(),
            client,
        ))
    }

    /// Return the connection to its originating pool.
    pub fn return_connection(&self, conn: PooledConnection) {
        conn.return_to_pool();
    }

    /// Stop accepting borrowers and close idle sockets.
    pub async fn close(&self) -> DriverResult<()> {
        self.state.slots.close();
        let idle = std::mem::take(&mut *self.state.idle.lock());
        self.state
            .closed
            .fetch_add(idle.len() as u64, Ordering::Relaxed);
        for mut conn in idle {
            conn.close().await?;
        }
        Ok(())
    }

    /// Verify a logged-in connection using RESET.
    pub async fn verify_connectivity(&self) -> DriverResult<()> {
        let mut conn = self.acquire().await?;
        let client = conn
            .bolt_client_mut()
            .ok_or_else(|| DriverError::connection("Missing Bolt client"))?;
        timeout(self.config.validation_timeout, client.reset())
            .await
            .map_err(|_| self.timed_out("Connection verification timeout"))??;
        conn.return_to_pool();
        Ok(())
    }

    /// 연결 풀 워밍업
    ///
    /// 지정된 수의 연결을 미리 생성하여 유휴 상태로 유지합니다.
    /// 첫 번째 요청의 지연 시간을 줄이는 데 유용합니다.
    ///
    /// # 인자
    ///
    /// - `count`: 생성할 연결 수 (0이면 config의 설정 사용)
    ///
    /// # 반환
    ///
    /// - `Ok(usize)`: 성공적으로 생성된 연결 수
    /// - `Err`: 워밍업 중 오류 발생 (부분 성공 가능)
    ///
    /// # 예시
    ///
    /// ```rust,ignore
    /// let pool = ConnectionPool::with_auth(address, config, auth);
    ///
    /// // 5개 연결 미리 생성
    /// let warmed = pool.warmup(5).await?;
    /// println!("Warmed up {} connections", warmed);
    ///
    /// // config 설정 사용 (warmup_size 또는 min_idle)
    /// let warmed = pool.warmup(0).await?;
    /// ```
    pub async fn warmup(&self, count: usize) -> DriverResult<usize> {
        if self.state.slots.is_closed() {
            return Err(DriverError::pool("Pool is closed"));
        }

        // 워밍업 개수 결정
        let target = if count > 0 {
            count
        } else if self.config.warmup_size > 0 {
            self.config.warmup_size
        } else {
            self.config.min_idle
        };

        // max_size 초과 방지
        let target = target.min(self.config.max_size);

        // 이미 충분한 연결이 있으면 스킵
        let current_idle = self.idle_count();
        if current_idle >= target {
            return Ok(0);
        }

        // Hold each slot until the batch is complete, so warmup cannot
        // exceed max_size or repeatedly acquire one idle socket.
        let mut batch = Vec::new();
        let mut created = 0;
        for _ in 0..target {
            let Ok(permit) = self.state.slots.clone().try_acquire_owned() else {
                break;
            };
            match self.checkout(permit).await {
                Ok((conn, is_new)) => {
                    created += usize::from(is_new);
                    batch.push(conn);
                }
                Err(error) => {
                    for conn in batch {
                        conn.return_to_pool();
                    }
                    return if created == 0 {
                        Err(error)
                    } else {
                        Ok(created)
                    };
                }
            }
        }
        for conn in batch {
            conn.return_to_pool();
        }
        Ok(created)
    }

    /// 설정에 따른 자동 워밍업
    ///
    /// `warmup_on_init`이 true인 경우에만 워밍업을 수행합니다.
    ///
    /// # 반환
    ///
    /// - `Ok(Some(n))`: n개 연결 워밍업 완료
    /// - `Ok(None)`: 워밍업 비활성화됨
    /// - `Err`: 워밍업 실패
    pub async fn warmup_if_enabled(&self) -> DriverResult<Option<usize>> {
        if !self.config.warmup_on_init {
            return Ok(None);
        }

        let count = self.warmup(0).await?;
        Ok(Some(count))
    }

    /// 메트릭 조회
    pub fn metrics(&self) -> PoolMetrics {
        let idle = self.state.idle.lock().len();
        let in_use = self.in_use_count();

        PoolMetrics {
            size: idle + in_use,
            idle,
            in_use,
            total_acquisitions: self.total_acquisitions.load(Ordering::Relaxed),
            total_created: self.total_created.load(Ordering::Relaxed),
            total_closed: self.state.closed.load(Ordering::Relaxed),
            total_timeouts: self.total_timeouts.load(Ordering::Relaxed),
        }
    }

    /// 풀 크기
    pub fn size(&self) -> usize {
        self.idle_count() + self.in_use_count()
    }

    /// 유휴 연결 수
    pub fn idle_count(&self) -> usize {
        self.state.idle.lock().len()
    }

    /// 사용 중인 연결 수
    pub fn in_use_count(&self) -> usize {
        self.state.in_use.load(Ordering::Relaxed)
    }
}

impl std::fmt::Debug for ConnectionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionPool")
            .field("address", &self.address)
            .field("size", &self.size())
            .field("idle", &self.idle_count())
            .field("in_use", &self.in_use_count())
            .finish()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::base_tests::pool as live_pool;

    fn create_test_pool() -> ConnectionPool {
        ConnectionPool::new(
            ServerAddress::new("localhost", 7687),
            PoolConfig {
                max_size: 10,
                min_idle: 1,
                ..Default::default()
            },
        )
    }

    #[test]
    fn test_pool_config_default() {
        let config = PoolConfig::default();
        assert_eq!(config.max_size, 100);
        assert_eq!(config.min_idle, 1);
    }

    #[test]
    fn test_pooled_connection() {
        let conn = PooledConnection::new(1, ServerAddress::default());
        assert_eq!(conn.id(), 1);
        assert_eq!(conn.state(), ConnectionState::Connected);
    }

    #[test]
    fn test_pooled_connection_state_transitions() {
        let mut conn = PooledConnection::new(1, ServerAddress::default());

        conn.mark_in_use();
        assert_eq!(conn.state(), ConnectionState::InUse);

        conn.mark_idle();
        assert_eq!(conn.state(), ConnectionState::Idle);

        conn.mark_closed();
        assert_eq!(conn.state(), ConnectionState::Closed);
    }

    #[test]
    fn test_pooled_connection_validity() {
        let mut conn = PooledConnection::new(1, ServerAddress::default());
        let config = PoolConfig::default();

        assert!(conn.is_valid(&config));

        conn.mark_closed();
        assert!(!conn.is_valid(&config));
    }

    #[test]
    fn test_pool_creation() {
        let pool = create_test_pool();
        assert_eq!(pool.size(), 0);
        assert_eq!(pool.idle_count(), 0);
        assert_eq!(pool.in_use_count(), 0);
    }

    #[tokio::test]
    #[ignore] // 실제 Bolt 서버 연결 필요
    async fn test_pool_acquire() {
        let pool = live_pool(PoolConfig::default());

        let conn = pool.acquire().await.unwrap();
        assert_eq!(pool.size(), 1);
        assert_eq!(pool.in_use_count(), 1);

        conn.return_to_pool();
    }

    #[tokio::test]
    #[ignore] // 실제 Bolt 서버 연결 필요
    async fn test_pool_acquire_multiple() {
        let pool = Arc::new(live_pool(PoolConfig::default()));

        let mut conns = Vec::new();
        for _ in 0..5 {
            let conn = pool.acquire().await.unwrap();
            conns.push(conn);
        }

        assert_eq!(pool.size(), 5);
        assert_eq!(pool.in_use_count(), 5);

        for mut conn in conns {
            conn.set_pool(pool.clone());
            conn.return_to_pool();
        }

        assert_eq!(pool.in_use_count(), 0);
        assert_eq!(pool.idle_count(), 5);
    }

    #[tokio::test]
    #[ignore] // 실제 Bolt 서버 연결 필요
    async fn test_pool_reuse_connection() {
        let pool = Arc::new(live_pool(PoolConfig::default()));

        // 첫 번째 연결
        let mut conn1 = pool.acquire().await.unwrap();
        let id1 = conn1.id();
        conn1.set_pool(pool.clone());
        conn1.return_to_pool();

        // 두 번째 연결 (재사용)
        let conn2 = pool.acquire().await.unwrap();
        let id2 = conn2.id();

        assert_eq!(id1, id2); // 같은 연결 재사용
        assert_eq!(pool.size(), 1);
    }

    #[tokio::test]
    #[ignore] // 실제 Bolt 서버 연결 필요
    async fn test_pool_metrics() {
        let pool = Arc::new(live_pool(PoolConfig::default()));

        let mut conn = pool.acquire().await.unwrap();
        conn.set_pool(pool.clone());

        let metrics = pool.metrics();
        assert_eq!(metrics.size, 1);
        assert_eq!(metrics.in_use, 1);
        assert_eq!(metrics.total_created, 1);
        assert_eq!(metrics.total_acquisitions, 1);

        conn.return_to_pool();

        let metrics = pool.metrics();
        assert_eq!(metrics.in_use, 0);
        assert_eq!(metrics.idle, 1);
    }

    #[tokio::test]
    #[ignore] // 실제 Bolt 서버 연결 필요
    async fn test_pool_close() {
        let pool = live_pool(PoolConfig::default());

        // 연결 생성
        let conn = pool.acquire().await.unwrap();
        pool.return_connection(conn);

        assert_eq!(pool.idle_count(), 1);

        // 풀 닫기
        pool.close().await.unwrap();

        assert_eq!(pool.idle_count(), 0);
        assert!(pool.acquire().await.is_err());
    }

    #[test]
    fn test_connection_state() {
        assert_eq!(ConnectionState::Connected, ConnectionState::Connected);
        assert_ne!(ConnectionState::Connected, ConnectionState::Closed);
    }

    #[test]
    fn test_pool_config_builder() {
        let config = PoolConfig::builder()
            .max_size(50)
            .min_idle(5)
            .with_warmup()
            .connection_timeout(Duration::from_secs(10))
            .build();

        assert_eq!(config.max_size, 50);
        assert_eq!(config.min_idle, 5);
        assert!(config.warmup_on_init);
        assert_eq!(config.warmup_size, 0); // with_warmup uses min_idle
        assert_eq!(config.connection_timeout, Duration::from_secs(10));
    }

    #[test]
    fn test_pool_config_builder_with_warmup_size() {
        let config = PoolConfig::builder()
            .max_size(100)
            .with_warmup_size(10)
            .build();

        assert!(config.warmup_on_init);
        assert_eq!(config.warmup_size, 10);
    }

    #[test]
    fn test_pool_config_warmup_defaults() {
        let config = PoolConfig::default();

        assert!(!config.warmup_on_init);
        assert_eq!(config.warmup_size, 0);
    }

    #[tokio::test]
    #[ignore] // 실제 Bolt 서버 연결 필요
    async fn test_pool_warmup() {
        let config = PoolConfig::builder()
            .max_size(10)
            .min_idle(3)
            .with_warmup()
            .build();

        let pool = live_pool(config);

        // 워밍업 전
        assert_eq!(pool.idle_count(), 0);

        // 워밍업 수행
        let warmed = pool.warmup(0).await.unwrap();
        assert_eq!(warmed, 3); // min_idle 사용

        // 워밍업 후
        assert_eq!(pool.idle_count(), 3);
        assert_eq!(pool.size(), 3);
    }

    #[tokio::test]
    #[ignore] // 실제 Bolt 서버 연결 필요
    async fn test_pool_warmup_custom_count() {
        let pool = live_pool(PoolConfig::default());

        // 5개 연결 워밍업
        let warmed = pool.warmup(5).await.unwrap();
        assert_eq!(warmed, 5);
        assert_eq!(pool.idle_count(), 5);
    }

    #[tokio::test]
    #[ignore] // 실제 Bolt 서버 연결 필요
    async fn test_pool_warmup_if_enabled() {
        // 워밍업 비활성화
        let config_disabled = PoolConfig::default();
        let pool_disabled = live_pool(config_disabled);

        let result = pool_disabled.warmup_if_enabled().await.unwrap();
        assert!(result.is_none());

        // 워밍업 활성화
        let config_enabled = PoolConfig::builder().with_warmup_size(2).build();
        let pool_enabled = live_pool(config_enabled);

        let result = pool_enabled.warmup_if_enabled().await.unwrap();
        assert_eq!(result, Some(2));
    }

    #[tokio::test]
    async fn test_pool_warmup_closed_pool() {
        let pool = create_test_pool();

        // 풀 닫기
        pool.close().await.unwrap();

        // 닫힌 풀에서 워밍업 시도
        let result = pool.warmup(5).await;
        assert!(result.is_err());
    }
}
