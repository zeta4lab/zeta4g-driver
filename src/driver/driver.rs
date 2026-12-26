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

//! M9.1: Driver
//!
//! 드라이버 인스턴스 및 설정

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;

use super::error::{DriverError, DriverResult};
use super::pool::{ConnectionPool, PoolConfig};
use super::session::{Session, SessionConfig};

// ============================================================================
// AuthToken - 인증 토큰
// ============================================================================

/// 인증 토큰
#[derive(Clone, Default)]
pub enum AuthToken {
    /// 인증 없음
    #[default]
    None,
    /// Basic 인증 (사용자명/비밀번호)
    Basic {
        /// Account name.
        username: String,
        /// Account password.
        password: String,
        /// Authentication realm.
        realm: Option<String>,
    },
    /// Bearer 토큰
    Bearer {
        /// Access token for the Bolt audience.
        token: String,
    },
    /// Kerberos 인증
    Kerberos {
        /// Service ticket.
        ticket: String,
    },
    /// 커스텀 인증
    Custom {
        /// Account identifier.
        principal: String,
        /// Authentication secret.
        credentials: String,
        /// Authentication realm.
        realm: String,
        /// Authentication scheme name.
        scheme: String,
        /// Extra fields for the scheme.
        parameters: Option<std::collections::HashMap<String, String>>,
    },
}

impl AuthToken {
    /// Basic 인증 토큰 생성
    pub fn basic(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::Basic {
            username: username.into(),
            password: password.into(),
            realm: None,
        }
    }

    /// Basic 인증 토큰 생성 (realm 포함)
    pub fn basic_with_realm(
        username: impl Into<String>,
        password: impl Into<String>,
        realm: impl Into<String>,
    ) -> Self {
        Self::Basic {
            username: username.into(),
            password: password.into(),
            realm: Some(realm.into()),
        }
    }

    /// Bearer 토큰 생성
    pub fn bearer(token: impl Into<String>) -> Self {
        Self::Bearer {
            token: token.into(),
        }
    }

    /// Kerberos 토큰 생성
    pub fn kerberos(ticket: impl Into<String>) -> Self {
        Self::Kerberos {
            ticket: ticket.into(),
        }
    }

    /// 인증 없음
    pub fn none() -> Self {
        Self::None
    }

    /// 인증 스킴
    pub fn scheme(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Basic { .. } => "basic",
            Self::Bearer { .. } => "bearer",
            Self::Kerberos { .. } => "kerberos",
            Self::Custom { scheme, .. } => scheme,
        }
    }
}

impl fmt::Debug for AuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthToken")
            .field("scheme", &self.scheme())
            .finish_non_exhaustive()
    }
}

// ============================================================================
// TrustStrategy - TLS 신뢰 전략
// ============================================================================

/// TLS 신뢰 전략
#[derive(Debug, Clone, Default)]
pub enum TrustStrategy {
    /// 시스템 인증서 사용
    #[default]
    TrustSystemCas,
    /// Legacy variant. Driver construction rejects unverified TLS.
    TrustAllCertificates,
    /// Trust only the supplied CA certificates.
    TrustCustomCas {
        /// Each entry is a DER certificate or PEM certificate bundle.
        certificates: Vec<Vec<u8>>,
    },
}

// ============================================================================
// ServerAddress - 서버 주소
// ============================================================================

/// 서버 주소
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServerAddress {
    /// 호스트
    pub host: String,
    /// 포트
    pub port: u16,
}

impl ServerAddress {
    /// 새 서버 주소 생성
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// URI에서 파싱
    pub fn from_uri(uri: &str) -> DriverResult<Self> {
        let authority = match uri.split_once("://") {
            Some(("bolt" | "bolt+s" | "zeta4g" | "zeta4g+s", address)) => address,
            Some(_) => return Err(DriverError::configuration("Unsupported URI scheme")),
            None => uri,
        };
        let invalid = || DriverError::configuration("Expected a host and optional port");
        if authority.is_empty()
            || authority.contains(['/', '?', '#', '@', ',', '\\'])
            || authority.chars().any(char::is_whitespace)
        {
            return Err(invalid());
        }
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().map_err(|_| invalid())?),
            None => (authority, 7687),
        };
        if host.is_empty() || port == 0 {
            return Err(invalid());
        }
        Ok(Self::new(host, port))
    }

    /// 소켓 주소로 변환
    pub fn to_socket_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

impl fmt::Display for ServerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl Default for ServerAddress {
    fn default() -> Self {
        Self::new("localhost", 7687)
    }
}

// ============================================================================
// DriverConfig - 드라이버 설정
// ============================================================================

/// 드라이버 설정
#[derive(Debug, Clone)]
pub struct DriverConfig {
    /// 서버 주소
    pub address: ServerAddress,
    /// 인증 토큰
    pub auth: AuthToken,
    /// Enable verified TLS. When editing this struct directly, preserve
    /// this flag for secure URIs. The parsed address stores no scheme.
    pub encrypted: bool,
    /// TLS 신뢰 전략
    pub trust_strategy: TrustStrategy,
    /// 연결 풀 최대 크기
    pub max_connection_pool_size: usize,
    /// 연결 획득 타임아웃
    pub connection_acquisition_timeout: Duration,
    /// 연결 타임아웃
    pub connection_timeout: Duration,
    /// 최대 트랜잭션 재시도 시간
    pub max_transaction_retry_time: Duration,
    /// Reserved for compatibility. The direct client does not set TCP keep-alive.
    pub keep_alive: bool,
    /// User Agent
    pub user_agent: String,
    /// Reserved for compatibility. The direct client pulls all rows.
    pub fetch_size: usize,
}

impl DriverConfig {
    /// 새 설정 생성
    pub fn new(uri: &str, auth: AuthToken) -> DriverResult<Self> {
        let encrypted = uri.starts_with("bolt+s://") || uri.starts_with("zeta4g+s://");
        let address = ServerAddress::from_uri(uri)?;

        Ok(Self {
            address,
            auth,
            encrypted,
            ..Self::default()
        })
    }

    /// 빌더 시작
    pub fn builder(uri: &str, auth: AuthToken) -> DriverResult<DriverConfigBuilder> {
        let config = Self::new(uri, auth)?;
        Ok(DriverConfigBuilder {
            require_tls: config.encrypted,
            config,
        })
    }
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            address: ServerAddress::default(),
            auth: AuthToken::default(),
            encrypted: false,
            trust_strategy: TrustStrategy::default(),
            max_connection_pool_size: 100,
            connection_acquisition_timeout: Duration::from_secs(60),
            connection_timeout: Duration::from_secs(30),
            max_transaction_retry_time: Duration::from_secs(30),
            keep_alive: true,
            user_agent: super::bolt::CLIENT_USER_AGENT.to_string(),
            fetch_size: 1000,
        }
    }
}

// ============================================================================
// DriverConfigBuilder - 설정 빌더
// ============================================================================

/// 드라이버 설정 빌더
pub struct DriverConfigBuilder {
    config: DriverConfig,
    require_tls: bool,
}

impl DriverConfigBuilder {
    /// Enable TLS. A secure URI always requires TLS, even when passed false.
    pub fn with_encrypted(mut self, encrypted: bool) -> Self {
        self.config.encrypted = self.require_tls || encrypted;
        self
    }

    /// TLS 신뢰 전략 설정
    pub fn with_trust_strategy(mut self, strategy: TrustStrategy) -> Self {
        self.config.trust_strategy = strategy;
        self
    }

    /// 연결 풀 크기 설정
    pub fn with_max_connection_pool_size(mut self, size: usize) -> Self {
        self.config.max_connection_pool_size = size;
        self
    }

    /// 연결 획득 타임아웃 설정
    pub fn with_connection_acquisition_timeout(mut self, timeout: Duration) -> Self {
        self.config.connection_acquisition_timeout = timeout;
        self
    }

    /// 연결 타임아웃 설정
    pub fn with_connection_timeout(mut self, timeout: Duration) -> Self {
        self.config.connection_timeout = timeout;
        self
    }

    /// 최대 트랜잭션 재시도 시간 설정
    pub fn with_max_transaction_retry_time(mut self, time: Duration) -> Self {
        self.config.max_transaction_retry_time = time;
        self
    }

    /// Record the legacy keep-alive hint. It does not configure the socket.
    pub fn with_keep_alive(mut self, keep_alive: bool) -> Self {
        self.config.keep_alive = keep_alive;
        self
    }

    /// User Agent 설정
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.config.user_agent = user_agent.into();
        self
    }

    /// Record a fetch-size hint. The direct client pulls all rows.
    pub fn with_fetch_size(mut self, size: usize) -> Self {
        self.config.fetch_size = size;
        self
    }

    /// 빌드
    pub fn build(self) -> DriverConfig {
        self.config
    }
}

// ============================================================================
// Driver - 드라이버
// ============================================================================

/// 그래프 데이터베이스 드라이버
pub struct Driver {
    /// 설정
    config: DriverConfig,
    /// 연결 풀
    pool: Arc<ConnectionPool>,
    /// 열린 상태
    open: Arc<RwLock<bool>>,
}

impl Driver {
    /// 새 드라이버 생성
    pub fn new(uri: &str, auth: AuthToken) -> DriverResult<Self> {
        let config = DriverConfig::new(uri, auth)?;
        Self::with_config(config)
    }

    /// 설정으로 드라이버 생성
    pub fn with_config(config: DriverConfig) -> DriverResult<Self> {
        let pool_config = PoolConfig {
            max_size: config.max_connection_pool_size,
            connection_timeout: config.connection_timeout,
            ..Default::default()
        };

        let pool = ConnectionPool::for_driver(config.address.clone(), pool_config, &config)?;

        Ok(Self {
            config,
            pool: Arc::new(pool),
            open: Arc::new(RwLock::new(true)),
        })
    }

    /// 세션 생성
    pub fn session(&self, config: SessionConfig) -> DriverResult<Session> {
        self.ensure_open()?;
        Session::new(Arc::new(self.config.clone()), self.pool.clone(), config)
    }

    /// 기본 설정으로 세션 생성
    pub fn default_session(&self) -> DriverResult<Session> {
        self.session(SessionConfig::default())
    }

    /// 드라이버 설정
    pub fn config(&self) -> &DriverConfig {
        &self.config
    }

    /// 드라이버 종료
    pub async fn close(&self) -> DriverResult<()> {
        *self.open.write() = false;
        self.pool.close().await
    }

    /// 연결 테스트
    pub async fn verify_connectivity(&self) -> DriverResult<()> {
        self.ensure_open()?;
        self.pool.verify_connectivity().await
    }

    /// Last successful login. Agent and protocol are empty before connecting.
    pub fn get_server_info(&self) -> ServerInfo {
        self.pool.server_info()
    }

    /// 열린 상태 확인
    fn ensure_open(&self) -> DriverResult<()> {
        if *self.open.read() {
            Ok(())
        } else {
            Err(DriverError::session("Driver is closed"))
        }
    }

    /// 메트릭 조회
    pub fn metrics(&self) -> DriverMetrics {
        let pool_metrics = self.pool.metrics();
        DriverMetrics {
            pool_size: pool_metrics.size,
            idle_connections: pool_metrics.idle,
            in_use_connections: pool_metrics.in_use,
            total_acquisitions: pool_metrics.total_acquisitions,
            total_connections_created: pool_metrics.total_created,
        }
    }
}

impl fmt::Debug for Driver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Driver")
            .field("address", &self.config.address)
            .field("open", &*self.open.read())
            .finish()
    }
}

// ============================================================================
// ServerInfo - 서버 정보
// ============================================================================

/// 서버 정보
#[derive(Debug, Clone)]
pub struct ServerInfo {
    /// 서버 주소
    pub address: ServerAddress,
    /// 서버 에이전트
    pub agent: String,
    /// 프로토콜 버전
    pub protocol_version: String,
}

impl fmt::Display for ServerInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Server @ {} (Agent: {}, Protocol: {})",
            self.address, self.agent, self.protocol_version
        )
    }
}

// ============================================================================
// DriverMetrics - 드라이버 메트릭
// ============================================================================

/// 드라이버 메트릭
#[derive(Debug, Clone, Default)]
pub struct DriverMetrics {
    /// 현재 풀 크기
    pub pool_size: usize,
    /// 유휴 연결 수
    pub idle_connections: usize,
    /// 사용 중인 연결 수
    pub in_use_connections: usize,
    /// 총 연결 획득 횟수
    pub total_acquisitions: u64,
    /// 총 생성된 연결 수
    pub total_connections_created: u64,
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_token_basic() {
        let auth = AuthToken::basic("zeta4g", "password");
        assert_eq!(auth.scheme(), "basic");

        if let AuthToken::Basic {
            username,
            password,
            realm,
        } = auth
        {
            assert_eq!(username, "zeta4g");
            assert_eq!(password, "password");
            assert!(realm.is_none());
        } else {
            panic!("Expected Basic auth");
        }
    }

    #[test]
    fn test_auth_token_basic_with_realm() {
        let auth = AuthToken::basic_with_realm("zeta4g", "password", "native");

        if let AuthToken::Basic { realm, .. } = auth {
            assert_eq!(realm, Some("native".to_string()));
        } else {
            panic!("Expected Basic auth");
        }
    }

    #[test]
    fn test_auth_token_bearer() {
        let auth = AuthToken::bearer("my-token");
        assert_eq!(auth.scheme(), "bearer");

        if let AuthToken::Bearer { token } = auth {
            assert_eq!(token, "my-token");
        } else {
            panic!("Expected Bearer auth");
        }
    }

    #[test]
    fn test_auth_token_none() {
        let auth = AuthToken::none();
        assert_eq!(auth.scheme(), "none");
    }

    #[test]
    fn test_server_address() {
        let addr = ServerAddress::new("localhost", 7687);
        assert_eq!(addr.host, "localhost");
        assert_eq!(addr.port, 7687);
        assert_eq!(addr.to_string(), "localhost:7687");
    }

    #[test]
    fn test_server_address_from_uri() {
        let addr = ServerAddress::from_uri("bolt://localhost:7687").unwrap();
        assert_eq!(addr.host, "localhost");
        assert_eq!(addr.port, 7687);

        let addr = ServerAddress::from_uri("zeta4g://example.com:7688").unwrap();
        assert_eq!(addr.host, "example.com");
        assert_eq!(addr.port, 7688);

        let addr = ServerAddress::from_uri("bolt://localhost").unwrap();
        assert_eq!(addr.host, "localhost");
        assert_eq!(addr.port, 7687); // default port

        let addr = ServerAddress::from_uri("bolt+s://secure.example.com:7687").unwrap();
        assert_eq!(addr.host, "secure.example.com");
    }

    #[test]
    fn test_driver_config() {
        let config =
            DriverConfig::new("bolt://localhost:7687", AuthToken::basic("zeta4g", "test")).unwrap();

        assert_eq!(config.address.host, "localhost");
        assert_eq!(config.address.port, 7687);
        assert!(!config.encrypted);
        assert_eq!(config.max_connection_pool_size, 100);
    }

    #[test]
    fn test_driver_config_encrypted() {
        let config = DriverConfig::new("bolt+s://localhost:7687", AuthToken::none()).unwrap();
        assert!(config.encrypted);

        let config = DriverConfig::new("zeta4g+s://localhost:7687", AuthToken::none()).unwrap();
        assert!(config.encrypted);
    }

    #[test]
    fn test_driver_config_builder() {
        let config = DriverConfig::builder("bolt://localhost:7687", AuthToken::none())
            .unwrap()
            .with_max_connection_pool_size(50)
            .with_connection_timeout(Duration::from_secs(10))
            .with_fetch_size(500)
            .build();

        assert_eq!(config.max_connection_pool_size, 50);
        assert_eq!(config.connection_timeout, Duration::from_secs(10));
        assert_eq!(config.fetch_size, 500);
    }

    #[test]
    fn test_driver_creation() {
        let driver = Driver::new("bolt://localhost:7687", AuthToken::basic("zeta4g", "test"));
        assert!(driver.is_ok());
    }

    #[test]
    fn test_driver_server_info() {
        let driver = Driver::new("bolt://localhost:7687", AuthToken::none()).unwrap();
        let info = driver.get_server_info();

        assert_eq!(info.address.host, "localhost");
        assert_eq!(info.address.port, 7687);
    }

    #[test]
    fn test_driver_metrics() {
        let driver = Driver::new("bolt://localhost:7687", AuthToken::none()).unwrap();
        let metrics = driver.metrics();

        assert_eq!(metrics.pool_size, 0);
        assert_eq!(metrics.idle_connections, 0);
    }

    #[test]
    fn test_trust_strategy() {
        let strategy = TrustStrategy::TrustSystemCas;
        assert!(matches!(strategy, TrustStrategy::TrustSystemCas));

        let strategy = TrustStrategy::TrustAllCertificates;
        assert!(matches!(strategy, TrustStrategy::TrustAllCertificates));
    }
}
