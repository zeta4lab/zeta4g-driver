// Copyright 2026 Zeta4Lab
// SPDX-License-Identifier: Apache-2.0

//! Exercise the real client against a scripted loopback peer. Keep the
//! handshake and response bytes independent of the driver's encoders.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use zeta4g_driver::bolt::handshake::Handshake;
use zeta4g_driver::bolt::packstream::{decode, PackStreamStructure};
use zeta4g_driver::driver::bolt::connection::BoltConnectionState;
use zeta4g_driver::driver::bolt::BoltConnection;
use zeta4g_driver::{AuthToken, BoltVersion, Driver, DriverConfig, DriverError, TrustStrategy};

const OFFER: [u8; 20] = [
    0x60, 0x60, 0xb0, 0x17, 0, 4, 4, 5, // 5.4 down to 5.0
    0, 4, 4, 4, // 4.4 down to 4.0
    0, 0, 1, 4, // exact fallbacks for pre-range servers
    0, 0, 0, 4,
];
const SUCCESS: &[u8] = b"\x00\x03\xb1\x70\xa0\x00\x00";
const FAILURE: &[u8] = b"\x00\x14\xb1\x7f\xa2\x84code\x81X\x87message\x81Y\x00\x00";

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn request(peer: &mut TcpStream, tag: u8) -> PackStreamStructure {
    let mut data = vec![0; peer.read_u16().await.unwrap() as usize];
    peer.read_exact(&mut data).await.unwrap();
    assert_eq!(peer.read_u16().await.unwrap(), 0);
    let msg = decode(&data).unwrap();
    let msg = msg.as_structure().unwrap();
    assert_eq!(msg.tag, tag);
    msg.clone()
}

#[test]
fn version_words_and_ranges_use_minor_then_major() {
    assert_eq!(
        BoltVersion::from_bytes([0, 0, 0, 5]),
        Some(BoltVersion::V5_0)
    );
    assert_eq!(BoltVersion::V4_4.to_bytes(), [0, 0, 4, 4]);
    assert!(!BoltVersion::V5_0.supports_logon());
    let mut data = [0; 20];
    data[..8].copy_from_slice(&[0x60, 0x60, 0xb0, 0x17, 0, 2, 3, 4]);
    let server = Handshake::with_versions(vec![BoltVersion::V4_1, BoltVersion::V4_2]);
    let result = server.process(&data);
    assert_eq!(Handshake::generate_response(&result), [0, 0, 2, 4]);
    for bad in [[1, 0, 2, 4], [0, 4, 3, 4], [0, 0, 0, 0]] {
        data[4..8].copy_from_slice(&bad);
        assert!(server.process(&data).is_err());
    }
}

#[tokio::test]
async fn base_5_0_reply_is_accepted_even_if_fragmented() {
    let server = listener().await;
    let mut conn = BoltConnection::connect(&server.local_addr().unwrap().to_string())
        .await
        .unwrap();
    let (version, offer) = tokio::join!(conn.handshake(), async {
        let (mut peer, _) = server.accept().await.unwrap();
        let mut offer = [0; 20];
        peer.read_exact(&mut offer).await.unwrap();
        peer.write_all(&[0, 0]).await.unwrap();
        tokio::task::yield_now().await;
        peer.write_all(&[0, 5]).await.unwrap();
        offer
    });
    assert_eq!(version.unwrap(), BoltVersion::V5_0);
    assert_eq!(offer, OFFER);
    assert_eq!(conn.state(), BoltConnectionState::Ready);
}

#[tokio::test]
async fn invalid_or_incomplete_selections_fail_closed() {
    for reply in [
        &[0, 0, 0, 0][..],
        &[0, 0, 5, 5],
        &[0, 0, 1, 255],
        &[0, 1, 4, 5],
        &[1, 0, 4, 5],
        &[0, 5, 0, 0],
        &[0, 0, 4],
        &[],
    ] {
        let server = listener().await;
        let mut conn = BoltConnection::connect(&server.local_addr().unwrap().to_string())
            .await
            .unwrap();
        let (result, ()) = tokio::join!(conn.handshake(), async {
            let (mut peer, _) = server.accept().await.unwrap();
            peer.read_exact(&mut [0; 20]).await.unwrap();
            peer.write_all(reply).await.unwrap();
        });
        assert!(result.is_err(), "accepted {reply:?}");
        assert_eq!(conn.state(), BoltConnectionState::Failed);
        assert!(conn.protocol_version().is_none());
        assert!(conn.handshake().await.is_err());
    }
}

async fn check_login(major: u8, minor: u8, fail: bool) {
    let server = listener().await;
    let uri = format!("bolt://{}", server.local_addr().unwrap());
    let config = DriverConfig::builder(&uri, AuthToken::basic("sample", "sentinel"))
        .unwrap()
        .with_user_agent("Example/1")
        .with_max_connection_pool_size(1)
        .build();
    let driver = Driver::with_config(config).unwrap();
    let peer = async {
        let (mut peer, _) = server.accept().await.unwrap();
        let mut offer = [0; 20];
        peer.read_exact(&mut offer).await.unwrap();
        assert_eq!(offer, OFFER);
        peer.write_all(&[0, 0, minor, major]).await.unwrap();
        let msg = request(&mut peer, 1).await;
        let hello = msg.fields[0].as_map().unwrap();
        assert_eq!(hello["user_agent"].as_str(), Some("Example/1"));
        if major == 5 && minor >= 3 {
            let agent = hello["bolt_agent"].as_map().unwrap();
            assert_eq!(
                agent["product"].as_str(),
                Some(concat!("Zeta4G-Driver/", env!("CARGO_PKG_VERSION")))
            );
        } else {
            assert!(!hello.contains_key("bolt_agent"));
        }
        let logon;
        let auth = if major == 5 && minor >= 1 {
            for field in ["scheme", "principal", "credentials", "realm"] {
                assert!(!hello.contains_key(field));
            }
            peer.write_all(SUCCESS).await.unwrap();
            logon = request(&mut peer, 0x6a).await;
            logon.fields[0].as_map().unwrap()
        } else {
            hello
        };
        assert_eq!(auth["scheme"].as_str(), Some("basic"));
        assert_eq!(auth["principal"].as_str(), Some("sample"));
        assert_eq!(auth["credentials"].as_str(), Some("sentinel"));
        if fail {
            peer.write_all(FAILURE).await.unwrap();
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
            return;
        }
        peer.write_all(SUCCESS).await.unwrap();
        for _ in 0..2 {
            request(&mut peer, 0x0f).await;
            peer.write_all(SUCCESS).await.unwrap();
        }
        request(&mut peer, 2).await;
    };
    let client = async {
        let result = driver.verify_connectivity().await;
        if fail {
            assert!(matches!(result, Err(DriverError::Authentication(_))));
            assert_eq!(driver.metrics().pool_size, 0);
        } else {
            result.unwrap();
            driver.verify_connectivity().await.unwrap();
            assert_eq!(
                driver.get_server_info().protocol_version,
                format!("{major}.{minor}")
            );
            assert_eq!(driver.metrics().total_connections_created, 1);
            assert_eq!(driver.metrics().idle_connections, 1);
        }
        driver.close().await.unwrap();
    };
    timeout(Duration::from_secs(4), async {
        tokio::join!(peer, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn driver_authenticates_and_reuses_each_supported_version() {
    for major in 4..=5 {
        for minor in 0..=4 {
            check_login(major, minor, false).await;
        }
    }
}

#[tokio::test]
async fn hello_and_logon_rejections_never_enter_the_pool() {
    check_login(5, 0, true).await;
    check_login(5, 1, true).await;
}

#[tokio::test]
async fn encrypted_uri_sends_tls_before_bolt_and_never_retries_plaintext() {
    let server = listener().await;
    let uri = format!("bolt+s://{}", server.local_addr().unwrap());
    let config = DriverConfig::builder(&uri, AuthToken::none())
        .unwrap()
        .with_encrypted(false)
        .build();
    let driver = Driver::with_config(config).unwrap();
    let peer = async {
        let (mut peer, _) = server.accept().await.unwrap();
        let mut head = [0; 3];
        peer.read_exact(&mut head).await.unwrap();
        assert_eq!(&head[..2], &[0x16, 0x03]);
        peer.write_all(b"not TLS").await.unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(4), async {
        tokio::join!(driver.verify_connectivity(), peer)
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(DriverError::Connection(_))));
    assert_eq!(driver.metrics().pool_size, 0);
}

#[test]
fn invalid_tls_configuration_never_disables_verification() {
    for strategy in [
        TrustStrategy::TrustAllCertificates,
        TrustStrategy::TrustCustomCas {
            certificates: vec![],
        },
        TrustStrategy::TrustCustomCas {
            certificates: vec![b"broken".to_vec()],
        },
    ] {
        let config = DriverConfig::builder("bolt+s://localhost", AuthToken::none())
            .unwrap()
            .with_trust_strategy(strategy)
            .build();
        assert!(matches!(
            Driver::with_config(config),
            Err(DriverError::Configuration(_))
        ));
    }
    for uri in [
        "bolt+ssc://localhost",
        "bad://localhost",
        "bolt://",
        "bolt://bolt+s://localhost",
    ] {
        assert!(Driver::new(uri, AuthToken::none()).is_err());
    }
}

#[tokio::test]
async fn modern_hello_must_succeed_before_any_credentials_are_sent() {
    for reply in [
        FAILURE,
        b"\x00\x02\xb0\x70\x00\x00",
        b"\x00\x02\xb0\x7e\x00\x00",
    ] {
        let server = listener().await;
        let address = server.local_addr().unwrap().to_string();
        let peer = async {
            let (mut peer, _) = server.accept().await.unwrap();
            peer.read_exact(&mut [0; 20]).await.unwrap();
            peer.write_all(&[0, 0, 1, 5]).await.unwrap();
            let hello = request(&mut peer, 1).await;
            assert_eq!(hello.fields[0].as_map().unwrap().len(), 1);
            peer.write_all(reply).await.unwrap();
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        };
        let client = async {
            use zeta4g_driver::driver::bolt::{BoltAuthToken, BoltClient};
            let mut client = BoltClient::connect(&address).await.unwrap();
            assert!(client
                .hello(Some(BoltAuthToken::basic("unused", "sentinel")))
                .await
                .is_err());
            assert!(!client.is_ready());
        };
        timeout(Duration::from_secs(4), async {
            tokio::join!(peer, client);
        })
        .await
        .unwrap();
    }
}

#[test]
fn debug_output_omits_authentication_data() {
    let config = DriverConfig::new(
        "bolt://localhost",
        AuthToken::basic("private-user", "sentinel"),
    )
    .unwrap();
    let token = zeta4g_driver::driver::bolt::to_bolt_auth(&config.auth);
    let text = format!("{config:?} {token:?}");
    assert!(!text.contains("sentinel"));
    assert!(!text.contains("private-user"));
}

#[tokio::test]
async fn login_timeout_releases_the_only_pool_slot() {
    let server = listener().await;
    let config = DriverConfig::builder(
        &format!("bolt://{}", server.local_addr().unwrap()),
        AuthToken::none(),
    )
    .unwrap()
    .with_max_connection_pool_size(1)
    .with_connection_timeout(Duration::from_millis(150))
    .build();
    let driver = Driver::with_config(config).unwrap();
    let peer = async {
        for _ in 0..2 {
            let (mut peer, _) = server.accept().await.unwrap();
            peer.read_exact(&mut [0; 20]).await.unwrap();
            peer.write_all(&[0, 0, 0, 5]).await.unwrap();
            request(&mut peer, 1).await;
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        }
    };
    let client = async {
        for _ in 0..2 {
            assert!(matches!(
                driver.verify_connectivity().await,
                Err(DriverError::Timeout(_))
            ));
            assert_eq!(driver.metrics().pool_size, 0);
        }
    };
    timeout(Duration::from_secs(4), async {
        tokio::join!(peer, client);
    })
    .await
    .unwrap();
}
