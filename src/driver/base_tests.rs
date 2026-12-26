// Copyright 2026 Zeta4Lab
// SPDX-License-Identifier: Apache-2.0

//! Opt-in checks against a disposable, authenticated Base process.
//! No default ports, remote addresses, or shared credentials.

use crate::driver::{ConnectionPool, PoolConfig};
use crate::{
    params, AuthToken, Driver, DriverConfig, DriverError, DriverResult, Query, ServerAddress,
    SessionConfig, TrustStrategy, Value,
};
use std::{env, fs, time::Duration};

fn port() -> u16 {
    env::var("Z4G_TEST_PORT")
        .expect("set Z4G_TEST_PORT")
        .parse()
        .unwrap()
}

pub(super) fn address() -> ServerAddress {
    ServerAddress::new("127.0.0.1", port())
}

pub(super) fn auth() -> AuthToken {
    AuthToken::basic(
        env::var("Z4G_TEST_USER").expect("set Z4G_TEST_USER"),
        env::var("Z4G_TEST_PASSWORD").expect("set Z4G_TEST_PASSWORD"),
    )
}

pub(super) fn pool(config: PoolConfig) -> ConnectionPool {
    ConnectionPool::with_auth(address(), config, auth())
}

fn tls(host: &str, ca_variable: &str) -> DriverResult<Driver> {
    let config = DriverConfig::builder(&format!("bolt+s://{host}:{}", port()), auth())?
        .with_trust_strategy(TrustStrategy::TrustCustomCas {
            certificates: vec![fs::read(env::var(ca_variable).expect("set test CA path"))?],
        })
        .build();
    Driver::with_config(config)
}

async fn exercise(driver: Driver) -> DriverResult<()> {
    driver.verify_connectivity().await?;
    assert_eq!(driver.get_server_info().protocol_version, "5.4");
    assert!(!driver.get_server_info().agent.is_empty());
    let session = driver.session(SessionConfig::new().with_database("zeta4g"))?;
    let result = session
        .run(
            "RETURN $num AS n, $text AS s, $flag AS ok, $items AS items",
            Some(params! {"num" => 42, "text" => "안녕", "flag" => true, "items" => vec![1, 2]}),
        )
        .await?;
    assert_eq!(result.keys, ["n", "s", "ok", "items"]);
    let record = result.single()?;
    assert_eq!(record.get_int("n")?, 42);
    assert_eq!(record.get_string("s")?, "안녕");
    assert!(record.get_bool("ok")?);
    assert_eq!(record.get("items"), Some(&Value::from(vec![1, 2])));

    let metadata = Value::Map(params! { "value" => 17, "count" => 3 });
    let row = session
        .run(
            "RETURN $m AS m, $empty AS missing, $ratio AS ratio",
            Some(params! { "m" => metadata.clone(), "empty" => Value::Null, "ratio" => 1.25 }),
        )
        .await?
        .single()?;
    assert_eq!(row.get("m"), Some(&metadata));
    assert_eq!(row.get("missing"), Some(&Value::Null));
    assert_eq!(row.get_float("ratio")?, 1.25);

    // Check visibility after consuming a transaction, including a second RUN
    // before the first transaction ends.
    for commit in [true, false] {
        let id = uuid::Uuid::new_v4().to_string();
        let mut tx = session.begin_transaction(None).await?;
        let row = tx
            .run(
                "CREATE (n:DriverCompat {id: $id}) RETURN n.id AS id",
                Some(params! {"id" => id.clone()}),
            )
            .await?
            .single()?;
        assert_eq!(row.get_string("id")?, id);
        assert_eq!(
            tx.run("RETURN 7 AS n", None)
                .await?
                .single()?
                .get_int("n")?,
            7
        );
        if commit {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        let query = Query::new("MATCH (n:DriverCompat {id: $id}) RETURN count(n) AS total")
            .with_param("id", id.clone());
        let count = session.run(query, None).await?.single()?.get_int("total")?;
        assert_eq!(count, i64::from(commit));
        if commit {
            session
                .run(
                    "MATCH (n:DriverCompat {id: $id}) DELETE n",
                    Some(params! {"id" => id}),
                )
                .await?;
        }
    }
    assert_eq!(driver.metrics().total_connections_created, 1);
    assert_eq!(driver.metrics().idle_connections, 1);
    assert!(matches!(
        session.run("RETURN (", None).await,
        Err(DriverError::Query { .. })
    ));
    assert_eq!(driver.metrics().pool_size, 0);
    assert_eq!(
        session
            .run("RETURN 1 AS n", None)
            .await?
            .single()?
            .get_int("n")?,
        1
    );
    assert_eq!(driver.metrics().total_connections_created, 2);
    session.close().await?;
    driver.close().await?;
    assert_eq!(driver.metrics().pool_size, 0);
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable Base with plaintext on loopback"]
async fn direct_queries_and_transactions() -> DriverResult<()> {
    exercise(Driver::new(&format!("bolt://{}", address()), auth())?).await
}

#[tokio::test]
#[ignore = "requires disposable Base with plaintext on loopback"]
async fn abandoned_transactions_free_the_slot_without_reuse() -> DriverResult<()> {
    let config = DriverConfig::builder(&format!("bolt://{}", address()), auth())?
        .with_max_connection_pool_size(1)
        .with_connection_acquisition_timeout(Duration::from_millis(100))
        .build();
    let driver = Driver::with_config(config)?;
    let session = driver.default_session()?;
    let tx = session.begin_transaction(None).await?;
    assert!(matches!(
        driver.verify_connectivity().await,
        Err(DriverError::Timeout(_))
    ));
    drop(tx);
    assert_eq!(driver.metrics().pool_size, 0);
    driver.verify_connectivity().await?;
    assert_eq!(driver.metrics().total_connections_created, 2);
    driver.close().await
}

#[tokio::test]
#[ignore = "requires disposable Base with TLS on loopback"]
async fn tls_queries_and_transactions() -> DriverResult<()> {
    exercise(tls("localhost", "Z4G_TEST_CA")?).await
}

async fn verify_tls_rejection(host: &str, ca: &str, reason: &str) -> DriverResult<()> {
    let driver = tls(host, ca)?;
    let err = driver.verify_connectivity().await.unwrap_err();
    assert!(
        matches!(&err, DriverError::Connection(msg) if msg.contains("TLS") && msg.contains(reason)),
        "{err}"
    );
    assert_eq!(driver.metrics().total_connections_created, 0);
    driver.close().await
}

#[tokio::test]
#[ignore = "requires disposable TLS Base and an unrelated CA"]
async fn tls_rejects_wrong_ca() -> DriverResult<()> {
    verify_tls_rejection("localhost", "Z4G_TEST_WRONG_CA", "UnknownIssuer").await
}

#[tokio::test]
#[ignore = "requires disposable TLS Base with a DNS-only localhost SAN"]
async fn tls_rejects_wrong_hostname() -> DriverResult<()> {
    verify_tls_rejection("127.0.0.1", "Z4G_TEST_CA", "not valid for name").await
}

#[tokio::test]
#[ignore = "requires disposable Base with authentication on loopback"]
async fn rejects_wrong_credentials() -> DriverResult<()> {
    let user = env::var("Z4G_TEST_USER").expect("set Z4G_TEST_USER");
    let driver = Driver::new(
        &format!("bolt://{}", address()),
        AuthToken::basic(user, uuid::Uuid::new_v4().to_string()),
    )?;
    assert!(matches!(
        driver.verify_connectivity().await,
        Err(DriverError::Authentication(_))
    ));
    assert_eq!(driver.metrics().pool_size, 0);
    driver.close().await
}

#[tokio::test]
#[ignore = "requires a short-lived Bolt credential for the isolated plaintext Base"]
async fn bearer_query() -> DriverResult<()> {
    let path =
        env::var("Z4G_TEST_BOLT_CREDENTIAL_FILE").expect("set Z4G_TEST_BOLT_CREDENTIAL_FILE");
    let envelope: serde_json::Value = serde_json::from_slice(&fs::read(path)?)
        .map_err(|_| DriverError::configuration("Invalid test credential envelope"))?;
    assert!(envelope["audience"] == "bolt");
    let token = envelope["access_token"]
        .as_str()
        .expect("missing access token");
    let driver = Driver::new(&format!("bolt://{}", address()), AuthToken::bearer(token))?;
    let session = driver.default_session()?;
    let row = session.run("RETURN 42 AS n", None).await?.single()?;
    assert_eq!(row.get_int("n")?, 42);
    session.close().await?;
    driver.close().await
}
