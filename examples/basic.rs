// Copyright 2026 Zeta4Lab
// SPDX-License-Identifier: Apache-2.0

use std::{env, fs};
use zeta4g_driver::{params, AuthToken, Driver, DriverConfig, TrustStrategy};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let uri = env::var("Z4G_EXAMPLE_URI")?;
    let auth = AuthToken::basic(
        env::var("Z4G_EXAMPLE_USER")?,
        env::var("Z4G_EXAMPLE_PASSWORD")?,
    );
    let driver = if let Some(path) = env::var_os("Z4G_EXAMPLE_CA") {
        let config = DriverConfig::builder(&uri, auth)?
            .with_trust_strategy(TrustStrategy::TrustCustomCas {
                certificates: vec![fs::read(path)?],
            })
            .build();
        Driver::with_config(config)?
    } else {
        Driver::new(&uri, auth)?
    };

    driver.verify_connectivity().await?;
    let session = driver.default_session()?;
    let row = session
        .run("RETURN $n AS answer", Some(params! { "n" => 42 }))
        .await?
        .single()?;
    let answer = row.get_int("answer")?;
    println!(
        "Bolt {} returned {answer}",
        driver.get_server_info().protocol_version
    );
    session.close().await?;
    driver.close().await?;
    Ok(())
}
