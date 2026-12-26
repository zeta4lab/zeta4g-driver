# zeta4g-driver

A Tokio-based Rust driver for direct Bolt connections to Zeta4G Base.
**0.2.0** supports direct Bolt connections to Zeta4G Base 1.5.0.
It fixes the 0.1.3 handshake rejection and enforces verified TLS for secure URIs.

## Connect

The declared minimum Rust version is 1.85; the release was tested with Rust
1.99.1 on Linux ARM64. A native build toolchain for rustls is also required.
Add the driver as a Cargo dependency:

```toml
[dependencies]
zeta4g-driver = "0.2"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The same source is available at the [v0.2.0 GitHub tag](https://github.com/zeta4lab/zeta4g-driver/tree/v0.2.0).
For a local source checkout, the example below can be run with Cargo.

Set `Z4G_EXAMPLE_URI` to the Bolt endpoint, such as
`bolt+s://localhost:9045`. Supply `Z4G_EXAMPLE_USER` and
`Z4G_EXAMPLE_PASSWORD` through your environment. Set `Z4G_EXAMPLE_CA` to
a CA file if the server uses a private authority. The example uses the
system trust store when that variable is absent.

```sh
cargo run --locked --example basic
```

[The runnable example](examples/basic.rs) includes custom CA loading. With
system trust, the same API also supports explicit transactions.

```rust,no_run
use std::env;
use zeta4g_driver::{params, AuthToken, Driver};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let uri = env::var("Z4G_EXAMPLE_URI")?;
    let auth = AuthToken::basic(env::var("Z4G_EXAMPLE_USER")?, env::var("Z4G_EXAMPLE_PASSWORD")?);
    let driver = Driver::new(&uri, auth)?;
    driver.verify_connectivity().await?;

    let session = driver.default_session()?;
    let result = session.run("RETURN $n AS answer", Some(params! { "n" => 42 })).await?;
    assert_eq!(result.single()?.get_int("answer")?, 42);

    let mut tx = session.begin_transaction(None).await?;
    tx.run("RETURN 1 AS n", None).await?;
    tx.commit().await?; // Or call tx.rollback().await? to discard writes.

    session.close().await?;
    driver.close().await?;
    Ok(())
}
```

`Driver::new`, `Driver::with_config` and `driver.session(SessionConfig::default())`
are synchronous. The first query or `verify_connectivity().await` opens the
connection. Use `for record in result` to iterate the buffered rows.

## Connection options

| Setting | Behavior |
| --- | --- |
| `bolt+s://host:port` | TLS before Bolt. Verifies the chain and the URI host. No plaintext retry. |
| `bolt://host:port` | Plain TCP. Use only for isolated local tests. Credentials are visible on this transport. |
| `TrustStrategy::TrustSystemCas` | Default TLS policy. Loads native roots via `rustls-native-certs`. |
| `TrustStrategy::TrustCustomCas { certificates }` | Only the supplied roots, as DER bytes or PEM bundles. Requires TLS. Empty or invalid CA inputs fail. |
| `DriverConfig::builder` | Set pool size, acquisition timeout, connection and login timeout, user agent or trust policy. `with_encrypted(true)` enables TLS. The builder keeps TLS on for secure URIs. |
| `SessionConfig::with_database` | Select a database for auto-commit queries and explicit transactions. |

Specify the port explicitly. Base's default Bolt port is **9045**. Omitting
the port keeps the driver's legacy **7687** default. Pass a DNS name or IPv4
address. Embedded credentials, paths, query strings, `+ssc` and
`TrustAllCertificates` are unsupported.

When constructing or editing a `DriverConfig` directly, keep `encrypted`
set to `true` for TLS. The public struct stores the parsed address and the
encryption flag separately. Use the URI builder to preserve the scheme's
TLS requirement.

## Compatibility with Base 1.5.0

| Bolt versions | Authentication | Evidence on the Linux ARM64 release |
| --- | --- | --- |
| 4.0–4.4, 5.0 | Credentials in HELLO | Each exact version passed Basic login and a parameterized query on loopback. |
| 5.1–5.2 | HELLO then LOGON | Same per-version checks. |
| 5.3–5.4 | HELLO with `bolt_agent`, then LOGON | Same checks. The default offer negotiated 5.4. |

On 5.4 the tests also cover pooled sessions, commit and rollback with
readback, recovery after query failure and verified TLS. Basic login was
tested over TCP and TLS. A Bolt-audience bearer token from the matching CLI
was tested over loopback TCP. The driver does not acquire or refresh tokens.

### Limits

- Support is scoped to these direct operations. No claim of general 4.x/5.x
  conformance, handshake manifest negotiation, native client certificates,
  revocation-list enforcement or cluster routing. The legacy single-host
  `zeta4g://` and `zeta4g+s://` spellings on `Driver` select direct connections.
- Results are buffered using PULL all. The reactive utilities operate on
  existing records. Fetch size, TCP keep-alive, impersonation, causal bookmark
  forwarding and transaction timeout/metadata settings are not applied by
  this direct path. Read/write helpers do not enforce server access policy.
  Their callbacks own the transaction and must explicitly commit writes.
- Live parameter checks cover null, booleans, integers, floats, strings,
  lists and maps. Native temporal, spatial and path round trips, Kerberos,
  custom authentication and other server editions have no live coverage here.

See the [development and validation guide](docs/testing.md),
[compatibility plan](docs/base-1.5-plan.md) and [changelog](CHANGELOG.md).

## License

[Apache License 2.0](https://github.com/zeta4lab/zeta4g-driver/blob/main/LICENSE) · Copyright 2026 **Zeta4Lab**

See [NOTICE](https://github.com/zeta4lab/zeta4g-driver/blob/main/NOTICE) for attribution. The separately distributed Base
server has its own license.
