# Testing the direct driver

## Local checks

Use a separate Cargo target directory. The default suite includes a
scripted Bolt peer on loopback and the README examples. It never needs
an installed database. The real Base tests are ignored by default.

```sh
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo build --locked --example basic
```

For a local release rehearsal on a clean checkout, run
`cargo package --locked`. This also builds the unpacked crate.

## Verify the public Linux ARM64 release

Use a new private directory. Download these files from the
[Homebrew tap v1.5.0 release](https://github.com/zeta4lab/homebrew-tap/releases/tag/v1.5.0).
Compare both archives to the
[pinned formula](https://github.com/zeta4lab/homebrew-tap/blob/750245a71e761421c4cee9bacbb35f87daa29cc0/Formula/zeta4g.rb)
before extraction.

```sh
umask 077
gh release download v1.5.0 --repo zeta4lab/homebrew-tap \
  -p 'zeta4g-base-1.5.0-linux-aarch64.tar.gz' \
  -p 'zeta4g-cli-1.5.0-linux-aarch64.tar.gz' \
  -p checksums-1.5.0.sha256 -p production-release-signing-v2.pub \
  -p release-manifest.json -p release-manifest.signature
sha256sum -c --ignore-missing checksums-1.5.0.sha256
openssl dgst -sha256 -verify production-release-signing-v2.pub \
  -signature release-manifest.signature release-manifest.json
jq -r '.assets[] | select(.role == "base" or .role == "cli") |
  "\(.sha256)  \(.filename)"' release-manifest.json | sha256sum -c -
```

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `zeta4g-base-1.5.0-linux-aarch64.tar.gz` | 14,161,780 | `644712ee1543b91a5a571a9443e654efe73406d8801ad2ff12db7d787573921b` |
| `zeta4g-cli-1.5.0-linux-aarch64.tar.gz` | 4,927,563 | `cf5b72bb4f976a56b0409f840c881d2c2dbb1249deeeab6c18e0937c222a7785` |

The signature check uses the key distributed with the release. Independent
verification of the signing key's identity requires a trusted copy of that
key. Keep the archives, registration and test configuration outside the
driver checkout.

## Run against disposable Base instances

Use the extracted `z4g` and `zeta4gd` binaries. Follow the Base registration
and first-login requirements with a registration authorized for testing.
For **each** profile, start with a fresh temporary `HOME` and `ZETA4G_HOME`,
run `z4g server init --edition base`, and use its own configuration, data,
logs, signing key and bootstrap credentials. Keep authentication enabled,
including on Bolt. Bind HTTP, Bolt and gRPC to `127.0.0.1` on three separate
unused ports and check the listeners before testing. Complete bootstrap
with a disposable account that can read and write the `zeta4g` database.
The tests create and delete uniquely identified `DriverCompat` nodes.

Run the commands below from the driver checkout. Set `Z4G_TEST_PORT` to
the instance's **Bolt** port and supply `Z4G_TEST_USER` and
`Z4G_TEST_PASSWORD` privately to the test process. Never log these values.

1. Use the `local-test` profile and `local-test-plaintext` transport only
   on loopback. Set `TEST_HTTP_PORT` to its HTTP port and
   `Z4G_TEST_BOLT_CREDENTIAL_FILE` to a new file in the private directory.
   Obtain a short-lived credential from the matching CLI. Supply the
   disposable password on standard input from a private pipe.

   ```sh
   ZETA4G_RUNTIME_PROFILE=local-test ZETA4G_TRANSPORT_MODE=local-test-plaintext \
     z4g auth --endpoint "http://127.0.0.1:$TEST_HTTP_PORT" --audience bolt \
     --credential-file "$Z4G_TEST_BOLT_CREDENTIAL_FILE" \
     login --username "$Z4G_TEST_USER" --password-stdin
   cargo test --locked --lib -- --ignored --skip tls_ --test-threads=1
   ```

2. Use a second disposable instance with the `production` profile and
   `production-tls` transport for native TLS. Configure its own protected
   test volume, data keys, server and workload certificates, roots and CRLs.
   The server certificate needs a DNS SAN for `localhost` and no IP SAN.
   Set `Z4G_TEST_CA` to its issuer's CA file and `Z4G_TEST_WRONG_CA` to
   another valid, unrelated CA. Update the port and account for this instance.

   ```sh
   cargo test --locked --lib -- --ignored tls_ --test-threads=1
   ```

Run [the example](../examples/basic.rs) as described in the
[README](../README.md) with the corresponding temporary endpoint and account.
Stop each server, wait for it to exit and remove its disposable data and keys.
Keep only sanitized results. Never point these tests at a shared database.

## Observed on 2026-12-26

Linux ARM64, Rust 1.99.1, `zeta4g-server 1.5.0`. The declared Rust 1.85
minimum and other platforms were not exercised.

The default run passed 287 library tests, 10 wire tests and 5 doctests.
All 21 opt-in tests ran separately against Base (18 TCP, 3 TLS).
The compiled example printed `Bolt 5.4 returned 42` over TCP, with custom
PEM and DER roots, and with the native loader using a process-local
`SSL_CERT_FILE`. The system trust store was unchanged.

| Check | Observed result |
| --- | --- |
| Original 0.1.3 proposal bytes | Base selected `00 00 00 05`. The fixed parser accepts this 5.0 selection. |
| Individual version probes | 5.5, 5.6, 5.7 and 5.8 each returned four zero bytes. |
| Rust test `base_exact_versions` | Each of 4.0–4.4 and 5.0–5.4 completed a separate exact handshake, Basic login and a parameterized query returning 42. |
| Default offer | 5.4. Pooled queries, multiple RUNs per transaction, commit and rollback with visibility checks, and recovery after a query error passed on TCP and TLS. |
| Loopback TCP | A CLI-issued Bolt bearer credential worked. Invalid Basic credentials were rejected. Dropping an unfinished transaction freed its pool slot. |
| Native TLS | A trusted `localhost` connection succeeded. A different CA failed with unknown issuer. Connecting to `127.0.0.1` with the correct CA failed name verification. |

The [wire tests](../tests/wire.rs) separately cover fragmented and malformed
selections, version-specific message contents, login failures and TLS before
Bolt. They use literal frames and require no server source code.
