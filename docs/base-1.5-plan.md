# Base 1.5 compatibility plan

## Starting point

- The [public driver at f812010](https://github.com/zeta4lab/zeta4g-driver/tree/f81201080c02771f072214da8818a338d4b0ef9e)
  declares Apache-2.0 in Cargo.toml, LICENSE and source headers. Work from
  that tree, keeping its NOTICE and independent Rust implementation.
  [crates.io 0.1.3](https://crates.io/crates/zeta4g-driver/0.1.3) still lists
  MIT. No driver tags or GitHub releases were present on 2026-12-26.
- Use the published [Base 1.5.0 Linux ARM64 release](https://github.com/zeta4lab/homebrew-tap/releases/tag/v1.5.0)
  as a black box. The server ships under Registered Use License 1.3.
  The tap's Apache-2.0 terms cover the formula. No server code, third-party
  protocol implementation or retired tools repository is needed.
- A loopback probe reproduced the old offer selecting `00 00 00 05`.
  Single-version offers selected 4.0–4.4 and 5.0–5.4. Versions 5.5–5.8
  returned zero. Negotiation alone does not establish query support.

## Work and acceptance checks

1. Write wire regressions from the public Bolt [handshake](https://neo4j.com/docs/bolt/current/bolt/handshake/)
   and [messages](https://neo4j.com/docs/bolt/current/bolt/message/) specifications.
   Check offer order, ranges, rejection and truncation, HELLO through 5.0,
   LOGON from 5.1 and driver identification from 5.3.
2. Keep the synchronous Driver and Session constructors and async query and
   explicit transaction APIs. Pass authentication and transport settings through
   the pool. Require a verified TLS connection before Bolt on `bolt+s://`.
   Never reuse a failed connection or an unfinished transaction.
3. Check parameters, records, commit, rollback, reuse, TLS trust and name
   failures on an isolated, authenticated official Base process. Separate
   real-server evidence from wire tests. Run fmt, check, clippy, tests and
   examples. Document limitations and review 0.2.0 for the protocol and
   connection behavior changes. Leave publication for a separate review.
