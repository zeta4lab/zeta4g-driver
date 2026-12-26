# Changelog

## 0.2.0 (unreleased)

- Encode Bolt offers as reserved byte, range, minor and major. Accept the
  Base 5.0 selection `00 00 00 05` and reject zero, malformed, truncated or
  unoffered selections. Negotiate 4.0–4.4 and 5.0–5.4 with Base 1.5.0.
- Send authentication in HELLO through 5.0 and in LOGON from 5.1. Include
  driver identification from 5.3. Preserve configured credentials and
  application user agent across pooled connections.
- Require TLS certificate and hostname verification on `bolt+s://`.
  Support native roots or an explicit PEM/DER CA set. Reject `+ssc` and
  `TrustAllCertificates`. Remove credentials from authentication debug output.
- Hold pool capacity for the lifetime of a checkout. Reuse clean sockets,
  discard failed or unfinished work, and report the last negotiated server
  information. Before login the agent and version strings are empty.
- Keep the synchronous driver and session constructors, async operations
  and buffered result iterator. Low-level `BoltVersion` discriminants and
  integer conversions now use wire words. Version lists and enum variants
  have expanded. Review exhaustive matches, URI validation and TLS trust
  configuration when migrating from 0.1.3.
- Set the Rust minimum to 1.85 for the locked dependency graph. This source
  tree uses Apache-2.0. The previously published 0.1.3 package lists MIT.

## 0.1.3

- Restored transaction state after consuming query results.
