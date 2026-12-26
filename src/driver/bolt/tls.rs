// Copyright 2026 Zeta4Lab
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use tokio_rustls::{
    rustls::{
        crypto::aws_lc_rs,
        pki_types::{pem::PemObject, CertificateDer},
        ClientConfig, RootCertStore,
    },
    TlsConnector,
};

use crate::driver::{DriverError, DriverResult, TrustStrategy};

/// Build once per pool. Explicit roots replace the native store.
pub(crate) fn connector(
    encrypted: bool,
    trust: &TrustStrategy,
) -> DriverResult<Option<TlsConnector>> {
    let mut roots = RootCertStore::empty();
    match trust {
        TrustStrategy::TrustAllCertificates => {
            return Err(DriverError::configuration(
                "Disabling certificate verification is unsupported",
            ));
        }
        TrustStrategy::TrustSystemCas if !encrypted => return Ok(None),
        TrustStrategy::TrustSystemCas => {
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        }
        TrustStrategy::TrustCustomCas { certificates } => {
            if !encrypted {
                return Err(DriverError::configuration("Custom roots require TLS"));
            }
            for bytes in certificates {
                if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
                    let before = roots.len();
                    for cert in CertificateDer::pem_slice_iter(bytes) {
                        let cert =
                            cert.map_err(|_| DriverError::configuration("Invalid CA PEM"))?;
                        add_root(&mut roots, cert)?;
                    }
                    if roots.len() == before {
                        return Err(DriverError::configuration("No certificate in CA PEM"));
                    }
                } else {
                    add_root(&mut roots, CertificateDer::from(bytes.as_slice()))?;
                }
            }
        }
    }
    if roots.is_empty() {
        return Err(DriverError::configuration("No usable TLS trust anchors"));
    }
    // Select the provider locally, including when another crate enables a
    // second rustls backend. Leave the application's global defaults alone.
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| DriverError::configuration(format!("TLS configuration: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Some(TlsConnector::from(Arc::new(config))))
}

fn add_root(roots: &mut RootCertStore, cert: CertificateDer<'_>) -> DriverResult<()> {
    roots
        .add(cert)
        .map_err(|_| DriverError::configuration("Invalid CA certificate"))
}
