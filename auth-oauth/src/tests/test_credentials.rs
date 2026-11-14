// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TESTS' SYNTHETIC CREDENTIALS. The service-account key is a committed, clearly labelled
//! test-only fixture (`fixtures/synthetic_test_sa_key.pkcs8.b64`: generated for these tests, never
//! registered with any provider, grants no access), kept as the base64 body of its PKCS#8 DER so no
//! credential-shaped PEM block or signed assertion sits in the tree. Std only: the `-plugin` crate's
//! integration tests include this file by `#[path]` as well.

use std::sync::OnceLock;

/// The synthetic key's fixture: `#` comment lines, then the PKCS#8 body's base64 lines.
const SYNTHETIC_SA_KEY_BODY: &str = include_str!("fixtures/synthetic_test_sa_key.pkcs8.b64");

/// The synthetic test-only RSA-2048 key as the PKCS#8 PEM a service account's `private_key` holds.
pub(crate) fn rsa_pkcs8_pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| {
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for line in SYNTHETIC_SA_KEY_BODY
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            pem.push_str(line);
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        pem
    })
}
