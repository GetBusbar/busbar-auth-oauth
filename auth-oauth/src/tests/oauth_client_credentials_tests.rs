// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `mint/oauth_client_credentials.rs`, ported from
//! the kernel's `egress_auth/tests/oauth_client_credentials_tests.rs`. The `token_url`
//! https/metadata tests stay with the kernel (ARCHITECT ruling Q2 (a)); the over-cap mint is proven
//! in `mint_tests` over the plugin's need.

use super::*;

/// 1.5.5's two refusal texts, word for word (BOOT-030..035's credential clause).
#[test]
fn build_rejects_a_malformed_credential_in_1_5_5_words() {
    assert_eq!(
        build("no-colon-here", "https://t", Some("s"))
            .err()
            .unwrap(),
        "oauth-client-credentials key must be `client_id:client_secret`"
    );
    for empty in [":secret-only", "id-only:"] {
        assert_eq!(
            build(empty, "https://t", Some("s")).err().unwrap(),
            "oauth-client-credentials key has an empty client_id or client_secret"
        );
    }
}

#[test]
fn validate_credential_rejects_malformed_and_accepts_well_formed() {
    assert!(validate_credential("no-colon-here").is_err());
    assert!(validate_credential(":secret-only").is_err());
    assert!(validate_credential("id-only:").is_err());
    assert!(validate_credential("id:secret").is_ok());
}

#[test]
fn build_accepts_a_secret_containing_a_colon() {
    // A synthetic secret made at test time; only the credential's FIRST colon splits id from secret.
    let secret = crate::test_credentials::synthetic_secret("colon");
    let c = build(
        &format!("client-abc:{secret}:with:colons"),
        "https://t",
        Some("s"),
    )
    .unwrap();
    assert_eq!(
        crate::test_support::form_text(&c.request().body),
        format!(
            "grant_type=client_credentials&client_id=client-abc&client_secret={secret}%3Awith%3Acolons&scope=s"
        )
    );
}

/// The token request: the four form pairs in 1.5.5's order, encoded by `serde_urlencoded` as
/// reqwest's `.form()` did, POSTed to `token_url` with the form content type.
#[test]
fn the_token_request_is_the_form_1_5_5_posted() {
    // A synthetic secret made at test time, ending in the form's own `&` and `=`.
    let secret = crate::test_credentials::synthetic_secret("form");
    let c = build(
        &format!("my id:{secret}&t="),
        "https://login.example.com/tenant/oauth2/v2.0/token",
        Some("https://cognitiveservices.azure.com/.default"),
    )
    .unwrap();
    let req = c.request();
    assert_eq!(
        &*req.target,
        "https://login.example.com/tenant/oauth2/v2.0/token"
    );
    assert_eq!(
        req.fields,
        vec![
            ("content-type", "application/x-www-form-urlencoded"),
            ("accept", "*/*"),
        ]
    );
    assert_eq!(
        crate::test_support::form_text(&req.body),
        format!(
            "grant_type=client_credentials&client_id=my+id&client_secret={secret}%26t%3D&scope=https%3A%2F%2Fcognitiveservices.azure.com%2F.default"
        )
    );
}

#[test]
fn token_endpoint_owner_marks_the_client_secret_security_requirement() {
    for (target, required) in [
        ("https://issuer/token", true),
        ("HTTPS://issuer/token", true),
        ("http://127.0.0.1/token", false),
    ] {
        let binding = build("client:secret", target, None).unwrap();
        assert_eq!(
            binding.request().body.encoded().unwrap().secure_required(),
            required
        );
    }
}
