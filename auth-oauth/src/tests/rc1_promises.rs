// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests the rc1 promise suite binds (busbar-release signoff/suite): PROM-e75b8c7cda25affb, "mints and refreshes
//! upstream bearer tokens: JWT bearer (RFC 7523), client credentials (RFC 6749) and token exchange (RFC 8693)".
//!
//! A mint is one `outbound` call: one POST to the token endpoint in the grant's RFC shape, then
//! `authorization: Bearer <token>` with the issuer's `expires_in` as `F_CACHE_S`, core's cache lifetime. Refresh is
//! the next `outbound` once that lifetime has run out (core owns the cache and asks again): a fresh grant is posted
//! and the new token presented. For a caller connection, refresh is RFC 6749 section 6's `refresh_token` grant
//! (`a_grant_under_cores_margin_is_refreshed_and_the_new_grant_is_answered`).

#![allow(non_snake_case)] // promise_<what>__<clause> names: the double underscore separates the promise from its clause.

use super::*;

/// What an answer writes through core's outbound sink is exactly `authorization: Bearer <token>`, then `F_CACHE_S`.
fn assert_presents(answer: &Answer, token: &str, cache_s: u64) {
    let mut canonical = Reply::new();
    canonical
        .put_pair(
            atag::SET_HEADER,
            "authorization",
            format!("Bearer {token}").as_bytes(),
        )
        .unwrap();
    canonical.put_fact(kind::F_CACHE_S, cache_s).unwrap();
    let mut out = Recorded(Reply::new());
    answer.write(&mut out).unwrap();
    assert_eq!(out.0.as_bytes(), canonical.as_bytes(), "{token}");
}

#[test]
fn promise_oauth_mints_and_refreshes__rfc6749_client_credentials() {
    let io = Script::new(1_000, "client-id:client-secret")
        .reply(
            200,
            &[],
            r#"{"access_token":"cc-1","token_type":"Bearer","expires_in":120}"#,
        )
        .reply(
            200,
            &[],
            r#"{"access_token":"cc-2","token_type":"Bearer","expires_in":90}"#,
        );
    // RFC 6749 section 4.4.2: grant_type=client_credentials and the scope, the client authenticated in the body
    // (section 2.3.1); section 5.1: the access token is presented as a bearer for its expires_in.
    let posted = "grant_type=client_credentials&client_id=client-id&client_secret=client-secret&scope=read%20write";
    let first = mint_with(&io, CLIENT, &Ask::default()).unwrap();
    assert_eq!(credential_text(&first.token), "cc-1");
    assert_eq!(first.cache_s, 120);
    assert_presents(&first, "cc-1", 120);
    // Refresh: core asks again once the 120 s are spent, and a new token is minted with the same grant.
    let second = mint_with(&io, CLIENT, &Ask::default()).unwrap();
    assert_eq!(
        (credential_text(&second.token), second.cache_s),
        ("cc-2", 90)
    );
    assert_eq!(
        io.posts(),
        vec![
            ("https://idp.example/token".to_owned(), posted.to_owned()),
            ("https://idp.example/token".to_owned(), posted.to_owned()),
        ]
    );
}

#[test]
fn promise_oauth_mints_and_refreshes__rfc8693_token_exchange() {
    let io = Script::new(1_000, "subject-token")
        .reply(
            200,
            &[],
            r#"{"access_token":"tx-1","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":300}"#,
        )
        .reply(
            200,
            &[],
            r#"{"access_token":"tx-2","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":200}"#,
        );
    // RFC 8693 section 2.1: the token-exchange grant, the subject token and its type, the requested type and the
    // resource; section 2.2.1: an issued access token is presented as the bearer.
    let posted = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=subject-token\
                &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
                &requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
                &resource=https%3A%2F%2Fapi.example";
    let first = mint_with(&io, EXCHANGE, &Ask::default()).unwrap();
    assert_eq!(
        (credential_text(&first.token), first.cache_s),
        ("tx-1", 300)
    );
    assert_presents(&first, "tx-1", 300);
    let second = mint_with(&io, EXCHANGE, &Ask::default()).unwrap();
    assert_eq!(
        (credential_text(&second.token), second.cache_s),
        ("tx-2", 200)
    );
    assert_eq!(
        io.posts(),
        vec![
            ("https://sts.example/token".to_owned(), posted.to_owned()),
            ("https://sts.example/token".to_owned(), posted.to_owned()),
        ]
    );
}

#[test]
fn promise_oauth_mints_and_refreshes__rfc7523_jwt_bearer_with_a_verified_assertion() {
    // A service account generated at test time with a mocked host signer (RsaHost: fixture key bytes, no RSA
    // arithmetic; real RS256 runs in engine conformance). The mock token endpoint answers only an RFC 7523 section
    // 2.1 grant whose assertion carries the mock signature over its signing input under those key bytes.
    let t0 = 1_700_000_000;
    let mut host = RsaHost::generate(t0);
    let first = block_on(mint::outbound(&host, &binding(JWT), Ask::default())).unwrap();
    assert_eq!(
        (credential_text(&first.token), first.cache_s),
        ("minted-by-rsa", 3_599)
    );
    assert_presents(&first, "minted-by-rsa", 3_599);
    // Refresh: once the token's lifetime has passed, the next call signs a new assertion for the new time.
    let t1 = t0 + 3_599;
    host.now = t1;
    let second = block_on(mint::outbound(&host, &binding(JWT), Ask::default())).unwrap();
    assert_eq!(
        (credential_text(&second.token), second.cache_s),
        ("minted-by-rsa", 3_599)
    );
    // RFC 7523 section 3: iss, aud (the token endpoint), exp and iat; each assertion is the one for its own time.
    let verified = host.verified.lock().unwrap();
    let claims = |at: u64| {
        format!(
            r#"{{"aud":"{RSA_TOKEN_URI}","exp":{},"iat":{at},"iss":"{RSA_CLIENT_EMAIL}","scope":"https://www.googleapis.com/auth/cloud-platform"}}"#,
            at + 3_600
        )
    };
    assert_eq!(verified.as_slice(), [claims(t0), claims(t1)]);
}
