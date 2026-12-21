// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end outbound mint and refresh tests for RFC 6749, RFC 7523, and RFC 8693.

#![allow(non_snake_case)] // Double underscores separate promise names from clauses.

use super::*;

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
    let posted = "grant_type=client_credentials&client_id=client-id&client_secret=client-secret&scope=read%20write";
    let first = mint_with(&io, CLIENT, &Ask::default()).unwrap();
    assert_eq!(credential_text(&first.token), "cc-1");
    assert_eq!(first.cache_s, 120);
    assert_presents(&first, "cc-1", 120);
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
    let t0 = 1_700_000_000;
    let mut host = RsaHost::generate(t0);
    let first = block_on(mint::outbound(&host, &binding(JWT), Ask::default())).unwrap();
    assert_eq!(
        (credential_text(&first.token), first.cache_s),
        ("minted-by-rsa", 3_599)
    );
    assert_presents(&first, "minted-by-rsa", 3_599);
    let t1 = t0 + 3_599;
    host.now = t1;
    let second = block_on(mint::outbound(&host, &binding(JWT), Ask::default())).unwrap();
    assert_eq!(
        (credential_text(&second.token), second.cache_s),
        ("minted-by-rsa", 3_599)
    );
    let verified = host.verified.lock().unwrap();
    let claims = |at: u64| {
        format!(
            r#"{{"aud":"{RSA_TOKEN_URI}","exp":{},"iat":{at},"iss":"{RSA_CLIENT_EMAIL}","scope":"https://www.googleapis.com/auth/cloud-platform"}}"#,
            at + 3_600
        )
    };
    assert_eq!(verified.as_slice(), [claims(t0), claims(t1)]);
}
