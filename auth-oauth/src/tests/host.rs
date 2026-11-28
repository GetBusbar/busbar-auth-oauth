// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The linked image's CHECK, DESCRIBE, login and FETCH contracts through the safe SDK host.

use std::time::Duration;

use busbar_plugin_sdk::need::{egress, need_flag, op};
use busbar_plugin_sdk::records::{endpoint_purpose, tag};
use busbar_plugin_test::errors::diagnostics;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::{call_cx, FakeNeeds, LoginAnswer, LoginIn};

use super::{Grant, CONNECTION, STATE};
use crate::PLUGIN;

const CLIENT: &[u8] = br#"{"style":"oauth-client-credentials","credential":{"env":"CLIENT"},"settings":{"token_url":"https://idp.example/token"}}"#;
const EXCHANGE: &[u8] = br#"{"style":"token-exchange","credential":{"env":"SUBJECT"},"settings":{"token_url":"https://sts.example/token","resource":"https://api.example"}}"#;
const JWT: &[u8] =
    br#"{"style":"jwt-bearer","credential":{"env":"SERVICE_ACCOUNT"},"settings":{}}"#;
const VERIFY: &[u8] =
    br#"{"verify":{"issuer":"https://as.example","jwks_url":"https://as.example/jwks"}}"#;
const JWKS_URL: &str = "https://as.example/jwks";
const CONNECTION_TOKEN_URL: &str = "https://as.example/token";
const REDIRECT_URI: &str = "https://busbar.example/cb";
const DEADLINE: Duration = Duration::from_secs(10);

#[test]
fn check_declares_each_fetch_url_and_its_egress_class() {
    let mut needs = FakeNeeds::new();
    needs.secret("/credential", b"not read by check");
    let host = Harness::admit(&PLUGIN, needs).expect("image admission");
    let cases = [
        (
            "client",
            CLIENT,
            "https://idp.example/token",
            egress::PROVIDER,
        ),
        (
            "exchange",
            EXCHANGE,
            "https://sts.example/token",
            egress::PROVIDER,
        ),
        (
            "connection",
            CONNECTION.as_bytes(),
            CONNECTION_TOKEN_URL,
            egress::PROVIDER,
        ),
        (
            "jwt",
            JWT,
            "https://oauth2.googleapis.com/token",
            egress::PROVIDER,
        ),
        ("verify", VERIFY, JWKS_URL, egress::OPEN_WEB),
    ];
    for (name, config, _, _) in cases {
        host.check(name, config).expect(name);
    }
    let declared = host.declared();
    let actual: Vec<_> = declared
        .iter()
        .map(|endpoint| (endpoint.op, endpoint.dest.as_ref(), endpoint.flags))
        .collect();
    let expected = cases.map(|(_, _, url, class)| {
        (
            op::FETCH,
            url,
            need_flag::TLS_REQUIRED | (class << need_flag::EGRESS_SHIFT),
        )
    });
    assert_eq!(actual, expected);
    assert!(host.seen().is_empty(), "CHECK performs no FETCH");
}

fn complete_login(state: &[u8]) -> LoginIn<'_> {
    LoginIn::Complete {
        callback_query: "code=test-code&state=test-state",
        state,
        redirect_uri: REDIRECT_URI,
        nonce: "test-nonce",
        connect: Some("docs"),
    }
}

#[test]
fn the_host_decodes_the_redirect_and_grant_for_a_connection() {
    let mut needs = FakeNeeds::new();
    needs.fetch(
        "POST",
        CONNECTION_TOKEN_URL,
        200,
        &[],
        br#"{"access_token":"access","refresh_token":"refresh","expires_in":3600,"scope":"a b"}"#,
    );
    let host = Harness::admit(&PLUGIN, needs).expect("image admission");
    let port = host
        .open_auth("connection", CONNECTION.as_bytes())
        .expect("open connection");
    let begin = LoginIn::Begin {
        return_to: "/",
        redirect_uri: REDIRECT_URI,
        state_key: "test-state",
        nonce: "test-nonce",
        connect: Some("docs"),
        scope: None,
    };
    let LoginAnswer::Redirect { url, state } = host
        .block_on(port.login(call_cx(DEADLINE), begin))
        .expect("host decodes the BEGIN reply")
    else {
        panic!("expected a REDIRECT with STATE");
    };
    assert!(url.starts_with("https://as.example/authorize?"));
    assert!(url.contains("&state=test-state&"));
    assert!(host.seen().is_empty(), "BEGIN performs no FETCH");

    let LoginAnswer::Grant(blob) = host
        .block_on(port.login(call_cx(DEADLINE), complete_login(&state)))
        .expect("host decodes the COMPLETE reply")
    else {
        panic!("expected a GRANT");
    };
    let grant = Grant::decode(&blob).expect("the returned grant can be kept by the host");
    assert!(
        grant.access.as_slice() == b"access",
        "expected access token"
    );
    assert!(
        grant.refresh.as_deref() == Some(b"refresh".as_slice()),
        "expected refresh token"
    );
    assert_eq!(grant.scope.as_deref(), Some("a b"));
}

#[test]
fn the_configured_token_response_limit_reaches_fetch() {
    let mut needs = FakeNeeds::new();
    let fetch = needs.park_fetch("POST", CONNECTION_TOKEN_URL, |request| {
        assert_eq!(request.max_body, 4_096);
        let headers: Vec<_> = request
            .headers
            .map(|header| header.expect("header record").pair().expect("header pair"))
            .collect();
        assert!(headers.contains(&("content-type", b"application/x-www-form-urlencoded")));
        assert!(headers.contains(&("accept", b"application/json")));
        assert!(headers.contains(&("accept-encoding", b"identity")));
    });
    let host = Harness::admit(&PLUGIN, needs).expect("image admission");
    let config = CONNECTION.replace(
        r#""scopes":["a","b"]"#,
        r#""scopes":["a","b"],"max_response_bytes":4096"#,
    );
    let port = host
        .open_auth("connection", config.as_bytes())
        .expect("open connection");
    host.cancel_at_fetch(
        &fetch,
        port.login(call_cx(DEADLINE), complete_login(STATE.as_bytes())),
    );
}

#[test]
fn the_verifier_requests_the_jwks_media_type_at_fetch() {
    let mut needs = FakeNeeds::new();
    needs.fetch("GET", JWKS_URL, 200, &[], br#"{"keys":[]}"#);
    let fetch = needs.park_fetch("GET", JWKS_URL, |request| {
        let headers: Vec<_> = request
            .headers
            .map(|header| header.expect("header record").pair().expect("header pair"))
            .collect();
        assert_eq!(headers.len(), 2);
        assert!(headers.contains(&("accept", b"application/jwk-set+json, application/json")));
        assert!(headers.contains(&("accept-encoding", b"identity")));
    });
    let host = Harness::admit(&PLUGIN, needs).expect("image admission");
    let port = host.open_auth("verify", VERIFY).expect("open verifier");
    assert_eq!(host.seen().len(), 1, "open fetches the key set");
    host.cancel_at_fetch(&fetch, port.refresh(call_cx(DEADLINE)));
}

#[test]
fn a_successful_refresh_reports_its_configured_interval() {
    let mut needs = FakeNeeds::new();
    for _ in 0..2 {
        needs.fetch("GET", JWKS_URL, 200, &[], br#"{"keys":[]}"#);
    }
    let host = Harness::admit(&PLUGIN, needs).expect("image admission");
    let config = br#"{"verify":{"issuer":"https://as.example","jwks_url":"https://as.example/jwks","jwks_ttl_secs":123}}"#;
    let port = host.open_auth("verify", config).expect("open verifier");
    assert_eq!(
        host.block_on(port.refresh(call_cx(DEADLINE))).unwrap(),
        Some(123)
    );
}

#[test]
fn describe_advertises_the_diagnostics_catalog() {
    let documented = diagnostics(include_bytes!("../../../docs/diagnostics.json"), "oauth")
        .expect("a valid diagnostics catalog");
    let host = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("image admission");
    let described = host
        .registry()
        .described(host.identity())
        .expect("image description");
    let mut items = described
        .items
        .iter()
        .filter(|(kind, _)| *kind == tag::D_ERRORS);
    let (_, body) = items.next().expect("one D_ERRORS record");
    assert!(items.next().is_none(), "only one D_ERRORS record");
    let (numbers, remainder) = body.as_chunks::<2>();
    assert!(remainder.is_empty(), "D_ERRORS contains whole u16 values");
    let declared: Vec<_> = numbers.iter().copied().map(u16::from_le_bytes).collect();
    assert_eq!(declared, documented);
}

/// INTERFACE-MOVE row 17, the fixed list: the four token and key-set URLs core may dial are `fetch` positions and
/// the authorization endpoint a browser is sent to is a `browser-redirect` position. Neither issuer key (compared
/// as `iss`, never dialled: declaring one would widen reach) nor `/settings/redirect_uri` (busbar's own callback)
/// is declared, and nothing else is.
#[test]
fn describe_declares_exactly_the_fixed_endpoint_positions() {
    let host = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("image admission");
    let described = host
        .registry()
        .described(host.identity())
        .expect("image description");
    let declared: Vec<(u32, &str)> = described
        .items
        .iter()
        .filter(|(kind, _)| *kind == tag::D_ENDPOINT_PATH)
        .map(|(_, body)| {
            let (rec, pointer) = body.split_at(8);
            let purpose = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            (
                purpose,
                core::str::from_utf8(pointer).expect("a UTF-8 pointer"),
            )
        })
        .collect();
    assert_eq!(
        declared,
        [
            (endpoint_purpose::FETCH, "/settings/token_url"),
            (endpoint_purpose::FETCH, "/settings/token_uri"),
            (endpoint_purpose::FETCH, "/settings/token_endpoint"),
            (endpoint_purpose::FETCH, "/verify/jwks_url"),
            (
                endpoint_purpose::BROWSER_REDIRECT,
                "/settings/authorization_endpoint"
            ),
        ]
    );
    for never in [
        "/settings/issuer",
        "/verify/issuer",
        "/settings/redirect_uri",
    ] {
        assert!(
            declared.iter().all(|(_, pointer)| *pointer != never),
            "{never} is never an endpoint position"
        );
    }
}
