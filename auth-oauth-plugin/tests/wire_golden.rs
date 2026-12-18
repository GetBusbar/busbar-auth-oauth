// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open of each instance kind, every verify, login, outbound and refresh, with their NEED
//! steps) was recorded from baseline pipeline 67332, job 282294, against engine-green 64b59aaf after the typed port.
//! Runner continuation framing was removed and bytes reconfirmed against pipeline 68297, job 286525.
//! The image must answer exactly that transcript; it is a regression record, not a byte match to 1.5.5.
//! A changed byte fails here with the transcript.

mod golden;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::{Reply, Writer};
use golden::{need_res, AuthCall};

const NOW: u64 = 1_800_000_000;
const ISSUER: &str = "https://as.example";
const MODULUS: &str = "v72sK3W5cn0JMv7fC9zkYnpJqUC8x3ENI31MaTkPXlXR7GLY7Tj6x-uHap1CPFOGNzHL1UUJNBTE7p2ubi-L0Ot8Tut_3o6KxCFppXFdua8bz8GK85y9LsJB9BCw7ZRDN_1IJTEzxVGy4HunOFmuuguXUhzVzb1DfICcMsxVwLWaqxD11OTwvQHc3OeqBTGoh6oL8Xf-5-8iPHsU8N_vAnSqUAi7WtUiU_y8Py-hVmu3U7gHtXaBtJCS3dV3qaCWnXHrLpEydp4eZkfEHU-_FBJmlXot_Oi-E-rRcztQECcCvvhGNloZv1sAneBuhN-RxGcXlYAUcMUMbhrT_nXpPw";
const VERIFIER: &[u8] = br#"{"verify":{"issuer":"https://as.example","jwks_url":"https://as.example/jwks","jwks_ttl_secs":900}}"#;
const CLIENT: &[u8] = br#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{"token_url":"https://idp.example/token","scope":"read write"}}"#;
const EXCHANGE: &[u8] = br#"{"style":"token-exchange","credential":{"$secret":1},"settings":{"token_url":"https://sts.example/token","resource":"https://api.example"}}"#;
const JWT: &[u8] = br#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{"scope":"https://www.googleapis.com/auth/cloud-platform"}}"#;
const CONNECTION: &[u8] = br#"{"style":"caller-connection","settings":{"issuer":"https://as.example","resource":"https://rs.example","client_id":"cid","redirect_uri":"https://busbar.example/cb","authorization_endpoint":"https://as.example/authorize","token_endpoint":"https://as.example/token","scopes":["a","b"]}}"#;
const OK_TOKEN: &str = r#"{"access_token":"tok","token_type":"Bearer","expires_in":120}"#;
const SERVICE_ACCOUNT: &str = concat!(
    r#"{"client_email":"sa@p.iam","private_key":"-----BEGIN PRIV"#,
    r#"ATE KEY-----\nAAEC\nAw==\n-----END PRIV"#,
    r#"ATE KEY-----\n","token_uri":"https://oauth2.googleapis.com/token"}"#
);
const STATE: &[u8] = br#"{"issuer":"https://as.example","resource":"https://rs.example","verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}"#;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A compact JWS the deterministic host verifies: its signature is its signing input.
fn jwt(header: &str, payload: &str) -> String {
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    format!("{input}.{}", b64(input.as_bytes()))
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn json(status: u64, body: &str) -> Vec<u8> {
    need_res(
        op::FETCH,
        0,
        status,
        body.as_bytes(),
        &[("content-type", b"application/json")],
    )
}

fn keys() -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"k1","n":"{MODULUS}","e":"AQAB"}}]}}"#
    )
}

/// The authorization server and the secret store: a FETCH is answered by its URL, a SECRET with `secret`.
fn server(secret: &'static [u8]) -> impl FnMut(&[u8]) -> Vec<u8> {
    move |need| {
        if has(need, b"https://") {
            if has(need, b"/jwks") {
                json(200, &keys())
            } else if (has(need, b"grant_type=authorization_code") && has(need, b"bad-code"))
                || (has(need, b"refresh_token") && has(need, b"revoked"))
            {
                json(400, r#"{"error":"invalid_grant"}"#)
            } else if has(need, b"refresh_token") {
                json(
                    200,
                    r#"{"access_token":"fresh","expires_in":600,"refresh_token":"r2"}"#,
                )
            } else if has(need, b"grant_type=authorization_code") {
                json(
                    200,
                    r#"{"access_token":"acc","refresh_token":"ref","expires_in":3600,"scope":"a b"}"#,
                )
            } else if has(need, b"/token") {
                json(200, OK_TOKEN)
            } else {
                need_res(op::FETCH, 0, 404, b"", &[])
            }
        } else {
            need_res(op::SECRET, 0, 0, secret, &[])
        }
    }
}

/// The provider is down: the secret store answers (`id:sec`), every FETCH is UNAVAILABLE, so a mint is reached and fails.
fn down(need: &[u8]) -> Vec<u8> {
    if has(need, b"https://") {
        need_res(op::FETCH, need_status::UNAVAILABLE, 0, b"", &[])
    } else {
        need_res(op::SECRET, 0, 0, b"id:sec", &[])
    }
}

/// The secret store answers (`id:sec`) but egress refuses every FETCH.
fn fetch_denied(need: &[u8]) -> Vec<u8> {
    if has(need, b"https://") {
        need_res(op::FETCH, need_status::DENIED, 0, b"", &[])
    } else {
        need_res(op::SECRET, 0, 0, b"id:sec", &[])
    }
}

/// The token endpoint answers `status` with a Retry-After header; the secret store answers (`id:sec`).
fn token_error(status: u64) -> impl FnMut(&[u8]) -> Vec<u8> {
    move |need| {
        if has(need, b"https://") {
            need_res(
                op::FETCH,
                0,
                status,
                br#"{"error":"temporarily_unavailable"}"#,
                &[
                    ("content-type", &b"application/json"[..]),
                    ("retry-after", &b"7"[..]),
                ],
            )
        } else {
            need_res(op::SECRET, 0, 0, b"id:sec", &[])
        }
    }
}

/// An authorization server whose key set gains kid "zz" after its first fetch (a key rotation): the first JWKS
/// answers k1 only, every later one k1 and zz.
fn rotating() -> impl FnMut(&[u8]) -> Vec<u8> {
    let mut fetched = 0;
    move |need| {
        if has(need, b"https://") && has(need, b"/jwks") {
            fetched += 1;
            if fetched <= 2 {
                json(200, &keys())
            } else {
                json(
                    200,
                    &format!(
                        r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"k1","n":"{MODULUS}","e":"AQAB"}},{{"kty":"RSA","use":"sig","alg":"RS256","kid":"zz","n":"{MODULUS}","e":"AQAB"}}]}}"#
                    ),
                )
            }
        } else {
            need_res(op::FETCH, 0, 404, b"", &[])
        }
    }
}

fn records(fill: &[(u16, &[u8])]) -> Reply {
    let mut r = Reply::new();
    for (tag, body) in fill {
        r.put(*tag, body).expect("room");
    }
    r
}

fn outbound(scope: Option<&str>, grant: Option<&[u8]>, min_valid: u64) -> AuthCall<'static> {
    let mut r = records(&[
        (atag::O_METHOD, b"GET"),
        (atag::O_URL, b"https://api.example/v1"),
    ]);
    if let Some(scope) = scope {
        r.put(atag::O_SCOPE, scope.as_bytes()).unwrap();
    }
    if let Some(grant) = grant {
        r.put(atag::O_CALLER_GRANT, grant).unwrap();
    }
    r.put_fact(aw::F_MIN_VALID_S, min_valid).unwrap();
    AuthCall::Outbound(r.as_bytes().to_vec())
}

fn verify<'a>(headers: &'a [(&'a str, &'a [u8])]) -> AuthCall<'a> {
    AuthCall::Verify {
        method: "GET",
        path: "/v1/x",
        authority: "api.example",
        headers,
        body: b"",
        issued: b"",
        flags: 0,
        now_s: NOW,
    }
}

fn access(header: &str, iss: &str, exp: u64, extra: &str) -> Vec<u8> {
    access_aud(header, iss, "https://rs.example/api", exp, extra)
}

fn access_aud(header: &str, iss: &str, aud: &str, exp: u64, extra: &str) -> Vec<u8> {
    let claims = format!(
        r#"{{"iss":"{iss}","sub":"user-1","aud":"{aud}","exp":{exp},"iat":1799999000,"jti":"j1","client_id":"cid","scope":"read write"{extra}}}"#
    );
    format!("Bearer {}", jwt(header, &claims)).into_bytes()
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_auth_oauth::PLUGIN;
    let rs = r#"{"alg":"RS256","typ":"at+jwt","kid":"k1"}"#;
    let good = access(rs, ISSUER, 1_900_000_000, "");
    let other = access(rs, "https://other.example", 1_900_000_000, "");
    let expired = access(rs, ISSUER, 1_700_000_000, "");
    let stale = access(
        r#"{"alg":"RS256","typ":"at+jwt","kid":"zz"}"#,
        ISSUER,
        1_900_000_000,
        "",
    );
    let plain = access(
        r#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#,
        ISSUER,
        1_900_000_000,
        "",
    );
    let bound = access(rs, ISSUER, 1_900_000_000, r#","cnf":{"jkt":"abc"}"#);
    let mut forged = good.clone();
    forged.extend_from_slice(b"x");
    let dpop = [&b"DPoP "[..], &good[7..]].concat();
    let g = [("authorization", &good[..])];
    let h_basic = [("authorization", &b"Basic dTpw"[..])];
    let h_junk = [("authorization", &b"Bearer not-a-jwt"[..])];
    let h_other = [("authorization", &other[..])];
    let h_expired = [("authorization", &expired[..])];
    let wrong_aud = access_aud(
        rs,
        ISSUER,
        "https://elsewhere.example/api",
        1_900_000_000,
        "",
    );
    let h_aud = [("authorization", &wrong_aud[..])];
    let h_stale = [("authorization", &stale[..])];
    let h_plain = [("authorization", &plain[..])];
    let h_forged = [("authorization", &forged[..])];
    let h_bound = [("authorization", &bound[..])];
    let h_dpop = [("authorization", &dpop[..]), ("dpop", &b"proof"[..])];
    let h_two = [("authorization", &good[..]), ("authorization", &good[..])];
    let calls = [
        verify(&g),
        verify(&[]),
        verify(&h_basic),
        verify(&h_junk),
        verify(&h_other),
        verify(&h_expired),
        verify(&h_stale),
        verify(&h_plain),
        verify(&h_forged),
        verify(&h_bound),
        verify(&h_dpop),
        verify(&h_two),
        AuthCall::Login(aw::LOGIN_BEGIN, Vec::new()),
        outbound(None, None, 30),
        AuthCall::Refresh,
    ];
    let mut wire = golden::auth(plugin, VERIFIER, &calls, server(b""));
    wire += &golden::auth(plugin, VERIFIER, &[verify(&g), AuthCall::Refresh], down);

    // The outbound styles: a mint, a mint with a down-scope, a refused credential, a provider outage.
    wire += &golden::auth(
        plugin,
        CLIENT,
        &[
            outbound(None, None, 30),
            outbound(Some("read"), None, 30),
            AuthCall::Refresh,
            AuthCall::Login(aw::LOGIN_BEGIN, Vec::new()),
            verify(&g),
        ],
        server(b"id:sec"),
    );
    wire += &golden::auth(plugin, CLIENT, &[outbound(None, None, 30)], down);
    wire += &golden::auth(plugin, CLIENT, &[outbound(None, None, 30)], fetch_denied);
    wire += &golden::auth(
        plugin,
        CLIENT,
        &[outbound(None, None, 30)],
        token_error(429),
    );
    wire += &golden::auth(
        plugin,
        CLIENT,
        &[outbound(None, None, 30)],
        token_error(503),
    );
    wire += &golden::auth(plugin, CLIENT, &[outbound(None, None, 30)], |_| {
        need_res(op::SECRET, need_status::DENIED, 0, b"", &[])
    });
    wire += &golden::auth(
        plugin,
        EXCHANGE,
        &[outbound(None, None, 30), outbound(Some("read"), None, 30)],
        server(b"subject-token"),
    );
    wire += &golden::auth(
        plugin,
        JWT,
        &[outbound(None, None, 30)],
        server(SERVICE_ACCOUNT.as_bytes()),
    );
    wire += &golden::auth(
        plugin,
        JWT,
        &[outbound(None, None, 30)],
        server(b"not a service account"),
    );

    // The key set rotates: KEYS_STALE, refresh (still without kid zz), KEYS_STALE, refresh (now with it), verified.
    wire += &golden::auth(
        plugin,
        VERIFIER,
        &[
            verify(&g),
            verify(&h_stale),
            AuthCall::Refresh,
            verify(&h_stale),
            AuthCall::Refresh,
            verify(&h_stale),
            verify(&g),
        ],
        rotating(),
    );
    // A token whose audience is not the resource: the audience is stated as a fact, never judged.
    wire += &golden::auth(plugin, VERIFIER, &[verify(&g), verify(&h_aud)], server(b""));

    // The caller connection: a login, its callback in each outcome, and outbounds over legacy unpinned grants,
    // each refused as made for another server. A pinned grant's header, refresh and update are
    // `a_pinned_grant_crosses_the_wire`.
    let begin = records(&[
        (atag::L_CONNECT, b"up"),
        (atag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        (atag::L_STATE_KEY, b"state-key"),
        (atag::L_SCOPE, b"c"),
    ])
    .as_bytes()
    .to_vec();
    let user_begin = records(&[
        (atag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        (atag::L_STATE_KEY, b"k"),
    ])
    .as_bytes()
    .to_vec();
    let complete = |query: &[u8], state: &[u8]| {
        records(&[
            (atag::L_CONNECT, b"up"),
            (atag::L_CALLBACK_QUERY, query),
            (atag::L_STATE, state),
            (atag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        ])
        .as_bytes()
        .to_vec()
    };
    let live: &[u8] = br#"{"access":"acc","refresh":"ref","expires_at":1800003600,"scope":"a b"}"#;
    let near: &[u8] = br#"{"access":"acc","refresh":"ref","expires_at":1800000010,"scope":"a b"}"#;
    let revoked: &[u8] = br#"{"access":"acc","refresh":"revoked","expires_at":1800000010}"#;
    let no_refresh: &[u8] = br#"{"access":"acc","expires_at":1800000010}"#;
    wire += &golden::auth(
        plugin,
        CONNECTION,
        &[
            AuthCall::Login(aw::LOGIN_BEGIN, begin),
            AuthCall::Login(aw::LOGIN_BEGIN, user_begin),
            AuthCall::Login(
                aw::LOGIN_COMPLETE,
                complete(b"code=abc&state=state-key", STATE),
            ),
            AuthCall::Login(
                aw::LOGIN_COMPLETE,
                complete(b"code=bad-code&state=state-key", STATE),
            ),
            AuthCall::Login(
                aw::LOGIN_COMPLETE,
                complete(b"error=access_denied&state=state-key", STATE),
            ),
            AuthCall::Login(
                aw::LOGIN_COMPLETE,
                complete(b"code=abc&state=state-key", b"junk"),
            ),
            AuthCall::Login(aw::LOGIN_CREDENTIAL, Vec::new()),
            outbound(None, Some(live), 30),
            outbound(None, Some(near), 30),
            outbound(None, Some(revoked), 30),
            outbound(None, Some(no_refresh), 30),
            outbound(None, Some(&b"junk"[..]), 30),
            outbound(None, None, 30),
            verify(&g),
            AuthCall::Refresh,
        ],
        server(b""),
    );
    // The login completes while the token endpoint is unreachable.
    wire += &golden::auth(
        plugin,
        CONNECTION,
        &[AuthCall::Login(
            aw::LOGIN_COMPLETE,
            complete(b"code=abc&state=state-key", STATE),
        )],
        down,
    );
    // Refused settings, and an older shape.
    for bad in [&br#"{}"#[..], br#"{"style":"nope"}"#, br#"{"verify":{"issuer":"x"}}"#, br#"not json"#, br#"{"verify":{"issuer":"https://as.example","jwks_url":"https://as.example/jwks"},"style":null,"settings":null,"credential":null}"#] {
        wire += &golden::auth(plugin, bad, &[], server(b""));
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

/// A grant pinned to [`CONNECTION`]'s server, as login.2.1's update states it: `fields` then the pin.
fn pinned(fields: &str) -> Vec<u8> {
    format!(
        r#"{{{fields},"issuer":"https://as.example","resource":"https://rs.example","token_endpoint":"https://as.example/token"}}"#
    )
    .into_bytes()
}

/// A transcript's crossings: each line's label, status and answer bytes.
fn crossings(wire: &str) -> Vec<(&str, u32, Vec<u8>)> {
    wire.lines()
        .map(|line| {
            let mut parts = line.splitn(3, ' ');
            let label = parts.next().expect("a label");
            let status: u32 = parts.next().and_then(|s| s.parse().ok()).expect("status");
            let hex = parts.next().unwrap_or("").as_bytes();
            let bytes: Vec<u8> = hex
                .chunks(2)
                .map(|pair| {
                    std::str::from_utf8(pair)
                        .ok()
                        .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                        .expect("hex")
                })
                .collect();
            (label, status, bytes)
        })
        .collect()
}

/// The status and answer of the crossing labelled `label`, which must be in `all`.
fn crossing<'w>(all: &'w [(&'w str, u32, Vec<u8>)], label: &str) -> (u32, &'w [u8]) {
    let (_, status, bytes) = all
        .iter()
        .find(|c| c.0 == label)
        .unwrap_or_else(|| panic!("no crossing {label}"));
    (*status, bytes.as_slice())
}

/// An outbound over a pinned held grant, through the exported adapter: a live grant is presented without a
/// FETCH; a near-expiry one is refreshed at the configured token endpoint and its update keeps the pin; a revoked
/// refresh token and a grant with none answer "connect again"; a legacy unpinned grant is refused.
#[test]
fn a_pinned_grant_crosses_the_wire() {
    let live = pinned(r#""access":"acc","refresh":"ref","expires_at":1800003600,"scope":"a b""#);
    let near = pinned(r#""access":"acc","refresh":"ref","expires_at":1800000010,"scope":"a b""#);
    let revoked = pinned(r#""access":"acc","refresh":"revoked","expires_at":1800000010"#);
    let no_refresh = pinned(r#""access":"acc","expires_at":1800000010"#);
    let unpinned: &[u8] = br#"{"access":"acc","refresh":"ref","expires_at":1800003600}"#;
    let wire = golden::auth(
        &busbar_auth_oauth::PLUGIN,
        CONNECTION,
        &[
            outbound(None, Some(live.as_slice()), 30),
            outbound(None, Some(near.as_slice()), 30),
            outbound(None, Some(revoked.as_slice()), 30),
            outbound(None, Some(no_refresh.as_slice()), 30),
            outbound(None, Some(unpinned), 30),
        ],
        server(b""),
    );
    let all = crossings(&wire);
    let (ok, refused, need) = (0, 1, 3);

    let (status, answer) = crossing(&all, "outbound.0");
    assert_eq!(status, ok, "{wire}");
    assert!(has(answer, b"Bearer acc"), "{wire}");
    assert!(
        !has(answer, br#""access""#),
        "a live grant is not updated: {wire}"
    );
    assert!(
        !wire.contains("outbound.0.1 "),
        "a live grant needs no FETCH: {wire}"
    );

    let (status, need_fetch) = crossing(&all, "outbound.1");
    assert_eq!(status, need, "{wire}");
    for part in [
        &b"https://as.example/token"[..],
        b"grant_type=refresh_token",
        b"refresh_token=ref",
        b"client_id=cid",
    ] {
        assert!(has(need_fetch, part), "{wire}");
    }
    let (status, answer) = crossing(&all, "outbound.1.1");
    assert_eq!(status, ok, "{wire}");
    for part in [
        &b"Bearer fresh"[..],
        br#""access":"fresh","refresh":"r2","expires_at":1800000600,"scope":"a b""#,
        br#""issuer":"https://as.example","resource":"https://rs.example","token_endpoint":"https://as.example/token""#,
    ] {
        assert!(has(answer, part), "{wire}");
    }

    let (status, need_fetch) = crossing(&all, "outbound.2");
    assert_eq!(status, need, "{wire}");
    assert!(has(need_fetch, b"refresh_token=revoked"), "{wire}");
    let (status, answer) = crossing(&all, "outbound.2.1");
    assert_eq!(status, refused, "{wire}");
    assert!(has(answer, b"no longer honours the connection"), "{wire}");

    let (status, answer) = crossing(&all, "outbound.3");
    assert_eq!(status, refused, "{wire}");
    assert!(has(answer, b"holds no refresh token"), "{wire}");

    let (status, answer) = crossing(&all, "outbound.4");
    assert_eq!(status, refused, "{wire}");
    assert!(has(answer, b"made for another resource"), "{wire}");
}
