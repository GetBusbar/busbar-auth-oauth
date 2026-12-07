// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A caller-connection that configures no authorization server discovers it at each BEGIN: the protected resource
//! metadata (RFC 9728) from the upstream's `Bearer` challenge or its well-known locations, the authorization server
//! metadata (RFC 8414, OpenID Connect Discovery), and its client (configured, re-used from the prior grant, a
//! Client ID Metadata Document, or a dynamic registration, RFC 7591). COMPLETE and every refresh then go to the
//! server and client BEGIN found, never to another.

use super::*;
use sonic_rs::JsonValueTrait;

const RESOURCE: &str = "http://localhost:7001/api";
const AS: &str = "http://localhost:7002/tenant1";

/// A discovered connection: no issuer, endpoints or client configured.
const DISCOVERED: &str = r#"{"style":"caller-connection","settings":{
    "resource":"http://localhost:7001/api","redirect_uri":"https://busbar.example/cb"}}"#;

fn discovered_with(extra: &str) -> String {
    DISCOVERED.replace(
        r#""redirect_uri":"https://busbar.example/cb""#,
        &format!(r#""redirect_uri":"https://busbar.example/cb",{extra}"#),
    )
}

fn prm(resource: &str, server: &str, scopes: &str) -> String {
    format!(r#"{{"resource":"{resource}","authorization_servers":["{server}"]{scopes}}}"#)
}

fn server_metadata(issuer: &str, extra: &str) -> String {
    format!(
        r#"{{"issuer":"{issuer}","authorization_endpoint":"{issuer}/authorize","token_endpoint":"{issuer}/token","registration_endpoint":"{issuer}/register","response_types_supported":["code"],"code_challenge_methods_supported":["S256"]{extra}}}"#
    )
}

fn begin_with(records: &[(u16, &str)]) -> Reply {
    let mut all = vec![
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, HOST_CALLBACK),
        (atag::L_STATE_KEY, "state-key"),
        (atag::L_NONCE, "nonce"),
    ];
    all.extend_from_slice(records);
    login_records(&all)
}

fn run_begin(io: &Script, config: &str, begin: &Reply) -> Result<(String, String), Fail> {
    let b = binding(config);
    match block_on(connect::login(
        io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, begin),
    ))? {
        LoginAnswer::Redirect { url, state } => {
            Ok((url, String::from_utf8(state.to_vec()).unwrap()))
        }
        LoginAnswer::Grant(_) => panic!("BEGIN answers a redirect"),
    }
}

fn run_complete(io: &Script, config: &str, query: &str, state: &str) -> Result<String, Fail> {
    let b = binding(config);
    match block_on(connect::login(
        io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_COMPLETE, &complete_input(query, state)),
    ))? {
        LoginAnswer::Grant(grant) => Ok(String::from_utf8(grant.to_vec()).unwrap()),
        LoginAnswer::Redirect { .. } => panic!("COMPLETE answers a grant"),
    }
}

fn urls(io: &Script) -> Vec<String> {
    io.posts().into_iter().map(|(url, _)| url).collect()
}

fn query_of(url: &str) -> &str {
    url.split_once('?').unwrap().1
}

#[test]
fn a_discovered_connection_reads_the_challenge_registers_completes_and_refreshes_at_the_server_it_found(
) {
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        // The issuer has a path: RFC 8414's path-inserted location first, then OpenID Connect's.
        .reply(404, &[], "")
        .reply(
            200,
            &[],
            &server_metadata(
                AS,
                r#","token_endpoint_auth_methods_supported":["none"],"authorization_response_iss_parameter_supported":true"#,
            ),
        )
        .reply(201, &[], r#"{"client_id":"dyn-1","client_name":"Busbar"}"#)
        .draw([7; 32])
        .reply(200, &[], OK_TOKEN)
        .reply(200, &[], r#"{"access_token":"tok2","token_type":"Bearer","expires_in":120,"refresh_token":"r2"}"#);
    let begin = begin_with(&[(
        atag::L_CHALLENGE,
        r#"Bearer resource_metadata="http://localhost:7001/custom/prm.json", scope="files:read""#,
    )]);
    let (url, state) = run_begin(&io, DISCOVERED, &begin).unwrap();
    assert_eq!(
        urls(&io),
        vec![
            "http://localhost:7001/custom/prm.json".to_owned(),
            "http://localhost:7002/.well-known/oauth-authorization-server/tenant1".to_owned(),
            "http://localhost:7002/.well-known/openid-configuration/tenant1".to_owned(),
            "http://localhost:7002/tenant1/register".to_owned(),
        ]
    );
    let registration: sonic_rs::Value = sonic_rs::from_str(&io.posts()[3].1).unwrap();
    assert_eq!(
        registration,
        sonic_rs::from_str::<sonic_rs::Value>(&format!(
            r#"{{"client_name":"Busbar","redirect_uris":["{HOST_CALLBACK}"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","application_type":"web"}}"#
        ))
        .unwrap()
    );
    assert!(url.starts_with("http://localhost:7002/tenant1/authorize?response_type=code&"));
    let query = query_of(&url);
    assert_eq!(
        form::query_value(query, "client_id").as_deref(),
        Some("dyn-1")
    );
    assert_eq!(
        form::query_value(query, "scope").as_deref(),
        Some("files:read")
    );
    assert_eq!(
        form::query_value(query, "resource").as_deref(),
        Some(RESOURCE)
    );
    assert_eq!(
        form::query_value(query, "redirect_uri").as_deref(),
        Some(HOST_CALLBACK)
    );
    assert_eq!(
        form::query_value(query, "code_challenge_method").as_deref(),
        Some("S256")
    );

    // The server promised RFC 9207 `iss`: an answer without it, or naming another issuer, is a security check.
    for query in [
        "code=c&state=state-key".to_owned(),
        "code=c&state=state-key&iss=http%3A%2F%2Flocalhost%3A7002%2Ftenant1%2F".to_owned(),
    ] {
        let fail = fail_of(run_complete(&io, DISCOVERED, &query, &state));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, kind::SECURITY_CHECK),
            "{query}"
        );
    }
    assert_eq!(io.posts().len(), 4, "a refused callback sends nothing");

    let grant = run_complete(
        &io,
        DISCOVERED,
        "code=c&state=state-key&iss=http%3A%2F%2Flocalhost%3A7002%2Ftenant1",
        &state,
    )
    .unwrap();
    let (token_url, body) = io.posts()[4].clone();
    assert_eq!(token_url, "http://localhost:7002/tenant1/token");
    assert_eq!(
        form::query_value(&body, "grant_type").as_deref(),
        Some("authorization_code")
    );
    assert_eq!(
        form::query_value(&body, "client_id").as_deref(),
        Some("dyn-1")
    );
    assert_eq!(
        form::query_value(&body, "resource").as_deref(),
        Some(RESOURCE)
    );
    assert_eq!(
        form::query_value(&body, "code_verifier").unwrap(),
        b64url(&[7; 32])
    );
    assert_eq!(form::query_value(&body, "client_secret"), None);
    // The grant keeps the server and client it came from, and (the token answer stating none) the scope asked for.
    let held: sonic_rs::Value = sonic_rs::from_str(&grant).unwrap();
    for (key, want) in [
        ("token_endpoint", "http://localhost:7002/tenant1/token"),
        ("client_id", "dyn-1"),
        ("auth", "none"),
        ("resource", RESOURCE),
        ("issuer", AS),
        ("scope", "files:read"),
    ] {
        assert_eq!(held.get(key).and_then(|v| v.as_str()), Some(want), "{key}");
    }

    // A refresh goes to that token endpoint with that client, never to a configured one.
    let with_refresh = grant.replace(r#""access":"tok""#, r#""access":"tok","refresh":"r1""#);
    let ask = ask_of(
        &binding(DISCOVERED),
        grant_records(&[with_refresh.as_bytes()], 100_000).as_bytes(),
    )
    .unwrap();
    let answer = mint_with(&io, DISCOVERED, &ask).unwrap();
    let (refresh_url, refresh_body) = io.posts()[5].clone();
    assert_eq!(refresh_url, "http://localhost:7002/tenant1/token");
    assert_eq!(
        form::query_value(&refresh_body, "grant_type").as_deref(),
        Some("refresh_token")
    );
    assert_eq!(
        form::query_value(&refresh_body, "refresh_token").as_deref(),
        Some("r1")
    );
    assert_eq!(
        form::query_value(&refresh_body, "client_id").as_deref(),
        Some("dyn-1")
    );
    assert_eq!(
        form::query_value(&refresh_body, "resource").as_deref(),
        Some(RESOURCE)
    );
    let update = String::from_utf8(answer.grant_update.clone().unwrap().to_vec()).unwrap();
    assert!(update.contains(r#""token_endpoint":"http://localhost:7002/tenant1/token""#));
    assert!(update.contains(r#""client_id":"dyn-1""#));
}

#[test]
fn without_a_challenge_the_path_then_the_root_metadata_is_read_and_a_metadata_document_client_is_used(
) {
    let io = Script::new(5_000, "")
        .reply(404, &[], "")
        .reply(
            200,
            &[],
            &prm(
                "http://localhost:7001",
                "http://localhost:7002",
                r#","scopes_supported":["a","b"]"#,
            ),
        )
        .reply(404, &[], "")
        .reply(
            200,
            &[],
            &server_metadata(
                "http://localhost:7002",
                r#","client_id_metadata_document_supported":true,"authorization_response_iss_parameter_supported":true"#,
            ),
        )
        .draw([3; 32]);
    let config =
        discovered_with(r#""client_id_metadata_document":"https://client.example/busbar.json""#);
    let (url, _) = run_begin(&io, &config, &begin_with(&[])).unwrap();
    assert_eq!(
        urls(&io),
        vec![
            "http://localhost:7001/.well-known/oauth-protected-resource/api".to_owned(),
            "http://localhost:7001/.well-known/oauth-protected-resource".to_owned(),
            "http://localhost:7002/.well-known/oauth-authorization-server".to_owned(),
            "http://localhost:7002/.well-known/openid-configuration".to_owned(),
        ],
        "no registration: the server takes the client metadata document"
    );
    let query = query_of(&url);
    assert_eq!(
        form::query_value(query, "client_id").as_deref(),
        Some("https://client.example/busbar.json")
    );
    // The resource indicator is the metadata's `resource`, exactly as published (an origin covers its paths).
    assert_eq!(
        form::query_value(query, "resource").as_deref(),
        Some("http://localhost:7001")
    );
    assert_eq!(form::query_value(query, "scope").as_deref(), Some("a b"));
}

#[test]
fn an_upstream_with_no_metadata_at_all_is_reached_with_the_default_endpoints_at_its_origin() {
    let io = Script::new(5_000, "")
        .reply(404, &[], "")
        .reply(404, &[], "")
        .reply(404, &[], "")
        .reply(404, &[], "")
        .reply(201, &[], r#"{"client_id":"legacy"}"#)
        .draw([5; 32]);
    let (url, _) = run_begin(&io, DISCOVERED, &begin_with(&[])).unwrap();
    assert_eq!(
        urls(&io),
        vec![
            "http://localhost:7001/.well-known/oauth-protected-resource/api".to_owned(),
            "http://localhost:7001/.well-known/oauth-protected-resource".to_owned(),
            "http://localhost:7001/.well-known/oauth-authorization-server".to_owned(),
            "http://localhost:7001/.well-known/openid-configuration".to_owned(),
            "http://localhost:7001/register".to_owned(),
        ]
    );
    assert!(url.starts_with("http://localhost:7001/authorize?"));
    let query = query_of(&url);
    assert_eq!(
        form::query_value(query, "client_id").as_deref(),
        Some("legacy")
    );
    assert_eq!(
        form::query_value(query, "resource").as_deref(),
        Some(RESOURCE)
    );
    assert_eq!(form::query_value(query, "scope"), None);
}

#[test]
fn a_step_up_joins_the_granted_scope_and_reuses_the_client_registered_with_the_same_server() {
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .draw([9; 32]);
    let prior = format!(
        r#"{{"access":"old","expires_at":9000,"scope":"read","issuer":"{AS}","resource":"{RESOURCE}","token_endpoint":"{AS}/token","client_id":"dyn-1","auth":"none"}}"#
    );
    let begin = begin_with(&[
        (
            atag::L_CHALLENGE,
            r#"Bearer error="insufficient_scope", scope="write", resource_metadata="http://localhost:7001/.well-known/oauth-protected-resource/api""#,
        ),
        (atag::L_PRIOR_GRANT, prior.as_str()),
    ]);
    let (url, _) = run_begin(&io, DISCOVERED, &begin).unwrap();
    assert_eq!(
        io.posts().len(),
        2,
        "the prior client is used: no registration"
    );
    let query = query_of(&url);
    assert_eq!(
        form::query_value(query, "client_id").as_deref(),
        Some("dyn-1")
    );
    assert_eq!(
        form::query_value(query, "scope").as_deref(),
        Some("read write")
    );

    // The same prior grant from another server registers anew: a client is never presented to another server.
    let other = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, "http://localhost:7003", ""))
        .reply(200, &[], &server_metadata("http://localhost:7003", ""))
        .reply(201, &[], r#"{"client_id":"dyn-2"}"#)
        .draw([9; 32]);
    let (url, _) = run_begin(&other, DISCOVERED, &begin).unwrap();
    assert_eq!(
        urls(&other).last().map(String::as_str),
        Some("http://localhost:7003/register")
    );
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("dyn-2")
    );
}

#[test]
fn a_registered_or_configured_secret_client_authenticates_as_registered() {
    // A registration that issues a secret for client_secret_post: the secret rides in the token form.
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(
            200,
            &[],
            &server_metadata(AS, r#","token_endpoint_auth_methods_supported":["client_secret_post"]"#),
        )
        .reply(
            201,
            &[],
            r#"{"client_id":"conf-1","client_secret":"shh","token_endpoint_auth_method":"client_secret_post"}"#,
        )
        .draw([1; 32])
        .reply(200, &[], OK_TOKEN);
    let challenge = [(
        atag::L_CHALLENGE,
        r#"Bearer resource_metadata="http://localhost:7001/.well-known/oauth-protected-resource/api""#,
    )];
    let (_, state) = run_begin(&io, DISCOVERED, &begin_with(&challenge)).unwrap();
    let registration: sonic_rs::Value = sonic_rs::from_str(&io.posts()[2].1).unwrap();
    assert_eq!(
        registration
            .get("token_endpoint_auth_method")
            .and_then(|v| v.as_str()),
        Some("client_secret_post")
    );
    run_complete(&io, DISCOVERED, "code=c&state=state-key", &state).unwrap();
    let body = io.posts()[3].1.clone();
    assert_eq!(
        form::query_value(&body, "client_id").as_deref(),
        Some("conf-1")
    );
    assert_eq!(
        form::query_value(&body, "client_secret").as_deref(),
        Some("shh")
    );

    // A pre-registered client with the instance credential as its secret, sent with HTTP Basic by default: neither
    // the secret nor the client id is in the form.
    let config = discovered_with(r#""client_id":"pre-1","issuer":"http://localhost:7002/tenant1""#)
        .replace(
            r#""style":"caller-connection""#,
            r#""style":"caller-connection","credential":{"$secret":1}"#,
        );
    let io = Script::new(5_000, "pre-secret")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(
            200,
            &[],
            &server_metadata(
                AS,
                r#","token_endpoint_auth_methods_supported":["client_secret_basic"],"authorization_response_iss_parameter_supported":true"#,
            ),
        )
        .draw([2; 32])
        .reply(200, &[], OK_TOKEN);
    let (url, state) = run_begin(&io, &config, &begin_with(&challenge)).unwrap();
    assert_eq!(io.posts().len(), 2, "a configured client registers nothing");
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("pre-1")
    );
    run_complete(
        &io,
        &config,
        "code=c&state=state-key&iss=http%3A%2F%2Flocalhost%3A7002%2Ftenant1",
        &state,
    )
    .unwrap();
    let body = io.posts()[2].1.clone();
    assert_eq!(form::query_value(&body, "client_secret"), None);
    assert_eq!(form::query_value(&body, "client_id"), None);
    assert_eq!(
        form::query_value(&body, "grant_type").as_deref(),
        Some("authorization_code")
    );
}

#[test]
fn discovery_refuses_a_foreign_resource_a_foreign_issuer_no_pkce_and_no_usable_client_before_any_redirect(
) {
    let challenge = [(
        atag::L_CHALLENGE,
        r#"Bearer resource_metadata="http://localhost:7001/.well-known/oauth-protected-resource/api""#,
    )];
    let refused = |replies: &[(u16, String)]| {
        let mut io = Script::new(5_000, "");
        for (status, body) in replies {
            io = io.reply(*status, &[], body);
        }
        // No draw is scripted: a refusal mints no PKCE pair.
        (
            fail_of(run_begin(&io, DISCOVERED, &begin_with(&challenge))),
            io.posts().len(),
        )
    };
    // RFC 9728 section 3.3: metadata for another resource.
    let (fail, calls) = refused(&[(200, prm("http://localhost:7001/other", AS, ""))]);
    assert_eq!(
        (fail.status(), fail.code(), calls),
        (Status::REFUSED, kind::SECURITY_CHECK, 1)
    );
    let (fail, _) = refused(&[(200, prm("https://elsewhere.example/api", AS, ""))]);
    assert_eq!(fail.code(), kind::SECURITY_CHECK);
    // RFC 8414 section 3.3: metadata naming another issuer.
    let (fail, calls) = refused(&[
        (200, prm(RESOURCE, AS, "")),
        (200, server_metadata("http://localhost:7002/tenant2", "")),
    ]);
    assert_eq!((fail.code(), calls), (kind::SECURITY_CHECK, 2));
    // No PKCE S256.
    let (fail, _) = refused(&[
        (200, prm(RESOURCE, AS, "")),
        (
            200,
            server_metadata(AS, "").replace(r#","code_challenge_methods_supported":["S256"]"#, ""),
        ),
    ]);
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UPSTREAM)
    );
    // No registration endpoint, no configured client, no metadata document support.
    let (fail, calls) = refused(&[
        (200, prm(RESOURCE, AS, "")),
        (
            200,
            server_metadata(AS, "")
                .replace(&format!(r#","registration_endpoint":"{AS}/register""#), ""),
        ),
    ]);
    assert_eq!(
        (fail.status(), fail.code(), calls),
        (Status::FAILED, failed::F_UPSTREAM, 2)
    );
    // A plaintext authorization server off loopback.
    let (fail, calls) = refused(&[(200, prm(RESOURCE, "http://as.example", ""))]);
    assert_eq!((fail.status(), calls), (Status::FAILED, 1));
}

#[test]
fn a_discovered_connection_takes_a_secret_only_with_its_client_and_states_its_resource_as_its_endpoint(
) {
    let binding_of = |config: &str| migrate::settle(config.as_bytes()).map(|s| s.bag().to_vec());
    let secret_alone = DISCOVERED.replace(
        r#""style":"caller-connection""#,
        r#""style":"caller-connection","credential":{"$secret":1}"#,
    );
    let fail = fail_of(binding_of(&secret_alone));
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().contains("credential"));
    let plaintext_document =
        discovered_with(r#""client_id_metadata_document":"http://client.example/c.json""#);
    let fail = fail_of(binding_of(&plaintext_document));
    assert!(fail.text().contains("client_id_metadata_document"));
    let off_loopback = DISCOVERED.replace("http://localhost:7001/api", "http://rs.example/api");
    let fail = fail_of(binding_of(&off_loopback));
    assert!(fail.text().contains("settings.resource"));
    let configured = binding(DISCOVERED);
    assert_eq!(configured.endpoints(), vec![RESOURCE]);
}

/// Review findings H1, M1, M2, M3, L1, L2, L5: a configured client is presented only to its pinned issuer; a client
/// the server does not hold alone needs RFC 9207 `iss`; a challenge's metadata on another origin is not trusted;
/// a named metadata document that is missing refuses; a public registration is re-used; a refresh is for the
/// configured resource only; an issuer with a query is not usable.
#[test]
fn discovery_presents_shared_clients_only_where_they_are_safe() {
    // H1: a pre-registered client needs its issuer pinned, and is never presented to another server.
    let unpinned = discovered_with(r#""client_id":"pre-1""#).replace(
        r#""style":"caller-connection""#,
        r#""style":"caller-connection","credential":{"$secret":1}"#,
    );
    let fail = fail_of(migrate::settle(unpinned.as_bytes()));
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().contains("settings.issuer"), "{}", fail.text());
    let pinned = unpinned.replace(
        r#""client_id":"pre-1""#,
        r#""client_id":"pre-1","issuer":"http://localhost:7002/tenant1""#,
    );
    let io = Script::new(5_000, "pre-secret").reply(
        200,
        &[],
        &prm(RESOURCE, "http://localhost:7666", ""),
    );
    let challenge = [(
        atag::L_CHALLENGE,
        r#"Bearer resource_metadata="http://localhost:7001/.well-known/oauth-protected-resource/api""#,
    )];
    let fail = fail_of(run_begin(&io, &pinned, &begin_with(&challenge)));
    assert_eq!((fail.code(), io.posts().len()), (kind::SECURITY_CHECK, 1));

    // M1: a metadata-document client goes only to a server that states `iss`.
    let config =
        discovered_with(r#""client_id_metadata_document":"https://client.example/busbar.json""#);
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(
            200,
            &[],
            &server_metadata(AS, r#","client_id_metadata_document_supported":true"#),
        );
    let fail = fail_of(run_begin(&io, &config, &begin_with(&challenge)));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UPSTREAM)
    );

    // M2: a challenge naming metadata on another origin is ignored; the well-known locations are read.
    // M3: the public client registered by the first login is re-used by the second.
    let b = binding(DISCOVERED);
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .reply(201, &[], r#"{"client_id":"dyn-9"}"#)
        .draw([4; 32])
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .draw([4; 32]);
    let foreign = [(
        atag::L_CHALLENGE,
        r#"Bearer resource_metadata="http://localhost:7666/.well-known/oauth-protected-resource/api""#,
    )];
    for _ in 0..2 {
        block_on(connect::login(
            &io,
            b.connection().unwrap(),
            login_in(kind::LOGIN_BEGIN, &begin_with(&foreign)),
        ))
        .unwrap();
    }
    assert_eq!(
        urls(&io),
        vec![
            "http://localhost:7001/.well-known/oauth-protected-resource/api".to_owned(),
            "http://localhost:7002/.well-known/oauth-authorization-server/tenant1".to_owned(),
            "http://localhost:7002/tenant1/register".to_owned(),
            "http://localhost:7001/.well-known/oauth-protected-resource/api".to_owned(),
            "http://localhost:7002/.well-known/oauth-authorization-server/tenant1".to_owned(),
        ]
    );

    // L1: the metadata the challenge names is missing: refused, never taken for a 2025-03-26 server.
    let io = Script::new(5_000, "").reply(404, &[], "");
    let fail = fail_of(run_begin(&io, DISCOVERED, &begin_with(&challenge)));
    assert_eq!((fail.status(), io.posts().len()), (Status::FAILED, 1));

    // L5: an authorization server identifier with a query is not usable.
    let io =
        Script::new(5_000, "").reply(200, &[], &prm(RESOURCE, "http://localhost:7002/t?x=1", ""));
    let fail = fail_of(run_begin(&io, DISCOVERED, &begin_with(&challenge)));
    assert_eq!((fail.status(), io.posts().len()), (Status::FAILED, 1));

    // L2: a held grant made for another resource is never refreshed.
    let held = format!(
        r#"{{"access":"old","refresh":"r","expires_at":1,"issuer":"{AS}","resource":"http://localhost:7001/other","token_endpoint":"{AS}/token","client_id":"dyn-1","auth":"none"}}"#
    );
    let ask = ask_of(
        &binding(DISCOVERED),
        grant_records(&[held.as_bytes()], 0).as_bytes(),
    )
    .unwrap();
    let io = Script::new(5_000, "");
    let fail = fail_of(mint_with(&io, DISCOVERED, &ask));
    assert_eq!(fail.code(), refused::R_CONNECT_REQUIRED);
    assert!(io.posts().is_empty());
}
