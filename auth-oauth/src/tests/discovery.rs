// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A caller-connection that configures no authorization server discovers it at each BEGIN: the protected resource
//! metadata (RFC 9728) from the upstream's `Bearer` challenge or its well-known locations, the authorization server
//! metadata (RFC 8414, OpenID Connect Discovery), and its client (configured, re-used from the prior grant, a
//! Client ID Metadata Document, or a dynamic registration, RFC 7591). COMPLETE and every refresh then go to the
//! server and client BEGIN found, never to another.

use super::*;
use busbar_plugin_sdk::need::egress;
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
        r#"{{"access":"old","expires_at":9000,"scope":"read","issuer":"{AS}","resource":"{RESOURCE}","token_endpoint":"{AS}/token","client_id":"dyn-1","auth":"none","redirect_uri":"{HOST_CALLBACK}"}}"#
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
    assert!(io.calls()[3].header("authorization").is_empty());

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
    // RFC 6749 section 2.3.1: the form-encoded id and secret, joined by `:`, base64-encoded.
    let calls = io.calls();
    let token_call = &calls[2];
    assert_eq!(
        (token_call.method.as_str(), token_call.egress),
        ("POST", egress::OPEN_WEB)
    );
    assert_eq!(
        token_call.header("authorization"),
        vec![format!("Basic {}", base64_standard("pre-1:pre-secret")).into_bytes()]
    );
}

fn base64_standard(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(text)
}

/// The HTTP Basic value form-encodes the id and the secret before joining them (RFC 6749 section 2.3.1).
#[test]
fn the_basic_client_authentication_form_encodes_the_id_and_the_secret() {
    let value = crate::discover::basic("a b:c", b"s%e:c").unwrap();
    assert_eq!(
        credential_text(&value),
        format!("Basic {}", base64_standard("a%20b%3Ac:s%25e%3Ac"))
    );
}

/// Every discovery dial is a public document of the open web: the metadata GETs (no body, JSON asked for), the
/// registration POST and the code exchange at the discovered token endpoint. A configured connection's token
/// endpoint is a provider dial.
#[test]
fn discovery_dials_the_open_web_and_a_configured_token_endpoint_is_a_provider() {
    let io = registering(Script::new(5_000, ""), "dyn-1").reply(200, &[], OK_TOKEN);
    let (_, state) = run_begin(&io, DISCOVERED, &begin_with(&[])).unwrap();
    run_complete(&io, DISCOVERED, "code=c&state=state-key", &state).unwrap();
    let calls = io.calls();
    let seen: Vec<(&str, &str, u32)> = calls
        .iter()
        .map(|c| (c.method.as_str(), c.url.as_str(), c.egress))
        .collect();
    assert_eq!(
        seen,
        vec![
            (
                "GET",
                "http://localhost:7001/.well-known/oauth-protected-resource/api",
                egress::OPEN_WEB
            ),
            (
                "GET",
                "http://localhost:7002/.well-known/oauth-authorization-server/tenant1",
                egress::OPEN_WEB
            ),
            (
                "POST",
                "http://localhost:7002/tenant1/register",
                egress::OPEN_WEB
            ),
            (
                "POST",
                "http://localhost:7002/tenant1/token",
                egress::OPEN_WEB
            ),
        ]
    );
    for get in &calls[..2] {
        assert_eq!(get.header("accept"), vec![b"application/json".to_vec()]);
        assert!(get.header("content-type").is_empty());
    }
    assert_eq!(
        calls[2].header("content-type"),
        vec![b"application/json".to_vec()]
    );
    assert!(calls.iter().all(|c| c.header("authorization").is_empty()));
    assert!(io.posts()[..2].iter().all(|(_, body)| body.is_empty()));

    let configured = Script::new(5_000, "").reply(200, &[], OK_TOKEN);
    run_complete(&configured, CONNECTION, "code=c&state=state-key", STATE).unwrap();
    assert_eq!(
        (
            configured.calls()[0].method.as_str(),
            configured.calls()[0].egress
        ),
        ("POST", egress::PROVIDER)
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
        r#"{{"access":"old","refresh":"r","expires_at":1,"issuer":"{AS}","resource":"http://localhost:7001/other","token_endpoint":"{AS}/token","client_id":"dyn-1","auth":"none","redirect_uri":"{HOST_CALLBACK}"}}"#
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

/// BEGIN on one instance: its remembered registrations persist from one call to the next.
fn begin_on<I: Io>(io: &I, b: &Binding, begin: &Reply) -> Result<(String, String), Fail> {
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

/// COMPLETE on one instance.
fn complete_on(io: &Script, b: &Binding, query: &str, state: &str) -> Result<(), Fail> {
    block_on(connect::login(
        io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_COMPLETE, &complete_input(query, state)),
    ))
    .map(|_| ())
}

/// The protected resource metadata, the server metadata and a public registration of one discovered BEGIN.
fn registering(io: Script, client_id: &str) -> Script {
    io.reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .reply(201, &[], &format!(r#"{{"client_id":"{client_id}"}}"#))
        .draw([4; 32])
}

fn registrations(io: &Script) -> usize {
    urls(io)
        .iter()
        .filter(|url| url.ends_with("/register"))
        .count()
}

/// A token endpoint that fails for its own reasons (a 5xx) keeps the public client this instance remembered: the
/// next login re-uses it rather than registering again.
#[test]
fn a_failed_exchange_keeps_the_remembered_client() {
    let b = binding(DISCOVERED);
    let io = registering(Script::new(5_000, ""), "dyn-1")
        .reply(503, &[], "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        // Scripted only for a login that registers again.
        .reply(201, &[], r#"{"client_id":"dyn-2"}"#)
        .draw([4; 32]);
    let (_, state) = begin_on(&io, &b, &begin_with(&[])).unwrap();
    let fail = fail_of(complete_on(&io, &b, "code=c&state=state-key", &state));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UPSTREAM)
    );
    let (url, _) = begin_on(&io, &b, &begin_with(&[])).unwrap();
    assert_eq!(registrations(&io), 1);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("dyn-1")
    );
}

/// Only public registrations are remembered. A registration that issues a secret is not, so the next BEGIN on the
/// same instance registers again instead of presenting that client without its secret.
#[test]
fn a_confidential_registration_is_never_remembered() {
    let b = binding(DISCOVERED);
    let confidential = |io: Script, client_id: &str| {
        io.reply(200, &[], &prm(RESOURCE, AS, ""))
            .reply(
                200,
                &[],
                &server_metadata(
                    AS,
                    r#","token_endpoint_auth_methods_supported":["client_secret_post"]"#,
                ),
            )
            .reply(
                201,
                &[],
                &format!(
                    r#"{{"client_id":"{client_id}","client_secret":"shh","token_endpoint_auth_method":"client_secret_post"}}"#
                ),
            )
            .draw([1; 32])
    };
    let io = confidential(confidential(Script::new(5_000, ""), "conf-1"), "conf-2");
    let remembered = || {
        b.connection()
            .unwrap()
            .registered
            .lock()
            .unwrap()
            .remembered
            .len()
    };

    let (url, _) = begin_on(&io, &b, &begin_with(&[])).unwrap();
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("conf-1")
    );
    assert_eq!(remembered(), 0);

    let (url, _) = begin_on(&io, &b, &begin_with(&[])).unwrap();
    assert_eq!(registrations(&io), 2);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("conf-2")
    );
    assert_eq!(remembered(), 0);
}

/// A host whose first `/register` post yields once cooperatively so a second concurrent login can race into
/// `discover::client` before the first completes.
struct YieldingRegister<'a> {
    script: &'a Script,
    yielded_once: std::sync::atomic::AtomicBool,
}

impl<'a> YieldingRegister<'a> {
    fn new(script: &'a Script) -> Self {
        Self {
            script,
            yielded_once: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Io for YieldingRegister<'_> {
    fn now_s(&self) -> u64 {
        self.script.now_s()
    }

    fn sign_rs256(&self, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, Fail> {
        self.script.sign_rs256(pkcs8, msg)
    }

    fn random(&self, buf: &mut [u8]) -> Result<(), Fail> {
        self.script.random(buf)
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], Fail> {
        self.script.sha256(data)
    }

    async fn secret(&self, handle: SecretHandle) -> Result<SecureVec, NeedErr> {
        self.script.secret(handle).await
    }

    async fn post(&self, call: &TokenCall<'_>) -> Result<TokenReply, NeedErr> {
        if call.url.ends_with("/register") && !self.yielded_once.swap(true, Ordering::SeqCst) {
            let mut resumed = false;
            std::future::poll_fn(|cx| {
                if resumed {
                    std::task::Poll::Ready(())
                } else {
                    resumed = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
        }
        self.script.post(call).await
    }
}

fn join2<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = core::pin::pin!(a);
    let mut b = core::pin::pin!(b);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut out_a = None;
    let mut out_b = None;
    loop {
        if out_a.is_none() {
            if let std::task::Poll::Ready(v) = a.as_mut().poll(&mut cx) {
                out_a = Some(v);
            }
        }
        if out_b.is_none() {
            if let std::task::Poll::Ready(v) = b.as_mut().poll(&mut cx) {
                out_b = Some(v);
            }
        }
        match (out_a.take(), out_b.take()) {
            (Some(a), Some(b)) => return (a, b),
            (a, b) => {
                out_a = a;
                out_b = b;
            }
        }
    }
}

/// Two concurrent cache-miss logins that register with the same server for the same redirect URI coalesce on
/// the first public registration, sending 1 total registration POST instead of 2.
#[test]
fn concurrent_registrations_with_one_server_are_remembered_once() {
    let b = binding(DISCOVERED);
    let conn = b.connection().unwrap();
    let script = registering(Script::new(5_000, ""), "dyn-a");
    let other = registering(Script::new(5_000, ""), "dyn-b");
    let io_a = YieldingRegister::new(&script);
    let (res_a, res_b) = join2(
        connect::login(&io_a, conn, login_in(kind::LOGIN_BEGIN, &begin_with(&[]))),
        connect::login(&other, conn, login_in(kind::LOGIN_BEGIN, &begin_with(&[]))),
    );
    let LoginAnswer::Redirect { url: url_a, .. } = res_a.unwrap() else {
        panic!("expected redirect a");
    };
    let LoginAnswer::Redirect { url: url_b, .. } = res_b.unwrap() else {
        panic!("expected redirect b");
    };
    assert_eq!(registrations(&script) + registrations(&other), 1);
    assert_eq!(
        form::query_value(query_of(&url_a), "client_id").as_deref(),
        Some("dyn-a")
    );
    assert_eq!(
        form::query_value(query_of(&url_b), "client_id").as_deref(),
        Some("dyn-a")
    );
    assert_eq!(conn.registered.lock().unwrap().remembered.len(), 1);
    // The next login re-uses the client remembered first.
    let next = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .draw([4; 32]);
    let (url, _) = begin_on(&next, &b, &begin_with(&[])).unwrap();
    assert_eq!(registrations(&next), 0);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("dyn-a")
    );
}

#[test]
fn concurrent_confidential_registrations_stay_isolated() {
    let b = binding(DISCOVERED);
    let conn = b.connection().unwrap();
    let script_a = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .reply(
            201,
            &[],
            r#"{"client_id":"conf-a","client_secret":"secret-a","token_endpoint_auth_method":"client_secret_basic"}"#,
        )
        .draw([4; 32]);
    let script_b = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .reply(
            201,
            &[],
            r#"{"client_id":"conf-b","client_secret":"secret-b","token_endpoint_auth_method":"client_secret_basic"}"#,
        )
        .draw([5; 32]);
    let io_a = YieldingRegister::new(&script_a);
    let (res_a, res_b) = join2(
        connect::login(&io_a, conn, login_in(kind::LOGIN_BEGIN, &begin_with(&[]))),
        connect::login(
            &script_b,
            conn,
            login_in(kind::LOGIN_BEGIN, &begin_with(&[])),
        ),
    );
    let LoginAnswer::Redirect { url: url_a, .. } = res_a.unwrap() else {
        panic!("expected redirect a");
    };
    let LoginAnswer::Redirect { url: url_b, .. } = res_b.unwrap() else {
        panic!("expected redirect b");
    };
    assert_eq!(registrations(&script_a), 1);
    assert_eq!(registrations(&script_b), 1);
    assert_eq!(
        form::query_value(query_of(&url_a), "client_id").as_deref(),
        Some("conf-a")
    );
    assert_eq!(
        form::query_value(query_of(&url_b), "client_id").as_deref(),
        Some("conf-b")
    );
    assert_eq!(conn.registered.lock().unwrap().remembered.len(), 0);
}

#[test]
fn incompatible_fixed_endpoint_scope_is_refused_before_dynamic_registration() {
    let fixed_meta = server_metadata(AS, "").replace(
        &format!(r#""authorization_endpoint":"{AS}/authorize""#),
        &format!(r#""authorization_endpoint":"{AS}/authorize?scope=fixed""#),
    );
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &fixed_meta)
        .reply(201, &[], r#"{"client_id":"wasted"}"#)
        .draw([4; 32]);
    let fail = fail_of(run_begin(
        &io,
        DISCOVERED,
        &begin_with(&[(atag::L_SCOPE, "other")]),
    ));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UPSTREAM)
    );
    assert_eq!(
        registrations(&io),
        0,
        "no registration POST when endpoint scope conflicts"
    );
}

fn begin_with_supported_scopes(count: usize) -> Result<(String, String), Fail> {
    let mut listed: Vec<String> = (0..count).map(|i| format!(r#""s{i}""#)).collect();
    listed.push(r#""s0""#.to_owned());
    let io = Script::new(5_000, "")
        .reply(
            200,
            &[],
            &prm(
                RESOURCE,
                AS,
                &format!(r#","scopes_supported":[{}]"#, listed.join(",")),
            ),
        )
        .reply(200, &[], &server_metadata(AS, ""))
        .reply(201, &[], r#"{"client_id":"dyn-1"}"#)
        .draw([4; 32]);
    run_begin(&io, DISCOVERED, &begin_with(&[]))
}

#[test]
fn many_supported_scopes_are_joined_in_first_seen_order() {
    // The joined scope takes 58,889 bytes, leaving room for the other fields in sealed STATE.
    const SCOPES: usize = 10_000;
    let (url, _) = begin_with_supported_scopes(SCOPES).unwrap();
    let scope = form::query_value(query_of(&url), "scope").unwrap();
    assert!(scope.split(' ').eq((0..SCOPES).map(|i| format!("s{i}"))));
}

#[test]
fn begin_fails_when_supported_scopes_exceed_the_sealed_state_limit() {
    let fail = fail_of(begin_with_supported_scopes(12_000));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_LIMIT)
    );
}

/// RFC 9110 section 15.5.9 and RFC 6585 section 4: a metadata location that timed out or is rate limited may hold
/// a document; the login fails rather than reading it as absent (and falling back to the 2025-03-26 defaults).
#[test]
fn a_rate_limited_or_timed_out_metadata_answer_fails_the_login() {
    for status in [408, 429] {
        let io = Script::new(5_000, "")
            .reply(status, &[], "")
            // Scripted only for a login that takes the answer for "no document here".
            .reply(404, &[], "")
            .reply(404, &[], "")
            .reply(404, &[], "")
            .reply(404, &[], "")
            .reply(201, &[], r#"{"client_id":"legacy"}"#)
            .draw([5; 32]);
        let fail = fail_of(run_begin(&io, DISCOVERED, &begin_with(&[])));
        assert_eq!(
            (fail.status(), fail.code(), io.posts().len()),
            (Status::FAILED, failed::F_UPSTREAM, 1),
            "{status}"
        );
    }
}

/// RFC 9728 section 3.1: the well-known suffix goes between the host and the resource's path and query; only a
/// terminating slash directly after the host is removed. The root location is still read next.
#[test]
fn the_metadata_location_keeps_the_resource_path_its_trailing_slash_and_its_query() {
    const ROOT: &str = "http://localhost:7001/.well-known/oauth-protected-resource";
    for (resource, first) in [
        (
            "http://localhost:7001/api/",
            "http://localhost:7001/.well-known/oauth-protected-resource/api/",
        ),
        (
            "http://localhost:7001/api?v=1",
            "http://localhost:7001/.well-known/oauth-protected-resource/api?v=1",
        ),
        (
            "http://localhost:7001/?v=1",
            "http://localhost:7001/.well-known/oauth-protected-resource?v=1",
        ),
    ] {
        let config = DISCOVERED.replace(RESOURCE, resource);
        let io = Script::new(5_000, "")
            .reply(404, &[], "")
            .reply(404, &[], "")
            .reply(404, &[], "")
            .reply(404, &[], "")
            .reply(201, &[], r#"{"client_id":"legacy"}"#)
            .draw([5; 32]);
        let begun = run_begin(&io, &config, &begin_with(&[]));
        assert_eq!(
            urls(&io)[..2].to_vec(),
            vec![first.to_owned(), ROOT.to_owned()],
            "{resource}"
        );
        begun.unwrap();
    }
}

/// RFC 9110 section 11.6.1: one WWW-Authenticate value may hold several challenges. The `Bearer` one is found
/// wherever it stands (its scheme starts the value or follows a comma, never inside a quoted string), and only its
/// own parameters are read.
#[test]
fn the_bearer_challenge_is_found_among_several_and_reads_only_its_own_parameters() {
    use crate::discover::bearer_params;
    let pairs = |list: &[(&str, &str)]| {
        Some(
            list.iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        bearer_params(
            r#"DPoP algs="ES256 PS256", Bearer resource_metadata="http://localhost:7001/prm", scope="files:read""#
        ),
        pairs(&[
            ("resource_metadata", "http://localhost:7001/prm"),
            ("scope", "files:read")
        ])
    );
    assert_eq!(
        bearer_params(r#"Bearer scope="a b", DPoP algs="ES256""#),
        pairs(&[("scope", "a b")])
    );
    assert_eq!(
        bearer_params(r#"Basic realm="Bearer, scope=x", bearer Scope=y"#),
        pairs(&[("scope", "y")])
    );
    assert_eq!(bearer_params(r#"Basic realm="Bearer x""#), None);
    assert_eq!(
        bearer_params("Basic YWxhZGRpbjpvcGVu==, Bearer realm=r"),
        pairs(&[("realm", "r")])
    );
    assert_eq!(
        bearer_params(r#"Bearer realm="a", error="invalid_token""#),
        pairs(&[("realm", "a"), ("error", "invalid_token")])
    );
}

/// A client the server does not hold alone (a Client ID Metadata Document) is re-used from the caller's prior
/// grant only with a server whose current metadata states RFC 9207 `iss`; otherwise the client is chosen as a fresh
/// login chooses it, which here refuses (the mix-up defence).
#[test]
fn a_prior_grants_shared_client_is_reused_only_where_the_server_still_states_iss() {
    let config =
        discovered_with(r#""client_id_metadata_document":"https://client.example/busbar.json""#);
    let prior = format!(
        r#"{{"access":"old","expires_at":9000,"scope":"read","issuer":"{AS}","resource":"{RESOURCE}","token_endpoint":"{AS}/token","client_id":"https://client.example/busbar.json","auth":"none"}}"#
    );
    let records = [
        (
            atag::L_CHALLENGE,
            r#"Bearer resource_metadata="http://localhost:7001/.well-known/oauth-protected-resource/api""#,
        ),
        (atag::L_PRIOR_GRANT, prior.as_str()),
    ];
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(
            200,
            &[],
            &server_metadata(AS, r#","client_id_metadata_document_supported":true"#),
        )
        .draw([9; 32]);
    let fail = fail_of(run_begin(&io, &config, &begin_with(&records)));
    assert_eq!(
        (fail.status(), fail.code(), io.posts().len()),
        (Status::FAILED, failed::F_UPSTREAM, 2)
    );
}

/// RFC 9728 section 3.3: a published resource covers the configured one only on the same scheme, host and port,
/// and only through whole path segments; one with a query or a fragment covers nothing but itself.
#[test]
fn a_published_resource_covers_only_its_own_origin_and_whole_path_segments() {
    use crate::discover::covers;
    for (published, want) in [
        ("http://localhost:7001/api", true),
        ("http://localhost:7001", true),
        ("http://localhost:7001/", true),
        ("http://localhost:7001/ap", false),
        ("http://localhost:7001/api/v1", false),
        ("http://localhost:7001/api?x=1", false),
        ("http://localhost:7001/?x=1", false),
        ("http://localhost:7001/api#f", false),
        ("http://localhost:7001#f", false),
        ("http://localhost:7002/api", false),
        ("https://localhost:7001/api", false),
        ("http://127.0.0.1:7001/api", false),
        ("urn:example:api", false),
    ] {
        assert_eq!(covers(published, RESOURCE), want, "{published}");
    }
    assert!(covers(
        "http://localhost:7001/api",
        "http://localhost:7001/api/v1"
    ));
}

/// BEGIN records for the redirect URI `redirect`.
fn begin_at(redirect: &str) -> Reply {
    login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, redirect),
        (atag::L_STATE_KEY, "state-key"),
        (atag::L_NONCE, "nonce"),
    ])
}

/// A remembered public client is re-used only for the same issuer, token endpoint and redirect URI, and forgetting
/// one client of one issuer leaves every other.
#[test]
fn a_remembered_client_is_keyed_by_server_token_endpoint_and_redirect_uri() {
    let b = binding(DISCOVERED);
    let conn = b.connection().unwrap();
    let other_endpoint = server_metadata(AS, "").replace(
        &format!(r#""token_endpoint":"{AS}/token""#),
        &format!(r#""token_endpoint":"{AS}/token2""#),
    );
    for (redirect, metadata, client_id) in [
        (HOST_CALLBACK, server_metadata(AS, ""), "dyn-1"),
        ("https://other.example/cb", server_metadata(AS, ""), "dyn-2"),
        (HOST_CALLBACK, other_endpoint, "dyn-3"),
    ] {
        let io = Script::new(5_000, "")
            .reply(200, &[], &prm(RESOURCE, AS, ""))
            .reply(200, &[], &metadata)
            .reply(201, &[], &format!(r#"{{"client_id":"{client_id}"}}"#))
            .draw([4; 32]);
        let (url, _) = begin_on(&io, &b, &begin_at(redirect)).unwrap();
        assert_eq!(registrations(&io), 1, "{client_id}");
        assert_eq!(
            form::query_value(query_of(&url), "client_id").as_deref(),
            Some(client_id)
        );
    }
    assert_eq!(conn.registered.lock().unwrap().remembered.len(), 3);
    // The first key again: re-used.
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .draw([4; 32]);
    let (url, _) = begin_on(&io, &b, &begin_at(HOST_CALLBACK)).unwrap();
    assert_eq!(registrations(&io), 0);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("dyn-1")
    );
    // Forgetting is by issuer, token endpoint and client id together.
    let token_endpoint = format!("{AS}/token");
    crate::discover::forget(conn, "http://localhost:7003", &token_endpoint, "dyn-2");
    crate::discover::forget(conn, AS, &token_endpoint, "dyn-x");
    crate::discover::forget(conn, AS, &format!("{AS}/token2"), "dyn-1");
    assert_eq!(conn.registered.lock().unwrap().remembered.len(), 3);
    crate::discover::forget(conn, AS, &token_endpoint, "dyn-1");
    assert_eq!(conn.registered.lock().unwrap().remembered.len(), 2);
}

/// One instance remembers at most 32 registrations; the oldest is forgotten first.
#[test]
fn the_oldest_remembered_client_is_forgotten_first() {
    /// One BEGIN on `b` for `redirect`, registering `client_id` when one is given: (registrations, client used).
    fn begin(b: &Binding, redirect: &str, client_id: Option<&str>) -> (usize, String) {
        let mut io = Script::new(5_000, "")
            .reply(200, &[], &prm(RESOURCE, AS, ""))
            .reply(200, &[], &server_metadata(AS, ""));
        if let Some(id) = client_id {
            io = io.reply(201, &[], &format!(r#"{{"client_id":"{id}"}}"#));
        }
        let io = io.draw([4; 32]);
        let (url, _) = begin_on(&io, b, &begin_at(redirect)).unwrap();
        (
            registrations(&io),
            form::query_value(query_of(&url), "client_id").unwrap(),
        )
    }
    let b = binding(DISCOVERED);
    for i in 0..33 {
        let id = format!("dyn-{i}");
        assert_eq!(
            begin(
                &b,
                &format!("https://busbar.example/cb{i}"),
                Some(id.as_str())
            ),
            (1, id)
        );
    }
    assert_eq!(
        b.connection()
            .unwrap()
            .registered
            .lock()
            .unwrap()
            .remembered
            .len(),
        32
    );
    // cb1 is still remembered; cb0, the oldest, was forgotten and registers again.
    assert_eq!(
        begin(&b, "https://busbar.example/cb1", None),
        (0, "dyn-1".to_owned())
    );
    assert_eq!(
        begin(&b, "https://busbar.example/cb0", Some("dyn-new")),
        (1, "dyn-new".to_owned())
    );
}

/// Only a token endpoint refusing the client itself (invalid_client, HTTP 401) forgets a remembered public client;
/// an endpoint that was not reached keeps it. The COMPLETE refusal itself is unchanged.
#[test]
fn a_client_the_token_endpoint_refuses_is_forgotten_and_an_unreached_one_kept() {
    for (refusal, forgotten) in [
        (Some((400, r#"{"error":"invalid_client"}"#)), true),
        (Some((401, "")), true),
        (Some((400, r#"{"error":"invalid_request"}"#)), false),
        (None, false),
    ] {
        let b = binding(DISCOVERED);
        let io = registering(Script::new(5_000, ""), "dyn-1");
        let io = match refusal {
            Some((status, body)) => io.reply(status, &[], body),
            None => io.post_error(NeedErr::Denied),
        };
        let (_, state) = begin_on(&io, &b, &begin_with(&[])).unwrap();
        let fail = fail_of(complete_on(&io, &b, "code=c&state=state-key", &state));
        if refusal.is_some() {
            assert_eq!(
                (fail.status(), fail.code()),
                (Status::FAILED, failed::F_UPSTREAM),
                "{refusal:?}"
            );
        }
        assert_eq!(
            b.connection()
                .unwrap()
                .registered
                .lock()
                .unwrap()
                .remembered
                .is_empty(),
            forgotten,
            "{refusal:?}"
        );
    }
}

#[test]
fn a_step_up_replaces_a_refused_public_client_even_with_a_prior_grant() {
    let b = binding(DISCOVERED);
    let first = registering(Script::new(5_000, ""), "dyn-1").reply(200, &[], OK_TOKEN);
    let (_, state) = begin_on(&first, &b, &begin_with(&[])).unwrap();
    let callback = complete_input("code=first", &state);
    let answer = block_on(connect::login(
        &first,
        b.connection().unwrap(),
        login_in(kind::LOGIN_COMPLETE, &callback),
    ))
    .unwrap();
    let LoginAnswer::Grant(prior) = answer else {
        panic!("COMPLETE answers a grant");
    };
    let step_up = begin_with(&[(atag::L_PRIOR_GRANT, std::str::from_utf8(&prior).unwrap())]);
    let refused = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .draw([4; 32])
        .reply(400, &[], r#"{"error":"invalid_client"}"#);
    let (_, state) = begin_on(&refused, &b, &step_up).unwrap();
    assert!(complete_on(&refused, &b, "code=step-up", &state).is_err());

    let retry = registering(Script::new(5_000, ""), "dyn-2");
    let (url, _) = begin_on(&retry, &b, &step_up).unwrap();
    assert_eq!(registrations(&retry), 1);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("dyn-2")
    );
}

#[test]
fn a_step_up_replaces_a_public_client_refused_during_refresh() {
    let first = registering(Script::new(5_000, ""), "dyn-1").reply(
        200,
        &[],
        r#"{"access_token":"tok","token_type":"Bearer","expires_in":120,"refresh_token":"ref"}"#,
    );
    let (_, state) = run_begin(&first, DISCOVERED, &begin_with(&[])).unwrap();
    let prior = run_complete(&first, DISCOVERED, "code=first", &state).unwrap();
    let b = binding(DISCOVERED);
    let ask = ask_of(&b, grant_records(&[prior.as_bytes()], 121).as_bytes()).unwrap();
    let refused = Script::new(5_000, "").reply(400, &[], r#"{"error":"invalid_client"}"#);
    let fail = fail_of(block_on(mint::outbound(&refused, &b, ask)));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_DENIED)
    );

    let retry = registering(Script::new(5_000, ""), "dyn-2");
    let step_up = begin_with(&[(atag::L_PRIOR_GRANT, &prior)]);
    let (url, _) = begin_on(&retry, &b, &step_up).unwrap();
    assert_eq!(registrations(&retry), 1);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("dyn-2")
    );
}

#[test]
fn a_changed_discovery_issuer_pin_applies_to_pending_logins() {
    let io = registering(Script::new(5_000, ""), "dyn-1").reply(200, &[], OK_TOKEN);
    let (_, state) = run_begin(&io, DISCOVERED, &begin_with(&[])).unwrap();
    let pinned = discovered_with(r#""issuer":"http://localhost:7003""#);
    let fail = fail_of(run_complete(&io, &pinned, "code=c", &state));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, kind::SECURITY_CHECK)
    );
    assert_eq!(io.posts().len(), 3);
}

#[test]
fn a_changed_discovery_issuer_pin_applies_to_stored_grants() {
    let io = registering(Script::new(5_000, ""), "dyn-1").reply(200, &[], OK_TOKEN);
    let (_, state) = run_begin(&io, DISCOVERED, &begin_with(&[])).unwrap();
    let grant = run_complete(&io, DISCOVERED, "code=c", &state).unwrap();
    let pinned = discovered_with(r#""issuer":"http://localhost:7003""#);
    let ask = ask_of(
        &binding(&pinned),
        grant_records(&[grant.as_bytes()], 0).as_bytes(),
    )
    .unwrap();
    let fail = fail_of(mint_with(&io, &pinned, &ask));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_CONNECT_REQUIRED)
    );
    assert_eq!(io.posts().len(), 4);
}

/// The scope a discovered login asks for: core's L_SCOPE over the challenge's; the challenge's joined with the
/// prior grant's, each once; configured `scopes` over the metadata's `scopes_supported`. A protected resource that
/// names several authorization servers is served by the first.
#[test]
fn the_discovered_scope_follows_its_precedence_and_the_first_authorization_server_is_used() {
    /// A challenge naming the resource's metadata and `scope`.
    fn challenge(scope: &str) -> String {
        format!(
            r#"Bearer resource_metadata="http://localhost:7001/.well-known/oauth-protected-resource/api", scope="{scope}""#
        )
    }
    /// The scope one BEGIN asks for, and the authorization server metadata location it read first.
    fn scope_of(config: &str, prm_body: &str, records: &[(u16, &str)]) -> (Option<String>, String) {
        let io = Script::new(5_000, "")
            .reply(200, &[], prm_body)
            .reply(200, &[], &server_metadata(AS, ""))
            .reply(201, &[], r#"{"client_id":"dyn-1"}"#)
            .draw([4; 32]);
        let (url, _) = run_begin(&io, config, &begin_with(records)).unwrap();
        (
            form::query_value(query_of(&url), "scope"),
            urls(&io)[1].clone(),
        )
    }
    let supported = prm(RESOURCE, AS, r#","scopes_supported":["a","b"]"#);
    let core = challenge("files:read");
    let (scope, _) = scope_of(
        DISCOVERED,
        &supported,
        &[
            (atag::L_SCOPE, "core:s"),
            (atag::L_CHALLENGE, core.as_str()),
        ],
    );
    assert_eq!(scope.as_deref(), Some("core:s"));

    let prior = format!(
        r#"{{"access":"old","expires_at":9000,"scope":"read write","issuer":"{AS}","resource":"{RESOURCE}","token_endpoint":"{AS}/token","client_id":"dyn-1","auth":"none","redirect_uri":"{HOST_CALLBACK}"}}"#
    );
    let step_up = challenge("write admin");
    let (scope, _) = scope_of(
        DISCOVERED,
        &supported,
        &[
            (atag::L_CHALLENGE, step_up.as_str()),
            (atag::L_PRIOR_GRANT, prior.as_str()),
        ],
    );
    assert_eq!(scope.as_deref(), Some("read write admin"));

    let configured = discovered_with(r#""scopes":["x","y"]"#);
    let (scope, _) = scope_of(&configured, &supported, &[]);
    assert_eq!(scope.as_deref(), Some("x y"));
    let (scope, _) = scope_of(DISCOVERED, &supported, &[]);
    assert_eq!(scope.as_deref(), Some("a b"));

    let several = format!(
        r#"{{"resource":"{RESOURCE}","authorization_servers":["{AS}","http://localhost:7003"]}}"#
    );
    let (_, server_url) = scope_of(DISCOVERED, &several, &[]);
    assert_eq!(
        server_url,
        "http://localhost:7002/.well-known/oauth-authorization-server/tenant1"
    );
}

/// A prior grant's client with a secret (a formerly configured confidential client, its `client_id` since removed
/// from the config) is shared too: without RFC 9207 `iss` it is not re-used, and the login registers a client of
/// its own; with `iss` it is re-used.
#[test]
fn a_prior_grants_confidential_client_is_reused_only_where_the_server_states_iss() {
    let prior = format!(
        r#"{{"access":"old","expires_at":9000,"issuer":"{AS}","resource":"{RESOURCE}","token_endpoint":"{AS}/token","client_id":"pre-1","client_secret":"s","auth":"client_secret_basic","redirect_uri":"{HOST_CALLBACK}"}}"#
    );
    let records = [
        (
            atag::L_CHALLENGE,
            r#"Bearer resource_metadata="http://localhost:7001/.well-known/oauth-protected-resource/api""#,
        ),
        (atag::L_PRIOR_GRANT, prior.as_str()),
    ];
    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .reply(201, &[], r#"{"client_id":"dyn-own"}"#)
        .draw([9; 32]);
    let (url, _) = run_begin(&io, DISCOVERED, &begin_with(&records)).unwrap();
    assert_eq!(registrations(&io), 1);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("dyn-own")
    );

    let io = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(
            200,
            &[],
            &server_metadata(
                AS,
                r#","authorization_response_iss_parameter_supported":true"#,
            ),
        )
        .draw([9; 32]);
    let (url, _) = run_begin(&io, DISCOVERED, &begin_with(&records)).unwrap();
    assert_eq!(registrations(&io), 0);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("pre-1")
    );
}

#[test]
fn a_step_up_with_a_changed_or_absent_redirect_uri_registers_a_new_client() {
    let b = binding(DISCOVERED);
    let first = registering(Script::new(5_000, ""), "dyn-1").reply(
        200,
        &[],
        r#"{"access_token":"tok","token_type":"Bearer","expires_in":120,"refresh_token":"ref"}"#,
    );
    let (_, state) = begin_on(&first, &b, &begin_at(HOST_CALLBACK)).unwrap();
    let LoginAnswer::Grant(initial) = block_on(connect::login(
        &first,
        b.connection().unwrap(),
        login_in(
            kind::LOGIN_COMPLETE,
            &complete_input("code=first&state=state-key", &state),
        ),
    ))
    .unwrap() else {
        panic!("COMPLETE answers a grant");
    };
    let initial_text = std::str::from_utf8(&initial).unwrap();
    let initial_json: sonic_rs::Value = sonic_rs::from_str(initial_text).unwrap();
    assert_eq!(
        initial_json.get("redirect_uri").and_then(|v| v.as_str()),
        Some(HOST_CALLBACK)
    );

    // Refresh preserves `redirect_uri` in GRANT_UPDATE.
    let ask = ask_of(&b, grant_records(&[initial.as_slice()], 121).as_bytes()).unwrap();
    let refreshed_io = Script::new(5_000, "").reply(
        200,
        &[],
        r#"{"access_token":"tok2","token_type":"Bearer","expires_in":120,"refresh_token":"ref2"}"#,
    );
    let answer = mint_with(&refreshed_io, DISCOVERED, &ask).unwrap();
    let refreshed = answer.grant_update.unwrap();
    let refreshed_str = std::str::from_utf8(&refreshed).unwrap();
    let refreshed_json: sonic_rs::Value = sonic_rs::from_str(refreshed_str).unwrap();
    assert_eq!(
        refreshed_json.get("redirect_uri").and_then(|v| v.as_str()),
        Some(HOST_CALLBACK)
    );

    // Same redirect_uri on a fresh instance (empty remembered cache): reuses dyn-1.
    let same_uri = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &server_metadata(AS, ""))
        .draw([4; 32]);
    let mut same_records = begin_at(HOST_CALLBACK);
    same_records
        .put(atag::L_PRIOR_GRANT, refreshed.as_slice())
        .unwrap();
    let (url, _) = run_begin(&same_uri, DISCOVERED, &same_records).unwrap();
    assert_eq!(registrations(&same_uri), 0);
    assert_eq!(
        form::query_value(query_of(&url), "client_id").as_deref(),
        Some("dyn-1")
    );

    // Changed redirect_uri on the original instance (even with dyn-1 remembered for HOST_CALLBACK):
    // registers a new client dyn-2 for the new redirect_uri.
    let changed_callback = "https://public.example/v2/cb";
    let changed_io = registering(Script::new(5_000, ""), "dyn-2");
    let mut changed_records = begin_at(changed_callback);
    changed_records
        .put(atag::L_PRIOR_GRANT, refreshed.as_slice())
        .unwrap();
    let (url, _) = begin_on(&changed_io, &b, &changed_records).unwrap();
    assert_eq!(registrations(&changed_io), 1);
    let reg: sonic_rs::Value = sonic_rs::from_str(&changed_io.posts()[2].1).unwrap();
    assert_eq!(
        reg,
        sonic_rs::from_str::<sonic_rs::Value>(&format!(
            r#"{{"client_name":"Busbar","redirect_uris":["{changed_callback}"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"client_secret_basic","application_type":"web"}}"#
        ))
        .unwrap()
    );
    let query = query_of(&url);
    assert_eq!(
        form::query_value(query, "client_id").as_deref(),
        Some("dyn-2")
    );
    assert_eq!(
        form::query_value(query, "redirect_uri").as_deref(),
        Some(changed_callback)
    );

    // Prior grant with absent or empty redirect_uri: falls through to fresh registration.
    for extra in ["", r#","redirect_uri":"""#] {
        let legacy = format!(
            r#"{{"access":"old","expires_at":9000,"scope":"read","issuer":"{AS}","resource":"{RESOURCE}","token_endpoint":"{AS}/token","client_id":"dyn-legacy","auth":"none"{extra}}}"#
        );
        let io = registering(Script::new(5_000, ""), "dyn-3");
        let (url, _) = run_begin(
            &io,
            DISCOVERED,
            &begin_with(&[(atag::L_PRIOR_GRANT, &legacy)]),
        )
        .unwrap();
        assert_eq!(registrations(&io), 1, "{extra}");
        assert_eq!(
            form::query_value(query_of(&url), "client_id").as_deref(),
            Some("dyn-3"),
            "{extra}"
        );
    }

    // A pinned or unpinned grant carrying redirect_uri is rejected as a partial binding.
    for bad in [
        br#"{"access":"a","expires_at":9000,"redirect_uri":"https://public.example/cb"}"#.as_slice(),
        br#"{"access":"a","expires_at":9000,"issuer":"https://as.example","resource":"https://rs.example","token_endpoint":"https://as.example/token","redirect_uri":"https://public.example/cb"}"#,
    ] {
        assert!(Grant::decode_bound(bad).is_none());
    }
}

#[test]
fn missing_registration_endpoint_releases_the_next_login() {
    let b = binding(DISCOVERED);
    let metadata = server_metadata(AS, "")
        .replace(&format!(r#","registration_endpoint":"{AS}/register""#), "");
    let first = Script::new(5_000, "")
        .reply(200, &[], &prm(RESOURCE, AS, ""))
        .reply(200, &[], &metadata);
    let begin = begin_with(&[]);
    let fail = fail_of(begin_on(&first, &b, &begin));
    assert_eq!(fail.code(), failed::F_UPSTREAM);

    // All scripted replies are ready. A pending retry would wait forever on the first login.
    let next = registering(Script::new(5_000, ""), "dyn-recovered");
    let mut retry = core::pin::pin!(connect::login(
        &next,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &begin),
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        retry.as_mut().poll(&mut cx),
        Poll::Ready(Ok(LoginAnswer::Redirect { .. }))
    ));
    assert_eq!(registrations(&next), 1);
}
