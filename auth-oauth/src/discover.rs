// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Dynamic OAuth authorization-server discovery (RFC 9728, RFC 8414, OpenID Connect Discovery, RFC 7591, RFC 8707).
//! All fetched URLs use `egress::OPEN_WEB`; refusals never echo URLs or secret values.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::Deny;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{self, ClientAuth, Connection};
use crate::connect::Found as Held;
use crate::io::{credential_text, scrub_stack, Io, TokenCall};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenAuth {
    None,
    Secret(ClientAuth),
}

impl TokenAuth {
    pub(crate) const fn word(self) -> &'static str {
        match self {
            TokenAuth::None => "none",
            TokenAuth::Secret(auth) => auth.word(),
        }
    }

    pub(crate) fn from_word(word: &str) -> Option<TokenAuth> {
        if word == "none" {
            return Some(TokenAuth::None);
        }
        ClientAuth::from_word(word).map(TokenAuth::Secret)
    }
}

pub(crate) struct Client {
    pub id: String,
    pub secret: Option<SecureVec>,
    pub auth: TokenAuth,
}

pub(crate) struct Found {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub resource: String,
    pub client: Client,
    pub scope: Option<String>,
    pub iss_required: bool,
}

pub(crate) struct Ask<'a> {
    pub redirect_uri: &'a str,
    pub scope: Option<&'a str>,
    pub challenge: Option<&'a str>,
    pub prior_scope: Option<&'a str>,
    pub prior_found: Option<&'a Held>,
}

const JSON_HEADERS: &[(&str, &[u8])] = &[
    ("accept", b"application/json"),
    ("accept-encoding", b"identity"),
];
const REGISTER_HEADERS: &[(&str, &[u8])] = &[
    ("content-type", b"application/json"),
    ("accept", b"application/json"),
    ("accept-encoding", b"identity"),
];
const CLIENT_NAME: &str = "Busbar";
const PRM: &str = "/.well-known/oauth-protected-resource";
const OAUTH_AS: &str = "/.well-known/oauth-authorization-server";
const OPENID: &str = "/.well-known/openid-configuration";

#[derive(Deserialize)]
struct ResourceMetadata {
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    authorization_servers: Option<Vec<String>>,
    #[serde(default)]
    scopes_supported: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
struct ServerMetadata {
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    client_id_metadata_document_supported: Option<bool>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: Option<bool>,
}

#[derive(Serialize)]
struct Registration<'a> {
    client_name: &'a str,
    redirect_uris: [&'a str; 1],
    grant_types: [&'a str; 2],
    response_types: [&'a str; 1],
    token_endpoint_auth_method: &'a str,
    application_type: &'a str,
}

#[derive(Deserialize)]
struct Registered<'a> {
    #[serde(borrow)]
    client_id: &'a str,
    #[serde(default, borrow)]
    client_secret: Option<&'a str>,
    #[serde(default, borrow)]
    token_endpoint_auth_method: Option<&'a str>,
}

fn upstream(what: &'static str) -> Fail {
    Fail::failed_because(failed::F_UPSTREAM, what)
}

fn security(what: &'static str) -> Fail {
    Deny::SecurityCheck.because(what)
}

pub(crate) fn usable(url: &str) -> bool {
    config::oauth_endpoint(url).is_ok() && !config::plaintext_off_loopback(url)
}

fn origin(url: &Url) -> Option<String> {
    let origin = url.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

fn path_of(url: &Url) -> &str {
    url.path().trim_end_matches('/')
}

// RFC 9728 §3.3: `published` covers `configured` if equal or same-origin whole-segment path prefix.
pub(crate) fn covers(published: &str, configured: &str) -> bool {
    if published == configured {
        return true;
    }
    let (Ok(p), Ok(c)) = (Url::parse(published), Url::parse(configured)) else {
        return false;
    };
    if p.query().is_some() || p.fragment().is_some() || origin(&p).is_none() {
        return false;
    }
    if origin(&p) != origin(&c) {
        return false;
    }
    let (pp, cp) = (path_of(&p), path_of(&c));
    pp.is_empty()
        || cp == pp
        || cp
            .strip_prefix(pp)
            .is_some_and(|rest| rest.starts_with('/'))
}

// Parse RFC 9110 §11.2 / §11.6.1 `Bearer` auth-params from a possibly multi-challenge header value.
pub(crate) fn bearer_params(challenge: &str) -> Option<Vec<(String, String)>> {
    let space = |c: char| c.is_ascii_whitespace();
    let mut rest = challenge;
    let mut bearer: Option<Vec<(String, String)>> = None;
    loop {
        rest = rest.trim_start_matches(|c: char| c == ',' || space(c));
        let end = rest.find(|c: char| !is_tchar(c)).unwrap_or(rest.len());
        if end == 0 {
            break;
        }
        let name = &rest[..end];
        let Some(value) = rest[end..].trim_start_matches(space).strip_prefix('=') else {
            if bearer.is_some() {
                break;
            }
            if name.eq_ignore_ascii_case("bearer") {
                bearer = Some(Vec::new());
            }
            rest = &rest[end..];
            // Skip standalone token68 credential immediately after scheme.
            let next = rest.trim_start_matches(space);
            if !next.starts_with(',') {
                if let Some(len) = token68_len(next) {
                    rest = &next[len..];
                }
            }
            continue;
        };
        let value = value.trim_start_matches(space);
        let (text, next) = if let Some(quoted) = value.strip_prefix('"') {
            let Some((text, after)) = quoted_string(quoted) else {
                break;
            };
            (text, after)
        } else {
            let stop = value
                .find(|c: char| c == ',' || space(c))
                .unwrap_or(value.len());
            (value[..stop].to_owned(), &value[stop..])
        };
        rest = next;
        if let Some(params) = bearer.as_mut() {
            params.push((name.to_ascii_lowercase(), text));
        }
    }
    bearer
}

fn is_tchar(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '.'
                | '^'
                | '_'
                | '`'
                | '|'
                | '~'
        )
}

fn token68_len(text: &str) -> Option<usize> {
    let body = text
        .find(|c: char| {
            !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+' | '/'))
        })
        .unwrap_or(text.len());
    if body == 0 {
        return None;
    }
    let padded = text.len() - text[body..].trim_start_matches('=').len();
    let tail = text[padded..].trim_start_matches(|c: char| c.is_ascii_whitespace());
    (tail.is_empty() || tail.starts_with(',')).then_some(padded)
}

fn quoted_string(quoted: &str) -> Option<(String, &str)> {
    let bytes = quoted.as_bytes();
    let mut text = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                text.push(*bytes.get(i + 1)?);
                i += 2;
            }
            b'"' => return Some((String::from_utf8(text).ok()?, &quoted[i + 1..])),
            byte => {
                text.push(byte);
                i += 1;
            }
        }
    }
    None
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

// 4xx (except transient 408/429) maps to Ok(None) so callers try the next well-known candidate.
async fn get<I: Io, T: for<'de> Deserialize<'de>>(
    io: &I,
    url: &str,
    max_body: u64,
) -> Result<Option<T>, Fail> {
    if !usable(url) {
        return Err(upstream("a metadata location is not a usable URL"));
    }
    let call = TokenCall {
        url,
        body: &[],
        max_body,
        method: "GET",
        headers: JSON_HEADERS,
        egress: egress::OPEN_WEB,
    };
    let reply = io.post(&call).await.map_err(Fail::from)?;
    match reply.status {
        200..=299 => serde_json::from_slice::<T>(&reply.body)
            .map(Some)
            .map_err(|_| {
                upstream("a metadata document is not the JSON object its specification defines")
            }),
        400..=499 if !matches!(reply.status, 408 | 429) => Ok(None),
        _ => Err(upstream("a metadata document could not be fetched")),
    }
}

// RFC 9728 §3.1: path-inserted well-known URL first, then root; preserve trailing slash on non-root paths.
fn resource_metadata_urls(resource: &Url) -> Vec<String> {
    let Some(origin) = origin(resource) else {
        return Vec::new();
    };
    let path = match resource.path() {
        "/" => "",
        path => path,
    };
    let query = resource
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let mut urls = Vec::with_capacity(2);
    if !path.is_empty() || !query.is_empty() {
        urls.push(format!("{origin}{PRM}{path}{query}"));
    }
    urls.push(format!("{origin}{PRM}"));
    urls
}

// RFC 8414 §3 and OpenID Connect Discovery §4 metadata probe order.
fn server_metadata_urls(issuer: &Url) -> Vec<String> {
    let Some(origin) = origin(issuer) else {
        return Vec::new();
    };
    let path = path_of(issuer);
    if path.is_empty() {
        vec![format!("{origin}{OAUTH_AS}"), format!("{origin}{OPENID}")]
    } else {
        vec![
            format!("{origin}{OAUTH_AS}{path}"),
            format!("{origin}{OPENID}{path}"),
            format!("{origin}{path}{OPENID}"),
        ]
    }
}

fn join_scopes<'a>(lists: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut joined: Vec<&str> = Vec::new();
    for list in lists {
        for scope in list.split_ascii_whitespace() {
            if seen.insert(scope) {
                joined.push(scope);
            }
        }
    }
    (!joined.is_empty()).then(|| joined.join(" "))
}

// Discover the authorization server (RFC 9728 / RFC 8414) and client (RFC 7591) for `conn.resource`.
pub(crate) async fn discover<I: Io>(
    io: &I,
    conn: &Connection,
    ask: &Ask<'_>,
) -> Result<Found, Fail> {
    let resource_url =
        Url::parse(&conn.resource).map_err(|_| upstream("the configured resource is not a URL"))?;
    let params = ask.challenge.and_then(bearer_params).unwrap_or_default();

    // Trust challenge `resource_metadata` only on the configured resource's origin; fail if named but missing.
    let named = param(&params, "resource_metadata").filter(|url| {
        Url::parse(url)
            .ok()
            .is_some_and(|url| origin(&url).is_some() && origin(&url) == origin(&resource_url))
    });
    let mut prm = None;
    if let Some(url) = named {
        prm = Some(
            get::<I, ResourceMetadata>(io, url, conn.max_response)
                .await?
                .ok_or_else(|| {
                    upstream("the resource metadata the challenge names is not there")
                })?,
        );
    } else {
        for url in &resource_metadata_urls(&resource_url) {
            if let Some(found) = get::<I, ResourceMetadata>(io, url, conn.max_response).await? {
                prm = Some(found);
                break;
            }
        }
    }

    let foreign_issuer =
        || security("the resource names an authorization server other than the configured issuer");
    let (issuer, resource, prm_scopes, revision_2025_03_26) = match prm {
        Some(prm) => {
            let published = prm
                .resource
                .filter(|r| !r.is_empty())
                .ok_or_else(|| upstream("the protected resource metadata names no resource"))?;
            if !covers(&published, &conn.resource) {
                return Err(security(
                    "the protected resource metadata names a resource other than the configured one",
                ));
            }
            let mut servers = prm
                .authorization_servers
                .unwrap_or_default()
                .into_iter()
                .filter(|server| {
                    usable(server) && Url::parse(server).is_ok_and(|u| u.query().is_none())
                })
                .peekable();
            if servers.peek().is_none() {
                return Err(upstream(
                    "the protected resource metadata names no usable authorization server",
                ));
            }
            let issuer = servers
                .find(|server| conn.allows_issuer(server))
                .ok_or_else(foreign_issuer)?;
            (issuer, published, prm.scopes_supported, false)
        }
        // Revision 2025-03-26 fallback: resource origin acts as authorization server when no PRM is published.
        None => {
            let origin = origin(&resource_url)
                .ok_or_else(|| upstream("the configured resource has no origin"))?;
            (origin, conn.resource.clone(), None, true)
        }
    };

    if !conn.allows_issuer(&issuer) {
        return Err(foreign_issuer());
    }

    let issuer_url =
        Url::parse(&issuer).map_err(|_| upstream("the authorization server is not a URL"))?;
    let mut metadata = None;
    for url in server_metadata_urls(&issuer_url) {
        if let Some(found) = get::<I, ServerMetadata>(io, &url, conn.max_response).await? {
            metadata = Some(found);
            break;
        }
    }
    let metadata = match metadata {
        Some(metadata) => {
            if metadata.issuer.as_deref() != Some(issuer.as_str()) {
                return Err(security(
                    "the authorization server metadata names an issuer other than the one it was fetched for",
                ));
            }
            if !metadata
                .code_challenge_methods_supported
                .as_ref()
                .is_some_and(|methods| methods.iter().any(|m| m == "S256"))
            {
                return Err(upstream(
                    "the authorization server does not state PKCE S256 support (code_challenge_methods_supported)",
                ));
            }
            metadata
        }
        None if revision_2025_03_26 => {
            let origin = issuer.trim_end_matches('/');
            ServerMetadata {
                issuer: Some(issuer.clone()),
                authorization_endpoint: Some(format!("{origin}/authorize")),
                token_endpoint: Some(format!("{origin}/token")),
                registration_endpoint: Some(format!("{origin}/register")),
                ..ServerMetadata::default()
            }
        }
        None => return Err(upstream("the authorization server publishes no metadata")),
    };
    let endpoint = |value: &Option<String>, what: &'static str| {
        value
            .clone()
            .filter(|url| usable(url))
            .ok_or_else(|| upstream(what))
    };
    let authorization_endpoint = endpoint(
        &metadata.authorization_endpoint,
        "the authorization server states no usable authorization_endpoint",
    )?;
    let token_endpoint = endpoint(
        &metadata.token_endpoint,
        "the authorization server states no usable token_endpoint",
    )?;
    if let Some((_, query)) = authorization_endpoint.split_once('?') {
        crate::form::authorization_query(query, true).map_err(|_| {
            upstream(
                "the authorization server's authorization_endpoint query cannot carry this login",
            )
        })?;
    }

    // Validate scope compatibility before dynamic registration so mismatches never perform a wasted POST.
    let scope = match ask.scope.filter(|s| !s.trim().is_empty()) {
        Some(scope) => Some(scope.to_owned()),
        None => match param(&params, "scope").filter(|s| !s.trim().is_empty()) {
            Some(challenged) => join_scopes(ask.prior_scope.into_iter().chain([challenged])),
            None if !conn.scopes.is_empty() => Some(conn.scopes.join(" ")),
            None => prm_scopes
                .as_deref()
                .and_then(|scopes| join_scopes(scopes.iter().map(String::as_str))),
        },
    };
    let endpoint_scope = authorization_endpoint
        .split_once('?')
        .and_then(|(_, query)| crate::form::query_secret(query, "scope"));
    let fixed_scope = endpoint_scope.as_deref().map(credential_text);
    if let (Some(fixed), Some(asked)) = (fixed_scope, scope.as_deref()) {
        if !crate::connect::same_scope(fixed, asked) {
            return Err(upstream(
                "the authorization server's authorization_endpoint fixes a scope other than the one asked for",
            ));
        }
    }

    let client = client(io, conn, ask, &issuer, &token_endpoint, &metadata).await?;

    Ok(Found {
        iss_required: metadata.authorization_response_iss_parameter_supported == Some(true),
        issuer,
        authorization_endpoint,
        token_endpoint,
        resource,
        client,
        scope,
    })
}

struct RegistrationId {
    issuer: String,
    token_endpoint: String,
    client_id: String,
}

impl RegistrationId {
    fn matches(&self, issuer: &str, token_endpoint: &str, client_id: &str) -> bool {
        self.issuer == issuer
            && self.token_endpoint == token_endpoint
            && self.client_id == client_id
    }
}

pub(crate) struct Remembered {
    id: RegistrationId,
    redirect_uri: String,
}

#[derive(Clone, PartialEq, Eq)]
struct RegistrationKey {
    issuer: String,
    token_endpoint: String,
    redirect_uri: String,
}

#[derive(Default)]
struct InFlightState {
    done: bool,
    public_id: Option<String>,
    wakers: Vec<Waker>,
}

struct WaitInFlight(Arc<Mutex<InFlightState>>);

impl Future for WaitInFlight {
    type Output = Option<String>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.done {
            Poll::Ready(state.public_id.clone())
        } else {
            if !state
                .wakers
                .iter()
                .any(|existing| existing.will_wake(cx.waker()))
            {
                state.wakers.push(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}

struct InFlightGuard<'a> {
    conn: &'a Connection,
    key: RegistrationKey,
    shared: Arc<Mutex<InFlightState>>,
    completed: bool,
}

impl<'a> InFlightGuard<'a> {
    fn finish(&mut self, public_id: Option<String>) {
        if let Ok(mut held) = self.conn.registered.lock() {
            held.in_flight
                .retain(|(k, s)| !(k == &self.key && Arc::ptr_eq(s, &self.shared)));
        }
        let wakers = {
            let mut state = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            state.public_id = public_id;
            state.done = true;
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
        self.completed = true;
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.finish(None);
        }
    }
}

#[derive(Default)]
pub(crate) struct Registrations {
    pub(crate) remembered: Vec<Remembered>,
    rejected: Vec<RegistrationId>,
    // Coalesces concurrent registration cache misses per (issuer, token_endpoint, redirect_uri).
    in_flight: Vec<(RegistrationKey, Arc<Mutex<InFlightState>>)>,
}

const REMEMBERED_MAX: usize = 32;

// Require RFC 9207 `iss` for shared/metadata-document clients to prevent authorization-server mix-up attacks.
async fn client<I: Io>(
    io: &I,
    conn: &Connection,
    ask: &Ask<'_>,
    issuer: &str,
    token_endpoint: &str,
    metadata: &ServerMetadata,
) -> Result<Client, Fail> {
    let states_iss = metadata.authorization_response_iss_parameter_supported == Some(true);
    let shared = |client: Client| {
        if states_iss {
            Ok(client)
        } else {
            Err(upstream(
                "the authorization server does not state authorization_response_iss_parameter_supported, which \
                 a client it does not hold alone requires",
            ))
        }
    };
    if !conn.client_id.is_empty() {
        if conn.issuer != issuer {
            return Err(security(
                "the configured client is presented only to the configured issuer",
            ));
        }
        return shared(match conn.client_secret {
            Some((handle, auth)) => Client {
                id: conn.client_id.clone(),
                secret: Some(client_secret(io, handle).await?),
                auth: TokenAuth::Secret(auth),
            },
            None => Client {
                id: conn.client_id.clone(),
                secret: None,
                auth: TokenAuth::None,
            },
        });
    }
    // Reuse a prior grant's client only on the same server/callback; shared or confidential clients still require `iss`.
    if let Some(found) = ask.prior_found {
        let metadata_document = conn.client_id_metadata_document.as_deref()
            == Some(found.client_id.as_str())
            || found
                .client_id
                .get(..8)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
        let shared_client =
            metadata_document || found.auth != TokenAuth::None || found.client_secret.is_some();
        let same_callback =
            metadata_document || found.redirect_uri.as_deref() == Some(ask.redirect_uri);
        if found.issuer == issuer
            && found.token_endpoint == token_endpoint
            && (states_iss || !shared_client)
            && same_callback
            && !rejected(conn, issuer, token_endpoint, &found.client_id)
        {
            return Ok(Client {
                id: found.client_id.clone(),
                secret: found.client_secret.clone(),
                auth: found.auth,
            });
        }
    }
    if metadata.client_id_metadata_document_supported == Some(true) {
        if let Some(url) = &conn.client_id_metadata_document {
            if !rejected(conn, issuer, token_endpoint, url) {
                return shared(Client {
                    id: url.clone(),
                    secret: None,
                    auth: TokenAuth::None,
                });
            }
        }
    }
    let key = RegistrationKey {
        issuer: issuer.to_owned(),
        token_endpoint: token_endpoint.to_owned(),
        redirect_uri: ask.redirect_uri.to_owned(),
    };
    enum Lookup {
        Remembered(String),
        Wait(Arc<Mutex<InFlightState>>),
        Register(Option<Arc<Mutex<InFlightState>>>),
    }
    // Cleared once a registration this login waited on left no client to share: it then registers on its own, so
    // the logins that waited together do not register one after another.
    let mut coalesce = true;
    loop {
        let action = conn.registered.lock().ok().map(|mut held| {
            if let Some(id) = held
                .remembered
                .iter()
                .find(|r| {
                    r.id.issuer == issuer
                        && r.id.token_endpoint == token_endpoint
                        && r.redirect_uri == ask.redirect_uri
                })
                .map(|r| r.id.client_id.clone())
            {
                return Lookup::Remembered(id);
            }
            if !coalesce {
                return Lookup::Register(None);
            }
            if let Some((_, shared)) = held.in_flight.iter().find(|(k, _)| k == &key) {
                return Lookup::Wait(Arc::clone(shared));
            }
            let shared = Arc::new(Mutex::new(InFlightState::default()));
            held.in_flight.push((key.clone(), Arc::clone(&shared)));
            Lookup::Register(Some(shared))
        });
        match action {
            Some(Lookup::Remembered(id)) => {
                return Ok(Client {
                    id,
                    secret: None,
                    auth: TokenAuth::None,
                });
            }
            Some(Lookup::Wait(shared)) => {
                if let Some(id) = WaitInFlight(shared).await {
                    return Ok(Client {
                        id,
                        secret: None,
                        auth: TokenAuth::None,
                    });
                }
                coalesce = false;
            }
            Some(Lookup::Register(shared)) => {
                let mut guard = shared.map(|shared| InFlightGuard {
                    conn,
                    key,
                    shared,
                    completed: false,
                });
                let Some(registration_endpoint) = metadata.registration_endpoint.as_deref() else {
                    return Err(upstream(
                        "the authorization server offers no client registration this connection can use; configure its \
                         client_id",
                    ));
                };
                let client =
                    register(io, conn, ask.redirect_uri, registration_endpoint, metadata).await?;
                let public_id = if client.auth == TokenAuth::None {
                    Some(client.id.clone())
                } else {
                    None
                };
                if let Ok(mut held) = conn.registered.lock() {
                    held.rejected
                        .retain(|id| !id.matches(issuer, token_endpoint, &client.id));
                    if client.auth == TokenAuth::None {
                        remember(
                            &mut held.remembered,
                            Remembered {
                                id: RegistrationId {
                                    issuer: issuer.to_owned(),
                                    token_endpoint: token_endpoint.to_owned(),
                                    client_id: client.id.clone(),
                                },
                                redirect_uri: ask.redirect_uri.to_owned(),
                            },
                        );
                    }
                }
                if let Some(guard) = &mut guard {
                    guard.finish(public_id);
                }
                return Ok(client);
            }
            None => {
                let Some(registration_endpoint) = metadata.registration_endpoint.as_deref() else {
                    return Err(upstream(
                        "the authorization server offers no client registration this connection can use; configure its \
                         client_id",
                    ));
                };
                return register(io, conn, ask.redirect_uri, registration_endpoint, metadata).await;
            }
        }
    }
}

// Keep first-registered public client per (issuer, token_endpoint, redirect_uri); evict oldest beyond cap.
fn remember(held: &mut Vec<Remembered>, entry: Remembered) {
    if held.iter().any(|r| {
        r.id.issuer == entry.id.issuer
            && r.id.token_endpoint == entry.id.token_endpoint
            && r.redirect_uri == entry.redirect_uri
    }) {
        return;
    }
    if held.len() >= REMEMBERED_MAX {
        held.remove(0);
    }
    held.push(entry);
}

pub(crate) async fn client_secret<I: Io>(
    io: &I,
    handle: busbar_plugin_sdk::need::SecretHandle,
) -> Result<SecureVec, Fail> {
    let secret = io.secret(handle).await.map_err(Fail::from)?;
    if secret.is_empty() || std::str::from_utf8(&secret).is_err() {
        return Err(config::config_refusal(
            "credential: the client secret must be non-empty text",
        ));
    }
    Ok(secret)
}

// RFC 7591 dynamic registration; default auth method when omitted from RFC 8414 metadata is `client_secret_basic`.
async fn register<I: Io>(
    io: &I,
    conn: &Connection,
    redirect_uri: &str,
    registration_endpoint: &str,
    metadata: &ServerMetadata,
) -> Result<Client, Fail> {
    if !usable(registration_endpoint) {
        return Err(upstream(
            "the authorization server states no usable registration_endpoint",
        ));
    }
    let supported = metadata
        .token_endpoint_auth_methods_supported
        .clone()
        .unwrap_or_else(|| vec!["client_secret_basic".to_owned()]);
    let asked = ["none", "client_secret_basic", "client_secret_post"]
        .into_iter()
        .find(|method| supported.iter().any(|s| s == method))
        .ok_or_else(|| {
            upstream("the authorization server supports no token endpoint authentication this client can use")
        })?;
    let body = serde_json::to_vec(&Registration {
        client_name: CLIENT_NAME,
        redirect_uris: [redirect_uri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: asked,
        application_type: "web",
    })
    .map_err(|_| {
        Fail::failed_because(failed::F_INTERNAL, "the registration could not be encoded")
    })?;
    let call = TokenCall {
        url: registration_endpoint,
        body: &body,
        max_body: conn.max_response,
        method: "POST",
        headers: REGISTER_HEADERS,
        egress: egress::OPEN_WEB,
    };
    let reply = io.post(&call).await.map_err(Fail::from)?;
    if !(200..300).contains(&reply.status) {
        return Err(upstream(
            "the authorization server refused the client registration",
        ));
    }
    let client = registered(&reply.body, asked);
    scrub_stack();
    client
}

fn registered(body: &[u8], asked: &str) -> Result<Client, Fail> {
    let mut arena = SecureVec::zeroed(body.len());
    let answer: Registered<'_> = busbar_plugin_sdk::json::from_slice_borrowed(body, &mut arena)
        .map_err(|_| {
            upstream("the client registration response is not the JSON object RFC 7591 defines")
        })?;
    if answer.client_id.is_empty() {
        return Err(upstream(
            "the client registration response names no client_id",
        ));
    }
    let secret = answer
        .client_secret
        .filter(|secret| !secret.is_empty())
        .map(|secret| SecureVec::from(secret.as_bytes()));
    let method = answer
        .token_endpoint_auth_method
        .unwrap_or(if secret.is_none() { "none" } else { asked });
    let auth = TokenAuth::from_word(method).ok_or_else(|| {
        upstream(
            "the client registration names a token endpoint authentication this client cannot use",
        )
    })?;
    match (auth, &secret) {
        (TokenAuth::Secret(_), None) => Err(upstream(
            "the client registration names a secret authentication but issued no client_secret",
        )),
        _ => Ok(Client {
            id: answer.client_id.to_owned(),
            secret: if auth == TokenAuth::None {
                None
            } else {
                secret
            },
            auth,
        }),
    }
}

// RFC 6749 §2.3.1: form-encode client_id and client_secret before joining with `:` and base64-encoding.
pub(crate) fn basic(id: &str, secret: &[u8]) -> Result<SecureVec, Fail> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    let mut joined = SecureVec::new();
    crate::form::encode_into(&mut joined, id);
    joined.extend_from_slice(b":");
    crate::form::encode_into(&mut joined, credential_text(secret));
    const SCHEME: &[u8] = b"Basic ";
    let encoded = base64::encoded_len(joined.len(), true).unwrap_or(0);
    let mut out = SecureVec::zeroed(SCHEME.len() + encoded);
    out[..SCHEME.len()].copy_from_slice(SCHEME);
    match STANDARD.encode_slice(joined.as_slice(), &mut out[SCHEME.len()..]) {
        Ok(n) if n == encoded => Ok(out),
        _ => Err(Fail::failed_because(
            failed::F_INTERNAL,
            "the client authentication could not be encoded",
        )),
    }
}

fn rejected(conn: &Connection, issuer: &str, token_endpoint: &str, client_id: &str) -> bool {
    conn.registered.lock().is_ok_and(|held| {
        held.rejected
            .iter()
            .any(|id| id.matches(issuer, token_endpoint, client_id))
    })
}

pub(crate) fn forget(conn: &Connection, issuer: &str, token_endpoint: &str, client_id: &str) {
    if let Ok(mut held) = conn.registered.lock() {
        held.remembered
            .retain(|r| !r.id.matches(issuer, token_endpoint, client_id));
        if held
            .rejected
            .iter()
            .any(|id| id.matches(issuer, token_endpoint, client_id))
        {
            return;
        }
        if held.rejected.len() >= REMEMBERED_MAX {
            held.rejected.remove(0);
        }
        held.rejected.push(RegistrationId {
            issuer: issuer.to_owned(),
            token_endpoint: token_endpoint.to_owned(),
            client_id: client_id.to_owned(),
        });
    }
}
