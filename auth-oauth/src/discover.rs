// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A discovered connection's authorization server (the protected-resource authorization profile: RFC 9728, RFC 8414, RFC 7591, RFC 8707), found at each BEGIN.
//!
//! 1. **Protected resource metadata** (RFC 9728): the `resource_metadata` URL of the member's `Bearer` challenge
//!    (L_CHALLENGE) when it states one; else the well-known URI inserted into the configured `resource`
//!    (`/.well-known/oauth-protected-resource<path>`), then at its root. The document's `resource` must be the
//!    configured resource or an origin-and-path prefix of it, and it is sent unchanged as the resource indicator
//!    (RFC 8707). Its first `authorization_servers` entry is the authorization server.
//!    A resource that publishes no metadata is a revision 2025-03-26 server: its origin is the authorization server.
//! 2. **Authorization server metadata** (RFC 8414 and OpenID Connect Discovery), in the order the revision names:
//!    `/.well-known/oauth-authorization-server<path>`, `/.well-known/openid-configuration<path>`, then
//!    `<path>/.well-known/openid-configuration` (the first two alone for an issuer with no path). The document's
//!    `issuer` must equal the issuer it was fetched for, exactly (RFC 8414 section 3.3), and it must state PKCE
//!    `S256` in `code_challenge_methods_supported`. Only a revision 2025-03-26 server that publishes none is given
//!    the default endpoints `/authorize`, `/token` and `/register` at its origin.
//! 3. **The client**: the configured `client_id` (with the instance's credential when it is a confidential client);
//!    else the client the caller's prior grant registered with this same authorization server; else the configured
//!    Client ID Metadata Document URL when the server states `client_id_metadata_document_supported`; else a
//!    dynamic registration (RFC 7591) at its `registration_endpoint`. None of these refuses the login.
//! 4. **The scope**: core's L_SCOPE; else the challenge's `scope`, joined with the prior grant's scope on a step-up
//!    (SEP-2350); else the configured `scopes`; else the metadata's `scopes_supported`; else none is sent.
//!
//! Every URL dialled is an `http(s)` URL with no user information, plaintext only toward loopback, and every dial
//! is a public document of the open web (core's guard judges it; an instance's `private_reach` is the only lift).
//! Nothing here is logged; a refusal names what failed, never a URL or a value.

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

/// How the found client authenticates at the token endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenAuth {
    /// A public client: `client_id` in the form body, no secret.
    None,
    /// A confidential client (RFC 6749 section 2.3.1).
    Secret(ClientAuth),
}

impl TokenAuth {
    /// The RFC 7591 `token_endpoint_auth_method` word.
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

/// The client a login presents to the authorization server.
pub(crate) struct Client {
    pub id: String,
    /// Present exactly when `auth` is a secret method.
    pub secret: Option<SecureVec>,
    pub auth: TokenAuth,
}

/// What one BEGIN found.
pub(crate) struct Found {
    /// The authorization server's issuer identifier, as its metadata states it (the origin of a revision
    /// 2025-03-26 server that publishes none).
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// The resource indicator: the protected resource metadata's `resource`, or the configured resource.
    pub resource: String,
    pub client: Client,
    pub scope: Option<String>,
    /// The server states `authorization_response_iss_parameter_supported` (RFC 9207): COMPLETE requires `iss`.
    pub iss_required: bool,
}

/// What BEGIN hands discovery.
pub(crate) struct Ask<'a> {
    pub redirect_uri: &'a str,
    /// Core's L_SCOPE, when it states one.
    pub scope: Option<&'a str>,
    /// The member's `Bearer` challenge (L_CHALLENGE).
    pub challenge: Option<&'a str>,
    /// The scope of the caller's stored grant (L_PRIOR_GRANT).
    pub prior_scope: Option<&'a str>,
    /// The server and client the caller's stored grant came from (L_PRIOR_GRANT), when it was discovered.
    pub prior_found: Option<&'a Held>,
}

/// The request headers of a metadata GET: a JSON answer asked for, unencoded (it has no body, so no content type).
const JSON_HEADERS: &[(&str, &[u8])] = &[
    ("accept", b"application/json"),
    ("accept-encoding", b"identity"),
];
/// The request headers of a registration POST (RFC 7591 section 3.1): a JSON body, a JSON answer asked for,
/// unencoded.
const REGISTER_HEADERS: &[(&str, &[u8])] = &[
    ("content-type", b"application/json"),
    ("accept", b"application/json"),
    ("accept-encoding", b"identity"),
];
/// The client name a dynamic registration states.
const CLIENT_NAME: &str = "Busbar";
/// The well-known suffixes (RFC 9728 section 3, RFC 8414 section 3, OpenID Connect Discovery section 4).
const PRM: &str = "/.well-known/oauth-protected-resource";
const OAUTH_AS: &str = "/.well-known/oauth-authorization-server";
const OPENID: &str = "/.well-known/openid-configuration";

/// RFC 9728 section 2, the members read.
#[derive(Deserialize)]
struct ResourceMetadata {
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    authorization_servers: Option<Vec<String>>,
    #[serde(default)]
    scopes_supported: Option<Vec<String>>,
}

/// RFC 8414 section 2, the members read.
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

/// RFC 7591 section 2, the request.
#[derive(Serialize)]
struct Registration<'a> {
    client_name: &'a str,
    redirect_uris: [&'a str; 1],
    grant_types: [&'a str; 2],
    response_types: [&'a str; 1],
    token_endpoint_auth_method: &'a str,
    application_type: &'a str,
}

/// RFC 7591 section 3.2.1, the members read, borrowed from a guarded arena (the secret is guarded from its first
/// decoded byte).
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

/// Whether `url` may be dialled or sent to a browser: http(s), an authority, no user information, no fragment,
/// plaintext only toward loopback.
pub(crate) fn usable(url: &str) -> bool {
    config::oauth_endpoint(url).is_ok() && !config::plaintext_off_loopback(url)
}

/// The origin of `url` as a URL prefix (`scheme://host[:port]`, the scheme's default port left out).
fn origin(url: &Url) -> Option<String> {
    let origin = url.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// `url`'s path without its trailing `/` (empty for the root).
fn path_of(url: &Url) -> &str {
    url.path().trim_end_matches('/')
}

/// Whether `published` (a protected resource metadata `resource`) names `configured` or an origin-and-path prefix
/// of it: same scheme, host and port, and a path that is the configured path or one of its segment prefixes.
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

/// The `Bearer` challenge's auth-params (RFC 9110 section 11.2: `name = token | quoted-string`, comma separated),
/// names lower case; `None` when the value holds no `Bearer` challenge. A value may hold several challenges
/// (RFC 9110 section 11.6.1): the `Bearer` one is found wherever its scheme stands (at the start or after a comma,
/// never inside a quoted string), and its parameters end where the next challenge's scheme begins. A malformed
/// tail ends the walk.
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
            // An auth-scheme: a challenge begins, and the one before it ends.
            if bearer.is_some() {
                break;
            }
            if name.eq_ignore_ascii_case("bearer") {
                bearer = Some(Vec::new());
            }
            rest = &rest[end..];
            // A token68 credential after the scheme is no auth-param.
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

/// An RFC 9110 section 5.6.2 `tchar`: a character of a token (an auth-scheme or an auth-param name).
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

/// The length of the RFC 9110 section 11.2 `token68` that `text` starts with, when one stands there alone (the
/// value ends, or a comma follows it).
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

/// One quoted-string's text after its opening quote (RFC 9110 section 5.6.4: `\` escapes the next octet), and
/// what follows its closing quote; `None` when it is not closed or is not UTF-8.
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

/// The first value of `name` among `params`.
fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// One metadata GET. `Ok(None)`: the server answered 4xx (no document here; the next candidate is tried). A 408
/// or 429 is transient (the document may be there): it fails the login rather than reading as absent.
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
        200..=299 => sonic_rs::from_slice::<T>(&reply.body)
            .map(Some)
            .map_err(|_| {
                upstream("a metadata document is not the JSON object its specification defines")
            }),
        // A 408 or 429 is transient (the document may be there): a failure, as a 5xx is, never "no document".
        400..=499 if !matches!(reply.status, 408 | 429) => Ok(None),
        _ => Err(upstream("a metadata document could not be fetched")),
    }
}

/// The protected resource metadata locations for `resource` when no challenge names one (RFC 9728 section 3.1):
/// path-inserted first, then the root. The suffix goes between the host and the resource's path and query, and only
/// a terminating slash directly after the host is removed: the path keeps its own trailing slash.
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

/// The authorization server metadata locations for `issuer`, in the revision's order.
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

/// Every non-blank scope of `lists`, de-duplicated in first-seen order, space joined; `None` when there is none.
fn join_scopes<'a>(lists: impl IntoIterator<Item = &'a str>) -> Option<String> {
    // The server's list may be long (up to the response cap): membership is a set lookup, not a scan.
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

/// Find the authorization server of `conn`'s resource and the client to present to it (the module docs).
pub(crate) async fn discover<I: Io>(
    io: &I,
    conn: &Connection,
    ask: &Ask<'_>,
) -> Result<Found, Fail> {
    let resource_url =
        Url::parse(&conn.resource).map_err(|_| upstream("the configured resource is not a URL"))?;
    let params = ask.challenge.and_then(bearer_params).unwrap_or_default();

    // 1. Protected resource metadata. A challenge's `resource_metadata` is read only on the configured resource's
    // own origin (a document elsewhere would vouch for the resource on its own say-so); any other is ignored and
    // the well-known locations are read. A named document that is not there refuses the login: it is never
    // taken for a revision 2025-03-26 server.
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
            let issuer = prm
                .authorization_servers
                .and_then(|servers| servers.into_iter().next())
                .filter(|issuer| {
                    usable(issuer) && Url::parse(issuer).is_ok_and(|u| u.query().is_none())
                })
                .ok_or_else(|| {
                    upstream("the protected resource metadata names no usable authorization server")
                })?;
            (issuer, published, prm.scopes_supported, false)
        }
        // A revision 2025-03-26 server: no protected resource metadata; its origin is the authorization server.
        None => {
            let origin = origin(&resource_url)
                .ok_or_else(|| upstream("the configured resource has no origin"))?;
            (origin, conn.resource.clone(), None, true)
        }
    };

    // A pinned issuer (the configured `issuer`): a login that finds any other server is a security check.
    if !conn.allows_issuer(&issuer) {
        return Err(security(
            "the resource names an authorization server other than the configured issuer",
        ));
    }

    // 2. Authorization server metadata.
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
    // The configured form's query rules, before any registration: COMPLETE reads only a query callback.
    if let Some((_, query)) = authorization_endpoint.split_once('?') {
        crate::form::authorization_query(query, true).map_err(|_| {
            upstream(
                "the authorization server's authorization_endpoint query cannot carry this login",
            )
        })?;
    }

    // 3. The scope: resolve and validate against any query-fixed authorization_endpoint scope BEFORE client
    // selection / dynamic registration so an incompatible request never performs a wasted registration POST.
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

    // 4. The client.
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

/// A public client this instance registered with one authorization server (RFC 7591), re-used by later logins.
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
    /// Refused clients (any kind): a retained grant or the metadata document may still name one.
    rejected: Vec<RegistrationId>,
    /// In-flight registrations keyed by `(issuer, token_endpoint, redirect_uri)` to coalesce concurrent cache misses.
    in_flight: Vec<(RegistrationKey, Arc<Mutex<InFlightState>>)>,
}

/// The most registrations one instance remembers; the oldest is forgotten first.
const REMEMBERED_MAX: usize = 32;

/// The client a login presents (step 3 of the module docs).
///
/// A client that is not this server's alone (the configured one, a Client ID Metadata Document) is presented only
/// to a server that states RFC 9207 `iss` in its authorization responses, which COMPLETE then requires: another
/// server that relays the browser to this one with this login cannot have its code exchanged here (the mix-up
/// attack). A configured client is presented only to the pinned issuer, which [`discover`] has already checked.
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
    // The client the caller's prior grant registered with this same authorization server (SEP-2352: a client is
    // never presented to another one). A client the server may not hold alone (a Client ID Metadata Document: the
    // configured one, or any client id that is an https URL; or a client with a secret) is re-used only while the
    // server's current metadata states `iss`; otherwise the client is chosen as a fresh login chooses it.
    if let Some(found) = ask.prior_found {
        let metadata_document = conn.client_id_metadata_document.as_deref()
            == Some(found.client_id.as_str())
            || found
                .client_id
                .get(..8)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
        let shared_client = metadata_document
            // A confidential client: this instance remembers only public registrations, so one with a secret may
            // be a formerly configured client the server does not hold alone.
            || found.auth != TokenAuth::None
            || found.client_secret.is_some();
        // A registration names one callback: a grant registered for another (or not recording it) registers anew.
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
            // A metadata-document client the token endpoint refused falls through to registration.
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
        Register(Arc<Mutex<InFlightState>>),
    }
    loop {
        // A public client this instance already registered with this server, for this redirect URI, or an
        // in-flight registration for the same `(issuer, token_endpoint, redirect_uri)` key.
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
            if let Some((_, shared)) = held.in_flight.iter().find(|(k, _)| k == &key) {
                return Lookup::Wait(Arc::clone(shared));
            }
            let shared = Arc::new(Mutex::new(InFlightState::default()));
            held.in_flight.push((key.clone(), Arc::clone(&shared)));
            Lookup::Register(shared)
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
                continue;
            }
            Some(Lookup::Register(shared)) => {
                let Some(registration_endpoint) = metadata.registration_endpoint.as_deref() else {
                    return Err(upstream(
                        "the authorization server offers no client registration this connection can use; configure its \
                         client_id",
                    ));
                };
                let mut guard = InFlightGuard {
                    conn,
                    key,
                    shared,
                    completed: false,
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
                guard.finish(public_id);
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

/// Remember a public registration, at most one per (issuer, token endpoint, redirect URI). The lookup and the
/// registration are not one critical section (the registration is a FETCH), so another login may have remembered
/// a client for the same key meanwhile: that earlier one is kept (later logins already re-use it) and this one is
/// not added. The oldest entry is forgotten first beyond [`REMEMBERED_MAX`].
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

/// A pre-registered confidential client's secret, read by its handle: non-empty text, never echoed.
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

/// A dynamic client registration (RFC 7591). The method asked for is the first of `none`,
/// `client_secret_basic` and `client_secret_post` the server supports (RFC 8414's default when it states none is
/// `client_secret_basic`); the server's answer decides.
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
    let body = sonic_rs::to_vec(&Registration {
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
    // The decode has returned: its dead frames held lanes of the client secret.
    scrub_stack();
    client
}

/// The registered client a registration response states.
fn registered(body: &[u8], asked: &str) -> Result<Client, Fail> {
    let mut arena = SecureVec::zeroed(body.len());
    let answer: Registered<'_> = sonic_rs::from_slice_borrowed(body, &mut arena).map_err(|_| {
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
    // A response that states no method was registered as asked; one that issued no secret either is a public client.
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
            // A public client keeps no secret, whatever the response carried.
            secret: if auth == TokenAuth::None {
                None
            } else {
                secret
            },
            auth,
        }),
    }
}

/// The `authorization` value of HTTP Basic client authentication (RFC 6749 section 2.3.1: the client id and
/// secret each form-encoded, joined by `:` and base64-encoded), guarded.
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

/// Whether the token endpoint has refused this client (any kind) since this instance last registered it.
fn rejected(conn: &Connection, issuer: &str, token_endpoint: &str, client_id: &str) -> bool {
    conn.registered.lock().is_ok_and(|held| {
        held.rejected
            .iter()
            .any(|id| id.matches(issuer, token_endpoint, client_id))
    })
}

/// Stop re-using a refused client (public, confidential or metadata document), even when a prior grant names it.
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
