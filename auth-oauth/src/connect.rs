// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-caller OAuth PKCE logins (RFC 7636, RFC 9207) and opaque stored grants.
//! Verifiers ride only in core's sealed server-side STATE and never reach the user agent.

use std::io::{self, Write};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{Deny, LoginRecord, Step};
use serde::{Deserialize, Serialize};

use crate::config::Connection;
use crate::discover::{self, TokenAuth};
use crate::form::{self, Form};
use crate::io::{credential_text, scrub_stack, Io};
use crate::token::{self, plain_word, GrantUse, Rejected};

#[cfg_attr(test, derive(Clone))]
pub(crate) struct Grant {
    pub access: SecureVec,
    pub refresh: Option<SecureVec>,
    pub expires_at: u64,
    pub scope: Option<String>,
}

#[cfg_attr(test, derive(Clone))]
pub(crate) struct Found {
    pub issuer: String,
    pub resource: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub client_secret: Option<SecureVec>,
    pub auth: TokenAuth,
    pub redirect_uri: Option<String>,
}

#[cfg_attr(test, derive(Clone, Debug, PartialEq, Eq))]
pub(crate) struct Pinned {
    pub issuer: String,
    pub resource: String,
    pub token_endpoint: String,
}

impl Pinned {
    pub(crate) fn of(conn: &Connection) -> Self {
        Self {
            issuer: conn.issuer.clone(),
            resource: conn.resource.clone(),
            token_endpoint: conn.token_endpoint.clone(),
        }
    }
}

#[cfg_attr(test, derive(Clone))]
pub(crate) enum GrantBinding {
    Pinned(Pinned),
    Found(Found),
}

impl Found {
    pub(crate) fn forget_rejected_client(&self, conn: &Connection) {
        discover::forget(conn, &self.issuer, &self.token_endpoint, &self.client_id);
    }
}

#[derive(Serialize)]
struct WireRef<'a> {
    access: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh: Option<&'a str>,
    expires_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_endpoint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_uri: Option<&'a str>,
}

#[derive(Deserialize)]
struct Wire<'a> {
    #[serde(borrow)]
    access: &'a str,
    #[serde(default, borrow)]
    refresh: Option<&'a str>,
    expires_at: u64,
    #[serde(default, borrow)]
    scope: Option<&'a str>,
    #[serde(default, borrow)]
    issuer: Option<&'a str>,
    #[serde(default, borrow)]
    resource: Option<&'a str>,
    #[serde(default, borrow)]
    token_endpoint: Option<&'a str>,
    #[serde(default, borrow)]
    client_id: Option<&'a str>,
    #[serde(default, borrow)]
    client_secret: Option<&'a str>,
    #[serde(default, borrow)]
    auth: Option<&'a str>,
    #[serde(default, borrow)]
    redirect_uri: Option<&'a str>,
}

// Host sealed record cap (64 KiB) minus 16-byte IV and 32-byte MAC.
const MAX_STORED_GRANT: usize = 64 * 1024 - 16 - 32;

struct GrantWriter {
    buf: SecureVec,
    limit_hit: bool,
}

impl GrantWriter {
    fn new(buf: SecureVec) -> Self {
        Self {
            buf,
            limit_hit: false,
        }
    }
}

impl Write for GrantWriter {
    fn write(&mut self, fragment: &[u8]) -> io::Result<usize> {
        let Some(remaining) = MAX_STORED_GRANT.checked_sub(self.buf.len()) else {
            self.limit_hit = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        };
        if fragment.len() > remaining {
            self.limit_hit = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.buf.write(fragment)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.buf.flush()
    }
}

impl Grant {
    #[cfg(test)]
    pub(crate) fn encode(&self) -> Result<SecureVec, Fail> {
        self.encode_bound(None)
    }

    pub(crate) fn encode_bound(&self, binding: Option<&GrantBinding>) -> Result<SecureVec, Fail> {
        let (issuer, resource, token_endpoint) = match binding {
            None => (None, None, None),
            Some(GrantBinding::Pinned(p)) => (
                Some(p.issuer.as_str()),
                Some(p.resource.as_str()),
                Some(p.token_endpoint.as_str()),
            ),
            Some(GrantBinding::Found(f)) => (
                Some(f.issuer.as_str()),
                Some(f.resource.as_str()),
                Some(f.token_endpoint.as_str()),
            ),
        };
        let found = match binding {
            Some(GrantBinding::Found(f)) => Some(f),
            _ => None,
        };
        let wire = WireRef {
            access: credential_text(&self.access),
            refresh: self.refresh.as_deref().map(credential_text),
            expires_at: self.expires_at,
            scope: self.scope.as_deref(),
            issuer,
            resource,
            token_endpoint,
            client_id: found.map(|f| f.client_id.as_str()),
            client_secret: found
                .and_then(|f| f.client_secret.as_deref())
                .map(credential_text),
            auth: found.map(|f| f.auth.word()),
            redirect_uri: found.and_then(|f| f.redirect_uri.as_deref()),
        };
        let mut writer = GrantWriter::new(SecureVec::new());
        busbar_plugin_sdk::json::to_writer(&mut writer, &wire).map_err(|_| {
            if writer.limit_hit {
                Fail::failed_because(
                    failed::F_LIMIT,
                    "the OAuth connection grant exceeds the host's sealed record limit",
                )
            } else {
                internal("the grant could not be encoded")
            }
        })?;
        Ok(writer.buf)
    }

    #[cfg(test)]
    pub(crate) fn decode(bytes: &[u8]) -> Option<Grant> {
        Grant::decode_bound(bytes).map(|(grant, _)| grant)
    }

    pub(crate) fn decode_found(bytes: &[u8]) -> Option<(Grant, Option<Found>)> {
        let (grant, binding) = Grant::decode_bound(bytes)?;
        let found = match binding {
            Some(GrantBinding::Found(found)) => Some(found),
            Some(GrantBinding::Pinned(_)) | None => None,
        };
        Some((grant, found))
    }

    #[cfg(test)]
    pub(crate) fn validate_bound(bytes: &[u8]) -> bool {
        let mut decoded = SecureVec::zeroed(bytes.len());
        parse_bound_wire(bytes, &mut decoded).is_some()
    }

    // Check binding and expiry before allocating refresh-only fields.
    pub(crate) fn prepare_outbound(
        bytes: &[u8],
        cfg: &Connection,
        now: u64,
        min_valid_s: u64,
    ) -> Option<PreparedOutcome> {
        let mut decoded = SecureVec::zeroed(bytes.len());
        let (wire, borrowed_binding) = parse_bound_wire(bytes, &mut decoded)?;
        let admissible = match (&borrowed_binding, cfg.discovered) {
            (Some(BorrowedBinding::Found(found)), true)
                if cfg.allows_issuer(found.issuer)
                    && crate::discover::covers(found.resource, &cfg.resource) =>
            {
                true
            }
            (Some(BorrowedBinding::Pinned(pinned)), false)
                if pinned.issuer == cfg.issuer
                    && pinned.resource == cfg.resource
                    && pinned.token_endpoint == cfg.token_endpoint =>
            {
                true
            }
            _ => false,
        };
        if !admissible {
            return Some(PreparedOutcome::BindingMismatch);
        }
        let remaining = wire.expires_at.saturating_sub(now);
        if remaining > 0 && remaining >= min_valid_s {
            return Some(PreparedOutcome::Cached {
                access: SecureVec::from(wire.access.as_bytes()),
                cache_s: remaining,
            });
        }
        let Some(refresh) = wire.refresh.filter(|r| !r.is_empty()) else {
            return Some(PreparedOutcome::MissingRefresh);
        };
        let binding = borrowed_binding.map(BorrowedBinding::into_owned);
        Some(PreparedOutcome::Refresh(Box::new(RefreshGrant {
            grant: Grant {
                access: SecureVec::new(),
                refresh: Some(SecureVec::from(refresh.as_bytes())),
                expires_at: wire.expires_at,
                scope: wire.scope.map(str::to_owned),
            },
            binding,
        })))
    }

    pub(crate) fn decode_bound(bytes: &[u8]) -> Option<(Grant, Option<GrantBinding>)> {
        let mut decoded = SecureVec::zeroed(bytes.len());
        let (wire, binding) = parse_bound_wire(bytes, &mut decoded)?;
        Some((
            Grant {
                access: SecureVec::from(wire.access.as_bytes()),
                refresh: wire
                    .refresh
                    .filter(|r| !r.is_empty())
                    .map(|r| SecureVec::from(r.as_bytes())),
                expires_at: wire.expires_at,
                scope: wire.scope.map(str::to_owned),
            },
            binding.map(BorrowedBinding::into_owned),
        ))
    }
}

#[cfg_attr(test, derive(Clone))]
pub(crate) struct RefreshGrant {
    pub grant: Grant,
    pub binding: Option<GrantBinding>,
}

#[cfg_attr(test, derive(Clone))]
pub(crate) enum PreparedOutcome {
    Cached { access: SecureVec, cache_s: u64 },
    Refresh(Box<RefreshGrant>),
    BindingMismatch,
    MissingRefresh,
}

struct BorrowedFound<'a> {
    issuer: &'a str,
    resource: &'a str,
    token_endpoint: &'a str,
    client_id: &'a str,
    client_secret: Option<&'a str>,
    auth: TokenAuth,
    redirect_uri: Option<&'a str>,
}

struct BorrowedPinned<'a> {
    issuer: &'a str,
    resource: &'a str,
    token_endpoint: &'a str,
}

enum BorrowedBinding<'a> {
    Pinned(BorrowedPinned<'a>),
    Found(BorrowedFound<'a>),
}

impl BorrowedBinding<'_> {
    fn into_owned(self) -> GrantBinding {
        match self {
            BorrowedBinding::Pinned(p) => GrantBinding::Pinned(Pinned {
                issuer: p.issuer.to_owned(),
                resource: p.resource.to_owned(),
                token_endpoint: p.token_endpoint.to_owned(),
            }),
            BorrowedBinding::Found(f) => GrantBinding::Found(Found {
                issuer: f.issuer.to_owned(),
                resource: f.resource.to_owned(),
                token_endpoint: f.token_endpoint.to_owned(),
                client_id: f.client_id.to_owned(),
                client_secret: f.client_secret.map(|s| SecureVec::from(s.as_bytes())),
                auth: f.auth,
                redirect_uri: f.redirect_uri.map(str::to_owned),
            }),
        }
    }
}

fn parse_bound_wire<'a>(
    bytes: &'a [u8],
    decoded: &'a mut SecureVec,
) -> Option<(Wire<'a>, Option<BorrowedBinding<'a>>)> {
    let wire = busbar_plugin_sdk::json::from_slice_borrowed::<Wire<'_>>(bytes, decoded);
    // Hot path: skip stack scrubbing here since the grant is already resident in core's store and request buffer.
    let wire = wire.ok()?;
    if wire.access.is_empty() {
        return None;
    }
    // Accept only unpinned, full configured pin, or full discovered tuple; reject partial bindings.
    let binding = match (
        wire.issuer,
        wire.resource,
        wire.token_endpoint,
        wire.client_id,
        wire.auth,
    ) {
        (None, None, None, None, None)
            if wire.client_secret.is_none() && wire.redirect_uri.is_none() =>
        {
            None
        }
        (Some(issuer), Some(resource), Some(token_endpoint), None, None)
            if wire.client_secret.is_none()
                && wire.redirect_uri.is_none()
                && !issuer.is_empty()
                && !resource.is_empty()
                && !token_endpoint.is_empty() =>
        {
            Some(BorrowedBinding::Pinned(BorrowedPinned {
                issuer,
                resource,
                token_endpoint,
            }))
        }
        (Some(issuer), Some(resource), Some(token_endpoint), Some(client_id), Some(auth)) => {
            let auth = TokenAuth::from_word(auth)?;
            let client_secret = wire.client_secret.filter(|s| !s.is_empty());
            if (auth == TokenAuth::None) != client_secret.is_none()
                || client_id.is_empty()
                || token_endpoint.is_empty()
            {
                return None;
            }
            Some(BorrowedBinding::Found(BorrowedFound {
                issuer,
                resource,
                token_endpoint,
                client_id,
                client_secret,
                auth,
                redirect_uri: wire.redirect_uri.filter(|uri| !uri.is_empty()),
            }))
        }
        _ => return None,
    };
    Some((wire, binding))
}

// RFC 7636 §4.1: 32 random bytes base64url-encoded without padding (43 chars).
const VERIFIER_BYTES: usize = 32;
const VERIFIER_LEN: usize = 43;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State<'a> {
    #[serde(borrow)]
    issuer: &'a str,
    #[serde(borrow)]
    resource: &'a str,
    #[serde(borrow)]
    verifier: &'a str,
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    token_endpoint: Option<&'a str>,
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    client_id: Option<&'a str>,
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    auth: Option<&'a str>,
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    #[serde(default, skip_serializing_if = "is_false")]
    iss_required: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl State<'_> {
    // Enforce the sealed record cap at BEGIN so an oversized state fails before COMPLETE spends the code.
    fn encode(&self) -> Result<SecureVec, Fail> {
        let mut writer = GrantWriter::new(SecureVec::new());
        busbar_plugin_sdk::json::to_writer(&mut writer, self).map_err(|_| {
            if writer.limit_hit {
                Fail::failed_because(
                    failed::F_LIMIT,
                    "the login state exceeds the host's sealed record limit",
                )
            } else {
                internal("the login state could not be encoded")
            }
        })?;
        Ok(writer.buf)
    }
}

fn is_verifier(text: &str) -> bool {
    text.len() == VERIFIER_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) struct Begin {
    connect: bool,
    redirect_uri: Option<String>,
    state_key: Option<String>,
    scope: Option<String>,
    challenge: Option<String>,
    prior_grant: Option<SecureVec>,
}

pub(crate) struct Complete {
    connect: bool,
    callback_query: Option<SecureVec>,
    state: Option<SecureVec>,
    redirect_uri: Option<String>,
}

pub(crate) enum LoginIn {
    Begin(Begin),
    Complete(Complete),
}

impl LoginIn {
    // Walk and validate all records before rejecting unsupported steps so framing/UTF-8 errors take precedence.
    pub(crate) fn parse<'a>(
        step: Step,
        records: impl IntoIterator<Item = LoginRecord<'a>>,
    ) -> Result<LoginIn, Fail> {
        let mut begin = Begin {
            connect: false,
            redirect_uri: None,
            state_key: None,
            scope: None,
            challenge: None,
            prior_grant: None,
        };
        let mut complete = Complete {
            connect: false,
            callback_query: None,
            state: None,
            redirect_uri: None,
        };
        for rec in records {
            match rec {
                LoginRecord::Malformed => return Err(Fail::refused(refused::R_INVALID)),
                LoginRecord::Connect(_) => {
                    begin.connect = true;
                    complete.connect = true;
                }
                LoginRecord::RedirectUri(body) => {
                    let uri = text(body)?.to_owned();
                    complete.redirect_uri = Some(uri.clone());
                    begin.redirect_uri = Some(uri);
                }
                LoginRecord::StateKey(body) => begin.state_key = Some(text(body)?.to_owned()),
                LoginRecord::Scope(body) => begin.scope = Some(text(body)?.to_owned()),
                LoginRecord::Challenge(body) => begin.challenge = Some(text(body)?.to_owned()),
                LoginRecord::PriorGrant(body) => begin.prior_grant = Some(SecureVec::from(body)),
                LoginRecord::CallbackQuery(body) => {
                    complete.callback_query = Some(SecureVec::from(text(body)?.as_bytes()));
                }
                LoginRecord::State(body) => complete.state = Some(SecureVec::from(body)),
                _ => {}
            }
        }
        match step {
            Step::Begin => Ok(LoginIn::Begin(begin)),
            Step::Complete => Ok(LoginIn::Complete(complete)),
            Step::Credential | Step::Other(_) => Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                "this plugin serves redirect logins only",
            )),
        }
    }
}

fn text(body: &[u8]) -> Result<&str, Fail> {
    core::str::from_utf8(body).map_err(|_| Fail::refused(refused::R_INVALID))
}

pub(crate) enum LoginAnswer {
    Redirect { url: String, state: SecureVec },
    Grant(SecureVec),
}

pub(crate) async fn login<I: Io>(
    io: &I,
    conn: &Connection,
    step: LoginIn,
) -> Result<LoginAnswer, Fail> {
    match step {
        LoginIn::Begin(input) => begin(io, conn, &input).await,
        LoginIn::Complete(input) => complete(io, conn, input).await,
    }
}

fn only_connect() -> Fail {
    Fail::refused_because(
        refused::R_UNSUPPORTED,
        "login is served only with L_CONNECT (a caller connection)",
    )
}

fn missing(what: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, what)
}

fn security(what: &'static str) -> Fail {
    Deny::SecurityCheck.because(what)
}

fn internal(what: &'static str) -> Fail {
    Fail::failed_because(failed::F_INTERNAL, what)
}

fn new_verifier<I: Io>(io: &I) -> Result<SecureVec, Fail> {
    let mut drawn = SecureVec::zeroed(VERIFIER_BYTES);
    io.random(&mut drawn)?;
    let mut verifier = SecureVec::zeroed(VERIFIER_LEN);
    match URL_SAFE_NO_PAD.encode_slice(drawn.as_slice(), &mut verifier) {
        Ok(VERIFIER_LEN) => Ok(verifier),
        _ => Err(internal("the code verifier could not be encoded")),
    }
}

fn challenge_of<I: Io>(io: &I, verifier: &[u8]) -> Result<String, Fail> {
    Ok(busbar_plugin_sdk::codec::base64url_encode(
        &io.sha256(verifier)?,
    ))
}

struct Server<'a> {
    issuer: &'a str,
    authorization_endpoint: &'a str,
    resource: &'a str,
    client_id: &'a str,
    scope: Option<String>,
}

async fn begin<I: Io>(io: &I, conn: &Connection, input: &Begin) -> Result<LoginAnswer, Fail> {
    if !input.connect {
        return Err(only_connect());
    }
    let redirect_uri = input
        .redirect_uri
        .as_deref()
        .ok_or_else(|| missing("the login carries no L_REDIRECT_URI"))?;
    let state_key = input
        .state_key
        .as_deref()
        .ok_or_else(|| missing("the login carries no L_STATE_KEY"))?;
    let core_scope = input.scope.as_deref().filter(|s| !s.trim().is_empty());
    let found = if conn.discovered {
        let prior = input.prior_grant.as_deref().and_then(Grant::decode_found);
        let found = discover::discover(
            io,
            conn,
            &discover::Ask {
                redirect_uri,
                scope: core_scope,
                challenge: input.challenge.as_deref(),
                prior_scope: prior.as_ref().and_then(|(grant, _)| grant.scope.as_deref()),
                prior_found: prior.as_ref().and_then(|(_, found)| found.as_ref()),
            },
        )
        .await;
        scrub_stack();
        Some(found?)
    } else {
        None
    };
    let verifier = new_verifier(io)?;
    let challenge = challenge_of(io, &verifier)?;
    let server = match &found {
        Some(found) => Server {
            issuer: &found.issuer,
            authorization_endpoint: &found.authorization_endpoint,
            resource: &found.resource,
            client_id: &found.client.id,
            scope: found.scope.clone(),
        },
        None => Server {
            issuer: &conn.issuer,
            authorization_endpoint: &conn.authorization_endpoint,
            resource: &conn.resource,
            client_id: &conn.client_id,
            scope: match core_scope {
                Some(s) => Some(s.to_owned()),
                None if conn.scopes.is_empty() => None,
                None => Some(conn.scopes.join(" ")),
            },
        },
    };
    let endpoint_scope = server
        .authorization_endpoint
        .split_once('?')
        .and_then(|(_, query)| form::query_secret(query, "scope"));
    let fixed_scope = endpoint_scope.as_deref().map(credential_text);
    // Never silently narrow a scope fixed in `authorization_endpoint`'s query; refuse mismatches.
    if let (Some(fixed), Some(asked)) = (fixed_scope, server.scope.as_deref()) {
        if !same_scope(fixed, asked) {
            return Err(if found.is_some() {
                Fail::failed_because(
                    failed::F_UPSTREAM,
                    "the authorization server's authorization_endpoint fixes a scope other than the one asked for",
                )
            } else {
                Fail::refused_because(
                    refused::R_INVALID,
                    "the login asks for a scope other than the one settings.authorization_endpoint fixes",
                )
            });
        }
    }
    let query_scope = if fixed_scope.is_some() {
        None
    } else {
        server.scope.as_deref()
    };
    let state_scope = fixed_scope.or(server.scope.as_deref());
    let query = Form::new()
        .pair("response_type", "code")
        .pair("client_id", server.client_id)
        .pair("redirect_uri", redirect_uri)
        .pair_opt("scope", query_scope)
        .pair("state", state_key)
        .pair("code_challenge", &challenge)
        .pair("code_challenge_method", "S256")
        .pair("resource", server.resource)
        .into_query();
    let state = State {
        issuer: server.issuer,
        resource: server.resource,
        verifier: credential_text(&verifier),
        token_endpoint: found.as_ref().map(|f| f.token_endpoint.as_str()),
        client_id: found.as_ref().map(|f| f.client.id.as_str()),
        client_secret: found
            .as_ref()
            .and_then(|f| f.client.secret.as_deref())
            .map(credential_text),
        auth: found.as_ref().map(|f| f.client.auth.word()),
        scope: state_scope,
        iss_required: found.as_ref().is_some_and(|f| f.iss_required),
    }
    .encode()?;
    let url = form::with_query(server.authorization_endpoint, &query).ok_or_else(|| {
        if found.is_some() {
            Fail::failed_because(
                failed::F_UPSTREAM,
                "the authorization server's authorization_endpoint repeats a login parameter",
            )
        } else {
            crate::config::config_refusal(
                "settings.authorization_endpoint: query repeats a login parameter",
            )
        }
    })?;
    Ok(LoginAnswer::Redirect { url, state })
}

// RFC 6749 §3.3: scope token order is not significant.
pub(crate) fn same_scope(a: &str, b: &str) -> bool {
    fn names(s: &str) -> std::collections::BTreeSet<&str> {
        s.split(' ').filter(|n| !n.is_empty()).collect()
    }

    names(a) == names(b)
}

struct Exchange {
    form: Form,
    token_endpoint: String,
    basic: Option<SecureVec>,
    found: Option<Found>,
    scope: Option<String>,
}

fn authorization_code_form(conn: &Connection, input: Complete) -> Result<Exchange, Fail> {
    if !input.connect {
        return Err(only_connect());
    }
    let query = input
        .callback_query
        .as_deref()
        .map(credential_text)
        .ok_or_else(|| missing("the login carries no L_CALLBACK_QUERY"))?;
    let redirect_uri = input
        .redirect_uri
        .as_deref()
        .ok_or_else(|| missing("the login carries no L_REDIRECT_URI"))?;
    // Take the PKCE verifier strictly from sealed STATE.
    let sealed = input
        .state
        .as_deref()
        .ok_or_else(|| security("the login state is missing or unreadable"))?;
    let mut arena = SecureVec::zeroed(sealed.len());
    let state: State<'_> = busbar_plugin_sdk::json::from_slice_borrowed(sealed, &mut arena)
        .map_err(|_| security("the login state is missing or unreadable"))?;
    if !is_verifier(state.verifier) {
        return Err(security("the login state holds no code verifier"));
    }
    let found = if conn.discovered {
        let (Some(token_endpoint), Some(client_id), Some(auth)) =
            (state.token_endpoint, state.client_id, state.auth)
        else {
            return Err(security("the login state is not this connection's"));
        };
        let auth = TokenAuth::from_word(auth)
            .ok_or_else(|| security("the login state is not this connection's"))?;
        let client_secret = state.client_secret.map(|s| SecureVec::from(s.as_bytes()));
        if !conn.allows_issuer(state.issuer)
            || !discover::covers(state.resource, &conn.resource)
            || client_id.is_empty()
            || !discover::usable(token_endpoint)
            || (auth == TokenAuth::None) != client_secret.is_none()
        {
            return Err(security("the login state is not this connection's"));
        }
        Some(Found {
            issuer: state.issuer.to_owned(),
            resource: state.resource.to_owned(),
            token_endpoint: token_endpoint.to_owned(),
            client_id: client_id.to_owned(),
            client_secret,
            auth,
            redirect_uri: Some(redirect_uri.to_owned()),
        })
    } else {
        if state.issuer != conn.issuer
            || state.resource != conn.resource
            || state.token_endpoint.is_some()
            || state.client_id.is_some()
        {
            return Err(security("the login state is not this connection's"));
        }
        None
    };
    let verifier = state.verifier;
    // RFC 9207: verify `iss` before handling error callbacks too; require it if advertised.
    let issuer = form::query_issuer(query).map_err(security)?;
    match issuer.as_deref() {
        Some(stated) if stated != state.issuer.as_bytes() => {
            return Err(security(if conn.discovered && conn.issuer.is_empty() {
                "the authorization response names an issuer other than the one recorded at BEGIN"
            } else {
                "the authorization response names an issuer other than the configured one"
            }));
        }
        None if state.iss_required => {
            return Err(security(
                "the authorization response names no issuer, which its authorization server promised",
            ));
        }
        _ => {}
    }
    if let Some(raw) = form::query_field(query, "error") {
        let decoded = form::decode(raw);
        let named = decoded
            .as_deref()
            .map(credential_text)
            .filter(|code| plain_word(code))
            .unwrap_or("unreadable");
        if matches!(
            named,
            "invalid_request"
                | "unauthorized_client"
                | "unsupported_response_type"
                | "invalid_scope"
                | "invalid_target"
                | "invalid_authorization_details"
                | "server_error"
                | "temporarily_unavailable"
        ) {
            return Err(Fail::failed_because(
                failed::F_UPSTREAM,
                format!("the authorization server could not complete the connection ({named})"),
            ));
        }
        return Err(Fail::refused_because(
            refused::R_DENIED,
            format!("the authorization server declined the connection ({named})"),
        ));
    }
    let code = form::query_secret(query, "code")
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            missing(
                if form::query_field(query, "code").is_some_and(|c| !c.is_empty()) {
                    "the authorization response carries an unreadable code"
                } else {
                    "the authorization response carries no code"
                },
            )
        })?;
    let (client_id, token_endpoint) = match &found {
        Some(found) => (found.client_id.as_str(), found.token_endpoint.clone()),
        None => (conn.client_id.as_str(), conn.token_endpoint.clone()),
    };
    let form = Form::new()
        .pair("grant_type", "authorization_code")
        .pair("code", credential_text(&code))
        .pair("redirect_uri", redirect_uri);
    let (form, basic) = match &found {
        Some(found) => client_auth(form, client_id, found.auth, found.client_secret.as_deref())?,
        None => (form.pair("client_id", client_id), None),
    };
    let form = form
        .pair("code_verifier", verifier)
        .pair("resource", state.resource);
    let scope = state.scope.map(str::to_owned);
    Ok(Exchange {
        form,
        token_endpoint,
        basic,
        found,
        scope,
    })
}

// RFC 6749 §2.3.1 token-endpoint client authentication.
pub(crate) fn client_auth(
    form: Form,
    client_id: &str,
    auth: TokenAuth,
    secret: Option<&[u8]>,
) -> Result<(Form, Option<SecureVec>), Fail> {
    match (auth, secret) {
        (TokenAuth::None, _) => Ok((form.pair("client_id", client_id), None)),
        (TokenAuth::Secret(crate::config::ClientAuth::Post), Some(secret)) => Ok((
            form.pair("client_id", client_id)
                .pair("client_secret", credential_text(secret)),
            None,
        )),
        (TokenAuth::Secret(crate::config::ClientAuth::Basic), Some(secret)) => {
            Ok((form, Some(discover::basic(client_id, secret)?)))
        }
        (TokenAuth::Secret(_), None) => Err(security("the connection's client holds no secret")),
    }
}

async fn complete<I: Io>(io: &I, conn: &Connection, input: Complete) -> Result<LoginAnswer, Fail> {
    let exchange = authorization_code_form(conn, input);
    scrub_stack();
    let exchange = exchange?;
    let token = token::exchange_as(
        io,
        &exchange.token_endpoint,
        exchange.form,
        exchange.basic,
        if exchange.found.is_some() {
            busbar_plugin_sdk::need::egress::OPEN_WEB
        } else {
            busbar_plugin_sdk::need::egress::PROVIDER
        },
        conn.max_response,
        GrantUse::Complete,
    )
    .await
    .map_err(|rejected| {
        if let (Rejected::Client(_), Some(found)) = (&rejected, &exchange.found) {
            found.forget_rejected_client(conn);
        }
        match rejected {
            Rejected::InvalidGrant => {
                security("the authorization code or its binding was rejected")
            }
            Rejected::Client(fail) | Rejected::Fail(fail) => fail,
        }
    })?;
    let grant = Grant {
        access: token.access,
        refresh: token.refresh,
        expires_at: io.now_s().saturating_add(token.expires_in),
        // RFC 6749 §5.1: omitted response scope means the requested scope was granted.
        scope: token.scope.or(exchange.scope),
    };
    let binding = match exchange.found {
        Some(found) => GrantBinding::Found(found),
        None => GrantBinding::Pinned(Pinned::of(conn)),
    };
    Ok(LoginAnswer::Grant(grant.encode_bound(Some(&binding))?))
}

#[cfg(test)]
mod grant_tests {
    use super::{GrantWriter, SecureVec, MAX_STORED_GRANT};

    #[test]
    fn grant_writer_rejects_an_escape_before_writing_it() {
        let start = MAX_STORED_GRANT - 2;
        let mut writer = GrantWriter::new(SecureVec::zeroed(start));
        let error = busbar_plugin_sdk::json::to_writer(&mut writer, "\"").unwrap_err();
        assert_eq!(error.classify(), busbar_plugin_sdk::json::Category::Io);
        assert!(writer.limit_hit);
        // The opening quote fits, then the two-byte escape exceeds the remaining byte.
        assert_eq!(&writer.buf[start..], b"\"");
    }
}
