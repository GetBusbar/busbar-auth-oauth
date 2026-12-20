// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-caller OAuth connections (IF section 8.3, 12.12): `login` with `L_CONNECT` for a `caller-connection`
//! instance, a public PKCE client.
//!
//! BEGIN mints the PKCE pair (RFC 7636): 32 bytes from the host DRBG (`random`) are the `code_verifier`, base64url
//! without padding (43 characters, section 4.1), and the `code_challenge` is base64url-no-pad of its SHA-256 through
//! the host `digest` (S256, section 4.2). A DRBG failure is FAILED; there is no fallback. BEGIN answers REDIRECT (the
//! `authorization_endpoint` with `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`,
//! `code_challenge` + `code_challenge_method=S256`, `resource`) and STATE = (issuer, resource, verifier).
//! COMPLETE takes the verifier only from STATE, checks the RFC 9207 `iss` against the configured issuer, FETCHes the
//! token endpoint (`grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier`,
//! `resource`) and answers GRANT: this plugin's own encoding of (access token, refresh token, expiry, scope), opaque
//! to core.
//!
//! Core mints the state key and the nonce and keeps STATE in a sealed server-side row, so the verifier never
//! reaches the user agent. Core sends no PKCE of its own; this plugin mints the pair.
//!
//! **Discovered connections.** A connection that configures no authorization server finds it at each BEGIN
//! ([`crate::discover`]: the member's challenge, L_CHALLENGE, and the caller's prior grant, L_PRIOR_GRANT, are
//! read there) and seals what it found in STATE: the issuer, the resource indicator it sent, the token endpoint,
//! the client and how that client authenticates, and whether the server promised RFC 9207 `iss`. COMPLETE
//! exchanges the code with exactly that, and the GRANT carries the same so a refresh reaches the same server with
//! the same client. A confidential client (a configured credential, or a registration that issued a secret)
//! authenticates with HTTP Basic or in the form body (RFC 6749 section 2.3.1), as it was registered.
//!
//! **STATE layout.** One JSON object with the named members `issuer`, `resource` and `verifier` (all strings;
//! `verifier` is the 43-character base64url code_verifier), and for a discovered connection also
//! `token_endpoint`, `client_id`, `auth`, and the optional `client_secret` and `iss_required`. Either form
//! carries the optional requested `scope`. JSON
//! members are self-delimiting and named, so no value can run into another; a duplicate, unknown or missing member,
//! a verifier of another length or alphabet, or bytes that are not this object are REFUSED SECURITY_CHECK at
//! COMPLETE. The encoded STATE and its decode arena are held in the shared guarded byte owner, wiped on drop.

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

/// A caller's stored grant for one upstream. Core holds the encoded bytes and never reads them.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Grant {
    pub access: SecureVec,
    pub refresh: Option<SecureVec>,
    /// Epoch seconds at which the access token expires.
    pub expires_at: u64,
    pub scope: Option<String>,
}

/// Where a discovered connection's grant came from: what its refresh presents, to whom.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Found {
    pub issuer: String,
    pub resource: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub client_secret: Option<SecureVec>,
    pub auth: TokenAuth,
    /// The login's callback, which a registration names; None in a grant written before it was recorded.
    pub redirect_uri: Option<String>,
}

/// The configured server and resource a non-discovered connection's grant is bound to.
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

/// The upstream server binding stored alongside a caller-connection grant.
#[cfg_attr(test, derive(Clone))]
pub(crate) enum GrantBinding {
    /// A configured-form connection grant pinned to `(issuer, resource, token_endpoint)`.
    Pinned(Pinned),
    /// A discovered-form connection grant carrying full discovered server and client metadata.
    Found(Found),
}

impl Found {
    /// The token endpoint refused this client: later logins stop presenting it, whatever its kind.
    pub(crate) fn forget_rejected_client(&self, conn: &Connection) {
        discover::forget(conn, &self.issuer, &self.token_endpoint, &self.client_id);
    }
}

/// The encoded grant, borrowed.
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

/// The encoded grant, borrowed from guarded input and the shared decoder's guarded arena.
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

/// The serialized JSON byte limit within the published host's 64 KiB record, after its 16-byte IV and 32-byte MAC.
const MAX_STORED_GRANT: usize = 64 * 1024 - 16 - 32;

/// Write serialized grant fragments directly into guarded storage within the host's limit.
struct GrantWriter(SecureVec);

impl Write for GrantWriter {
    fn write(&mut self, fragment: &[u8]) -> io::Result<usize> {
        let remaining = MAX_STORED_GRANT
            .checked_sub(self.0.len())
            .ok_or(io::ErrorKind::FileTooLarge)?;
        if fragment.len() > remaining {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.write(fragment)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Grant {
    /// Encode the grant within the JSON byte limit of the host's sealed record.
    #[cfg(test)]
    pub(crate) fn encode(&self) -> Result<SecureVec, Fail> {
        self.encode_bound(None)
    }

    /// Encode the grant within the host's sealed record limit, with its server binding (configured pin or
    /// discovered server and client) beside the tokens.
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
        let mut writer = GrantWriter(SecureVec::new());
        sonic_rs::to_writer_io(&mut writer, &wire).map_err(|err| {
            if err.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                Fail::failed_because(
                    failed::F_LIMIT,
                    "the OAuth connection grant exceeds the host's sealed record limit",
                )
            } else {
                internal("the grant could not be encoded")
            }
        })?;
        Ok(writer.0)
    }

    /// The grant `bytes` hold, or None when they are not one this plugin wrote.
    #[cfg(test)]
    pub(crate) fn decode(bytes: &[u8]) -> Option<Grant> {
        Grant::decode_bound(bytes).map(|(grant, _)| grant)
    }

    /// The grant `bytes` hold, or None when they are not one this plugin wrote, with a discovered connection's server and client when the grant states them.
    pub(crate) fn decode_found(bytes: &[u8]) -> Option<(Grant, Option<Found>)> {
        let (grant, binding) = Grant::decode_bound(bytes)?;
        let found = match binding {
            Some(GrantBinding::Found(found)) => Some(found),
            Some(GrantBinding::Pinned(_)) | None => None,
        };
        Some((grant, found))
    }

    /// Validated caller-grant preparation for one outbound request, postponing refresh-only allocations
    /// (`client_secret`, `refresh`, and binding strings) until a refresh is actually needed.
    #[cfg(test)]
    pub(crate) fn validate_bound(bytes: &[u8]) -> bool {
        let mut decoded = SecureVec::zeroed(bytes.len());
        parse_bound_wire(bytes, &mut decoded).is_some()
    }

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

    /// The grant `bytes` hold, or None when they are not one this plugin wrote, with its server binding
    /// (configured pin or discovered server and client) when the grant states it.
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
    let wire = sonic_rs::from_slice_borrowed::<Wire<'_>>(bytes, decoded);
    // No stack scrub here: this runs on every proxied request and the grant already lives in core's
    // store and the request buffer (OAUTH-HOTPATH); the cold decodes scrub.
    let wire = wire.ok()?;
    if wire.access.is_empty() {
        return None;
    }
    // A grant states either no binding (legacy unpinned), a configured (issuer, resource, token_endpoint)
    // pin, or a full discovered server+client tuple; any partial combination is rejected.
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

/// The random bytes one code_verifier draws (RFC 7636 section 4.1: 32 octets).
const VERIFIER_BYTES: usize = 32;
/// The code_verifier's length: base64url without padding of [`VERIFIER_BYTES`].
const VERIFIER_LEN: usize = 43;

/// STATE: what `login` needs of BEGIN at COMPLETE besides core's own values (the layout is in the module docs).
/// Borrowed for both directions: encoded from BEGIN's values, decoded from guarded input into a guarded arena.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State<'a> {
    #[serde(borrow)]
    issuer: &'a str,
    #[serde(borrow)]
    resource: &'a str,
    #[serde(borrow)]
    verifier: &'a str,
    // A discovered connection's server and client (absent for a configured one).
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
    /// The STATE core seals.
    /// Capped like a grant: an oversized STATE fails at BEGIN, before COMPLETE spends the code.
    fn encode(&self) -> Result<SecureVec, Fail> {
        let mut writer = GrantWriter(SecureVec::new());
        sonic_rs::to_writer_io(&mut writer, self).map_err(|err| {
            if err.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                Fail::failed_because(
                    failed::F_LIMIT,
                    "the login state exceeds the host's sealed record limit",
                )
            } else {
                internal("the login state could not be encoded")
            }
        })?;
        Ok(writer.0)
    }
}

/// A code_verifier this plugin minted: exactly [`VERIFIER_LEN`] base64url characters.
fn is_verifier(text: &str) -> bool {
    text.len() == VERIFIER_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// BEGIN's inputs.
pub(crate) struct Begin {
    connect: bool,
    redirect_uri: Option<String>,
    state_key: Option<String>,
    scope: Option<String>,
    /// L_CHALLENGE: the member's `Bearer` challenge (auth revision 2).
    challenge: Option<String>,
    /// L_PRIOR_GRANT: the caller's stored grant (auth revision 2), guarded.
    prior_grant: Option<SecureVec>,
}

/// COMPLETE's inputs.
pub(crate) struct Complete {
    connect: bool,
    callback_query: Option<SecureVec>,
    state: Option<SecureVec>,
    redirect_uri: Option<String>,
}

/// One login step's input.
pub(crate) enum LoginIn {
    Begin(Begin),
    Complete(Complete),
}

impl LoginIn {
    /// The login records of `step`, walked in order: a framing fault or a text record that is not UTF-8 refuses
    /// R_INVALID where the walk meets it, a record sent twice counts as the last one, a record this plugin does
    /// not read is skipped unjudged. Only then is a step other than BEGIN and COMPLETE (a credential login) refused.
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
                // Any other record falls here: this plugin mints its own PKCE pair.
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

/// A text login record's body, refused R_INVALID when it is not UTF-8.
fn text(body: &[u8]) -> Result<&str, Fail> {
    core::str::from_utf8(body).map_err(|_| Fail::refused(refused::R_INVALID))
}

/// What `login` answers.
pub(crate) enum LoginAnswer {
    /// BEGIN: the authorization URL and the STATE core seals (it holds the code_verifier, so it is guarded).
    Redirect { url: String, state: SecureVec },
    /// COMPLETE: the caller's grant.
    Grant(SecureVec),
}

/// One login step of a `caller-connection` instance.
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

/// A fresh code_verifier (RFC 7636 section 4.1): [`VERIFIER_BYTES`] from the host DRBG, base64url without padding.
/// A DRBG failure is the host's FAILED; nothing is drawn any other way.
fn new_verifier<I: Io>(io: &I) -> Result<SecureVec, Fail> {
    let mut drawn = SecureVec::zeroed(VERIFIER_BYTES);
    io.random(&mut drawn)?;
    let mut verifier = SecureVec::zeroed(VERIFIER_LEN);
    match URL_SAFE_NO_PAD.encode_slice(drawn.as_slice(), &mut verifier) {
        Ok(VERIFIER_LEN) => Ok(verifier),
        _ => Err(internal("the code verifier could not be encoded")),
    }
}

/// The S256 code_challenge of `verifier` (RFC 7636 section 4.2): base64url-no-pad of SHA-256, hashed by the host.
fn challenge_of<I: Io>(io: &I, verifier: &[u8]) -> Result<String, Fail> {
    Ok(busbar_plugin_sdk::codec::base64url_encode(
        &io.sha256(verifier)?,
    ))
}

/// The authorization server and client one login runs against: configured, or found at BEGIN.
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
        // The prior grant's decode and a registration's have returned: their dead frames held token lanes.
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
    // A scope the endpoint fixes is what is sent: a login asking for another is refused, never silently
    // narrowed, and STATE records the scope actually sent.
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

/// Whether two space-separated scope lists name the same scopes (RFC 6749 section 3.3: order is not significant).
pub(crate) fn same_scope(a: &str, b: &str) -> bool {
    fn names(s: &str) -> std::collections::BTreeSet<&str> {
        s.split(' ').filter(|n| !n.is_empty()).collect()
    }

    names(a) == names(b)
}

/// What COMPLETE sends the token endpoint, checked against the sealed STATE.
struct Exchange {
    form: Form,
    token_endpoint: String,
    /// A client authenticating with HTTP Basic: the guarded `authorization` value.
    basic: Option<SecureVec>,
    /// The discovered server and client the grant records.
    found: Option<Found>,
    scope: Option<String>,
}

/// Check the sealed state and build the request before releasing the callback, state and decoded code.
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
    // The verifier comes only from STATE, which core sealed at BEGIN: a STATE without one, or one that is not
    // this plugin's layout, fails the state check.
    let sealed = input
        .state
        .as_deref()
        .ok_or_else(|| security("the login state is missing or unreadable"))?;
    let mut arena = SecureVec::zeroed(sealed.len());
    let state: State<'_> = sonic_rs::from_slice_borrowed(sealed, &mut arena)
        .map_err(|_| security("the login state is missing or unreadable"))?;
    if !is_verifier(state.verifier) {
        return Err(security("the login state holds no code verifier"));
    }
    // A configured connection's STATE names its configured server; a discovered one's names the server BEGIN
    // found for this connection's resource, and the client it presented there.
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
            // The callback this login's client was registered (or re-used) for.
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
    // RFC 9207: a stated issuer must match the login's issuer, including on a provider refusal. Providers that
    // omit it still work, unless their metadata promised it.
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
            // A code that is present but does not decode to text is unreadable, not missing.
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

/// The client's authentication on a token request (RFC 6749 section 2.3.1): a public client names its
/// `client_id` in the form; `client_secret_post` adds its secret there; `client_secret_basic` sends both in
/// HTTP Basic instead.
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
    // The STATE decode has returned (success or refusal): its dead frames held lanes of the verifier.
    scrub_stack();
    let exchange = exchange?;
    let token = token::exchange_as(
        io,
        &exchange.token_endpoint,
        exchange.form,
        exchange.basic,
        if exchange.found.is_some() {
            // A discovered token endpoint is a public document's host: the open web.
            busbar_plugin_sdk::need::egress::OPEN_WEB
        } else {
            busbar_plugin_sdk::need::egress::PROVIDER
        },
        conn.max_response,
        GrantUse::Complete,
    )
    .await
    .map_err(|rejected| {
        // An explicit client refusal invalidates the cached registration and prior-grant reuse.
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
        // An authorization server that grants exactly what was asked may state no scope (RFC 6749 section 5.1).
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
    use super::{io, GrantWriter, SecureVec, MAX_STORED_GRANT};

    #[test]
    fn grant_writer_rejects_an_escape_before_writing_it() {
        let start = MAX_STORED_GRANT - 2;
        let mut writer = GrantWriter(SecureVec::zeroed(start));
        let error = sonic_rs::to_writer_io(&mut writer, "\"").unwrap_err();
        assert_eq!(error.io_error_kind(), Some(io::ErrorKind::FileTooLarge));
        // The opening quote fits, then the two-byte escape exceeds the remaining byte.
        assert_eq!(&writer.0[start..], b"\"");
    }
}
