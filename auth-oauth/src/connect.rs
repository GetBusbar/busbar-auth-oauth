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
//! **STATE layout.** One JSON object with exactly the named members `issuer`, `resource` and `verifier` (all
//! strings; `verifier` is the 43-character base64url code_verifier). JSON members are self-delimiting and named, so
//! no value can run into another; a duplicate or missing member, a verifier of another length or alphabet, or bytes
//! that are not this object are REFUSED SECURITY_CHECK at COMPLETE. The encoded STATE and its decode arena are held
//! in the shared guarded byte owner, wiped on drop.

use std::io::{self, Write};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{Deny, LoginRecord, Step};
use serde::{Deserialize, Serialize};

use crate::config::Connection;
use crate::form::{self, Form};
use crate::io::{credential_text, scrub_stack, Io, Text};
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

/// The encoded grant, borrowed.
#[derive(Serialize)]
struct WireRef<'a> {
    access: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh: Option<&'a str>,
    expires_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
}

/// The encoded grant, borrowed from the input (an escaped member is decoded into a [`Text`], wiped when it drops).
#[derive(Deserialize)]
struct Wire<'a> {
    #[serde(borrow)]
    access: Text<'a>,
    #[serde(default, borrow)]
    refresh: Option<Text<'a>>,
    expires_at: u64,
    #[serde(default, borrow)]
    scope: Option<Text<'a>>,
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
    pub(crate) fn encode(&self) -> Result<SecureVec, Fail> {
        let wire = WireRef {
            access: credential_text(&self.access),
            refresh: self.refresh.as_deref().map(credential_text),
            expires_at: self.expires_at,
            scope: self.scope.as_deref(),
        };
        let mut writer = GrantWriter(SecureVec::new());
        crate::io::to_json_writer(&mut writer, &wire).map_err(|err| {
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
    pub(crate) fn decode(bytes: &[u8]) -> Option<Grant> {
        let wire = sonic_rs::from_slice::<Wire<'_>>(bytes);
        // No stack scrub here: this runs on every proxied request and the grant already lives in core's
        // store and the request buffer (OAUTH-HOTPATH); the cold decodes scrub.
        let wire = wire.ok()?;
        if wire.access.is_empty() {
            return None;
        }
        Some(Grant {
            access: SecureVec::from(wire.access.as_bytes()),
            refresh: wire
                .refresh
                .as_deref()
                .filter(|r| !r.is_empty())
                .map(|r| SecureVec::from(r.as_bytes())),
            expires_at: wire.expires_at,
            scope: wire.scope.as_deref().map(str::to_owned),
        })
    }
}

/// The random bytes one code_verifier draws (RFC 7636 section 4.1: 32 octets).
const VERIFIER_BYTES: usize = 32;
/// The code_verifier's length: base64url without padding of [`VERIFIER_BYTES`].
const VERIFIER_LEN: usize = 43;

/// STATE: what `login` needs of BEGIN at COMPLETE besides core's own values (the layout is in the module docs).
/// Borrowed for both directions: encoded from BEGIN's values, decoded from the sealed input (an escaped member into
/// a [`Text`], wiped when it drops).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State<'a> {
    #[serde(borrow)]
    issuer: Text<'a>,
    #[serde(borrow)]
    resource: Text<'a>,
    #[serde(borrow)]
    verifier: Text<'a>,
}

impl State<'_> {
    /// The STATE core seals.
    fn encode(&self) -> Result<SecureVec, Fail> {
        let mut encoded = SecureVec::new();
        crate::io::to_json_writer(&mut encoded, self)
            .map_err(|_| internal("the login state could not be encoded"))?;
        Ok(encoded)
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
        LoginIn::Begin(input) => begin(io, conn, &input),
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

fn begin<I: Io>(io: &I, conn: &Connection, input: &Begin) -> Result<LoginAnswer, Fail> {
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
    let verifier = new_verifier(io)?;
    let challenge = challenge_of(io, &verifier)?;
    let scope = match input.scope.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(s.to_owned()),
        None if conn.scopes.is_empty() => None,
        None => Some(conn.scopes.join(" ")),
    };
    let query = Form::new()
        .pair("response_type", "code")
        .pair("client_id", &conn.client_id)
        .pair("redirect_uri", redirect_uri)
        .pair_opt("scope", scope.as_deref())
        .pair("state", state_key)
        .pair("code_challenge", &challenge)
        .pair("code_challenge_method", "S256")
        .pair("resource", &conn.resource)
        .into_query();
    let state = State {
        issuer: Text::from(conn.issuer.as_str()),
        resource: Text::from(conn.resource.as_str()),
        verifier: Text::from(credential_text(&verifier)),
    }
    .encode()?;
    Ok(LoginAnswer::Redirect {
        url: form::with_query(&conn.authorization_endpoint, &query).ok_or_else(|| {
            crate::config::config_refusal(
                "settings.authorization_endpoint: query repeats a login parameter",
            )
        })?,
        state,
    })
}

/// Check the sealed state and build the request before releasing the callback, state and decoded code.
fn authorization_code_form(conn: &Connection, input: Complete) -> Result<Form, Fail> {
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
    let state: State<'_> = sonic_rs::from_slice(sealed)
        .map_err(|_| security("the login state is missing or unreadable"))?;
    if !is_verifier(&state.verifier) {
        return Err(security("the login state holds no code verifier"));
    }
    if *state.issuer != *conn.issuer || *state.resource != *conn.resource {
        return Err(security("the login state is not this connection's"));
    }
    let verifier: &str = &state.verifier;
    // RFC 9207: a stated issuer must match the configured issuer, including on a provider refusal.
    // Providers that omit it still work.
    let issuer = form::query_issuer(query).map_err(security)?;
    if issuer
        .as_deref()
        .is_some_and(|issuer| issuer != conn.issuer.as_bytes())
    {
        return Err(security(
            "the authorization response names an issuer other than the configured one",
        ));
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
    Ok(Form::new()
        .pair("grant_type", "authorization_code")
        .pair("code", credential_text(&code))
        .pair("redirect_uri", redirect_uri)
        .pair("client_id", &conn.client_id)
        .pair("code_verifier", verifier)
        .pair("resource", &conn.resource))
}

async fn complete<I: Io>(io: &I, conn: &Connection, input: Complete) -> Result<LoginAnswer, Fail> {
    let body = authorization_code_form(conn, input);
    // The STATE decode has returned (success or refusal): its dead frames held lanes of the verifier.
    scrub_stack();
    let body = body?;
    let token = token::exchange(
        io,
        &conn.token_endpoint,
        body,
        conn.max_response,
        GrantUse::Complete,
    )
    .await
    .map_err(|rejected| match rejected {
        Rejected::InvalidGrant => security("the authorization code or its binding was rejected"),
        Rejected::Fail(fail) => fail,
    })?;
    let grant = Grant {
        access: token.access,
        refresh: token.refresh,
        expires_at: io.now_s().saturating_add(token.expires_in),
        scope: token.scope,
    };
    Ok(LoginAnswer::Grant(grant.encode()?))
}

#[cfg(test)]
mod grant_tests {
    use super::{io, GrantWriter, SecureVec, MAX_STORED_GRANT};

    #[test]
    fn grant_writer_rejects_an_escape_before_writing_it() {
        let start = MAX_STORED_GRANT - 2;
        let mut writer = GrantWriter(SecureVec::zeroed(start));
        let error = crate::io::to_json_writer(&mut writer, "\"").unwrap_err();
        assert_eq!(error.io_error_kind(), Some(io::ErrorKind::FileTooLarge));
        // The string goes out as one quoted, escaped piece (four bytes), refused whole: nothing past the limit is written.
        assert_eq!(writer.0.len(), start);
    }
}
