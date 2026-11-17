// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-caller OAuth connections (IF section 8.3, 12.12): `login` with `L_CONNECT` for an `oauth-connection`
//! instance, a public PKCE client.
//!
//! BEGIN answers REDIRECT (the `authorization_endpoint` with `response_type=code`, `client_id`, `redirect_uri`,
//! `scope`, `state`, `code_challenge` + `code_challenge_method=S256`, `resource`) and STATE = (issuer, resource).
//! COMPLETE checks the RFC 9207 `iss` against the configured issuer, FETCHes the token endpoint
//! (`grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier`, `resource`) and answers
//! GRANT: this plugin's own encoding of (access token, refresh token, expiry, scope), opaque to core.
//!
//! Core mints the PKCE pair, the state key and the nonce (round 22): this plugin draws no random bytes and
//! computes no digest, so it cannot hold a verifier or a challenge of its own. STATE carries neither.

use busbar_plugin_abi::auth::{self as kind, tag as atag};
use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::records::{Full, Records, Writer};
use busbar_plugin_abi::secure::SecureVec;
use serde::{Deserialize, Serialize};

use crate::config::Connection;
use crate::form::{self, Form};
use crate::io::{credential_text, Io};
use crate::token::{self, plain_word, Rejected};

/// A caller's stored grant for one upstream. Core holds the encoded bytes and never reads them.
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

/// The encoded grant, owned.
#[derive(Deserialize)]
struct Wire {
    #[serde(deserialize_with = "crate::io::secret_json")]
    access: SecureVec,
    #[serde(default, deserialize_with = "crate::io::optional_secret_json")]
    refresh: Option<SecureVec>,
    expires_at: u64,
    #[serde(default)]
    scope: Option<String>,
}

impl Grant {
    /// The grant core stores.
    pub(crate) fn encode(&self) -> Result<SecureVec, Fail> {
        let wire = WireRef {
            access: credential_text(&self.access),
            refresh: self.refresh.as_deref().map(credential_text),
            expires_at: self.expires_at,
            scope: self.scope.as_deref(),
        };
        // sonic-rs requires WriteExt rather than std::io::Write. Keep the existing serializer
        // until its shared guarded sink is available; adopting the result does not wipe its scratch.
        sonic_rs::to_vec(&wire).map(SecureVec::from).map_err(|_| {
            Fail::failed_because(
                busbar_plugin_abi::fail::failed::F_INTERNAL,
                "the grant could not be encoded",
            )
        })
    }

    /// The grant `bytes` hold, or None when they are not one this plugin wrote.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Grant> {
        let wire: Wire = sonic_rs::from_slice(bytes).ok()?;
        if wire.access.is_empty() {
            return None;
        }
        Some(Grant {
            access: wire.access,
            refresh: wire.refresh.filter(|r| !r.is_empty()),
            expires_at: wire.expires_at,
            scope: wire.scope,
        })
    }
}

/// STATE: what `login` needs of BEGIN at COMPLETE besides core's own values.
#[derive(Serialize, Deserialize)]
struct State {
    issuer: String,
    resource: String,
}

/// BEGIN's inputs.
pub(crate) struct Begin {
    connect: bool,
    redirect_uri: Option<String>,
    state_key: Option<String>,
    code_challenge: Option<String>,
    scope: Option<String>,
}

/// COMPLETE's inputs.
pub(crate) struct Complete {
    connect: bool,
    callback_query: Option<SecureVec>,
    state: Option<Vec<u8>>,
    redirect_uri: Option<String>,
    code_verifier: Option<SecureVec>,
}

/// One login step's input.
pub(crate) enum LoginIn {
    Begin(Begin),
    Complete(Complete),
}

impl LoginIn {
    /// The L_* records of `step`. A step other than BEGIN and COMPLETE (a credential login) is not served.
    pub(crate) fn parse(step: u32, bytes: &[u8]) -> Result<LoginIn, Fail> {
        let mut begin = Begin {
            connect: false,
            redirect_uri: None,
            state_key: None,
            code_challenge: None,
            scope: None,
        };
        let mut complete = Complete {
            connect: false,
            callback_query: None,
            state: None,
            redirect_uri: None,
            code_verifier: None,
        };
        let text = |rec: &busbar_plugin_abi::records::Rec<'_>| -> Result<String, Fail> {
            Ok(rec.text()?.to_owned())
        };
        for rec in Records::new(bytes) {
            let rec = rec?;
            match rec.tag {
                atag::L_CONNECT => {
                    begin.connect = true;
                    complete.connect = true;
                }
                atag::L_REDIRECT_URI => {
                    let uri = text(&rec)?;
                    complete.redirect_uri = Some(uri.clone());
                    begin.redirect_uri = Some(uri);
                }
                atag::L_STATE_KEY => begin.state_key = Some(text(&rec)?),
                atag::L_CODE_CHALLENGE => begin.code_challenge = Some(text(&rec)?),
                atag::L_SCOPE => begin.scope = Some(text(&rec)?),
                atag::L_CALLBACK_QUERY => {
                    complete.callback_query = Some(SecureVec::from(rec.text()?.as_bytes()));
                }
                atag::L_STATE => complete.state = Some(rec.body.to_vec()),
                atag::L_CODE_VERIFIER => {
                    complete.code_verifier = Some(SecureVec::from(rec.text()?.as_bytes()));
                }
                _ => {}
            }
        }
        match step {
            kind::LOGIN_BEGIN => Ok(LoginIn::Begin(begin)),
            kind::LOGIN_COMPLETE => Ok(LoginIn::Complete(complete)),
            _ => Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                "this plugin serves redirect logins only",
            )),
        }
    }
}

/// What `login` answers.
pub(crate) enum LoginAnswer {
    /// BEGIN: the authorization URL and the STATE core stores.
    Redirect { url: String, state: Vec<u8> },
    /// COMPLETE: the caller's grant.
    Grant(SecureVec),
}

impl LoginAnswer {
    pub(crate) fn write(&self, w: &mut impl Writer) -> Result<(), Full> {
        match self {
            LoginAnswer::Redirect { url, state } => {
                w.put_text(atag::REDIRECT, url)?;
                w.put(atag::STATE, state)
            }
            LoginAnswer::Grant(grant) => w.put(atag::GRANT, grant),
        }
    }
}

/// One login step of an `oauth-connection` instance.
pub(crate) async fn login<I: Io>(
    io: &I,
    conn: &Connection,
    step: LoginIn,
) -> Result<LoginAnswer, Fail> {
    match step {
        LoginIn::Begin(input) => begin(conn, &input),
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
    Fail::refused_because(kind::SECURITY_CHECK, what)
}

fn begin(conn: &Connection, input: &Begin) -> Result<LoginAnswer, Fail> {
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
    let challenge = input
        .code_challenge
        .as_deref()
        .ok_or_else(|| missing("the login carries no L_CODE_CHALLENGE"))?;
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
        .pair("code_challenge", challenge)
        .pair("code_challenge_method", "S256")
        .pair("resource", &conn.resource)
        .into_query();
    let state = sonic_rs::to_vec(&State {
        issuer: conn.issuer.clone(),
        resource: conn.resource.clone(),
    })
    .map_err(|_| {
        Fail::failed_because(
            busbar_plugin_abi::fail::failed::F_INTERNAL,
            "the login state could not be encoded",
        )
    })?;
    Ok(LoginAnswer::Redirect {
        url: form::with_query(&conn.authorization_endpoint, &query),
        state,
    })
}

async fn complete<I: Io>(io: &I, conn: &Connection, input: Complete) -> Result<LoginAnswer, Fail> {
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
    let verifier = input
        .code_verifier
        .as_deref()
        .map(credential_text)
        .ok_or_else(|| missing("the login carries no L_CODE_VERIFIER"))?;
    let state: State = input
        .state
        .as_deref()
        .and_then(|bytes| sonic_rs::from_slice(bytes).ok())
        .ok_or_else(|| security("the login state is missing or unreadable"))?;
    if state.issuer != conn.issuer || state.resource != conn.resource {
        return Err(security("the login state is not this connection's"));
    }
    if let Some(declined) = form::query_value(query, "error") {
        let named = if plain_word(&declined) {
            declined
        } else {
            String::from("unreadable")
        };
        return Err(Fail::refused_because(
            refused::R_DENIED,
            format!("the authorization server declined the connection ({named})"),
        ));
    }
    // RFC 9207: an `iss` the server states must be the configured issuer; one it does not state is accepted.
    if let Some(iss) = form::query_value(query, "iss") {
        if iss != conn.issuer {
            return Err(security(
                "the authorization response names an issuer other than the configured one",
            ));
        }
    }
    let code = form::query_secret(query, "code")
        .filter(|c| !c.is_empty())
        .ok_or_else(|| missing("the authorization response carries no code"))?;
    let body = Form::new()
        .pair("grant_type", "authorization_code")
        .pair("code", credential_text(&code))
        .pair("redirect_uri", redirect_uri)
        .pair("client_id", &conn.client_id)
        .pair("code_verifier", verifier)
        .pair("resource", &conn.resource);
    let token = token::exchange(io, &conn.token_endpoint, &body, conn.max_response)
        .await
        .map_err(Rejected::into_fail)?;
    let grant = Grant {
        access: token.access,
        refresh: token.refresh,
        expires_at: io.now_s().saturating_add(token.expires_in),
        scope: token.scope,
    };
    Ok(LoginAnswer::Grant(grant.encode()?))
}
