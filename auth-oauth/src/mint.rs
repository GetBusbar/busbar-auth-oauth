// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `outbound`: credentials for one upstream request. One call is at most one mint (IF section 12.2, round 23): one
//! FETCH of the token endpoint, then `authorization: Bearer <token>` and `F_CACHE_S` = the issuer's `expires_in`
//! (0 included), or FAILED with the endpoint's Retry-After as a fact, or REFUSED. This module keeps no cell, no
//! ticket, no waiter, no schedule, no backoff and no timing constant: core owns the credential cache, its
//! single-flight, its refresh-ahead margin, the failure window, the rate floor and the hold cap.
//!
//! `caller-connection` presents the caller's own grant (O_CALLER_GRANT) when its remaining validity is at least
//! `F_MIN_VALID_S` (core's margin, a fact core states), and otherwise refreshes it (one FETCH) and answers the new
//! grant as `GRANT_UPDATE`.

use core::mem::size_of;

use busbar_plugin_sdk::auth::{self as kind, tag as atag};
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::records::{
    record_size, tag, FactRec, Full, PairRec, Pod, Records, Reply, Writer,
};
use busbar_plugin_sdk::secure::SecureVec;

use crate::config::{config_refusal, Binding, Client, Connection, Exchange, Jwt};
use crate::connect::Grant;
use crate::errors;
use crate::form::Form;
use crate::io::{credential_text, Io};
use crate::jwt;
use crate::token::{self, GrantUse, Rejected, Token};

/// RFC 8693 section 3: an access token, the default `subject_token_type` and always the `requested_token_type`.
pub(crate) const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// RFC 8693 section 3: a JWT, the other issued token type a call may present as a bearer.
pub(crate) const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
/// RFC 8693 section 2.1.
const EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// RFC 7523 section 2.1.
const JWT_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

const AUTHORIZATION_NAME: &[u8] = b"authorization";
const BEARER_PREFIX: &[u8] = b"Bearer ";
const AUTHORIZATION_PAIR_PREFIX_LEN: usize =
    size_of::<PairRec>() + AUTHORIZATION_NAME.len() + BEARER_PREFIX.len();

fn pod_bytes<T: Pod>(value: &T) -> &[u8] {
    value.as_bytes()
}

/// What one `outbound` call asks: the per-call down-scope (O_SCOPE, only for a STYLE_SCOPE style), the caller's
/// stored grant (O_CALLER_GRANT, only for a STYLE_CALLER style) and core's margin (`F_MIN_VALID_S`).
#[derive(Default)]
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Ask {
    pub scope: Option<String>,
    pub grant: Option<Grant>,
    pub min_valid_s: u64,
}

impl Ask {
    /// The O_* records of one outbound request. Records this plugin does not read (the method, the URL, the
    /// headers) are skipped.
    pub(crate) fn parse(binding: &Binding, bytes: &[u8]) -> Result<Ask, Fail> {
        let mut ask = Ask::default();
        let mut grant = None;
        for rec in Records::new(bytes) {
            let rec = rec?;
            match rec.tag {
                atag::O_SCOPE => ask.scope = Some(rec.text()?.to_owned()),
                atag::O_CALLER_GRANT => grant = Some(rec.body),
                tag::FACT => {
                    let fact: FactRec = rec.pod()?;
                    if fact.key == kind::F_MIN_VALID_S {
                        ask.min_valid_s = fact.value;
                    }
                }
                _ => {}
            }
        }
        // Decode only the last grant, after every record has been checked.
        if let (Binding::Connection(_), Some(blob)) = (binding, grant) {
            ask.grant = Some(
                Grant::decode(blob)
                    .ok_or_else(|| connect_required("the held connection could not be read"))?,
            );
        }
        Ok(ask)
    }
}

/// The answer of one `outbound`: the bearer to present, how long it lives, and (a refreshed caller grant only)
/// the grant core stores in place of the one it sent.
pub(crate) struct Answer {
    pub token: SecureVec,
    pub cache_s: u64,
    pub grant_update: Option<SecureVec>,
}

impl Answer {
    fn minted(token: Token) -> Answer {
        Answer {
            cache_s: token.expires_in,
            token: token.access,
            grant_update: None,
        }
    }

    /// Size the terminal reply for all records before writing any of them.
    pub(crate) fn reply(&self) -> Result<Reply, Full> {
        let header_size = AUTHORIZATION_PAIR_PREFIX_LEN
            .checked_add(self.token.len())
            .and_then(record_size)
            .ok_or(Full)?;
        let grant_size = match &self.grant_update {
            Some(grant) => record_size(grant.len()).ok_or(Full)?,
            None => 0,
        };
        let cache_size = record_size(size_of::<FactRec>()).ok_or(Full)?;
        let capacity = header_size
            .checked_add(grant_size)
            .and_then(|size| size.checked_add(cache_size))
            .ok_or(Full)?;
        let mut reply = Reply::with_capacity(capacity);
        self.write(&mut reply)?;
        Ok(reply)
    }

    /// SET_HEADER, GRANT_UPDATE? and FACT(F_CACHE_S), in the frozen order.
    pub(crate) fn write(&self, w: &mut impl Writer) -> Result<(), Full> {
        let pair = PairRec {
            name_len: u32::try_from(AUTHORIZATION_NAME.len()).map_err(|_| Full)?,
            _r: 0,
        };
        w.put_parts(
            atag::SET_HEADER,
            &[
                pod_bytes(&pair),
                AUTHORIZATION_NAME,
                BEARER_PREFIX,
                &self.token,
            ],
        )?;
        if let Some(grant) = &self.grant_update {
            w.put(atag::GRANT_UPDATE, grant)?;
        }
        w.put_fact(kind::F_CACHE_S, self.cache_s)
    }
}

/// One mint for `binding`.
pub(crate) async fn outbound<I: Io>(io: &I, binding: &Binding, ask: Ask) -> Result<Answer, Fail> {
    match binding {
        Binding::Jwt(cfg) => jwt_bearer(io, cfg).await,
        Binding::Client(cfg) => client_credentials(io, cfg).await,
        Binding::Exchange(cfg) => token_exchange(io, cfg, &ask).await,
        Binding::Connection(cfg) => connection(io, cfg, ask).await,
    }
}

/// The credential's bytes as text.
fn secret_text<'a>(bytes: &'a SecureVec, what: &str) -> Result<&'a str, Fail> {
    core::str::from_utf8(bytes)
        .map_err(|_| config_refusal(format!("credential: the {what} is not UTF-8 text")))
}

/// An `oauth-client-credentials` credential split at its first `:` into a non-empty client id and secret (so a
/// secret may contain `:`), as a mint sends it and as `open` judges it.
///
/// # Errors
/// REFUSED `R_CONFIG` naming the shape, never a byte of the credential.
pub(crate) fn client_pair(secret: &SecureVec) -> Result<(&str, &str), Fail> {
    let text = secret_text(secret, "client credential")?;
    match text.split_once(':') {
        Some((id, secret)) if !id.is_empty() && !secret.is_empty() => Ok((id, secret)),
        _ => Err(config_refusal(
            "credential: an oauth-client-credentials credential is `client_id:client_secret`",
        )),
    }
}

/// Check the credential fields used by this binding at open (boot, apply, `--validate`), with one SECRET
/// read and no network request. The host verifies key structure when a mint requires signing. Styles whose
/// credential is presented as it is (token exchange) or that take none (connection) are not judged here.
///
/// # Errors
/// The SECRET Need's own failure; [`client_pair`]'s and [`jwt::vet`]'s refusals.
pub(crate) async fn vet<I: Io>(io: &I, binding: &Binding) -> Result<(), Fail> {
    match binding {
        Binding::Jwt(cfg) => {
            let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
            jwt::vet(cfg, &secret)
        }
        Binding::Client(cfg) => {
            let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
            client_pair(&secret).map(drop)
        }
        Binding::Exchange(_) | Binding::Connection(_) => Ok(()),
    }
}

async fn jwt_bearer<I: Io>(io: &I, cfg: &Jwt) -> Result<Answer, Fail> {
    let (endpoint, form) = {
        let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
        let jwt::Assertion { endpoint, signed } = jwt::assertion(io, cfg, &secret, io.now_s())?;
        let form = Form::new()
            .pair("grant_type", JWT_GRANT)
            .pair("assertion", credential_text(&signed));
        (endpoint, form)
    };
    let token = token::exchange(io, &endpoint, form, cfg.max_response, GrantUse::Outbound)
        .await
        .map_err(Rejected::into_fail)?;
    Ok(Answer::minted(token))
}

async fn client_credentials<I: Io>(io: &I, cfg: &Client) -> Result<Answer, Fail> {
    let form = {
        let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
        let (client_id, client_secret) = client_pair(&secret)?;
        Form::new()
            .pair("grant_type", "client_credentials")
            .pair("client_id", client_id)
            .pair("client_secret", client_secret)
            .pair_opt("scope", cfg.scope.as_deref())
    };
    let token = token::exchange(
        io,
        &cfg.token_url,
        form,
        cfg.max_response,
        GrantUse::Outbound,
    )
    .await
    .map_err(Rejected::into_fail)?;
    Ok(Answer::minted(token))
}

async fn token_exchange<I: Io>(io: &I, cfg: &Exchange, ask: &Ask) -> Result<Answer, Fail> {
    let scope = ask.scope.as_deref();
    if scope.is_some_and(|s| s.trim().is_empty()) {
        return Err(Fail::refused_because(
            refused::R_INVALID,
            "the requested token exchange scope is blank",
        ));
    }
    let form = {
        let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
        let subject = secret_text(&secret, "subject token")?;
        if subject.is_empty() {
            return Err(config_refusal("credential: the subject token is empty"));
        }
        Form::new()
            .pair("grant_type", EXCHANGE_GRANT)
            .pair("subject_token", subject)
            .pair(
                "subject_token_type",
                cfg.subject_token_type
                    .as_deref()
                    .unwrap_or(ACCESS_TOKEN_TYPE),
            )
            .pair("requested_token_type", ACCESS_TOKEN_TYPE)
            .pair("resource", &cfg.resource)
            .pair_opt("scope", scope)
    };
    let token = token::exchange(
        io,
        &cfg.token_url,
        form,
        cfg.max_response,
        GrantUse::Outbound,
    )
    .await
    .map_err(Rejected::into_fail)?;
    if let Some(kind) = token.issued_token_type.as_deref() {
        if kind != ACCESS_TOKEN_TYPE && kind != JWT_TOKEN_TYPE {
            return Err(Fail::failed_because(
                failed::F_PROTOCOL,
                "the token exchange answered an issued_token_type that is not an access token",
            )
            .with_error(errors::MINT_FAILED));
        }
    }
    if let Some(requested) = scope {
        let within_request = token.scope.as_deref().is_none_or(|issued| {
            let requested: std::collections::BTreeSet<_> =
                requested.split(' ').filter(|s| !s.is_empty()).collect();
            issued.split(' ').all(|name| requested.contains(name))
        });
        if token.invalid_scope_report || !within_request {
            return Err(Fail::failed_because(
                failed::F_PROTOCOL,
                "the token exchange returned an invalid scope or granted scope outside the requested down-scope",
            ).with_error(errors::MINT_FAILED));
        }
    }
    Ok(Answer::minted(token))
}

/// REFUSED `R_CONNECT_REQUIRED`: core deletes the grant and renders its "connect again" answer.
fn connect_required(why: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONNECT_REQUIRED, why)
}

async fn connection<I: Io>(io: &I, cfg: &Connection, ask: Ask) -> Result<Answer, Fail> {
    let Some(grant) = ask.grant else {
        return Err(connect_required("no connection is held for this upstream"));
    };
    let now = io.now_s();
    let remaining = grant.expires_at.saturating_sub(now);
    if remaining > 0 && remaining >= ask.min_valid_s {
        return Ok(Answer {
            token: grant.access,
            cache_s: remaining,
            grant_update: None,
        });
    }
    // The refreshed response replaces this access token. Release it before the endpoint call.
    drop(grant.access);
    let Some(refresh) = grant.refresh.as_deref() else {
        return Err(connect_required(
            "the held connection needs a refresh but holds no refresh token",
        ));
    };
    let form = Form::new()
        .pair("grant_type", "refresh_token")
        .pair("refresh_token", credential_text(refresh))
        .pair("client_id", &cfg.client_id)
        .pair("resource", &cfg.resource);
    let token = match token::exchange(
        io,
        &cfg.token_endpoint,
        form,
        cfg.max_response,
        GrantUse::Outbound,
    )
    .await
    {
        Ok(token) => token,
        Err(Rejected::InvalidGrant) => {
            return Err(connect_required(
                "the authorization server no longer honours the connection",
            ));
        }
        Err(Rejected::Fail(fail)) => return Err(fail),
    };
    let expires_in = token.expires_in;
    let next = Grant {
        access: token.access,
        refresh: token.refresh.or(grant.refresh),
        expires_at: io.now_s().saturating_add(expires_in),
        scope: token.scope.or(grant.scope),
    };
    let update = next.encode()?;
    Ok(Answer {
        token: next.access,
        cache_s: expires_in,
        grant_update: Some(update),
    })
}
