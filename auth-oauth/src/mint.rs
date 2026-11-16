// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `outbound`: credentials for one upstream request. One call is at most one mint (IF section 12.2, round 23): one
//! FETCH of the token endpoint, then `authorization: Bearer <token>` and `F_CACHE_S` = the issuer's `expires_in`
//! (0 included), or FAILED with the endpoint's Retry-After as a fact, or REFUSED. This module keeps no cell, no
//! ticket, no waiter, no schedule, no backoff and no timing constant: core owns the credential cache, its
//! single-flight, its refresh-ahead margin, the failure window, the rate floor and the hold cap.
//!
//! `oauth-connection` presents the caller's own grant (O_CALLER_GRANT) when its remaining validity is at least
//! `F_MIN_VALID_S` (core's margin, a fact core states), and otherwise refreshes it (one FETCH) and answers the new
//! grant as `GRANT_UPDATE`.

use busbar_plugin_abi::auth::{self as kind, tag as atag};
use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::records::{tag, FactRec, Full, Records, Writer};
use zeroize::Zeroizing;

use crate::config::{config_refusal, Binding, Client, Connection, Exchange, Jwt};
use crate::connect::Grant;
use crate::errors;
use crate::form::Form;
use crate::io::Io;
use crate::jwt;
use crate::token::{self, Rejected, Token};

/// RFC 8693 section 3: an access token, the default `subject_token_type` and always the `requested_token_type`.
pub(crate) const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// RFC 8693 section 3: a JWT, the other issued token type a call may present as a bearer.
pub(crate) const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
/// RFC 8693 section 2.1.
const EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// RFC 7523 section 2.1.
const JWT_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// What one `outbound` call asks: the per-call down-scope (O_SCOPE, only for a STYLE_SCOPE style), the caller's
/// stored grant (O_CALLER_GRANT, only for a STYLE_CALLER style) and core's margin (`F_MIN_VALID_S`).
#[derive(Default)]
pub(crate) struct Ask {
    pub scope: Option<String>,
    pub grant: Option<Zeroizing<Vec<u8>>>,
    pub min_valid_s: u64,
}

impl Ask {
    /// The O_* records of one outbound request. Records this plugin does not read (the method, the URL, the
    /// headers) are skipped.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Ask, Fail> {
        let mut ask = Ask::default();
        for rec in Records::new(bytes) {
            let rec = rec?;
            match rec.tag {
                atag::O_SCOPE => ask.scope = Some(rec.text()?.to_owned()),
                atag::O_CALLER_GRANT => ask.grant = Some(Zeroizing::new(rec.body.to_vec())),
                tag::FACT => {
                    let fact: FactRec = rec.pod()?;
                    if fact.key == kind::F_MIN_VALID_S {
                        ask.min_valid_s = fact.value;
                    }
                }
                _ => {}
            }
        }
        Ok(ask)
    }
}

/// The answer of one `outbound`: the bearer to present, how long it lives, and (a refreshed caller grant only)
/// the grant core stores in place of the one it sent.
pub(crate) struct Answer {
    pub token: Zeroizing<String>,
    pub cache_s: u64,
    pub grant_update: Option<Zeroizing<Vec<u8>>>,
}

impl Answer {
    fn minted(token: Token) -> Answer {
        Answer {
            cache_s: token.expires_in,
            token: token.access,
            grant_update: None,
        }
    }

    /// SET_HEADER, GRANT_UPDATE? and FACT(F_CACHE_S), in the frozen order.
    pub(crate) fn write(&self, w: &mut impl Writer) -> Result<(), Full> {
        let mut value = Zeroizing::new(Vec::with_capacity(7 + self.token.len()));
        value.extend_from_slice(b"Bearer ");
        value.extend_from_slice(self.token.as_bytes());
        w.put_pair(atag::SET_HEADER, "authorization", &value)?;
        if let Some(grant) = &self.grant_update {
            w.put(atag::GRANT_UPDATE, grant)?;
        }
        w.put_fact(kind::F_CACHE_S, self.cache_s)
    }
}

/// One mint for `binding`.
pub(crate) async fn outbound<I: Io>(io: &I, binding: &Binding, ask: &Ask) -> Result<Answer, Fail> {
    match binding {
        Binding::Jwt(cfg) => jwt_bearer(io, cfg).await,
        Binding::Client(cfg) => client_credentials(io, cfg).await,
        Binding::Exchange(cfg) => token_exchange(io, cfg, ask).await,
        Binding::Connection(cfg) => connection(io, cfg, ask).await,
    }
}

/// The credential's bytes as text.
fn secret_text<'a>(bytes: &'a Zeroizing<Vec<u8>>, what: &str) -> Result<&'a str, Fail> {
    core::str::from_utf8(bytes)
        .map_err(|_| config_refusal(format!("credential: the {what} is not UTF-8 text")))
}

async fn jwt_bearer<I: Io>(io: &I, cfg: &Jwt) -> Result<Answer, Fail> {
    let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
    let assertion = jwt::assertion(io, cfg, &secret, io.now_s())?;
    let form = Form::new()
        .pair("grant_type", JWT_GRANT)
        .pair("assertion", &assertion.signed);
    let token = token::exchange(io, &assertion.endpoint, &form, cfg.max_response)
        .await
        .map_err(Rejected::into_fail)?;
    Ok(Answer::minted(token))
}

async fn client_credentials<I: Io>(io: &I, cfg: &Client) -> Result<Answer, Fail> {
    let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
    let text = secret_text(&secret, "client credential")?;
    let (client_id, client_secret) = match text.split_once(':') {
        Some((id, secret)) if !id.is_empty() && !secret.is_empty() => (id, secret),
        _ => {
            return Err(config_refusal(
                "credential: an oauth-client-credentials credential is `client_id:client_secret`",
            ));
        }
    };
    let form = Form::new()
        .pair("grant_type", "client_credentials")
        .pair("client_id", client_id)
        .pair("client_secret", client_secret)
        .pair_opt("scope", cfg.scope.as_deref());
    let token = token::exchange(io, &cfg.token_url, &form, cfg.max_response)
        .await
        .map_err(Rejected::into_fail)?;
    Ok(Answer::minted(token))
}

async fn token_exchange<I: Io>(io: &I, cfg: &Exchange, ask: &Ask) -> Result<Answer, Fail> {
    let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
    let subject = secret_text(&secret, "subject token")?;
    if subject.is_empty() {
        return Err(config_refusal("credential: the subject token is empty"));
    }
    let scope = ask.scope.as_deref().filter(|s| !s.trim().is_empty());
    let form = Form::new()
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
        .pair_opt("scope", scope);
    let token = token::exchange(io, &cfg.token_url, &form, cfg.max_response)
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
    Ok(Answer::minted(token))
}

/// REFUSED `R_CONNECT_REQUIRED`: core deletes the grant and the plane renders its "connect again" answer.
fn connect_required(why: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONNECT_REQUIRED, why)
}

async fn connection<I: Io>(io: &I, cfg: &Connection, ask: &Ask) -> Result<Answer, Fail> {
    let Some(blob) = &ask.grant else {
        return Err(connect_required("no connection is held for this upstream"));
    };
    let grant = Grant::decode(blob)
        .ok_or_else(|| connect_required("the held connection could not be read"))?;
    let now = io.now_s();
    let remaining = grant.expires_at.saturating_sub(now);
    if remaining > 0 && remaining >= ask.min_valid_s {
        return Ok(Answer {
            token: grant.access,
            cache_s: remaining,
            grant_update: None,
        });
    }
    let Some(refresh) = grant.refresh.as_deref() else {
        return Err(connect_required(
            "the held connection has expired and holds no refresh token",
        ));
    };
    let form = Form::new()
        .pair("grant_type", "refresh_token")
        .pair("refresh_token", refresh)
        .pair("client_id", &cfg.client_id)
        .pair("resource", &cfg.resource);
    let token = match token::exchange(io, &cfg.token_endpoint, &form, cfg.max_response).await {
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
        expires_at: now.saturating_add(expires_in),
        scope: token.scope.or(grant.scope),
    };
    let update = next.encode()?;
    Ok(Answer {
        token: next.access,
        cache_s: expires_in,
        grant_update: Some(update),
    })
}
