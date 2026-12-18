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

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::Outbound;
use busbar_plugin_sdk::typed::Full;

use crate::config::{config_refusal, Binding, Client, Connection, Exchange, Jwt};
use crate::connect::{self, Grant, GrantBinding, PreparedOutcome, RefreshGrant};
use crate::discover::TokenAuth;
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

const BEARER_PREFIX: &[u8] = b"Bearer ";

#[cfg_attr(test, derive(Clone))]
pub(crate) enum CallerGrant {
    Prepared(PreparedOutcome),
    #[cfg(test)]
    Pending {
        raw: SecureVec,
        min_valid_s: u64,
    },
}

/// What one `outbound` call asks: the per-call down-scope (O_SCOPE, only for a STYLE_SCOPE style)
/// and the caller's stored grant (O_CALLER_GRANT, only for a STYLE_CALLER style, already checked
/// against core's `F_MIN_VALID_S` margin in production).
#[derive(Default)]
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Ask {
    pub scope: Option<String>,
    pub caller_grant: Option<CallerGrant>,
}

impl Ask {
    #[cfg(test)]
    pub(crate) fn has_grant(&self) -> bool {
        self.caller_grant.is_some()
    }

    /// One outbound request's ask, as core sent it. A caller grant is validated for a connection without
    /// eagerly allocating refresh-only metadata or `client_secret` before expiry is checked.
    #[cfg(test)]
    pub(crate) fn new(
        binding: &Binding,
        scope: Option<&str>,
        grant: Option<&[u8]>,
        min_valid_s: u64,
    ) -> Result<Ask, Fail> {
        let caller_grant = match (binding, grant) {
            (Binding::Connection(_), Some(blob)) => {
                if !Grant::validate_bound(blob) {
                    return Err(connect_required("the held connection could not be read"));
                }
                Some(CallerGrant::Pending {
                    raw: SecureVec::from(blob),
                    min_valid_s,
                })
            }
            _ => None,
        };
        Ok(Ask {
            scope: scope.map(str::to_owned),
            caller_grant,
        })
    }

    /// Production path: prepares the borrowed caller grant against `now` before any refresh-only allocation.
    pub(crate) fn new_at(
        binding: &Binding,
        scope: Option<&str>,
        grant: Option<&[u8]>,
        min_valid_s: u64,
        now: u64,
    ) -> Result<Ask, Fail> {
        let caller_grant = match (binding, grant) {
            (Binding::Connection(conn), Some(blob)) => {
                let prepared = Grant::prepare_outbound(blob, conn, now, min_valid_s)
                    .ok_or_else(|| connect_required("the held connection could not be read"))?;
                Some(CallerGrant::Prepared(prepared))
            }
            _ => None,
        };
        Ok(Ask {
            scope: scope.map(str::to_owned),
            caller_grant,
        })
    }
}

/// Room for the answer's record headers and the cache fact beyond the token and the grant.
const RESERVE_SLACK: usize = 128;

/// Where an outbound answer is written: core's outbound sink, or (the unit tests) a recorder.
pub(crate) trait Present {
    fn header(&mut self, name: &str, value: &[u8]) -> Result<(), Full>;
    fn grant_update(&mut self, grant: &[u8]) -> Result<(), Full>;
    /// Size the whole answer once, before the first write.
    fn reserve(&mut self, bytes: usize);
    fn cache_s(&mut self, seconds: u64) -> Result<(), Full>;
}

impl Present for Outbound<'_> {
    fn reserve(&mut self, bytes: usize) {
        Outbound::reserve(self, bytes);
    }
    fn header(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        Outbound::header(self, name, value)
    }
    fn grant_update(&mut self, grant: &[u8]) -> Result<(), Full> {
        Outbound::grant_update(self, grant)
    }
    fn cache_s(&mut self, seconds: u64) -> Result<(), Full> {
        Outbound::cache_s(self, seconds)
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

    /// `authorization: Bearer <token>`, the updated grant?, then the cache lifetime, in the frozen order. The
    /// header line is assembled in guarded memory.
    pub(crate) fn write(&self, out: &mut impl Present) -> Result<(), Full> {
        let mut line = SecureVec::zeroed(BEARER_PREFIX.len() + self.token.len());
        let (prefix, token) = line.split_at_mut(BEARER_PREFIX.len());
        prefix.copy_from_slice(BEARER_PREFIX);
        token.copy_from_slice(&self.token);
        // One allocation for the whole answer, so the token is never left in a grown-out copy.
        out.reserve(
            line.len() + self.grant_update.as_ref().map_or(0, |grant| grant.len()) + RESERVE_SLACK,
        );
        out.header("authorization", &line)?;
        if let Some(grant) = &self.grant_update {
            out.grant_update(grant)?;
        }
        out.cache_s(self.cache_s)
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
    // RFC 6749 section 2.3.1: the client id and secret ride in the form (client_secret_post) or in an HTTP Basic
    // `authorization` header (client_secret_basic), as the binding's `token_endpoint_auth_method` states.
    let (form, basic) = {
        let secret = io.secret(cfg.credential).await.map_err(Fail::from)?;
        let (client_id, client_secret) = client_pair(&secret)?;
        let (form, basic) = connect::client_auth(
            Form::new().pair("grant_type", "client_credentials"),
            client_id,
            TokenAuth::Secret(cfg.auth),
            Some(client_secret.as_bytes()),
        )?;
        (form.pair_opt("scope", cfg.scope.as_deref()), basic)
    };
    let token = token::exchange_as(
        io,
        &cfg.token_url,
        form,
        basic,
        egress::PROVIDER,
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
    let prepared = match ask.caller_grant {
        None => return Err(connect_required("no connection is held for this upstream")),
        Some(CallerGrant::Prepared(outcome)) => outcome,
        #[cfg(test)]
        Some(CallerGrant::Pending { raw, min_valid_s }) => {
            Grant::prepare_outbound(&raw, cfg, io.now_s(), min_valid_s)
                .ok_or_else(|| connect_required("the held connection could not be read"))?
        }
    };
    let (grant, binding) = match prepared {
        PreparedOutcome::BindingMismatch => {
            return Err(connect_required(
                "the held connection was made for another resource or authorization server",
            ));
        }
        PreparedOutcome::Cached { access, cache_s } => {
            return Ok(Answer {
                token: access,
                cache_s,
                grant_update: None,
            });
        }
        PreparedOutcome::MissingRefresh => {
            return Err(connect_required(
                "the held connection needs a refresh but holds no refresh token",
            ));
        }
        PreparedOutcome::Refresh(refresh) => {
            let RefreshGrant { grant, binding } = *refresh;
            (grant, binding)
        }
    };
    let Some(refresh) = grant.refresh.as_deref() else {
        return Err(connect_required(
            "the held connection needs a refresh but holds no refresh token",
        ));
    };
    let form = Form::new()
        .pair("grant_type", "refresh_token")
        .pair("refresh_token", credential_text(refresh));
    // A discovered grant refreshes at the server it came from, with the client it was issued to; a configured one
    // at the configured server. The admissibility check above has already refused a grant of the other form, and
    // a discovered one made for another resource.
    let exchange = match &binding {
        Some(GrantBinding::Found(found)) => {
            let (form, basic) = connect::client_auth(
                form,
                &found.client_id,
                found.auth,
                found.client_secret.as_deref(),
            )?;
            let form = form.pair("resource", &found.resource);
            token::exchange_as(
                io,
                &found.token_endpoint,
                form,
                basic,
                egress::OPEN_WEB,
                cfg.max_response,
                GrantUse::Outbound,
            )
            .await
        }
        _ => {
            let form = form
                .pair("client_id", &cfg.client_id)
                .pair("resource", &cfg.resource);
            token::exchange(
                io,
                &cfg.token_endpoint,
                form,
                cfg.max_response,
                GrantUse::Outbound,
            )
            .await
        }
    };
    let token = match exchange {
        Ok(token) => token,
        Err(Rejected::InvalidGrant) => {
            return Err(connect_required(
                "the authorization server no longer honours the connection",
            ));
        }
        Err(Rejected::Client(fail)) => {
            if let Some(GrantBinding::Found(found)) = &binding {
                found.forget_rejected_client(cfg);
            }
            return Err(fail);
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
    let update = next.encode_bound(binding.as_ref()).map_err(|fail| {
        if fail.code() == failed::F_LIMIT {
            connect_required("the refreshed grant exceeds the sealed grant size limit")
        } else {
            fail
        }
    })?;
    Ok(Answer {
        token: next.access,
        cache_s: expires_in,
        grant_update: Some(update),
    })
}
