// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Stateless outbound token minting and caller-grant refresh; core owns caching, single-flight, and retry windows.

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

// RFC 8693 §3 token types and §2.1 / RFC 7523 §2.1 grant types.
pub(crate) const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
pub(crate) const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
const EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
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

// Per-request outbound parameters:
// - `scope` (O_SCOPE) for `token-exchange` down-scoping
// - `caller_grant` (O_CALLER_GRANT) for `caller-connection`, checked against `F_MIN_VALID_S`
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

    // Validate the caller grant without eagerly allocating refresh-only metadata
    // or `client_secret` before expiry is checked.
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

    // Prepare the caller grant against `now` before allocating refresh-only fields.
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

const RESERVE_SLACK: usize = 128;

pub(crate) trait Present {
    fn header(&mut self, name: &str, value: &[u8]) -> Result<(), Full>;
    fn grant_update(&mut self, grant: &[u8]) -> Result<(), Full>;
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

    pub(crate) fn write(&self, out: &mut impl Present) -> Result<(), Full> {
        let mut line = SecureVec::zeroed(BEARER_PREFIX.len() + self.token.len());
        let (prefix, token) = line.split_at_mut(BEARER_PREFIX.len());
        prefix.copy_from_slice(BEARER_PREFIX);
        token.copy_from_slice(&self.token);
        // Reserve full capacity upfront so the token is never left in a grown-out allocation.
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

pub(crate) async fn outbound<I: Io>(io: &I, binding: &Binding, ask: Ask) -> Result<Answer, Fail> {
    match binding {
        Binding::Jwt(cfg) => jwt_bearer(io, cfg).await,
        Binding::Client(cfg) => client_credentials(io, cfg).await,
        Binding::Exchange(cfg) => token_exchange(io, cfg, &ask).await,
        Binding::Connection(cfg) => connection(io, cfg, ask).await,
    }
}

fn secret_text<'a>(bytes: &'a SecureVec, what: &str) -> Result<&'a str, Fail> {
    core::str::from_utf8(bytes)
        .map_err(|_| config_refusal(format!("credential: the {what} is not UTF-8 text")))
}

// Split at first `:` so client_secret may itself contain `:`.
pub(crate) fn client_pair(secret: &SecureVec) -> Result<(&str, &str), Fail> {
    let text = secret_text(secret, "client credential")?;
    match text.split_once(':') {
        Some((id, secret)) if !id.is_empty() && !secret.is_empty() => Ok((id, secret)),
        _ => Err(config_refusal(
            "credential: an oauth-client-credentials credential is `client_id:client_secret`",
        )),
    }
}

// Validate credential syntax at open with one SECRET read and no network I/O.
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
