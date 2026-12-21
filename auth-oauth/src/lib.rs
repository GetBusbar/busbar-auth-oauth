// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OAuth outbound authentication (`jwt-bearer`, `oauth-client-credentials`, `token-exchange`,
//! `caller-connection`) and external access-token verification (RFC 9068, RFC 9449).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

mod access;
mod config;
mod connect;
mod discover;
mod form;
mod io;
mod jwks;
mod jwt;
mod migrate;
mod mint;
mod token;

#[cfg(test)]
mod tests;

use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::typed::auth::{
    Answer, Auth, Deny, DescribeAuth, Facts, Input, Later, Login, LoginIn, Methods, Now, Outbound,
    OutboundIn, Refreshed, Request, Step, Verdict,
};
use busbar_plugin_sdk::typed::{
    endpoint_purpose, refused, Ctx, Describe, Endpoints, Fail, Full, Plugin, Settled,
};

use crate::access::{HostCrypto, Resource};
use crate::config::{Binding, Instance, Style};
use crate::connect::LoginAnswer;
use crate::io::HostIo;

/// Diagnostic error codes emitted by this plugin.
pub const ERRORS: &[u16] = &[
    errors::TOKEN_NOT_A_HEADER_VALUE,
    errors::EMPTY_ACCESS_TOKEN,
    errors::MINT_FAILED,
];

/// Named constants for [`ERRORS`].
pub mod errors {
    /// Token endpoint returned a token with bytes outside visible ASCII.
    pub const TOKEN_NOT_A_HEADER_VALUE: u16 = 1;
    /// Token endpoint returned 2xx with a missing, empty, or non-string `access_token`.
    pub const EMPTY_ACCESS_TOKEN: u16 = 2;
    /// Token mint failed because the endpoint was unreachable or returned an error.
    pub const MINT_FAILED: u16 = 3;
}

const SCHEMA: &str = include_str!("../schema.json");

enum Role {
    Outbound(Binding),
    Verify(Resource),
}

/// Configured OAuth plugin instance (either an outbound binding or an access-token verifier).
pub struct OAuth {
    role: Role,
    migrated: migrate::Settled,
    awaiting_restart: bool,
}

fn unsupported(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_UNSUPPORTED, text)
}

fn skipped_note(skipped: usize) -> String {
    format!(
        "the key set carries {skipped} entries that are not usable signing keys; they are skipped"
    )
}

impl OAuth {
    fn settle(settings: &[u8]) -> Result<OAuth, Fail> {
        let migrated = migrate::settle(settings)?;
        let role = match Instance::parse(migrated.bag())? {
            Instance::Outbound(binding) => Role::Outbound(binding),
            Instance::Verify(cfg) => Role::Verify(Resource::new(cfg)),
        };
        Ok(OAuth {
            role,
            migrated,
            awaiting_restart: false,
        })
    }

    async fn prepare<I: io::Io>(&mut self, io: &I) -> Result<(), Fail> {
        if let Role::Outbound(binding) = &self.role {
            self.awaiting_restart =
                migrate::prepare_credential(io, binding, &mut self.migrated).await?;
        }
        Ok(())
    }

    fn converted(&self) -> Option<&[u8]> {
        self.migrated.changed.then_some(self.migrated.bag())
    }

    // Best-effort initial JWKS fetch: boot succeeds even if the authorization server is temporarily unreachable.
    async fn warm<K: io::KeysIo>(&self, io: &K) -> Option<String> {
        let Role::Verify(resource) = &self.role else {
            return None;
        };
        match resource.refresh_keys(io).await {
            Ok(0) => None,
            Ok(skipped) => Some(skipped_note(skipped)),
            Err(e) => Some(format!(
                "the key set could not be fetched at open: {}",
                e.text()
            )),
        }
    }

    // Refuse mints until restart when a migrated key-file path has been converted to a file reference.
    fn serving(&self) -> Result<&Binding, Fail> {
        if self.awaiting_restart {
            return Err(config::config_refusal(migrate::RESTART_TEXT));
        }
        match &self.role {
            Role::Outbound(binding) => Ok(binding),
            Role::Verify(_) => Err(unsupported(
                "outbound is served only by an outbound binding, not by an access-token verifier",
            )),
        }
    }
}

impl Plugin for OAuth {
    const SCHEMA: &'static str = SCHEMA;

    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        OAuth::settle(settings)
    }

    async fn opened(mut self, cx: Ctx<'static>) -> Result<Self, Fail> {
        let io = HostIo::new(cx);
        self.prepare(&io).await?;
        for note in &self.migrated.notes {
            cx.services().log(level::INFO, note);
        }
        if let Some(warning) = self.warm(&io).await {
            cx.services().log(level::WARN, &warning);
        }
        Ok(self)
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        self.converted().map_or(Ok(()), |bag| out.config(bag))
    }

    fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let settled = migrate::settle(settings)?;
        let instance = Instance::parse(settled.bag())?;
        for (url, class) in instance.endpoints() {
            ends.fetch(url, class);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.secret_path("/credential")
            // Exclude `issuer` (compared as `iss`, never dialled; declaring it would widen egress reach)
            // and `/settings/redirect_uri` (local callback, not an upstream).
            .endpoint_path(endpoint_purpose::FETCH, "/settings/token_url")
            .endpoint_path(endpoint_purpose::FETCH, "/settings/token_uri")
            .endpoint_path(endpoint_purpose::FETCH, "/settings/token_endpoint")
            .endpoint_path(endpoint_purpose::FETCH, "/verify/jwks_url")
            .endpoint_path(
                endpoint_purpose::BROWSER_REDIRECT,
                "/settings/authorization_endpoint",
            )
            .errors(ERRORS);
        for style in Style::ALL {
            d.outbound_style(style.word());
        }
        for style in Style::ALL {
            if let Some(flags) = style.flags() {
                d.style_flags(style.word(), flags);
            }
        }
        for style in Style::ALL {
            d.style_schema(style.word(), style.settings_schema());
        }
        // Core strips both carriers from upstream requests; `authorization` carries either Bearer or DPoP.
        d.carrier(access::AUTHORIZATION, None, false)
            .carrier(access::DPOP, None, true);
    }
}

impl Auth for OAuth {
    const METHODS: Methods = Methods::VERIFY
        .and(Methods::LOGIN)
        .and(Methods::OUTBOUND)
        .and(Methods::REFRESH);
    const FACTS: Facts = Facts::LOGIN_REDIRECT;

    fn verify<'w>(
        &self,
        cx: Ctx<'_>,
        req: &Request<'_>,
        v: Verdict<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        let Role::Verify(resource) = &self.role else {
            return Err(Deny::NotMine.into());
        };
        match resource.judge(&HostCrypto(cx), &access::Request::of(req))? {
            access::Verdict::Live(live) => {
                let mut id = v.allow(&live.subject)?;
                live.write(&mut id)?;
                Ok(id.done())
            }
            access::Verdict::NotMine(why) => {
                cx.services().log(level::DEBUG, &why);
                Err(Deny::NotMine.into())
            }
            access::Verdict::Refused { code, why } => {
                cx.services()
                    .log(level::INFO, &format!("access token refused: {why}"));
                Err(code.into())
            }
            access::Verdict::KeysStale => Err(Deny::KeysStale.into()),
        }
    }

    async fn login<'w>(
        &self,
        cx: Ctx<'static>,
        step: Step,
        input: Input<LoginIn<'_>>,
        out: Login<'w, Later>,
    ) -> Result<Answer<'w>, Fail> {
        let step_in = input.read(|i| connect::LoginIn::parse(step, i.records()))?;
        let conn = match &self.role {
            Role::Outbound(binding) => binding.connection(),
            Role::Verify(_) => None,
        };
        let Some(conn) = conn else {
            return Err(unsupported(
                "login is served only by a caller-connection instance",
            ));
        };
        match connect::login(&HostIo::new(cx), conn, step_in).await? {
            LoginAnswer::Redirect { url, state } => out.redirect(&url, &state),
            LoginAnswer::Grant(grant) => out.grant(&grant),
        }
    }

    async fn outbound(
        &self,
        cx: Ctx<'static>,
        req: Input<OutboundIn<'_>>,
        out: &mut Outbound<'_>,
    ) -> Result<(), Fail> {
        let binding = self.serving()?;
        let now_s = cx.services().now_s();
        let ask = req.read(|r| {
            mint::Ask::new_at(
                binding,
                r.scope(),
                r.caller_grant(),
                r.min_valid_s().unwrap_or(0),
                now_s,
            )
        })?;
        let answer = mint::outbound(&HostIo::new(cx), binding, ask).await?;
        answer.write(out)?;
        Ok(())
    }

    // A failed refresh leaves the previously held key set active.
    async fn refresh(&self, cx: Ctx<'static>, out: &mut Refreshed<'_>) -> Result<(), Fail> {
        if let Role::Verify(resource) = &self.role {
            let skipped = resource.refresh_keys(&HostIo::new(cx)).await?;
            if skipped > 0 {
                cx.services().log(level::WARN, &skipped_note(skipped));
            }
            out.next_refresh_s(resource.cfg().jwks_ttl_secs)?;
        }
        Ok(())
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, OAuth, former_names: "oauth");
