// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! # busbar-auth-oauth: the OAuth outbound styles and per-caller OAuth connections, one MIN-3 auth plugin
//!
//! One auth instance is one outbound binding (ABI-MIN3-INTERFACE §12.18): its config is `{style, credential,
//! settings}`. The styles (`D_OUTBOUND_STYLE`):
//!
//! * `jwt-bearer` (RFC 7523, the Google service-account profile): the credential is the service-account JSON; the
//!   host signs the RS256 assertion (`Host::sign`), the plugin never holds a signing primitive of its own.
//! * `oauth-client-credentials` (RFC 6749 §4.4): the credential is `client_id:client_secret`.
//! * `token-exchange` (RFC 8693): the credential is busbar's own subject token; the per-call down-scope comes
//!   as O_SCOPE (`STYLE_SCOPE`).
//! * `caller-connection` (§8.3 caller connections): a PKCE client of an authorization server the operator
//!   configures, or one each login discovers from the upstream's challenge and metadata (`discover`). `login` with L_CONNECT runs the
//!   authorization-code flow with a PKCE pair it mints itself (host `random` and `digest`; the verifier rides in
//!   the STATE core seals) and answers the caller's GRANT; `outbound` presents the
//!   caller's grant (O_CALLER_GRANT, `STYLE_CALLER`), refreshing it when its remaining validity is below
//!   F_MIN_VALID_S (GRANT_UPDATE), and answers R_CONNECT_REQUIRED when there is none or the refresh token is dead.
//!
//! **Outbound credentials (IF §12.2).** An outbound call makes at most one token-endpoint FETCH. A live caller
//! grant that meets the requested minimum needs none. On success the plugin writes SET_HEADER and F_CACHE_S:
//! the remaining lifetime for a held grant, or the new token’s lifetime after a mint. The host owns storage,
//! caching and retry timing. The verifier holds its public key set between calls.
//!
//! **Migration (round 31).** `open` (and `check`) bring an older bag to the current shape first (`migrate`), keyed
//! on the bag's own shape (a forwarded settings key the style does not read is dropped); `Plugin::settled` returns the
//! converted CONFIG. The plugin holds no data, so it has no data marker to refuse as newer. On the one migrating open
//! where core's `$migrated` marker names the credential, `open` also converts a 1.5.5 `jwt-bearer` key-file name to a
//! `{file: <path>}` reference; that instance refuses every mint until the restart that follows
//! the write-back loads the file. An unmarked credential is never classified or rewritten.
//!
//! **Transport security (TRANSPORT-SECURITY-POLICY §5).** `check` declares every token endpoint the config names
//! (FETCH, egress PROVIDER), a discovered caller-connection's protected resource URL, where its metadata is read
//! (FETCH, egress OPEN_WEB; the servers it then finds are not in the config), and a verifier's key set (FETCH,
//! egress OPEN_WEB). A configured token endpoint (and a
//! service account's own `token_uri`) is refused at config when it carries userinfo or is plaintext `http` toward a
//! host other than loopback, as the host's plaintext policy refuses it; the private-address rule is the host's.
//!
//! **Access-token verification (`access`).** An instance configured `{verify: {issuer, jwks_url, ...}}` judges the
//! OAuth access tokens of one external authorization server (RFC 9068) in `verify`, their DPoP sender constraint
//! (RFC 9449) included, and answers the verdict facts VF_AUDIENCE, VF_BOUND and VF_LIVE_UNTIL. It never sees a
//! credential Busbar issued (core judges those first). Its key set is fetched in `open` and `refresh`; `verify` is
//! pure compute over it. An outbound binding answers every `verify` NOT_MINE, and a verifier refuses `outbound` and
//! `login`.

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

/// The error numbers this plugin's Fails and log lines carry (D_ERRORS, PLUGIN-ERROR-CODES r4); their docs text
/// is `docs/diagnostics.json` (C-ERRORS). They replace core's former 4014, 4015 and 4016.
pub const ERRORS: &[u16] = &[
    errors::TOKEN_NOT_A_HEADER_VALUE,
    errors::EMPTY_ACCESS_TOKEN,
    errors::MINT_FAILED,
];

/// The numbers in [`ERRORS`], by name.
pub mod errors {
    /// A token endpoint returned a token containing bytes outside visible ASCII (was core's 4014).
    pub const TOKEN_NOT_A_HEADER_VALUE: u16 = 1;
    /// A token endpoint returned a 2xx response whose `access_token` is missing, empty or not a string (was core's 4015).
    pub const EMPTY_ACCESS_TOKEN: u16 = 2;
    /// A token mint failed: the endpoint was unreachable or answered an error (was core's 4016).
    pub const MINT_FAILED: u16 = 3;
}

/// The settings JSON Schema core validates the config against before `open` (D_SCHEMA). It covers every shape
/// `check` accepts, the older ones included (round 31).
const SCHEMA: &str = include_str!("../schema.json");

/// What one instance serves: an outbound binding (`outbound`, and `login` for a connection), or an access-token
/// verifier (`verify` and `refresh`).
enum Role {
    Outbound(Binding),
    Verify(Resource),
}

/// One open instance: what its config names, the bag `open` settled (converted when it was an older shape), and
/// whether that conversion made the credential a file reference only a restart loads.
pub struct OAuth {
    role: Role,
    migrated: migrate::Settled,
    awaiting_restart: bool,
}

/// The refusal of a method the instance's shape does not serve.
fn unsupported(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_UNSUPPORTED, text)
}

/// The skipped-entries warning of a key-set fetch.
fn skipped_note(skipped: usize) -> String {
    format!(
        "the key set carries {skipped} entries that are not usable signing keys; they are skipped"
    )
}

impl OAuth {
    /// The instance `settings` open as, brought to the current shape first. A verifier holds no key yet, and an
    /// outbound binding's credential is not yet judged: [`OAuth::prepare`] and [`OAuth::warm`] do that host I/O.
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

    /// An outbound binding's credential judged over `io` (and a marked 1.5.5 key file converted).
    async fn prepare<I: io::Io>(&mut self, io: &I) -> Result<(), Fail> {
        if let Role::Outbound(binding) = &self.role {
            self.awaiting_restart =
                migrate::prepare_credential(io, binding, &mut self.migrated).await?;
        }
        Ok(())
    }

    /// The canonical bag when `open` converted an older one.
    fn converted(&self) -> Option<&[u8]> {
        self.migrated.changed.then_some(self.migrated.bag())
    }

    /// A verifier's first key-set fetch, best effort: an authorization server unreachable at boot is an outage that
    /// `refresh` and the first KEYS_STALE retry recover from, never a reason to refuse the boot. The warning names
    /// the failure, never a key.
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

    /// The binding a mint runs on. A credential converted to a file reference is not loaded until the restart
    /// (a 1.5.5 first boot restarts before it serves): until then every mint is refused `R_CONFIG`. A verifier
    /// mints nothing.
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
            // INTERFACE-MOVE row 17, the fixed list: the URLs core dials for this instance (token endpoints, the
            // verifier's key set) and the authorization endpoint a browser is sent to. Never declared: either issuer
            // key (compared as `iss`, never dialled; declaring it would widen reach) and `/settings/redirect_uri`
            // (busbar's own callback, not an upstream). None of this instance's dials is in a private-reach class,
            // so the fetch positions grant nothing new.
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
        // The carriers a verifier reads: the token's line (`Bearer` or `DPoP`, so no one scheme word) and the DPoP
        // proof. Core strips both from every upstream request.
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

    /// Judge the presented access token (a verifier); an outbound binding verifies nothing (NOT_MINE).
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
        // A failed mint carries its error number on the Fail (`Fail::with_error`); core logs and renders it.
        let answer = mint::outbound(&HostIo::new(cx), binding, ask).await?;
        answer.write(out)?;
        Ok(())
    }

    /// Refresh the verifier’s key set and report its next suggested refresh interval. The host can request this
    /// after a KEYS_STALE verdict. A failed fetch leaves the held set available.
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
