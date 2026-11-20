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
//! * `oauth-token-exchange` (RFC 8693): the credential is busbar's own subject token; the per-call down-scope comes
//!   as O_SCOPE (`STYLE_SCOPE`).
//! * `oauth-connection` (§8.3 caller connections): a public PKCE client. `login` with L_CONNECT runs the
//!   authorization-code flow with a PKCE pair it mints itself (host `random` and `digest`; the verifier rides in
//!   the STATE core seals) and answers the caller's GRANT; `outbound` presents the
//!   caller's grant (O_CALLER_GRANT, `STYLE_CALLER`), refreshing it when its remaining validity is below
//!   F_MIN_VALID_S (GRANT_UPDATE), and answers R_CONNECT_REQUIRED when there is none or the refresh token is dead.
//!
//! **Stateless (IF §12.2, §17 P r23).** `outbound` is one mint per call: one FETCH of the token endpoint, then
//! SET_HEADER `authorization: Bearer <token>` + F_CACHE_S = the issuer's `expires_in` (0 included), or FAILED with
//! the endpoint's Retry-After fact, or REFUSED. Core owns the credential cache, its single-flight, refresh-ahead,
//! failure window, rate floor and hold cap; this plugin keeps no token, no cell, no ticket, no scheduler, no
//! backoff and no timing constant.
//!
//! **Migration (round 31).** `open` (and `check`) bring an older bag to the current shape first (`migrate`), keyed
//! on the bag's own shape (a forwarded settings key the style does not read is dropped); `Open::settled` returns the
//! converted CONFIG. The plugin holds no data, so it has no data marker to refuse as newer. On the one migrating open
//! where core's `$migrated` marker names the credential, `open` also converts a 1.5.5 `jwt-bearer` key-file name to a
//! `{file: <path>}` reference (`migrate::key_file`); that instance refuses every mint until the restart that follows
//! the write-back loads the file. An unmarked credential is never classified or rewritten.
//!
//! **Transport security (TRANSPORT-SECURITY-POLICY §5).** `check` declares every token endpoint the config names
//! (FETCH, egress PROVIDER); the plugin has no plaintext, loopback or private-address rule of its own.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod connect;
mod form;
mod io;
mod jwt;
mod migrate;
mod mint;
mod token;

#[cfg(test)]
mod tests;

use busbar_plugin_abi::auth::{self as kind, tag as atag};
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{level, Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{settled, Full, Out, Reply};
use busbar_plugin_abi::Auth;

use crate::config::{Binding, Style};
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
    /// A token endpoint answered a token that holds bytes invalid in a header value (was core's 4014).
    pub const TOKEN_NOT_A_HEADER_VALUE: u16 = 1;
    /// A token endpoint answered 200 with an empty `access_token` (was core's 4015).
    pub const EMPTY_ACCESS_TOKEN: u16 = 2;
    /// A token mint failed: the endpoint was unreachable or answered an error (was core's 4016).
    pub const MINT_FAILED: u16 = 3;
}

/// The settings JSON Schema core validates the config against before `open` (D_SCHEMA). It covers every shape
/// `check` accepts, the older ones included (round 31).
const SCHEMA: &str = include_str!("../schema.json");

/// One open instance: the binding its config names, the canonical CONFIG when `open` converted an older bag, and
/// whether that conversion made the credential a file reference only a restart loads.
pub struct OAuth {
    binding: Binding,
    settled: Option<Vec<u8>>,
    awaiting_restart: bool,
}

impl OAuth {
    /// The instance a settled bag opens as, over `io`, and the report lines of every conversion step.
    async fn from_settled<I: io::Io>(
        io: &I,
        mut settled: migrate::Settled,
    ) -> Result<(OAuth, Vec<String>), Fail> {
        let binding = Binding::parse(settled.bag())?;
        let awaiting_restart = migrate::key_file(io, &binding, &mut settled).await?;
        // A converted key-file name is loaded only by the restart that follows the write-back; every other
        // credential is judged now, so boot refuses a credential no mint could use (1.5.5's boot and --validate).
        if !awaiting_restart {
            mint::vet(io, &binding).await?;
        }
        let oauth = OAuth {
            binding,
            settled: settled.changed.then_some(settled.canonical),
            awaiting_restart,
        };
        Ok((oauth, settled.notes))
    }

    /// The binding a mint runs on. A credential converted to a file reference is not loaded until the restart
    /// (a 1.5.5 first boot restarts before it serves): until then every mint is refused `R_CONFIG`.
    fn serving(&self) -> Result<&Binding, Fail> {
        if self.awaiting_restart {
            return Err(config::config_refusal(migrate::RESTART_TEXT));
        }
        Ok(&self.binding)
    }
}

impl Open for OAuth {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settled = config.with(migrate::settle)?;
        let (oauth, notes) = OAuth::from_settled(&HostIo::new(h), settled).await?;
        for note in &notes {
            h.log(level::INFO, note);
        }
        Ok(oauth)
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.settled {
            Some(bag) => settled::config(w, bag),
            None => Ok(()),
        }
    }

    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let settled = migrate::settle(config)?;
        let binding = Binding::parse(settled.bag())?;
        for url in binding.endpoints() {
            ends.fetch(url, busbar_plugin_abi::need::egress::PROVIDER);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(kind::M_LOGIN | kind::M_OUTBOUND)
            .facts(kind::FB_LOGIN_REDIRECT)
            .schema(SCHEMA)
            .secret_path("/credential")
            .errors(ERRORS);
        for style in Style::ALL {
            d.item_text(atag::D_OUTBOUND_STYLE, style.word());
        }
        for style in Style::ALL {
            if let Some(body) = style.flags_item() {
                d.item(atag::D_STYLE_FLAGS, &body);
            }
        }
    }
}

impl Auth for OAuth {
    async fn login(&self, h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> {
        let step_in = input.with(|bytes| connect::LoginIn::parse(step, bytes))?;
        let Some(conn) = self.binding.connection() else {
            return Err(Fail::refused_because(
                busbar_plugin_abi::fail::refused::R_UNSUPPORTED,
                "login is served only by an oauth-connection instance",
            ));
        };
        let answer = connect::login(&HostIo::new(h), conn, step_in).await?;
        let mut reply = Reply::new();
        answer.write(&mut reply)?;
        Ok(reply)
    }

    async fn outbound(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let binding = self.serving()?;
        let ask = req.with(mint::Ask::parse)?;
        let io = HostIo::new(h);
        // A failed mint carries its error number on the Fail (`Fail::with_error`); core logs and renders it.
        let answer = mint::outbound(&io, binding, &ask).await?;
        let mut reply = Reply::new();
        answer.write(&mut reply)?;
        Ok(reply)
    }
}

busbar_plugin_abi::plugin!(Auth, OAuth, former_names: "oauth");
