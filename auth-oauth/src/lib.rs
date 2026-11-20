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
//! (FETCH, egress PROVIDER) and a verifier's key set (FETCH, egress OPEN_WEB); the plugin has no plaintext, loopback
//! or private-address rule of its own.
//!
//! **Access-token verification (`access`).** An instance configured `{verify: {issuer, jwks_url, ...}}` judges the
//! OAuth access tokens of one external authorization server (RFC 9068) in `verify`, their DPoP sender constraint
//! (RFC 9449) included, and answers the verdict facts VF_AUDIENCE, VF_BOUND and VF_LIVE_UNTIL. It never sees a
//! credential Busbar issued (core judges those first). Its key set is fetched in `open` and `refresh`; `verify` is
//! pure compute over it. An outbound binding answers every `verify` NOT_MINE, and a verifier refuses `outbound` and
//! `login`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod access;
mod config;
mod connect;
mod form;
mod io;
mod jwks;
mod jwt;
mod migrate;
mod mint;
mod token;

#[cfg(test)]
mod tests;

use busbar_plugin_abi::auth::{self as kind, tag as atag, AuthReq};
use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::{level, Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{settled, tag, Full, Out, Reply, Writer};
use busbar_plugin_abi::Auth;

use crate::access::{HostCrypto, Request, Resource, Verdict};
use crate::config::{Binding, Instance, Style};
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

/// What one instance serves: an outbound binding (`outbound`, and `login` for a connection), or an access-token
/// verifier (`verify` and `refresh`).
enum Role {
    Outbound(Binding),
    Verify(Resource),
}

/// One open instance: what its config names, the canonical CONFIG when `open` converted an older bag, and whether
/// that conversion made the credential a file reference only a restart loads.
pub struct OAuth {
    role: Role,
    settled: Option<Vec<u8>>,
    awaiting_restart: bool,
}

/// The refusal of a method the instance's shape does not serve.
fn unsupported(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_UNSUPPORTED, text)
}

impl OAuth {
    /// The instance a settled bag opens as, over `io`, and the report lines of every conversion step. A verifier
    /// holds no key yet: `open` fetches its key set ([`OAuth::warm`]).
    async fn from_settled<I: io::Io>(
        io: &I,
        mut settled: migrate::Settled,
    ) -> Result<(OAuth, Vec<String>), Fail> {
        let (role, awaiting_restart) = match Instance::parse(settled.bag())? {
            Instance::Outbound(binding) => {
                let awaiting_restart = migrate::key_file(io, &binding, &mut settled).await?;
                // A converted key-file name is loaded only by the restart that follows the write-back; every other
                // credential is judged now, so boot refuses a credential no mint could use (1.5.5's boot and
                // --validate).
                if !awaiting_restart {
                    mint::vet(io, &binding).await?;
                }
                (Role::Outbound(binding), awaiting_restart)
            }
            Instance::Verify(cfg) => (Role::Verify(Resource::new(cfg)), false),
        };
        let oauth = OAuth {
            role,
            settled: settled.changed.then_some(settled.canonical),
            awaiting_restart,
        };
        Ok((oauth, settled.notes))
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
            Ok(skipped) => Some(format!(
                "the key set carries {skipped} entries that are not usable signing keys; they are skipped"
            )),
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

impl Open for OAuth {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settled = config.with(migrate::settle)?;
        let io = HostIo::new(h);
        let (oauth, notes) = OAuth::from_settled(&io, settled).await?;
        for note in &notes {
            h.log(level::INFO, note);
        }
        if let Some(warning) = oauth.warm(&io).await {
            h.log(level::WARN, &warning);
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
        let instance = Instance::parse(settled.bag())?;
        for (url, class) in instance.endpoints() {
            ends.fetch(url, class);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(kind::M_VERIFY | kind::M_LOGIN | kind::M_OUTBOUND | kind::M_REFRESH)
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
        for style in Style::ALL {
            d.item_nested(atag::D_STYLE_SCHEMA, |n| {
                n.put_text(tag::TEXT, style.word())?;
                n.put_text(tag::TEXT, style.settings_schema())
            });
        }
        // The carriers a verifier reads: the token's line (`Bearer` or `DPoP`, so no one scheme word) and the DPoP
        // proof. Core strips both from every upstream request. Both names until E01 phase 2: the cohort engine reads
        // only D_CRED_HEADER.
        for (field, flags) in [(access::AUTHORIZATION, 0), (access::DPOP, kind::CF_PROOF)] {
            d.item_text(atag::D_CRED_HEADER, field).item_pod_nested(
                atag::D_CARRIER,
                &kind::CarrierRec {
                    place: kind::CF_HEADER,
                    flags,
                },
                |carrier| carrier.put_text(atag::DC_FIELD, field),
            );
        }
    }
}

impl Auth for OAuth {
    /// Judge the presented access token (a verifier); an outbound binding verifies nothing (NOT_MINE).
    fn verify(&self, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let Role::Verify(resource) = &self.role else {
            return Err(Fail::refused(kind::NOT_MINE));
        };
        match resource.judge(&HostCrypto(h), &Request::of(req))? {
            Verdict::Live(live) => {
                live.write(out)?;
                Ok(())
            }
            Verdict::NotMine(why) => {
                h.log(level::DEBUG, &why);
                Err(Fail::refused(kind::NOT_MINE))
            }
            Verdict::Refused { code, why } => {
                h.log(level::INFO, &format!("access token refused: {why}"));
                Err(Fail::refused(code))
            }
            Verdict::KeysStale => Err(Fail::refused(kind::KEYS_STALE)),
        }
    }

    async fn login(&self, h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> {
        let step_in = input.with(|bytes| connect::LoginIn::parse(step, bytes))?;
        let conn = match &self.role {
            Role::Outbound(binding) => binding.connection(),
            Role::Verify(_) => None,
        };
        let Some(conn) = conn else {
            return Err(unsupported(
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

    /// A verifier's key set, fetched again (core schedules it on F_NEXT_REFRESH_S, and once after a KEYS_STALE
    /// verify). What was held keeps serving when the fetch fails. An outbound binding holds nothing to refresh.
    async fn refresh(&self, h: &'static Host) -> Result<Reply, Fail> {
        let mut reply = Reply::new();
        if let Role::Verify(resource) = &self.role {
            let skipped = resource.refresh_keys(&HostIo::new(h)).await?;
            if skipped > 0 {
                h.log(
                    level::WARN,
                    &format!("the key set carries {skipped} entries that are not usable signing keys; they are skipped"),
                );
            }
            reply.put_fact(kind::F_NEXT_REFRESH_S, resource.cfg().jwks_ttl_secs)?;
        }
        Ok(reply)
    }
}

busbar_plugin_abi::plugin!(Auth, OAuth, former_names: "oauth");
