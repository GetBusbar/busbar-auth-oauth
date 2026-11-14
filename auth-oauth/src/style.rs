// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open_outbound`'s body: `jwt-bearer` and `oauth-client-credentials` bind from their settings
//! ([`open_binding`]). Neither touches the network at open — an open wakes the instance's driver
//! ticket and the first mint runs on the `drive` that wake brings (before the instance's first
//! `tick`, on that tick). Neither serves a caller-credential passthrough mode: an OAuth token is always minted
//! from the OPERATOR's own configured credential (a service-account key, a client id/secret), never
//! from a per-request caller credential, so this mechanism declares no
//! [`busbar_contract::abi::auth::STYLE_CALLER_CREDENTIAL`].
//!
//! The settings schema:
//!
//! | style | settings |
//! |---|---|
//! | `jwt-bearer` | `{token_uri?, scope?, subject?, max_response_bytes?}` (`token_uri`: the host's judged copy of the service account's endpoint) |
//! | `oauth-client-credentials` | `{token_url, scope?, max_response_bytes?}` (no `scope`: the request states none, RFC 6749 §4.4.2) |
//! | `oauth-token-exchange` | `{token_url, resource, subject_token_type?, max_response_bytes?}` |
//!
//! `max_response_bytes` (the token response cap; default 256 KiB) must be from 1024 to 1048576.
//!
//! A key outside a style's row is refused (`settings: unknown key `<k>``), so a typo never
//! silently falls back to a default, unless core forwards it to every style from its shared
//! provider schema (`token_url`, `token_uri`, `scope`, `subject`): a style that does not read such
//! a key binds all the same and logs one WARN for it (`settings.<k>: not used by the <style>
//! style; ignored`).
//!
//! `oauth-token-exchange` (RFC 8693) binds busbar's own
//! subject token (the credential) and mints nothing at open: each request's scope (the call's
//! extensions blob) is its own exchange, on demand, cached per scope ([`ExchangeBinding`]).
//!
//! The refusals: a binding that cannot open answers FAILED with one
//! line per finding, each `credential: <text>` or `settings: <text>`. The kernel composes the
//! sentence — `provider '<p>' <style> credential (from <src>) is invalid: <text>`, or
//! `provider '<p>' <text>`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::abi::sdk::auth_kit::json_error;
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::mint::{self, Minted, Minter};

/// RFC 7523.
pub const JWT_BEARER: &str = "jwt-bearer";
/// RFC 6749 §4.4.
pub const OAUTH_CLIENT_CREDENTIALS: &str = "oauth-client-credentials";
/// RFC 8693.
pub const OAUTH_TOKEN_EXCHANGE: &str = "oauth-token-exchange";

/// A settings object: each member's raw JSON text, by its key (in key order). No value is built; a
/// member is read as the type that names it ([`field`]).
type Settings<'a> = BTreeMap<String, &'a RawValue>;

/// ONE BOUND STYLE, as a handle holds it: a minted style's token cell, or a token-exchange
/// binding whose cells are per scope.
#[derive(Clone)]
pub enum Binding {
    /// `jwt-bearer` / `oauth-client-credentials`: one cell, refreshed ahead of expiry.
    Minted(Arc<Minted>),
    /// `oauth-token-exchange`: one cell per requested scope, minted on demand.
    Exchange(Arc<ExchangeBinding>),
}

/// AN `oauth-token-exchange` BINDING: the exchange material every scope shares, the key its scopes'
/// cells are cached under, and the response cap.
pub struct ExchangeBinding {
    exchange: Arc<mint::token_exchange::Exchange>,
    key: [u8; 32],
    max_response_bytes: usize,
}

impl ExchangeBinding {
    /// Whether `cell` is one of this binding's scopes: made by this binding, or by an earlier
    /// opening of it (the same credential and settings, so the same key).
    pub(crate) fn owns(&self, cell: &Minted) -> bool {
        cell.exchange().is_some_and(|x| x.binding() == self.key)
    }

    /// This binding's cache key.
    pub(crate) fn key(&self) -> [u8; 32] {
        self.key
    }

    /// The cache key of this binding's cell for `scope`: SHA-256 over the binding's own key and the
    /// scope, so two scopes never share a token and two bindings never share a scope's.
    ///
    /// Computed once per token-exchange call, so it goes through `ring`'s SHA-256, which uses the
    /// CPU's SHA instructions (ARMv8 crypto, SHA-NI) where present; the digest is the same
    /// SHA-256 bytes. Nothing hashed here is a credential (the binding key is already a keyed
    /// derivation, the scope is the request's), so no wipe is lost.
    pub fn scope_key(&self, scope: &[u8]) -> [u8; 32] {
        let mut h = ring::digest::Context::new(&ring::digest::SHA256);
        h.update(&self.key);
        h.update(&[0]);
        h.update(scope);
        let mut key = [0_u8; 32];
        key.copy_from_slice(h.finish().as_ref());
        key
    }

    /// What a new cell for `scope` mints with, and its response cap: built only when the cache
    /// holds no cell for the scope yet.
    pub(crate) fn minter(&self, scope: &str) -> (Minter, usize) {
        (
            Minter::TokenExchange(mint::token_exchange::Scoped::new(
                Arc::clone(&self.exchange),
                scope,
            )),
            self.max_response_bytes,
        )
    }
}

/// One finding that refuses a binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The credential is invalid: the kernel wraps it in `<style> credential (from <src>) is
    /// invalid:`.
    Credential(Cow<'static, str>),
    /// The settings are: the kernel prefixes `provider '<p>' `.
    Settings(Cow<'static, str>),
}

impl Refusal {
    /// The line `open_outbound` answers.
    pub fn line(&self) -> String {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refusal's line is built once, when the binding is refused"
        )]
        let line = match self {
            Refusal::Credential(t) => format!("credential: {t}"),
            Refusal::Settings(t) => format!("settings: {t}"),
        };
        line
    }
}

/// The keys each style documents (the schema table above). `jwt-bearer`'s `token_uri` is the host's
/// judged copy of the service account's endpoint: the mint dials it (the credential's own stays the
/// assertion's `aud`).
const JWT_BEARER_KEYS: &[&str] = &["token_uri", "scope", "subject", "max_response_bytes"];
const OAUTH_CLIENT_CREDENTIALS_KEYS: &[&str] = &["token_url", "scope", "max_response_bytes"];
const OAUTH_TOKEN_EXCHANGE_KEYS: &[&str] = &[
    "token_url",
    "resource",
    "subject_token_type",
    "max_response_bytes",
];

/// Every key the instance's own settings may hold: the keys of every style's row (the host opens
/// the instance over a binding's settings).
const INSTANCE_KEYS: &[&[&str]] = &[
    JWT_BEARER_KEYS,
    OAUTH_CLIENT_CREDENTIALS_KEYS,
    OAUTH_TOKEN_EXCHANGE_KEYS,
];

/// The instance's own settings `m`: every key some style reads is accepted; any other is refused,
/// naming it.
///
/// # Errors
/// Findings for unknown keys and malformed present settings.
pub(crate) fn instance_keys(settings: &[u8]) -> Result<(), Vec<Refusal>> {
    let m = object(Some(settings)).map_err(|r| vec![r])?;
    // busbar:expect(bp::fresh_buffer, reason = "error: the refusals of a settings object are collected once, when it is refused")
    let mut refusals = Vec::new();
    for k in m
        .keys()
        .filter(|k| !INSTANCE_KEYS.iter().any(|row| row.contains(&k.as_str())))
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refusal's text is built once, when the settings are refused"
        )]
        refusals.push(Refusal::Settings(Cow::Owned(format!("unknown key `{k}`"))));
    }
    for key in [
        "token_url",
        "token_uri",
        "scope",
        "subject",
        "resource",
        "subject_token_type",
    ] {
        if let Err(refusal) = text(&m, key) {
            refusals.push(refusal);
        }
    }
    if let Err(refusal) = max_response_bytes(&m) {
        refusals.push(refusal);
    }
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals)
    }
}

/// The keys core forwards from its shared provider/style schema to every style's open (the kind
/// rule, lead ruling 2026-10-30, as sigv4 and header): a style that does not read one ignores it,
/// with one WARN at the open, and never refuses it.
const FORWARDED_KEYS: &[&str] = &["token_url", "token_uri", "scope", "subject"];

/// Refuse every key the style does not document and core does not forward, naming it: a typo'd
/// optional key must not silently fall back to its default. A forwarded key the style does not
/// read is logged as ignored, once per key.
fn deny_unknown(m: &Settings<'_>, allowed: &[&str], style: &str) -> Result<(), Vec<Refusal>> {
    // busbar:expect(bp::fresh_buffer, reason = "error: the refusals of a settings object are collected once, when it is refused")
    let mut unknown = Vec::new();
    for k in m
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()) && !FORWARDED_KEYS.contains(&k.as_str()))
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refusal's text is built once, when the settings are refused"
        )]
        unknown.push(Refusal::Settings(Cow::Owned(format!("unknown key `{k}`"))));
    }
    if !unknown.is_empty() {
        return Err(unknown);
    }
    for key in m
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()) && FORWARDED_KEYS.contains(&k.as_str()))
    {
        tracing::warn!(
            module = "oauth",
            "settings.{key}: not used by the {style} style; ignored"
        );
    }
    Ok(())
}

/// The settings object (`{}` when absent).
fn object(settings: Option<&[u8]>) -> Result<Settings<'_>, Refusal> {
    let Some(bytes) = settings.filter(|b| !b.is_empty()) else {
        return Ok(Settings::new());
    };
    match serde_json::from_slice::<Settings<'_>>(bytes) {
        Ok(m) => Ok(m),
        // Not an object: well-formed JSON of another kind is refused as such, anything else by the
        // parser's own category.
        Err(_) => match serde_json::from_slice::<&RawValue>(bytes) {
            Ok(_) => Err(Refusal::Settings(Cow::Borrowed(
                "outbound auth settings must be a JSON object",
            ))),
            Err(e) => Err(Refusal::Settings(Cow::Owned(json_error(
                "outbound auth settings are not JSON",
            )(e)))),
        },
    }
}

/// The setting `key` read as `T`; a value of another type is refused naming the key and `want`
/// (what it must be), never with the decoder's text, which quotes the value.
fn field<T: for<'de> Deserialize<'de>>(
    m: &Settings<'_>,
    key: &str,
    want: &str,
) -> Result<Option<T>, Refusal> {
    let Some(raw) = m.get(key).filter(|raw| raw.get() != "null") else {
        return Ok(None);
    };
    match serde_json::from_str::<T>(raw.get()) {
        Ok(v) => Ok(Some(v)),
        Err(_) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: a refusal's text is built once, when the settings are refused"
            )]
            let why = format!("outbound auth setting `{key}` is invalid: it must be {want}");
            Err(Refusal::Settings(Cow::Owned(why)))
        }
    }
}

/// A setting's read, its refusal (when it is one) kept in `refusals` so every refusal of a
/// binding is named at once: `None` when it was refused.
fn kept<T>(refusals: &mut Vec<Refusal>, read: Result<T, Refusal>) -> Option<T> {
    match read {
        Ok(value) => Some(value),
        Err(refusal) => {
            refusals.push(refusal);
            None
        }
    }
}

/// A non-blank string setting.
fn text(m: &Settings<'_>, key: &str) -> Result<Option<String>, Refusal> {
    let value = field::<String>(m, key, "a string")?;
    if value.as_ref().is_some_and(|s| s.trim().is_empty()) {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refusal's text is built once, when the settings are refused"
        )]
        let why =
            format!("outbound auth setting `{key}` is invalid: it must be a non-blank string");
        return Err(Refusal::Settings(Cow::Owned(why)));
    }
    Ok(value)
}

/// The bounds a token response cap may take: below 1 KiB no real token response fits; above
/// 1 MiB a cap bounds nothing a token endpoint should send.
const MAX_RESPONSE_BYTES_RANGE: std::ops::RangeInclusive<usize> = 1024..=1_048_576;

/// The token response cap (`max_response_bytes`), its default when unset; one outside
/// [`MAX_RESPONSE_BYTES_RANGE`] is refused, naming the key.
fn max_response_bytes(m: &Settings<'_>) -> Result<usize, Refusal> {
    let Some(max) = field::<usize>(m, "max_response_bytes", "a non-negative integer")? else {
        return Ok(mint::DEFAULT_MAX_RESPONSE_BYTES);
    };
    if MAX_RESPONSE_BYTES_RANGE.contains(&max) {
        return Ok(max);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a refusal's text is built once, when the settings are refused"
    )]
    let why = format!(
        "outbound auth setting `max_response_bytes` is invalid: it must be from {} to {}",
        MAX_RESPONSE_BYTES_RANGE.start(),
        MAX_RESPONSE_BYTES_RANGE.end()
    );
    Err(Refusal::Settings(Cow::Owned(why)))
}

/// What opening a style needs from the instance: the token cache, keyed by (style, credential,
/// settings), so a re-open shares the cell a previous generation minted into.
pub trait TokenCache {
    /// The cell for `key`; `minter` makes it when absent (and is dropped when a cell is held).
    fn cell(&self, key: [u8; 32], minter: Minter, max: usize) -> Arc<Minted>;
    /// The cache key of `parts` (style, credential, settings): a derivation keyed by the cache's
    /// own secret, never a plain digest of the credential.
    fn key(&self, parts: &[&[u8]]) -> [u8; 32];
}

/// Bind `style` to `credential` under `settings`, whichever this plugin serves — `open_outbound`'s
/// body. Never touches the network.
///
/// # Errors
///
/// Every finding that refuses the binding.
pub fn open(
    style: &str,
    credential: Option<&[u8]>,
    settings: Option<&[u8]>,
    cache: &dyn TokenCache,
) -> Result<Binding, Vec<Refusal>> {
    if style == OAUTH_TOKEN_EXCHANGE {
        return open_token_exchange(credential, settings, cache)
            .map(|b| Binding::Exchange(Arc::new(b)));
    }
    open_binding(style, credential, settings, cache).map(Binding::Minted)
}

/// `oauth-token-exchange`: the keyless contradiction (the credential IS the subject token), then
/// `token_url` and `resource` (the previous release required both: an exchange with no RFC 8707
/// resource indicator mints a token spendable at any backend the authorization server serves), then
/// the binding. `subject_token_type` defaults to an access token.
fn open_token_exchange(
    credential: Option<&[u8]>,
    settings: Option<&[u8]>,
    cache: &dyn TokenCache,
) -> Result<ExchangeBinding, Vec<Refusal>> {
    let m = object(settings).map_err(|r| vec![r])?;
    deny_unknown(&m, OAUTH_TOKEN_EXCHANGE_KEYS, OAUTH_TOKEN_EXCHANGE)?;
    let subject = match credential.map(std::str::from_utf8) {
        None => None,
        Some(Ok(s)) => Some(s),
        Some(Err(_)) => {
            return Err(vec![Refusal::Credential(Cow::Borrowed(
                "the credential is not UTF-8",
            ))])
        }
    };
    // busbar:expect(bp::fresh_buffer, reason = "error: the refusals of a binding are collected once, when it is refused")
    let mut refusals = Vec::new();
    if subject.is_none_or(|s| s.trim().is_empty()) {
        refusals.push(Refusal::Settings(Cow::Borrowed(
            "uses auth: oauth-token-exchange but declares no credential; that grant exchanges \
             busbar's own subject token (the credential) for the upstream's, so there is nothing to \
             exchange",
        )));
    }
    let token_url = kept(&mut refusals, text(&m, "token_url"));
    match &token_url {
        Some(None) => refusals.push(Refusal::Settings(Cow::Borrowed(
            "uses auth: oauth-token-exchange but has no `token_url` (the authorization server's \
             token endpoint busbar's subject token is exchanged at)",
        ))),
        Some(Some(url)) => {
            if let Err(reason) = token_endpoint(url) {
                refusals.push(Refusal::Settings(reason));
            }
        }
        _ => {}
    }
    let resource = kept(&mut refusals, text(&m, "resource"));
    if matches!(resource, Some(None)) {
        refusals.push(Refusal::Settings(Cow::Borrowed(
            "uses auth: oauth-token-exchange but has no `resource` — the RFC 8707 resource \
             indicator the exchanged token is audience-bound to. A token minted for one upstream \
             must not be spendable at another.",
        )));
    }
    let subject_token_type = kept(&mut refusals, text(&m, "subject_token_type"));
    let max = kept(&mut refusals, max_response_bytes(&m));
    let (
        Some(subject),
        Some(Some(token_url)),
        Some(Some(resource)),
        Some(subject_token_type),
        Some(max),
        true,
    ) = (
        subject,
        token_url,
        resource,
        subject_token_type,
        max,
        refusals.is_empty(),
    )
    else {
        return Err(refusals);
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "config: a binding takes its own copy of its default setting once, when it is opened"
    )]
    let subject_token_type =
        subject_token_type.unwrap_or_else(|| mint::token_exchange::ACCESS_TOKEN_TYPE.to_string());
    let key = cache.key(&[
        OAUTH_TOKEN_EXCHANGE.as_bytes(),
        credential.unwrap_or_default(),
        settings.unwrap_or_default(),
    ]);
    Ok(ExchangeBinding {
        exchange: Arc::new(
            mint::token_exchange::build(subject, &token_url, &subject_token_type, &resource)
                .bound_to(key),
        ),
        key,
        max_response_bytes: max,
    })
}

/// Bind `style` to `credential` under `settings` — `open_outbound`'s body for a minted style.
/// Never touches the network: the door wakes the driver ticket and a minted style's first mint runs
/// on the `drive` that wake brings (before the instance's first `tick`, on that tick).
///
/// # Errors
///
/// Every finding that refuses the binding, in check order.
pub fn open_binding(
    style: &str,
    credential: Option<&[u8]>,
    settings: Option<&[u8]>,
    cache: &dyn TokenCache,
) -> Result<Arc<Minted>, Vec<Refusal>> {
    let m = object(settings).map_err(|r| vec![r])?;
    match style {
        OAUTH_CLIENT_CREDENTIALS => {
            deny_unknown(&m, OAUTH_CLIENT_CREDENTIALS_KEYS, OAUTH_CLIENT_CREDENTIALS)?;
        }
        JWT_BEARER => deny_unknown(&m, JWT_BEARER_KEYS, JWT_BEARER)?,
        _ => {}
    }
    let credential_text = match credential.map(std::str::from_utf8) {
        None => None,
        Some(Ok(s)) => Some(s),
        Some(Err(_)) => {
            return Err(vec![Refusal::Credential(Cow::Borrowed(
                "the credential is not UTF-8",
            ))])
        }
    };
    match style {
        OAUTH_CLIENT_CREDENTIALS => {
            open_client_credentials(&m, credential_text, credential, settings, cache)
        }
        JWT_BEARER => open_jwt_bearer(&m, credential_text, credential, settings, cache),
        other => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: a refusal's text is built once, when the binding is refused"
            )]
            let why = format!("outbound auth style `{other}` is not served by this plugin");
            Err(vec![Refusal::Settings(Cow::Owned(why))])
        }
    }
}

/// OAuth token endpoint syntax belongs to the auth owner. Network and metadata admission remain
/// host policy; this pure parser only establishes this protocol's security requirement.
fn token_endpoint(url: &str) -> Result<(), Cow<'static, str>> {
    use busbar_contract::net::{host_is_private_or_loopback, parse_url, scheme_is};
    let parts = parse_url(url).map_err(|_| {
        Cow::Borrowed("outbound auth setting `token_url` is invalid: it must be an absolute URL")
    })?;
    if parts.userinfo {
        return Err(Cow::Borrowed(
            "token_url must not contain userinfo; credentials are supplied separately",
        ));
    }
    if scheme_is(url, "https")
        || (scheme_is(url, "http") && host_is_private_or_loopback(&parts.host))
    {
        return Ok(());
    }
    if scheme_is(url, "http") {
        Err(Cow::Borrowed("token_url must use https for a public host; it carries the client secret, so plaintext http is permitted only for a private/loopback token endpoint"))
    } else {
        Err(Cow::Borrowed("token_url must use http or https"))
    }
}

/// Validate settings while the credential is deferred, without constructing a token cache or
/// opening an auth instance. Only styles advertising a settings endpoint need this hook.
pub fn check_settings(style: &str, settings: &[u8]) -> Result<(), Vec<Refusal>> {
    let m = object(Some(settings)).map_err(|r| vec![r])?;
    if style != OAUTH_CLIENT_CREDENTIALS {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refusal's text is built once, when the settings are refused"
        )]
        let why = format!("style '{style}' has no settings-only validator");
        return Err(vec![Refusal::Settings(Cow::Owned(why))]);
    }
    deny_unknown(&m, OAUTH_CLIENT_CREDENTIALS_KEYS, style)?;
    // busbar:expect(bp::fresh_buffer, reason = "error: the refusals of a settings object are collected once, when it is refused")
    let mut refusals = Vec::new();
    let _ = client_credentials_fields(&m, &mut refusals);
    let _ = kept(&mut refusals, max_response_bytes(&m));
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals)
    }
}

fn client_credentials_fields(
    m: &Settings<'_>,
    refusals: &mut Vec<Refusal>,
) -> (Option<Option<String>>, Option<String>) {
    let token_url = kept(refusals, field::<String>(m, "token_url", "a string"))
        .map(|value| value.filter(|url| !url.trim().is_empty()));
    if matches!(token_url, Some(None)) {
        refusals.push(Refusal::Settings(Cow::Borrowed(
            "uses auth: oauth-client-credentials but has no `token_url` (the OAuth token endpoint \
             the client credentials are POSTed to)",
        )));
    }

    if let Some(Some(url)) = token_url.as_ref() {
        if let Err(reason) = token_endpoint(url) {
            refusals.push(Refusal::Settings(reason));
        }
    }

    let blank = m.get("scope").is_some_and(|raw| {
        serde_json::from_str::<String>(raw.get()).is_ok_and(|s| s.trim().is_empty())
    });
    let scope = if blank {
        refusals.push(Refusal::Settings(Cow::Borrowed(
            "outbound auth setting `scope` is invalid: it must not be blank (omit it to request \
             the token endpoint's default scope)",
        )));
        None
    } else {
        kept(refusals, text(m, "scope")).flatten()
    };
    (token_url, scope)
}

// Keep binding refusal order: keyless contradiction, endpoint/scope, credential, response cap.
fn open_client_credentials(
    m: &Settings<'_>,
    credential: Option<&str>,
    raw: Option<&[u8]>,
    settings: Option<&[u8]>,
    cache: &dyn TokenCache,
) -> Result<Arc<Minted>, Vec<Refusal>> {
    // busbar:expect(bp::fresh_buffer, reason = "error: the refusals of a binding are collected once, when it is refused")
    let mut refusals = Vec::new();

    if credential.is_none() {
        refusals.push(Refusal::Settings(Cow::Borrowed(
            "uses auth: oauth-client-credentials but declares `api_key: none`; that grant mints \
             its token FROM the credential (`client_id:client_secret`), so there is nothing to \
             declare keyless",
        )));
    }
    let (token_url, scope) = client_credentials_fields(m, &mut refusals);
    let cred = credential.unwrap_or("");
    if credential.is_some() {
        if let Err(e) = mint::oauth_client_credentials::validate_credential(cred) {
            refusals.push(Refusal::Credential(Cow::Owned(e)));
        }
    }
    let max = kept(&mut refusals, max_response_bytes(m));
    let (Some(Some(token_url)), Some(max), true) = (token_url, max, refusals.is_empty()) else {
        return Err(refusals);
    };
    let built = mint::oauth_client_credentials::build(cred, &token_url, scope.as_deref())
        .map_err(|e| vec![Refusal::Credential(Cow::Owned(e))])?;
    let key = cache.key(&[
        OAUTH_CLIENT_CREDENTIALS.as_bytes(),
        raw.unwrap_or_default(),
        settings.unwrap_or_default(),
    ]);
    Ok(cache.cell(key, Minter::ClientCredentials(built), max))
}

/// `jwt-bearer`: the keyless contradiction, then the service-account credential.
fn open_jwt_bearer(
    m: &Settings<'_>,
    credential: Option<&str>,
    raw: Option<&[u8]>,
    settings: Option<&[u8]>,
    cache: &dyn TokenCache,
) -> Result<Arc<Minted>, Vec<Refusal>> {
    let Some(cred) = credential else {
        return Err(vec![Refusal::Settings(Cow::Borrowed(
            "uses auth: jwt-bearer but declares `api_key: none`; that grant signs its assertion \
             WITH the credential (the service-account JSON or key file), so there is nothing to \
             declare keyless",
        ))]);
    };
    let scope = text(m, "scope").map_err(|r| vec![r])?;
    let subject = text(m, "subject").map_err(|r| vec![r])?;
    let max = max_response_bytes(m).map_err(|r| vec![r])?;

    let judged = text(m, "token_uri").map_err(|r| vec![r])?;
    let signer = mint::jwt_bearer::build(cred, scope.as_deref(), subject.as_deref())
        .map_err(|e| vec![Refusal::Credential(Cow::Owned(e))])?;
    let signer = match judged {
        Some(endpoint) => signer.dialling(endpoint),
        None => signer,
    };
    let key = cache.key(&[
        JWT_BEARER.as_bytes(),
        raw.unwrap_or_default(),
        settings.unwrap_or_default(),
    ]);
    Ok(cache.cell(key, Minter::JwtBearer(Box::new(signer)), max))
}

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
