// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance config (IF §12.18): one auth instance is one outbound binding, `{style, credential, settings}`.
//! `credential` is a secret handle core bound (`{"$secret": n}`, D_SECRET_PATH `/credential`); the plugin keeps
//! the handle and reads the value with a SECRET Need on each call, never in long-lived state.
//!
//! [`Bag`] is the wire shape (`serde`), [`Binding`] the validated one. A style reads only its own keys; the four
//! keys a 1.5.5 binding carried whatever its style (`token_url`, `token_uri`, `scope`, `subject`) are accepted on
//! every style and dropped by `migrate` from a style that does not read them. Every other key a style does not read
//! is refused.
//!
//! The other shape is an access-token verifier, `{verify: {issuer, jwks_url, jwks_ttl_secs?,
//! max_response_bytes?}}` ([`AccessCfg`]): an instance that judges the OAuth access tokens one external authorization
//! server issues (RFC 9068), sender-constrained ones (RFC 9449) included. It names no style, credential or
//! settings. [`Instance`] is either.

use busbar_plugin_abi::auth::{STYLE_CALLER, STYLE_SCOPE};
use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::need::SecretHandle;
use serde::{Deserialize, Serialize};

/// The default `max_response_bytes`: the cap on a token response body when the settings state none.
pub(crate) const DEFAULT_MAX_RESPONSE: u64 = 262_144;
/// The accepted range of `max_response_bytes`.
const MAX_RESPONSE_RANGE: core::ops::RangeInclusive<u64> = 1_024..=1_048_576;

/// The token endpoint of a Google service account whose credential names none (`token_uri`'s own default).
pub(crate) const GOOGLE_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// An outbound style this plugin implements (`D_OUTBOUND_STYLE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Style {
    /// RFC 7523, the Google service-account profile.
    JwtBearer,
    /// RFC 6749 section 4.4.
    ClientCredentials,
    /// RFC 8693.
    TokenExchange,
    /// Per-caller connections: a public PKCE client (IF section 8.3, 12.12).
    Connection,
}

impl Style {
    /// Every style, in declaration order.
    pub(crate) const ALL: [Style; 4] = [
        Style::JwtBearer,
        Style::ClientCredentials,
        Style::TokenExchange,
        Style::Connection,
    ];

    /// The style's word, as the operator and core write it.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Style::JwtBearer => "jwt-bearer",
            Style::ClientCredentials => "oauth-client-credentials",
            Style::TokenExchange => "oauth-token-exchange",
            Style::Connection => "oauth-connection",
        }
    }

    pub(crate) fn from_word(word: &str) -> Option<Style> {
        Style::ALL.into_iter().find(|s| s.word() == word)
    }

    /// What the style consumes (`STYLE_*`), 0 for none.
    const fn flags(self) -> u64 {
        match self {
            Style::TokenExchange => STYLE_SCOPE,
            Style::Connection => STYLE_CALLER,
            Style::JwtBearer | Style::ClientCredentials => 0,
        }
    }

    /// The D_STYLE_FLAGS body for this style: a `MaskRec` (one little-endian u64) then the style word. None when
    /// the style consumes nothing (absent = 0).
    pub(crate) fn flags_item(self) -> Option<Vec<u8>> {
        let mask = self.flags();
        if mask == 0 {
            return None;
        }
        let mut body = Vec::with_capacity(8 + self.word().len());
        body.extend_from_slice(&mask.to_le_bytes());
        body.extend_from_slice(self.word().as_bytes());
        Some(body)
    }

    /// The JSON Schema of this style's binding `settings` (D_STYLE_SCHEMA): the keys the style reads, plus the 1.5.5
    /// shared keys every style accepts (`migrate` drops those a style does not read). Any other key is refused.
    pub(crate) const fn settings_schema(self) -> &'static str {
        match self {
            Style::JwtBearer => concat!(
                r#"{"type":["object","null"],"additionalProperties":false,"properties":{"#,
                r#""token_uri":{"type":["string","null"]},"scope":{"type":["string","null"]},"#,
                r#""subject":{"type":["string","null"]},"token_url":{"type":["string","null"]},"#,
                r#""max_response_bytes":{"type":["integer","null"],"minimum":1024,"maximum":1048576}}}"#
            ),
            Style::ClientCredentials => concat!(
                r#"{"type":["object","null"],"additionalProperties":false,"properties":{"#,
                r#""token_url":{"type":["string","null"]},"scope":{"type":["string","null"]},"#,
                r#""token_uri":{"type":["string","null"]},"subject":{"type":["string","null"]},"#,
                r#""max_response_bytes":{"type":["integer","null"],"minimum":1024,"maximum":1048576}}}"#
            ),
            Style::TokenExchange => concat!(
                r#"{"type":["object","null"],"additionalProperties":false,"properties":{"#,
                r#""token_url":{"type":["string","null"]},"resource":{"type":["string","null"]},"#,
                r#""subject_token_type":{"type":["string","null"]},"token_uri":{"type":["string","null"]},"#,
                r#""scope":{"type":["string","null"]},"subject":{"type":["string","null"]},"#,
                r#""max_response_bytes":{"type":["integer","null"],"minimum":1024,"maximum":1048576}}}"#
            ),
            Style::Connection => concat!(
                r#"{"type":["object","null"],"additionalProperties":false,"properties":{"#,
                r#""issuer":{"type":["string","null"]},"resource":{"type":["string","null"]},"#,
                r#""client_id":{"type":["string","null"]},"redirect_uri":{"type":["string","null"]},"#,
                r#""authorization_endpoint":{"type":["string","null"]},"token_endpoint":{"type":["string","null"]},"#,
                r#""scopes":{"type":["array","null"],"items":{"type":"string"}},"#,
                r#""token_url":{"type":["string","null"]},"token_uri":{"type":["string","null"]},"#,
                r#""scope":{"type":["string","null"]},"subject":{"type":["string","null"]},"#,
                r#""max_response_bytes":{"type":["integer","null"],"minimum":1024,"maximum":1048576}}}"#
            ),
        }
    }

    /// The settings keys the style reads.
    pub(crate) const fn reads(self) -> &'static [&'static str] {
        match self {
            Style::JwtBearer => &["token_uri", "scope", "subject", "max_response_bytes"],
            Style::ClientCredentials => &["token_url", "scope", "max_response_bytes"],
            Style::TokenExchange => &[
                "token_url",
                "resource",
                "subject_token_type",
                "max_response_bytes",
            ],
            Style::Connection => &[
                "issuer",
                "resource",
                "client_id",
                "redirect_uri",
                "authorization_endpoint",
                "token_endpoint",
                "scopes",
                "max_response_bytes",
            ],
        }
    }
}

/// The 1.5.5 settings shape: a binding carried every one of these keys whatever its style. They are this plugin's
/// own styles' settings; `migrate` drops one from a style that does not read it.
pub(crate) const LEGACY_SHARED_KEYS: &[&str] = &["token_url", "token_uri", "scope", "subject"];

/// The wire form of `settings`: the union of every style's keys.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

impl Settings {
    /// Every key the settings state, by name (a null counts as not stated: it was read as None).
    pub(crate) fn stated(&self) -> Vec<&'static str> {
        let mut keys = Vec::new();
        let mut note = |name: &'static str, present: bool| {
            if present {
                keys.push(name);
            }
        };
        note("token_url", self.token_url.is_some());
        note("token_uri", self.token_uri.is_some());
        note("scope", self.scope.is_some());
        note("subject", self.subject.is_some());
        note("resource", self.resource.is_some());
        note("subject_token_type", self.subject_token_type.is_some());
        note("max_response_bytes", self.max_response_bytes.is_some());
        note("issuer", self.issuer.is_some());
        note("client_id", self.client_id.is_some());
        note("redirect_uri", self.redirect_uri.is_some());
        note(
            "authorization_endpoint",
            self.authorization_endpoint.is_some(),
        );
        note("token_endpoint", self.token_endpoint.is_some());
        note("scopes", self.scopes.is_some());
        keys
    }

    /// The key removed (a 1.5.5 shared key a style does not read).
    pub(crate) fn drop_key(&mut self, name: &str) {
        match name {
            "token_url" => self.token_url = None,
            "token_uri" => self.token_uri = None,
            "scope" => self.scope = None,
            "subject" => self.subject = None,
            _ => {}
        }
    }
}

/// A bound secret handle, as core writes it.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRef {
    #[serde(rename = "$secret")]
    pub secret: u32,
}

/// The wire form of the whole config.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bag {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub style: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    /// An access-token verifier's settings: present only on that shape, which names no style.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<VerifySettings>,
    /// Core's migration marker (LEGACY-KEYFILE-MARKER r2, IF r35 M-1): present only on the one migrating open,
    /// `{"legacy": [<pointer>…]}`, naming the secret slots that still carry their 1.5.5 value. `migrate::settle`
    /// reads it, refuses one this plugin cannot honour and never writes it back.
    #[serde(default, rename = "$migrated", skip_serializing)]
    pub migrated: Option<sonic_rs::Value>,
}

/// The wire form of an access-token verifier's `verify` member.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifySettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<u64>,
}

/// The default `jwks_ttl_secs`: how long a fetched key set serves before `refresh` fetches it again. One hour, the
/// fleet's key-set lifetime (auth-oidc's `jwks_ttl_secs` default). A key the set does not name is KEYS_STALE and
/// core refreshes then, whatever this says.
pub(crate) const DEFAULT_JWKS_TTL_SECS: u64 = 3_600;

/// The validated access-token verifier: the one authorization server whose tokens it judges and where its keys are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccessCfg {
    /// The issuer identifier a token's `iss` must equal exactly (RFC 9068 section 4).
    pub issuer: String,
    /// The authorization server's key set (RFC 8414 `jwks_uri`).
    pub jwks_url: String,
    /// When `refresh` runs again on its own.
    pub jwks_ttl_secs: u64,
    /// The cap on the key-set body.
    pub max_response: u64,
}

impl AccessCfg {
    /// The verifier a `{verify: {...}}` bag states.
    ///
    /// # Errors
    /// `R_CONFIG` naming the field: a style, credential or settings beside `verify`, a blank `issuer`, a
    /// `jwks_url` that is not an http(s) URL, a `jwks_ttl_secs` of 0, a `max_response_bytes` out of range.
    pub(crate) fn from_bag(bag: &Bag) -> Result<AccessCfg, Fail> {
        let Some(verify) = &bag.verify else {
            return Err(config_refusal("verify: required"));
        };
        if bag.style.is_some() || bag.credential.is_some() || bag.settings.is_some() {
            return Err(config_refusal(
                "verify: an access-token verifier takes no style, credential or settings",
            ));
        }
        let issuer = required_in("verify", &verify.issuer, "issuer")?.to_owned();
        let jwks_url = required_in("verify", &verify.jwks_url, "jwks_url")?;
        if !is_http_url(jwks_url) {
            return Err(config_refusal(
                "verify.jwks_url: must be an http or https URL",
            ));
        }
        let jwks_ttl_secs = match verify.jwks_ttl_secs {
            None => DEFAULT_JWKS_TTL_SECS,
            Some(0) => return Err(config_refusal("verify.jwks_ttl_secs: must be at least 1")),
            Some(n) => n,
        };
        let max_response = match verify.max_response_bytes {
            None => DEFAULT_MAX_RESPONSE,
            Some(n) if MAX_RESPONSE_RANGE.contains(&n) => n,
            Some(_) => {
                return Err(config_refusal(
                    "verify.max_response_bytes: must be from 1024 to 1048576",
                ));
            }
        };
        Ok(AccessCfg {
            issuer,
            jwks_url: jwks_url.to_owned(),
            jwks_ttl_secs,
            max_response,
        })
    }
}

/// What one instance is: an outbound binding, or an access-token verifier.
pub(crate) enum Instance {
    /// `{style, credential, settings}`.
    Outbound(Binding),
    /// `{verify: {...}}`.
    Verify(AccessCfg),
}

impl Instance {
    /// Parses a settled bag (see `migrate::settle`).
    pub(crate) fn parse(bag: &[u8]) -> Result<Instance, Fail> {
        let bag: Bag = sonic_rs::from_slice(bag).map_err(|_| config_refusal(SHAPES))?;
        Instance::from_bag(&bag)
    }

    pub(crate) fn from_bag(bag: &Bag) -> Result<Instance, Fail> {
        if bag.verify.is_some() {
            Ok(Instance::Verify(AccessCfg::from_bag(bag)?))
        } else {
            Ok(Instance::Outbound(Binding::from_bag(bag)?))
        }
    }

    /// Every URL the config names, with the egress class of its dial: the token endpoints of a binding
    /// ([`Binding::endpoints`], the class of a dial to an upstream data source) and a verifier's key set (a public
    /// document of the authorization server, the open-web class).
    pub(crate) fn endpoints(&self) -> Vec<(&str, u32)> {
        use busbar_plugin_abi::need::egress;
        match self {
            Instance::Outbound(binding) => binding
                .endpoints()
                .into_iter()
                .map(|url| (url, egress::PROVIDER))
                .collect(),
            Instance::Verify(cfg) => vec![(cfg.jwks_url.as_str(), egress::OPEN_WEB)],
        }
    }
}

/// The refusal of a bag in neither shape.
const SHAPES: &str = "config: expected {style, credential, settings} or {verify}";

fn required_in<'a>(member: &str, value: &'a Option<String>, key: &str) -> Result<&'a str, Fail> {
    match value.as_deref() {
        Some(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(config_refusal(format!("{member}.{key}: required"))),
    }
}

/// A config refusal: `R_CONFIG`, the text names the field and never a value.
pub(crate) fn config_refusal(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// The words of every style, for the refusal of an unknown one.
fn words() -> String {
    Style::ALL
        .iter()
        .map(|s| s.word())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether `url` is a usable `http(s)` URL: a scheme, then something.
fn is_http_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    matches!(rest, Some(r) if !r.is_empty() && !r.starts_with('/') && !r.chars().any(char::is_whitespace))
}

fn required<'a>(value: &'a Option<String>, key: &str) -> Result<&'a str, Fail> {
    match value.as_deref() {
        Some(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(config_refusal(format!("settings.{key}: required"))),
    }
}

/// A URL key the binding dials (`token_url`, `token_endpoint`, `authorization_endpoint`, `token_uri`), judged
/// before any credential is read: no userinfo (a credential belongs in `credential`, never in the URL), an
/// `http(s)` scheme, and plaintext `http` toward a loopback host only (it carries a credential; core's plaintext
/// rule admits clear text to loopback alone). Each refusal names the key and the host, never the userinfo.
fn endpoint_refusal(url: &str, key: &str) -> Option<Fail> {
    let refuse = |why: String| Some(config_refusal(format!("settings.{key}: {why}")));
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s, r),
        None => return refuse("must use http or https".into()),
    };
    let authority = rest
        .split(|c| matches!(c, '/' | '?' | '#'))
        .next()
        .unwrap_or_default();
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((_, h)) => (true, h),
        None => (false, authority),
    };
    let host = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        hostport.split(':').next().unwrap_or_default()
    };
    let named = if host.is_empty() {
        String::new()
    } else {
        format!(" (host {host})")
    };
    if userinfo {
        return refuse(format!(
            "must not carry userinfo{named}: a credential belongs in `credential`, never in the URL"
        ));
    }
    let https = scheme.eq_ignore_ascii_case("https");
    if !https && !scheme.eq_ignore_ascii_case("http") {
        return refuse(format!("must use http or https{named}"));
    }
    if !is_http_url(&format!("{}://{rest}", scheme.to_ascii_lowercase())) || host.is_empty() {
        return refuse("must be an http or https URL naming a host".into());
    }
    if !https && !is_loopback(host) {
        return refuse(format!(
            "must use https{named}: it receives a credential, so plaintext http is admitted toward a loopback \
             host only (127.0.0.0/8, ::1, localhost)"
        ));
    }
    None
}

/// Whether `host` (as written in a URL, brackets removed) is loopback: `localhost` or a loopback address literal
/// (127.0.0.0/8, `::1`, an IPv4-mapped loopback).
fn is_loopback(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

fn url_of<'a>(value: &'a Option<String>, key: &str) -> Result<&'a str, Fail> {
    let Some(url) = nonblank_str(value) else {
        return Err(config_refusal(format!(
            "settings.{key}: required: the binding has no `{key}` (the endpoint it dials)"
        )));
    };
    match endpoint_refusal(url, key) {
        Some(fail) => Err(fail),
        None => Ok(url),
    }
}

fn nonblank_str(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|v| !v.trim().is_empty())
}

fn nonblank(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .map(str::to_owned)
}

/// The validated binding: the style, its credential handle and its settings.
pub(crate) enum Binding {
    /// `jwt-bearer`.
    Jwt(Jwt),
    /// `oauth-client-credentials`.
    Client(Client),
    /// `oauth-token-exchange`.
    Exchange(Exchange),
    /// `oauth-connection`.
    Connection(Connection),
}

/// `jwt-bearer` settings.
pub(crate) struct Jwt {
    pub credential: SecretHandle,
    /// The endpoint the mint dials; absent = the service account's own `token_uri`.
    pub token_uri: Option<String>,
    pub scope: Option<String>,
    pub subject: Option<String>,
    pub max_response: u64,
}

/// `oauth-client-credentials` settings.
pub(crate) struct Client {
    pub credential: SecretHandle,
    pub token_url: String,
    pub scope: Option<String>,
    pub max_response: u64,
}

/// `oauth-token-exchange` settings.
pub(crate) struct Exchange {
    pub credential: SecretHandle,
    pub token_url: String,
    pub resource: String,
    pub subject_token_type: Option<String>,
    pub max_response: u64,
}

/// `oauth-connection` settings: one upstream authorization server a caller consents to.
pub(crate) struct Connection {
    pub issuer: String,
    pub resource: String,
    pub client_id: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub scopes: Vec<String>,
    pub max_response: u64,
}

impl Binding {
    pub(crate) fn from_bag(bag: &Bag) -> Result<Binding, Fail> {
        let word = bag
            .style
            .as_deref()
            .ok_or_else(|| config_refusal(format!("style: required; one of {}", words())))?;
        let style = Style::from_word(word)
            .ok_or_else(|| config_refusal(format!("style: unknown; one of {}", words())))?;
        let settings = bag.settings.clone().unwrap_or_default();
        for key in settings.stated() {
            if !style.reads().contains(&key) {
                return Err(config_refusal(format!(
                    "settings.{key}: not read by the {} style",
                    style.word()
                )));
            }
        }
        let max_response = match settings.max_response_bytes {
            None => DEFAULT_MAX_RESPONSE,
            Some(n) if MAX_RESPONSE_RANGE.contains(&n) => n,
            Some(_) => {
                return Err(config_refusal(
                    "settings.max_response_bytes: must be from 1024 to 1048576",
                ));
            }
        };
        let credential = || match bag.credential {
            Some(c) => Ok(SecretHandle(c.secret)),
            None => Err(config_refusal(format!(
                "credential: required by the {} style",
                style.word()
            ))),
        };
        if style == Style::Connection && bag.credential.is_some() {
            return Err(config_refusal(
                "credential: the oauth-connection style is a public client and takes none",
            ));
        }
        Ok(match style {
            Style::JwtBearer => {
                let token_uri = match nonblank(&settings.token_uri) {
                    Some(u) => match endpoint_refusal(&u, "token_uri") {
                        Some(fail) => return Err(fail),
                        None => Some(u),
                    },
                    None => None,
                };
                Binding::Jwt(Jwt {
                    credential: credential()?,
                    token_uri,
                    scope: nonblank(&settings.scope),
                    subject: nonblank(&settings.subject),
                    max_response,
                })
            }
            Style::ClientCredentials => Binding::Client(Client {
                credential: credential()?,
                token_url: url_of(&settings.token_url, "token_url")?.to_owned(),
                scope: nonblank(&settings.scope),
                max_response,
            }),
            Style::TokenExchange => Binding::Exchange(Exchange {
                credential: credential()?,
                token_url: url_of(&settings.token_url, "token_url")?.to_owned(),
                resource: required(&settings.resource, "resource")?.to_owned(),
                subject_token_type: nonblank(&settings.subject_token_type),
                max_response,
            }),
            Style::Connection => {
                let issuer = required(&settings.issuer, "issuer")?.to_owned();
                let resource = required(&settings.resource, "resource")?.to_owned();
                let client_id = required(&settings.client_id, "client_id")?.to_owned();
                // Required of the operator, never read here: each login carries the redirect URI core serves
                // (L_REDIRECT_URI).
                required(&settings.redirect_uri, "redirect_uri")?;
                Binding::Connection(Connection {
                    issuer,
                    resource,
                    client_id,
                    authorization_endpoint: url_of(
                        &settings.authorization_endpoint,
                        "authorization_endpoint",
                    )?
                    .to_owned(),
                    token_endpoint: url_of(&settings.token_endpoint, "token_endpoint")?.to_owned(),
                    scopes: settings
                        .scopes
                        .clone()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|s| !s.trim().is_empty())
                        .collect(),
                    max_response,
                })
            }
        })
    }

    /// The connection settings, when this is an `oauth-connection` instance.
    pub(crate) fn connection(&self) -> Option<&Connection> {
        match self {
            Binding::Connection(c) => Some(c),
            _ => None,
        }
    }

    /// Every token endpoint the config names (TRANSPORT-SECURITY-POLICY section 5): the URLs `check` states as
    /// FETCH endpoints. A jwt-bearer binding that names none dials its service account's own `token_uri`; the
    /// Google default is stated for it.
    pub(crate) fn endpoints(&self) -> Vec<&str> {
        match self {
            Binding::Jwt(j) => vec![j.token_uri.as_deref().unwrap_or(GOOGLE_TOKEN_URI)],
            Binding::Client(c) => vec![c.token_url.as_str()],
            Binding::Exchange(e) => vec![e.token_url.as_str()],
            Binding::Connection(c) => vec![c.token_endpoint.as_str()],
        }
    }
}

/// `settings` reduced to the keys `style` reads, with the 1.5.5 shared keys it does not read dropped; the dropped
/// key names, in order.
pub(crate) fn drop_unread(style: Style, settings: &mut Settings) -> Vec<&'static str> {
    let mut dropped = Vec::new();
    for key in settings.stated() {
        if !style.reads().contains(&key) && LEGACY_SHARED_KEYS.contains(&key) {
            settings.drop_key(key);
            dropped.push(key);
        }
    }
    dropped
}
