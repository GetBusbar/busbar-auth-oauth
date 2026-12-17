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

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::need::SecretHandle;
use busbar_plugin_sdk::typed::auth::Style as Consumes;
use serde::{Deserialize, Serialize};
use url::Url;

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
            Style::TokenExchange => "token-exchange",
            Style::Connection => "caller-connection",
        }
    }

    pub(crate) fn from_word(word: &str) -> Option<Style> {
        Style::ALL.into_iter().find(|s| s.word() == word)
    }

    /// What the style consumes (D_STYLE_FLAGS), None for nothing (absent = 0).
    pub(crate) const fn flags(self) -> Option<Consumes> {
        match self {
            Style::TokenExchange => Some(Consumes::SCOPE),
            // STYLE_CHALLENGE (IF §12.12 C1-C6): core dials the member once without a grant and hands the
            // member's `Bearer` challenge to BEGIN (L_CHALLENGE), which a discovered connection reads.
            Style::Connection => Some(Consumes::CALLER.and(Consumes::CHALLENGE)),
            Style::JwtBearer | Style::ClientCredentials => None,
        }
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
                r#""token_endpoint_auth_method":{"enum":["client_secret_basic","client_secret_post",null]},"#,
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
                r#""client_id_metadata_document":{"type":["string","null"]},"#,
                r#""token_endpoint_auth_method":{"enum":["client_secret_basic","client_secret_post",null]},"#,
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
            Style::ClientCredentials => &[
                "token_url",
                "scope",
                "token_endpoint_auth_method",
                "max_response_bytes",
            ],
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
                "client_id_metadata_document",
                "token_endpoint_auth_method",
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_metadata_document: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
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
        note(
            "client_id_metadata_document",
            self.client_id_metadata_document.is_some(),
        );
        note(
            "token_endpoint_auth_method",
            self.token_endpoint_auth_method.is_some(),
        );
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

/// The default interval a successful key-set refresh reports to the host. An unknown named key can trigger
/// an earlier host refresh.
pub(crate) const DEFAULT_JWKS_TTL_SECS: u64 = 3_600;
/// The longest interval a verifier may suggest before refreshing its issuer key set (24 hours).
pub(crate) const MAX_JWKS_TTL_SECS: u64 = 86_400;

/// The validated access-token verifier: the one authorization server whose tokens it judges and where its keys are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccessCfg {
    /// The issuer identifier a token's `iss` must equal exactly (RFC 9068 section 4).
    pub issuer: String,
    /// The authorization server's key set (RFC 8414 `jwks_uri`).
    pub jwks_url: String,
    /// Suggested interval until the next key-set refresh.
    pub jwks_ttl_secs: u64,
    /// The cap on the key-set body.
    pub max_response: u64,
}

impl AccessCfg {
    /// The verifier a `{verify: {...}}` bag states.
    ///
    /// # Errors
    /// `R_CONFIG` naming the field: a style, credential or settings beside `verify`, a blank `issuer`, a
    /// `jwks_url` that is not an http(s) URL, a `jwks_ttl_secs` outside 1 to 86400, a `max_response_bytes` out of range.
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
        http_endpoint(jwks_url).map_err(|why| config_refusal(format!("verify.jwks_url: {why}")))?;
        if plaintext_off_loopback(jwks_url) {
            return Err(config_refusal(
                "verify.jwks_url: must use https: plaintext http is allowed only toward loopback",
            ));
        }
        let jwks_ttl_secs = match verify.jwks_ttl_secs {
            None => DEFAULT_JWKS_TTL_SECS,
            Some(n) if (1..=MAX_JWKS_TTL_SECS).contains(&n) => n,
            Some(_) => {
                return Err(config_refusal(
                    "verify.jwks_ttl_secs: must be from 1 to 86400",
                ));
            }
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
    /// ([`Binding::endpoints`], the class of a dial to an upstream data source), a discovered caller-connection's
    /// resource (its metadata is a public document, the open-web class) and a verifier's key set (a public
    /// document of the authorization server, the open-web class).
    pub(crate) fn endpoints(&self) -> Vec<(&str, u32)> {
        use busbar_plugin_sdk::need::egress;
        match self {
            Instance::Outbound(binding) => {
                // A discovered connection's metadata documents are public documents (the open-web class).
                let class = match binding.connection() {
                    Some(c) if c.discovered => egress::OPEN_WEB,
                    _ => egress::PROVIDER,
                };
                binding
                    .endpoints()
                    .into_iter()
                    .map(|url| (url, class))
                    .collect()
            }
            Instance::Verify(cfg) => vec![(cfg.jwks_url.as_str(), egress::OPEN_WEB)],
        }
    }
}

/// The refusal of a bag in neither shape.
pub(crate) const SHAPES: &str = "config: expected {style, credential, settings} or {verify}";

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

/// Check the HTTP(S) scheme and authority without rewriting the endpoint the host will read.
fn http_endpoint(url: &str) -> Result<(), &'static str> {
    const INVALID: &str = "must be an http or https URL";
    let (scheme, rest) = url.split_once("://").ok_or(INVALID)?;
    // The URL parser can recover a host from extra slashes. Require the configured authority explicitly.
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        || authority.is_empty()
        || rest
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_ascii_control())
    {
        return Err(INVALID);
    }
    let parsed = Url::parse(url).map_err(|_| INVALID)?;
    if parsed.host_str().is_none() {
        return Err(INVALID);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not include URL user information");
    }
    Ok(())
}

/// RFC 6749 sections 3.1 and 3.2 prohibit fragments on authorization and token endpoints.
pub(crate) fn oauth_endpoint(url: &str) -> Result<(), &'static str> {
    if url.contains('#') {
        return Err("must not contain a URL fragment");
    }
    http_endpoint(url)
}

fn required<'a>(value: &'a Option<String>, key: &str) -> Result<&'a str, Fail> {
    match value.as_deref() {
        Some(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(config_refusal(format!("settings.{key}: required"))),
    }
}

/// Judge a configured endpoint before a credential is read. Diagnostics may name a parsed host,
/// but never include user information or the rest of the URL.
fn validate_endpoint_setting(url: &str, key: &str) -> Result<(), Fail> {
    let refuse = |why: &str| config_refusal(format!("settings.{key}: {why}"));
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| refuse("must use http or https"))?;
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    let named = || {
        Url::parse(url)
            .ok()
            .and_then(|parsed| parsed.host_str().map(|host| format!(" (host {host})")))
            .unwrap_or_default()
    };
    if authority.contains('@') {
        return Err(refuse(&format!("must not carry userinfo{}", named())));
    }
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(refuse(&format!("must use http or https{}", named())));
    }
    oauth_endpoint(url).map_err(refuse)?;
    if plaintext_off_loopback(url) {
        return Err(refuse(&format!(
            "must use https{}: plaintext http is allowed only toward loopback",
            named()
        )));
    }
    Ok(())
}

/// Whether `url` is plaintext `http` toward a host that is not a spelled-out loopback literal or localhost, which
/// the host's plaintext policy refuses. Every token endpoint this plugin dials is held to it.
pub(crate) fn plaintext_off_loopback(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let host = if let Some(ipv6) = authority.strip_prefix('[') {
        ipv6.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    !is_loopback(host)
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
    let url = value
        .as_deref()
        .filter(|url| !url.trim().is_empty())
        .ok_or_else(|| {
            config_refusal(format!(
                "settings.{key}: required: the binding has no `{key}` (the endpoint it dials)"
            ))
        })?;
    validate_endpoint_setting(url, key)?;
    Ok(url)
}

fn optional_nonblank(value: &Option<String>, key: &str) -> Result<Option<String>, Fail> {
    match value {
        Some(v) if v.trim().is_empty() => {
            Err(config_refusal(format!("settings.{key}: must not be blank")))
        }
        _ => Ok(value.clone()),
    }
}

/// The `resource` of a discovered connection: the protected resource's canonical URI, which the login dials for its
/// protected resource metadata (RFC 9728) and states as the resource indicator (RFC 8707). An http(s) URL with an
/// authority and no fragment, plaintext only toward loopback.
fn discovered_resource(resource: &str) -> Result<String, Fail> {
    validate_endpoint_setting(resource, "resource")?;
    Ok(resource.to_owned())
}

/// A Client ID Metadata Document URL: `https` with a path other than `/`, no fragment and no user information.
fn client_metadata_url(url: &str) -> Result<(), Fail> {
    let refuse = || {
        config_refusal(
            "settings.client_id_metadata_document: must be an https URL with a path, no fragment and no \
             user information",
        )
    };
    let parsed = Url::parse(url).map_err(|_| refuse())?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || parsed.path().is_empty()
        || parsed.path() == "/"
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(refuse());
    }
    Ok(())
}

/// The validated binding: the style, its credential handle and its settings.
pub(crate) enum Binding {
    /// `jwt-bearer`.
    Jwt(Jwt),
    /// `oauth-client-credentials`.
    Client(Client),
    /// `token-exchange`.
    Exchange(Exchange),
    /// `caller-connection`.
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
    /// How the client authenticates at `token_url` (`token_endpoint_auth_method`; default `client_secret_post`).
    pub auth: ClientAuth,
    pub max_response: u64,
}

/// `token-exchange` settings.
pub(crate) struct Exchange {
    pub credential: SecretHandle,
    pub token_url: String,
    pub resource: String,
    pub subject_token_type: Option<String>,
    pub max_response: u64,
}

/// `caller-connection` settings: one upstream authorization server a caller consents to.
///
/// Two forms. **Configured**: the operator names the authorization server (`issuer`, `authorization_endpoint`,
/// `token_endpoint`) and its `client_id`. **Discovered** (the protected-resource authorization profile: RFC 9728,
/// RFC 8414, RFC 7591, RFC 8707): the operator names neither endpoint, and each login finds the authorization
/// server of `resource` itself, from the member's challenge or the RFC 9728 metadata, registering with it when no
/// `client_id` is configured ([`crate::discover`]). In the discovered form `authorization_endpoint` and
/// `token_endpoint` are empty and never read: the login's sealed STATE and the caller's grant carry what was
/// found. `issuer` there is the operator's optional pin (empty when none is configured): discovery refuses a login
/// that finds another authorization server, and a configured client is presented only to it.
pub(crate) struct Connection {
    /// The configured authorization server's issuer; in the discovered form, the optional pin (empty: none).
    pub issuer: String,
    pub resource: String,
    /// The pre-registered client; empty in the discovered form when none is configured (the login registers).
    pub client_id: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub scopes: Vec<String>,
    pub max_response: u64,
    /// The discovered form: the authorization server is found per login.
    pub discovered: bool,
    /// A pre-registered confidential client's secret (the instance's `credential`), with how the token endpoint
    /// takes it. None: a public client.
    pub client_secret: Option<(SecretHandle, ClientAuth)>,
    /// The HTTPS URL of this client's metadata document (a Client ID Metadata Document), used as its `client_id`
    /// with an authorization server that states `client_id_metadata_document_supported`.
    pub client_id_metadata_document: Option<String>,
    /// The public clients this instance registered (RFC 7591), by authorization server: a login re-uses one
    /// instead of registering again. Bounded; a confidential registration's secret is never kept here.
    pub registered: std::sync::Mutex<crate::discover::Registrations>,
}

impl Connection {
    /// A discovered issuer must match the current pin when the operator configured one.
    pub(crate) fn allows_issuer(&self, issuer: &str) -> bool {
        self.issuer.is_empty() || self.issuer == issuer
    }
}

/// How a confidential client authenticates at the token endpoint (RFC 6749 section 2.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientAuth {
    /// HTTP Basic with the form-encoded client id and secret.
    Basic,
    /// `client_id` and `client_secret` in the form body.
    Post,
}

impl ClientAuth {
    /// The RFC 7591 `token_endpoint_auth_method` word.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            ClientAuth::Basic => "client_secret_basic",
            ClientAuth::Post => "client_secret_post",
        }
    }

    pub(crate) fn from_word(word: &str) -> Option<ClientAuth> {
        match word {
            "client_secret_basic" => Some(ClientAuth::Basic),
            "client_secret_post" => Some(ClientAuth::Post),
            _ => None,
        }
    }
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
        if let Some(c) = bag.credential {
            if !(1..=65_535).contains(&c.secret) {
                return Err(config_refusal(
                    "credential: secret handle must be between 1 and 65535",
                ));
            }
        }
        let credential = || match bag.credential {
            Some(c) => Ok(SecretHandle(c.secret)),
            None => Err(config_refusal(format!(
                "credential: required by the {} style",
                style.word()
            ))),
        };
        if style == Style::Connection
            && bag.credential.is_some()
            && settings
                .client_id
                .as_deref()
                .is_none_or(|id| id.trim().is_empty())
        {
            return Err(config_refusal(
                "credential: the caller-connection style takes a client secret only beside the pre-registered \
                 client_id it belongs to",
            ));
        }
        Ok(match style {
            Style::JwtBearer => {
                let token_uri = optional_nonblank(&settings.token_uri, "token_uri")?;
                if let Some(url) = &token_uri {
                    validate_endpoint_setting(url, "token_uri")?;
                }
                Binding::Jwt(Jwt {
                    credential: credential()?,
                    token_uri,
                    scope: optional_nonblank(&settings.scope, "scope")?,
                    subject: optional_nonblank(&settings.subject, "subject")?,
                    max_response,
                })
            }
            Style::ClientCredentials => Binding::Client(Client {
                credential: credential()?,
                token_url: url_of(&settings.token_url, "token_url")?.to_owned(),
                scope: optional_nonblank(&settings.scope, "scope")?,
                // RFC 6749 section 2.3.1. The form body stays the default, as earlier releases sent it; an
                // authorization server that holds the client to HTTP Basic is configured explicitly.
                auth: match settings.token_endpoint_auth_method.as_deref() {
                    None => ClientAuth::Post,
                    Some(word) => ClientAuth::from_word(word).ok_or_else(|| {
                        config_refusal(
                            "settings.token_endpoint_auth_method: one of client_secret_basic, \
                             client_secret_post",
                        )
                    })?,
                },
                max_response,
            }),
            Style::TokenExchange => Binding::Exchange(Exchange {
                credential: credential()?,
                token_url: url_of(&settings.token_url, "token_url")?.to_owned(),
                resource: required(&settings.resource, "resource")?.to_owned(),
                subject_token_type: optional_nonblank(
                    &settings.subject_token_type,
                    "subject_token_type",
                )?,
                max_response,
            }),
            Style::Connection => {
                let resource = required(&settings.resource, "resource")?.to_owned();
                // Required of the operator, never read here: each login carries the redirect URI core serves
                // (L_REDIRECT_URI).
                required(&settings.redirect_uri, "redirect_uri")?;
                let scopes = match settings.scopes.clone() {
                    Some(scopes) if scopes.iter().any(|scope| scope.trim().is_empty()) => {
                        return Err(config_refusal("settings.scopes: entries must not be blank"));
                    }
                    scopes => scopes.unwrap_or_default(),
                };
                let client_secret = match bag.credential {
                    None => {
                        if settings.token_endpoint_auth_method.is_some() {
                            return Err(config_refusal(
                                "settings.token_endpoint_auth_method: a public client (no credential) \
                                 authenticates with its client_id alone",
                            ));
                        }
                        None
                    }
                    Some(c) => {
                        let method = match settings.token_endpoint_auth_method.as_deref() {
                            None => ClientAuth::Basic,
                            Some(word) => ClientAuth::from_word(word).ok_or_else(|| {
                                config_refusal(
                                    "settings.token_endpoint_auth_method: one of client_secret_basic, \
                                     client_secret_post",
                                )
                            })?,
                        };
                        Some((SecretHandle(c.secret), method))
                    }
                };
                let client_id_metadata_document = match optional_nonblank(
                    &settings.client_id_metadata_document,
                    "client_id_metadata_document",
                )? {
                    Some(url) => {
                        client_metadata_url(&url)?;
                        Some(url)
                    }
                    None => None,
                };
                let endpoints = [
                    settings.authorization_endpoint.is_some(),
                    settings.token_endpoint.is_some(),
                ];
                if endpoints.iter().all(|stated| !stated) {
                    // The discovered form: no endpoint is configured; each login finds the authorization server.
                    // `issuer` is then a pin: a login that finds another server is a security check. A
                    // pre-registered client belongs to one server, so it is presented only to the pinned one.
                    let pin = optional_nonblank(&settings.issuer, "issuer")?;
                    if let Some(pin) = &pin {
                        validate_endpoint_setting(pin, "issuer")?;
                    }
                    let client_id = optional_nonblank(&settings.client_id, "client_id")?;
                    if client_id.is_some() && pin.is_none() {
                        return Err(config_refusal(
                            "settings.issuer: required beside a pre-registered client_id when the authorization \
                             server is discovered: the client and its secret are presented only to that issuer",
                        ));
                    }
                    return Ok(Binding::Connection(Connection {
                        issuer: pin.unwrap_or_default(),
                        resource: discovered_resource(&resource)?,
                        client_id: client_id.unwrap_or_default(),
                        authorization_endpoint: String::new(),
                        token_endpoint: String::new(),
                        scopes,
                        max_response,
                        discovered: true,
                        client_secret,
                        client_id_metadata_document,
                        registered: std::sync::Mutex::default(),
                    }));
                }
                if endpoints.iter().any(|stated| !stated) {
                    return Err(config_refusal(
                        "settings.authorization_endpoint: authorization_endpoint and token_endpoint are configured \
                         together with issuer, or neither is and each login discovers the authorization server",
                    ));
                }
                if client_secret.is_some() {
                    return Err(config_refusal(
                        "credential: a caller-connection that configures its authorization server is a public \
                         client; a client secret is read only when the server is discovered",
                    ));
                }
                if client_id_metadata_document.is_some() {
                    return Err(config_refusal(
                        "settings.client_id_metadata_document: read only when the authorization server is \
                         discovered",
                    ));
                }
                let issuer = required(&settings.issuer, "issuer")?.to_owned();
                let client_id = required(&settings.client_id, "client_id")?.to_owned();
                let authorization_endpoint =
                    url_of(&settings.authorization_endpoint, "authorization_endpoint")?;
                if let Some((_, query)) = authorization_endpoint.split_once('?') {
                    let mut scope_seen = settings
                        .scopes
                        .as_ref()
                        .is_some_and(|scopes| !scopes.is_empty());
                    let mut response_mode_seen = false;
                    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
                        match name.as_ref() {
                            "scope" if !scope_seen => scope_seen = true,
                            "response_mode" if value != "query" => {
                                return Err(config_refusal(
                                    "settings.authorization_endpoint: response_mode must be query",
                                ));
                            }
                            "response_mode" if !response_mode_seen => response_mode_seen = true,
                            "response_type"
                            | "client_id"
                            | "redirect_uri"
                            | "state"
                            | "code_challenge"
                            | "code_challenge_method"
                            | "resource"
                            | "scope"
                            | "response_mode" => {
                                return Err(config_refusal(
                                    "settings.authorization_endpoint: \
                                     query repeats a login parameter",
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                Binding::Connection(Connection {
                    issuer,
                    resource,
                    client_id,
                    authorization_endpoint: authorization_endpoint.to_owned(),
                    token_endpoint: url_of(&settings.token_endpoint, "token_endpoint")?.to_owned(),
                    scopes,
                    max_response,
                    discovered: false,
                    client_secret,
                    client_id_metadata_document,
                    registered: std::sync::Mutex::default(),
                })
            }
        })
    }

    /// The connection settings, when this is a `caller-connection` instance.
    pub(crate) fn connection(&self) -> Option<&Connection> {
        match self {
            Binding::Connection(c) => Some(c),
            _ => None,
        }
    }

    /// Every URL the config names for a dial (TRANSPORT-SECURITY-POLICY section 5): the URLs `check` states as FETCH
    /// endpoints. For every style but a discovered caller-connection that is its token endpoint (a jwt-bearer
    /// binding that names none dials its service account's own `token_uri`; the Google default is stated for it).
    /// A discovered caller-connection names no token endpoint: its `resource`, where the protected resource
    /// metadata is read, is stated instead, and [`Instance::endpoints`] gives it the open-web class, not the
    /// provider class.
    pub(crate) fn endpoints(&self) -> Vec<&str> {
        match self {
            Binding::Jwt(j) => vec![j.token_uri.as_deref().unwrap_or(GOOGLE_TOKEN_URI)],
            Binding::Client(c) => vec![c.token_url.as_str()],
            Binding::Exchange(e) => vec![e.token_url.as_str()],
            // A discovered connection dials the resource's origin for its metadata; every other URL it dials is
            // found per login and judged by its own egress class.
            Binding::Connection(c) if c.discovered => vec![c.resource.as_str()],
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
