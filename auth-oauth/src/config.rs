// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Instance configuration for outbound bindings (`{style, credential, settings}`) and access-token verifiers
//! (`{verify: ...}`). Secret handles are retained and resolved via the SECRET Need per call, never cached.

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::need::SecretHandle;
use busbar_plugin_sdk::typed::auth::Style as Consumes;
use serde::{Deserialize, Serialize};
use url::Url;

pub(crate) const DEFAULT_MAX_RESPONSE: u64 = 262_144;
const MAX_RESPONSE_RANGE: core::ops::RangeInclusive<u64> = 1_024..=1_048_576;

pub(crate) const GOOGLE_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Style {
    JwtBearer,
    ClientCredentials,
    TokenExchange,
    Connection,
}

impl Style {
    pub(crate) const ALL: [Style; 4] = [
        Style::JwtBearer,
        Style::ClientCredentials,
        Style::TokenExchange,
        Style::Connection,
    ];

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

    pub(crate) const fn flags(self) -> Option<Consumes> {
        match self {
            Style::TokenExchange => Some(Consumes::SCOPE),
            // CHALLENGE lets core probe the upstream for a Bearer challenge and forward it to BEGIN.
            Style::Connection => Some(Consumes::CALLER.and(Consumes::CHALLENGE)),
            Style::JwtBearer | Style::ClientCredentials => None,
        }
    }

    // Accepts the style's own keys plus the 1.5.5 shared keys (`migrate` drops unread shared keys).
    pub(crate) const fn settings_schema(self) -> &'static str {
        match self {
            Style::JwtBearer => concat!(
                r#"{"type":["object","null"],"additionalProperties":false,"properties":{"#,
                r#""token_uri":{"type":["string","null"]},"scope":{"type":["string","null"]},"#,
                r#""subject":{"type":["string","null"]},"token_url":{"type":["string","null"]},"#,
                r#""max_response_bytes":{"type":["integer","null"],"minimum":1024,"maximum":1048576}}}"#
            ),
            Style::ClientCredentials => concat!(
                r#"{"type":"object","required":["token_url"],"additionalProperties":false,"properties":{"#,
                r#""token_url":{"type":"string","minLength":1},"scope":{"type":["string","null"]},"#,
                r#""token_uri":{"type":["string","null"]},"subject":{"type":["string","null"]},"#,
                r#""token_endpoint_auth_method":{"enum":["client_secret_basic","client_secret_post",null]},"#,
                r#""max_response_bytes":{"type":["integer","null"],"minimum":1024,"maximum":1048576}}}"#
            ),
            Style::TokenExchange => concat!(
                r#"{"type":"object","required":["token_url","resource"],"additionalProperties":false,"properties":{"#,
                r#""token_url":{"type":"string","minLength":1},"resource":{"type":"string","minLength":1},"#,
                r#""subject_token_type":{"type":["string","null"]},"token_uri":{"type":["string","null"]},"#,
                r#""scope":{"type":["string","null"]},"subject":{"type":["string","null"]},"#,
                r#""max_response_bytes":{"type":["integer","null"],"minimum":1024,"maximum":1048576}}}"#
            ),
            Style::Connection => concat!(
                r#"{"type":"object","required":["resource","redirect_uri"],"additionalProperties":false,"properties":{"#,
                r#""issuer":{"type":["string","null"]},"resource":{"type":"string","minLength":1},"#,
                r#""client_id":{"type":["string","null"]},"redirect_uri":{"type":"string","minLength":1},"#,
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

// Shared 1.5.5 keys accepted on any style and stripped by `migrate` if unused.
pub(crate) const LEGACY_SHARED_KEYS: &[&str] = &["token_url", "token_uri", "scope", "subject"];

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

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRef {
    #[serde(rename = "$secret")]
    pub secret: u32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bag {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub style: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<VerifySettings>,
    // One-shot migration marker written by core; stripped by `migrate::settle` and never re-serialized.
    #[serde(default, rename = "$migrated", skip_serializing)]
    pub migrated: Option<serde_json::Value>,
}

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

pub(crate) const DEFAULT_JWKS_TTL_SECS: u64 = 3_600;
pub(crate) const MAX_JWKS_TTL_SECS: u64 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccessCfg {
    pub issuer: String,
    pub jwks_url: String,
    pub jwks_ttl_secs: u64,
    pub max_response: u64,
}

impl AccessCfg {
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

pub(crate) enum Instance {
    Outbound(Binding),
    Verify(AccessCfg),
}

impl Instance {
    pub(crate) fn parse(bag: &[u8]) -> Result<Instance, Fail> {
        let bag: Bag = serde_json::from_slice(bag).map_err(|_| config_refusal(SHAPES))?;
        Instance::from_bag(&bag)
    }

    pub(crate) fn from_bag(bag: &Bag) -> Result<Instance, Fail> {
        if bag.verify.is_some() {
            Ok(Instance::Verify(AccessCfg::from_bag(bag)?))
        } else {
            Ok(Instance::Outbound(Binding::from_bag(bag)?))
        }
    }

    // Discovered connections and JWKS fetches use OPEN_WEB; configured token endpoints use PROVIDER.
    pub(crate) fn endpoints(&self) -> Vec<(&str, u32)> {
        use busbar_plugin_sdk::need::egress;
        match self {
            Instance::Outbound(binding) => {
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

pub(crate) const SHAPES: &str = "config: expected {style, credential, settings} or {verify}";

fn required_in<'a>(member: &str, value: &'a Option<String>, key: &str) -> Result<&'a str, Fail> {
    match value.as_deref() {
        Some(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(config_refusal(format!("{member}.{key}: required"))),
    }
}

pub(crate) fn config_refusal(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

fn words() -> String {
    Style::ALL
        .iter()
        .map(|s| s.word())
        .collect::<Vec<_>>()
        .join(", ")
}

// Validate scheme and authority without rewriting the configured URL.
fn http_endpoint(url: &str) -> Result<(), &'static str> {
    const INVALID: &str = "must be an http or https URL";
    let (scheme, rest) = url.split_once("://").ok_or(INVALID)?;
    // Reject extra leading slashes that `Url::parse` would silently recover a host from.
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

// RFC 6749 §3.1 and §3.2 prohibit fragments on authorization and token endpoints.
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

// Diagnostics may include the parsed host, never userinfo or full URLs.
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

fn discovered_resource(resource: &str) -> Result<String, Fail> {
    validate_endpoint_setting(resource, "resource")?;
    Ok(resource.to_owned())
}

fn client_metadata_url(url: &str) -> Result<(), Fail> {
    let refuse = || {
        config_refusal(
            "settings.client_id_metadata_document: must be an https URL with a path, no fragment and no \
             user information",
        )
    };
    // `Url::parse` drops whitespace and control characters and supplies a missing `//`, but the raw string is what we
    // send, so refuse those forms first.
    http_endpoint(url).map_err(|_| refuse())?;
    let parsed = Url::parse(url).map_err(|_| refuse())?;
    // Check dot-segments on the raw string because `Url::parse` normalizes them before we send it as `client_id`.
    let raw_path = url.split_once("://").map_or("", |(_, rest)| {
        rest.split(['?', '#'])
            .next()
            .unwrap_or("")
            .split_once(['/', '\\'])
            .map_or("", |(_, p)| p)
    });
    if raw_path.split(['/', '\\']).any(|segment| {
        matches!(
            segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    }) {
        return Err(refuse());
    }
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

pub(crate) enum Binding {
    Jwt(Jwt),
    Client(Client),
    Exchange(Exchange),
    Connection(Connection),
}

pub(crate) struct Jwt {
    pub credential: SecretHandle,
    pub token_uri: Option<String>,
    pub scope: Option<String>,
    pub subject: Option<String>,
    pub max_response: u64,
}

pub(crate) struct Client {
    pub credential: SecretHandle,
    pub token_url: String,
    pub scope: Option<String>,
    pub auth: ClientAuth,
    pub max_response: u64,
}

pub(crate) struct Exchange {
    pub credential: SecretHandle,
    pub token_url: String,
    pub resource: String,
    pub subject_token_type: Option<String>,
    pub max_response: u64,
}

// `caller-connection` settings: either configured endpoints, or `discovered` (endpoints empty; `issuer` acts as an optional pin).
pub(crate) struct Connection {
    pub issuer: String,
    pub resource: String,
    pub client_id: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub scopes: Vec<String>,
    pub max_response: u64,
    pub discovered: bool,
    pub client_secret: Option<(SecretHandle, ClientAuth)>,
    pub client_id_metadata_document: Option<String>,
    // Bounded cache of dynamically registered public clients (RFC 7591); confidential secrets are never stored here.
    pub registered: Box<std::sync::Mutex<crate::discover::Registrations>>,
}

impl Connection {
    pub(crate) fn allows_issuer(&self, issuer: &str) -> bool {
        self.issuer.is_empty() || self.issuer == issuer
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientAuth {
    Basic,
    Post,
}

impl ClientAuth {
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
                // Default to form-body auth (RFC 6749 §2.3.1) for backward compatibility.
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
                // Validated at config time even though runtime logins use core's `L_REDIRECT_URI`.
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
                    // Discovered mode: `issuer` acts as a security pin; pre-registered clients require a pin.
                    let pin = optional_nonblank(&settings.issuer, "issuer")?;
                    if let Some(pin) = &pin {
                        validate_endpoint_setting(pin, "issuer")?;
                        if Url::parse(pin).is_ok_and(|u| u.query().is_some()) {
                            return Err(config_refusal("settings.issuer: must have no query"));
                        }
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
                        registered: Box::default(),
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
                    let scope_allowed = settings
                        .scopes
                        .as_ref()
                        .is_none_or(|scopes| scopes.is_empty());
                    crate::form::authorization_query(query, scope_allowed).map_err(|why| {
                        config_refusal(format!("settings.authorization_endpoint: {why}"))
                    })?;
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
                    registered: Box::default(),
                })
            }
        })
    }

    pub(crate) fn connection(&self) -> Option<&Connection> {
        match self {
            Binding::Connection(c) => Some(c),
            _ => None,
        }
    }

    pub(crate) fn endpoints(&self) -> Vec<&str> {
        match self {
            Binding::Jwt(j) => vec![j.token_uri.as_deref().unwrap_or(GOOGLE_TOKEN_URI)],
            Binding::Client(c) => vec![c.token_url.as_str()],
            Binding::Exchange(e) => vec![e.token_url.as_str()],
            Binding::Connection(c) if c.discovered => vec![c.resource.as_str()],
            Binding::Connection(c) => vec![c.token_endpoint.as_str()],
        }
    }
}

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
