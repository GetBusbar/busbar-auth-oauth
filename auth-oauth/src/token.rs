// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 6749 §5 token-endpoint calls. Diagnostics carry status and sanitized OAuth error codes only;
//! provider response bodies and secret values never enter Fail text or logs.

use busbar_plugin_sdk::fail::{fact, failed, refused, Fail};
use busbar_plugin_sdk::json::{BorrowedError, BorrowedRaw, JsonType};
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::NeedErr;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

use crate::errors;
use crate::form::Form;
use crate::io::{credential_text, scrub_stack, Io, TokenCall, TokenReply};

// Default `expires_in` when omitted by the issuer (RFC 6749 §5.1).
pub(crate) const SILENT_EXPIRES_IN_S: u64 = 3_600;

pub(crate) struct Token {
    pub access: SecureVec,
    pub expires_in: u64,
    pub refresh: Option<SecureVec>,
    pub scope: Option<String>,
    pub invalid_scope_report: bool,
    // Non-string `issued_token_type` (RFC 8693) maps to `Some("")` so token exchange rejects it.
    pub issued_token_type: Option<String>,
}

pub(crate) enum GrantUse {
    Outbound,
    Complete,
}

pub(crate) enum Rejected {
    InvalidGrant,
    // `invalid_client` (RFC 6749 §5.2) or HTTP 401; signals callers to evict cached client registrations.
    Client(Fail),
    Fail(Fail),
}

impl Rejected {
    pub(crate) fn into_fail(self) -> Fail {
        match self {
            Rejected::InvalidGrant => Fail::refused_because(
                refused::R_DENIED,
                "the token endpoint answered invalid_grant",
            )
            .with_error(errors::MINT_FAILED),
            Rejected::Client(fail) | Rejected::Fail(fail) => fail,
        }
    }
}

impl From<Fail> for Rejected {
    fn from(fail: Fail) -> Self {
        Rejected::Fail(fail)
    }
}

pub(crate) async fn exchange<I: Io>(
    io: &I,
    url: &str,
    form: Form,
    max_body: u64,
    grant_use: GrantUse,
) -> Result<Token, Rejected> {
    exchange_as(io, url, form, None, egress::PROVIDER, max_body, grant_use).await
}

pub(crate) async fn exchange_as<I: Io>(
    io: &I,
    url: &str,
    form: Form,
    basic: Option<SecureVec>,
    egress: u32,
    max_body: u64,
    grant_use: GrantUse,
) -> Result<Token, Rejected> {
    let mut headers: Vec<(&str, &[u8])> = crate::io::FORM_HEADERS.to_vec();
    if let Some(value) = basic.as_deref() {
        headers.push(("authorization", value));
    }
    let mut call = TokenCall::token(url, form.bytes(), max_body, &headers);
    call.egress = egress;
    let reply = io.post(&call).await;
    // Wipe request credentials before parsing the response.
    drop(headers);
    drop(basic);
    drop(form);
    let reply = reply.map_err(|e| Rejected::Fail(unreached(e)))?;
    if !(200..300).contains(&reply.status) {
        return Err(rejection_of(&reply, io.now_s(), grant_use));
    }
    parse(&reply.body).map_err(Rejected::Fail)
}

fn unreached(e: NeedErr) -> Fail {
    Fail::from(e).with_error(errors::MINT_FAILED)
}

fn rejection_of(reply: &TokenReply, now_s: u64, grant_use: GrantUse) -> Rejected {
    let code = oauth_error(&reply.body);
    if reply.status == 400 && code.as_deref() == Some("invalid_grant") {
        return Rejected::InvalidGrant;
    }
    let as_rejected = if reply.status == 401 || code.as_deref() == Some("invalid_client") {
        Rejected::Client
    } else {
        Rejected::Fail
    };
    let status = u64::from(reply.status);
    let named = match &code {
        Some(c) => format!("status {status}, error {c}"),
        None => format!("status {status}"),
    };
    if matches!(
        (grant_use, reply.status, code.as_deref()),
        (GrantUse::Outbound, 401 | 403, _) | (GrantUse::Outbound, 400, Some("invalid_client"))
    ) {
        return as_rejected(
            Fail::refused_because(
                refused::R_DENIED,
                format!("the token endpoint refused the request ({named})"),
            )
            .with_error(errors::MINT_FAILED),
        );
    }
    let mut fail = Fail::failed_because(
        failed::F_UPSTREAM,
        format!("the token endpoint returned an error ({named})"),
    )
    .with_fact(fact::FACT_BACKEND_STATUS, status)
    .with_error(errors::MINT_FAILED);
    if let Some(secs) = reply
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| busbar_plugin_sdk::date::retry_after(v, now_s))
    {
        fail = fail.with_fact(fact::FACT_RETRY_AFTER_S, secs);
    }
    as_rejected(fail)
}

fn oauth_error(body: &[u8]) -> Option<String> {
    let mut decoded = SecureVec::zeroed(body.len());
    let fields = response_fields(body, &mut decoded).ok()?;
    let code = field_text(fields.error)?;
    let code = credential_text(&code);
    plain_word(code).then(|| code.to_owned())
}

// Allow only short ASCII error tokens into diagnostic messages.
pub(crate) fn plain_word(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn parse(body: &[u8]) -> Result<Token, Fail> {
    let token = parse_body(body);
    scrub_stack();
    token
}

fn parse_body(body: &[u8]) -> Result<Token, Fail> {
    let mut decoded = SecureVec::zeroed(body.len());
    let fields = response_fields(body, &mut decoded);
    let fields = fields.map_err(|_| {
        Fail::failed_because(
            failed::F_PROTOCOL,
            "the token endpoint answered a body that is not JSON",
        )
        .with_error(errors::MINT_FAILED)
    })?;
    let access = match field_text(fields.access) {
        Some(a) if !a.is_empty() => a,
        _ => {
            // A non-RFC server may state an error with a 2xx status: name its plain code.
            let named = field_text(fields.error)
                .filter(|code| plain_word(credential_text(code)))
                .map(|code| credential_text(&code).to_owned());
            return Err(Fail::failed_because(
                failed::F_PROTOCOL,
                match named {
                    Some(code) => format!("the token endpoint answered no access_token ({code})"),
                    None => "the token endpoint answered no access_token".to_owned(),
                },
            )
            .with_error(errors::EMPTY_ACCESS_TOKEN));
        }
    };
    if !access.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(Fail::failed_because(
            failed::F_PROTOCOL,
            "the access token contains bytes outside the visible ASCII range required for a bearer value",
        )
        .with_error(errors::TOKEN_NOT_A_HEADER_VALUE));
    }
    // A stated token_type (RFC 6749 section 5.1, a string) must be bearer; a null one reads as absent.
    if let Some(raw) = fields.kind.filter(|raw| raw.kind() != JsonType::Null) {
        let bearer = field_text(Some(raw))
            .is_some_and(|kind| credential_text(&kind).eq_ignore_ascii_case("bearer"));
        if !bearer {
            return Err(Fail::failed_because(
                failed::F_PROTOCOL,
                "the token endpoint answered a token_type that is not bearer",
            )
            .with_error(errors::MINT_FAILED));
        }
    }
    let scope_raw = fields.scope.filter(|raw| raw.kind() != JsonType::Null);
    let scope_present = scope_raw.is_some();
    let scope = field_text(scope_raw)
        .filter(|text| !text.is_empty())
        .map(|text| credential_text(&text).to_owned());
    let invalid_scope_report = fields.scope_repeated
        || (scope_present
            && scope.as_deref().is_none_or(|issued| {
                !issued.split(' ').all(|name| {
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
                })
            }));
    Ok(Token {
        access,
        expires_in: fields
            .expires
            .filter(|raw| raw.kind() != JsonType::Null)
            .map_or(SILENT_EXPIRES_IN_S, |v| expires_in_s(v).unwrap_or(0)),
        refresh: field_text(fields.refresh).filter(|t| !t.is_empty()),
        scope,
        invalid_scope_report,
        issued_token_type: fields.issued.map(|raw| {
            field_text(Some(raw))
                .map(|text| credential_text(&text).to_owned())
                .unwrap_or_default()
        }),
    })
}

// Tolerate decimal and numeric-string `expires_in`; truncate fractions toward zero, treat negative/non-finite as expired.
fn expires_in_s(value: BorrowedRaw<'_>) -> Option<u64> {
    let decoded;
    let text = match value.kind() {
        JsonType::Number => value.as_json(),
        JsonType::String => {
            decoded = field_text(Some(value))?;
            credential_text(&decoded).trim()
        }
        _ => return None,
    };
    if let Ok(n) = text.parse::<u64>() {
        return Some(n);
    }
    decimal_secs(text)
}

fn decimal_secs(text: &str) -> Option<u64> {
    // Retain the accepted syntax and finite range of the floating-point parser.
    if text.starts_with('-') || !text.parse::<f64>().ok()?.is_finite() {
        return None;
    }
    let text = text.strip_prefix('+').unwrap_or(text);
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let exponent = exponent.parse::<isize>().unwrap_or_else(|_| {
        if exponent.starts_with('-') {
            isize::MIN
        } else {
            isize::MAX
        }
    });
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let whole_digits = whole.len().saturating_add_signed(exponent);
    // Twenty trailing zeroes saturate any nonzero u64 without an unbounded loop.
    let padding = whole_digits
        .saturating_sub(whole.len() + fraction.len())
        .min(20);
    let digits = whole
        .bytes()
        .chain(fraction.bytes())
        .chain(std::iter::repeat_n(b'0', padding));
    Some(digits.take(whole_digits).fold(0_u64, |seconds, digit| {
        seconds
            .saturating_mul(10)
            .saturating_add(u64::from(digit - b'0'))
    }))
}

// Keep first occurrence per key (including null/wrong-typed) to preserve first-key precedence.
#[derive(Default)]
struct ResponseFields<'a> {
    access: Option<BorrowedRaw<'a>>,
    refresh: Option<BorrowedRaw<'a>>,
    kind: Option<BorrowedRaw<'a>>,
    expires: Option<BorrowedRaw<'a>>,
    scope: Option<BorrowedRaw<'a>>,
    scope_repeated: bool,
    issued: Option<BorrowedRaw<'a>>,
    error: Option<BorrowedRaw<'a>>,
}

impl<'de> Deserialize<'de> for ResponseFields<'de> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = ResponseFields<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an OAuth response object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut fields = ResponseFields::default();
                while let Some(name) = map.next_key::<&'de str>()? {
                    let raw = map.next_value::<BorrowedRaw<'de>>()?;
                    let slot = match name {
                        "access_token" => Some(&mut fields.access),
                        "refresh_token" => Some(&mut fields.refresh),
                        "token_type" => Some(&mut fields.kind),
                        "expires_in" => Some(&mut fields.expires),
                        "scope" => {
                            fields.scope_repeated |= fields.scope.is_some();
                            Some(&mut fields.scope)
                        }
                        "issued_token_type" => Some(&mut fields.issued),
                        "error" => Some(&mut fields.error),
                        _ => None,
                    };
                    if let Some(slot) = slot {
                        if slot.is_none() {
                            *slot = Some(raw);
                        }
                    }
                }
                Ok(fields)
            }
        }
        decoder.deserialize_map(Fields)
    }
}

// Validate full native depth/numeric/UTF-8 structure before projecting fields.
fn response_fields<'a>(
    body: &'a [u8],
    decoded: &'a mut [u8],
) -> Result<ResponseFields<'a>, BorrowedError> {
    let first = body
        .iter()
        .copied()
        .find(|&byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
    if first == Some(b'{') {
        busbar_plugin_sdk::json::from_slice_borrowed_native(body, decoded)
    } else {
        busbar_plugin_sdk::json::from_slice_borrowed_native::<BorrowedRaw<'_>>(body, decoded)?;
        Ok(ResponseFields::default())
    }
}

// Copy unescaped spans directly; decode JSON escapes inside a guarded arena.
fn field_text(field: Option<BorrowedRaw<'_>>) -> Option<SecureVec> {
    let field = field?;
    if field.kind() != JsonType::String {
        return None;
    }
    let raw = field.as_json().as_bytes();
    let content = raw.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    if !content.contains(&b'\\') {
        return Some(SecureVec::from(content));
    }
    let mut decoded = SecureVec::zeroed(raw.len());
    let text = busbar_plugin_sdk::json::from_slice_borrowed::<&str>(raw, &mut decoded);
    let text = text.ok()?;
    Some(SecureVec::from(text.as_bytes()))
}
