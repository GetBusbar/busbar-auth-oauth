// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One token-endpoint call and what it answered (RFC 6749 section 5): the POST, the status, the JSON token or the
//! error. Nothing here is held between calls: a mint is one request, and a failed one is reported with the
//! endpoint's own Retry-After as a fact (core keeps the window, IF section 12.2).
//!
//! HTTP diagnostics use the status and a sanitized OAuth `error` code (RFC 6749 section 5.2).
//! Provider response bodies and secret values stay out of Fail text, logs, and error context.

use busbar_plugin_sdk::fail::{fact, failed, refused, Fail};
use busbar_plugin_sdk::need::need::NeedErr;
use busbar_plugin_sdk::secure::SecureVec;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use sonic_rs::{BorrowedError, BorrowedRaw, JsonType};

use crate::errors;
use crate::form::Form;
use crate::io::{credential_text, scrub_stack, Io, TokenCall, TokenReply};

/// The `expires_in` assumed when a token endpoint states none (RFC 6749 section 5.1 makes it RECOMMENDED, not
/// required). It is the issuer-silence default, not a refresh margin: core owns every margin.
pub(crate) const SILENT_EXPIRES_IN_S: u64 = 3_600;

/// A token endpoint's successful answer.
pub(crate) struct Token {
    /// The access token. Never empty and always a valid header value.
    pub access: SecureVec,
    /// Seconds the issuer says the access token lives (0 = already expired).
    pub expires_in: u64,
    pub refresh: Option<SecureVec>,
    pub scope: Option<String>,
    /// A supplied scope was not a unique, syntactically valid OAuth scope string.
    pub invalid_scope_report: bool,
    /// RFC 8693's `issued_token_type`, when the reply states one.
    pub issued_token_type: Option<String>,
}

/// The caller's use of the token endpoint, which determines how its HTTP errors are reported.
pub(crate) enum GrantUse {
    Outbound,
    Complete,
}

/// A token call that did not end in a token.
pub(crate) enum Rejected {
    /// The authorization server answered HTTP 400 `invalid_grant` (RFC 6749 section 5.2).
    InvalidGrant,
    /// Any other outcome, as the Fail the call answers.
    Fail(Fail),
}

impl Rejected {
    /// The Fail for a style whose grant is not a stored one: `invalid_grant` is the issuer declining the
    /// credential it was given.
    pub(crate) fn into_fail(self) -> Fail {
        match self {
            Rejected::InvalidGrant => Fail::refused_because(
                refused::R_DENIED,
                "the token endpoint answered invalid_grant",
            )
            .with_error(errors::MINT_FAILED),
            Rejected::Fail(fail) => fail,
        }
    }
}

impl From<Fail> for Rejected {
    fn from(fail: Fail) -> Self {
        Rejected::Fail(fail)
    }
}

/// One POST to the token endpoint. The form is wiped before the reply is interpreted.
pub(crate) async fn exchange<I: Io>(
    io: &I,
    url: &str,
    form: Form,
    max_body: u64,
    grant_use: GrantUse,
) -> Result<Token, Rejected> {
    let call = TokenCall {
        url,
        body: form.bytes(),
        max_body,
    };
    let reply = io.post(&call).await;
    drop(form);
    let reply = reply.map_err(|e| Rejected::Fail(unreached(e)))?;
    if !(200..300).contains(&reply.status) {
        return Err(rejection_of(&reply, io.now_s(), grant_use));
    }
    parse(&reply.body).map_err(Rejected::Fail)
}

/// The Fail for a token endpoint that was not reached (or that the host refused to reach).
fn unreached(e: NeedErr) -> Fail {
    Fail::from(e).with_error(errors::MINT_FAILED)
}

/// HTTP 400 `invalid_grant` is resolved by the caller. Outbound also preserves explicit credential refusals.
/// The remaining non-2xx responses are upstream failures, with the endpoint's Retry-After when available.
fn rejection_of(reply: &TokenReply, now_s: u64, grant_use: GrantUse) -> Rejected {
    let code = oauth_error(&reply.body);
    if reply.status == 400 && code.as_deref() == Some("invalid_grant") {
        return Rejected::InvalidGrant;
    }
    let status = u64::from(reply.status);
    let named = match &code {
        Some(c) => format!("status {status}, error {c}"),
        None => format!("status {status}"),
    };
    if matches!(
        (grant_use, reply.status, code.as_deref()),
        (GrantUse::Outbound, 401 | 403, _) | (GrantUse::Outbound, 400, Some("invalid_client"))
    ) {
        return Rejected::Fail(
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
        .header("retry-after")
        .and_then(|v| retry_after_at(v, now_s))
    {
        fail = fail.with_fact(fact::FACT_RETRY_AFTER_S, secs);
    }
    Rejected::Fail(fail)
}

/// The `error` code of an RFC 6749 section 5.2 body, when it is a short plain word.
fn oauth_error(body: &[u8]) -> Option<String> {
    let mut decoded = SecureVec::zeroed(body.len());
    let fields = response_fields(body, &mut decoded).ok()?;
    let code = field_text(fields.error)?;
    let code = credential_text(&code);
    plain_word(code).then(|| code.to_owned())
}

/// Whether `code` is a short plain word (an RFC 6749 error code), safe to put in a Fail text.
pub(crate) fn plain_word(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// A successful reply's body as a [`Token`].
///
/// # Errors
/// FAILED `F_PROTOCOL`: not JSON, no `access_token`, an empty one (BUSBAR-oauth-0002), one containing bytes outside visible
/// ASCII (0001), a `token_type` that is not bearer.
pub(crate) fn parse(body: &[u8]) -> Result<Token, Fail> {
    let token = parse_body(body);
    // Every decode in the parse has returned (success or refusal): their dead frames held lanes of the
    // access token. One scrub, on every path, not one per field.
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
            return Err(Fail::failed_because(
                failed::F_PROTOCOL,
                "the token endpoint answered no access_token",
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
    let scope_present = fields.scope.is_some();
    let scope = field_text(fields.scope)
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
            .map_or(SILENT_EXPIRES_IN_S, |v| expires_in_s(v).unwrap_or(0)),
        refresh: field_text(fields.refresh).filter(|t| !t.is_empty()),
        scope,
        invalid_scope_report,
        issued_token_type: field_text(fields.issued).map(|text| credential_text(&text).to_owned()),
    })
}

/// An `expires_in` read tolerantly: RFC 6749 states a number of seconds, and real issuers also send a decimal or a
/// numeric string. A fraction truncates toward zero; a negative or non-finite value reads as already expired
/// (`None`, which the caller states as 0).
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

/// Original raw members selected by their first decoded key, including a null/wrong-shaped value.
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

/// Complete native depth/numeric/UTF validation precedes any response-field projection.
fn response_fields<'a>(
    body: &'a [u8],
    decoded: &'a mut [u8],
) -> Result<ResponseFields<'a>, BorrowedError> {
    let first = body
        .iter()
        .copied()
        .find(|&byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
    if first == Some(b'{') {
        sonic_rs::from_slice_borrowed_native(body, decoded)
    } else {
        sonic_rs::from_slice_borrowed_native::<BorrowedRaw<'_>>(body, decoded)?;
        Ok(ResponseFields::default())
    }
}

/// Unescaped strings copy directly from their validated JSON span. Escapes use a guarded arena.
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
    let text = sonic_rs::from_slice_borrowed::<&str>(raw, &mut decoded);
    let text = text.ok()?;
    Some(SecureVec::from(text.as_bytes()))
}

/// A `Retry-After` `delay-seconds` value (RFC 9110 section 10.2.3).
fn retry_after_s(value: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(value).ok()?.trim();
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return Some(text.parse().unwrap_or(u64::MAX));
    }
    None
}

/// A `Retry-After` header as seconds from `now_s`: seconds as stated, or the HTTP-date's distance from now.
pub(crate) fn retry_after_at(value: &[u8], now_s: u64) -> Option<u64> {
    if let Some(secs) = retry_after_s(value) {
        return Some(secs);
    }
    let text = std::str::from_utf8(value).ok()?.trim();
    http_date(text, now_s).map(|at| at.saturating_sub(now_s))
}

/// An HTTP-date as epoch seconds, clamped to zero before 1970. RFC 9110 section 5.6.7: a recipient accepts all
/// three formats, the IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) and the obsolete RFC 850
/// (`Sunday, 06-Nov-94 08:49:37 GMT`) and asctime (`Sun Nov  6 08:49:37 1994`) forms.
fn http_date(text: &str, now_s: u64) -> Option<u64> {
    if text.len() == 29 {
        return imf_fixdate(text);
    }
    if text.len() == 24 {
        return asctime_date(text);
    }
    rfc850_date(text, now_s)
}

fn imf_fixdate(text: &str) -> Option<u64> {
    let mut parts = text.split(' ');
    if !matches!(
        parts.next()?,
        "Mon," | "Tue," | "Wed," | "Thu," | "Fri," | "Sat," | "Sun,"
    ) {
        return None;
    }
    let day = fixed_digits(parts.next()?, 2)?;
    let month = month_of(parts.next()?)?;
    let year = fixed_digits(parts.next()?, 4)?;
    let clock = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    epoch_seconds(year, month, day, clock)
}

/// `Sunday, 06-Nov-94 08:49:37 GMT`: a two-digit year more than 50 years ahead of now is the last century's.
fn rfc850_date(text: &str, now_s: u64) -> Option<u64> {
    let mut parts = text.split(' ');
    if !matches!(
        parts.next()?,
        "Monday," | "Tuesday," | "Wednesday," | "Thursday," | "Friday," | "Saturday," | "Sunday,"
    ) {
        return None;
    }
    let mut date = parts.next()?.split('-');
    let day = fixed_digits(date.next()?, 2)?;
    let month = month_of(date.next()?)?;
    let yy = fixed_digits(date.next()?, 2)?;
    if date.next().is_some() {
        return None;
    }
    let clock = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    let this_year = year_of(now_s);
    let mut year = this_year - this_year % 100 + yy;
    if year > this_year + 50 {
        year -= 100;
    }
    epoch_seconds(year, month, day, clock)
}

/// `Sun Nov  6 08:49:37 1994`: the day of the month is space-padded to two characters.
fn asctime_date(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if !text.is_ascii()
        || bytes[3] != b' '
        || bytes[7] != b' '
        || bytes[10] != b' '
        || bytes[19] != b' '
    {
        return None;
    }
    if !matches!(
        &text[..3],
        "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
    ) {
        return None;
    }
    let month = month_of(&text[4..7])?;
    let day = match &bytes[8..10] {
        [b' ', d] if d.is_ascii_digit() => u64::from(d - b'0'),
        [a, b] if a.is_ascii_digit() && b.is_ascii_digit() => {
            u64::from(a - b'0') * 10 + u64::from(b - b'0')
        }
        _ => return None,
    };
    let year = fixed_digits(&text[20..], 4)?;
    epoch_seconds(year, month, day, &text[11..19])
}

fn month_of(name: &str) -> Option<u64> {
    Some(match name {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

/// A checked calendar date and `HH:MM:SS` clock as epoch seconds, clamped to zero before 1970.
fn epoch_seconds(year: u64, month: u64, day: u64, clock: &str) -> Option<u64> {
    let mut clock = clock.split(':');
    let hour = fixed_digits(clock.next()?, 2)?;
    let minute = fixed_digits(clock.next()?, 2)?;
    let second = fixed_digits(clock.next()?, 2)?;
    let leap_year =
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days_in_month = match month {
        2 if leap_year => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if clock.next().is_some()
        || !(1..=days_in_month).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let Some(days) = days_from_civil(year, month, day) else {
        return Some(0);
    };
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// The proleptic Gregorian year of epoch second `secs`.
fn year_of(secs: u64) -> u64 {
    let days = secs / 86_400 + 719_468;
    let era = days / 146_097;
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let year = yoe + era * 400;
    if mp >= 10 {
        year + 1
    } else {
        year
    }
}

fn fixed_digits(text: &str, width: usize) -> Option<u64> {
    if text.len() == width && text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

/// Days from 1970-01-01 to the civil date (proleptic Gregorian), None before 1970.
fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe).checked_sub(719_468)
}
