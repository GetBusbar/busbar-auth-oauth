// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one sanctioned cold module: the words of an answer that is already a refusal or an error,
//! the one-time copies a binding takes when it opens, and the rare sweeps of held state (a cancel,
//! a reload, a status report). Every fn here is `#[cold]` and holds no loop; the request path calls
//! into it.

use std::borrow::Cow;
use std::fmt::Display;
use std::hash::BuildHasher;
use std::sync::Arc;

use busbar_contract::abi::sdk::cred::Cred;
use zeroize::Zeroizing;

// ---- rare sweeps of held state -------------------------------------------------------------

/// Keep the entries of `list` that `keep` answers true for.
#[cold]
#[inline(never)]
pub(crate) fn retain_vec<T>(list: &mut Vec<T>, keep: impl FnMut(&T) -> bool) {
    list.retain(keep);
}

/// Keep the entries of `map` that `keep` answers true for.
#[cold]
#[inline(never)]
pub(crate) fn retain_map<K, V, S: BuildHasher>(
    map: &mut std::collections::HashMap<K, V, S>,
    keep: impl FnMut(&K, &mut V) -> bool,
) {
    map.retain(keep);
}

/// The items of `items`, gathered: the list a reload or a status report reads once.
#[cold]
#[inline(never)]
pub(crate) fn gather<T>(items: impl Iterator<Item = T>) -> Vec<T> {
    items.collect()
}

/// Whether none of `cells` passes `owns`, or any that does passes `ok`: the readiness a status report
/// states.
#[cold]
#[inline(never)]
pub(crate) fn ready_of<T>(
    cells: impl Iterator<Item = T>,
    owns: impl Fn(&T) -> bool,
    ok: impl Fn(&T) -> bool,
) -> bool {
    let mut tried = cells.filter(owns).peekable();
    tried.peek().is_none() || tried.any(|c| ok(&c))
}

// ---- one-time copies a binding takes when it opens ----------------------------------------

/// An owned copy of `text`.
#[cold]
#[inline(never)]
pub(crate) fn owned_text(text: &str) -> String {
    text.to_string()
}

/// An owned copy of `text`, when there is one.
#[cold]
#[inline(never)]
pub(crate) fn owned_opt(text: Option<&str>) -> Option<String> {
    text.map(str::to_string)
}

/// A shared copy of `text`.
#[cold]
#[inline(never)]
pub(crate) fn shared_text(text: &str) -> Arc<str> {
    Arc::from(text)
}

/// A credential holding a copy of `bytes`, wiped on drop.
#[cold]
#[inline(never)]
pub(crate) fn captured(bytes: &[u8]) -> Cred {
    Cred::captured(Zeroizing::new(bytes.to_vec()))
}

/// A copy of `text` in a buffer wiped on drop.
#[cold]
#[inline(never)]
pub(crate) fn wiped_text(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_string())
}

// ---- diagnostics and refusals --------------------------------------------------------------

/// A displayable value as an owned text.
#[cold]
#[inline(never)]
pub(crate) fn text_of(value: &impl Display) -> String {
    value.to_string()
}

#[cold]
#[inline(never)]
pub(crate) fn mint_failed_diag(e: &str) -> String {
    format!("OAuth token mint failed; will retry error={e}")
}

#[cold]
#[inline(never)]
pub(crate) fn exchange_failed_diag(e: &str) -> String {
    format!("the RFC 8693 exchange failed; the call is refused error={e}")
}

// ---- the mint ------------------------------------------------------------------------------

/// A reply's type word as a refusal names it: quoted when it is a short token of plain characters,
/// else described (an endpoint's text is never echoed beyond that).
#[cold]
#[inline(never)]
fn shown(t: &str) -> Cow<'static, str> {
    let plain = !t.is_empty()
        && t.len() <= 64
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/:".contains(&b));
    if plain {
        Cow::Owned(format!("`{t}`"))
    } else {
        Cow::Borrowed("an unrecognised value")
    }
}

#[cold]
#[inline(never)]
pub(crate) fn not_bearer(t: &str) -> String {
    if t == "N_A" {
        text_of(
            &"token endpoint returned token_type N_A: the exchange issued no bearer token (RFC \
              8693 §2.2.1); it is not presented",
        )
    } else {
        format!(
            "token endpoint returned token_type {}, not a bearer token (RFC 6749 §7.1); it is \
             not presented",
            shown(t)
        )
    }
}

#[cold]
#[inline(never)]
pub(crate) fn not_access_token(t: &str) -> String {
    format!(
        "token endpoint returned issued_token_type {}, neither an access token nor a JWT (RFC \
         8693 §2.2.1); it is not presented",
        shown(t)
    )
}

#[cold]
#[inline(never)]
pub(crate) fn token_field_missing() -> String {
    text_of(
        &"token response JSON invalid: a field is missing or has the wrong type (the \
          decoder's text is withheld)",
    )
}

/// The endpoint's refusal, named with its status and error code only.
#[cold]
#[inline(never)]
pub(crate) fn token_endpoint_refused(status: u16, code: Option<&str>) -> String {
    match (http::StatusCode::from_u16(status), code) {
        (Ok(named), Some(code)) => format!("token endpoint returned {named}: {code}"),
        (Ok(named), None) => format!("token endpoint returned {named}"),
        (Err(_), Some(code)) => format!("token endpoint returned {status}: {code}"),
        (Err(_), None) => format!("token endpoint returned {status}"),
    }
}

#[cold]
#[inline(never)]
pub(crate) fn exchange_backing_off(why: &str, secs: u64) -> String {
    format!(
        "the RFC 8693 token exchange for this call's scope failed ({why}); it is not tried \
         again for {secs} s, and the call is refused rather than made unauthenticated"
    )
}

#[cold]
#[inline(never)]
pub(crate) fn exchange_endpoint_down(why: &str, secs: u64) -> String {
    format!(
        "the RFC 8693 token endpoint is down (an exchange for another scope failed: {why}); \
         no new scope is exchanged for {secs} s, and the call is refused rather than made \
         unauthenticated"
    )
}

#[cold]
#[inline(never)]
pub(crate) fn no_connection_granted() -> String {
    text_of(&"token endpoint request failed: no connection was granted for the token endpoint")
}

#[cold]
#[inline(never)]
pub(crate) fn no_plausible_clock(wall: u64, floor_date: &str) -> String {
    format!(
        "no plausible wall clock: the host's reads {wall} s, before \
         {floor_date} (or none was read); no token is minted until it does"
    )
}

#[cold]
#[inline(never)]
pub(crate) fn request_not_built(why: &impl Display) -> String {
    format!("the token request could not be built: {why}")
}

#[cold]
#[inline(never)]
pub(crate) fn request_failed(cause: &str) -> String {
    format!("token endpoint request failed: {cause}")
}

#[cold]
#[inline(never)]
pub(crate) fn response_deadline() -> String {
    text_of(
        &"token endpoint response was not read before the mint deadline; refusing \
          to parse a partial token response",
    )
}

#[cold]
#[inline(never)]
pub(crate) fn response_over_cap(cap: usize) -> String {
    format!(
        "token endpoint response exceeded the {cap}-byte cap; refusing \
         to parse a truncated token response"
    )
}

#[cold]
#[inline(never)]
pub(crate) fn response_no_head() -> String {
    text_of(
        &"token endpoint response ended without a response head; refusing to parse a partial \
          token response",
    )
}

#[cold]
#[inline(never)]
pub(crate) fn response_cut_off() -> String {
    text_of(
        &"token endpoint connection failed mid-response; refusing to parse a \
          partial token response",
    )
}

#[cold]
#[inline(never)]
pub(crate) fn token_already_expired() -> String {
    text_of(
        &"token endpoint returned an access token that has already expired \
          (expires_in 0); it is not presented",
    )
}

#[cold]
#[inline(never)]
pub(crate) fn token_untyped() -> String {
    text_of(
        &"token exchange response requires token_type and issued_token_type; an \
          untyped token is not presented",
    )
}

#[cold]
#[inline(never)]
pub(crate) fn status_not_http(status: u32) -> String {
    format!("token endpoint returned status {status}, which is no HTTP status code")
}

#[cold]
#[inline(never)]
pub(crate) fn response_not_buffered() -> String {
    text_of(
        &"token endpoint response could not be buffered; refusing to parse a partial \
          token response",
    )
}

// ---- the credential ------------------------------------------------------------------------

#[cold]
#[inline(never)]
pub(crate) fn client_credential_empty() -> String {
    text_of(&"oauth-client-credentials key has an empty client_id or client_secret")
}

#[cold]
#[inline(never)]
pub(crate) fn key_not_pkcs8(e: &impl Display) -> String {
    format!("service-account private_key is not a valid PKCS#8 RSA key: {e}")
}

#[cold]
#[inline(never)]
pub(crate) fn sa_field_missing() -> String {
    text_of(
        &"service-account JSON is invalid: a field is missing or has the wrong \
          type (the decoder's text is withheld)",
    )
}

#[cold]
#[inline(never)]
pub(crate) fn claims_unserializable(e: &impl Display) -> String {
    format!("serializing JWT claims failed: {e}")
}

#[cold]
#[inline(never)]
pub(crate) fn sa_not_inline() -> String {
    text_of(
        &"service-account JSON is invalid: the credential is not inline JSON (this plugin \
          opens no file: configure a key file as `api_key: {file: <path>}`, which the host \
          reads at config time and delivers as the service-account JSON)",
    )
}

#[cold]
#[inline(never)]
pub(crate) fn sa_key_not_pem() -> String {
    text_of(&"service-account private_key is empty or not PEM-armored")
}

#[cold]
#[inline(never)]
pub(crate) fn pem_base64_invalid(why: &str) -> String {
    format!(
        "service-account private_key base64 is invalid: {why}. (The offending byte and its \
         offset are withheld deliberately: they are key material, and this message is \
         returned to read-scope callers of config/validate.)"
    )
}
