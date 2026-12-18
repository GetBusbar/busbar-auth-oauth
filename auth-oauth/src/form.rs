// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `application/x-www-form-urlencoded` bodies (RFC 6749 §3.2, appendix B) and URL query strings. Every byte
//! outside the RFC 3986 unreserved set is percent-encoded (a space as `%20`), so a value can never end a pair or
//! start another. The body is built in a zeroized buffer: it carries client secrets, assertions, subject and
//! refresh tokens and PKCE verifiers.

use busbar_plugin_sdk::secure::SecureVec;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

/// Everything but RFC 3986 `unreserved` (ALPHA / DIGIT / `-` / `.` / `_` / `~`) is encoded.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A form body or query string under construction, `name=value` pairs joined by `&`.
pub(crate) struct Form {
    out: SecureVec,
}

impl Form {
    pub(crate) fn new() -> Self {
        Form {
            out: SecureVec::new(),
        }
    }

    /// One pair. `value` may be secret; it is encoded straight into the zeroized buffer.
    pub(crate) fn pair(mut self, name: &str, value: &str) -> Self {
        if !self.out.is_empty() {
            self.out.push(b'&').expect("form allocation");
        }
        extend(&mut self.out, name);
        self.out.push(b'=').expect("form allocation");
        extend(&mut self.out, value);
        self
    }

    /// One pair when `value` is present.
    pub(crate) fn pair_opt(self, name: &str, value: Option<&str>) -> Self {
        match value {
            Some(v) => self.pair(name, v),
            None => self,
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.out
    }

    /// The pairs as text (a query string; every byte is ASCII by construction).
    pub(crate) fn into_query(self) -> String {
        String::from_utf8_lossy(&self.out).into_owned()
    }
}

/// Appends the encoded `text` to `out` without an intermediate `String` (a secret is never copied out).
fn extend(out: &mut SecureVec, text: &str) {
    for piece in utf8_percent_encode(text, COMPONENT) {
        out.extend_from_slice(piece.as_bytes());
    }
}

/// The encoded value of the first matching form field, even when the value is unreadable.
pub(crate) fn query_field<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    let query = query.strip_prefix('?').unwrap_or(query);
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (decode(key).as_deref() == Some(name.as_bytes())).then_some(value)
    })
}

/// Text of the first matching form field.
#[cfg(test)]
pub(crate) fn query_value(query: &str, name: &str) -> Option<String> {
    query_secret(query, name).map(|value| crate::io::credential_text(&value).to_owned())
}

/// A callback value that may carry an authorization code, guarded from its first decoded byte.
pub(crate) fn query_secret(query: &str, name: &str) -> Option<SecureVec> {
    decode(query_field(query, name)?)
}

/// The optional non-empty `iss` of an authorization response.
///
/// # Errors
/// The issuer occurs more than once, or its value is empty or invalid form-encoded UTF-8.
pub(crate) fn query_issuer(query: &str) -> Result<Option<SecureVec>, &'static str> {
    let query = query.strip_prefix('?').unwrap_or(query);
    let mut value = None;
    for pair in query.split('&') {
        let (key, encoded) = pair.split_once('=').unwrap_or((pair, ""));
        if decode(key).as_deref() != Some(b"iss".as_slice()) {
            continue;
        }
        if value.is_some() {
            return Err("the authorization response repeats its issuer");
        }
        // The lossy decoder leaves malformed percent escapes untouched. A stated issuer must decode strictly.
        if busbar_plugin_sdk::codec::percent_decode(encoded.as_bytes(), true).is_none() {
            return Err("the authorization response has an unreadable issuer");
        }
        value = Some(
            decode(encoded)
                .filter(|value| !value.is_empty())
                .ok_or("the authorization response has an empty or unreadable issuer")?,
        );
    }
    Ok(value)
}

pub(crate) fn decode(text: &str) -> Option<SecureVec> {
    let decoded = busbar_plugin_sdk::codec::percent_decode_lossy(text.as_bytes(), true);
    std::str::from_utf8(&decoded).ok()?;
    Some(decoded)
}

/// Check an authorization endpoint's own query, configured or discovered: no login parameter repeated,
/// `response_mode` only `query` (COMPLETE reads a query callback), and one non-blank fixed `scope` only when
/// `scope_allowed`.
pub(crate) fn authorization_query(query: &str, scope_allowed: bool) -> Result<(), &'static str> {
    let mut scope_seen = !scope_allowed;
    let mut response_mode_seen = false;
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match name.as_ref() {
            "scope" if !scope_seen => {
                if value.trim().is_empty() {
                    return Err("a fixed scope must not be blank");
                }
                scope_seen = true;
            }
            "response_mode" if value != "query" => return Err("response_mode must be query"),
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
                return Err("query repeats a login parameter");
            }
            _ => {}
        }
    }
    Ok(())
}

/// Append the generated OAuth query to an endpoint, refusing existing names that the login also sends.
pub(crate) fn with_query(base: &str, query: &str) -> Option<String> {
    let sep = if let Some((_, existing)) = base.split_once('?') {
        // Generated parameter names are unreserved ASCII. Only existing names need form decoding.
        let generated_names: Vec<_> = query
            .split('&')
            .filter_map(|pair| pair.split_once('=').map(|(name, _)| name.as_bytes()))
            .collect();
        for pair in existing.split('&') {
            let (name, _) = pair.split_once('=').unwrap_or((pair, ""));
            let name = decode(name);
            if name
                .as_deref()
                .is_some_and(|name| generated_names.contains(&name))
            {
                return None;
            }
        }
        '&'
    } else {
        '?'
    };
    let mut url = String::with_capacity(base.len() + 1 + query.len());
    url.push_str(base);
    url.push(sep);
    url.push_str(query);
    Some(url)
}

/// Appends `text` form-encoded (every byte outside the unreserved set percent-encoded) to `out`, a guarded buffer:
/// a secret is never copied out.
pub(crate) fn encode_into(out: &mut SecureVec, text: &str) {
    extend(out, text);
}
