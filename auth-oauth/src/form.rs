// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `application/x-www-form-urlencoded` bodies (RFC 6749 §3.2, appendix B) and URL query strings. Every byte
//! outside the RFC 3986 unreserved set is percent-encoded (a space as `%20`), so a value can never end a pair or
//! start another. The body is built in a zeroized buffer: it carries client secrets, assertions, subject and
//! refresh tokens and PKCE verifiers.

use busbar_plugin_abi::secure::SecureVec;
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
    pub(crate) fn as_query(&self) -> &str {
        crate::io::credential_text(&self.out)
    }
}

/// Appends the encoded `text` to `out` without an intermediate `String` (a secret is never copied out).
fn extend(out: &mut SecureVec, text: &str) {
    for piece in utf8_percent_encode(text, COMPONENT) {
        out.extend_from_slice(piece.as_bytes());
    }
}

/// The first value of `name` in a URL query string (`a=1&b=2`, `+` = space, percent-decoded), or None. A value
/// that is not UTF-8 after decoding is treated as absent.
pub(crate) fn query_value(query: &str, name: &str) -> Option<String> {
    query_secret(query, name).map(|value| crate::io::credential_text(&value).to_owned())
}

/// A callback value that may carry an authorization code, guarded from its first decoded byte.
pub(crate) fn query_secret(query: &str, name: &str) -> Option<SecureVec> {
    let query = query.strip_prefix('?').unwrap_or(query);
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let matches = if k.contains(['%', '+']) {
            decode(k).as_deref() == Some(name.as_bytes())
        } else {
            k == name
        };
        matches.then(|| decode(v)).flatten()
    })
}

fn decode(text: &str) -> Option<SecureVec> {
    let mut spaced;
    let bytes = if text.contains('+') {
        spaced = SecureVec::from(text.as_bytes());
        for byte in spaced.iter_mut() {
            if *byte == b'+' {
                *byte = b' ';
            }
        }
        spaced.as_slice()
    } else if text.contains('%') {
        text.as_bytes()
    } else {
        return Some(SecureVec::from(text.as_bytes()));
    };
    let mut decoded = SecureVec::new();
    for byte in percent_encoding::percent_decode(bytes) {
        decoded.push(byte).expect("query allocation");
    }
    std::str::from_utf8(&decoded).ok()?;
    Some(decoded)
}

/// `base` with `query` appended: `?` when `base` has no query yet, else `&`.
pub(crate) fn with_query(base: &str, query: &str) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut url = String::with_capacity(base.len() + 1 + query.len());
    url.push_str(base);
    url.push(sep);
    url.push_str(query);
    url
}
