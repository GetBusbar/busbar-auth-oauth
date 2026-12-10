// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `jwt-bearer` (RFC 7523): the assertion a service account signs. GENERIC, not Google-specific: the grant is
//! `urn:ietf:params:oauth:grant-type:jwt-bearer`; the Google service-account JSON is a recognized container for
//! the signing material (`client_email` is the assertion's `iss`, `private_key` the RS256 key, `token_uri` its
//! `aud`, else the configured `token_uri`, else Google's). The plugin holds no signing primitive: the host signs
//! (`Host::sign`), so the key is only ever PKCS#8 DER in a buffer wiped on drop.
//!
//! Key bytes never reach a Fail text or a log line: a malformed key is refused by CLASS (which field, which kind of
//! malformation), never by the decoder's own message, which names a byte of the key.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::secure::SecureVec;
use serde::{Deserialize, Serialize};

use crate::config::{
    config_refusal, oauth_endpoint, plaintext_off_loopback, Jwt, GOOGLE_TOKEN_URI,
};
use crate::io::{scrub_stack, Io};

/// How long a signed assertion is valid (`exp - iat`): one hour, RFC 7523's common lifetime and 1.5.5's.
pub(crate) const ASSERTION_LIFETIME_S: u64 = 3_600;

/// The `scope` of an assertion when the binding states none: the Google Cloud service-account default.
pub(crate) const DEFAULT_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// The members of a service-account JSON this grant reads.
#[derive(Deserialize)]
struct ServiceAccount<'a> {
    #[serde(borrow)]
    client_email: &'a str,
    #[serde(borrow)]
    private_key: &'a str,
    #[serde(default, borrow)]
    token_uri: Option<&'a str>,
}

/// The assertion's claim set, members in key order (`aud`, `exp`, `iat`, `iss`, `scope`, `sub`).
#[derive(Serialize)]
struct Claims<'a> {
    aud: &'a str,
    exp: u64,
    iat: u64,
    iss: &'a str,
    scope: &'a str,
    /// RFC 7523 section 3 `sub`, only when the operator states one: for a Google service account its mere
    /// presence switches the grant into domain-wide delegation, so it is never defaulted.
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<&'a str>,
}

/// What a mint needs of the service account: the endpoint to dial and the signed form
/// value.
pub(crate) struct Assertion {
    /// The token endpoint to POST to: the binding's `token_uri`, else the service account's own.
    pub endpoint: String,
    pub signed: SecureVec,
}

/// Check service-account fields and decode the key bytes at open. The host checks their RSA key structure
/// when signing a mint.
///
/// # Errors
/// [`account`]'s refusals.
pub(crate) fn vet(cfg: &Jwt, credential: &[u8]) -> Result<(), Fail> {
    let mut decoded = SecureVec::zeroed(credential.len());
    account(cfg, credential, &mut decoded).map(drop)
}

/// The service account in `credential` (borrowing `decoded` as the parser's scratch) and its key as PKCS#8 DER.
///
/// # Errors
/// REFUSED `R_CONFIG` for invalid service-account JSON, a blank `client_email`, an invalid `token_uri`,
/// or an invalid key encoding. The refusal gives the error class only.
fn account<'a>(
    cfg: &Jwt,
    credential: &'a [u8],
    decoded: &'a mut SecureVec,
) -> Result<(ServiceAccount<'a>, SecureVec), Fail> {
    let sa = sonic_rs::from_slice_borrowed::<ServiceAccount<'a>>(credential, decoded);
    // The decode has returned (success or refusal): its dead frames held lanes of the private key.
    scrub_stack();
    let sa = sa.map_err(|_| config_refusal(NOT_A_SERVICE_ACCOUNT))?;
    if sa.client_email.trim().is_empty() {
        return Err(config_refusal(
            "credential: the service-account JSON names no client_email",
        ));
    }
    if let Some(audience) = sa.token_uri {
        if audience.trim().is_empty() {
            return Err(config_refusal("credential: token_uri must not be blank"));
        }
        if cfg.token_uri.is_none() {
            oauth_endpoint(audience)
                .map_err(|why| config_refusal(format!("credential: token_uri {why}")))?;
            // The credential's own token_uri is the endpoint dialed: the settings endpoints' plaintext rule.
            if plaintext_off_loopback(audience) {
                return Err(config_refusal(
                    "credential: token_uri must use https: plaintext http is allowed only toward loopback",
                ));
            }
        }
    }
    let der = decode_pkcs8_key(sa.private_key)?;
    Ok((sa, der))
}

/// The refusal of a credential that is not a service-account JSON (a key-file NAME, a PEM, any other text). It
/// names the class and the remedy only, never a byte of the credential.
const NOT_A_SERVICE_ACCOUNT: &str = "credential: service-account JSON is invalid: not a service-account key (\
     the jwt-bearer credential is the service-account JSON with client_email and private_key; a 1.5.5 key-file \
     name is not read as a path: name the file with an explicit file reference, api_key: {file: <path>})";

/// The signed assertion for `now` under the service account in `credential`.
///
/// # Errors
/// [`account`]'s refusals, `R_CONFIG` if the assertion cannot be encoded or its expiry overflows,
/// and any host signing failure.
pub(crate) fn assertion<I: Io>(
    io: &I,
    cfg: &Jwt,
    credential: &[u8],
    now: u64,
) -> Result<Assertion, Fail> {
    let mut decoded = SecureVec::zeroed(credential.len());
    let (sa, der) = account(cfg, credential, &mut decoded)?;
    // The assertion's audience is the token endpoint the account names, else the one configured, else Google's.
    let audience = sa
        .token_uri
        .or(cfg.token_uri.as_deref())
        .unwrap_or(GOOGLE_TOKEN_URI);
    let exp = now.checked_add(ASSERTION_LIFETIME_S).ok_or_else(|| {
        config_refusal("the assertion's expiry overflows the clock; no assertion is signed")
    })?;
    let claims = Claims {
        aud: audience,
        exp,
        iat: now,
        iss: sa.client_email,
        scope: cfg.scope.as_deref().unwrap_or(DEFAULT_SCOPE),
        sub: cfg.subject.as_deref(),
    };
    let mut body = SecureVec::new();
    sonic_rs::to_writer_io(&mut body, &claims)
        .map_err(|_| config_refusal("the assertion's claims could not be written"))?;
    const HEADER: &[u8] = br#"{"alg":"RS256","typ":"JWT"}"#;
    let mut signed = SecureVec::new();
    append_base64(&mut signed, HEADER)?;
    signed.push(b'.').expect("assertion allocation");
    append_base64(&mut signed, &body)?;
    // Adopt the signer's original allocation so the raw grant signature is wiped after encoding.
    let signature = SecureVec::from(io.sign_rs256(&der, &signed)?);
    signed.push(b'.').expect("assertion allocation");
    append_base64(&mut signed, &signature)?;
    Ok(Assertion {
        endpoint: cfg.token_uri.clone().unwrap_or_else(|| audience.to_owned()),
        signed,
    })
}

/// Decode a PKCS#8 PEM or the bare base64 DER accepted by 1.5.5. The host validates the decoded key.
fn decode_pkcs8_key(key: &str) -> Result<SecureVec, Fail> {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    const BAD_ARMOR: &str =
        "credential: the service-account private_key must use matching PRIVATE KEY PEM boundaries";
    let mut lines = key.trim().lines();
    if lines.clone().next().map(str::trim) == Some(BEGIN) {
        let _ = lines.next();
        if lines.next_back().map(str::trim) != Some(END) {
            return Err(config_refusal(BAD_ARMOR));
        }
    }
    let mut body = SecureVec::new();
    for line in lines {
        if line.trim_start().starts_with("-----") {
            return Err(config_refusal(BAD_ARMOR));
        }
        for (offset, c) in line.char_indices().filter(|(_, c)| !c.is_whitespace()) {
            body.extend_from_slice(&line.as_bytes()[offset..offset + c.len_utf8()]);
        }
    }
    if body.is_empty() {
        return Err(config_refusal(
            "credential: the service-account private_key has no base64 key body",
        ));
    }
    match busbar_plugin_sdk::codec::base64_decode(body.as_slice()) {
        Some(der) => Ok(der),
        None => Err(config_refusal(
            "credential: the service-account private_key does not base64-decode (a stray character, a \
             truncated body or a URL-safe `-` or `_` where `+` or `/` belong)",
        )),
    }
}

/// Encode the segment directly into guarded scratch, then append it to the guarded assertion.
fn append_base64(out: &mut SecureVec, bytes: &[u8]) -> Result<(), Fail> {
    let failed = || config_refusal("the assertion segment could not be encoded");
    let size = base64::encoded_len(bytes.len(), false).ok_or_else(failed)?;
    let mut encoded = SecureVec::zeroed(size);
    let written = URL_SAFE_NO_PAD
        .encode_slice(bytes, &mut encoded)
        .map_err(|_| failed())?;
    out.extend(&encoded[..written]).map_err(|_| failed())
}
