// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `jwt-bearer` (RFC 7523): the assertion a service account signs. GENERIC, not Google-specific: the grant is
//! `urn:ietf:params:oauth:grant-type:jwt-bearer`; the Google service-account JSON is a recognized container for
//! the signing material (`client_email` is the assertion's `iss`, `private_key` the RS256 key, `token_uri` its
//! `aud`). The plugin holds no signing primitive: the host signs (`Host::sign`), so the key is only ever PKCS#8 DER
//! in a buffer wiped on drop.
//!
//! Key bytes never reach a Fail text or a log line: a malformed key is refused by CLASS (which field, which kind of
//! malformation), never by the decoder's own message, which names a byte of the key.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::secure::SecureVec;
use serde::{Deserialize, Serialize};

use crate::config::{config_refusal, is_http_url, Jwt, GOOGLE_TOKEN_URI};
use crate::io::Io;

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

/// What a mint needs of the service account: the assertion's audience, the endpoint to dial and the signed form
/// value.
pub(crate) struct Assertion {
    /// The token endpoint to POST to: the binding's `token_uri`, else the service account's own.
    pub endpoint: String,
    pub signed: SecureVec,
}

/// Judge a `jwt-bearer` credential as a mint reads it, signing nothing: `open` refuses a credential no mint could
/// sign with, as 1.5.5 refused it at `--validate` and at boot.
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
/// REFUSED `R_CONFIG` for a credential that is not a service-account JSON, that names no `client_email`, or whose
/// key is not a PKCS#8 PEM, by class only (never echoing any of it).
fn account<'a>(
    cfg: &Jwt,
    credential: &'a [u8],
    decoded: &'a mut SecureVec,
) -> Result<(ServiceAccount<'a>, SecureVec), Fail> {
    let sa: ServiceAccount<'a> = sonic_rs::from_slice_borrowed(credential, decoded)
        .map_err(|_| config_refusal(NOT_A_SERVICE_ACCOUNT))?;
    if sa.client_email.is_empty() {
        return Err(config_refusal(
            "credential: the service-account JSON names no client_email",
        ));
    }
    if cfg.token_uri.is_none() && sa.token_uri.is_some_and(|uri| !is_http_url(uri)) {
        return Err(config_refusal(
            "credential: token_uri must be an absolute HTTP or HTTPS endpoint",
        ));
    }
    let der = pem_to_pkcs8_der(sa.private_key)?;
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
/// REFUSED `R_CONFIG` for a credential that is not a service-account JSON or whose key is not a PKCS#8 PEM
/// (never echoing any of it); whatever the host's `sign` refuses.
pub(crate) fn assertion<I: Io>(
    io: &I,
    cfg: &Jwt,
    credential: &[u8],
    now: u64,
) -> Result<Assertion, Fail> {
    let mut decoded = SecureVec::zeroed(credential.len());
    let (sa, der) = account(cfg, credential, &mut decoded)?;
    let audience = sa.token_uri.unwrap_or(GOOGLE_TOKEN_URI);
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

/// A PKCS#8 PEM's body as DER: the armor lines and whitespace stripped, the rest base64-decoded. The decode failure
/// is reported by class, never by the decoder's own text (which names a byte of the key).
fn pem_to_pkcs8_der(pem: &str) -> Result<SecureVec, Fail> {
    let mut body = SecureVec::new();
    for line in pem.lines().filter(|l| !l.starts_with("-----")) {
        for (offset, c) in line.char_indices().filter(|(_, c)| !c.is_whitespace()) {
            body.extend_from_slice(&line.as_bytes()[offset..offset + c.len_utf8()]);
        }
    }
    if body.is_empty() {
        return Err(config_refusal(
            "credential: the service-account private_key is not a PEM key",
        ));
    }
    let mut der = SecureVec::zeroed(body.len());
    match STANDARD.decode_slice(&body, &mut der) {
        Ok(len) => {
            der.truncate(len);
            Ok(der)
        }
        Err(_) => Err(config_refusal(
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
