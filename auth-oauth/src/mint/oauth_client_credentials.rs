// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `oauth-client-credentials` egress auth — OAuth 2.0 client-credentials grant (RFC 6749 §4.4).
//!
//! The simplest OAuth machine-to-machine flow: POST `client_id` + `client_secret` (+ `scope`) to a
//! token endpoint and receive a short-lived bearer. No signing (unlike `jwt-bearer`). GENERIC —
//! **Azure OpenAI via Microsoft Entra ID / AAD** is the first consumer (token_url =
//! `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`, scope =
//! `https://cognitiveservices.azure.com/.default`), but any client-credentials backend works by
//! config.
//!
//! This module owns only the token request; the exchange runs over the plugin's own need,
//! and the token cache, the per-request read and the refresh ahead of expiry on `tick` live in
//! [`super`], shared with `jwt-bearer`.
//!
//! The `token_url` https / cloud-metadata vetting is not done here: the kernel judges an auth
//! plugin's need target at seal and at `--validate`.

use std::sync::Arc;

use busbar_contract::abi::sdk::cred::{Cred, FormBody};
use zeroize::Zeroizing;

use super::TokenRequest;

/// The exchange material for one binding. Immutable after construction.
pub(crate) struct ClientCreds {
    client_id: String,
    /// The confidential-client secret: the chip's, written only into the token request's form.
    client_secret: Cred,
    token_url: Arc<str>,
    /// `None`: the request states no `scope` (RFC 6749 §4.4.2, OPTIONAL).
    scope: Option<String>,
}

/// Build an `oauth-client-credentials` binding. `credential` is `client_id:client_secret` (the first
/// `:` splits them, so a secret may itself contain `:`). `token_url` and `scope` come from the
/// provider config (no `scope`: the request states none). Fails loud on a malformed credential;
/// the token itself mints on `tick`.
pub(crate) fn build(
    credential: &str,
    token_url: &str,
    scope: Option<&str>,
) -> Result<ClientCreds, String> {
    let (client_id, client_secret) = split_credential(credential)?;
    let secure = token_url
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"));
    // busbar:expect(bp::into_alloc, reason = "config: a binding takes its own copy of its settings once, when it is opened")
    #[expect(
        clippy::disallowed_methods,
        reason = "config: a binding takes its own copy of its settings once, when it is opened"
    )]
    let creds = ClientCreds {
        client_id: client_id.to_string(),
        client_secret: Cred::captured(Zeroizing::new(client_secret.as_bytes().to_vec()))
            .require_secure_if(secure),
        token_url: Arc::from(token_url),
        scope: scope.map(str::to_string),
    };
    Ok(creds)
}

/// Split + check a `client_id:client_secret` credential (the first `:` splits, so a secret may contain
/// `:`). Shared by [`build`] and [`validate_credential`] so the boot/apply path and the config
/// `--validate` dry-run enforce identical checks with identical messages.
fn split_credential(credential: &str) -> Result<(&str, &str), String> {
    let (client_id, client_secret) = credential
        .split_once(':')
        .ok_or("oauth-client-credentials key must be `client_id:client_secret`")?;
    if client_id.is_empty() || client_secret.is_empty() {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refusal's text is built once, when the credential is refused"
        )]
        let why =
            "oauth-client-credentials key has an empty client_id or client_secret".to_string();
        return Err(why);
    }
    Ok((client_id, client_secret))
}

/// Validate an `oauth-client-credentials` credential WITHOUT constructing the provider — the config
/// `--validate` dry-run entry point (as [`super::jwt_bearer::build`] parses a jwt-bearer service
/// account, so a malformed credential is caught at validate time for BOTH OAuth mechanisms).
pub(crate) fn validate_credential(credential: &str) -> Result<(), String> {
    split_credential(credential).map(|_| ())
}

impl ClientCreds {
    /// Whether the client secret, and so the tokens it mints, go out only on a secured connection
    /// (the `token_url` is https).
    pub(crate) fn secure(&self) -> bool {
        self.client_secret.secure_required()
    }

    /// The token request (RFC 6749 §4.4): the form as `serde_urlencoded` writes it, the client
    /// secret the chip's ([`FormBody`]), POSTed to `token_url`; `scope` only when one is set.
    pub(crate) fn request(&self) -> TokenRequest {
        let form = FormBody::new()
            .public("grant_type", "client_credentials")
            .public("client_id", &self.client_id)
            .sealed("client_secret", &self.client_secret);
        let form = match &self.scope {
            Some(scope) => form.public("scope", scope),
            None => form,
        };
        TokenRequest::form(super::need::TOKEN_URL, Arc::clone(&self.token_url), form)
    }
}

#[cfg(test)]
#[path = "../tests/oauth_client_credentials_tests.rs"]
mod tests;
