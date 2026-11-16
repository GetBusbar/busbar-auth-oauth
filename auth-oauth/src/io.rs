// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a mint or a login asks of the host: the clock, an RS256 signature, a secret by handle and one FETCH. The
//! production [`HostIo`] maps each onto the one host service or Need step it is (IF §5.1, §6.3); the unit tests
//! drive the same mint and login code through a scripted double, so the token-endpoint behaviour is tested
//! without an ABI host. There is no `random` and no `digest` here: core mints the PKCE pair, the state and the
//! nonce (round 22), so this plugin cannot draw or hash one of its own.

use core::future::Future;

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt, SignAlg};
use busbar_plugin_abi::need::need::{self, Fetch, NeedErr};
use busbar_plugin_abi::need::{egress, SecretHandle, TrustHandle};
use zeroize::Zeroizing;

/// One token-endpoint request: always a POST of an `application/x-www-form-urlencoded` body (RFC 6749 §3.2).
pub(crate) struct TokenCall<'a> {
    pub url: &'a str,
    pub body: &'a [u8],
    pub max_body: u64,
}

/// A token endpoint's answer, as the FETCH returned it.
pub(crate) struct TokenReply {
    pub status: u16,
    /// Header names are lowercase (the host's).
    pub headers: Vec<(String, Vec<u8>)>,
    /// Zeroized on drop: it holds the access and refresh tokens.
    pub body: Zeroizing<Vec<u8>>,
}

impl TokenReply {
    /// The first value of header `name` (lowercase).
    pub(crate) fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

/// The host as a mint and a login see it.
pub(crate) trait Io: Sync {
    /// Wall-clock seconds.
    fn now_s(&self) -> u64;
    /// An RS256 (RSASSA-PKCS1-v1_5 SHA-256) signature of `msg` with the PKCS#8 key `pkcs8` (`Host::sign`).
    fn sign_rs256(&self, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, Fail>;
    /// The value behind a secret handle (the SECRET Need).
    fn secret(
        &self,
        handle: SecretHandle,
    ) -> impl Future<Output = Result<Zeroizing<Vec<u8>>, NeedErr>> + Send;
    /// One POST to a token endpoint (the FETCH Need, egress class PROVIDER, the policy roots).
    fn post(
        &self,
        call: &TokenCall<'_>,
    ) -> impl Future<Output = Result<TokenReply, NeedErr>> + Send;
}

/// The production host.
pub(crate) struct HostIo {
    host: &'static Host,
}

impl HostIo {
    pub(crate) fn new(host: &'static Host) -> Self {
        HostIo { host }
    }
}

/// The request headers of every token call.
const FORM_HEADERS: &[(&str, &[u8])] = &[
    ("content-type", b"application/x-www-form-urlencoded"),
    ("accept", b"application/json"),
];

impl Io for HostIo {
    fn now_s(&self) -> u64 {
        self.host.now_s()
    }

    fn sign_rs256(&self, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, Fail> {
        Ok(self.host.sign(SignAlg::Rs256, pkcs8, msg)?)
    }

    async fn secret(&self, handle: SecretHandle) -> Result<Zeroizing<Vec<u8>>, NeedErr> {
        need::secret(handle).await
    }

    async fn post(&self, call: &TokenCall<'_>) -> Result<TokenReply, NeedErr> {
        let fetch = Fetch {
            method: "POST",
            url: call.url,
            headers: FORM_HEADERS,
            body: call.body,
            max_body: call.max_body,
            trust: TrustHandle::NONE,
            cert: None,
            egress: egress::PROVIDER,
        };
        let fetched = need::fetch(&fetch).await?;
        Ok(TokenReply {
            status: fetched.status,
            headers: fetched.headers,
            body: Zeroizing::new(fetched.body),
        })
    }
}
