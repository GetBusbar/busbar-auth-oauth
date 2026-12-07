// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a mint or a login asks of the host: the clock, an RS256 signature, random bytes, a SHA-256 digest, a secret
//! by handle and one FETCH. The production [`HostIo`] maps each onto the one host service or Need step it is (IF
//! §5.1, §6.3); the unit tests drive the same mint and login code through a scripted double, so the token-endpoint
//! behaviour is tested without an ABI host. `random` and `digest` serve the login's PKCE pair, which this plugin
//! mints itself (E01 phase 2). Core supplies the state key and nonce. The plugin holds no DRBG and no hash of
//! its own.

use core::future::Future;
use zeroize::Zeroize;

use busbar_plugin_sdk::host::{Digest, Hash, HostExt, SignAlg};
use busbar_plugin_sdk::need::{egress, SecretHandle, TrustHandle};
use busbar_plugin_sdk::typed::{failed, Ctx, Fail, Fetch, Fetched, NeedErr, SecureVec};

/// One FETCH this plugin makes: a token-endpoint POST of an `application/x-www-form-urlencoded` body (RFC 6749
/// §3.2, [`TokenCall::token`]), and, for a discovered connection's login, the GET of a metadata document (RFC 9728,
/// RFC 8414) or the POST of a client registration (RFC 7591).
pub(crate) struct TokenCall<'a> {
    pub url: &'a str,
    pub body: &'a [u8],
    pub max_body: u64,
    /// `GET` or `POST`.
    pub method: &'a str,
    /// The request headers. A confidential client's `authorization` value is guarded by its caller.
    pub headers: &'a [(&'a str, &'a [u8])],
    /// The egress class of the dial; core's guard judges the destination.
    pub egress: u32,
}

impl<'a> TokenCall<'a> {
    /// A token-endpoint POST of the form `body` (the class of a dial to an upstream data source).
    pub(crate) fn token(
        url: &'a str,
        body: &'a [u8],
        max_body: u64,
        headers: &'a [(&'a str, &'a [u8])],
    ) -> Self {
        TokenCall {
            url,
            body,
            max_body,
            method: "POST",
            headers,
            egress: egress::PROVIDER,
        }
    }
}

/// The request headers of every token call. FETCH passes encoded response bodies through unchanged.
pub(crate) const FORM_HEADERS: &[(&str, &[u8])] = &[
    ("content-type", b"application/x-www-form-urlencoded"),
    ("accept", b"application/json"),
    ("accept-encoding", b"identity"),
];

/// A token endpoint's answer, as the FETCH returned it: header names lowercase (the host's), the body (it holds
/// the access and refresh tokens) zeroized on drop.
pub(crate) type TokenReply = Fetched;

/// The host as a mint and a login see it.
pub(crate) trait Io: Sync {
    /// Wall-clock seconds.
    fn now_s(&self) -> u64;
    /// An RS256 (RSASSA-PKCS1-v1_5 SHA-256) signature of `msg` with the PKCS#8 key `pkcs8` (`Host::sign`).
    fn sign_rs256(&self, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, Fail>;
    /// Fills `buf` from the host DRBG (`HostExt::random_into`). Any failure is FAILED and `buf` is not used:
    /// there is no fallback source.
    fn random(&self, buf: &mut [u8]) -> Result<(), Fail>;
    /// The SHA-256 of `data` (`HostExt::digest(Hash::Sha256, ..)`).
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], Fail>;
    /// The value behind a secret handle (the SECRET Need).
    fn secret(
        &self,
        handle: SecretHandle,
    ) -> impl Future<Output = Result<SecureVec, NeedErr>> + Send;
    /// One FETCH (the FETCH Need, the policy roots): a token-endpoint POST (egress class PROVIDER), or a discovered
    /// connection's metadata GET or registration POST (the class the call names).
    fn post(
        &self,
        call: &TokenCall<'_>,
    ) -> impl Future<Output = Result<TokenReply, NeedErr>> + Send;
}

/// The host as an access-token verifier's key fetch sees it: one GET of the authorization server's key set (the
/// FETCH Need, egress class OPEN_WEB, the policy roots), in `open` and `refresh` only.
pub(crate) trait KeysIo: Sync {
    fn get(
        &self,
        url: &str,
        max_body: u64,
    ) -> impl Future<Output = Result<TokenReply, NeedErr>> + Send;
}

/// The production host: the call's context, its services and its Needs.
pub(crate) struct HostIo {
    cx: Ctx<'static>,
}

impl HostIo {
    pub(crate) fn new(cx: Ctx<'static>) -> Self {
        HostIo { cx }
    }
}

impl Io for HostIo {
    fn now_s(&self) -> u64 {
        self.cx.services().now_s()
    }

    fn sign_rs256(&self, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, Fail> {
        Ok(self.cx.services().sign(SignAlg::Rs256, pkcs8, msg)?)
    }

    fn random(&self, buf: &mut [u8]) -> Result<(), Fail> {
        // `random_into` zeroes `buf` on every Err; whatever the status, a login without host randomness fails.
        self.cx.services().random_into(buf).map_err(|_| {
            Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the host could not draw random bytes",
            )
        })
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], Fail> {
        let mut digest = Digest::empty();
        self.cx
            .services()
            .digest_into(Hash::Sha256, data, &mut digest)?;
        <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
            Fail::failed_because(failed::F_INTERNAL, "the host's SHA-256 is not 32 bytes")
        })
    }

    async fn secret(&self, handle: SecretHandle) -> Result<SecureVec, NeedErr> {
        self.cx.need(handle).await
    }

    async fn post(&self, call: &TokenCall<'_>) -> Result<TokenReply, NeedErr> {
        let fetch = Fetch {
            method: call.method,
            url: call.url,
            headers: call.headers,
            body: call.body,
            max_body: call.max_body,
            trust: TrustHandle::NONE,
            cert: None,
            // The call's class (a token endpoint: an upstream data source, core's generic providers library; a
            // metadata document: the open web); core's guard judges the destination.
            egress: call.egress,
        };
        self.cx.need(&fetch).await
    }
}

/// The request headers of a key-set fetch.
const JWKS_HEADERS: &[(&str, &[u8])] = &[
    ("accept", b"application/jwk-set+json, application/json"),
    ("accept-encoding", b"identity"),
];

impl KeysIo for HostIo {
    async fn get(&self, url: &str, max_body: u64) -> Result<TokenReply, NeedErr> {
        let fetch = Fetch {
            method: "GET",
            url,
            headers: JWKS_HEADERS,
            body: &[],
            max_body,
            trust: TrustHandle::NONE,
            cert: None,
            // A public document of the authorization server; core's guard judges the destination.
            egress: egress::OPEN_WEB,
        };
        self.cx.need(&fetch).await
    }
}

/// Text that was validated before entering the byte owner.
pub(crate) fn credential_text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("credential text was validated")
}

/// One scrub frame's block of words, under clippy's `large_stack_arrays` limit (16 KiB): 512 u64 = 4 KiB.
const SCRUB_WORDS: usize = 512;
/// Nested scrub frames: 16 of [`SCRUB_WORDS`] words zero 64 KiB below the caller, past the deepest
/// frames a JSON decode of a secret reaches (an unoptimised build's are the deepest).
const SCRUB_FRAMES: u32 = 16;

/// Zero the stack below the caller, where a returned decode of a secret left lanes of it. The JSON
/// decoder scans strings with SIMD loads, and the vectors it spills (16- and 32-byte lanes of the
/// input) stay in its dead frames after it returns; Q24 found ten such copies of the login STATE's
/// code_verifier on the stack of a pending COMPLETE. Call it from the frame that called the decode,
/// once the decode has returned, on every path. Cold paths only (login, mint, refresh, assertion):
/// it costs a few microseconds, so not the per-request grant decode.
pub(crate) fn scrub_stack() {
    scrub_frames(SCRUB_FRAMES);
}

/// One block zeroed with `zeroize` (volatile writes plus a fence, which the compiler may not elide),
/// then the next frame below it while `left` lasts. The block stays live across the call, so each
/// frame sits below the last and the blocks cover the stack contiguously.
#[inline(never)]
fn scrub_frames(left: u32) {
    let mut block = [u64::MAX; SCRUB_WORDS];
    block.zeroize();
    std::hint::black_box(&block);
    if left > 1 {
        scrub_frames(std::hint::black_box(left - 1));
    }
    std::hint::black_box(&block);
}
