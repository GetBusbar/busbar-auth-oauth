// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host I/O abstraction (clock, signing, DRBG, SHA-256, secret resolution, HTTP fetch) and stack scrubbing.

use core::future::Future;
use zeroize::Zeroize;

use busbar_plugin_sdk::host::{Digest, Hash, HostExt, SignAlg};
use busbar_plugin_sdk::need::{egress, SecretHandle, TrustHandle};
use busbar_plugin_sdk::typed::{failed, Ctx, Fail, Fetch, Fetched, NeedErr, SecureVec};

pub(crate) struct TokenCall<'a> {
    pub url: &'a str,
    pub body: &'a [u8],
    pub max_body: u64,
    pub method: &'a str,
    pub headers: &'a [(&'a str, &'a [u8])],
    pub egress: u32,
}

impl<'a> TokenCall<'a> {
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

// Request `identity` because FETCH returns compressed response bodies without decoding them.
pub(crate) const FORM_HEADERS: &[(&str, &[u8])] = &[
    ("content-type", b"application/x-www-form-urlencoded"),
    ("accept", b"application/json"),
    ("accept-encoding", b"identity"),
];

pub(crate) type TokenReply = Fetched;

pub(crate) trait Io: Sync {
    fn now_s(&self) -> u64;
    fn sign_rs256(&self, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, Fail>;
    // Must fail closed on DRBG error with no fallback source.
    fn random(&self, buf: &mut [u8]) -> Result<(), Fail>;
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], Fail>;
    fn secret(
        &self,
        handle: SecretHandle,
    ) -> impl Future<Output = Result<SecureVec, NeedErr>> + Send;
    fn post(
        &self,
        call: &TokenCall<'_>,
    ) -> impl Future<Output = Result<TokenReply, NeedErr>> + Send;
}

pub(crate) trait KeysIo: Sync {
    fn get(
        &self,
        url: &str,
        max_body: u64,
    ) -> impl Future<Output = Result<TokenReply, NeedErr>> + Send;
}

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
            egress: call.egress,
        };
        self.cx.need(&fetch).await
    }
}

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
            egress: egress::OPEN_WEB,
        };
        self.cx.need(&fetch).await
    }
}

pub(crate) fn credential_text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("credential text was validated")
}

// 4 KiB per frame (under clippy's 16 KiB `large_stack_arrays` limit); 16 frames scrub 64 KiB.
const SCRUB_WORDS: usize = 512;
const SCRUB_FRAMES: u32 = 16;

// Zero dead stack frames below the caller so SIMD vector spills from secret JSON decodes do not linger.
// Cold paths only (login, mint, refresh, assertion), not per-request grant decodes.
pub(crate) fn scrub_stack() {
    scrub_frames(SCRUB_FRAMES);
}

// Keep `block` live across recursion so consecutive stack frames are zeroed contiguously without elision.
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
