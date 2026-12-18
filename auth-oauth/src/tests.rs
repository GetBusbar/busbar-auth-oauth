// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The mint, login and settings conversion use a scripted [`Io`]. The image-level cases (describe, open, migrate)
//! run in CI from testing/conformance/cases.toml.

use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;

use busbar_plugin_sdk::auth::{self as kind, tag as atag};
use busbar_plugin_sdk::fail::{fact, failed, refused, Fail};
use busbar_plugin_sdk::need::need::NeedErr;
use busbar_plugin_sdk::need::SecretHandle;
use busbar_plugin_sdk::records::{tag, FactRec, Full, Records, Reply, Writer};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{LoginRecord, Step, Style as Consumes};
use busbar_plugin_sdk::types::Status;

use crate::config::{Binding, Style};
use crate::connect::{self, Grant, LoginAnswer, LoginIn};
use crate::form::{self, Form};
use crate::io::{credential_text, Io, TokenCall, TokenReply};
use crate::mint::{self, Answer, Ask};
use crate::{errors, migrate, token};

#[path = "custody_tests.rs"]
mod custody;
mod discovery;
mod verdict_facts;

mod rc1_promises;

#[test]
fn rsa_jwk_modulus_requires_at_least_2048_bits() {
    // A 256-byte modulus needs the top bit of its first byte set to reach 2048 bits.
    for (first_byte, bits, accepted) in [(0x80, 2048, true), (0x40, 2047, false)] {
        let mut modulus = [1_u8; 256];
        modulus[0] = first_byte;
        let n = b64url(&modulus);
        let jwk = sonic_rs::from_str(&format!(r#"{{"kty":"RSA","n":"{n}","e":"AQAB"}}"#)).unwrap();
        assert_eq!(
            crate::jwks::public_key(&jwk).is_ok(),
            accepted,
            "RSA modulus of {bits} bits"
        );
    }
}

#[test]
fn rsa_jwk_modulus_requires_odd_minimally_encoded_bytes() {
    let mut even = [1_u8; 256];
    even[0] = 0x80;
    even[255] = 2;
    let mut padded = vec![0, 0x80];
    padded.extend([1_u8; 255]);
    for bytes in [even.as_slice(), padded.as_slice()] {
        let n = b64url(bytes);
        let key = sonic_rs::from_str(&format!(r#"{{"kty":"RSA","n":"{n}","e":"AQAB"}}"#)).unwrap();
        assert!(crate::jwks::public_key(&key).is_err());
    }
}

#[test]
fn rsa_signing_jwk_components_are_limited_to_the_host_verifier_widths() {
    use crate::jwks::{public_key, signing_key, Alg, JwkSet};

    // An 8192-bit public modulus and another with just one additional bit.
    let mut modulus = vec![1_u8; 1024];
    modulus[0] = 0x80;
    let supported_n = b64url(&modulus);
    modulus[0] = 1;
    modulus.push(1);
    let oversized_n = b64url(&modulus);
    // The largest 33-bit exponent and the smallest odd 34-bit exponent.
    let supported_e = b64url(&[1, 0xff, 0xff, 0xff, 0xff]);
    let oversized_e = b64url(&[2, 0, 0, 0, 1]);
    let supported = format!(
        r#"{{"kty":"RSA","use":"sig","kid":"supported","n":"{supported_n}","e":"{supported_e}"}}"#
    );
    let oversized_modulus = format!(
        r#"{{"kty":"RSA","use":"sig","kid":"oversized-modulus","n":"{oversized_n}","e":"AQAB"}}"#
    );
    let oversized_exponent = format!(
        r#"{{"kty":"RSA","use":"sig","kid":"oversized-exponent","n":"{supported_n}","e":"{oversized_e}"}}"#
    );
    assert!(signing_key(&sonic_rs::from_str(&supported).unwrap()).is_ok());
    for (jwk, reason) in [
        (
            &oversized_modulus,
            "the RSA modulus is longer than 8192 bits",
        ),
        (
            &oversized_exponent,
            "the RSA public exponent is longer than 33 bits",
        ),
    ] {
        let key = sonic_rs::from_str(jwk).unwrap();
        assert!(public_key(&key).is_ok());
        assert_eq!(signing_key(&key).unwrap_err(), reason);
    }

    let mixed = format!(r#"{{"keys":[{oversized_modulus},{oversized_exponent},{supported}]}}"#);
    let set = JwkSet::parse(mixed.as_bytes()).unwrap();
    let mut candidates = set.candidates(None, Alg::Rs256);
    assert_eq!(candidates.next().unwrap().kid.as_deref(), Some("supported"));
    assert!(candidates.next().is_none());
    assert_eq!(set.skipped, 2);

    let encryption = format!(
        r#"{{"keys":[{{"kty":"RSA","use":"enc","alg":"RSA-OAEP","kid":"encryption","n":"{oversized_n}","e":"{oversized_e}"}}]}}"#
    );
    let set = JwkSet::parse(encryption.as_bytes()).unwrap();
    assert!(set.keys.is_empty());
    assert!(set.contains_kid("encryption"));
}

/// Every style states a settings schema (D_STYLE_SCHEMA) that is a JSON object naming exactly the keys the style
/// reads plus the 1.5.5 shared keys, and refusing any other.
#[test]
fn every_style_states_its_settings_schema() {
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};
    for style in Style::ALL {
        let schema: sonic_rs::Value = sonic_rs::from_str(style.settings_schema()).unwrap();
        assert_eq!(
            schema.get("additionalProperties").and_then(|v| v.as_bool()),
            Some(false),
            "{}",
            style.word()
        );
        let properties = schema
            .get("properties")
            .and_then(|p| p.as_object())
            .unwrap();
        let named: BTreeSet<&str> = properties.iter().map(|(k, _)| k).collect();
        assert_eq!(named.len(), properties.len(), "{}", style.word());
        let mut want: BTreeSet<&str> = style.reads().iter().copied().collect();
        assert_eq!(want.len(), style.reads().len(), "{}", style.word());
        want.extend(crate::config::LEGACY_SHARED_KEYS.iter().copied());
        assert_eq!(named, want, "{}", style.word());
    }
}

/// One poll loop: every future the scripted Io returns is ready at once.
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// One FETCH as the scripted host saw it.
#[derive(Clone)]
struct Call {
    method: String,
    url: String,
    egress: u32,
    headers: Vec<(String, Vec<u8>)>,
}

impl Call {
    /// The values of the request header `name`, in order.
    fn header(&self, name: &str) -> Vec<Vec<u8>> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect()
    }
}

/// A scripted host: the clock, one secret, a fake signature, queued DRBG results, a real SHA-256, and the token
/// endpoint's replies in order. Every POST is recorded as (url, form body), and every FETCH as a [`Call`].
struct Script {
    now: u64,
    after_post: Option<u64>,
    secret: SecureVec,
    secret_reads: AtomicUsize,
    secret_handles: Mutex<Vec<u32>>,
    secret_down: bool,
    draws: Mutex<VecDeque<Result<[u8; 32], Fail>>>,
    expected_max_body: Option<u64>,
    replies: Mutex<VecDeque<Result<TokenReply, NeedErr>>>,
    posts: Mutex<Vec<(String, String)>>,
    calls: Mutex<Vec<Call>>,
    signed: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
}

impl Script {
    fn new(now: u64, secret: &str) -> Script {
        Script {
            now,
            after_post: None,
            secret: SecureVec::from(secret.as_bytes()),
            secret_reads: AtomicUsize::new(0),
            secret_handles: Mutex::new(Vec::new()),
            secret_down: false,
            draws: Mutex::new(VecDeque::new()),
            expected_max_body: None,
            replies: Mutex::new(VecDeque::new()),
            posts: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
            signed: Mutex::new(Vec::new()),
        }
    }

    fn draw(self, bytes: [u8; 32]) -> Script {
        self.draws.lock().unwrap().push_back(Ok(bytes));
        self
    }

    /// The host's next DRBG draw fails.
    fn rng_down(self) -> Script {
        self.draws
            .lock()
            .unwrap()
            .push_back(Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the DRBG failed",
            )));
        self
    }

    fn expect_max_body(mut self, bytes: u64) -> Script {
        self.expected_max_body = Some(bytes);
        self
    }

    fn reply(self, status: u16, headers: &[(&str, &str)], body: &str) -> Script {
        let reply = TokenReply {
            status,
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), SecureVec::from(v.as_bytes())))
                .collect(),
            body: SecureVec::from(body.as_bytes()),
        };
        self.replies.lock().unwrap().push_back(Ok(reply));
        self
    }

    fn post_error(self, error: NeedErr) -> Script {
        self.replies.lock().unwrap().push_back(Err(error));
        self
    }

    fn posts(&self) -> Vec<(String, String)> {
        self.posts.lock().unwrap().clone()
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl Io for Script {
    fn now_s(&self) -> u64 {
        if let Some(after) = self.after_post {
            if !self.posts.lock().unwrap().is_empty() {
                return after;
            }
        }
        self.now
    }

    fn sign_rs256(&self, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, Fail> {
        self.signed
            .lock()
            .unwrap()
            .push((pkcs8.to_vec(), msg.to_vec()));
        Ok(vec![1, 2, 3])
    }

    fn random(&self, buf: &mut [u8]) -> Result<(), Fail> {
        let draw = self
            .draws
            .lock()
            .unwrap()
            .pop_front()
            .expect("the login made a random draw the script did not expect")?;
        buf.copy_from_slice(&draw);
        Ok(())
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], Fail> {
        Ok(sha256(data))
    }

    async fn secret(&self, handle: SecretHandle) -> Result<SecureVec, NeedErr> {
        self.secret_reads.fetch_add(1, Ordering::Relaxed);
        self.secret_handles.lock().unwrap().push(handle.0);
        if self.secret_down {
            return Err(NeedErr::Denied);
        }
        Ok(self.secret.clone())
    }

    async fn post(&self, call: &TokenCall<'_>) -> Result<TokenReply, NeedErr> {
        if let Some(bytes) = self.expected_max_body {
            assert_eq!(call.max_body, bytes, "token response limit");
        }
        self.posts.lock().unwrap().push((
            call.url.to_owned(),
            String::from_utf8_lossy(call.body).into_owned(),
        ));
        self.calls.lock().unwrap().push(Call {
            method: call.method.to_owned(),
            url: call.url.to_owned(),
            egress: call.egress,
            headers: call
                .headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.to_vec()))
                .collect(),
        });
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("the mint made a call the script did not expect")
    }
}

/// Test-only pure-std FIPS 180-4 SHA-256 (zero external crypto crates).
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (k, wi) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(add);
        }
    }
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut block = [0_u8; 64];
    let mut filled = 0_usize;
    for &byte in data {
        block[filled] = byte;
        filled += 1;
        if filled == 64 {
            compress(&mut state, &block);
            filled = 0;
        }
    }
    let bits = (data.len() as u64).wrapping_mul(8);
    block[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        block[filled..].fill(0);
        compress(&mut state, &block);
        filled = 0;
    }
    block[filled..56].fill(0);
    block[56..].copy_from_slice(&bits.to_be_bytes());
    compress(&mut state, &block);
    let mut out = [0_u8; 32];
    for (word, chunk) in state.iter().zip(out.as_chunks_mut::<4>().0) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// base64url without padding (RFC 7636 appendix A).
fn b64url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn binding(config: &str) -> Binding {
    let bag: crate::config::Bag =
        sonic_rs::from_slice(migrate::settle(config.as_bytes()).unwrap().bag()).unwrap();
    Binding::from_bag(&bag).unwrap()
}

fn fail_of<T>(r: Result<T, Fail>) -> Fail {
    match r {
        Ok(_) => panic!("expected a Fail"),
        Err(f) => f,
    }
}

fn mint_with(script: &Script, config: &str, ask: &Ask) -> Result<Answer, Fail> {
    block_on(mint::outbound(script, &binding(config), ask.clone()))
}

/// Core's outbound sink as records: what an answer writes through it, in order.
struct Recorded(Reply);

impl mint::Present for Recorded {
    fn reserve(&mut self, _bytes: usize) {}
    fn header(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.0.put_pair(atag::SET_HEADER, name, value)
    }
    fn grant_update(&mut self, grant: &[u8]) -> Result<(), Full> {
        self.0.put(atag::GRANT_UPDATE, grant)
    }
    fn cache_s(&mut self, seconds: u64) -> Result<(), Full> {
        self.0.put_fact(kind::F_CACHE_S, seconds)
    }
}

/// What an answer wrote: (tag, body) of every record.
fn written(answer: &Answer) -> Vec<(u16, Vec<u8>)> {
    let mut out = Recorded(Reply::new());
    answer.write(&mut out).unwrap();
    Records::new(out.0.as_bytes())
        .map(|r| {
            let r = r.unwrap();
            (r.tag, r.body.to_vec())
        })
        .collect()
}

/// An outbound request's ask from its records, read as core's typed view reads them (the first of each).
fn ask_of(binding: &Binding, bytes: &[u8]) -> Result<Ask, Fail> {
    let find = |want: u16| {
        Records::new(bytes)
            .map_while(Result::ok)
            .find(|r| r.tag == want)
            .map(|r| r.body)
    };
    let min_valid_s = Records::new(bytes)
        .map_while(Result::ok)
        .filter(|r| r.tag == tag::FACT)
        .filter_map(|r| r.pod::<FactRec>().ok())
        .find(|f| f.key == kind::F_MIN_VALID_S)
        .map_or(0, |f| f.value);
    let scope = find(atag::O_SCOPE).and_then(|b| core::str::from_utf8(b).ok());
    Ask::new(binding, scope, find(atag::O_CALLER_GRANT), min_valid_s)
}

#[test]
fn outbound_bearer_reply_matches_the_sdk_pair_encoding() {
    for grant_update in [None, Some(grant("minted", Some("refresh"), 120))] {
        let answer = Answer {
            token: SecureVec::from(b"minted".as_slice()),
            cache_s: 120,
            grant_update,
        };
        let mut canonical = Reply::new();
        canonical
            .put_pair(atag::SET_HEADER, "authorization", b"Bearer minted")
            .unwrap();
        if let Some(grant) = &answer.grant_update {
            canonical.put(atag::GRANT_UPDATE, grant).unwrap();
        }
        canonical.put_fact(kind::F_CACHE_S, 120).unwrap();

        let mut out = Recorded(Reply::new());
        answer.write(&mut out).unwrap();
        assert_eq!(out.0.as_bytes(), canonical.as_bytes());
    }
}

const CLIENT: &str = r#"{"style":"oauth-client-credentials","credential":{"$secret":1},
    "settings":{"token_url":"https://idp.example/token","scope":"read write"}}"#;
const EXCHANGE: &str = r#"{"style":"token-exchange","credential":{"$secret":1},
    "settings":{"token_url":"https://sts.example/token","resource":"https://api.example"}}"#;
const JWT: &str = r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{}}"#;
const CONNECTION: &str = r#"{"style":"caller-connection","settings":{
    "issuer":"https://as.example","resource":"https://rs.example","client_id":"cid",
    "redirect_uri":"https://busbar.example/cb","authorization_endpoint":"https://as.example/authorize",
    "token_endpoint":"https://as.example/token","scopes":["a","b"]}}"#;
const OK_TOKEN: &str = r#"{"access_token":"tok","token_type":"Bearer","expires_in":120}"#;

#[test]
fn client_credentials_posts_the_form_and_states_the_issuers_lifetime() {
    let io = Script::new(1_000, "id:sec:ret").reply(200, &[], OK_TOKEN);
    let answer = mint_with(&io, CLIENT, &Ask::default()).unwrap();
    assert_eq!(
        io.posts(),
        vec![(
            "https://idp.example/token".to_owned(),
            "grant_type=client_credentials&client_id=id&client_secret=sec%3Aret&scope=read%20write"
                .to_owned()
        )]
    );
    let records = written(&answer);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].0, atag::SET_HEADER);
    assert!(records[0].1.windows(10).any(|w| w == b"Bearer tok"));
    assert_eq!(records[1].0, tag::FACT);
    // FactRec: key u32, reserved u32, value u64 (little-endian).
    let (key, value) = (&records[1].1[0..4], &records[1].1[8..16]);
    assert_eq!(u32::from_le_bytes(key.try_into().unwrap()), kind::F_CACHE_S);
    assert_eq!(u64::from_le_bytes(value.try_into().unwrap()), 120);
}

#[test]
fn client_credentials_use_the_configured_token_response_limit() {
    let config = r#"{"style":"oauth-client-credentials","credential":{"$secret":1},
        "settings":{"token_url":"https://idp.example/token","max_response_bytes":2048}}"#;
    let io = Script::new(1_000, "id:sec")
        .expect_max_body(2_048)
        .reply(200, &[], OK_TOKEN);
    let answer = mint_with(&io, config, &Ask::default()).unwrap();
    assert_eq!(credential_text(&answer.token), "tok");
    assert_eq!(io.posts().len(), 1);
}

/// RFC 6749 section 2.3.1: `token_endpoint_auth_method` chooses where the client credentials ride. Absent or
/// `client_secret_post`, they are in the form and no `authorization` header is sent; `client_secret_basic` sends the
/// form-encoded id and secret as HTTP Basic and leaves both out of the form.
#[test]
fn client_credentials_authenticate_in_the_form_or_with_http_basic_as_configured() {
    use base64::Engine as _;
    let with_method = |method: &str| {
        CLIENT.replace(
            r#""scope":"read write""#,
            &format!(r#""scope":"read write","token_endpoint_auth_method":"{method}""#),
        )
    };
    for config in [CLIENT.to_owned(), with_method("client_secret_post")] {
        let io = Script::new(1_000, "id:sec:ret").reply(200, &[], OK_TOKEN);
        mint_with(&io, &config, &Ask::default()).unwrap();
        assert_eq!(
            io.posts()[0].1,
            "grant_type=client_credentials&client_id=id&client_secret=sec%3Aret&scope=read%20write",
            "{config}"
        );
        assert!(io.calls()[0].header("authorization").is_empty(), "{config}");
    }

    let io = Script::new(1_000, "i d:sec:ret").reply(200, &[], OK_TOKEN);
    let answer = mint_with(&io, &with_method("client_secret_basic"), &Ask::default()).unwrap();
    assert_eq!(credential_text(&answer.token), "tok");
    assert_eq!(
        io.posts(),
        vec![(
            "https://idp.example/token".to_owned(),
            "grant_type=client_credentials&scope=read%20write".to_owned()
        )]
    );
    let calls = io.calls();
    assert_eq!(
        (calls[0].method.as_str(), calls[0].egress),
        ("POST", busbar_plugin_sdk::need::egress::PROVIDER)
    );
    let encoded = base64::engine::general_purpose::STANDARD.encode("i%20d:sec%3Aret");
    assert_eq!(
        calls[0].header("authorization"),
        vec![format!("Basic {encoded}").into_bytes()]
    );

    // An unknown method is refused at config, naming the field and never the value.
    let fail = fail_of(migrate::settle(with_method("SECRET-METHOD").as_bytes()));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_CONFIG)
    );
    assert!(fail.text().contains("settings.token_endpoint_auth_method"));
    assert!(!fail.text().contains("SECRET-METHOD"));
}

#[test]
fn a_zero_expires_in_is_stated_as_zero_and_a_missing_one_as_the_silence_default() {
    let zero = Script::new(1, "id:sec").reply(200, &[], r#"{"access_token":"t","expires_in":0}"#);
    assert_eq!(
        mint_with(&zero, CLIENT, &Ask::default()).unwrap().cache_s,
        0
    );
    let silent = Script::new(1, "id:sec").reply(200, &[], r#"{"access_token":"t"}"#);
    assert_eq!(
        mint_with(&silent, CLIENT, &Ask::default()).unwrap().cache_s,
        3_600
    );
    for (wire, want) in [("\"300\"", 300), ("12.9", 12), ("\"7.5\"", 7), ("-4", 0)] {
        let io = Script::new(1, "id:sec").reply(
            200,
            &[],
            &format!(r#"{{"access_token":"t","expires_in":{wire}}}"#),
        );
        assert_eq!(
            mint_with(&io, CLIENT, &Ask::default()).unwrap().cache_s,
            want,
            "expires_in {wire}"
        );
    }
}

#[test]
fn an_unusable_token_is_a_failed_mint_with_its_own_number() {
    for (body, number) in [
        (r#"{"access_token":""}"#, errors::EMPTY_ACCESS_TOKEN),
        (r#"{"expires_in":5}"#, errors::EMPTY_ACCESS_TOKEN),
        (
            r#"{"access_token":"has space"}"#,
            errors::TOKEN_NOT_A_HEADER_VALUE,
        ),
        (
            r#"{"access_token":"a\nb"}"#,
            errors::TOKEN_NOT_A_HEADER_VALUE,
        ),
        // The upper bound of 0x21..=0x7e: DEL, escaped or raw, and a non-ASCII character.
        (
            r#"{"access_token":"t\u007f"}"#,
            errors::TOKEN_NOT_A_HEADER_VALUE,
        ),
        (
            "{\"access_token\":\"t\u{7f}\"}",
            errors::TOKEN_NOT_A_HEADER_VALUE,
        ),
        (
            r#"{"access_token":"t\u00e9"}"#,
            errors::TOKEN_NOT_A_HEADER_VALUE,
        ),
        (
            "{\"access_token\":\"t\u{e9}\"}",
            errors::TOKEN_NOT_A_HEADER_VALUE,
        ),
        (
            r#"{"access_token":"t","token_type":"mac"}"#,
            errors::MINT_FAILED,
        ),
        (
            r#"{"access_token":"t","token_type":["Bearer"]}"#,
            errors::MINT_FAILED,
        ),
        (
            r#"{"access_token":"t","token_type":1}"#,
            errors::MINT_FAILED,
        ),
        ("not json", errors::MINT_FAILED),
    ] {
        let io = Script::new(1, "id:sec").reply(200, &[], body);
        let fail = fail_of(mint_with(&io, CLIENT, &Ask::default()));
        assert_eq!(fail.status(), Status::FAILED, "{body}");
        assert_eq!(fail.code(), failed::F_PROTOCOL, "{body}");
        assert_eq!(fail.error(), number, "{body}");
    }
    // A 2xx body stating an error names its plain code; an unreadable one is not echoed.
    for (body, text) in [
        (
            r#"{"error":"bad_refresh_token"}"#,
            "the token endpoint answered no access_token (bad_refresh_token)",
        ),
        (
            r#"{"error":"SECRET MARK"}"#,
            "the token endpoint answered no access_token",
        ),
    ] {
        let io = Script::new(1, "id:sec").reply(200, &[], body);
        let fail = fail_of(mint_with(&io, CLIENT, &Ask::default()));
        assert_eq!(fail.error(), errors::EMPTY_ACCESS_TOKEN, "{body}");
        assert_eq!(fail.text(), text, "{body}");
    }
    // Both ends of the range are a usable bearer value.
    let io = Script::new(1, "id:sec").reply(200, &[], r#"{"access_token":"!~"}"#);
    let answer = mint_with(&io, CLIENT, &Ask::default()).unwrap();
    assert_eq!(credential_text(&answer.token), "!~");
}

#[test]
fn an_outage_states_the_status_and_the_retry_after_as_facts() {
    let io = Script::new(1_000, "id:sec").reply(503, &[("Retry-After", "7")], "busy");
    let fail = fail_of(mint_with(&io, CLIENT, &Ask::default()));
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_UPSTREAM);
    assert_eq!(fail.error(), errors::MINT_FAILED);
    let facts: Vec<(u32, u64)> = fail.facts().collect();
    assert!(facts.contains(&(fact::FACT_RETRY_AFTER_S, 7)));
    assert!(facts.contains(&(fact::FACT_BACKEND_STATUS, 503)));
    // An HTTP-date is its distance from the clock.
    let dated = Script::new(784_111_000, "id:sec").reply(
        429,
        &[("retry-after", "Sun, 06 Nov 1994 08:49:37 GMT")],
        "",
    );
    let fail = fail_of(mint_with(&dated, CLIENT, &Ask::default()));
    assert!(fail
        .facts()
        .any(|f| f == (fact::FACT_RETRY_AFTER_S, 784_111_777 - 784_111_000)));
}

#[test]
fn a_redirect_is_an_upstream_failure_after_one_call() {
    for status in [307, 308] {
        let io = Script::new(1_000, "id:sec").reply(
            status,
            &[("location", "/new-token"), ("retry-after", "7")],
            "",
        );
        let fail = fail_of(mint_with(&io, CLIENT, &Ask::default()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::FAILED, failed::F_UPSTREAM)
        );
        let facts: Vec<_> = fail.facts().collect();
        assert!(facts.contains(&(fact::FACT_BACKEND_STATUS, u64::from(status))));
        assert!(facts.contains(&(fact::FACT_RETRY_AFTER_S, 7)));
        assert_eq!(io.posts().len(), 1);
    }
}

#[test]
fn other_endpoint_errors_are_upstream_failures() {
    for (status, error) in [
        (404, "invalid_grant"),
        (413, "request_too_large"),
        (400, "unsupported_grant_type"),
    ] {
        let body = format!(r#"{{"error":"{error}","error_description":"provider-detail"}}"#);
        let io = Script::new(1_000, "id:sec").reply(status, &[("Retry-After", "17")], &body);
        let fail = fail_of(mint_with(&io, CLIENT, &Ask::default()));
        assert_eq!(
            (fail.status(), fail.code(), fail.error()),
            (Status::FAILED, failed::F_UPSTREAM, errors::MINT_FAILED)
        );
        assert_eq!(
            fail.text(),
            format!("the token endpoint returned an error (status {status}, error {error})")
        );
        assert!(fail
            .facts()
            .any(|f| f == (fact::FACT_BACKEND_STATUS, u64::from(status))));
        assert!(fail.facts().any(|f| f == (fact::FACT_RETRY_AFTER_S, 17)));
        assert_eq!(io.posts().len(), 1);
    }
}

#[test]
fn a_null_token_type_reads_as_absent() {
    let io = Script::new(1, "id:sec").reply(200, &[], r#"{"access_token":"t","token_type":null}"#);
    let answer = mint_with(&io, CLIENT, &Ask::default()).unwrap();
    assert_eq!(answer.token.as_slice(), b"t");
}

#[test]
fn retry_after_accepts_the_obsolete_http_date_forms() {
    // RFC 9110 section 5.6.7: the IMF-fixdate, RFC 850 and asctime forms of one instant.
    let at = 784_111_777;
    for text in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        assert_eq!(
            busbar_plugin_sdk::date::retry_after(text.as_bytes(), at - 7),
            Some(7),
            "{text}"
        );
    }
    // A two-digit year more than 50 years ahead of now is the last century's.
    let in_2026 = 1_780_000_000;
    assert_eq!(
        busbar_plugin_sdk::date::retry_after(b"Saturday, 01-Jan-77 00:00:00 GMT", in_2026),
        Some(0)
    );
    assert_eq!(
        busbar_plugin_sdk::date::retry_after(b"Friday, 01-Jan-27 00:00:00 GMT", in_2026),
        Some(1_798_761_600 - in_2026)
    );
    for text in [
        "Sun, 06-Nov-94 08:49:37 GMT",
        "Sunday, 6-Nov-94 08:49:37 GMT",
        "Sunday, 06-Nov-1994 08:49:37 GMT",
        "Sunday, 06-Xxx-94 08:49:37 GMT",
        "Sun Nov 06 08:49:37 94",
        "Sun Feb 30 08:49:37 1994",
        "Xyz Nov  6 08:49:37 1994",
    ] {
        assert_eq!(
            busbar_plugin_sdk::date::retry_after(text.as_bytes(), 0),
            None,
            "{text}"
        );
    }
}

#[test]
fn retry_after_dates_require_a_four_digit_year() {
    assert_eq!(
        busbar_plugin_sdk::date::retry_after(b"Sat, 01 Jan 2000 00:00:00 GMT", 0),
        Some(946_684_800)
    );
    assert_eq!(
        busbar_plugin_sdk::date::retry_after(b"Sat, 01 Jan 10000 00:00:00 GMT", 0),
        None
    );
}

#[test]
fn retry_after_dates_require_valid_calendar_and_syntax() {
    for (text, now, delay) in [
        ("Tue, 29 Feb 2000 00:00:00 GMT", 951_782_399, 1),
        ("Sat, 31 Dec 2016 23:59:60 GMT", 1_483_228_799, 1),
        ("Wed, 31 Dec 1969 23:59:59 GMT", 1, 0),
    ] {
        assert_eq!(
            busbar_plugin_sdk::date::retry_after(text.as_bytes(), now),
            Some(delay),
            "{text}"
        );
    }
    for text in [
        "Thu, 29 Feb 1900 00:00:00 GMT",
        "Wed, 29 Feb 2023 00:00:00 GMT",
        "Sat, 31 Apr 2021 00:00:00 GMT",
        "Sat, 01 Xxx 2000 00:00:00 GMT",
        "Day, 01 Jan 2000 00:00:00 GMT",
        "Sat 01 Jan 2000 00:00:00 GMT",
        "Sat, 1 Jan 2000 00:00:00 GMT",
        "Sat, 01 Jan 2000\t00:00:00 GMT",
        "Sat, 01 Jan 2000 0:00:00 GMT",
        "Sat, 01 Jan 2000 00:00:00:00 GMT",
        "Sat, 01 Jan 2000 00:00:00 GMT extra",
    ] {
        assert_eq!(
            busbar_plugin_sdk::date::retry_after(text.as_bytes(), 0),
            None,
            "{text}"
        );
    }
}

#[test]
fn an_unreachable_endpoint_is_failed_unavailable_and_carries_the_number() {
    let io = Script::new(1, "id:sec").post_error(NeedErr::Unavailable);
    let fail = fail_of(mint_with(&io, CLIENT, &Ask::default()));
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_UNAVAILABLE);
    assert_eq!(fail.error(), errors::MINT_FAILED);
}

#[test]
fn endpoint_credential_refusals_during_mint_are_provider_failures_during_complete() {
    let binding = connection_cfg(CONNECTION);
    let callback = complete_input("code=c&state=k", STATE);
    for (status, error) in [
        (400, "invalid_client"),
        (401, "invalid_client"),
        (401, "access_denied"),
        (403, "access_denied"),
    ] {
        let body = format!(r#"{{"error":"{error}","error_description":"SECRET-DETAIL"}}"#);
        let mint = Script::new(1, "id:sec").reply(status, &[("retry-after", "86400")], &body);
        let fail = fail_of(mint_with(&mint, CLIENT, &Ask::default()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_DENIED)
        );
        assert!(
            !fail.facts().any(|(k, _)| k == fact::FACT_RETRY_AFTER_S),
            "credential refusal must not carry Retry-After"
        );
        assert_eq!(
            fail.text(),
            format!("the token endpoint refused the request (status {status}, error {error})")
        );

        let complete = Script::new(1, "").reply(status, &[], &body);
        let fail = fail_of(block_on(connect::login(
            &complete,
            binding.connection().unwrap(),
            login_in(kind::LOGIN_COMPLETE, &callback),
        )));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::FAILED, failed::F_UPSTREAM)
        );
        assert_eq!(
            fail.text(),
            format!("the token endpoint returned an error (status {status}, error {error})")
        );
        assert!(fail
            .facts()
            .any(|f| f == (fact::FACT_BACKEND_STATUS, u64::from(status))));
        assert_eq!(complete.posts().len(), 1);
    }
}

#[test]
fn a_shared_mint_with_an_invalid_grant_is_denied() {
    let io = Script::new(1, "id:sec").reply(400, &[], r#"{"error":"invalid_grant"}"#);
    let fail = fail_of(mint_with(&io, CLIENT, &Ask::default()));
    assert_eq!(
        (fail.status(), fail.code(), fail.error()),
        (Status::REFUSED, refused::R_DENIED, errors::MINT_FAILED)
    );
    assert!(
        !fail.facts().any(|(k, _)| k == fact::FACT_BACKEND_STATUS),
        "invalid_grant refusal must omit FACT_BACKEND_STATUS"
    );
}

#[test]
fn a_client_credential_without_a_colon_is_refused_before_any_call() {
    let io = Script::new(1, "no-colon-here");
    let fail = fail_of(mint_with(&io, CLIENT, &Ask::default()));
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(io.posts().is_empty());
    assert!(!fail.text().contains("no-colon-here"));
}

#[test]
fn token_exchange_sends_the_per_call_scope_only_when_one_is_stated() {
    let io = Script::new(1, "subject-token")
        .reply(200, &[], OK_TOKEN)
        .reply(200, &[], OK_TOKEN);
    let mut with_scope = Reply::new();
    with_scope
        .put_text(atag::O_SCOPE, "items.read items.write")
        .unwrap();
    let ask = ask_of(&binding(EXCHANGE), with_scope.as_bytes()).unwrap();
    mint_with(&io, EXCHANGE, &ask).unwrap();
    mint_with(&io, EXCHANGE, &Ask::default()).unwrap();
    let posts = io.posts();
    assert_eq!(
        posts[0].1,
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=subject-token\
         &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
         &requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
         &resource=https%3A%2F%2Fapi.example&scope=items.read%20items.write"
    );
    assert!(!posts[1].1.contains("scope="));
}

#[test]
fn token_exchange_refuses_a_stated_blank_scope_before_io() {
    for scope in ["", " ", " \t\n "] {
        let mut request = Reply::new();
        request.put_text(atag::O_SCOPE, scope).unwrap();
        let ask = ask_of(&binding(EXCHANGE), request.as_bytes()).unwrap();
        let io = Script::new(1, "subject-token").reply(200, &[], OK_TOKEN);

        let fail = fail_of(mint_with(&io, EXCHANGE, &ask));

        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_INVALID),
            "scope {scope:?}"
        );
        assert_eq!(io.secret_reads.load(Ordering::Relaxed), 0);
        assert!(io.posts().is_empty());
    }
}

#[test]
fn scoped_exchange_accepts_only_permissions_within_the_requested_scope() {
    let mut request = Reply::new();
    request.put_text(atag::O_SCOPE, "read write").unwrap();
    let ask = ask_of(&binding(EXCHANGE), request.as_bytes()).unwrap();
    for (issued, accepted) in [
        ("write read", true),
        ("read", true),
        ("read admin", false),
        ("Read", false),
    ] {
        let reply = format!(r#"{{"access_token":"t","scope":"{issued}"}}"#);
        let io = Script::new(1, "s").reply(200, &[], &reply);
        let result = mint_with(&io, EXCHANGE, &ask);
        if accepted {
            assert!(result.is_ok(), "{issued}");
        } else {
            assert_eq!(fail_of(result).code(), failed::F_PROTOCOL);
        }
    }
}

#[test]
fn scoped_exchange_distinguishes_omitted_scope_from_an_unreadable_report() {
    let mut request = Reply::new();
    request.put_text(atag::O_SCOPE, "read").unwrap();
    let ask = ask_of(&binding(EXCHANGE), request.as_bytes()).unwrap();
    let omitted = Script::new(1, "s").reply(200, &[], r#"{"access_token":"t"}"#);
    assert!(mint_with(&omitted, EXCHANGE, &ask).is_ok());
    let null_scope = Script::new(1, "s").reply(200, &[], r#"{"access_token":"t","scope":null}"#);
    assert!(mint_with(&null_scope, EXCHANGE, &ask).is_ok());
    let duplicate = Script::new(1, "s").reply(
        200,
        &[],
        r#"{"access_token":"t","scope":"read","scope":"read"}"#,
    );
    assert_eq!(
        fail_of(mint_with(&duplicate, EXCHANGE, &ask)).code(),
        failed::F_PROTOCOL
    );
    for scope in ["7", r#""""#, r#""  ""#, r#""read  read""#] {
        let reply = format!(r#"{{"access_token":"t","scope":{scope}}}"#);
        let io = Script::new(1, "s").reply(200, &[], &reply);
        assert_eq!(
            fail_of(mint_with(&io, EXCHANGE, &ask)).code(),
            failed::F_PROTOCOL
        );
    }
}

#[test]
fn token_exchange_refuses_an_issued_token_that_is_not_an_access_token() {
    let empty =
        Script::new(1, "s").reply(200, &[], r#"{"access_token":"t","issued_token_type":""}"#);
    assert_eq!(
        fail_of(mint_with(&empty, EXCHANGE, &Ask::default())).code(),
        failed::F_PROTOCOL
    );
    let io = Script::new(1, "s").reply(
        200,
        &[],
        r#"{"access_token":"t","issued_token_type":"urn:ietf:params:oauth:token-type:refresh_token"}"#,
    );
    let fail = fail_of(mint_with(&io, EXCHANGE, &Ask::default()));
    assert_eq!(fail.code(), failed::F_PROTOCOL);
}

const SERVICE_ACCOUNT: &str = r#"{"client_email":"sa@p.iam","private_key":"-----BEGIN PRIVATE KEY-----\nAAEC\nAw==\n-----END PRIVATE KEY-----\n"}"#;

#[test]
fn jwt_bearer_signs_through_the_host_and_posts_the_assertion() {
    let io = Script::new(1_000, SERVICE_ACCOUNT).reply(200, &[], OK_TOKEN);
    mint_with(&io, JWT, &Ask::default()).unwrap();
    let signed = io.signed.lock().unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(
        signed[0].0,
        vec![0, 1, 2, 3],
        "the key is the PEM body's DER"
    );
    let input = String::from_utf8(signed[0].1.clone()).unwrap();
    let (header, claims) = input.split_once('.').unwrap();
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    assert_eq!(
        b64.decode(header).unwrap(),
        br#"{"alg":"RS256","typ":"JWT"}"#
    );
    assert_eq!(
        String::from_utf8(b64.decode(claims).unwrap()).unwrap(),
        r#"{"aud":"https://oauth2.googleapis.com/token","exp":4600,"iat":1000,"iss":"sa@p.iam","scope":"https://www.googleapis.com/auth/cloud-platform"}"#
    );
    let posts = io.posts();
    assert_eq!(posts[0].0, "https://oauth2.googleapis.com/token");
    assert_eq!(
        posts[0].1,
        // The assertion is base64url and dots only, all unreserved: it goes out unencoded. The fake signature
        // [1, 2, 3] is `AQID`.
        format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={input}.AQID"
        )
    );
}

#[test]
fn jwt_bearer_adds_sub_only_when_the_operator_states_one() {
    let with_sub = r#"{"style":"jwt-bearer","credential":{"$secret":1},
        "settings":{"subject":"admin@corp.example","scope":"s1","token_uri":"https://idp.example/t"}}"#;
    let credential = SERVICE_ACCOUNT.replace(
        r#""client_email":"#,
        r#""token_uri":"urn:example:audience","client_email":"#,
    );
    let io = Script::new(1_000, &credential).reply(200, &[], OK_TOKEN);
    open_with(&io, with_sub).unwrap();
    mint_with(&io, with_sub, &Ask::default()).unwrap();
    let input = String::from_utf8(io.signed.lock().unwrap()[0].1.clone()).unwrap();
    use base64::Engine as _;
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input.split_once('.').unwrap().1)
        .unwrap();
    let claims = String::from_utf8(claims).unwrap();
    assert!(claims.contains(r#""scope":"s1""#) && claims.contains(r#""sub":"admin@corp.example""#));
    // The binding's token_uri is dialled; the service account's own stays the audience.
    assert!(claims.contains(r#""aud":"urn:example:audience""#));
    assert_eq!(io.posts()[0].0, "https://idp.example/t");
}

#[test]
fn open_refuses_a_blank_service_account_audience_with_or_without_a_dial_override() {
    let override_dial = JWT.replace(
        r#""settings":{}"#,
        r#""settings":{"token_uri":"https://idp.example/t"}"#,
    );
    for config in [JWT, &override_dial] {
        for audience in ["", r" \t\n"] {
            let credential = SERVICE_ACCOUNT.replace(
                r#""client_email":"#,
                &format!(r#""token_uri":"{audience}","client_email":"#),
            );
            let io = Script::new(1, &credential);
            let fail = fail_of(open_with(&io, config));
            assert_eq!(
                (fail.status(), fail.code()),
                (Status::REFUSED, refused::R_CONFIG)
            );
            assert_eq!(fail.text(), "credential: token_uri must not be blank");
            assert!(io.posts().is_empty() && io.signed.lock().unwrap().is_empty());
        }
    }
}

#[test]
fn open_refuses_unpaired_or_incorrect_private_key_pem_boundaries() {
    for key in [
        r"-----BEGIN PRIVATE KEY-----\nQUJD",
        r"QUJD\n-----END PRIVATE KEY-----",
        r"-----BEGIN RSA PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----",
        r"-----BEGIN PRIVATE KEY-----\nQUJD\n-----END RSA PRIVATE KEY-----",
        r"-----BEGIN ENCRYPTED PRIVATE KEY-----\nQUJD\n-----END ENCRYPTED PRIVATE KEY-----",
        r"-----BEGIN PRIVATE KEY-----\n-----BEGIN SECRET-MARK-----\nQUJD\n-----END PRIVATE KEY-----",
    ] {
        let credential = format!(r#"{{"client_email":"a","private_key":"{key}"}}"#);
        let io = Script::new(1, &credential);
        let fail = fail_of(open_with(&io, JWT));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG)
        );
        assert_eq!(
            fail.text(),
            "credential: the service-account private_key must use matching PRIVATE KEY PEM boundaries"
        );
        assert!(io.posts().is_empty() && io.signed.lock().unwrap().is_empty());
    }
}

#[test]
fn a_legacy_bare_private_key_body_opens_and_passes_the_decoded_bytes_to_the_signer() {
    let credential = r#"{"client_email":"a","private_key":" AAEC\r\n Aw==\n "}"#;
    let io = Script::new(1, credential).reply(200, &[], OK_TOKEN);
    open_with(&io, JWT).unwrap();
    assert!(io.signed.lock().unwrap().is_empty());
    mint_with(&io, JWT, &Ask::default()).unwrap();
    assert_eq!(io.signed.lock().unwrap()[0].0, [0, 1, 2, 3]);
}

const MALFORMED_SERVICE_ACCOUNT_JSON: &str = "credential: service-account JSON is invalid: not a service-account key (\
    the jwt-bearer credential is the service-account JSON with client_email and private_key; a 1.5.5 key-file \
    name is not read as a path: name the file with an explicit file reference, api_key: {file: <path>})";
const MALFORMED_SERVICE_ACCOUNT_BASE64: &str =
    "credential: the service-account private_key does not base64-decode (a stray character, a \
    truncated body or a URL-safe `-` or `_` where `+` or `/` belong)";
const MISSING_SERVICE_ACCOUNT_EMAIL: &str =
    "credential: the service-account JSON names no client_email";
const MALFORMED_SERVICE_ACCOUNT_TOKEN_URI: &str =
    "credential: token_uri must be an http or https URL";

#[test]
fn a_malformed_service_account_is_refused_without_echoing_the_key() {
    for (credential, expected) in [
        (
            r#"{"client_email":"a","private_key":"AQID","token_uri":"relative-token-endpoint"}"#,
            MALFORMED_SERVICE_ACCOUNT_TOKEN_URI,
        ),
        ("not json", MALFORMED_SERVICE_ACCOUNT_JSON),
        (
            r#"{"client_email":"","private_key":"x"}"#,
            MISSING_SERVICE_ACCOUNT_EMAIL,
        ),
        (
            r#"{"client_email":"a","private_key":"-----BEGIN PRIVATE KEY-----\n@@@@\n-----END PRIVATE KEY-----"}"#,
            MALFORMED_SERVICE_ACCOUNT_BASE64,
        ),
        (
            r#"{"client_email":"a","private_key":""}"#,
            "credential: the service-account private_key has no base64 key body",
        ),
    ] {
        let io = Script::new(1, credential);
        let fail = fail_of(mint_with(&io, JWT, &Ask::default()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG)
        );
        assert_eq!(fail.text(), expected);
        assert_eq!(io.secret_reads.load(Ordering::Relaxed), 1);
        assert!(io.posts().is_empty() && io.signed.lock().unwrap().is_empty());
    }
}

/// AUTH-OAUTH-SELFMIGRATE §2 step 3 with LEGACY-KEYFILE-MARKER r1: a credential whose contents are not a
/// service-account key (a `{file:}` reference to a PEM or any non-JSON file, never converted) is refused at the mint
/// `R_CONFIG` "credential: service-account JSON is invalid: not a service-account key", with none of its contents echoed and nothing sent.
#[test]
fn a_credential_that_is_not_a_service_account_key_is_refused_without_echo() {
    for contents in [
        "-----BEGIN PRIVATE KEY-----\nSECRET-MARK\n-----END PRIVATE KEY-----\n",
        "SECRET-MARK",
        r#"{"type":"service_account","private_key":"SECRET-MARK"#,
        r#"{"type":"service_account","private_key":"SECRET-MARK"}"#,
    ] {
        let io = Script::new(1, contents);
        let fail = fail_of(mint_with(&io, JWT, &Ask::default()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG),
            "{contents}"
        );
        assert!(
            fail.text().starts_with(
                "credential: service-account JSON is invalid: not a service-account key"
            ),
            "{contents}: {}",
            fail.text()
        );
        assert!(!fail.text().contains("SECRET-MARK"));
        assert!(io.posts().is_empty());
    }
}

/// A host with a generated service account whose `private_key` PEM wraps 64 unique fixture bytes, not an RSA key (no
/// RSA arithmetic runs here: real RS256 signing is the host's and runs in engine conformance). Its `sign_rs256` is
/// mocked as a deterministic key-bound digest ([`mock_sig`]) of the bytes it is handed, and its token endpoint is a
/// mock authorization server that answers a token only for an assertion whose mock signature matches the fixture
/// bytes and whose claims name the service account. That checks the plugin hands the host the PEM body, decoded, and
/// the exact signing input; it does not check that a real RS256 signer accepts them.
struct RsaHost {
    now: u64,
    secret: SecureVec,
    public_key: Vec<u8>,
    /// The claims of every assertion the endpoint verified, as JSON text.
    verified: Mutex<Vec<String>>,
}

/// The mock endpoint's address: the service account's own `token_uri`.
const RSA_TOKEN_URI: &str = "https://idp.example/token";
const RSA_CLIENT_EMAIL: &str = "generated@test.iam.example";

fn mock_sig(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut a = Vec::with_capacity(key.len() + msg.len() + 1);
    a.extend_from_slice(key);
    a.push(0x00);
    a.extend_from_slice(msg);
    let mut b = Vec::with_capacity(key.len() + msg.len() + 1);
    b.extend_from_slice(msg);
    b.push(0xff);
    b.extend_from_slice(key);
    let mut out = [0_u8; 64];
    out[..32].copy_from_slice(&sha256(&a));
    out[32..].copy_from_slice(&sha256(&b));
    out
}

impl RsaHost {
    fn generate(now: u64) -> RsaHost {
        use base64::Engine as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_KEY: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_KEY.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let mut der = Vec::with_capacity(64);
        der.extend_from_slice(&sha256(&[&b"rsa-fixture-a"[..], &id].concat()));
        der.extend_from_slice(&sha256(&[&b"rsa-fixture-b"[..], &id].concat()));
        let body = base64::engine::general_purpose::STANDARD.encode(&der);
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for line in body.as_bytes().chunks(64) {
            pem.push_str(core::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");

        #[derive(serde::Serialize)]
        struct ServiceAccount<'a> {
            #[serde(rename = "type")]
            kind: &'a str,
            client_email: &'a str,
            private_key: &'a str,
            token_uri: &'a str,
        }
        let json = sonic_rs::to_vec(&ServiceAccount {
            kind: "service_account",
            client_email: RSA_CLIENT_EMAIL,
            private_key: &pem,
            token_uri: RSA_TOKEN_URI,
        })
        .unwrap();
        RsaHost {
            now,
            secret: SecureVec::from(json),
            public_key: der,
            verified: Mutex::new(Vec::new()),
        }
    }
}

impl Io for RsaHost {
    fn now_s(&self) -> u64 {
        self.now
    }

    fn sign_rs256(&self, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, Fail> {
        Ok(mock_sig(pkcs8, msg).to_vec())
    }

    fn random(&self, _: &mut [u8]) -> Result<(), Fail> {
        panic!("a mint draws no random bytes")
    }

    fn sha256(&self, _: &[u8]) -> Result<[u8; 32], Fail> {
        panic!("a mint hashes nothing")
    }

    async fn secret(&self, _handle: SecretHandle) -> Result<SecureVec, NeedErr> {
        Ok(self.secret.clone())
    }

    async fn post(&self, call: &TokenCall<'_>) -> Result<TokenReply, NeedErr> {
        use base64::Engine as _;

        let reply = |status: u16, body: &str| TokenReply {
            status,
            headers: Vec::new(),
            body: SecureVec::from(body.as_bytes()),
        };
        let refused = reply(400, r#"{"error":"invalid_grant"}"#);
        let body = core::str::from_utf8(call.body).unwrap();
        if call.url != RSA_TOKEN_URI
            || form::query_value(body, "grant_type").as_deref()
                != Some("urn:ietf:params:oauth:grant-type:jwt-bearer")
        {
            return Ok(refused);
        }
        let Some(assertion) = form::query_value(body, "assertion") else {
            return Ok(refused);
        };
        let Some((signing_input, signature)) = assertion.rsplit_once('.') else {
            return Ok(refused);
        };
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let Ok(signature) = b64.decode(signature) else {
            return Ok(refused);
        };
        if signature.as_slice() != mock_sig(&self.public_key, signing_input.as_bytes()) {
            return Ok(refused);
        }
        let (header, claims) = signing_input.split_once('.').unwrap();
        assert_eq!(
            b64.decode(header).unwrap(),
            br#"{"alg":"RS256","typ":"JWT"}"#
        );
        let claims = String::from_utf8(b64.decode(claims).unwrap()).unwrap();
        self.verified.lock().unwrap().push(claims);
        Ok(reply(
            200,
            r#"{"access_token":"minted-by-rsa","token_type":"Bearer","expires_in":3599}"#,
        ))
    }
}

/// The end-to-end mint with the mocked host signer ([`RsaHost`]): the plugin reads the generated service account,
/// decodes its PEM body to the bytes the host signs with, and posts an assertion whose mock signature the mock
/// authorization server checks against those bytes before it answers the token.
#[test]
fn a_generated_service_account_mints_a_token_from_a_host_signed_assertion() {
    let host = RsaHost::generate(1_700_000_000);
    let answer = block_on(mint::outbound(&host, &binding(JWT), Ask::default())).unwrap();
    assert_eq!(
        (credential_text(&answer.token), answer.cache_s),
        ("minted-by-rsa", 3_599)
    );
    let verified = host.verified.lock().unwrap();
    assert_eq!(
        verified.len(),
        1,
        "one assertion reached the endpoint and verified"
    );
    assert_eq!(
        verified[0],
        format!(
            r#"{{"aud":"{RSA_TOKEN_URI}","exp":1700003600,"iat":1700000000,"iss":"{RSA_CLIENT_EMAIL}","scope":"https://www.googleapis.com/auth/cloud-platform"}}"#
        )
    );
}

/// The mock endpoint is a real check: an assertion signed by any other key is refused, and so is the mint.
#[test]
fn an_assertion_signed_by_another_key_is_refused_by_the_mock_endpoint() {
    let mut host = RsaHost::generate(1_700_000_000);
    host.public_key = RsaHost::generate(1_700_000_000).public_key;
    let fail = fail_of(block_on(mint::outbound(
        &host,
        &binding(JWT),
        Ask::default(),
    )));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_DENIED)
    );
    assert!(host.verified.lock().unwrap().is_empty());
}

fn connection_pin() -> crate::connect::GrantBinding {
    let b = connection_cfg(CONNECTION);
    crate::connect::GrantBinding::Pinned(crate::connect::Pinned::of(b.connection().unwrap()))
}

fn grant(access: &str, refresh: Option<&str>, expires_at: u64) -> SecureVec {
    Grant {
        access: SecureVec::from(access.as_bytes()),
        refresh: refresh.map(|r| SecureVec::from(r.as_bytes())),
        expires_at,
        scope: None,
    }
    .encode_bound(Some(&connection_pin()))
    .unwrap()
}

fn grant_records(grants: &[&[u8]], min_valid_s: u64) -> Reply {
    let mut reply = Reply::new();
    for &grant in grants {
        reply.put(atag::O_CALLER_GRANT, grant).unwrap();
    }
    reply.put_fact(kind::F_MIN_VALID_S, min_valid_s).unwrap();
    reply
}

fn ask_with(grant: &[u8], min_valid_s: u64) -> Ask {
    let records = grant_records(&[grant], min_valid_s);
    ask_of(&binding(CONNECTION), records.as_bytes()).unwrap()
}

#[test]
fn a_connection_without_a_grant_asks_to_connect() {
    let io = Script::new(1_000, "");
    let fail = fail_of(mint_with(&io, CONNECTION, &Ask::default()));
    assert_eq!(
        (fail.status(), fail.code(), fail.text()),
        (
            Status::REFUSED,
            refused::R_CONNECT_REQUIRED,
            "no connection is held for this upstream"
        )
    );
}

#[test]
fn a_connection_with_an_unreadable_grant_asks_to_connect_again() {
    let records = grant_records(&[b"junk"], 0);
    let garbled = fail_of(ask_of(&binding(CONNECTION), records.as_bytes()));
    assert_eq!(
        (garbled.status(), garbled.code(), garbled.text()),
        (
            Status::REFUSED,
            refused::R_CONNECT_REQUIRED,
            "the held connection could not be read"
        )
    );
}

#[test]
fn other_bindings_ignore_an_unreadable_caller_grant() {
    let records = grant_records(&[b"junk"], 0);
    for config in [CLIENT, JWT, EXCHANGE] {
        let ask = ask_of(&binding(config), records.as_bytes()).unwrap();
        assert!(!ask.has_grant());
    }
}

#[test]
fn prepared_grant_skips_refresh_allocations_on_cache_hit() {
    const DISCOVERED_CONN: &str = r#"{"style":"caller-connection","settings":{"resource":"http://localhost:7001/api","redirect_uri":"https://busbar.example/cb"}}"#;
    let conn_binding = binding(DISCOVERED_CONN);
    let conn = conn_binding.connection().unwrap();
    let grant = sonic_rs::json!({
        "access": "cached-access",
        "refresh": "refresh-secret",
        "expires_at": 1_500,
        "scope": "read",
        "issuer": "https://as.example",
        "resource": "http://localhost:7001/api",
        "token_endpoint": "https://as.example/token",
        "client_id": "conf-1",
        "client_secret": "very-secret-client-credential",
        "auth": "client_secret_basic",
        "redirect_uri": "https://busbar.example/cb",
    });
    let raw = sonic_rs::to_vec(&grant).unwrap();

    match Grant::prepare_outbound(&raw, conn, 1_000, 300).unwrap() {
        crate::connect::PreparedOutcome::Cached { access, cache_s } => {
            assert_eq!(credential_text(&access), "cached-access");
            assert_eq!(cache_s, 500);
        }
        _ => panic!("expected Cached outcome on valid unexpired grant"),
    }

    let ask = Ask::new_at(&conn_binding, None, Some(&raw), 300, 1_000).unwrap();
    let io = Script::new(1_000, "");
    let ans = mint_with(&io, DISCOVERED_CONN, &ask).unwrap();
    assert_eq!(credential_text(&ans.token), "cached-access");
    assert_eq!(ans.cache_s, 500);
    assert!(ans.grant_update.is_none());
    assert!(io.posts().is_empty());

    match Grant::prepare_outbound(&raw, conn, 1_300, 300).unwrap() {
        crate::connect::PreparedOutcome::Refresh(refresh) => {
            let crate::connect::RefreshGrant { grant, binding } = *refresh;
            assert!(grant.access.is_empty());
            assert_eq!(
                grant.refresh.as_deref().map(credential_text),
                Some("refresh-secret")
            );
            assert!(matches!(
                binding,
                Some(crate::connect::GrantBinding::Found(_))
            ));
        }
        _ => panic!("expected Refresh outcome when remaining < min_valid_s"),
    }
}

#[test]
fn a_grant_valid_for_cores_margin_is_presented_as_it_is() {
    for remaining in [300, 400] {
        let io = Script::new(1_000, "");
        let ask = ask_with(&grant("held", Some("r"), 1_000 + remaining), 300);
        let answer = mint_with(&io, CONNECTION, &ask).unwrap();
        assert!(io.posts().is_empty());
        assert_eq!(answer.cache_s, remaining, "the whole remaining lifetime");
        assert!(answer.grant_update.is_none());
        assert_eq!(credential_text(&answer.token), "held");
    }
}

#[test]
fn a_grant_under_cores_margin_is_refreshed_and_the_new_grant_is_answered() {
    let mut io = Script::new(1_000, "").reply(
        200,
        &[],
        r#"{"access_token":"fresh","expires_in":600,"refresh_token":"r2"}"#,
    );
    io.after_post = Some(1_020);
    let ask = ask_with(&grant("old", Some("r1"), 1_200), 300);
    let answer = mint_with(&io, CONNECTION, &ask).unwrap();
    assert_eq!(
        io.posts(),
        vec![(
            "https://as.example/token".to_owned(),
            "grant_type=refresh_token&refresh_token=r1&client_id=cid&resource=https%3A%2F%2Frs.example"
                .to_owned()
        )]
    );
    assert_eq!(
        (credential_text(&answer.token), answer.cache_s),
        ("fresh", 600)
    );
    let records = written(&answer);
    let stored = Grant::decode(
        &records
            .iter()
            .find(|(tag, _)| *tag == atag::GRANT_UPDATE)
            .unwrap()
            .1,
    )
    .unwrap();
    assert_eq!(credential_text(&stored.access), "fresh");
    assert_eq!(stored.refresh.as_deref().map(credential_text), Some("r2"));
    assert_eq!(stored.expires_at, 1_620);
    assert_eq!(
        records.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![atag::SET_HEADER, atag::GRANT_UPDATE, tag::FACT]
    );
}

#[test]
fn a_refresh_keeps_the_old_refresh_token_when_none_is_rotated() {
    let io = Script::new(1_000, "").reply(200, &[], r#"{"access_token":"fresh","expires_in":60}"#);
    let answer = mint_with(
        &io,
        CONNECTION,
        &ask_with(&grant("old", Some("r1"), 900), 300),
    )
    .unwrap();
    assert_eq!(answer.cache_s, 60);
    let stored = Grant::decode(answer.grant_update.as_ref().unwrap()).unwrap();
    assert_eq!(stored.refresh.as_deref().map(credential_text), Some("r1"));
}

#[test]
fn a_dead_refresh_token_or_no_refresh_token_asks_to_connect_again() {
    let revoked = Script::new(1_000, "").reply(400, &[], r#"{"error":"invalid_grant"}"#);
    let fail = fail_of(mint_with(
        &revoked,
        CONNECTION,
        &ask_with(&grant("o", Some("r"), 900), 0),
    ));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_CONNECT_REQUIRED)
    );
    let none = Script::new(1_000, "");
    for (expires_at, min_valid_s) in [(900, 0), (1_200, 300)] {
        let fail = fail_of(mint_with(
            &none,
            CONNECTION,
            &ask_with(&grant("o", None, expires_at), min_valid_s),
        ));
        assert_eq!(
            (fail.status(), fail.code(), fail.text()),
            (
                Status::REFUSED,
                refused::R_CONNECT_REQUIRED,
                "the held connection needs a refresh but holds no refresh token",
            )
        );
    }
    assert!(none.posts().is_empty());
}

#[test]
fn a_refresh_that_cannot_reach_the_server_fails_unavailable() {
    let io = Script::new(1_000, "").post_error(NeedErr::Unavailable);
    let fail = fail_of(mint_with(
        &io,
        CONNECTION,
        &ask_with(&grant("o", Some("r"), 900), 0),
    ));
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_UNAVAILABLE);
    assert_eq!(fail.error(), errors::MINT_FAILED);
    assert_eq!(io.posts().len(), 1);
}

#[test]
fn a_refresh_http_outage_preserves_retry_after() {
    let io = Script::new(1_000, "").reply(502, &[("retry-after", "30")], "");
    let fail = fail_of(mint_with(
        &io,
        CONNECTION,
        &ask_with(&grant("o", Some("r"), 900), 0),
    ));
    assert_eq!(fail.status(), Status::FAILED);
    assert!(fail.facts().any(|f| f == (fact::FACT_RETRY_AFTER_S, 30)));
}

fn login_records(records: &[(u16, &str)]) -> Reply {
    let mut reply = Reply::new();
    for (t, v) in records {
        reply.put_text(*t, v).unwrap();
    }
    reply
}

/// A login request's records as core's typed view walks them (`LoginIn::records`): every record in order,
/// duplicates included, `Malformed` once at a framing fault, which ends the walk.
fn login_walk(bytes: &[u8]) -> Vec<LoginRecord<'_>> {
    let mut walked = Vec::new();
    for rec in Records::new(bytes) {
        let Ok(rec) = rec else {
            walked.push(LoginRecord::Malformed);
            break;
        };
        let b = rec.body;
        walked.push(match rec.tag {
            atag::L_RETURN_TO => LoginRecord::ReturnTo(b),
            atag::L_REDIRECT_URI => LoginRecord::RedirectUri(b),
            atag::L_STATE_KEY => LoginRecord::StateKey(b),
            atag::L_NONCE => LoginRecord::Nonce(b),
            atag::L_CALLBACK_QUERY => LoginRecord::CallbackQuery(b),
            atag::L_STATE => LoginRecord::State(b),
            atag::L_USERNAME => LoginRecord::Username(b),
            atag::L_PASSWORD => LoginRecord::Password(b),
            atag::L_CONNECT => LoginRecord::Connect(b),
            atag::L_SCOPE => LoginRecord::Scope(b),
            atag::L_CHALLENGE => LoginRecord::Challenge(b),
            atag::L_PRIOR_GRANT => LoginRecord::PriorGrant(b),
            _ => LoginRecord::Other,
        });
    }
    walked
}

fn step_of(step: u32) -> Step {
    match step {
        kind::LOGIN_BEGIN => Step::Begin,
        kind::LOGIN_COMPLETE => Step::Complete,
        _ => Step::Credential,
    }
}

/// A login step's input from its request bytes, parsed by the plugin over the typed walk.
fn login_parse_bytes(step: u32, bytes: &[u8]) -> Result<LoginIn, Fail> {
    LoginIn::parse(step_of(step), login_walk(bytes))
}

fn login_parse(step: u32, reply: &Reply) -> Result<LoginIn, Fail> {
    login_parse_bytes(step, reply.as_bytes())
}

fn login_in(step: u32, reply: &Reply) -> LoginIn {
    login_parse(step, reply).unwrap()
}

fn connection_cfg(config: &str) -> Binding {
    binding(config)
}

const HOST_CALLBACK: &str = "https://public.example/cb";

/// BEGIN's code_challenge is S256 of the verifier it drew from the host and sealed in STATE, never core's (retired)
/// L_CODE_CHALLENGE; COMPLETE over that STATE sends exactly that verifier, never core's (retired) L_CODE_VERIFIER,
/// so the token endpoint's S256 check of the sent verifier matches the challenge the authorize URL carried.
#[test]
fn begin_mints_its_own_pkce_pair_and_complete_sends_the_verifier_sealed_in_state() {
    let begin = login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, HOST_CALLBACK),
        (atag::L_STATE_KEY, "state-key"),
        (atag::L_NONCE, "nonce"),
    ]);
    let b = connection_cfg(CONNECTION);
    let first = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let second = first.map(|byte| byte + 128);
    let io = Script::new(5_000, "")
        .draw(first)
        .draw(second)
        .reply(200, &[], OK_TOKEN)
        .reply(200, &[], OK_TOKEN);
    for (index, drawn) in [first, second].into_iter().enumerate() {
        let answer = block_on(connect::login(
            &io,
            b.connection().unwrap(),
            login_in(kind::LOGIN_BEGIN, &begin),
        ))
        .unwrap();
        let LoginAnswer::Redirect { url, state } = answer else {
            panic!("BEGIN answers a redirect");
        };
        // The verifier is the host's 32 drawn bytes, base64url without padding (RFC 7636 section 4.1).
        let verifier = b64url(&drawn);
        assert_eq!(verifier.len(), 43);
        let challenge = b64url(&sha256(verifier.as_bytes()));
        assert_eq!(
            url,
            format!(
                "https://as.example/authorize?response_type=code&client_id=cid\
                 &redirect_uri=https%3A%2F%2Fpublic.example%2Fcb&scope=a%20b&state=state-key\
                 &code_challenge={challenge}&code_challenge_method=S256\
                 &resource=https%3A%2F%2Frs.example"
            )
        );
        let sealed = std::str::from_utf8(&state).unwrap();
        assert_eq!(
            sealed,
            format!(
                r#"{{"issuer":"https://as.example","resource":"https://rs.example","verifier":"{verifier}","scope":"a b"}}"#
            )
        );
        assert_eq!(io.posts().len(), index, "BEGIN calls no endpoint");

        // COMPLETE over the STATE core sealed: the verifier comes only from STATE.
        let input = complete_input("code=the-code&state=state-key", sealed);
        let answer = block_on(connect::login(
            &io,
            b.connection().unwrap(),
            login_in(kind::LOGIN_COMPLETE, &input),
        ))
        .unwrap();
        let LoginAnswer::Grant(grant) = answer else {
            panic!("COMPLETE answers a grant");
        };
        assert_eq!(Grant::decode(&grant).unwrap().scope.as_deref(), Some("a b"));
        let posts = io.posts();
        assert_eq!(posts.len(), index + 1);
        let body = &posts[index].1;
        assert_eq!(
            form::query_value(body, "redirect_uri").as_deref(),
            Some(HOST_CALLBACK)
        );
        let sent = form::query_value(body, "code_verifier").unwrap();
        assert_eq!(sent, verifier);
        let (_, query) = url.split_once('?').unwrap();
        assert_eq!(
            form::query_value(query, "code_challenge").unwrap(),
            b64url(&sha256(sent.as_bytes())),
            "the authorize URL's challenge is S256 of the verifier the token exchange sends"
        );
    }
}

#[test]
fn an_endpoint_query_scope_is_retained_when_the_token_omits_scope() {
    let config = CONNECTION.replace(r#","scopes":["a","b"]"#, "").replace(
        "https://as.example/authorize",
        "https://as.example/authorize?scope=read%20write",
    );
    let begin = login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, HOST_CALLBACK),
        (atag::L_STATE_KEY, "state-key"),
    ]);
    let b = connection_cfg(&config);
    let conn = b.connection().unwrap();
    let io = Script::new(5_000, "")
        .draw([4; 32])
        .reply(200, &[], OK_TOKEN);
    let answer = block_on(connect::login(
        &io,
        conn,
        login_in(kind::LOGIN_BEGIN, &begin),
    ))
    .unwrap();
    let LoginAnswer::Redirect { state, .. } = answer else {
        panic!("BEGIN answers a redirect");
    };
    let input = complete_input("code=the-code", std::str::from_utf8(&state).unwrap());
    let answer = block_on(connect::login(
        &io,
        conn,
        login_in(kind::LOGIN_COMPLETE, &input),
    ))
    .unwrap();
    let LoginAnswer::Grant(grant) = answer else {
        panic!("COMPLETE answers a grant");
    };
    assert_eq!(
        Grant::decode(&grant).unwrap().scope.as_deref(),
        Some("read write")
    );
}

#[test]
fn a_drbg_failure_at_begin_is_failed_and_answers_no_redirect() {
    let begin = login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, "https://busbar.example/cb"),
        (atag::L_STATE_KEY, "state-key"),
    ]);
    let b = connection_cfg(CONNECTION);
    let io = Script::new(1, "").rng_down();
    let fail = fail_of(block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &begin),
    )));
    assert_eq!(fail.status(), Status::FAILED);
    assert!(io.posts().is_empty());
}

#[test]
fn begin_states_the_scope_core_asked_for_and_refuses_without_the_inputs_core_mints() {
    let b = connection_cfg(CONNECTION);
    let io = Script::new(1, "").draw([1; 32]);
    let wanted = login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, "u"),
        (atag::L_STATE_KEY, "k"),
        (atag::L_SCOPE, "only.this"),
    ]);
    let LoginAnswer::Redirect { url, .. } = block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &wanted),
    ))
    .unwrap() else {
        panic!("redirect");
    };
    assert!(url.contains("scope=only.this"));
    let no_state_key = login_records(&[(atag::L_CONNECT, "docs"), (atag::L_REDIRECT_URI, "u")]);
    let fail = fail_of(block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &no_state_key),
    )));
    assert_eq!(fail.code(), refused::R_INVALID);
}

#[test]
fn login_without_l_connect_or_with_a_credential_step_is_unsupported() {
    let b = connection_cfg(CONNECTION);
    let io = Script::new(1, "");
    let plain = login_records(&[(atag::L_REDIRECT_URI, "u")]);
    let fail = fail_of(block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &plain),
    )));
    assert_eq!(fail.code(), refused::R_UNSUPPORTED);
    let fail = fail_of(login_parse(kind::LOGIN_CREDENTIAL, &plain));
    assert_eq!(fail.code(), refused::R_UNSUPPORTED);
}

/// The login input is judged as the legacy parse judged it, walking every record in order before the step: a
/// framing fault, or a redirect URI, state key, scope or callback query that is not UTF-8, refuses R_INVALID
/// (no text) at any step, a credential one included, even after a readable record of the same kind; the STATE
/// and the records this plugin does not read are taken as bytes, unjudged; a record sent twice counts as the last.
#[test]
fn login_input_is_judged_record_by_record_as_the_legacy_parse_judged_it() {
    let steps = [
        kind::LOGIN_BEGIN,
        kind::LOGIN_COMPLETE,
        kind::LOGIN_CREDENTIAL,
    ];
    let invalid = |fail: Fail| {
        assert_eq!(
            (fail.status(), fail.code(), fail.text()),
            (Status::REFUSED, refused::R_INVALID, "")
        );
    };
    let begin = login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, "u"),
        (atag::L_STATE_KEY, "k"),
    ]);
    let bytes = begin.as_bytes();
    for step in steps {
        // The last record without its padding.
        invalid(fail_of(login_parse_bytes(step, &bytes[..bytes.len() - 1])));
    }
    for text in [
        atag::L_REDIRECT_URI,
        atag::L_STATE_KEY,
        atag::L_SCOPE,
        atag::L_CALLBACK_QUERY,
    ] {
        let mut request = login_records(&[(atag::L_CONNECT, "docs"), (text, "fine")]);
        request.put(text, b"\xff").unwrap();
        for step in steps {
            invalid(fail_of(login_parse(step, &request)));
        }
    }
    let mut raw = login_records(&[(atag::L_REDIRECT_URI, "u")]);
    for t in [
        atag::L_CONNECT,
        atag::L_STATE,
        atag::L_RETURN_TO,
        atag::L_NONCE,
        atag::L_USERNAME,
        atag::L_PASSWORD,
    ] {
        raw.put(t, b"\xff").unwrap();
    }
    login_parse(kind::LOGIN_BEGIN, &raw).unwrap();
    login_parse(kind::LOGIN_COMPLETE, &raw).unwrap();
    let fail = fail_of(login_parse(kind::LOGIN_CREDENTIAL, &raw));
    assert_eq!(fail.code(), refused::R_UNSUPPORTED);

    let b = connection_cfg(CONNECTION);
    let io = Script::new(1, "").draw([1; 32]);
    let twice = login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, "first-uri"),
        (atag::L_STATE_KEY, "first-key"),
        (atag::L_SCOPE, "first.scope"),
        (atag::L_REDIRECT_URI, "u"),
        (atag::L_STATE_KEY, "k"),
        (atag::L_SCOPE, "only.this"),
    ]);
    let LoginAnswer::Redirect { url, .. } = block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &twice),
    ))
    .unwrap() else {
        panic!("redirect");
    };
    assert!(
        url.contains("redirect_uri=u&")
            && url.contains("scope=only.this&")
            && url.contains("&state=k&"),
        "{url}"
    );
    assert!(!url.contains("first"), "{url}");
}

fn complete_input(query: &str, state: &str) -> Reply {
    let mut reply = login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, HOST_CALLBACK),
        (atag::L_CALLBACK_QUERY, query),
        (atag::L_NONCE, "n"),
    ]);
    reply.put(atag::L_STATE, state.as_bytes()).unwrap();
    reply
}

/// A verifier as BEGIN mints one: 43 base64url characters.
const STATE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const STATE: &str = r#"{"issuer":"https://as.example","resource":"https://rs.example","verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}"#;

#[test]
fn caller_grant_accounts_for_the_hosts_sealing_bytes() {
    let mut grant = Grant {
        access: SecureVec::from(b"a".as_slice()),
        refresh: None,
        expires_at: 100,
        scope: None,
    };
    let overhead = grant.encode().unwrap().len() - grant.access.len();
    grant.access = SecureVec::from("a".repeat(65_488 - overhead).into_bytes());
    assert_eq!(grant.encode().unwrap().len(), 65_488);
    grant.access.push(b'a').unwrap();
    let fail = fail_of(grant.encode());
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_LIMIT)
    );
}

#[test]
fn complete_exchanges_the_code_with_the_verifier_from_state_and_answers_the_grant() {
    assert!(STATE.contains(STATE_VERIFIER));
    let io = Script::new(5_000, "").reply(
        200,
        &[],
        r#"{"access_token":"acc","refresh_token":"ref","expires_in":3600,"scope":"a b"}"#,
    );
    let b = connection_cfg(CONNECTION);
    let input = complete_input("code=the-code&state=k&iss=https%3A%2F%2Fas.example", STATE);
    let answer = block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_COMPLETE, &input),
    ))
    .unwrap();
    assert_eq!(
        io.posts(),
        vec![(
            "https://as.example/token".to_owned(),
            "grant_type=authorization_code&code=the-code&redirect_uri=https%3A%2F%2Fpublic.example%2Fcb\
             &client_id=cid&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk\
             &resource=https%3A%2F%2Frs.example"
                .to_owned()
        )]
    );
    let LoginAnswer::Grant(blob) = answer else {
        panic!("COMPLETE answers the grant");
    };
    let held = Grant::decode(&blob).unwrap();
    assert_eq!(credential_text(&held.access), "acc");
    assert_eq!(held.refresh.as_deref().map(credential_text), Some("ref"));
    assert_eq!(
        (held.expires_at, held.scope.as_deref()),
        (8_600, Some("a b"))
    );
}

#[test]
fn complete_checks_state_and_issuer_and_classifies_callback_errors() {
    let b = connection_cfg(CONNECTION);
    let io = Script::new(1, "");
    let run = |query: &str, state: &str| {
        fail_of(block_on(connect::login(
            &io,
            b.connection().unwrap(),
            login_in(kind::LOGIN_COMPLETE, &complete_input(query, state)),
        )))
    };
    let foreign_iss = run("code=c&iss=https%3A%2F%2Fevil.example", STATE);
    assert_eq!(
        (foreign_iss.status(), foreign_iss.code()),
        (Status::REFUSED, kind::SECURITY_CHECK)
    );
    let foreign_state = run(
        "code=c",
        r#"{"issuer":"https://as.example","resource":"https://other.example","verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}"#,
    );
    assert_eq!(foreign_state.code(), kind::SECURITY_CHECK);
    let no_state = run("code=c", "not json");
    assert_eq!(no_state.code(), kind::SECURITY_CHECK);
    // A STATE that holds no verifier (core's L_CODE_VERIFIER is never a substitute), or one this plugin did not
    // mint, fails the state check before anything is sent.
    let no_verifier = run(
        "code=c",
        r#"{"issuer":"https://as.example","resource":"https://rs.example"}"#,
    );
    assert_eq!(
        (no_verifier.status(), no_verifier.code()),
        (Status::REFUSED, kind::SECURITY_CHECK)
    );
    for verifier in [
        "",
        "short",
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX",
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk=",
        "dBjftJeZ4CVP+mB92K27uhbUJU1p1r/wW1gFWFOEjXk",
    ] {
        let bad = run(
            "code=c",
            &format!(
                r#"{{"issuer":"https://as.example","resource":"https://rs.example","verifier":"{verifier}"}}"#
            ),
        );
        assert_eq!(bad.code(), kind::SECURITY_CHECK, "verifier {verifier:?}");
    }
    for (error, named) in [
        ("%FF", "unreadable"),
        ("access_denied", "access_denied"),
        ("provider_specific", "provider_specific"),
    ] {
        let refusal = run(&format!("error={error}&state=k"), STATE);
        assert_eq!(
            (refusal.status(), refusal.code()),
            (Status::REFUSED, refused::R_DENIED)
        );
        assert!(refusal.text().contains(named));
    }
    for error in [
        "invalid_request",
        "unauthorized_client",
        "unsupported_response_type",
        "invalid_scope",
        "invalid_target",
        "invalid_authorization_details",
        "server_error",
        "temporarily_unavailable",
    ] {
        let failure = run(
            &format!("error={error}&error_description=provider-detail&state=k"),
            STATE,
        );
        assert_eq!(
            (failure.status(), failure.code()),
            (Status::FAILED, failed::F_UPSTREAM),
            "{error}"
        );
        assert_eq!(
            failure.text(),
            format!("the authorization server could not complete the connection ({error})")
        );
    }
    let no_code = run("state=k", STATE);
    assert_eq!(no_code.code(), refused::R_INVALID);
    assert!(
        io.posts().is_empty(),
        "nothing was sent before the checks held"
    );
}

#[test]
fn complete_rejects_an_unusable_authorization_code_as_a_security_check() {
    let io = Script::new(1, "").reply(400, &[], r#"{"error":"invalid_grant"}"#);
    let binding = connection_cfg(CONNECTION);
    let callback = complete_input("code=code&state=k", STATE);
    let fail = fail_of(block_on(connect::login(
        &io,
        binding.connection().unwrap(),
        login_in(kind::LOGIN_COMPLETE, &callback),
    )));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, kind::SECURITY_CHECK)
    );
}

#[test]
fn oauth_endpoint_rejects_url_user_information_without_echoing_it() {
    for url in [
        "https://user@issuer.example/t",
        "https://:password@issuer.example/t",
    ] {
        assert_eq!(
            crate::config::oauth_endpoint(url),
            Err("must not include URL user information")
        );
    }
    assert!(crate::config::oauth_endpoint("https://issuer.example/t?contact=a@b").is_ok());
}

#[test]
fn complete_checks_the_issuer_before_attributing_declined_consent() {
    let io = Script::new(1, "");
    let b = connection_cfg(CONNECTION);
    let input = complete_input(
        "error=access_denied&state=k&iss=https%3A%2F%2Flogin.other-provider.example",
        STATE,
    );
    let fail = fail_of(block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_COMPLETE, &input),
    )));
    assert_eq!(
        (fail.status(), fail.code(), fail.text()),
        (
            Status::REFUSED,
            kind::SECURITY_CHECK,
            "the authorization response names an issuer other than the configured one",
        )
    );
    assert!(io.posts().is_empty());
}

#[test]
fn complete_reports_an_authorization_server_outage_with_its_retry_after() {
    let io = Script::new(1, "").reply(503, &[("retry-after", "12")], "");
    let b = connection_cfg(CONNECTION);
    let fail = fail_of(block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_COMPLETE, &complete_input("code=c", STATE)),
    )));
    assert_eq!(fail.status(), Status::FAILED);
    assert!(fail.facts().any(|f| f == (fact::FACT_RETRY_AFTER_S, 12)));
}

#[test]
fn complete_preserves_the_host_policy_refusal() {
    let io = Script::new(1, "").post_error(NeedErr::Denied);
    let b = connection_cfg(CONNECTION);
    let fail = fail_of(block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(
            kind::LOGIN_COMPLETE,
            &complete_input("code=c&state=k", STATE),
        ),
    )));
    assert_eq!(
        (fail.status(), fail.code(), fail.error()),
        (Status::REFUSED, refused::R_DENIED, errors::MINT_FAILED)
    );
    assert_eq!(fail.text(), "core refused the step");
    assert!(fail.facts().next().is_none());
    assert_eq!(io.posts().len(), 1);
}

#[test]
fn every_style_declares_what_it_consumes() {
    let flags: Vec<(&str, Option<Consumes>)> =
        Style::ALL.iter().map(|s| (s.word(), s.flags())).collect();
    assert_eq!(
        flags,
        vec![
            ("jwt-bearer", None),
            ("oauth-client-credentials", None),
            ("token-exchange", Some(Consumes::SCOPE)),
            (
                "caller-connection",
                Some(Consumes::CALLER.and(Consumes::CHALLENGE))
            ),
        ]
    );
}

#[test]
fn legacy_shared_keys_a_style_does_not_read_are_dropped_with_a_report_line_each() {
    let bag = r#"{"style":"token-exchange","credential":{"$secret":2},"settings":{
        "token_url":"https://sts.example/t","resource":"r","scope":"s","subject":"x","token_uri":null}}"#;
    let settled = migrate::settle(bag.as_bytes()).unwrap();
    assert!(settled.changed);
    assert_eq!(
        settled.notes,
        vec![
            "settings.scope: not used by the token-exchange style; dropped",
            "settings.subject: not used by the token-exchange style; dropped",
        ]
    );
    assert_eq!(
        String::from_utf8(settled.canonical.clone()).unwrap(),
        r#"{"style":"token-exchange","credential":{"$secret":2},"settings":{"token_url":"https://sts.example/t","resource":"r"}}"#
    );
    // The canonical bag is a fixed point: nothing more is converted.
    let again = migrate::settle(&settled.canonical).unwrap();
    assert!(!again.changed && again.notes.is_empty());
    assert_eq!(again.canonical, settled.canonical);
}

#[test]
fn an_absent_settings_object_becomes_empty() {
    let settled = migrate::settle(br#"{"style":"jwt-bearer","credential":{"$secret":1}}"#).unwrap();
    assert!(settled.changed);
    assert_eq!(
        String::from_utf8(settled.canonical).unwrap(),
        r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{}}"#
    );
}

#[test]
fn http_endpoint_settings_require_an_authority_and_ignore_scheme_case() {
    let endpoint = "https://idp.example/token";
    for valid in [
        endpoint,
        "HTTPS://idp.example/token",
        "hTtP://[::1]:8080/token?tenant=example",
        "https://192.0.513:0/token",
    ] {
        let configured = binding(&CLIENT.replace(endpoint, valid));
        assert_eq!(configured.endpoints(), vec![valid]);
    }
    for invalid in [
        "https://idp.example/token#fragment",
        "https://?tenant=example",
        "https:///idp.example/token",
        "https:idp.example/token",
        "https://idp.example/to ken",
        "https://:443/token",
        "https://idp.example:70000/token",
        "https://192.0.2.256/token",
    ] {
        let config = CLIENT.replace(endpoint, invalid);
        let fail = fail_of(migrate::settle(config.as_bytes()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG)
        );
        assert!(fail.text().contains("settings.token_url"));
    }
}

#[test]
fn a_bag_in_no_known_shape_is_refused_naming_the_field_and_no_value() {
    for (bag, names) in [
        (r#"{"token_url":"https://x.example/t"}"#, "config"),
        (r#"{"settings":{}}"#, "style"),
        (r#"{"style":"basic"}"#, "style"),
        (r#"{"style":"jwt-bearer","settings":{}}"#, "credential"),
        (
            r#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{}}"#,
            "token_url",
        ),
        (
            r#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{"token_url":"ftp://x"}}"#,
            "token_url",
        ),
        (
            r#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{"token_url":"https://x.example/t","resource":"r"}}"#,
            "resource",
        ),
        (
            r#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{"token_url":"https://x.example/t","max_response_bytes":5}}"#,
            "max_response_bytes",
        ),
        (
            r#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{"token_url":"https://x.example/t","max_response_bytes":1023}}"#,
            "max_response_bytes",
        ),
        (
            r#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{"token_url":"https://x.example/t","max_response_bytes":1048577}}"#,
            "max_response_bytes",
        ),
        (
            r#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{"typo_key":"SECRET-VALUE"}}"#,
            "settings",
        ),
        (r#"[1]"#, "config"),
        (r#"null"#, "config"),
    ] {
        let fail = fail_of(migrate::settle(bag.as_bytes()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG),
            "{bag}"
        );
        assert!(fail.text().contains(names), "{bag}: {}", fail.text());
        assert!(!fail.text().contains("SECRET-VALUE"));
    }
}

#[test]
fn a_connection_scope_list_refuses_blank_entries() {
    let field = r#","scopes":["a","b"]"#;
    for optional in ["", r#","scopes":null"#, r#","scopes":[]"#] {
        let configured = binding(&CONNECTION.replace(field, optional));
        assert!(configured.connection().unwrap().scopes.is_empty());
    }
    for blank in [r#","scopes":[""]"#, r#","scopes":["a"," "]"#] {
        let configured = CONNECTION.replace(field, blank);
        let fail = fail_of(migrate::settle(configured.as_bytes()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG)
        );
        assert!(fail.text().contains("settings.scopes"));
    }
}

#[test]
fn a_service_account_scope_can_be_omitted_but_cannot_be_blank() {
    let Binding::Jwt(without_scope) = binding(JWT) else {
        panic!("expected a jwt-bearer binding");
    };
    assert_eq!(without_scope.scope, None);

    let blank_scope = JWT.replace(r#""settings":{}"#, r#""settings":{"scope":" "}"#);
    let fail = fail_of(migrate::settle(blank_scope.as_bytes()));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_CONFIG)
    );
    assert!(fail.text().contains("settings.scope"));
}

/// The engine's validation contract (config_validation_application: deferred_oauth_credential_does_not_hide_invalid_endpoint_settings,
/// endpoint_userinfo_is_refused_without_echoing_credentials): a token endpoint is judged before any credential is
/// read; a missing one says "no `token_url`", a foreign scheme "must use http or https", plaintext toward a host
/// that is not loopback "must use https", and userinfo is refused; each refusal names the host and never the
/// userinfo. Plaintext http toward loopback stays admitted here (core's acceptance judges that dial).
#[test]
fn a_token_endpoint_is_refused_naming_its_host_and_never_its_userinfo() {
    let bag = |url: &str| {
        format!(
            r#"{{"style":"oauth-client-credentials","credential":{{"$secret":1}},"settings":{{"token_url":"{url}"}}}}"#
        )
    };
    let missing = fail_of(migrate::settle(
        br#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{}}"#,
    ));
    assert!(
        missing.text().contains("no `token_url`"),
        "{}",
        missing.text()
    );
    for (url, words, host) in [
        (
            "http://login.example.com/token",
            "must use https",
            "login.example.com",
        ),
        ("http://10.0.0.5:9/token", "must use https", "10.0.0.5"),
        (
            "foreign://login.example.com/token",
            "must use http or https",
            "login.example.com",
        ),
        (
            "ftp://svcuser:hunter2@login.example.com/token",
            "userinfo",
            "login.example.com",
        ),
        (
            "https://svcuser:hunter2@login.example.com/token",
            "userinfo",
            "login.example.com",
        ),
        (
            "http://svcuser:hunter2@login.example.com/token",
            "userinfo",
            "login.example.com",
        ),
        (
            "https://svcuser:hunter2@169.254.169.254/token",
            "userinfo",
            "169.254.169.254",
        ),
    ] {
        let fail = fail_of(migrate::settle(bag(url).as_bytes()));
        assert_eq!(fail.code(), refused::R_CONFIG, "{url}");
        let text = fail.text();
        assert!(
            text.contains("token_url") && text.contains(words),
            "{url}: {text}"
        );
        assert!(text.contains(host), "{url}: {text}");
        assert!(
            !text.contains("hunter2") && !text.contains("svcuser"),
            "{url}: {text}"
        );
    }
    for url in [
        "https://login.example.com/token",
        "http://127.0.0.1:8080/token",
        "http://localhost/token",
        "http://[::1]:9/token",
    ] {
        assert!(migrate::settle(bag(url).as_bytes()).is_ok(), "{url}");
    }
}

#[test]
fn a_connection_is_a_public_client_and_takes_no_credential() {
    let with_credential = CONNECTION.replace(
        r#""style":"caller-connection""#,
        r#""style":"caller-connection","credential":{"$secret":1}"#,
    );
    let fail = fail_of(migrate::settle(with_credential.as_bytes()));
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().contains("credential"));
    let missing_issuer = CONNECTION.replace(r#""issuer":"https://as.example","#, "");
    let fail = fail_of(migrate::settle(missing_issuer.as_bytes()));
    assert!(fail.text().contains("issuer"));
}

#[test]
fn a_connection_authorization_endpoint_accepts_a_query_and_refuses_a_fragment() {
    let endpoint = "https://as.example/authorize";
    let with_query = "https://as.example/authorize?tenant=example";
    let configured = binding(&CONNECTION.replace(endpoint, with_query));
    assert_eq!(
        configured.connection().unwrap().authorization_endpoint,
        with_query
    );

    for name in [
        "client%5fid",
        "scope",
        "state",
        "response_type",
        "redirect_uri",
        "code_challenge",
        "code_challenge_method",
        "resource",
    ] {
        let colliding = CONNECTION.replace(endpoint, &format!("{endpoint}?{name}=fixed"));
        let fail = fail_of(migrate::settle(colliding.as_bytes()));
        assert_eq!(fail.code(), refused::R_CONFIG);
        assert!(fail.text().contains("query repeats a login parameter"));
    }
    let with_fragment = CONNECTION.replace(endpoint, "https://as.example/authorize#consent");
    let fail = fail_of(migrate::settle(with_fragment.as_bytes()));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_CONFIG)
    );
    assert!(fail.text().contains("settings.authorization_endpoint"));
}

#[test]
fn a_connection_allows_one_fixed_scope_when_it_configures_no_scopes() {
    let endpoint = "https://as.example/authorize";
    let field = r#","scopes":["a","b"]"#;
    for no_scopes in ["", r#","scopes":null"#, r#","scopes":[]"#] {
        let config = CONNECTION.replace(field, no_scopes);
        let fixed_scope = "https://as.example/authorize?scope=read";
        let configured = binding(&config.replace(endpoint, fixed_scope));
        assert_eq!(
            configured.connection().unwrap().authorization_endpoint,
            fixed_scope
        );

        let duplicate = config.replace(
            endpoint,
            "https://as.example/authorize?scope=read&scop%65=write",
        );
        let fail = fail_of(migrate::settle(duplicate.as_bytes()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG)
        );
        assert!(fail.text().contains("query repeats a login parameter"));

        let blank = config.replace(endpoint, "https://as.example/authorize?scope=");
        let fail = fail_of(migrate::settle(blank.as_bytes()));
        assert_eq!(fail.code(), refused::R_CONFIG);
        assert!(fail.text().contains("a fixed scope must not be blank"));
    }
}

#[test]
fn a_fixed_endpoint_scope_refuses_a_login_asking_for_another_and_states_what_was_sent() {
    let config = CONNECTION.replace(r#","scopes":["a","b"]"#, "").replace(
        "https://as.example/authorize",
        "https://as.example/authorize?scope=read",
    );
    let b = connection_cfg(&config);
    let begin = |scope: &str| {
        login_records(&[
            (atag::L_CONNECT, "docs"),
            (atag::L_REDIRECT_URI, HOST_CALLBACK),
            (atag::L_STATE_KEY, "state-key"),
            (atag::L_SCOPE, scope),
        ])
    };
    let io = Script::new(5_000, "").draw([4; 32]);
    let fail = fail_of(block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &begin("write")),
    )));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_INVALID)
    );
    // The same scope asked for is sent once, by the endpoint, and recorded.
    let io = Script::new(5_000, "").draw([4; 32]);
    let LoginAnswer::Redirect { url, state } = block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &begin("read")),
    ))
    .unwrap() else {
        panic!("BEGIN answers a redirect");
    };
    assert_eq!(url.matches("scope=").count(), 1, "{url}");
    assert!(std::str::from_utf8(&state)
        .unwrap()
        .contains(r#""scope":"read""#));
}

#[test]
fn a_discovered_issuer_pin_with_a_query_and_a_dotted_metadata_document_are_refused() {
    let discovered = r#"{"style":"caller-connection","settings":{"resource":"https://rs.example/api","redirect_uri":"https://busbar.example/cb"}}"#;
    let with = |extra: &str| {
        discovered.replace(
            r#""redirect_uri":"https://busbar.example/cb""#,
            &format!(r#""redirect_uri":"https://busbar.example/cb",{extra}"#),
        )
    };
    let fail = fail_of(migrate::settle(
        with(r#""issuer":"https://as.example/t?x=1""#).as_bytes(),
    ));
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().contains("settings.issuer"), "{}", fail.text());
    binding(&with(r#""issuer":"https://as.example/t""#));

    for url in [
        "https://busbar.example/oauth/../client.json",
        "https://busbar.example/./client.json",
        "https://busbar.example/oauth/%2E%2e/client.json",
    ] {
        let fail = fail_of(migrate::settle(
            with(&format!(r#""client_id_metadata_document":"{url}""#)).as_bytes(),
        ));
        assert_eq!(fail.code(), refused::R_CONFIG, "{url}");
        assert!(fail.text().contains("client_id_metadata_document"), "{url}");
    }
    binding(&with(
        r#""client_id_metadata_document":"https://busbar.example/oauth/client.json""#,
    ));
}

#[test]
fn a_connection_accepts_only_the_query_response_mode() {
    let endpoint = "https://as.example/authorize";
    let query_mode = "https://as.example/authorize?tenant=a&response%5Fmode=qu%65ry&tenant=b";
    let configured = binding(&CONNECTION.replace(endpoint, query_mode));
    assert_eq!(
        configured.connection().unwrap().authorization_endpoint,
        query_mode
    );

    for query in [
        "response_mode=fragment",
        "response%5Fmode=form%5Fpost",
        "response_mode=",
    ] {
        let unsupported = CONNECTION.replace(endpoint, &format!("{endpoint}?{query}"));
        let fail = fail_of(migrate::settle(unsupported.as_bytes()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG)
        );
        assert!(fail.text().contains("response_mode must be query"));
    }

    let duplicate = CONNECTION.replace(
        endpoint,
        "https://as.example/authorize?response_mode=query&response%5Fmode=query",
    );
    let fail = fail_of(migrate::settle(duplicate.as_bytes()));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_CONFIG)
    );
    assert!(fail.text().contains("query repeats a login parameter"));
}

#[test]
fn the_form_encodes_everything_outside_the_unreserved_set() {
    let form = Form::new()
        .pair("a b", "x&y=z")
        .pair_opt("skipped", None)
        .pair("u", "~-._é");
    assert_eq!(form.bytes(), b"a%20b=x%26y%3Dz&u=~-._%C3%A9");
    assert_eq!(
        form::query_value("?a=1&b=two%20words+more&c", "b").as_deref(),
        Some("two words more")
    );
    assert_eq!(form::query_value("a=1", "z"), None);
    assert_eq!(
        form::with_query("https://h/p", "q=1").unwrap(),
        "https://h/p?q=1"
    );
    assert_eq!(
        form::with_query("https://h/p?x=1", "q=1").unwrap(),
        "https://h/p?x=1&q=1"
    );
    assert!(form::with_query("https://h/p?client%5Fid=x", "client_id=x").is_none());
}

#[test]
fn credential_results_keep_the_shared_sdk_custody_type() {
    use busbar_plugin_sdk::secure::SecureVec;

    let token = token::parse(br#"{"access_token":"a\u0062c","refresh_token":"r\u0031"}"#).unwrap();
    let access: SecureVec = token.access;
    let refresh: SecureVec = token.refresh.unwrap();
    assert_eq!(access.as_slice(), b"abc");
    assert_eq!(refresh.as_slice(), b"r1");

    let held =
        Grant::decode(br#"{"access":"a\u0062c","refresh":"r\u0031","expires_at":42}"#).unwrap();
    let blob: SecureVec = held.encode().unwrap();
    assert_eq!(
        blob.as_slice(),
        br#"{"access":"abc","refresh":"r1","expires_at":42}"#
    );
    let access: SecureVec = held.access;
    let refresh: SecureVec = held.refresh.unwrap();
    assert_eq!(access.as_slice(), b"abc");
    assert_eq!(refresh.as_slice(), b"r1");
}

#[test]
fn a_form_retains_every_encoded_byte_across_repeated_growth() {
    let secret = "é&= ".repeat(2_048);
    let form = Form::new().pair("secret", &secret).pair("tail", "kept");
    let expected = format!("secret={}&tail=kept", "%C3%A9%26%3D%20".repeat(2_048));
    assert_eq!(form.bytes(), expected.as_bytes());
}

#[test]
fn incomplete_escaped_credentials_refuse_without_echoing_material() {
    let io = Script::new(
        1,
        r#"{"client_email":"a","private_key":"PRIVATE\nKEY","token_uri":3}"#,
    );
    let fail = fail_of(mint_with(&io, JWT, &Ask::default()));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_CONFIG)
    );
    assert!(!fail.text().contains("PRIVATE"));
    assert!(io.posts().is_empty());
    assert!(Grant::decode(br#"{"access":"SECRET\u0031","expires_at":"wrong"}"#).is_none());
}

// LEGACY-KEYFILE-MARKER r2 with AUTH-OAUTH-SELFMIGRATE §2: the 1.5.5 key-file conversion, driven through `open`'s own
// steps over the scripted host.

/// The marked 1.5.5 binding as `open` receives it on the migrating open (bound: the credential is a handle).
const JWT_MARKED: &str = r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{},
    "$migrated":{"legacy":["/credential"]}}"#;

/// `open` over a scripted host: the instance `config` opens as, and the report lines of its conversion.
fn open_with<I: Io>(io: &I, config: &str) -> Result<(crate::OAuth, Vec<String>), Fail> {
    let mut oauth = crate::OAuth::settle(config.as_bytes())?;
    block_on(oauth.prepare(io))?;
    let notes = core::mem::take(&mut oauth.migrated.notes);
    Ok((oauth, notes))
}

#[test]
fn the_1_5_5_classification_of_a_marked_credential() {
    use migrate::{classify, KeyText};
    for (resolved, want) in [
        (&b" \r\n{\"type\":\"service_account\"}"[..], KeyText::Inline),
        (b"/abs/key.json", KeyText::KeyFile("/abs/key.json")),
        (b" key.json ", KeyText::KeyFile(" key.json ")),
        (b"key.json\r\n", KeyText::KeyFile("key.json")),
        (b"key.json\n\r\n\r", KeyText::KeyFile("key.json")),
        // Only the trailing run is the resolver's: leading and inner CR/LF are kept.
        (b"\nkey.json", KeyText::KeyFile("\nkey.json")),
        (b"key\r\n.json", KeyText::KeyFile("key\r\n.json")),
        // An inline JSON that is not UTF-8 stays the mint's refusal.
        (b" {\xff", KeyText::Inline),
    ] {
        assert_eq!(classify(resolved).unwrap(), want, "{resolved:?}");
    }
    for empty in [&b""[..], b"\r\n", b"\n\r\n"] {
        let fail = fail_of(classify(empty));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG)
        );
        assert_eq!(fail.text(), "credential: empty");
    }
    let fail = fail_of(classify(b"/abs/\xffSECRET-MARK"));
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().starts_with("credential: "));
    assert!(!fail.text().contains("SECRET-MARK"));
    // A bare base64 key body is key material, never written out as a file reference.
    let encoded_key = format!("MIIEvgIBADANBgkqhkiG9w0BAQEFAASC{}", "QUFB".repeat(100));
    let fail = fail_of(classify(encoded_key.as_bytes()));
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(!fail.text().contains("MIIE"));
    let long_path = format!("/keys/{}.json", "a".repeat(400));
    assert_eq!(
        classify(long_path.as_bytes()).unwrap(),
        KeyText::KeyFile(&long_path)
    );
}

#[test]
fn a_marked_key_file_path_converts_and_the_instance_waits_for_the_restart() {
    for (path, file) in [
        ("/abs/key.json", r#""/abs/key.json""#),
        (" key.json ", r#"" key.json ""#),
        ("\nkey.json", r#""\nkey.json""#),
        (r#"/keys/"sa".json"#, r#""/keys/\"sa\".json""#),
    ] {
        let io = Script::new(1_000, path);
        let (oauth, notes) = open_with(&io, JWT_MARKED).unwrap();
        let settled = String::from_utf8(
            oauth
                .converted()
                .map(<[u8]>::to_vec)
                .expect("the converted bag"),
        )
        .unwrap();
        assert_eq!(
            settled,
            format!(r#"{{"style":"jwt-bearer","credential":{{"file":{file}}},"settings":{{}}}}"#)
        );
        assert!(!settled.contains("$migrated"));
        assert_eq!(notes, vec![migrate::KEY_FILE_NOTE]);
        let fail = fail_of(oauth.serving());
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG)
        );
        assert_eq!(
            fail.text(),
            "credential: converted to a file reference; restart to load it"
        );
        assert!(io.posts().is_empty() && io.signed.lock().unwrap().is_empty());
    }
}

/// A marked inline key is not converted: the slot is unchanged, so `open` answers no CONFIG (core settles the bag
/// as bound, its marker stripped, #432), and it mints.
#[test]
fn a_marked_inline_key_is_not_converted_and_mints() {
    let io = Script::new(1_000, &format!(" \r\n{SERVICE_ACCOUNT}")).reply(200, &[], OK_TOKEN);
    let (oauth, notes) = open_with(&io, JWT_MARKED).unwrap();
    assert!(
        oauth.converted().is_none(),
        "dropping core's marker is not a change: no CONFIG is answered"
    );
    assert!(notes.is_empty());
    assert_eq!(
        io.secret_reads.load(Ordering::Relaxed),
        1,
        "opening uses one secret read for classification and validation"
    );
    let answer = block_on(mint::outbound(
        &io,
        oauth.serving().unwrap(),
        Ask::default(),
    ))
    .unwrap();
    assert_eq!(credential_text(&answer.token), "tok");
}

#[test]
fn a_marked_empty_credential_is_refused_without_echo() {
    for empty in ["", "\r\n"] {
        let fail = fail_of(open_with(&Script::new(1, empty), JWT_MARKED));
        assert_eq!(
            (fail.status(), fail.code(), fail.text()),
            (Status::REFUSED, refused::R_CONFIG, "credential: empty")
        );
    }
}

/// PM ruling (security): without the marker nothing is classified, so key bytes never reach the settled bag. A
/// path-like or non-JSON credential is never converted: `open` refuses it (1.5.5 refused it at boot), echoing
/// nothing, and the mint refuses it the same way.
#[test]
fn an_unmarked_credential_is_never_converted_and_a_non_key_is_refused_at_open_and_at_the_mint() {
    for resolved in [
        "/abs/key.json",
        "-----BEGIN PRIVATE KEY-----\nSECRET-MARK\n-----END PRIVATE KEY-----\n",
        "",
    ] {
        let io = Script::new(1, resolved);
        let fail = fail_of(open_with(&io, JWT));
        assert_eq!(fail.code(), refused::R_CONFIG, "{resolved:?}");
        assert!(fail
            .text()
            .starts_with("credential: service-account JSON is invalid: not a service-account key"));
        assert!(fail.text().contains("api_key: {file: <path>}"));
        assert!(!fail.text().contains("SECRET-MARK") && !fail.text().contains("/abs/key.json"));
        let fail = fail_of(block_on(mint::outbound(&io, &binding(JWT), Ask::default())));
        assert_eq!(fail.code(), refused::R_CONFIG, "{resolved:?}");
        assert!(fail
            .text()
            .starts_with("credential: service-account JSON is invalid: not a service-account key"));
        assert!(!fail.text().contains("SECRET-MARK"));
        assert!(io.posts().is_empty());
    }
}

#[test]
fn a_marker_this_plugin_cannot_honour_is_refused_naming_it() {
    for bag in [
        r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{},"$migrated":{"legacy":["/settings/scope"]}}"#,
        r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{},"$migrated":{"legacy":[]}}"#,
        r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{},"$migrated":{"legacy":["/credential","/credential"]}}"#,
        r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{},"$migrated":{"legacy":"/credential"}}"#,
        r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{},"$migrated":{"legacy":["/credential"],"other":1}}"#,
        r#"{"style":"jwt-bearer","credential":{"$secret":1},"settings":{},"$migrated":[]}"#,
        r#"{"style":"oauth-client-credentials","credential":{"$secret":1},"settings":{"token_url":"https://idp.example/t"},"$migrated":{"legacy":["/credential"]}}"#,
    ] {
        let fail = fail_of(migrate::settle(bag.as_bytes()));
        assert_eq!(fail.code(), refused::R_CONFIG, "{bag}");
        assert!(
            fail.text().starts_with("$migrated"),
            "{bag}: {}",
            fail.text()
        );
    }
}

#[test]
fn only_a_marked_jwt_bearer_credential_is_classified() {
    // Each unmarked credential reads like a 1.5.5 key-file path and is otherwise well formed for its style.
    for (config, resolved) in [
        (CLIENT, "/abs/key.json:client-secret"),
        (EXCHANGE, "/abs/key.json"),
        (CONNECTION, "/abs/key.json"),
    ] {
        let io = Script::new(1, resolved);
        let (oauth, notes) = open_with(&io, config).unwrap();
        assert!(oauth.converted().is_none() && notes.is_empty(), "{config}");
        assert!(oauth.serving().is_ok(), "{config}");
    }
    // An unmarked jwt-bearer path is not converted: it is not a service-account JSON, so `open` refuses it.
    let fail = fail_of(open_with(&Script::new(1, "/abs/key.json"), JWT));
    assert!(fail
        .text()
        .starts_with("credential: service-account JSON is invalid: not a service-account key"));
}

/// 1.5.5 refused a malformed provider credential at boot (`egress_auth::*::build`): `open` judges the credential
/// as the mint reads it, with one SECRET read and no call or signature, echoing none of it.
#[test]
fn open_judges_the_credential_as_the_mint_reads_it() {
    const MALFORMED_CLIENT_PAIR: &str =
        "credential: an oauth-client-credentials credential is `client_id:client_secret`";
    for (config, resolved, expected) in [
        (CLIENT, "no-colon-SECRET-MARK", MALFORMED_CLIENT_PAIR),
        (CLIENT, ":SECRET-MARK", MALFORMED_CLIENT_PAIR),
        (CLIENT, "SECRET-MARK:", MALFORMED_CLIENT_PAIR),
        (
            JWT,
            r#"{"client_email":"a@b","private_key":"SECRET-MARK"}"#,
            MALFORMED_SERVICE_ACCOUNT_BASE64,
        ),
        (
            JWT,
            r#"{"client_email":"","private_key":"AAEC"}"#,
            MISSING_SERVICE_ACCOUNT_EMAIL,
        ),
        (
            JWT,
            r#"{"client_email":" \t ","private_key":"AAEC"}"#,
            MISSING_SERVICE_ACCOUNT_EMAIL,
        ),
        (
            JWT,
            r#"{"client_email":"a","private_key":"AQID","token_uri":"relative-SECRET-MARK"}"#,
            MALFORMED_SERVICE_ACCOUNT_TOKEN_URI,
        ),
        (
            JWT,
            r#"{"client_email":"a","private_key":"AQID","token_uri":"https://idp.example/token#SECRET-MARK"}"#,
            "credential: token_uri must not contain a URL fragment",
        ),
        (JWT, "client-id:SECRET-MARK", MALFORMED_SERVICE_ACCOUNT_JSON),
    ] {
        let io = Script::new(1, resolved);
        let fail = fail_of(open_with(&io, config));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG),
            "{resolved}"
        );
        assert_eq!(fail.text(), expected);
        assert_eq!(io.secret_reads.load(Ordering::Relaxed), 1);
        assert!(io.posts().is_empty() && io.signed.lock().unwrap().is_empty());
    }
    for (config, resolved) in [(CLIENT, "id:sec:ret"), (JWT, SERVICE_ACCOUNT)] {
        let io = Script::new(1, resolved);
        let (oauth, notes) = open_with(&io, config).unwrap();
        assert!(oauth.converted().is_none() && notes.is_empty(), "{config}");
        assert_eq!(io.secret_reads.load(Ordering::Relaxed), 1);
        assert!(io.posts().is_empty() && io.signed.lock().unwrap().is_empty());
    }
}

/// The whole path with the mocked host signer ([`RsaHost`]): the 1.5.5 first boot converts the marked key-file name
/// and does not mint; core writes the bag back (no marker) and restarts; the restarted boot binds the file reference
/// to a handle again, resolves it to the generated service account, converts nothing, and mints a token from an
/// assertion whose mock signature the mock authorization server checks against the service account's key bytes.
#[test]
fn a_converted_key_file_mints_with_the_generated_key_after_the_restart() {
    let first = Script::new(1_700_000_000, "/abs/key.json");
    let (converted, _) = open_with(&first, JWT_MARKED).unwrap();
    assert!(converted.serving().is_err());
    let written = String::from_utf8(converted.converted().map(<[u8]>::to_vec).unwrap()).unwrap();
    // Core's binder replaces the reference at D_SECRET_PATH `/credential` with its handle, as on every open.
    let rebound = written.replace(r#"{"file":"/abs/key.json"}"#, r#"{"$secret":1}"#);
    assert_eq!(
        rebound, JWT,
        "the written bag names the file and carries no marker"
    );
    let restarted = RsaHost::generate(1_700_000_000);
    let (oauth, notes) = open_with(&restarted, &rebound).unwrap();
    assert!(oauth.converted().is_none() && notes.is_empty());
    let answer = block_on(mint::outbound(
        &restarted,
        oauth.serving().unwrap(),
        Ask::default(),
    ))
    .unwrap();
    assert_eq!(credential_text(&answer.token), "minted-by-rsa");
    assert_eq!(restarted.verified.lock().unwrap().len(), 1);
}

#[test]
fn verifier_schema_and_parser_treat_null_outbound_members_as_absent() {
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};
    let config = br#"{"verify":{"issuer":"as","jwks_url":"https://as.example/keys"},"style":null,"settings":null,"credential":null}"#;
    assert!(migrate::settle(config).is_ok());
    let schema: sonic_rs::Value = sonic_rs::from_str(crate::SCHEMA).unwrap();
    let verifier = schema
        .get("oneOf")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|shape| {
            shape
                .get("required")
                .and_then(|r| r.get(0))
                .and_then(|v| v.as_str())
                == Some("verify")
        })
        .unwrap();
    let properties = verifier.get("properties").unwrap();
    for name in ["style", "settings", "credential"] {
        assert_eq!(
            properties.get(name).unwrap().get("type").unwrap().as_str(),
            Some("null")
        );
    }
}

/// LEGACY-KEYFILE-MARKER r2 (W06 change, 2026-11-17): core runs no D_SCHEMA validator, so on the one marked open the
/// plugin's own schema must admit core's `"$migrated": {"legacy": [<JSON pointer>…]}`, and only beside the
/// jwt-bearer style.
#[test]
fn the_schema_admits_the_core_marker_only_beside_jwt_bearer() {
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};
    let schema: sonic_rs::Value = sonic_rs::from_str(crate::SCHEMA).expect("the schema is JSON");
    let marker = schema
        .get("properties")
        .and_then(|p| p.get("$migrated"))
        .expect("the schema declares $migrated");
    assert_eq!(marker.get("type").and_then(|v| v.as_str()), Some("object"));
    assert_eq!(
        marker
            .get("required")
            .and_then(|r| r.as_array())
            .map(|r| r.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()),
        Some(vec!["legacy"])
    );
    assert_eq!(
        marker.get("additionalProperties").and_then(|v| v.as_bool()),
        Some(false)
    );
    let legacy = marker
        .get("properties")
        .and_then(|p| p.get("legacy"))
        .expect("$migrated.legacy is declared");
    assert_eq!(legacy.get("type").and_then(|v| v.as_str()), Some("array"));
    assert_eq!(legacy.get("minItems").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(legacy.get("maxItems").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(
        legacy.get("uniqueItems").and_then(|v| v.as_bool()),
        Some(true)
    );
    let items = legacy.get("items").expect("its items are declared");
    assert_eq!(items.get("type").and_then(|v| v.as_str()), Some("string"));
    assert_eq!(
        items.get("format").and_then(|v| v.as_str()),
        Some("json-pointer")
    );
    assert_eq!(
        items.get("const").and_then(|v| v.as_str()),
        Some("/credential")
    );
    // Only beside jwt-bearer: a bag that carries the marker must name that style.
    assert_eq!(
        schema
            .get("if")
            .and_then(|i| i.get("required"))
            .and_then(|r| r.get(0))
            .and_then(|v| v.as_str()),
        Some("$migrated")
    );
    let then = schema.get("then").expect("the marker has a then clause");
    assert!(
        then.get("required")
            .and_then(|r| r.as_array())
            .is_some_and(|r| r.iter().any(|v| v.as_str() == Some("style"))),
        "the marker requires a style"
    );
    assert_eq!(
        then.get("properties")
            .and_then(|p| p.get("style"))
            .and_then(|s| s.get("const"))
            .and_then(|v| v.as_str()),
        Some("jwt-bearer")
    );
}

#[test]
fn every_style_declares_required_settings_in_its_schema_and_root_schema() {
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};
    let root: sonic_rs::Value = sonic_rs::from_str(crate::SCHEMA).unwrap();
    let branch0 = &root["oneOf"].as_array().unwrap()[0];
    let rules = branch0["allOf"].as_array().unwrap();
    for (style, required_keys) in [
        (Style::ClientCredentials, vec!["token_url"]),
        (Style::TokenExchange, vec!["token_url", "resource"]),
        (Style::Connection, vec!["resource", "redirect_uri"]),
    ] {
        let style_schema: sonic_rs::Value = sonic_rs::from_str(style.settings_schema()).unwrap();
        assert_eq!(
            style_schema.get("type").and_then(|v| v.as_str()),
            Some("object"),
            "{}",
            style.word()
        );
        let style_req: Vec<&str> = style_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(style_req, required_keys, "{}", style.word());
        for key in &required_keys {
            let prop = &style_schema["properties"][*key];
            assert_eq!(prop["type"].as_str(), Some("string"));
            assert_eq!(prop["minLength"].as_u64(), Some(1));
        }

        let rule = rules
            .iter()
            .find(|r| r["if"]["properties"]["style"]["const"].as_str() == Some(style.word()))
            .expect("root schema enforces style settings rule");
        let root_settings = &rule["then"]["properties"]["settings"];
        assert_eq!(root_settings["type"].as_str(), Some("object"));
        let root_req: Vec<&str> = root_settings["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(root_req, required_keys, "root {}", style.word());
    }
}

#[test]
fn open_refuses_a_service_accounts_own_plaintext_token_uri_off_loopback() {
    let with_uri = |uri: &str| {
        SERVICE_ACCOUNT.replace(
            r#""client_email":"#,
            &format!(r#""token_uri":"{uri}","client_email":"#),
        )
    };
    for uri in ["http://idp.example/token", "http://10.0.0.5:8080/token"] {
        let io = Script::new(1, &with_uri(uri));
        let fail = fail_of(open_with(&io, JWT));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG),
            "{uri}"
        );
        assert_eq!(
            fail.text(),
            "credential: token_uri must use https: plaintext http is allowed only toward loopback",
            "{uri}"
        );
        assert!(io.posts().is_empty() && io.signed.lock().unwrap().is_empty());
    }
    for uri in [
        "http://127.0.0.1/token",
        "http://localhost:8080/token",
        "https://idp.example/token",
    ] {
        let io = Script::new(1, &with_uri(uri));
        open_with(&io, JWT).unwrap_or_else(|f| panic!("{uri}: {}", f.text()));
    }
}

#[test]
fn complete_says_an_undecodable_code_is_unreadable_and_an_absent_one_is_missing() {
    let b = connection_cfg(CONNECTION);
    let io = Script::new(1, "");
    let run = |query: &str| {
        fail_of(block_on(connect::login(
            &io,
            b.connection().unwrap(),
            login_in(kind::LOGIN_COMPLETE, &complete_input(query, STATE)),
        )))
    };
    let unreadable = run("code=%FF%FE&state=k");
    assert_eq!(unreadable.code(), refused::R_INVALID);
    assert_eq!(
        unreadable.text(),
        "the authorization response carries an unreadable code"
    );
    for query in ["state=k", "code=&state=k"] {
        let absent = run(query);
        assert_eq!(absent.code(), refused::R_INVALID, "{query}");
        assert_eq!(
            absent.text(),
            "the authorization response carries no code",
            "{query}"
        );
    }
    assert!(io.posts().is_empty());
}

#[test]
fn complete_refuses_a_repeated_empty_or_unreadable_issuer_as_a_security_check() {
    let b = connection_cfg(CONNECTION);
    let io = Script::new(1, "");
    for query in [
        "code=c&iss=a&iss=a",
        "code=c&iss=%zz",
        "code=c&iss=",
        "code=c&iss=https%3A%2F%2Fas.example&iss=https%3A%2F%2Fas.example",
    ] {
        let fail = fail_of(block_on(connect::login(
            &io,
            b.connection().unwrap(),
            login_in(kind::LOGIN_COMPLETE, &complete_input(query, STATE)),
        )));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, kind::SECURITY_CHECK),
            "{query}"
        );
    }
    assert!(io.posts().is_empty());
}

#[test]
fn begin_with_a_blank_scope_falls_back_to_the_configured_scopes() {
    let b = connection_cfg(CONNECTION);
    let io = Script::new(1, "").draw([1; 32]);
    let blank = login_records(&[
        (atag::L_CONNECT, "docs"),
        (atag::L_REDIRECT_URI, "u"),
        (atag::L_STATE_KEY, "k"),
        (atag::L_SCOPE, "  "),
    ]);
    let LoginAnswer::Redirect { url, .. } = block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_BEGIN, &blank),
    ))
    .unwrap() else {
        panic!("redirect");
    };
    assert!(url.contains("&scope=a%20b&"), "{url}");
}

#[test]
fn a_mint_reads_the_bound_handle_and_a_failed_secret_read_fails_the_mint() {
    for config in [
        CLIENT.replace(r#""$secret":1"#, r#""$secret":7"#),
        JWT.replace(r#""$secret":1"#, r#""$secret":7"#),
    ] {
        let mut io = Script::new(1, "id:sec");
        io.secret_down = true;
        let fail = fail_of(block_on(mint::outbound(
            &io,
            &binding(&config),
            Ask::default(),
        )));
        let denied = Fail::from(NeedErr::Denied);
        assert_eq!(
            (fail.status(), fail.code()),
            (denied.status(), denied.code()),
            "{config}"
        );
        assert_eq!(*io.secret_handles.lock().unwrap(), [7], "{config}");
        assert!(io.posts().is_empty(), "{config}");
    }
}

/// D_ERRORS states exactly the numbers `docs/diagnostics.json` documents for this plugin (C-ERRORS).
#[test]
fn the_declared_error_numbers_are_the_documented_ones() {
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};
    let catalog: sonic_rs::Value =
        sonic_rs::from_slice(include_bytes!("../../docs/diagnostics.json"))
            .expect("a diagnostics catalog");
    let documented: Vec<u16> = catalog
        .as_array()
        .expect("a list of entries")
        .iter()
        .filter(|entry| entry.get("plugin").and_then(|p| p.as_str()) == Some("oauth"))
        .filter_map(|entry| entry.get("number").and_then(|n| n.as_u64()))
        .map(|n| u16::try_from(n).expect("a u16 error number"))
        .collect();
    assert_eq!(crate::ERRORS, documented.as_slice());
}

/// A jwt-bearer assertion's audience is the service account's own `token_uri`, else the configured `token_uri`, and
/// only then Google's.
#[test]
fn jwt_bearer_audience_falls_back_to_the_configured_token_uri_before_googles() {
    use base64::Engine as _;
    let config = JWT.replace(
        r#""settings":{}"#,
        r#""settings":{"token_uri":"https://idp.example/t"}"#,
    );
    let io = Script::new(1_000, SERVICE_ACCOUNT).reply(200, &[], OK_TOKEN);
    mint_with(&io, &config, &Ask::default()).unwrap();
    let input = String::from_utf8(io.signed.lock().unwrap()[0].1.clone()).unwrap();
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input.split_once('.').unwrap().1)
        .unwrap();
    let claims = String::from_utf8(claims).unwrap();
    assert!(
        claims.contains(r#""aud":"https://idp.example/t""#),
        "{claims}"
    );
    assert_eq!(io.posts()[0].0, "https://idp.example/t");
}

/// `grant`, holding `scope`.
fn scoped_grant(access: &str, refresh: Option<&str>, expires_at: u64, scope: &str) -> SecureVec {
    Grant {
        access: SecureVec::from(access.as_bytes()),
        refresh: refresh.map(|r| SecureVec::from(r.as_bytes())),
        expires_at,
        scope: Some(scope.to_owned()),
    }
    .encode_bound(Some(&connection_pin()))
    .unwrap()
}

/// RFC 6749 section 6: a refresh answer that states no scope grants the scope already held, which the new grant
/// keeps; one that states a scope replaces it.
#[test]
fn a_refresh_that_states_no_scope_keeps_the_held_grants_scope() {
    for (answer, want) in [
        (r#"{"access_token":"fresh","expires_in":60}"#, "a b"),
        (
            r#"{"access_token":"fresh","expires_in":60,"scope":"a"}"#,
            "a",
        ),
    ] {
        let io = Script::new(1_000, "").reply(200, &[], answer);
        let ask = ask_with(&scoped_grant("old", Some("r1"), 1_010, "a b"), 300);
        let refreshed = mint_with(&io, CONNECTION, &ask).unwrap();
        let stored = Grant::decode(refreshed.grant_update.as_deref().unwrap()).unwrap();
        assert_eq!(stored.scope.as_deref(), Some(want), "{answer}");
        assert_eq!(credential_text(&stored.access), "fresh");
    }
}

#[test]
fn configured_connection_pins_server_and_refuses_reconfigured_grants() {
    let io = Script::new(5_000, "").reply(
        200,
        &[],
        r#"{"access_token":"acc","refresh_token":"ref","expires_in":3600,"scope":"a b"}"#,
    );
    let b = connection_cfg(CONNECTION);
    let input = complete_input("code=the-code&state=k&iss=https%3A%2F%2Fas.example", STATE);
    let LoginAnswer::Grant(blob) = block_on(connect::login(
        &io,
        b.connection().unwrap(),
        login_in(kind::LOGIN_COMPLETE, &input),
    ))
    .unwrap() else {
        panic!("COMPLETE answers a grant");
    };
    let (_, decoded_binding) = Grant::decode_bound(&blob).unwrap();
    assert!(matches!(
        decoded_binding,
        Some(crate::connect::GrantBinding::Pinned(ref p))
            if p.issuer == "https://as.example"
                && p.resource == "https://rs.example"
                && p.token_endpoint == "https://as.example/token"
    ));

    // Reconfiguring any of issuer, token_endpoint, or resource forces reconnection without leaking the token.
    for (from, to) in [
        (
            r#""issuer":"https://as.example""#,
            r#""issuer":"https://other-as.example""#,
        ),
        (
            r#""token_endpoint":"https://as.example/token""#,
            r#""token_endpoint":"https://evil.example/token""#,
        ),
        (
            r#""resource":"https://rs.example""#,
            r#""resource":"https://other-rs.example""#,
        ),
    ] {
        let reconfigured = CONNECTION.replace(from, to);
        let ask = ask_of(
            &binding(&reconfigured),
            grant_records(&[&blob], 0).as_bytes(),
        )
        .unwrap();
        let probe = Script::new(5_100, "");
        let fail = fail_of(mint_with(&probe, &reconfigured, &ask));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONNECT_REQUIRED),
            "reconfigured {from} -> {to}"
        );
        assert!(probe.posts().is_empty());
    }

    // A legacy unpinned grant blob is also refused rather than presented to a configured upstream.
    let unpinned = Grant {
        access: SecureVec::from(b"legacy".as_slice()),
        refresh: Some(SecureVec::from(b"r".as_slice())),
        expires_at: 9_000,
        scope: None,
    }
    .encode()
    .unwrap();
    let ask = ask_with(&unpinned, 0);
    let probe = Script::new(5_100, "");
    let fail = fail_of(mint_with(&probe, CONNECTION, &ask));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::REFUSED, refused::R_CONNECT_REQUIRED)
    );
    assert!(probe.posts().is_empty());
}
