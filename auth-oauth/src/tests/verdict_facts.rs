// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The verdict facts of an external access token (E01: VF_AUDIENCE, VF_BOUND, VF_LIVE_UNTIL), judged by an
//! access-token verifier over keys it holds: synthetic P-256 key fixtures (the authorization server's and the
//! client's DPoP key) whose signatures are a deterministic key-bound mock ([`TestCrypto`]) standing in for the host's
//! `verify`; real ES256 verification runs in engine conformance.
//!
//! A sender-constrained token (RFC 9449) answers VF_BOUND only with a valid proof; the same token with no proof, or
//! a proof for another URL, key or token, is refused, never admitted without the fact. An audience is answered as
//! the opaque text the token carries.

use std::sync::atomic::{AtomicU64, Ordering};

use busbar_plugin_sdk::auth::{self as kind, tag as atag, ReplayRec};
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{CryptoErr, Key, Sig};
use busbar_plugin_sdk::need::need::NeedErr;
use busbar_plugin_sdk::records::{tag, FactRec, FactTextRec, Full, Records, Reply, Writer};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{Deny, Header};
use busbar_plugin_sdk::types::Status;

use super::{b64url, block_on, fail_of, mock_sig, sha256};
use crate::access::{self, Headers, Live, Request, Resource, Verdict};
use crate::config::{AccessCfg, Instance};
use crate::io::{KeysIo, TokenReply};
use crate::jwks::JwkSet;
use crate::migrate;

const NOW: u64 = 1_700_000_000;
const ISSUER: &str = "https://as.example";
const AUDIENCE: &str = "https://rs.example/api";
const VERIFIER: &str =
    r#"{"verify":{"issuer":"https://as.example","jwks_url":"https://as.example/jwks"}}"#;

/// The host's signature check and digest, stood in for with a deterministic key-bound MAC (ES256 only: the keys
/// here are P-256 uncompressed points; real cryptographic verification runs in engine conformance).
struct TestCrypto;

impl access::Crypto for TestCrypto {
    fn verify(
        &self,
        sig: Sig,
        key: Key<'_>,
        msg: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr> {
        match (sig, key) {
            (Sig::Es256, Key::EcPoint(point)) => Ok(signature == mock_sig(point, msg).as_slice()),
            _ => Err(CryptoErr::Unavailable),
        }
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr> {
        Ok(sha256(data))
    }
}

/// One synthetic P-256 key fixture (65-byte uncompressed SEC1 point), unique per call.
struct Signer {
    point: [u8; 65],
}

impl Signer {
    fn new() -> Signer {
        static NEXT_SIGNER: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_SIGNER.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let mut point = [0_u8; 65];
        point[0] = 0x04;
        point[1..33].copy_from_slice(&sha256(&[&b"es256-fixture-x"[..], &id].concat()));
        point[33..65].copy_from_slice(&sha256(&[&b"es256-fixture-y"[..], &id].concat()));
        Signer { point }
    }

    /// The public point's coordinates, base64url.
    fn xy(&self) -> (String, String) {
        (b64url(&self.point[1..33]), b64url(&self.point[33..65]))
    }

    fn jwk(&self) -> String {
        let (x, y) = self.xy();
        format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}"}}"#)
    }

    /// RFC 7638: SHA-256 of the required members in lexicographic order.
    fn thumbprint(&self) -> String {
        let (x, y) = self.xy();
        b64url(&sha256(
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#).as_bytes(),
        ))
    }

    fn jws(&self, header: &str, payload: &str) -> String {
        let input = format!(
            "{}.{}",
            b64url(header.as_bytes()),
            b64url(payload.as_bytes())
        );
        let signature = mock_sig(&self.point, input.as_bytes());
        format!("{input}.{}", b64url(&signature))
    }
}

/// The authorization server's key set holding `signer` under kid `as-1`.
fn key_set(signer: &Signer) -> JwkSet {
    let (x, y) = signer.xy();
    let body = format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"as-1","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}]}}"#
    );
    JwkSet::parse(body.as_bytes()).unwrap()
}

#[test]
fn encryption_only_jwks_parses_as_an_empty_signing_set() {
    let body = br#"{"keys":[{
        "kty":"EC","crv":"P-256","kid":"enc-1","use":"enc","alg":"ECDH-ES",
        "x":"-ll9VU6oRaPb8bACjOEVKzOSXyJhCLbROdvsLIFHJcY",
        "y":"N5zXav9y8ReaefM6sqckx9lK6Oy0W5sOGKbOBuj5W30"
    }]}"#;
    let set = JwkSet::parse(body).unwrap();
    assert!(set.keys.is_empty());
    assert_eq!(set.skipped, 1);
    assert!(set.contains_kid("enc-1"));
    assert!(!set.contains_kid("unknown"));
}

const RSA_MODULUS: &str = concat!(
    "rkRzxM3wwHpbRBE2RgH9QK132L29Mg8wk2J3x2B-",
    "wPwxufInwPYMlKCeY715RfngfI8Zh9tLeDPSIJgmDGY-weJeq5aES18pP0fJo8sMWQkbGEY3a",
    "Vkas8A5STXsOv20cp9VMTd6N0myfdjP6WuXey3LgxlGbP4CMVRK41EGO9a_sK0hqQzueV1MLv",
    "CRaBryHo7QDp1kLt8yfpbgq_HiYRBQHZF-vhNznOdzPjPKZ-",
    "72fVOYoSpqmsp7r2F34CdKgIZLl2sDpYTSqZoNBgRBF6Pqle5PGDUjYyJWSDsBMXZVCbeOkuV",
    "sCJ4aZbEFDAJpn_O_RcCmSgXRpEN82hxWrw",
);

#[test]
fn rsa_oaep_jwks_preserves_encryption_key_identifiers() {
    for (alg, kid) in [("RSA-OAEP-384", "oaep-384"), ("RSA-OAEP-512", "oaep-512")] {
        let body = format!(
            r#"{{"keys":[{{"kty":"RSA","use":"enc","alg":"{alg}","kid":"{kid}","n":"{RSA_MODULUS}","e":"AQAB"}}]}}"#
        );
        let set = JwkSet::parse(body.as_bytes()).unwrap_or_else(|why| panic!("{alg}: {why}"));
        assert!(set.keys.is_empty(), "{alg}");
        assert_eq!(set.skipped, 1, "{alg}");
        assert!(set.contains_kid(kid), "{alg}");
    }
}

#[test]
fn encryption_algorithm_alone_identifies_an_encryption_key() {
    let body = format!(
        r#"{{"keys":[{{"kty":"RSA","alg":"RSA-OAEP-256","kid":"enc","n":"{RSA_MODULUS}","e":"AQAB"}}]}}"#
    );
    let set = JwkSet::parse(body.as_bytes()).unwrap();
    assert!(set.keys.is_empty());
    assert!(set.contains_kid("enc"));
}

#[test]
fn rsa_public_key_requires_an_odd_exponent_in_range() {
    for exponent in ["AA", "AQ", "Ag", RSA_MODULUS] {
        let body = format!(
            r#"{{"keys":[{{"kty":"RSA","use":"enc","n":"{RSA_MODULUS}","e":"{exponent}"}}]}}"#
        );
        assert!(JwkSet::parse(body.as_bytes()).is_err());
    }
}

#[test]
fn rsa_public_jwk_refuses_private_member_names() {
    let public = format!(r#"{{"kty":"RSA","n":"{RSA_MODULUS}","e":"AQAB"}}"#);
    let jwk = sonic_rs::from_str(&public).unwrap();
    assert!(crate::jwks::public_key(&jwk).is_ok());

    for name in ["p", "q", "dp", "dq", "qi", "oth"] {
        let entry = format!(r#"{{"kty":"RSA","n":"{RSA_MODULUS}","e":"AQAB","{name}":null}}"#);
        let jwk = sonic_rs::from_str(&entry).unwrap();
        assert_eq!(
            crate::jwks::public_key(&jwk).unwrap_err(),
            "the key carries private or symmetric material",
            "{name}"
        );
    }
}

#[test]
fn malformed_signing_operations_do_not_make_keyless_selection_ambiguous() {
    let fields = format!(r#""kty":"RSA","n":"{RSA_MODULUS}","e":"AQAB""#);
    for operations in [
        r#"["verify","verify"]"#,
        r#"["verify",null]"#,
        r#"["verify","encrypt"]"#,
        "null",
    ] {
        let body = format!(
            r#"{{"keys":[{{{fields},"key_ops":["verify"]}},{{{fields},"use":"sig","key_ops":{operations}}}]}}"#
        );
        let set = JwkSet::parse(body.as_bytes()).unwrap();
        assert_eq!(set.keys.len(), 1);
        assert_eq!(set.skipped, 1);
    }
}

#[test]
fn signing_jwks_skips_keys_with_unusable_algorithm_metadata() {
    let (x, y) = Signer::new().xy();
    let entry = |alg| {
        format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}","use":"sig","alg":"{alg}"}}"#)
    };
    for alg in ["RS256", "unsupported"] {
        let body = format!(r#"{{"keys":[{}]}}"#, entry(alg));
        assert_eq!(
            JwkSet::parse(body.as_bytes()).unwrap_err(),
            "the key set holds no usable signing key",
            "{alg}"
        );
    }
    let body = format!(
        r#"{{"keys":[{},{},{}]}}"#,
        entry("ES256"),
        entry("RS256"),
        entry("unsupported")
    );
    let set = JwkSet::parse(body.as_bytes()).unwrap();
    assert_eq!(set.keys.len(), 1);
    assert_eq!(set.skipped, 2);
}

#[test]
fn signing_key_declarations_limit_verification_for_embedded_keys() {
    use crate::jwks::{signing_key, Alg};

    for (declaration, verifies) in [
        ("", true),
        (r#","alg":"RS256","use":"sig","key_ops":["verify"]"#, true),
        (r#","alg":"PS256""#, false),
        (r#","alg":false"#, false),
        (r#","use":"enc""#, false),
        (r#","key_ops":["wrapKey"]"#, false),
    ] {
        let entry = format!(r#"{{"kty":"RSA","n":"{RSA_MODULUS}","e":"AQAB"{declaration}}}"#);
        let key = sonic_rs::from_str(&entry).unwrap();
        assert_eq!(
            signing_key(&key).is_ok_and(|(key, _)| key.fits(Alg::Rs256)),
            verifies,
            "{declaration}"
        );
    }
}

#[test]
fn jwt_payload_encoding_defaults_to_true_and_requires_a_boolean_true_override() {
    for (header, encoded) in [
        ("{}", true),
        (r#"{"b64":true}"#, true),
        (r#"{"b64":false}"#, false),
        (r#"{"b64":"true"}"#, false),
        (r#"{"b64":null}"#, false),
    ] {
        let compact = format!("{}.e30.", b64url(header.as_bytes()));
        assert_eq!(
            crate::jwks::Jws::parse(&compact).unwrap().encoded_payload(),
            encoded,
            "{header}"
        );
    }
}

#[test]
fn malformed_encryption_jwks_entries_remain_unusable() {
    assert_eq!(
        JwkSet::parse(br#"{"keys":["#).unwrap_err(),
        "the key set is not a JSON document"
    );
    assert_eq!(
        JwkSet::parse(br#"{"keys":[{"kty":"EC","crv":"P-256","use":"enc","alg":"ECDH-ES"}]}"#)
            .unwrap_err(),
        "the key set holds no usable signing key"
    );
}

#[test]
fn jose_objects_require_unique_names_even_for_unknown_members() {
    let object = r#"{"extension":1,"extension":2}"#;
    for (header, payload) in [(object, "{}"), ("{}", object)] {
        let compact = format!(
            "{}.{}.AA",
            b64url(header.as_bytes()),
            b64url(payload.as_bytes())
        );
        assert!(!crate::jwks::Jws::parse(&compact)
            .unwrap()
            .has_unique_members());
    }
    let signer = Signer::new();
    let resource = verifier(&signer);
    for (issuer, owned) in [(ISSUER, true), ("foreign", false)] {
        let token = signer.jws(object, &format!(r#"{{"iss":"{issuer}"}}"#));
        let verdict = judge(&resource, &[("authorization", format!("Bearer {token}"))]);
        if owned {
            assert!(refused_bad(verdict).contains("repeats"));
        } else {
            assert!(matches!(verdict, Verdict::NotMine(_)));
        }
    }
    assert!(JwkSet::parse(br#"{"keys":[],"keys":[]}"#).is_err());
    let fields = format!(r#""kty":"RSA","n":"{RSA_MODULUS}","e":"AQAB""#);
    let bad = format!(r#"{{{fields},"kid":"first","kid":"second"}}"#);
    let key = sonic_rs::from_str(&bad).unwrap();
    assert!(crate::jwks::public_key(&key).is_err());
    let only = format!(r#"{{"keys":[{bad}]}}"#);
    assert!(JwkSet::parse(only.as_bytes()).is_err());
    let mixed = format!(r#"{{"keys":[{bad},{{{fields},"kid":"ok"}}]}}"#);
    let set = JwkSet::parse(mixed.as_bytes()).unwrap();
    assert_eq!(set.keys.len(), 1);
    assert_eq!(set.skipped, 1);
    assert!(set.contains_kid("ok"));
}

/// A verifier opened from its config, holding `signer`'s key set.
fn verifier(signer: &Signer) -> Resource {
    let Instance::Verify(cfg) =
        Instance::parse(migrate::settle(VERIFIER.as_bytes()).unwrap().bag()).unwrap()
    else {
        panic!("a {{verify}} bag opens a verifier");
    };
    let resource = Resource::new(cfg);
    resource.hold_keys(key_set(signer));
    resource
}

/// An RFC 9068 access token from `issuer`, its `aud` the JSON `aud`, bound to `jkt` when one is given.
fn token(issuer: &Signer, aud: &str, jkt: Option<&str>) -> String {
    let cnf = jkt
        .map(|j| format!(r#","cnf":{{"jkt":"{j}"}}"#))
        .unwrap_or_default();
    issuer.jws(
        r#"{"typ":"at+jwt","alg":"ES256","kid":"as-1"}"#,
        &format!(
            r#"{{"iss":"{ISSUER}","sub":"user-1","client_id":"client-1","aud":{aud},"exp":{},"iat":{},"jti":"t-1","scope":"read write"{cnf}}}"#,
            NOW + 600,
            NOW - 10
        ),
    )
}

/// A DPoP proof by `client` for `htm` `htu`, over `token` (its `ath`).
fn proof(client: &Signer, htm: &str, htu: &str, token: &str) -> String {
    let ath = b64url(&sha256(token.as_bytes()));
    client.jws(
        &format!(
            r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{}}}"#,
            client.jwk()
        ),
        &format!(r#"{{"jti":"p-1","htm":"{htm}","htu":"{htu}","iat":{NOW},"ath":"{ath}"}}"#),
    )
}

/// A GET of `https://rs.example/api/items` carrying `headers`.
fn request<'r>(headers: &'r [Header<'r>]) -> Request<'r> {
    Request {
        method: "GET",
        authority: "rs.example",
        path: "/api/items",
        headers: Headers::list(headers),
        now_s: NOW,
    }
}

fn judge_result(resource: &Resource, headers: &[(&str, String)]) -> Result<Verdict, Fail> {
    let headers: Vec<_> = headers
        .iter()
        .map(|(name, value)| Header {
            name,
            value: value.as_bytes(),
        })
        .collect();
    resource.judge(&TestCrypto, &request(&headers))
}

fn judge(resource: &Resource, headers: &[(&str, String)]) -> Verdict {
    judge_result(resource, headers).unwrap()
}

fn live(verdict: Verdict) -> Live {
    match verdict {
        Verdict::Live(live) => live,
        other => panic!("expected a live token, got {other:?}"),
    }
}

fn refused_bad(verdict: Verdict) -> String {
    match verdict {
        Verdict::Refused { code, why } => {
            assert_eq!(code, Deny::BadCredential, "{why}");
            why
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The records of a live answer, in the order `answer_of` returns them.
type Answer3 = (Vec<(u32, u64)>, Vec<(u32, String)>, Vec<(u64, String)>);

/// Core's identity sink as records: what a live answer writes after its subject, in order.
struct Recorded(Reply);

impl access::Admit for Recorded {
    fn claim(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.0.put_pair(tag::ID_CLAIM, name, value)
    }
    fn expires_at_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        self.0.put_fact(kind::F_EXPIRES_AT_S, epoch_s)
    }
    fn live_until_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        self.0.put_fact(kind::VF_LIVE_UNTIL, epoch_s)
    }
    fn audience(&mut self, audience: &str) -> Result<(), Full> {
        self.0.put_fact_text(kind::VF_AUDIENCE, audience)
    }
    fn bound(&mut self) -> Result<(), Full> {
        self.0.put_fact(kind::VF_BOUND, 1)
    }
    fn replay(&mut self, key: &str, ttl_s: u64) -> Result<(), Full> {
        self.0
            .put_pod_tail(atag::REPLAY, &ReplayRec { ttl_s }, key.as_bytes())
    }
}

/// What a live answer writes: its facts (key, value), its text facts (key, text) and its replay claims (ttl, key).
fn answer_of(live: &Live) -> Answer3 {
    let mut recorded = Recorded(Reply::new());
    live.write(&mut recorded).unwrap();
    let reply = recorded.0;
    let (mut facts, mut texts, mut replays) = (Vec::new(), Vec::new(), Vec::new());
    for rec in Records::new(reply.as_bytes()) {
        let rec = rec.unwrap();
        match rec.tag {
            tag::FACT => {
                let fact: FactRec = rec.pod().unwrap();
                facts.push((fact.key, fact.value));
            }
            tag::FACT_TEXT => {
                let (fact, text): (FactTextRec, &[u8]) = rec.pod_tail().unwrap();
                texts.push((fact.key, String::from_utf8(text.to_vec()).unwrap()));
            }
            atag::REPLAY => {
                let (claim, key): (ReplayRec, &[u8]) = rec.pod_tail().unwrap();
                replays.push((claim.ttl_s, String::from_utf8(key.to_vec()).unwrap()));
            }
            _ => {}
        }
    }
    (facts, texts, replays)
}

#[test]
fn a_bound_token_with_a_valid_proof_answers_vf_bound() {
    let (issuer, client) = (Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let token = token(
        &issuer,
        &format!(r#""{AUDIENCE}""#),
        Some(&client.thumbprint()),
    );
    let headers = [
        ("authorization", format!("DPoP {token}")),
        (
            "dpop",
            proof(&client, "GET", "https://rs.example/api/items", &token),
        ),
    ];
    let live = live(judge(&resource, &headers));
    assert_eq!(live.subject, "user-1");
    assert_eq!(live.client_id.as_deref(), Some("client-1"));
    let (facts, texts, replays) = answer_of(&live);
    assert!(facts.contains(&(kind::VF_BOUND, 1)), "{facts:?}");
    assert!(
        facts.contains(&(kind::VF_LIVE_UNTIL, NOW + 600)),
        "{facts:?}"
    );
    assert_eq!(texts, vec![(kind::VF_AUDIENCE, AUDIENCE.to_owned())]);
    // The proof's jti is single use, claimed under its key for as long as the proof would still pass.
    assert_eq!(
        replays,
        vec![(
            access::MAX_PROOF_AGE_S + 1,
            format!("dpop/{}/p-1", client.thumbprint())
        )]
    );
}

#[test]
fn the_bound_token_with_no_proof_is_refused() {
    let (issuer, client) = (Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let token = token(
        &issuer,
        &format!(r#""{AUDIENCE}""#),
        Some(&client.thumbprint()),
    );
    // Under DPoP with no proof, and presented as a plain bearer: both refused, neither admitted without VF_BOUND.
    let why = refused_bad(judge(
        &resource,
        &[("authorization", format!("DPoP {token}"))],
    ));
    assert!(why.contains("without a DPoP proof"), "{why}");
    let why = refused_bad(judge(
        &resource,
        &[("authorization", format!("Bearer {token}"))],
    ));
    assert!(why.contains("as a bearer"), "{why}");
    // Two proofs: which one is meant is not decidable.
    let one = proof(&client, "GET", "https://rs.example/api/items", &token);
    refused_bad(judge(
        &resource,
        &[
            ("authorization", format!("DPoP {token}")),
            ("dpop", one.clone()),
            ("dpop", one),
        ],
    ));
}

#[test]
fn a_proof_for_another_url_method_key_or_token_is_refused() {
    let (issuer, client, other) = (Signer::new(), Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let token = token(
        &issuer,
        &format!(r#""{AUDIENCE}""#),
        Some(&client.thumbprint()),
    );
    let other_token = self::token(&issuer, &format!(r#""{AUDIENCE}""#), None);
    for (proof, words) in [
        (
            proof(&client, "GET", "https://rs.example/api/other", &token),
            "htu",
        ),
        (
            proof(&client, "GET", "http://rs.example/api/items", &token),
            "htu",
        ),
        (
            proof(&client, "POST", "https://rs.example/api/items", &token),
            "htm",
        ),
        (
            proof(&other, "GET", "https://rs.example/api/items", &token),
            "bound to",
        ),
        (
            proof(&client, "GET", "https://rs.example/api/items", &other_token),
            "ath",
        ),
    ] {
        let headers = [("authorization", format!("DPoP {token}")), ("dpop", proof)];
        let why = refused_bad(judge(&resource, &headers));
        assert!(why.contains(words), "{words}: {why}");
    }
    // A proof whose signature is not its key's.
    let good = proof(&client, "GET", "https://rs.example/api/items", &token);
    let (head, _) = good.rsplit_once('.').unwrap();
    let forged = format!("{head}.{}", b64url(&[7u8; 64]));
    let why = refused_bad(judge(
        &resource,
        &[("authorization", format!("DPoP {token}")), ("dpop", forged)],
    ));
    assert!(why.contains("signature"), "{why}");
    // The query is no part of htu: a proof for the same URL matches.
    let with_query = proof(
        &client,
        "GET",
        "https://RS.example:443/api/items?x=1",
        &token,
    );
    live(judge(
        &resource,
        &[
            ("authorization", format!("DPoP {token}")),
            ("dpop", with_query),
        ],
    ));
}

#[test]
fn an_audience_is_answered_as_opaque_text() {
    let issuer = Signer::new();
    let resource = verifier(&issuer);
    // Not a URL, not normalised, not compared: core compares it with the route's configured audience.
    for (aud, want) in [
        (
            r#""urn:example:Resource A/ x""#,
            Some("urn:example:Resource A/ x"),
        ),
        (
            r#"["HTTPS://RS.EXAMPLE/API/"]"#,
            Some("HTTPS://RS.EXAMPLE/API/"),
        ),
        (r#"["https://a.example","https://b.example"]"#, None),
    ] {
        let token = token(&issuer, aud, None);
        let live = live(judge(
            &resource,
            &[("authorization", format!("Bearer {token}"))],
        ));
        assert_eq!(live.audience.as_deref(), want, "{aud}");
        let (facts, texts, replays) = answer_of(&live);
        assert_eq!(
            texts,
            want.map(|w| vec![(kind::VF_AUDIENCE, w.to_owned())])
                .unwrap_or_default()
        );
        // An unbound token is never stated bound and claims no replay.
        assert!(
            !facts.iter().any(|(k, _)| *k == kind::VF_BOUND),
            "{facts:?}"
        );
        assert!(replays.is_empty());
    }
    // RFC 9068 makes aud required.
    let token = token(&issuer, "[]", None);
    refused_bad(judge(
        &resource,
        &[("authorization", format!("Bearer {token}"))],
    ));
}

#[test]
fn an_unbound_token_under_dpop_and_an_unverifiable_confirmation_are_refused() {
    let (issuer, client) = (Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let unbound = token(&issuer, &format!(r#""{AUDIENCE}""#), None);
    let headers = [
        ("authorization", format!("DPoP {unbound}")),
        (
            "dpop",
            proof(&client, "GET", "https://rs.example/api/items", &unbound),
        ),
    ];
    refused_bad(judge(&resource, &headers));
    let mtls = issuer.jws(
        r#"{"typ":"at+jwt","alg":"ES256","kid":"as-1"}"#,
        &format!(
            r#"{{"iss":"{ISSUER}","sub":"u","aud":"{AUDIENCE}","exp":{},"cnf":{{"x5t#S256":"abc"}}}}"#,
            NOW + 60
        ),
    );
    let why = refused_bad(judge(
        &resource,
        &[("authorization", format!("Bearer {mtls}"))],
    ));
    assert!(why.contains("confirmation"), "{why}");
}

#[test]
fn a_token_without_a_key_id_is_refused_when_multiple_held_keys_fit() {
    let issuer = Signer::new();
    let resource = verifier(&issuer);
    let token = issuer.jws(
        r#"{"typ":"at+jwt","alg":"ES256"}"#,
        &format!(
            r#"{{"iss":"{ISSUER}","sub":"user-1","client_id":"client-1","aud":"{AUDIENCE}","exp":{},"iat":{},"jti":"t-1","scope":"read write"}}"#,
            NOW + 600,
            NOW - 10
        ),
    );
    let headers = [("authorization", format!("Bearer {token}"))];
    assert!(matches!(judge(&resource, &headers), Verdict::Live(_)));

    let mut keys = key_set(&issuer);
    let mut second_key = key_set(&Signer::new()).keys.pop().unwrap();
    second_key.kid = Some("as-2".to_owned());
    keys.keys.push(second_key);
    resource.hold_keys(keys);
    refused_bad(judge(&resource, &headers));
}

#[test]
fn another_issuer_is_not_mine_an_unknown_key_is_stale_and_an_expired_token_is_refused() {
    let (issuer, stranger) = (Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    // Not a JWT, and a JWT of another issuer: the next instance in the chain may own them.
    for credential in ["opaque-token".to_owned(), {
        stranger.jws(
            r#"{"typ":"at+jwt","alg":"ES256"}"#,
            &format!(
                r#"{{"iss":"https://other.example","sub":"u","aud":"a","exp":{}}}"#,
                NOW + 60
            ),
        )
    }] {
        let verdict = judge(
            &resource,
            &[("authorization", format!("Bearer {credential}"))],
        );
        assert!(matches!(verdict, Verdict::NotMine(_)), "{verdict:?}");
    }
    for (claimed, local) in [(ISSUER, true), ("foreign", false)] {
        let head = b64url(br#"{"typ":"at+jwt","alg":"ES256"}"#);
        let claims = b64url(format!(r#"{{"iss":"{claimed}"}}"#).as_bytes());
        let verdict = judge(
            &resource,
            &[("authorization", format!("Bearer {head}.{claims}.!"))],
        );
        if local {
            assert!(refused_bad(verdict).contains("signature"));
        } else {
            assert!(matches!(verdict, Verdict::NotMine(_)));
        }
    }
    assert!(matches!(judge(&resource, &[]), Verdict::NotMine(_)));
    // This issuer, a key id the held set does not name: core refreshes once and asks again.
    let rotated = stranger.jws(
        r#"{"typ":"at+jwt","alg":"ES256","kid":"as-2"}"#,
        &format!(
            r#"{{"iss":"{ISSUER}","sub":"u","aud":"a","exp":{}}}"#,
            NOW + 60
        ),
    );
    assert_eq!(
        judge(&resource, &[("authorization", format!("Bearer {rotated}"))]),
        Verdict::KeysStale
    );
    // This issuer's key, but signed by another: refused.
    let forged = stranger.jws(
        r#"{"typ":"at+jwt","alg":"ES256","kid":"as-1"}"#,
        &format!(
            r#"{{"iss":"{ISSUER}","sub":"u","aud":"a","exp":{}}}"#,
            NOW + 60
        ),
    );
    refused_bad(judge(
        &resource,
        &[("authorization", format!("Bearer {forged}"))],
    ));
    // Not an access token (RFC 9068 typ).
    let id_token = issuer.jws(
        r#"{"typ":"JWT","alg":"ES256","kid":"as-1"}"#,
        &format!(
            r#"{{"iss":"{ISSUER}","sub":"u","aud":"a","exp":{}}}"#,
            NOW + 60
        ),
    );
    refused_bad(judge(
        &resource,
        &[("authorization", format!("Bearer {id_token}"))],
    ));
    let expired = issuer.jws(
        r#"{"typ":"application/at+jwt","alg":"ES256","kid":"as-1"}"#,
        &format!(r#"{{"iss":"{ISSUER}","sub":"u","aud":"a","exp":{NOW}}}"#),
    );
    assert!(matches!(
        judge(&resource, &[("authorization", format!("Bearer {expired}"))]),
        Verdict::Refused {
            code: Deny::Expired,
            ..
        }
    ));
}

#[test]
fn a_verifier_with_no_key_set_yet_requests_a_refresh_before_admitting() {
    let issuer = Signer::new();
    let Instance::Verify(cfg) = Instance::parse(VERIFIER.as_bytes()).unwrap() else {
        panic!("a verifier");
    };
    let resource = Resource::new(cfg);
    let token = token(&issuer, &format!(r#""{AUDIENCE}""#), None);
    let headers = [("authorization", format!("Bearer {token}"))];
    assert_eq!(judge(&resource, &headers), Verdict::KeysStale);

    resource.hold_keys(key_set(&issuer));
    assert!(matches!(judge(&resource, &headers), Verdict::Live(_)));
}

#[test]
fn the_verifier_config_is_its_own_shape() {
    let Instance::Verify(cfg) = Instance::parse(VERIFIER.as_bytes()).unwrap() else {
        panic!("a verifier");
    };
    assert_eq!(
        cfg,
        AccessCfg {
            issuer: ISSUER.to_owned(),
            jwks_url: "https://as.example/jwks".to_owned(),
            jwks_ttl_secs: 3_600,
            max_response: 256 * 1024,
        }
    );
    // The settled bag is unchanged: a verifier names no settings, so none is filled in.
    let settled = migrate::settle(VERIFIER.as_bytes()).unwrap();
    assert!(!settled.changed);
    for bad in [
        r#"{"style":"oauth-client-credentials","verify":{"issuer":"i","jwks_url":"https://as.example/k"}}"#,
        r#"{"verify":{"issuer":"i","jwks_url":"https://as.example/k"},"settings":{}}"#,
        r#"{"verify":{"jwks_url":"https://as.example/k"}}"#,
        r#"{"verify":{"issuer":"i","jwks_url":"ftp://as.example/k"}}"#,
        r#"{"verify":{"issuer":"i","jwks_url":"https://as.example/k","jwks_ttl_secs":0}}"#,
        r#"{"verify":{"issuer":"i","jwks_url":"https://as.example/k","jwks_ttl_secs":86401}}"#,
        r#"{"verify":{"issuer":"i","jwks_url":"https://as.example/k","audience":"x"}}"#,
        r#"{"verify":{"issuer":"i","jwks_url":"https://as.example/k"},"credential":{"$secret":1}}"#,
        r#"{"verify":{"issuer":"  ","jwks_url":"https://as.example/k"}}"#,
        r#"{"verify":{"issuer":"i","jwks_url":"https://as.example/k","max_response_bytes":1023}}"#,
        r#"{"verify":{"issuer":"i","jwks_url":"https://as.example/k","max_response_bytes":1048577}}"#,
    ] {
        let fail = fail_of(migrate::settle(bad.as_bytes()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG),
            "{bad}"
        );
    }

    // Plaintext key sets are refused off loopback, naming the field and not the URL; loopback literals and
    // localhost may use http.
    for host in [
        "as.example",
        "10.0.0.1",
        "[2001:db8::1]",
        "localhost.example",
    ] {
        let bad = format!(r#"{{"verify":{{"issuer":"i","jwks_url":"http://{host}/k"}}}}"#);
        let fail = fail_of(migrate::settle(bad.as_bytes()));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_CONFIG),
            "{bad}"
        );
        assert!(
            fail.text().contains("verify.jwks_url"),
            "{bad}: {}",
            fail.text()
        );
        assert!(!fail.text().contains(host), "{bad}: {}", fail.text());
    }

    // The inclusive limits of each range are accepted and read as stated.
    let opened = |verify: &str| {
        let bag = format!(r#"{{"verify":{{"issuer":"i",{verify}}}}}"#);
        let settled =
            migrate::settle(bag.as_bytes()).unwrap_or_else(|f| panic!("{bag}: {}", f.text()));
        let Instance::Verify(cfg) = Instance::parse(settled.bag()).unwrap() else {
            panic!("a verifier: {bag}");
        };
        cfg
    };
    for url in [
        "http://127.0.0.1/k",
        "http://localhost/k",
        "http://[::1]:8080/k",
    ] {
        assert_eq!(opened(&format!(r#""jwks_url":"{url}""#)).jwks_url, url);
    }
    for (ttl, bytes) in [(1, 1_024), (86_400, 1_048_576)] {
        let cfg = opened(&format!(
            r#""jwks_url":"https://as.example/k","jwks_ttl_secs":{ttl},"max_response_bytes":{bytes}"#
        ));
        assert_eq!((cfg.jwks_ttl_secs, cfg.max_response), (ttl, bytes));
    }
}

#[test]
fn a_signing_entry_the_verifier_cannot_use_is_a_known_kid_and_a_token_naming_it_is_refused() {
    let issuer = Signer::new();
    let (x, y) = issuer.xy();
    let body = format!(
        r#"{{"keys":[
        {{"kty":"EC","crv":"P-256","kid":"as-1","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}},
        {{"kty":"EC","crv":"P-256","kid":"big","use":"sig","alg":"RS256","x":"{x}","y":"{y}"}}
    ]}}"#
    );
    let set = JwkSet::parse(body.as_bytes()).unwrap();
    assert_eq!(set.keys.len(), 1);
    assert_eq!(set.skipped, 1);
    assert!(set.contains_kid("big"));
    assert!(set.contains_kid("as-1"));
    assert!(!set.contains_kid("other"));

    let resource = verifier(&issuer);
    resource.hold_keys(set);
    let named = |kid: &str| {
        issuer.jws(
            &format!(r#"{{"typ":"at+jwt","alg":"ES256","kid":"{kid}"}}"#),
            &format!(
                r#"{{"iss":"{ISSUER}","sub":"u","aud":"a","exp":{}}}"#,
                NOW + 60
            ),
        )
    };
    let big = named("big");
    refused_bad(judge(
        &resource,
        &[("authorization", format!("Bearer {big}"))],
    ));
    let unknown = named("unknown");
    assert_eq!(
        judge(&resource, &[("authorization", format!("Bearer {unknown}"))]),
        Verdict::KeysStale
    );
}

/// One authorization header line holding raw bytes, as `judge_result` builds them from text.
fn judge_lines(resource: &Resource, lines: &[Vec<u8>]) -> Verdict {
    let headers: Vec<_> = lines
        .iter()
        .map(|value| Header {
            name: "authorization",
            value: value.as_slice(),
        })
        .collect();
    resource.judge(&TestCrypto, &request(&headers)).unwrap()
}

#[test]
fn a_bearer_line_with_a_non_text_byte_counts_toward_more_than_one() {
    let issuer = Signer::new();
    let resource = verifier(&issuer);
    let token = token(&issuer, &format!(r#""{AUDIENCE}""#), None);
    let good = format!("Bearer {token}").into_bytes();
    let odd = b"Bearer abc\x80def".to_vec();
    for lines in [
        [good.clone(), odd.clone()],
        [odd.clone(), good.clone()],
        [odd.clone(), odd.clone()],
    ] {
        let why = refused_bad(judge_lines(&resource, &lines));
        assert!(why.contains("more than one"), "{why}");
    }
    // Alone it is no credential this verifier reads.
    assert!(matches!(
        judge_lines(&resource, &[odd]),
        Verdict::NotMine(_)
    ));
    live(judge_lines(&resource, &[good]));
}

/// A key set fetch double: the replies in order.
struct Fetches(std::sync::Mutex<std::collections::VecDeque<Result<TokenReply, NeedErr>>>);

impl Fetches {
    fn answering(status: u16, body: &str) -> Fetches {
        Fetches(std::sync::Mutex::new(
            [Ok(TokenReply {
                status,
                headers: Vec::new(),
                body: SecureVec::from(body.as_bytes()),
            })]
            .into(),
        ))
    }
}

impl KeysIo for Fetches {
    async fn get(&self, _url: &str, _max_body: u64) -> Result<TokenReply, NeedErr> {
        self.0
            .lock()
            .unwrap()
            .pop_front()
            .expect("the refresh made a fetch the double did not expect")
    }
}

#[test]
fn a_failed_key_set_refresh_keeps_the_set_already_held() {
    let issuer = Signer::new();
    let resource = verifier(&issuer);
    let token = token(&issuer, &format!(r#""{AUDIENCE}""#), None);
    let headers = [("authorization", format!("Bearer {token}"))];
    live(judge(&resource, &headers));
    for (status, body, code) in [
        (503, r#"{"keys":[]}"#, failed::F_UPSTREAM),
        (404, "not found", failed::F_UPSTREAM),
        (200, "not a key set", failed::F_PROTOCOL),
        (200, r#"{"nokeys":[]}"#, failed::F_PROTOCOL),
    ] {
        let fail = fail_of(block_on(
            resource.refresh_keys(&Fetches::answering(status, body)),
        ));
        assert_eq!((fail.status(), fail.code()), (Status::FAILED, code));
        live(judge(&resource, &headers));
    }
}

/// A DPoP proof by `client` over `token` with `jti_member` (a JSON member with its comma, or nothing) and `iat`.
fn proof_with(client: &Signer, token: &str, jti_member: &str, iat: u64) -> String {
    let ath = b64url(&sha256(token.as_bytes()));
    client.jws(
        &format!(
            r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{}}}"#,
            client.jwk()
        ),
        &format!(
            r#"{{{jti_member}"htm":"GET","htu":"https://rs.example/api/items","iat":{iat},"ath":"{ath}"}}"#
        ),
    )
}

#[test]
fn a_dpop_proof_needs_a_bounded_jti_and_an_iat_inside_the_window() {
    let (issuer, client) = (Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let token = token(
        &issuer,
        &format!(r#""{AUDIENCE}""#),
        Some(&client.thumbprint()),
    );
    let judge_proof = |jti_member: &str, iat: u64| {
        judge(
            &resource,
            &[
                ("authorization", format!("DPoP {token}")),
                ("dpop", proof_with(&client, &token, jti_member, iat)),
            ],
        )
    };
    let long = format!(r#""jti":"{}","#, "j".repeat(129));
    for jti_member in [String::new(), r#""jti":"","#.to_owned(), long] {
        let why = refused_bad(judge_proof(&jti_member, NOW));
        assert!(why.contains("jti"), "{why}");
    }
    let edge = format!(r#""jti":"{}","#, "j".repeat(128));
    live(judge_proof(&edge, NOW));
    for iat in [NOW - 301, NOW + 61] {
        let why = refused_bad(judge_proof(r#""jti":"p-1","#, iat));
        assert!(why.contains("iat"), "{iat}: {why}");
    }
    for iat in [NOW - 300, NOW + 60] {
        live(judge_proof(r#""jti":"p-1","#, iat));
    }
}

#[test]
fn access_token_header_and_claim_refusals() {
    let issuer = Signer::new();
    let resource = verifier(&issuer);
    let plain = r#"{"typ":"at+jwt","alg":"ES256","kid":"as-1"}"#;
    let claims = |members: &str| format!(r#"{{"iss":"{ISSUER}","aud":"a"{members}}}"#);
    let exp = format!(r#","exp":{}"#, NOW + 600);
    let refusals = [
        (
            r#"{"typ":"at+jwt","alg":"ES256","kid":"as-1","crit":["exp"]}"#,
            claims(&format!(r#","sub":"u"{exp}"#)),
            "critical",
        ),
        (
            r#"{"typ":"at+jwt","alg":"ES256","kid":"as-1","b64":false}"#,
            claims(&format!(r#","sub":"u"{exp}"#)),
            "b64",
        ),
        (
            plain,
            claims(&format!(r#","sub":"u"{exp},"nbf":{}"#, NOW + 61)),
            "nbf",
        ),
        (plain, claims(r#","sub":"u""#), "exp"),
        (plain, claims(&exp), "subject"),
        (plain, claims(&format!(r#","sub":""{exp}"#)), "subject"),
    ];
    for (header, payload, words) in refusals {
        let token = issuer.jws(header, &payload);
        let why = refused_bad(judge(
            &resource,
            &[("authorization", format!("Bearer {token}"))],
        ));
        assert!(why.contains(words), "{words}: {why}");
    }
    let token = issuer.jws(
        plain,
        &claims(&format!(r#","sub":"u"{exp},"nbf":{}"#, NOW + 60)),
    );
    live(judge(
        &resource,
        &[("authorization", format!("Bearer {token}"))],
    ));
}

#[test]
fn a_key_less_token_with_no_key_set_held_yet_fails_unavailable() {
    let issuer = Signer::new();
    let Instance::Verify(cfg) = Instance::parse(VERIFIER.as_bytes()).unwrap() else {
        panic!("a verifier");
    };
    let resource = Resource::new(cfg);
    let token = issuer.jws(
        r#"{"typ":"at+jwt","alg":"ES256"}"#,
        &format!(
            r#"{{"iss":"{ISSUER}","sub":"u","aud":"a","exp":{}}}"#,
            NOW + 600
        ),
    );
    let fail = fail_of(judge_result(
        &resource,
        &[("authorization", format!("Bearer {token}"))],
    ));
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
}

#[test]
fn an_audience_is_stated_up_to_512_bytes_and_none_beyond() {
    let issuer = Signer::new();
    let resource = verifier(&issuer);
    for (len, stated) in [(512, true), (513, false)] {
        let aud = "a".repeat(len);
        let token = token(&issuer, &format!(r#""{aud}""#), None);
        let live = live(judge(
            &resource,
            &[("authorization", format!("Bearer {token}"))],
        ));
        let want = stated.then_some(aud.as_str());
        assert_eq!(live.audience.as_deref(), want, "{len}");
    }
}

// ---- the borrowed claim reader over corpus, malformed, bound and mutated tokens ----

/// A compact JWS over exactly these header and payload bytes, signed by `signer`.
fn jws_bytes(signer: &Signer, header: &[u8], payload: &[u8]) -> String {
    let input = format!("{}.{}", b64url(header), b64url(payload));
    let signature = mock_sig(&signer.point, input.as_bytes());
    format!("{input}.{}", b64url(&signature))
}

/// `judge`'s answer to the request, as its debug text.
fn same_answer(resource: &Resource, headers: &[(&str, String)]) -> String {
    let pairs: Vec<_> = headers
        .iter()
        .map(|(name, value)| Header {
            name,
            value: value.as_bytes(),
        })
        .collect();
    let req = request(&pairs);
    format!("{:?}", resource.judge(&TestCrypto, &req))
}

fn object(members: &[(&str, &str)]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(k, v)| format!(r#""{k}":{v}"#))
        .collect();
    format!("{{{}}}", members.join(","))
}

const BASE_HEADER: [(&str, &str); 3] = [
    ("typ", r#""at+jwt""#),
    ("alg", r#""ES256""#),
    ("kid", r#""as-1""#),
];

const BASE_PAYLOAD: [(&str, &str); 8] = [
    ("iss", r#""https://as.example""#),
    ("sub", r#""user-1""#),
    ("client_id", r#""client-1""#),
    ("aud", r#""https://rs.example/api""#),
    ("exp", "1700000600"),
    ("iat", "1699999990"),
    ("jti", r#""t-1""#),
    ("scope", r#""read write""#),
];

/// `base` with `name` set to `value` (or dropped when `None`), then `extra` appended as written.
fn vary(
    base: &[(&'static str, &'static str)],
    name: &str,
    value: Option<&str>,
    extra: &[(&str, &str)],
) -> String {
    let mut members: Vec<(&str, &str)> = base.iter().filter(|(k, _)| *k != name).copied().collect();
    if let Some(value) = value {
        members.push((name, value));
    }
    members.extend_from_slice(extra);
    object(&members)
}

const NUMBERS: &[&str] = &[
    "1700000600",
    "1700000600.0",
    "1.7000006e9",
    "1.7000006E9",
    "17000006e2",
    "1700000600e0",
    "1700000600e-0",
    "1700000600.5",
    "1700000599",
    "1700000000",
    "1700000060",
    "1700000061",
    "1699999999",
    "0",
    "-0",
    "-1",
    "3",
    "0.0",
    "-0.5",
    "1e999",
    "-1e999",
    "1e-999",
    "1e30",
    "18446744073709551615",
    "18446744073709551616",
    "9223372036854775807",
    "9223372036854775808",
    "-9223372036854775808",
    "-9223372036854775809",
    "340282366920938463463374607431768211456",
    "-340282366920938463463374607431768211456",
    "1234567890123456789012345678901234567890123456789012345678901234567890",
    r#""1700000600""#,
    r#""-1""#,
    r#""""#,
    "null",
    "true",
    "false",
    "[1700000600]",
    "{}",
    "01",
    "1.",
    "+1",
    ".5",
    "1e",
    "1e+",
    "0x10",
    "NaN",
    "Infinity",
    "-",
    "--1",
    "1 ",
    " 1700000600",
];

const TEXTS: &[&str] = &[
    r#""u""#,
    r#""""#,
    "5",
    "null",
    "true",
    "[]",
    r#"["u"]"#,
    "{}",
    r#""a\u0062""#,
    r#""\ud800""#,
    r#""\ud83d\ude00""#,
    r#""\q""#,
    r#""\/""#,
    r#""tab\t\n\"quote\\""#,
    r#""\u0000""#,
    "\"caf\u{e9}\"",
    "\"\u{1f600}\"",
];

const ISSUERS: &[&str] = &[
    r#""https://as.example""#,
    r#""https:\/\/as.example""#,
    r#""https://as.exampl\u0065""#,
    r#""https://as.example/""#,
    r#""HTTPS://AS.EXAMPLE""#,
    r#""other""#,
    r#""""#,
    "5",
    "null",
    r#"["https://as.example"]"#,
];

fn audiences() -> Vec<String> {
    let long_ok = format!("\"{}\"", "a".repeat(512));
    let long_bad = format!("\"{}\"", "a".repeat(513));
    let mut all = vec![
        long_ok,
        long_bad,
        r#""x""#.to_owned(),
        r#"["x"]"#.to_owned(),
        r#"["x","y"]"#.to_owned(),
        r#"["x","x"]"#.to_owned(),
        r#"["x",""]"#.to_owned(),
        r#"["","x"]"#.to_owned(),
        r#"["x",1]"#.to_owned(),
        r#"[1,""]"#.to_owned(),
        r#"[1]"#.to_owned(),
        r#"[null]"#.to_owned(),
        r#"[["x"]]"#.to_owned(),
        r#"[{"a":1}]"#.to_owned(),
        r#"[]"#.to_owned(),
        r#"[""]"#.to_owned(),
        r#"["",""]"#.to_owned(),
        r#"["a\u0062","c"]"#.to_owned(),
        r#"["a\u0062"]"#.to_owned(),
        r#"["\ud800"]"#.to_owned(),
        r#" [ "x" , "y" ] "#.to_owned(),
        r#""""#.to_owned(),
        "7".to_owned(),
        "null".to_owned(),
        "true".to_owned(),
        "{}".to_owned(),
        r#"{"a":"x"}"#.to_owned(),
        "\"u\u{e9}\"".to_owned(),
    ];
    all.push(format!("[{}]", vec![r#""x""#; 300].join(",")));
    all
}

const CONFIRMATIONS: &[&str] = &[
    r#"{"jkt":"abc"}"#,
    r#"{"jkt":"abc","x":1}"#,
    r#"{"x":1,"jkt":"abc"}"#,
    r#"{}"#,
    r#"[]"#,
    r#"null"#,
    r#""s""#,
    r#"5"#,
    r#"true"#,
    r#"{"jkt":""}"#,
    r#"{"jkt":5}"#,
    r#"{"jkt":null}"#,
    r#"{"jkt":["abc"]}"#,
    r#"{"jkt":{"a":1}}"#,
    r#"{"jkt":"a","jkt":"a"}"#,
    r#"{"jkt":"a","jkt":"b"}"#,
    r#"{"jkt":"abc","jkt":1}"#,
    r#"{"jkt":1,"jkt":"abc"}"#,
    r#"{"j\u006bt":"abc"}"#,
    r#"{"jkt":"a\u0062c"}"#,
    r#"{"jkt":"a\u0062c","j\u006bt":"abc"}"#,
    r#"{"x":{"jkt":"abc"}}"#,
    r#"{ "jkt" : "abc" }"#,
    r##"{"jkt":"abc","x5t#S256":"z"}"##,
    r#"{"x":{"y":[1,2,{"z":null}]},"jkt":"abc"}"#,
    r#"{"jkt":"\ud800"}"#,
    r#"{"jkt":"abc"}x"#,
];

/// Every (header, payload) pair the readers are compared on, as bytes.
fn corpus() -> Vec<(Vec<u8>, Vec<u8>)> {
    let header = object(&BASE_HEADER).into_bytes();
    let payload = object(&BASE_PAYLOAD).into_bytes();
    let mut all: Vec<(Vec<u8>, Vec<u8>)> = vec![(header.clone(), payload.clone())];
    let mut payloads = |p: String| all.push((header.clone(), p.into_bytes()));
    for n in NUMBERS.iter().copied() {
        payloads(vary(&BASE_PAYLOAD, "exp", Some(n), &[]));
        payloads(vary(&BASE_PAYLOAD, "nbf", Some(n), &[]));
        payloads(vary(&BASE_PAYLOAD, "iat", Some(n), &[]));
    }
    payloads(vary(&BASE_PAYLOAD, "exp", None, &[]));
    payloads(vary(
        &BASE_PAYLOAD,
        "nbf",
        Some("1700000000"),
        &[("nbf", "1")],
    ));
    payloads(vary(
        &BASE_PAYLOAD,
        "exp",
        None,
        &[("exp", "1700000600"), ("ex\\u0070", "5")],
    ));
    for t in TEXTS.iter().copied() {
        for name in ["sub", "client_id", "scope"] {
            payloads(vary(&BASE_PAYLOAD, name, Some(t), &[]));
        }
    }
    for name in ["sub", "client_id", "scope"] {
        payloads(vary(&BASE_PAYLOAD, name, None, &[]));
        payloads(vary(
            &BASE_PAYLOAD,
            name,
            Some(r#""first""#),
            &[(name, r#""second""#)],
        ));
    }
    for i in ISSUERS.iter().copied() {
        payloads(vary(&BASE_PAYLOAD, "iss", Some(i), &[]));
        payloads(vary(
            &BASE_PAYLOAD,
            "iss",
            Some(i),
            &[("iss", r#""https://as.example""#)],
        ));
        payloads(vary(
            &BASE_PAYLOAD,
            "iss",
            Some(r#""https://as.example""#),
            &[("iss", i)],
        ));
    }
    payloads(vary(&BASE_PAYLOAD, "iss", None, &[]));
    payloads(vary(
        &BASE_PAYLOAD,
        "iss",
        None,
        &[("\\u0069ss", r#""https://as.example""#)],
    ));
    for a in audiences() {
        payloads(vary(&BASE_PAYLOAD, "aud", Some(a.as_str()), &[]));
    }
    payloads(vary(&BASE_PAYLOAD, "aud", None, &[]));
    payloads(vary(
        &BASE_PAYLOAD,
        "aud",
        Some(r#""x""#),
        &[("aud", r#""y""#)],
    ));
    payloads(vary(
        &BASE_PAYLOAD,
        "aud",
        Some(r#""x""#),
        &[("a\\u0075d", r#""x""#)],
    ));
    for c in CONFIRMATIONS.iter().copied() {
        payloads(vary(&BASE_PAYLOAD, "cnf", Some(c), &[]));
    }
    payloads(vary(
        &BASE_PAYLOAD,
        "cnf",
        Some(r#"{"jkt":"abc"}"#),
        &[("cnf", "null")],
    ));
    payloads(vary(
        &BASE_PAYLOAD,
        "cnf",
        Some(r#"{"jkt":"abc"}"#),
        &[("c\\u006ef", r#"{"jkt":"abc"}"#)],
    ));
    for extra in [
        ("unknown", r#"{"a":[1,2,{"b":null}],"a":2}"#),
        ("unknown", "[[[[[[[[[[1]]]]]]]]]]"),
        ("unknown", "1e999"),
        ("unknown", "-"),
        ("unknown", r#""\ud800""#),
        ("unknown", r#""\q""#),
        ("unknown", "\"\u{1}\""),
        ("", "1"),
        ("\\u0000", "1"),
        ("x", "tru"),
        ("x", "nul"),
        ("x", "True"),
    ] {
        payloads(vary(&BASE_PAYLOAD, "none", None, &[extra]));
    }
    payloads(vary(
        &BASE_PAYLOAD,
        "none",
        None,
        &[("unknown", "1"), ("unknown", "2")],
    ));
    payloads(vary(
        &BASE_PAYLOAD,
        "none",
        None,
        &[("unknown", "1"), ("unkn\\u006fwn", "2")],
    ));
    payloads(vary(
        &BASE_PAYLOAD,
        "none",
        None,
        &[("a", "1"), ("b", "2"), ("a", "3")],
    ));

    let mut headers = |h: String| all.push((h.into_bytes(), payload.clone()));
    let value_sets: [(&str, &[&str]); 5] = [
        (
            "typ",
            &[
                r#""at+jwt""#,
                r#""AT+JWT""#,
                r#""application/at+jwt""#,
                r#""Application/AT+JWT""#,
                r#""application/""#,
                r#""application/at+jwtx""#,
                r#""at+jw""#,
                r#""JWT""#,
                r#""""#,
                "5",
                "null",
                "true",
                r#"["at+jwt"]"#,
                r#""at\u002bjwt""#,
                "\"\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\"",
                "\"application\u{e9}at+jwt\"",
            ],
        ),
        (
            "alg",
            &[
                r#""ES256""#,
                r#""es256""#,
                r#""none""#,
                r#""HS256""#,
                r#""RS256""#,
                r#""EdDSA""#,
                r#""ES384""#,
                r#""""#,
                "5",
                "null",
                r#"["ES256"]"#,
                r#""ES\u0032\u0035\u0036""#,
                r#""ES256\u0000""#,
            ],
        ),
        (
            "kid",
            &[
                r#""as-1""#,
                r#""as\u002d1""#,
                r#""zz""#,
                r#""""#,
                "5",
                "null",
                r#"["as-1"]"#,
                r#""as-1 ""#,
                r#""AS-1""#,
            ],
        ),
        (
            "crit",
            &["[]", r#"["b64"]"#, "null", r#""x""#, "{}", "false", "0"],
        ),
        (
            "b64",
            &[
                "true",
                "false",
                r#""true""#,
                "null",
                "1",
                "0",
                "[]",
                "{}",
                r#""#,
            ],
        ),
    ];
    for (name, values) in value_sets {
        for value in values.iter().copied() {
            headers(vary(&BASE_HEADER, name, Some(value), &[]));
        }
        headers(vary(&BASE_HEADER, name, None, &[]));
    }
    for extra in [
        &[("typ", r#""at+jwt""#)][..],
        &[("typ", r#""other""#)],
        &[("t\\u0079p", r#""at+jwt""#)],
        &[("t\\u0079p", r#""x""#)],
        &[("unknown", "1"), ("unknown", "1")],
        &[("unknown", "1"), ("unkn\\u006fwn", "1")],
        &[("alg", r#""ES256""#), ("kid", r#""as-1""#)],
        &[("jwk", r#"{"kty":"EC","kty":"EC"}"#)],
        &[("x", r#"{"a":1,"a":2}"#)],
        &[("crit", "[]"), ("cr\\u0069t", "[]")],
        &[("b64", "true"), ("b64", "false")],
        &[("", "1"), ("", "2")],
    ] {
        headers(vary(&BASE_HEADER, "none", None, extra));
    }
    all
}

/// Malformed variants of `doc`, a valid JSON object (BASE_HEADER or BASE_PAYLOAD): every claim the verifier reads is
/// left intact, so only the malformation (or a repeated member name) separates a variant from the Live base.
fn malformed_from(doc: &str) -> Vec<Vec<u8>> {
    let open = doc.strip_suffix('}').expect("an object");
    let first = &open[1..open.find(',').expect("more than one member")];
    let mut docs: Vec<Vec<u8>> = [
        format!("{doc}x"),
        format!("{doc}{{}}"),
        format!("{doc} {doc}"),
        format!("{doc}}}"),
        format!("{doc}//c"),
        format!("/* c */{doc}"),
        format!("{open},}}"),
        open.to_owned(),
        format!("{open},{first}}}"),
        format!("{open},\"x\"}}"),
        format!("{open},\"x\":}}"),
        format!("{open} \"x\":1}}"),
        format!("{open},'x':1}}"),
        format!("{open},\"x\":\"\\q\"}}"),
        format!("{open},\"x\":\"\\u00zz\"}}"),
        format!("{open},\"x\":\"\\ud800\"}}"),
        format!("{open},\"x\":\"\\udc00\"}}"),
        format!("{open},\"x\":\"\\ud800\\u0041\"}}"),
        format!("{open},\"x\":\"a\nb\"}}"),
        format!("{open},\"x\":\"a\tb\"}}"),
        format!("{open},\"x\":01}}"),
        format!("{open},\"x\":1.}}"),
        format!("{open},\"x\":.1}}"),
        format!("{open},\"x\":1e}}"),
        format!("{open},\"x\":+1}}"),
        format!("{open},\"x\":-}}"),
        format!("{open},\"x\":NaN}}"),
        format!("{open},\"x\":tru}}"),
        format!("{open},\"x\":nulll}}"),
        format!("{open},\"x\":True}}"),
        format!("{open},\"x\":[1,]}}"),
        format!("{open},\"x\":[,]}}"),
        format!("{open},\"x\":[}}"),
        format!("{open},\"x\":{{\"y\":}}}}"),
    ]
    .into_iter()
    .map(String::into_bytes)
    .collect();
    for raw in [
        &b"\xff"[..],
        b"\xc3",
        b"\xc0\x80",
        b"\xe2\x82",
        b"\xed\xa0\x80",
        b"\xf4\x90\x80\x80",
    ] {
        let mut bytes = open.as_bytes().to_vec();
        bytes.extend_from_slice(b",\"x\":\"");
        bytes.extend_from_slice(raw);
        bytes.extend_from_slice(b"\"}");
        docs.push(bytes);
    }
    let none: &[u8] = b"";
    for (prefix, suffix) in [
        (&b"\xef\xbb\xbf"[..], none),
        (none, &b"\xff"[..]),
        (none, &b"\x00"[..]),
    ] {
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice(doc.as_bytes());
        bytes.extend_from_slice(suffix);
        docs.push(bytes);
    }
    let wide: Vec<String> = (0..2_000).map(|i| format!(r#""k{i}":{i}"#)).collect();
    let wide = wide.join(",");
    docs.push(format!("{open},{wide},\"k7\":0}}").into_bytes());
    docs.push(format!("{open},{wide},\"k\\u0037\":0}}").into_bytes());
    docs
}

/// Variants of `doc` that are still one valid JSON object with the same claims: the reader must keep them Live.
fn tolerated_from(doc: &str) -> Vec<String> {
    let open = doc.strip_suffix('}').expect("an object");
    vec![
        format!(" {doc}"),
        format!("{doc}\n"),
        format!("\t\r\n{doc}\n"),
        format!("{open},\"x\":\"\\ud83d\\ude00\"}}"),
        format!("{open},\"x\":\"\u{1f600}\"}}"),
        format!("{open},\"x\":\"caf\u{e9}\"}}"),
        format!("{open},\"x\":{{\"y\":[1,2,{{\"z\":null}}]}}}}"),
        format!("{open},\"x\":[[[[[[[[[[1]]]]]]]]]]}}"),
    ]
}

fn resource_and_signer() -> (Signer, Resource) {
    let signer = Signer::new();
    let resource = verifier(&signer);
    (signer, resource)
}

#[test]
fn the_borrowed_reader_refuses_selected_non_canonical_typ_alg_and_numeric_dates_in_corpus() {
    let (signer, resource) = resource_and_signer();
    let mut answers = std::collections::BTreeSet::new();
    let mut count = 0_usize;
    let mut non_canonical_refused = 0_usize;
    let patterns = [
        (true, r#""typ":"application/at+jwtx""#),
        (true, r#""typ":"at+jw""#),
        (true, r#""typ":"JWT""#),
        (true, r#""typ":5"#),
        (true, r#""typ":null"#),
        (true, r#""alg":"es256""#),
        (true, r#""alg":"none""#),
        (true, r#""alg":"HS256""#),
        (true, r#""alg":null"#),
        (false, r#""exp":"1700000600""#),
        (false, r#""nbf":"1700000600""#),
    ];
    let mut matched = vec![0_usize; patterns.len()];
    for (header, payload) in corpus() {
        let h_str = std::str::from_utf8(&header).unwrap_or("");
        let p_str = std::str::from_utf8(&payload).unwrap_or("");
        let mut must_refuse = false;
        for (i, &(in_hdr, pat)) in patterns.iter().enumerate() {
            let hay = if in_hdr { h_str } else { p_str };
            if hay.contains(pat) {
                matched[i] += 1;
                must_refuse = true;
            }
        }
        let jwt = jws_bytes(&signer, &header, &payload);
        let bearer = [("authorization", format!("Bearer {jwt}"))];
        let bearer_ans = same_answer(&resource, &bearer);
        let dpop = [("authorization", format!("DPoP {jwt}"))];
        let dpop_ans = same_answer(&resource, &dpop);
        if must_refuse {
            assert!(
                !bearer_ans.contains("Live(") && !dpop_ans.contains("Live("),
                "non-canonical RFC 9068/7519 token must be refused: h={h_str} p={p_str} -> bearer={bearer_ans} dpop={dpop_ans}"
            );
            non_canonical_refused += 1;
        }
        answers.insert(bearer_ans);
        answers.insert(dpop_ans);
        count += 2;
    }
    let live = answers.iter().filter(|a| a.contains("Live(")).count();
    println!(
        "corpus: {count} requests, {} distinct answers, {live} live, {non_canonical_refused} non-canonical refused",
        answers.len()
    );
    assert!(answers.len() >= 25, "{answers:#?}");
    assert!(live >= 4);
    for (i, (_, pat)) in patterns.iter().enumerate() {
        assert!(matched[i] >= 1, "pattern {pat} never matched corpus");
    }
}

#[test]
fn token_parse_treats_null_expires_in_and_null_scope_as_absent() {
    let parsed = crate::token::parse(
        br#"{"access_token":"tok-1","token_type":"Bearer","expires_in":null,"scope":null}"#,
    )
    .expect("null expires_in and null scope must be treated as absent");
    assert_eq!(parsed.expires_in, crate::token::SILENT_EXPIRES_IN_S);
    assert!(parsed.scope.is_none());
    assert!(!parsed.invalid_scope_report);
}

#[test]
fn the_borrowed_reader_refuses_every_malformed_document() {
    let (signer, resource) = resource_and_signer();
    let header = object(&BASE_HEADER);
    let payload = object(&BASE_PAYLOAD);
    let live = |h: &[u8], p: &[u8]| {
        let jwt = jws_bytes(&signer, h, p);
        same_answer(&resource, &[("authorization", format!("Bearer {jwt}"))])
    };
    // The control: the well-formed base pair is Live, so a refusal below is the malformation's alone.
    let base = live(header.as_bytes(), payload.as_bytes());
    assert!(base.contains("Live("), "{base}");
    let mut count = 0_usize;
    for (bad_header, doc) in [(true, &header), (false, &payload)] {
        for bad in malformed_from(doc) {
            let (h, p) = if bad_header {
                (bad.as_slice(), payload.as_bytes())
            } else {
                (header.as_bytes(), bad.as_slice())
            };
            let ans = live(h, p);
            assert!(
                !ans.contains("Live("),
                "malformed document must never be Live: {} -> {ans}",
                String::from_utf8_lossy(&bad)
            );
            count += 1;
        }
        for fine in tolerated_from(doc) {
            let (h, p) = if bad_header {
                (fine.as_bytes(), payload.as_bytes())
            } else {
                (header.as_bytes(), fine.as_bytes())
            };
            let ans = live(h, p);
            assert!(
                ans.contains("Live("),
                "valid JSON must stay Live: {fine} -> {ans}"
            );
        }
    }
    println!("malformed: {count} requests");
}

#[test]
fn the_borrowed_reader_judges_bound_tokens_and_their_proofs() {
    let (signer, resource) = resource_and_signer();
    let client = Signer::new();
    let thumb = client.thumbprint();
    let mut lives = 0_usize;
    let escaped = format!("{}\\u0041{}", &thumb[..5], &thumb[6..]);
    let cnfs = [
        format!(r#"{{"jkt":"{thumb}"}}"#),
        format!(r#"{{"j\u006bt":"{thumb}"}}"#),
        format!(r#"{{ "jkt" : "{thumb}" }}"#),
        format!(r#"{{"jkt":"{thumb}","x":1}}"#),
        format!(r#"{{"jkt":"{thumb}","jkt":"{thumb}"}}"#),
        format!(r#"{{"jkt":"{escaped}"}}"#),
        format!(r#"{{"jkt":"{}"}}"#, "A".repeat(43)),
        format!(r#"{{"jkt":{thumb:?}}}"#),
    ];
    for cnf in &cnfs {
        let payload = vary(&BASE_PAYLOAD, "cnf", Some(cnf), &[]);
        let jwt = jws_bytes(&signer, object(&BASE_HEADER).as_bytes(), payload.as_bytes());
        let proofs = [
            proof(&client, "GET", "https://rs.example/api/items", &jwt),
            proof(&client, "POST", "https://rs.example/api/items", &jwt),
            proof(&client, "GET", "https://rs.example/api/items", "other"),
        ];
        for p in &proofs {
            let headers = [
                ("authorization", format!("DPoP {jwt}")),
                ("dpop", p.clone()),
            ];
            let answer = same_answer(&resource, &headers);
            lives += usize::from(answer.contains("Live("));
            let headers = [
                ("authorization", format!("Bearer {jwt}")),
                ("dpop", p.clone()),
            ];
            let bearer_ans = same_answer(&resource, &headers);
            assert!(
                !bearer_ans.contains("Live("),
                "bound token presented under Bearer must never be Live: {bearer_ans}"
            );
        }
    }
    println!("bound: {lives} live");
    assert!(lives >= 4);
}

#[test]
fn the_borrowed_reader_never_panics_on_mutated_tokens() {
    struct Xorshift(u64);
    impl Xorshift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % n as u64).unwrap()
        }
    }
    const POOL: &[u8] = b"\"\\{}[],:0123456789-+.eE\xff\x00 tfnulu/";
    const SNIPPETS: &[&[u8]] = &[
        b",\"sub\":\"x\"",
        b",\"aud\":[\"a\"]",
        b",\"aud\":[\"a\",\"b\"]",
        b",\"exp\":1",
        b",\"nbf\":-5",
        b",\"nbf\":1700000100",
        b",\"cnf\":{\"jkt\":\"a\"}",
        b",\"iss\":\"x\"",
        b",\"crit\":[]",
        b",\"b64\":false",
        b",\"typ\":\"x\"",
        b",\"kid\":\"\"",
        b"\\u0073ub",
        b"\\ud800",
        b"\xe2\x82",
        b"1e999",
    ];
    fn mutate(rng: &mut Xorshift, base: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        for _ in 0..=rng.below(3) {
            let at = rng.below(v.len() + 1);
            match rng.below(5) {
                0 if !v.is_empty() => {
                    v.remove(at.min(v.len() - 1));
                }
                1 => v.insert(at, POOL[rng.below(POOL.len())]),
                2 if !v.is_empty() => {
                    let at = at.min(v.len() - 1);
                    v[at] = POOL[rng.below(POOL.len())];
                }
                3 => {
                    let end = (at + rng.below(40)).min(v.len());
                    let chunk = v[at..end].to_vec();
                    let tail = v.split_off(at);
                    v.extend_from_slice(&chunk);
                    v.extend_from_slice(&tail);
                }
                _ => {
                    let snippet = SNIPPETS[rng.below(SNIPPETS.len())];
                    let at = at.min(v.len().saturating_sub(1));
                    let tail = v.split_off(at);
                    v.extend_from_slice(snippet);
                    v.extend_from_slice(&tail);
                }
            }
        }
        v
    }
    let (signer, resource) = resource_and_signer();
    let header = object(&BASE_HEADER).into_bytes();
    let payload = object(&BASE_PAYLOAD).into_bytes();
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    let mut answers = std::collections::BTreeSet::new();
    for _ in 0..6_000 {
        let h = if rng.below(4) == 0 {
            mutate(&mut rng, &header)
        } else {
            header.clone()
        };
        let p = if rng.below(8) == 0 {
            payload.clone()
        } else {
            mutate(&mut rng, &payload)
        };
        let jwt = jws_bytes(&signer, &h, &p);
        let scheme = if rng.below(5) == 0 { "DPoP" } else { "Bearer" };
        let headers = [("authorization", format!("{scheme} {jwt}"))];
        answers.insert(same_answer(&resource, &headers));
    }
    println!("mutated: {} distinct answers", answers.len());
    assert!(answers.len() >= 10, "{answers:#?}");
}

/// One verify of a valid token builds at most this many JSON DOMs or name sets: a per-request DOM must not return.
const VERIFY_DOM_BUDGET: usize = 0;

#[test]
fn verifying_a_valid_token_builds_no_dom() {
    let (signer, resource) = resource_and_signer();
    let jwt = token(&signer, r#""https://rs.example/api""#, None);
    let headers = [("authorization", format!("Bearer {jwt}"))];
    let pairs: Vec<_> = headers
        .iter()
        .map(|(name, value)| Header {
            name,
            value: value.as_bytes(),
        })
        .collect();
    let req = request(&pairs);
    live(resource.judge(&TestCrypto, &req).unwrap());
    let before = crate::jwks::dom_work::count();
    let verdict = resource.judge(&TestCrypto, &req).unwrap();
    let used = crate::jwks::dom_work::count() - before;
    live(verdict);
    println!("oauth verify DOM work: {used} (budget {VERIFY_DOM_BUDGET})");
    assert!(
        used == VERIFY_DOM_BUDGET,
        "oauth verify DOM work: {used} (budget {VERIFY_DOM_BUDGET})"
    );
}

#[test]
fn verifying_a_small_dpop_proof_builds_no_member_name_sets() {
    let (issuer, client) = (Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let token = token(&issuer, r#""a""#, Some(&client.thumbprint()));
    let headers = [
        ("authorization", format!("DPoP {token}")),
        (
            "dpop",
            proof(&client, "GET", "https://rs.example/api/items", &token),
        ),
    ];
    let before = crate::jwks::dom_work::count();
    assert!(live(judge(&resource, &headers)).bound.is_some());
    assert_eq!(crate::jwks::dom_work::count() - before, 2);
}

#[test]
fn fractional_pre_epoch_not_before_dates_are_already_valid() {
    let (signer, resource) = resource_and_signer();
    let header = object(&BASE_HEADER);
    for nbf in ["-0.5", "-1e2"] {
        let payload = vary(&BASE_PAYLOAD, "nbf", Some(nbf), &[]);
        let token = signer.jws(&header, &payload);
        live(judge(
            &resource,
            &[("authorization", format!("Bearer {token}"))],
        ));
    }
}

#[test]
fn unescaped_claim_text_borrows_its_original_json_bytes() {
    let json = br#""the-subject""#;
    let mut arena = SecureVec::zeroed(json.len());
    let raw = sonic_rs::from_slice_borrowed_native::<sonic_rs::BorrowedRaw<'_>>(json, &mut arena)
        .unwrap();
    let text = crate::jwks::text_of(raw).unwrap();
    assert_eq!(text, "the-subject");
    assert!(matches!(text, std::borrow::Cow::Borrowed(_)));
    let start = json.as_ptr() as usize;
    let at = text.as_ptr() as usize;
    assert!(at >= start && at + text.len() <= start + json.len());

    let escaped = br#""the\u002dsubject""#;
    let mut arena = SecureVec::zeroed(escaped.len());
    let raw =
        sonic_rs::from_slice_borrowed_native::<sonic_rs::BorrowedRaw<'_>>(escaped, &mut arena)
            .unwrap();
    assert_eq!(crate::jwks::text_of(raw).as_deref(), Some("the-subject"));
}

/// The JOSE header of `client`'s DPoP proofs.
fn proof_header(client: &Signer) -> String {
    format!(
        r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{}}}"#,
        client.jwk()
    )
}

/// A DPoP proof by `client` over `token` for this module's request, with `header` as its JOSE header and `iat`
/// as written in JSON.
fn proof_parts(client: &Signer, header: &str, token: &str, iat: &str) -> String {
    let ath = b64url(&sha256(token.as_bytes()));
    client.jws(
        header,
        &format!(
            r#"{{"jti":"p-1","htm":"GET","htu":"https://rs.example/api/items","iat":{iat},"ath":"{ath}"}}"#
        ),
    )
}

/// RFC 7519 section 2: a NumericDate need not be an integer. `exp` rounds down and `nbf` up, each toward refusal; a
/// proof's `iat` rounds down, which ages it toward the past bound of its window but moves it away from the future
/// bound (a proof up to `CLOCK_SKEW_S` plus a fraction of a second ahead is taken). A negative date, or one no u64
/// holds, is refused.
#[test]
fn numeric_dates_with_a_fraction_are_read_and_rounded() {
    let (issuer, client) = (Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let bearer = |members: &str| {
        let token = issuer.jws(
            r#"{"typ":"at+jwt","alg":"ES256","kid":"as-1"}"#,
            &format!(r#"{{"iss":"{ISSUER}","sub":"u","aud":"a"{members}}}"#),
        );
        judge(&resource, &[("authorization", format!("Bearer {token}"))])
    };
    assert_eq!(
        live(bearer(&format!(r#","exp":{}.9"#, NOW + 600))).expires_at,
        NOW + 600
    );
    assert_eq!(live(bearer(r#","exp":1.7000006e9"#)).expires_at, NOW + 600);
    match bearer(&format!(r#","exp":{NOW}.5"#)) {
        Verdict::Refused { code, .. } => assert_eq!(code, Deny::Expired),
        other => panic!("expected an expired token, got {other:?}"),
    }
    for exp in ["-1.5", "1e30", "18446744073709551616.5"] {
        let why = refused_bad(bearer(&format!(r#","exp":{exp}"#)));
        assert!(why.contains("exp"), "{exp}: {why}");
    }
    // nbf rounds up: NOW + 59.5 is NOW + 60, inside the clock skew; NOW + 60.5 is NOW + 61, outside it.
    let exp = format!(r#","exp":{}"#, NOW + 600);
    live(bearer(&format!(r#"{exp},"nbf":{}.5"#, NOW + 59)));
    let why = refused_bad(bearer(&format!(r#"{exp},"nbf":{}.5"#, NOW + 60)));
    assert!(why.contains("nbf"), "{why}");

    let bound = token(
        &issuer,
        &format!(r#""{AUDIENCE}""#),
        Some(&client.thumbprint()),
    );
    let dpop = |iat: &str| {
        judge(
            &resource,
            &[
                ("authorization", format!("DPoP {bound}")),
                (
                    "dpop",
                    proof_parts(&client, &proof_header(&client), &bound, iat),
                ),
            ],
        )
    };
    let (_, _, replays) = answer_of(&live(dpop(&format!("{NOW}.5"))));
    assert_eq!(replays[0].0, access::MAX_PROOF_AGE_S + 1);
    for iat in [format!("{}.5", NOW - 301), "-1.5".to_owned()] {
        let why = refused_bad(dpop(&iat));
        assert!(why.contains("iat"), "{iat}: {why}");
    }
}

/// The host's crypto, counting the signatures it is asked to check.
struct Counting(std::sync::atomic::AtomicUsize);

impl access::Crypto for Counting {
    fn verify(
        &self,
        sig: Sig,
        key: Key<'_>,
        msg: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        access::Crypto::verify(&TestCrypto, sig, key, msg, signature)
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr> {
        access::Crypto::sha256(&TestCrypto, data)
    }
}

/// A proof by a key the token is not bound to is refused on the key's thumbprint, before its signature (which may
/// be an expensive one to check) is verified.
#[test]
fn a_proof_by_another_key_is_refused_before_its_signature_is_checked() {
    let (issuer, client, other) = (Signer::new(), Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let bound = token(
        &issuer,
        &format!(r#""{AUDIENCE}""#),
        Some(&client.thumbprint()),
    );
    let pairs = [
        ("authorization", format!("DPoP {bound}")),
        (
            "dpop",
            proof(&other, "GET", "https://rs.example/api/items", &bound),
        ),
    ];
    let headers: Vec<_> = pairs
        .iter()
        .map(|(name, value)| Header {
            name,
            value: value.as_bytes(),
        })
        .collect();
    let crypto = Counting(std::sync::atomic::AtomicUsize::new(0));
    let why = refused_bad(resource.judge(&crypto, &request(&headers)).unwrap());
    assert!(why.contains("bound to"), "{why}");
    assert_eq!(
        crypto.0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only the access token's signature is checked"
    );
}

/// RFC 9449 section 4.3: a proof whose JOSE header or key this verifier does not take is refused, each by name:
/// another `typ`, a `crit` header, `b64` false, a symmetric or absent algorithm, an algorithm its key does not fit,
/// a key carrying private material, no key at all.
#[test]
fn a_dpop_proof_header_or_key_this_verifier_does_not_take_is_refused() {
    let (issuer, client) = (Signer::new(), Signer::new());
    let resource = verifier(&issuer);
    let bound = token(
        &issuer,
        &format!(r#""{AUDIENCE}""#),
        Some(&client.thumbprint()),
    );
    let jwk = client.jwk();
    let (x, y) = client.xy();
    let private = format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}","d":"{x}"}}"#);
    let declared = format!(r#"{{"kty":"EC","crv":"P-256","alg":"ES384","x":"{x}","y":"{y}"}}"#);
    for (header, words) in [
        (
            format!(r#"{{"typ":"JWT","alg":"ES256","jwk":{jwk}}}"#),
            "typ",
        ),
        (format!(r#"{{"alg":"ES256","jwk":{jwk}}}"#), "typ"),
        (
            format!(r#"{{"typ":"dpop+jwt","alg":"ES256","crit":["exp"],"jwk":{jwk}}}"#),
            "critical",
        ),
        (
            format!(r#"{{"typ":"dpop+jwt","alg":"ES256","b64":false,"jwk":{jwk}}}"#),
            "b64",
        ),
        (
            format!(r#"{{"typ":"dpop+jwt","alg":"none","jwk":{jwk}}}"#),
            "algorithm",
        ),
        (
            format!(r#"{{"typ":"dpop+jwt","alg":"HS256","jwk":{jwk}}}"#),
            "algorithm",
        ),
        (format!(r#"{{"typ":"dpop+jwt","jwk":{jwk}}}"#), "algorithm"),
        (
            format!(r#"{{"typ":"dpop+jwt","alg":"ES384","jwk":{jwk}}}"#),
            "does not fit",
        ),
        (
            format!(r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{declared}}}"#),
            "does not fit",
        ),
        (
            format!(r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{private}}}"#),
            "private",
        ),
        (r#"{"typ":"dpop+jwt","alg":"ES256"}"#.to_owned(), "no jwk"),
    ] {
        let headers = [
            ("authorization", format!("DPoP {bound}")),
            (
                "dpop",
                proof_parts(&client, &header, &bound, &NOW.to_string()),
            ),
        ];
        let why = refused_bad(judge(&resource, &headers));
        assert!(why.contains(words), "{header}: {why}");
    }
    // The same proof with its own header is live.
    let headers = [
        ("authorization", format!("DPoP {bound}")),
        (
            "dpop",
            proof_parts(&client, &proof_header(&client), &bound, &NOW.to_string()),
        ),
    ];
    live(judge(&resource, &headers));
}
