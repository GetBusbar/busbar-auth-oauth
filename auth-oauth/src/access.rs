// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `verify`: the OAuth access tokens one external authorization server issues (RFC 9068 JWT access tokens), and
//! their sender constraint (RFC 9449 DPoP). The answer states the verdict facts (E01): VF_AUDIENCE, the audience
//! the token is bound to as opaque text (core compares it with the route's configured audience; this plugin never
//! judges an audience); VF_BOUND, only when the token is sender-constrained AND its proof verified; VF_LIVE_UNTIL,
//! the token's `exp`. This plugin never sees a credential Busbar issued: core judges those first.
//!
//! **Pure compute.** `verify` reads only the keys `open` and `refresh` fetched (the FETCH Need runs there, never
//! here) and the request; the host verifies every signature. A key id the held set does not name is KEYS_STALE (core
//! refreshes once and asks again); this module never refetches.
//!
//! **Sender constraint (RFC 9449).** A token whose `cnf` names a `jkt` is live only when presented under the `DPoP`
//! scheme with exactly one `dpop` proof that is a `dpop+jwt` JWS under an asymmetric algorithm, carrying a public
//! `jwk` whose RFC 7638 thumbprint is that `jkt`, signed by it, for this method (`htm`) and URL (`htu`, query and
//! fragment ignored, scheme and host without case), not older than [`MAX_PROOF_AGE_S`] nor further ahead than
//! [`CLOCK_SKEW_S`], with a `jti`, and an `ath` that is this token's hash. The proof's `jti` is single use: the answer
//! carries a REPLAY claim core takes atomically before it admits the request, held for as long as the proof would
//! still pass. A bound token presented as a bearer, a bound token without its proof, an unbound token presented
//! under `DPoP` (RFC 9449 section 7.1) and a confirmation this plugin cannot verify (any `cnf` member but `jkt`) are
//! refused: absence of VF_BOUND is never how a bound token is turned away.

use std::borrow::Cow;
use std::sync::{Arc, PoisonError, RwLock};

use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt, Key, Sig};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{Deny, Header, Identity, Request as Sent, Sink};
use busbar_plugin_sdk::typed::{failed, Ctx, Fail, Full};
use sonic_rs::{BorrowedRaw, JsonType, JsonValueTrait};
#[cfg(test)]
use sonic_rs::{JsonContainerTrait, Value};

use crate::config::AccessCfg;
use crate::io::KeysIo;
use crate::jwks::{self, date_of, text_of, Alg, Compact, JwkSet, Jws, Members, Round};

/// How old a DPoP proof's `iat` may be. RFC 9449 section 4.3 (10) leaves the window to the server; this is the
/// window core's own issuer holds its proofs to (oauth-as `dpop::MAX_PROOF_AGE`, five minutes), so an external
/// token's proof is held to the same.
pub(crate) const MAX_PROOF_AGE_S: u64 = 300;
/// How far a client's clock may be ahead before a proof's `iat`, or a token's `nbf`, is refused: core's issuer's
/// allowance (oauth-as `CLOCK_SKEW_LEEWAY`, one minute). None is granted on `exp`.
pub(crate) const CLOCK_SKEW_S: u64 = 60;
/// The longest DPoP proof read (oauth-as `dpop::MAX_PROOF_BYTES`).
pub(crate) const MAX_PROOF_BYTES: usize = 4_096;
/// The longest proof `jti` accepted (oauth-as `dpop::MAX_JTI_BYTES`).
pub(crate) const MAX_JTI_BYTES: usize = 128;
/// The longest VF_AUDIENCE text (busbar-plugin-sdk auth `VF_AUDIENCE`: at most 512 bytes).
const VF_AUDIENCE_MAX: usize = 512;

/// The request line a token arrives on, and the proof's (lowercase).
pub(crate) const AUTHORIZATION: &str = "authorization";
pub(crate) const DPOP: &str = "dpop";

/// The host's signature check and SHA-256 as `verify` sees them (sync: `verify` runs inside one host call).
pub(crate) trait Crypto {
    /// Ok(true) valid, Ok(false) not (`HostExt::verify`).
    fn verify(
        &self,
        sig: Sig,
        key: Key<'_>,
        msg: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr>;
    /// The SHA-256 of `data` (`HostExt::digest`).
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr>;
}

/// The production crypto: the host's.
pub(crate) struct HostCrypto<'h>(pub Ctx<'h>);

impl Crypto for HostCrypto<'_> {
    fn verify(
        &self,
        sig: Sig,
        key: Key<'_>,
        msg: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr> {
        self.0.services().verify(sig, key, msg, signature)
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr> {
        let mut digest = Digest::empty();
        self.0
            .services()
            .digest_into(Hash::Sha256, data, &mut digest)?;
        <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| CryptoErr::Rng)
    }
}

/// The parts of one inbound request `verify` reads.
pub(crate) struct Request<'r> {
    pub method: &'r str,
    /// As the client addressed it (`:authority`, else `Host`).
    pub authority: &'r str,
    /// The path, without the query.
    pub path: &'r str,
    /// Header names lowercase.
    pub headers: Headers<'r>,
    /// The one clock reading of this verify (core's).
    pub now_s: u64,
}

/// Where a request's headers are read: the request core sent, or (the unit tests) a list.
#[derive(Clone, Copy)]
pub(crate) struct Headers<'r> {
    sent: Option<Sent<'r>>,
    list: &'r [Header<'r>],
}

#[cfg(test)]
impl<'r> Headers<'r> {
    pub(crate) fn list(list: &'r [Header<'r>]) -> Self {
        Headers { sent: None, list }
    }
}

impl<'r> Request<'r> {
    pub(crate) fn of(req: &Sent<'r>) -> Request<'r> {
        Request {
            method: req.method,
            authority: req.authority,
            path: req.path,
            headers: Headers {
                sent: Some(*req),
                list: &[],
            },
            now_s: req.now_s,
        }
    }

    /// Every field value of header `name` before text decoding.
    fn raw_values(&self, name: &'static str) -> impl Iterator<Item = &'r [u8]> + '_ {
        let Headers { sent, list } = self.headers;
        sent.into_iter()
            .flat_map(|sent| sent.headers())
            .chain(list.iter().copied())
            .filter(move |header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }
}

/// A field value as header text, `None` when it holds a byte no header text holds.
fn header_text(value: &[u8]) -> Option<&str> {
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return None;
    }
    std::str::from_utf8(value).ok()
}

/// The scheme a token was presented under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Bearer,
    Dpop,
}

/// What the request's `authorization` lines come to.
enum Presented<'r> {
    /// No `Bearer` or `DPoP` line: not this plugin's credential.
    None,
    One(Scheme, &'r str),
    /// More than one: which one is meant is not decidable.
    Several,
}

/// Every `Bearer` or `DPoP` line counts toward [`Presented::Several`], one whose token is not header text
/// included; such a token is no credential this verifier reads, so alone it is [`Presented::None`].
fn presented<'r>(req: &Request<'r>) -> Presented<'r> {
    let mut found = None;
    let mut lines = 0_usize;
    for value in req.raw_values(AUTHORIZATION) {
        let Some(space) = value.iter().position(|&b| b == b' ') else {
            continue;
        };
        let (scheme, token) = (&value[..space], &value[space + 1..]);
        let token = &token[token.iter().take_while(|&&b| b == b' ').count()..];
        let scheme = if scheme.eq_ignore_ascii_case(b"bearer") {
            Scheme::Bearer
        } else if scheme.eq_ignore_ascii_case(b"dpop") {
            Scheme::Dpop
        } else {
            continue;
        };
        if token.is_empty() {
            continue;
        }
        lines += 1;
        if lines > 1 {
            return Presented::Several;
        }
        found = header_text(token).map(|token| (scheme, token));
    }
    found.map_or(Presented::None, |(s, t)| Presented::One(s, t))
}

/// A replay claim: the proof's `jti` under its key, held for `ttl_s`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Replay {
    pub ttl_s: u64,
    pub key: String,
}

/// A live token: the identity and the verdict facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Live {
    pub subject: String,
    pub client_id: Option<String>,
    pub scope: Option<String>,
    pub expires_at: u64,
    /// The one audience the token names, as written; `None` when it names several (or one too long to state).
    pub audience: Option<String>,
    /// Present only for a sender-constrained token whose proof verified.
    pub bound: Option<Replay>,
}

/// Where a live answer is written after its subject: core's identity sink, or (the unit tests) a recorder.
pub(crate) trait Admit {
    fn claim(&mut self, name: &str, value: &[u8]) -> Result<(), Full>;
    fn expires_at_s(&mut self, epoch_s: u64) -> Result<(), Full>;
    fn live_until_s(&mut self, epoch_s: u64) -> Result<(), Full>;
    fn audience(&mut self, audience: &str) -> Result<(), Full>;
    fn bound(&mut self) -> Result<(), Full>;
    fn replay(&mut self, key: &str, ttl_s: u64) -> Result<(), Full>;
}

impl<W: Sink> Admit for Identity<'_, W> {
    fn claim(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        Identity::claim(self, name, value)
    }
    fn expires_at_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        Identity::expires_at_s(self, epoch_s)
    }
    fn live_until_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        Identity::live_until_s(self, epoch_s)
    }
    fn audience(&mut self, audience: &str) -> Result<(), Full> {
        Identity::audience(self, audience)
    }
    fn bound(&mut self) -> Result<(), Full> {
        Identity::bound(self)
    }
    fn replay(&mut self, key: &str, ttl_s: u64) -> Result<(), Full> {
        Identity::replay(self, key, ttl_s)
    }
}

impl Live {
    /// After the subject: the claims, then the facts (expiry, live-until, audience?, bound?), then the replay claim?.
    pub(crate) fn write(&self, id: &mut impl Admit) -> Result<(), Full> {
        if let Some(client_id) = &self.client_id {
            id.claim("client_id", client_id.as_bytes())?;
        }
        if let Some(scope) = &self.scope {
            id.claim("scope", scope.as_bytes())?;
        }
        id.expires_at_s(self.expires_at)?;
        id.live_until_s(self.expires_at)?;
        if let Some(audience) = &self.audience {
            id.audience(audience)?;
        }
        if let Some(replay) = &self.bound {
            id.bound()?;
            id.replay(&replay.key, replay.ttl_s)?;
        }
        Ok(())
    }
}

/// What judging one request comes to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Live(Live),
    /// Not this issuer's token, and the words a debug line gives it.
    NotMine(Cow<'static, str>),
    /// This issuer's token, and it fails: the refusal code and the words a log line gives it (never a token).
    Refused {
        code: Deny,
        why: String,
    },
    /// The host should refresh the issuer's key set before trying again.
    KeysStale,
}

fn bad(why: impl Into<String>) -> Verdict {
    Verdict::Refused {
        code: Deny::BadCredential,
        why: why.into(),
    }
}

/// A crypto answer as a signature verdict: invalid and malformed keys or signatures are a refusal of the token;
/// a backend failure or an algorithm the backend refuses is the host's, never the token's.
fn checked(answer: Result<bool, CryptoErr>) -> Result<bool, Fail> {
    match answer {
        Ok(valid) => Ok(valid),
        Err(CryptoErr::Bad | CryptoErr::Invalid) => Ok(false),
        Err(other) => Err(Fail::from(other)),
    }
}

/// One verifier instance: its settings and the key set it holds. The set is replaced whole by a fetch; a verify
/// clones an `Arc`, so no lock is held across a judgement.
pub(crate) struct Resource {
    cfg: AccessCfg,
    keys: RwLock<Option<Arc<JwkSet>>>,
}

impl Resource {
    pub(crate) fn new(cfg: AccessCfg) -> Resource {
        Resource {
            cfg,
            keys: RwLock::new(None),
        }
    }

    pub(crate) fn cfg(&self) -> &AccessCfg {
        &self.cfg
    }

    /// Hold `set` as the key set.
    pub(crate) fn hold_keys(&self, set: JwkSet) {
        let set = Arc::new(set);
        let displaced = {
            let mut keys = self.keys.write().unwrap_or_else(PoisonError::into_inner);
            keys.replace(set)
        };
        drop(displaced);
    }

    fn keys(&self) -> Option<Arc<JwkSet>> {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Fetch the key set and hold it; the number of entries skipped as unusable. What was held stays on any
    /// failure.
    ///
    /// # Errors
    /// FAILED: the FETCH's own failure, a status that is not 2xx (`F_UPSTREAM`), a body that is not a key set
    /// (`F_PROTOCOL`).
    pub(crate) async fn refresh_keys<K: KeysIo>(&self, io: &K) -> Result<usize, Fail> {
        let answer = io
            .get(&self.cfg.jwks_url, self.cfg.max_response)
            .await
            .map_err(Fail::from)?;
        if !(200..300).contains(&answer.status) {
            return Err(Fail::failed_because(
                failed::F_UPSTREAM,
                format!("the key set answered HTTP {}", answer.status),
            ));
        }
        let set = JwkSet::parse(&answer.body)
            .map_err(|why| Fail::failed_because(failed::F_PROTOCOL, why))?;
        let skipped = set.skipped;
        self.hold_keys(set);
        Ok(skipped)
    }

    /// Judge `req`.
    ///
    /// # Errors
    /// FAILED `F_UNAVAILABLE` when no key set has been fetched and the token does not name a key.
    /// Host crypto failures are propagated.
    pub(crate) fn judge<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        req: &Request<'_>,
    ) -> Result<Verdict, Fail> {
        let (scheme, token) = match presented(req) {
            Presented::None => {
                return Ok(Verdict::NotMine(Cow::Borrowed(
                    "no Bearer or DPoP credential presented",
                )))
            }
            Presented::Several => {
                return Ok(bad("more than one Bearer or DPoP credential presented"))
            }
            Presented::One(scheme, token) => (scheme, token),
        };
        let not_a_jwt = || {
            Verdict::NotMine(Cow::Borrowed(
                "the credential is not a JWT: not this issuer's token",
            ))
        };
        let Some(compact) = Compact::split(token) else {
            return Ok(not_a_jwt());
        };
        let Some(mut decoded) = compact.decode() else {
            return Ok(not_a_jwt());
        };
        let Some((header, payload)) = decoded.read() else {
            return Ok(not_a_jwt());
        };
        if !payload.any_text_is("iss", &self.cfg.issuer) {
            return Ok(Verdict::NotMine(Cow::Borrowed(
                "the token does not name this issuer",
            )));
        }
        if !(header.unique() && payload.unique()) {
            return Ok(bad("the token repeats a header or claim name"));
        }
        if !at_jwt(header.text("typ").as_deref()) {
            return Ok(bad("the token's typ is not at+jwt (RFC 9068 section 4)"));
        }
        if header.get("crit").is_some() {
            return Ok(bad(
                "the token names critical header parameters this verifier does not read",
            ));
        }
        if !header.absent_or_true("b64") {
            return Ok(bad("the token's b64 must be true when present"));
        }
        let Some(alg) = header.text("alg").as_deref().and_then(Alg::from_name) else {
            return Ok(bad(
                "the token's algorithm is not an asymmetric one this verifier reads",
            ));
        };
        let Some(signature) = compact.signature_for(alg) else {
            return Ok(bad(
                "the token’s signature has an invalid encoding or length",
            ));
        };
        let kid_text = header.text("kid");
        let kid = kid_text.as_deref();
        if kid.is_none_or(str::is_empty) && header.get("kid").is_some() {
            return Ok(bad("the token's kid must be a nonempty string"));
        }
        let Some(keys) = self.keys() else {
            if kid.is_some() {
                return Ok(Verdict::KeysStale);
            }
            return Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the issuer's key set has not been fetched yet; the token cannot be judged",
            ));
        };
        let mut candidates = keys.candidates(kid, alg);
        let Some(first) = candidates.next() else {
            if kid.is_some_and(|id| !keys.contains_kid(id)) {
                return Ok(Verdict::KeysStale);
            }
            return Ok(bad("no key of the issuer's set matches the token"));
        };
        if kid.is_none() && candidates.next().is_some() {
            return Ok(bad("the token names no key and more than one key fits"));
        }
        let mut valid = false;
        for key in std::iter::once(first).chain(candidates) {
            if checked(crypto.verify(
                alg.sig(),
                key.material.key(),
                compact.signing_input.as_bytes(),
                &signature,
            ))? {
                valid = true;
                break;
            }
        }
        if !valid {
            return Ok(bad("no key of the issuer's set verifies the token"));
        }
        let now = req.now_s;
        let Some(exp) = payload.get("exp").and_then(|raw| date_of(raw, Round::Down)) else {
            return Ok(bad("the token states no NumericDate exp"));
        };
        if now >= exp {
            return Ok(Verdict::Refused {
                code: Deny::Expired,
                why: String::from("the token has expired"),
            });
        }
        if let Err(why) = check_not_before_raw(payload.get("nbf"), now) {
            return Ok(bad(why));
        }
        let Some(subject) = payload.text("sub").filter(|s| !s.is_empty()) else {
            return Ok(bad("the token names no subject"));
        };
        let audience = match audience_of_raw(payload.get("aud")) {
            Ok(audience) => audience,
            Err(why) => return Ok(bad(why)),
        };
        let bound = match (confirmation_raw(&payload), scheme) {
            (Ok(None), Scheme::Bearer) => None,
            (Ok(None), Scheme::Dpop) => {
                return Ok(bad(
                    "a token that is not sender-constrained was presented under DPoP",
                ))
            }
            (Ok(Some(_)), Scheme::Bearer) => {
                return Ok(bad("a sender-constrained token was presented as a bearer"))
            }
            (Ok(Some(jkt)), Scheme::Dpop) => match self.proof(crypto, req, token, &jkt)? {
                Ok(replay) => Some(replay),
                Err(why) => return Ok(bad(why)),
            },
            (Err(why), _) => return Ok(bad(why)),
        };
        Ok(Verdict::Live(Live {
            subject: subject.into_owned(),
            client_id: payload.text("client_id").map(Cow::into_owned),
            scope: payload.text("scope").map(Cow::into_owned),
            expires_at: exp,
            audience,
            bound,
        }))
    }

    /// The request's DPoP proof judged for `token`, bound to `jkt` (RFC 9449 section 4.3, then section 7.1's key
    /// binding): the replay claim of a proof that holds, or why it does not.
    fn proof<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        req: &Request<'_>,
        token: &str,
        jkt: &str,
    ) -> Result<Result<Replay, &'static str>, Fail> {
        let mut proofs = req.raw_values(DPOP);
        let Some(value) = proofs.next() else {
            return Ok(Err(
                "a sender-constrained token was presented without a DPoP proof",
            ));
        };
        if proofs.next().is_some() {
            return Ok(Err("more than one DPoP proof presented"));
        }
        if value.len() > MAX_PROOF_BYTES {
            return Ok(Err("the DPoP proof is longer than a proof is read"));
        }
        let Some(text) = header_text(value) else {
            return Ok(Err("the DPoP proof is not valid header text"));
        };
        let Some(proof) = Jws::parse(text) else {
            return Ok(Err("the DPoP proof is not a JWS"));
        };
        if !proof.has_unique_members() {
            return Ok(Err("the DPoP proof repeats a header or claim name"));
        }
        if !proof
            .header_str("typ")
            .is_some_and(|t| t.eq_ignore_ascii_case("dpop+jwt"))
        {
            return Ok(Err("the DPoP proof's typ is not dpop+jwt"));
        }
        if proof.header.get("crit").is_some() {
            return Ok(Err("the DPoP proof names critical header parameters"));
        }
        if !proof.encoded_payload() {
            return Ok(Err("the DPoP proof's b64 must be true when present"));
        }
        let Some(alg) = proof.header_str("alg").and_then(Alg::from_name) else {
            return Ok(Err("the DPoP proof's algorithm is not an asymmetric one"));
        };
        let Some(jwk) = proof.header.get("jwk") else {
            return Ok(Err("the DPoP proof carries no jwk"));
        };
        let (key, thumb_input) = match jwks::signing_key(jwk) {
            Ok(found) => found,
            Err(why) => return Ok(Err(why)),
        };
        if !key.fits(alg) {
            return Ok(Err("the DPoP proof's key does not fit its algorithm"));
        }
        // The key must be the one the token is bound to before its signature is checked: a proof by any other key
        // costs no signature verification (an 8192-bit RSA key's included).
        let thumbprint = busbar_plugin_sdk::codec::base64url_encode(
            &crypto.sha256(thumb_input.as_bytes()).map_err(Fail::from)?,
        );
        if thumbprint != jkt {
            return Ok(Err(
                "the DPoP proof's key is not the key the token is bound to",
            ));
        }
        let Some(signature) = proof.signature_for(alg) else {
            return Ok(Err(
                "the DPoP proof signature has an invalid encoding or length",
            ));
        };
        if !checked(crypto.verify(
            alg.sig(),
            key.material.key(),
            proof.signing_input.as_bytes(),
            &signature,
        ))? {
            return Ok(Err("the DPoP proof's signature does not verify"));
        }
        if proof.claim_str("htm") != Some(req.method) {
            return Ok(Err("the DPoP proof's htm is not this request's method"));
        }
        if !proof
            .claim_str("htu")
            .is_some_and(|htu| htu_matches(htu, req.authority, req.path))
        {
            return Ok(Err("the DPoP proof's htu is not this request's URL"));
        }
        let now = req.now_s;
        let Some(iat) = proof.claim_date("iat", Round::Down) else {
            return Ok(Err("the DPoP proof states no NumericDate iat"));
        };
        let Some(ttl_s) = proof_ttl(iat, now) else {
            return Ok(Err("the DPoP proof's iat is outside the window"));
        };
        let Some(jti) = proof
            .claim_str("jti")
            .filter(|j| (1..=MAX_JTI_BYTES).contains(&j.len()))
        else {
            return Ok(Err("the DPoP proof's jti is missing, empty or too long"));
        };
        let ath = busbar_plugin_sdk::codec::base64url_encode(
            &crypto.sha256(token.as_bytes()).map_err(Fail::from)?,
        );
        if proof.claim_str("ath") != Some(ath.as_str()) {
            return Ok(Err("the DPoP proof's ath is not this token's hash"));
        }
        Ok(Ok(Replay {
            ttl_s,
            key: format!("dpop/{thumbprint}/{jti}"),
        }))
    }
}

#[cfg(test)]
/// Whole-second not-before dates before the Unix epoch precede every host clock reading. A NumericDate with a
/// fraction rounds up (RFC 7519 section 2): the token is valid from the whole second after it.
fn check_not_before(nbf: Option<&Value>, now: u64) -> Result<(), &'static str> {
    let Some(nbf) = nbf else {
        return Ok(());
    };
    if let Some(date) = nbf
        .as_number()
        .and_then(|number| jwks::whole_seconds(&number, Round::Up))
    {
        if date > now.saturating_add(CLOCK_SKEW_S) {
            return Err("the token is not valid yet (nbf)");
        }
        return Ok(());
    }
    if nbf.as_raw_number().is_some_and(|number| {
        number
            .as_str()
            .strip_prefix('-')
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
    }) {
        return Ok(());
    }
    Err("the token's nbf is not a NumericDate")
}

/// [`check_not_before`] over the raw payload member: the same answers without a DOM.
fn check_not_before_raw(nbf: Option<BorrowedRaw<'_>>, now: u64) -> Result<(), &'static str> {
    let Some(nbf) = nbf else {
        return Ok(());
    };
    if let Some(date) = date_of(nbf, Round::Up) {
        if date > now.saturating_add(CLOCK_SKEW_S) {
            return Err("the token is not valid yet (nbf)");
        }
        return Ok(());
    }
    if nbf.kind() == JsonType::Number
        && nbf
            .as_json()
            .strip_prefix('-')
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
    {
        return Ok(());
    }
    Err("the token's nbf is not a NumericDate")
}

/// The one audience text to state, or none when the token's audience is several or too long.
fn audience_text(one: Option<&str>) -> Result<Option<String>, &'static str> {
    match one {
        Some("") => Err("the token names an empty audience"),
        Some(text) if text.len() <= VF_AUDIENCE_MAX => Ok(Some(text.to_owned())),
        _ => Ok(None),
    }
}

/// [`audience_of`] over the raw payload member: the same answers without a DOM.
fn audience_of_raw(aud: Option<BorrowedRaw<'_>>) -> Result<Option<String>, &'static str> {
    let Some(aud) = aud else {
        return Err("the token names no audience");
    };
    match aud.kind() {
        JsonType::String => audience_text(text_of(aud).as_deref()),
        JsonType::Array => {
            let invalid_entry = "the token's aud holds a value that is not a string";
            let mut arena = SecureVec::zeroed(aud.as_json().len());
            let entries = sonic_rs::from_slice_borrowed::<Vec<BorrowedRaw<'_>>>(
                aud.as_json().as_bytes(),
                &mut arena,
            )
            .map_err(|_| invalid_entry)?;
            match entries.as_slice() {
                [] => Err("the token names no audience"),
                [only] => {
                    let text = text_of(*only).ok_or(invalid_entry)?;
                    audience_text(Some(&*text))
                }
                entries => {
                    let mut has_empty = false;
                    for entry in entries {
                        has_empty |= text_of(*entry).ok_or(invalid_entry)?.is_empty();
                    }
                    if has_empty {
                        return Err("the token names an empty audience");
                    }
                    Ok(None)
                }
            }
        }
        _ => Err("the token's aud is not a string or a list of strings"),
    }
}

/// [`confirmation`] over the raw payload: the `jkt` when that is all the `cnf` names, without a DOM.
fn confirmation_raw(payload: &Members<'_>) -> Result<Option<String>, &'static str> {
    let Some(cnf) = payload.get("cnf") else {
        return Ok(None);
    };
    let not_an_object = "the token's cnf is not an object";
    if cnf.kind() != JsonType::Object {
        return Err(not_an_object);
    }
    let mut arena = SecureVec::zeroed(cnf.as_json().len());
    let members =
        sonic_rs::from_slice_borrowed::<Members<'_>>(cnf.as_json().as_bytes(), &mut arena)
            .map_err(|_| not_an_object)?;
    match members.text("jkt") {
        Some(jkt) if members.len() == 1 && !jkt.is_empty() => Ok(Some(jkt.into_owned())),
        _ => Err("the token is bound by a confirmation method this verifier does not verify"),
    }
}

/// A proof is valid through its last permitted second. The replay store expires a claim at now + TTL.
fn proof_ttl(iat: u64, now: u64) -> Option<u64> {
    let until = iat.saturating_add(MAX_PROOF_AGE_S);
    if now > until || iat > now.saturating_add(CLOCK_SKEW_S) {
        return None;
    }
    Some(until.saturating_sub(now).saturating_add(1))
}

/// RFC 9068 section 4: `typ` is `at+jwt` or `application/at+jwt` (media types compare without case).
fn at_jwt(typ: Option<&str>) -> bool {
    let Some(typ) = typ else {
        return false;
    };
    let bare = match typ.get(..12) {
        Some(prefix) if prefix.eq_ignore_ascii_case("application/") => &typ[12..],
        _ => typ,
    };
    bare.eq_ignore_ascii_case("at+jwt")
}

#[cfg(test)]
/// The token's `aud` as the one audience to state: a string, or an array of exactly one string, as written.
/// An array of multiple nonempty strings states none (core then admits it on no audience-bound route).
///
/// # Errors
/// RFC 9068 section 2.2 makes `aud` required: absent, empty or not strings is a refusal.
fn audience_of(aud: Option<&Value>) -> Result<Option<String>, &'static str> {
    let empty_audience = "the token names an empty audience";
    let Some(aud) = aud else {
        return Err("the token names no audience");
    };
    let one = if let Some(text) = aud.as_str() {
        Some(text)
    } else if let Some(list) = aud.as_array() {
        let invalid_entry = "the token's aud holds a value that is not a string";
        match list.as_slice() {
            [] => return Err("the token names no audience"),
            [only] => Some(only.as_str().ok_or(invalid_entry)?),
            entries => {
                let mut has_empty = false;
                for entry in entries {
                    has_empty |= entry.as_str().ok_or(invalid_entry)?.is_empty();
                }
                if has_empty {
                    return Err(empty_audience);
                }
                None
            }
        }
    } else {
        return Err("the token's aud is not a string or a list of strings");
    };
    match one {
        Some("") => Err(empty_audience),
        Some(text) if text.len() <= VF_AUDIENCE_MAX => Ok(Some(text.to_owned())),
        _ => Ok(None),
    }
}

#[cfg(test)]
/// The token's confirmation: `None` when it has no `cnf`, the `jkt` when that is all it names.
///
/// # Errors
/// A `cnf` that is not an object, or that names a confirmation method this plugin cannot verify.
fn confirmation(payload: &Value) -> Result<Option<&str>, &'static str> {
    let Some(cnf) = payload.get("cnf") else {
        return Ok(None);
    };
    let Some(members) = cnf.as_object() else {
        return Err("the token's cnf is not an object");
    };
    match cnf.get("jkt").and_then(|j| j.as_str()) {
        Some(jkt) if members.len() == 1 && !jkt.is_empty() => Ok(Some(jkt)),
        _ => Err("the token is bound by a confirmation method this verifier does not verify"),
    }
}

/// Whether `htu` names this request's URL (RFC 9449 section 4.3 (9)): query and fragment ignored, the scheme
/// `https` and the host compared without case, the default port the same as none, the path exactly.
fn htu_matches(htu: &str, authority: &str, path: &str) -> bool {
    let htu = htu.split(['?', '#']).next().unwrap_or_default();
    let Some((scheme, rest)) = htu.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let (host, htu_path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let want_path = if path.is_empty() { "/" } else { path };
    let host_without_default_port = host.strip_suffix(":443").unwrap_or(host);
    let authority_without_default_port = authority.strip_suffix(":443").unwrap_or(authority);
    !host.is_empty()
        && host_without_default_port.eq_ignore_ascii_case(authority_without_default_port)
        && htu_path == want_path
}

#[cfg(test)]
mod oracle {
    use std::borrow::Cow;

    use sonic_rs::JsonValueTrait;

    use busbar_plugin_sdk::fail::{failed, Fail};
    use busbar_plugin_sdk::typed::auth::Deny;

    use super::{
        at_jwt, audience_of, bad, check_not_before, checked, confirmation, presented, Alg, Crypto,
        Live, Presented, Request, Resource, Scheme, Verdict,
    };
    use crate::jwks::{Jws, Round};

    impl Resource {
        /// The DOM-reading judge this module held before the borrowed reader: the oracle `judge` is held to.
        ///
        /// # Errors
        /// FAILED `F_UNAVAILABLE` when no key set has been fetched and the token does not name a key.
        /// Host crypto failures are propagated.
        pub(crate) fn judge_dom<C: Crypto + ?Sized>(
            &self,
            crypto: &C,
            req: &Request<'_>,
        ) -> Result<Verdict, Fail> {
            let (scheme, token) = match presented(req) {
                Presented::None => {
                    return Ok(Verdict::NotMine(Cow::Borrowed(
                        "no Bearer or DPoP credential presented",
                    )))
                }
                Presented::Several => {
                    return Ok(bad("more than one Bearer or DPoP credential presented"))
                }
                Presented::One(scheme, token) => (scheme, token),
            };
            let Some(jws) = Jws::parse(token) else {
                return Ok(Verdict::NotMine(Cow::Borrowed(
                    "the credential is not a JWT: not this issuer's token",
                )));
            };
            if !jws.names_issuer(&self.cfg.issuer) {
                return Ok(Verdict::NotMine(Cow::Borrowed(
                    "the token does not name this issuer",
                )));
            }
            if !jws.has_unique_members() {
                return Ok(bad("the token repeats a header or claim name"));
            }
            if !at_jwt(jws.header_str("typ")) {
                return Ok(bad("the token's typ is not at+jwt (RFC 9068 section 4)"));
            }
            if jws.header.get("crit").is_some() {
                return Ok(bad(
                    "the token names critical header parameters this verifier does not read",
                ));
            }
            if !jws.encoded_payload() {
                return Ok(bad("the token's b64 must be true when present"));
            }
            let Some(alg) = jws.header_str("alg").and_then(Alg::from_name) else {
                return Ok(bad(
                    "the token's algorithm is not an asymmetric one this verifier reads",
                ));
            };
            let Some(signature) = jws.signature_for(alg) else {
                return Ok(bad(
                    "the token’s signature has an invalid encoding or length",
                ));
            };
            let kid = jws.header_str("kid");
            if kid.is_none_or(str::is_empty) && jws.header.get("kid").is_some() {
                return Ok(bad("the token's kid must be a nonempty string"));
            }
            let Some(keys) = self.keys() else {
                if kid.is_some() {
                    return Ok(Verdict::KeysStale);
                }
                return Err(Fail::failed_because(
                    failed::F_UNAVAILABLE,
                    "the issuer's key set has not been fetched yet; the token cannot be judged",
                ));
            };
            let mut candidates = keys.candidates(kid, alg);
            let Some(first) = candidates.next() else {
                if kid.is_some_and(|id| !keys.contains_kid(id)) {
                    return Ok(Verdict::KeysStale);
                }
                return Ok(bad("no key of the issuer's set matches the token"));
            };
            if kid.is_none() && candidates.next().is_some() {
                return Ok(bad("the token names no key and more than one key fits"));
            }
            let mut valid = false;
            for key in std::iter::once(first).chain(candidates) {
                if checked(crypto.verify(
                    alg.sig(),
                    key.material.key(),
                    jws.signing_input.as_bytes(),
                    &signature,
                ))? {
                    valid = true;
                    break;
                }
            }
            if !valid {
                return Ok(bad("no key of the issuer's set verifies the token"));
            }
            let now = req.now_s;
            let Some(exp) = jws.claim_date("exp", Round::Down) else {
                return Ok(bad("the token states no NumericDate exp"));
            };
            if now >= exp {
                return Ok(Verdict::Refused {
                    code: Deny::Expired,
                    why: String::from("the token has expired"),
                });
            }
            if let Err(why) = check_not_before(jws.payload.get("nbf"), now) {
                return Ok(bad(why));
            }
            let Some(subject) = jws.claim_str("sub").filter(|s| !s.is_empty()) else {
                return Ok(bad("the token names no subject"));
            };
            let audience = match audience_of(jws.payload.get("aud")) {
                Ok(audience) => audience,
                Err(why) => return Ok(bad(why)),
            };
            let bound = match (confirmation(&jws.payload), scheme) {
                (Ok(None), Scheme::Bearer) => None,
                (Ok(None), Scheme::Dpop) => {
                    return Ok(bad(
                        "a token that is not sender-constrained was presented under DPoP",
                    ))
                }
                (Ok(Some(_)), Scheme::Bearer) => {
                    return Ok(bad("a sender-constrained token was presented as a bearer"))
                }
                (Ok(Some(jkt)), Scheme::Dpop) => match self.proof(crypto, req, token, jkt)? {
                    Ok(replay) => Some(replay),
                    Err(why) => return Ok(bad(why)),
                },
                (Err(why), _) => return Ok(bad(why)),
            };
            Ok(Verdict::Live(Live {
                subject: subject.to_owned(),
                client_id: jws.claim_str("client_id").map(str::to_owned),
                scope: jws.claim_str("scope").map(str::to_owned),
                expires_at: exp,
                audience,
                bound,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use busbar_plugin_sdk::typed::auth::Header;

    use super::{
        audience_of, check_not_before, proof_ttl, Headers, Request, CLOCK_SKEW_S, MAX_PROOF_AGE_S,
    };

    #[test]
    fn not_before_accepts_whole_pre_epoch_dates_and_observes_clock_skew() {
        let now = 100;
        assert!(check_not_before(None, now).is_ok());
        for (date, valid) in [
            ("-9223372036854775809", true),
            ("-1", true),
            ("0", true),
            ("160", true),
            ("161", false),
            ("18446744073709551615", false),
            ("-0.5", false),
            (r#""-1""#, false),
            ("null", false),
        ] {
            let nbf = sonic_rs::from_str(date).unwrap();
            assert_eq!(check_not_before(Some(&nbf), now).is_ok(), valid, "{date}");
        }
    }

    #[test]
    fn replay_ttl_includes_the_last_second_of_proof_validity() {
        let issued = 1_000;
        let last = issued + MAX_PROOF_AGE_S;
        assert_eq!(proof_ttl(issued, issued), Some(MAX_PROOF_AGE_S + 1));
        assert_eq!(proof_ttl(issued, last), Some(1));
        assert_eq!(proof_ttl(issued, last + 1), None);
        assert_eq!(
            proof_ttl(issued + CLOCK_SKEW_S, issued),
            Some(MAX_PROOF_AGE_S + CLOCK_SKEW_S + 1)
        );
        assert_eq!(proof_ttl(issued + CLOCK_SKEW_S + 1, issued), None);
        assert_eq!(proof_ttl(u64::MAX, u64::MAX), Some(1));
    }

    #[test]
    fn audience_parser_requires_nonempty_array_members() {
        for (text, expected) in [
            (
                r#"["catalog",""]"#,
                Err("the token names an empty audience"),
            ),
            (
                r#"["","catalog"]"#,
                Err("the token names an empty audience"),
            ),
            (
                r#"["",7]"#,
                Err("the token's aud holds a value that is not a string"),
            ),
            (r#"["catalog","warehouse"]"#, Ok(None)),
            (r#""""#, Err("the token names an empty audience")),
            (r#"[""]"#, Err("the token names an empty audience")),
            (
                "7",
                Err("the token's aud is not a string or a list of strings"),
            ),
            (r#""catalog""#, Ok(Some(String::from("catalog")))),
            (r#"["catalog"]"#, Ok(Some(String::from("catalog")))),
        ] {
            let aud: sonic_rs::Value = sonic_rs::from_str(text).unwrap();
            assert_eq!(audience_of(Some(&aud)), expected, "{text}");
        }
    }

    #[test]
    fn header_count_includes_fields_that_cannot_be_read_as_text() {
        let headers = [
            Header {
                name: "x-example",
                value: b"first",
            },
            Header {
                name: "x-example",
                value: b"second\xff",
            },
            Header {
                name: "x-other",
                value: b"unrelated",
            },
        ];
        let req = Request {
            method: "",
            authority: "",
            path: "",
            headers: Headers::list(&headers),
            now_s: 0,
        };
        assert_eq!(req.raw_values("x-example").count(), 2);
    }
}
