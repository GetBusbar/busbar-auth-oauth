// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! External OAuth access-token verification (RFC 9068) and DPoP sender-constraint checks (RFC 9449).
//! `verify` is pure compute over keys fetched by `open`/`refresh`; bound tokens fail closed on missing or invalid proofs.

use std::borrow::Cow;
use std::sync::{Arc, PoisonError, RwLock};

use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt, Key, Sig};
use busbar_plugin_sdk::json::{BorrowedRaw, JsonType};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{Deny, Header, Identity, Request as Sent, Sink};
use busbar_plugin_sdk::typed::{failed, Ctx, Fail, Full};
use sonic_rs::JsonValueTrait;

use crate::config::AccessCfg;
use crate::io::KeysIo;
use crate::jwks::{self, date_of, text_of, Alg, Compact, JwkSet, Jws, Members, Round};

// Matches core's oauth-as DPoP limits; no clock-skew leeway is granted on `exp`.
pub(crate) const MAX_PROOF_AGE_S: u64 = 300;
pub(crate) const CLOCK_SKEW_S: u64 = 60;
pub(crate) const MAX_PROOF_BYTES: usize = 4_096;
pub(crate) const MAX_JTI_BYTES: usize = 128;
const VF_AUDIENCE_MAX: usize = 512;

pub(crate) const AUTHORIZATION: &str = "authorization";
pub(crate) const DPOP: &str = "dpop";

pub(crate) trait Crypto {
    fn verify(
        &self,
        sig: Sig,
        key: Key<'_>,
        msg: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr>;
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr>;
}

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

pub(crate) struct Request<'r> {
    pub method: &'r str,
    pub authority: &'r str,
    pub path: &'r str,
    pub headers: Headers<'r>,
    pub now_s: u64,
}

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

    fn raw_values(&self, name: &'static str) -> impl Iterator<Item = &'r [u8]> + '_ {
        let Headers { sent, list } = self.headers;
        sent.into_iter()
            .flat_map(|sent| sent.headers())
            .chain(list.iter().copied())
            .filter(move |header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }
}

fn header_text(value: &[u8]) -> Option<&str> {
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return None;
    }
    std::str::from_utf8(value).ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Bearer,
    Dpop,
}

enum Presented<'r> {
    None,
    One(Scheme, &'r str),
    Several,
}

// Count every Bearer/DPoP line (even non-header-text tokens) toward `Several` to avoid smuggling.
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Replay {
    pub ttl_s: u64,
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Live {
    pub subject: String,
    pub client_id: Option<String>,
    pub scope: Option<String>,
    pub expires_at: u64,
    pub audience: Option<String>,
    pub bound: Option<Replay>,
}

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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Live(Live),
    NotMine(Cow<'static, str>),
    Refused {
        code: Deny,
        // Logged without echoing token bytes.
        why: String,
    },
    KeysStale,
}

fn bad(why: impl Into<String>) -> Verdict {
    Verdict::Refused {
        code: Deny::BadCredential,
        why: why.into(),
    }
}

// Malformed keys/signatures refuse the token; host backend failures propagate as Fail.
fn checked(answer: Result<bool, CryptoErr>) -> Result<bool, Fail> {
    match answer {
        Ok(valid) => Ok(valid),
        Err(CryptoErr::Bad | CryptoErr::Invalid) => Ok(false),
        Err(other) => Err(Fail::from(other)),
    }
}

pub(crate) struct Resource {
    cfg: AccessCfg,
    // Replaced whole on refresh; readers clone the Arc so no lock is held during verify.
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

    // RFC 9449 §4.3 & §7.1 DPoP proof check.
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
        // Match `jkt` before verifying the signature so unbound proofs cannot trigger expensive RSA verification.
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

// Pre-epoch `nbf` precedes every host clock reading; fractional `nbf` rounds up toward refusal (RFC 7519 §2).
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
    if nbf.kind() == JsonType::Number && nbf.as_json().starts_with('-') {
        return Ok(());
    }
    Err("the token's nbf is not a NumericDate")
}

fn audience_text(one: Option<Cow<'_, str>>) -> Result<Option<String>, &'static str> {
    match one {
        Some(text) if text.is_empty() => Err("the token names an empty audience"),
        Some(text) if text.len() <= VF_AUDIENCE_MAX => Ok(Some(text.into_owned())),
        _ => Ok(None),
    }
}

// RFC 9068 §2.2 requires `aud`; multi-valued `aud` returns `None` so audience-bound routes reject it.
fn audience_of_raw(aud: Option<BorrowedRaw<'_>>) -> Result<Option<String>, &'static str> {
    let Some(aud) = aud else {
        return Err("the token names no audience");
    };
    match aud.kind() {
        JsonType::String => audience_text(text_of(aud)),
        JsonType::Array => {
            let invalid_entry = "the token's aud holds a value that is not a string";
            let mut arena = SecureVec::zeroed(aud.as_json().len());
            let entries = busbar_plugin_sdk::json::from_slice_borrowed::<Vec<BorrowedRaw<'_>>>(
                aud.as_json().as_bytes(),
                &mut arena,
            )
            .map_err(|_| invalid_entry)?;
            match entries.as_slice() {
                [] => Err("the token names no audience"),
                [only] => {
                    let text = text_of(*only).ok_or(invalid_entry)?;
                    audience_text(Some(text))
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

fn confirmation_raw(payload: &Members<'_>) -> Result<Option<String>, &'static str> {
    let Some(cnf) = payload.get("cnf") else {
        return Ok(None);
    };
    let not_an_object = "the token's cnf is not an object";
    if cnf.kind() != JsonType::Object {
        return Err(not_an_object);
    }
    let mut arena = SecureVec::zeroed(cnf.as_json().len());
    let members = busbar_plugin_sdk::json::from_slice_borrowed::<Members<'_>>(
        cnf.as_json().as_bytes(),
        &mut arena,
    )
    .map_err(|_| not_an_object)?;
    match members.text("jkt") {
        Some(jkt) if members.len() == 1 && !jkt.is_empty() => Ok(Some(jkt.into_owned())),
        _ => Err("the token is bound by a confirmation method this verifier does not verify"),
    }
}

// Include the final valid second (`+ 1`) since replay entries expire at `now + ttl_s`.
fn proof_ttl(iat: u64, now: u64) -> Option<u64> {
    let until = iat.saturating_add(MAX_PROOF_AGE_S);
    if now > until || iat > now.saturating_add(CLOCK_SKEW_S) {
        return None;
    }
    Some(until.saturating_sub(now).saturating_add(1))
}

// RFC 9068 §4: `at+jwt` or `application/at+jwt` (case-insensitive).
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

// RFC 9449 §4.3 (9): ignore query/fragment, compare scheme/host case-insensitively, drop `:443`, exact path.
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
mod tests {
    use busbar_plugin_sdk::json::BorrowedRaw;
    use busbar_plugin_sdk::secure::SecureVec;
    use busbar_plugin_sdk::typed::auth::Header;

    use super::{
        audience_of_raw, check_not_before_raw, proof_ttl, Headers, Request, CLOCK_SKEW_S,
        MAX_PROOF_AGE_S,
    };

    fn with_raw<R>(json: &str, read: impl FnOnce(BorrowedRaw<'_>) -> R) -> R {
        let mut arena = SecureVec::zeroed(json.len());
        let raw = busbar_plugin_sdk::json::from_slice_borrowed_native::<BorrowedRaw<'_>>(
            json.as_bytes(),
            &mut arena,
        )
        .unwrap();
        read(raw)
    }

    #[test]
    fn not_before_accepts_pre_epoch_dates_and_observes_clock_skew() {
        let now = 100;
        assert!(check_not_before_raw(None, now).is_ok());
        for (date, valid) in [
            ("-9223372036854775809", true),
            ("-1", true),
            ("0", true),
            ("160", true),
            ("161", false),
            ("18446744073709551615", false),
            ("-0.5", true),
            (r#""-1""#, false),
            ("null", false),
        ] {
            let ok = with_raw(date, |nbf| check_not_before_raw(Some(nbf), now).is_ok());
            assert_eq!(ok, valid, "{date}");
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
            let audience = with_raw(text, |aud| audience_of_raw(Some(aud)));
            assert_eq!(audience, expected, "{text}");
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
