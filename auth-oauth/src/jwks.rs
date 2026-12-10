// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JSON Web Keys (RFC 7517), compact JWS (RFC 7515) and the JWK thumbprint (RFC 7638): pure data, no I/O. The
//! verifier reads two kinds of key: the authorization server's key set (fetched in `open` and `refresh`, decoded
//! once per fetch) and the public key a DPoP proof carries in its header (RFC 9449 section 4.2). Both become the
//! host's [`Key`] form; the host verifies every signature (`HostExt::verify`), the plugin holds no primitive.
//!
//! Only asymmetric algorithms exist here (RFC 9068 section 4, RFC 9449 section 4.3 (5)): `none` and the HMAC family
//! are not algorithms a key of this module fits.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};

use busbar_plugin_sdk::host::{Key, Sig};
use busbar_plugin_sdk::secure::SecureVec;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use sonic_rs::{
    BorrowedRaw, JsonContainerTrait, JsonNumberTrait, JsonType, JsonValueTrait, Number, Value,
};

/// The byte width of the 2048-bit RSA minimum (RFC 7518 sections 3.3 and 3.5).
const RSA_MIN_MODULUS_BYTES: usize = 256;

/// The 8192-bit verifier limit of `busbar-crypto-backend/src/sig.rs` (`rsa::params`) at host 03078d64.
const RSA_MAX_SIGNING_MODULUS_BYTES: usize = 1024;
/// Small JOSE objects can check names in place with a bounded number of comparisons.
const MAX_LINEAR_MEMBERS: usize = 16;

/// A JWS `alg` this module verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
}

impl Alg {
    /// The algorithm a JOSE header's `alg` names, `None` for any other (`none` and `HS*` included).
    pub(crate) fn from_name(name: &str) -> Option<Alg> {
        Some(match name {
            "RS256" => Alg::Rs256,
            "RS384" => Alg::Rs384,
            "RS512" => Alg::Rs512,
            "PS256" => Alg::Ps256,
            "PS384" => Alg::Ps384,
            "PS512" => Alg::Ps512,
            "ES256" => Alg::Es256,
            "ES384" => Alg::Es384,
            "EdDSA" => Alg::EdDsa,
            _ => return None,
        })
    }

    /// The host's verify algorithm.
    pub(crate) const fn sig(self) -> Sig {
        match self {
            Alg::Rs256 => Sig::Rs256,
            Alg::Rs384 => Sig::Rs384,
            Alg::Rs512 => Sig::Rs512,
            Alg::Ps256 => Sig::Ps256,
            Alg::Ps384 => Sig::Ps384,
            Alg::Ps512 => Sig::Ps512,
            Alg::Es256 => Sig::Es256,
            Alg::Es384 => Sig::Es384,
            Alg::EdDsa => Sig::Ed25519,
        }
    }

    /// The exact signature length the algorithm defines, where it defines one (RFC 7518 section 3.4: ES256 is 64
    /// bytes, ES384 96; RFC 8037 section 3.1: Ed25519 64).
    const fn signature_len(self) -> Option<usize> {
        match self {
            Alg::Es256 | Alg::EdDsa => Some(64),
            Alg::Es384 => Some(96),
            _ => None,
        }
    }
}

/// The verify-ready public key material of one JWK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Material {
    /// RSA modulus and public exponent, big-endian.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// A P-256 point, uncompressed SEC1 (`0x04 || X || Y`).
    P256(Vec<u8>),
    /// A P-384 point, uncompressed SEC1.
    P384(Vec<u8>),
    /// An Ed25519 public key (RFC 8037 `OKP`, 32 bytes).
    Ed25519(Vec<u8>),
}

impl Material {
    /// The key in the host's form.
    pub(crate) fn key(&self) -> Key<'_> {
        match self {
            Material::Rsa { n, e } => Key::Rsa { n, e },
            Material::P256(point) | Material::P384(point) => Key::EcPoint(point),
            Material::Ed25519(x) => Key::Raw(x),
        }
    }

    /// Whether `alg` is an algorithm this key verifies.
    pub(crate) fn fits(&self, alg: Alg) -> bool {
        match self {
            Material::Rsa { .. } => matches!(
                alg,
                Alg::Rs256 | Alg::Rs384 | Alg::Rs512 | Alg::Ps256 | Alg::Ps384 | Alg::Ps512
            ),
            Material::P256(_) => alg == Alg::Es256,
            Material::P384(_) => alg == Alg::Es384,
            Material::Ed25519(_) => alg == Alg::EdDsa,
        }
    }
}

/// Whether `text` is base64url without padding, the alphabet every JWK key member uses.
fn is_b64url(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Work a verify spends on JSON DOMs (a `Jws::parse` builds two, a uniqueness check builds one name set), counted
/// per thread so a guard can bound what one verify does.
#[cfg(test)]
pub(crate) mod dom_work {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn bump(by: usize) {
        COUNT.with(|count| count.set(count.get() + by));
    }

    pub(crate) fn count() -> usize {
        COUNT.with(Cell::get)
    }
}

/// JOSE objects and JWT claims require unique member names. Sonic preserves the original members, including
/// duplicates, so validate before looking up values by name.
fn unique_object(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    if object.len() <= MAX_LINEAR_MEMBERS {
        return object
            .iter()
            .enumerate()
            .all(|(index, (name, _))| !object.iter().take(index).any(|(prior, _)| prior == name));
    }
    #[cfg(test)]
    dom_work::bump(1);
    let mut names = BTreeSet::new();
    object.iter().all(|(name, _)| names.insert(name))
}

/// An optional string member. A present value must be a string.
fn member<'v>(v: &'v Value, name: &str) -> Result<Option<&'v str>, &'static str> {
    match v.get(name) {
        None => Ok(None),
        Some(m) => m.as_str().map(Some).ok_or("a key member is not a string"),
    }
}

/// A key member that must be base64url, decoded.
fn bytes_of<'v>(v: &'v Value, name: &str) -> Result<(&'v str, Vec<u8>), &'static str> {
    let text = member(v, name)?.ok_or("a key member is missing")?;
    if !is_b64url(text) {
        return Err("a key member is not base64url");
    }
    let bytes = busbar_plugin_sdk::codec::base64url_decode(text.as_bytes())
        .ok_or("a key member is not base64url")?
        .into_vec();
    Ok((text, bytes))
}

/// The public key a JWK object holds, and its RFC 7638 thumbprint input (the required members, in lexicographic
/// order, no whitespace).
///
/// # Errors
/// Text naming why the object is not a usable public key (never echoing it): private or symmetric material,
/// an unknown key type or curve, a member that is missing or not base64url, a coordinate of the wrong length, an RSA
/// modulus under 2048 bits, or invalid RSA public integers.
pub(crate) fn public_key(jwk: &Value) -> Result<(Material, String), &'static str> {
    if !unique_object(jwk) {
        return Err("the key must be a JSON object with unique member names");
    }
    if jwk.get("d").is_some() || jwk.get("k").is_some() {
        return Err("the key carries private or symmetric material");
    }
    let kty = member(jwk, "kty")?.ok_or("the key names no kty")?;
    match kty {
        "RSA" => {
            if ["p", "q", "dp", "dq", "qi", "oth"]
                .iter()
                .any(|&name| jwk.get(name).is_some())
            {
                return Err("the key carries private or symmetric material");
            }
            let (n_text, n) = bytes_of(jwk, "n")?;
            let (e_text, e) = bytes_of(jwk, "e")?;
            // RFC 7518 Base64urlUInt uses the minimum number of bytes for each public integer.
            if n.first() == Some(&0) || e.first() == Some(&0) {
                return Err("the RSA public integers are not minimally encoded");
            }
            if n.len() < RSA_MIN_MODULUS_BYTES
                || (n.len() == RSA_MIN_MODULUS_BYTES && n[0] & 0x80 == 0)
            {
                return Err("the RSA modulus is shorter than 2048 bits");
            }
            // RFC 8017 section 3.1: n is odd, and e is an odd integer between 3 and n - 1.
            if n.last().is_none_or(|byte| byte & 1 == 0)
                || e.last().is_none_or(|byte| byte & 1 == 0)
                || e.as_slice() == [1]
                || e.len() > n.len()
                || (e.len() == n.len() && e >= n)
            {
                return Err("the RSA public integers are invalid");
            }
            let input = format!(r#"{{"e":"{e_text}","kty":"RSA","n":"{n_text}"}}"#);
            Ok((Material::Rsa { n, e }, input))
        }
        "EC" => {
            let crv = member(jwk, "crv")?.ok_or("an EC key names no crv")?;
            let width = match crv {
                "P-256" => 32,
                "P-384" => 48,
                _ => return Err("the EC curve is not P-256 or P-384"),
            };
            let (x_text, x) = bytes_of(jwk, "x")?;
            let (y_text, y) = bytes_of(jwk, "y")?;
            // RFC 7518 sections 6.2.1.2 and 6.2.1.3: each coordinate is exactly the curve's width.
            if x.len() != width || y.len() != width {
                return Err("an EC coordinate is not the curve's width");
            }
            let mut point = Vec::with_capacity(1 + 2 * width);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            let input = format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x_text}","y":"{y_text}"}}"#);
            let material = if width == 32 {
                Material::P256(point)
            } else {
                Material::P384(point)
            };
            Ok((material, input))
        }
        "OKP" => {
            if member(jwk, "crv")? != Some("Ed25519") {
                return Err("the OKP curve is not Ed25519");
            }
            let (x_text, x) = bytes_of(jwk, "x")?;
            if x.len() != 32 {
                return Err("an Ed25519 key is not 32 bytes");
            }
            let input = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_text}"}}"#);
            Ok((Material::Ed25519(x), input))
        }
        _ => Err("the key type is not RSA, EC or OKP"),
    }
}

/// One usable signing key of a key set.
#[derive(Clone, Debug)]
pub(crate) struct Jwk {
    /// Matched against a JWS header's `kid`.
    pub kid: Option<String>,
    /// The one algorithm the key is for (RFC 7517 section 4.4), when it names one.
    alg: Option<Alg>,
    pub material: Material,
}

impl Jwk {
    /// Whether this key may verify a JWS signed with `alg`: its own `alg` absent or equal, and its type fitting.
    pub(crate) fn fits(&self, alg: Alg) -> bool {
        self.alg.is_none_or(|declared| declared == alg) && self.material.fits(alg)
    }
}

/// An authorization server's signing keys.
#[derive(Clone, Debug, Default)]
pub(crate) struct JwkSet {
    pub keys: Vec<Jwk>,
    /// Identifiers of the skipped entries: recognized public keys reserved for encryption, and entries this
    /// verifier cannot use. A refetch does not make either a key that verifies, so a token naming one is refused,
    /// never answered KEYS_STALE.
    skipped_kids: Vec<String>,
    /// Entries skipped as not usable signing keys (RFC 7517 section 5: a consumer ignores keys it cannot use).
    pub skipped: usize,
}

impl JwkSet {
    /// A key-set document. Entries that are not usable signing keys are skipped. A set with no signing keys is
    /// accepted if the array is empty or every entry describes a supported public encryption key.
    ///
    /// # Errors
    /// Text naming why the body is not a key set (never echoing it).
    pub(crate) fn parse(body: &[u8]) -> Result<JwkSet, &'static str> {
        let value: Value =
            sonic_rs::from_slice(body).map_err(|_| "the key set is not a JSON document")?;
        if !unique_object(&value) {
            return Err("the key set must be an object with unique member names");
        }
        let Some(entries) = value.get("keys").and_then(|k| k.as_array()) else {
            return Err("the key set has no `keys` array");
        };
        let mut set = JwkSet::default();
        let mut unreadable = false;
        for entry in entries.iter() {
            if let Ok((key, _)) = signing_key(entry) {
                set.keys.push(key);
                continue;
            }
            set.skipped += 1;
            if !is_public_encryption_key(entry) {
                unreadable = true;
            }
            if let Some(kid) = entry.get("kid").and_then(|v| v.as_str()) {
                set.skipped_kids.push(kid.to_owned());
            }
        }
        if set.keys.is_empty() && unreadable {
            return Err("the key set holds no usable signing key");
        }
        Ok(set)
    }

    /// Whether the fetched set already names this key id: a signing key, or an entry it skipped.
    pub(crate) fn contains_kid(&self, kid: &str) -> bool {
        self.keys.iter().any(|key| key.kid.as_deref() == Some(kid))
            || self.skipped_kids.iter().any(|id| id == kid)
    }

    /// The keys that fit `alg` and match `kid` when a key ID is given.
    pub(crate) fn candidates<'a>(
        &'a self,
        kid: Option<&'a str>,
        alg: Alg,
    ) -> impl Iterator<Item = &'a Jwk> + 'a {
        self.keys
            .iter()
            .filter(move |key| kid.is_none_or(|id| key.kid.as_deref() == Some(id)) && key.fits(alg))
    }
}

/// Read an issuer or DPoP signing key and its thumbprint input. Explicit key metadata must permit verification.
pub(crate) fn signing_key(entry: &Value) -> Result<(Jwk, String), &'static str> {
    let key_use = member(entry, "use")?;
    if key_use.is_some_and(|u| u != "sig") {
        return Err("the key's use does not permit signature verification");
    }
    if let Some(ops) = entry.get("key_ops") {
        let mut names = BTreeSet::new();
        for value in ops
            .as_array()
            .ok_or("the key's key_ops is not an array")?
            .iter()
        {
            let name = value.as_str().ok_or("a key operation is not a string")?;
            if key_use.is_some()
                && matches!(
                    name,
                    "encrypt" | "decrypt" | "wrapKey" | "unwrapKey" | "deriveKey" | "deriveBits"
                )
            {
                return Err("a key operation conflicts with its signing use");
            }
            if !names.insert(name) {
                return Err("the key repeats an operation");
            }
        }
        if !names.contains("verify") {
            return Err("the key's operations do not permit verification");
        }
    }
    let (material, thumb_input) = public_key(entry)?;
    if let Material::Rsa { n, e } = &material {
        if n.len() > RSA_MAX_SIGNING_MODULUS_BYTES {
            return Err("the RSA modulus is longer than 8192 bits");
        }
        // aws-lc-sys 0.47.0 limits verification exponents to 33 bits in
        // is_public_component_of_rsa_key_good. A minimally encoded five-byte exponent
        // fits only when its first byte is 1.
        if e.len() > 5 || (e.len() == 5 && e.first() != Some(&1)) {
            return Err("the RSA public exponent is longer than 33 bits");
        }
    }
    let alg = member(entry, "alg")?
        .map(|name| {
            Alg::from_name(name)
                .filter(|&alg| material.fits(alg))
                .ok_or("the key's algorithm does not fit its material")
        })
        .transpose()?;
    let key = Jwk {
        kid: member(entry, "kid")?.map(str::to_owned),
        alg,
        material,
    };
    Ok((key, thumb_input))
}

/// An explicitly encryption-only JWK in one of the supported public RSA or EC profiles.
fn is_public_encryption_key(entry: &Value) -> bool {
    let key_use = entry.get("use");
    let key_ops = entry.get("key_ops");
    let alg = entry.get("alg");
    if (key_use.is_none() && key_ops.is_none() && alg.is_none())
        || key_use.is_some_and(|v| v.as_str() != Some("enc"))
        || entry.get("kid").is_some_and(|v| v.as_str().is_none())
    {
        return false;
    }
    let Ok((material, _)) = public_key(entry) else {
        return false;
    };
    let (algorithms, operations): (&[&str], &[&str]) = match material {
        Material::Rsa { .. } => (
            &[
                "RSA1_5",
                "RSA-OAEP",
                "RSA-OAEP-256",
                "RSA-OAEP-384",
                "RSA-OAEP-512",
            ],
            &["encrypt", "wrapKey"],
        ),
        Material::P256(_) | Material::P384(_) => (
            &[
                "ECDH-ES",
                "ECDH-ES+A128KW",
                "ECDH-ES+A192KW",
                "ECDH-ES+A256KW",
            ],
            &["deriveKey", "deriveBits"],
        ),
        Material::Ed25519(_) => return false,
    };
    if alg.is_some_and(|v| !v.as_str().is_some_and(|alg| algorithms.contains(&alg))) {
        return false;
    }
    let Some(key_ops) = key_ops else {
        return true;
    };
    let Some(ops) = key_ops.as_array() else {
        return false;
    };
    (key_use.is_some() || alg.is_some() || !ops.is_empty())
        && ops.iter().enumerate().all(|(i, op)| {
            op.as_str().is_some_and(|op| {
                operations.contains(&op) && !ops.iter().take(i).any(|v| v.as_str() == Some(op))
            })
        })
}

/// Decode a compact JWS segment directly into guarded memory.
fn decode(part: &str) -> Option<SecureVec> {
    // JWS segments are unpadded (RFC 7515 section 2); the sdk codec also reads a padded one, so refuse padding here.
    if part.contains('=') {
        return None;
    }
    busbar_plugin_sdk::codec::base64url_decode(part.as_bytes())
}

/// A nonempty decoded signature of the length required by the selected algorithm.
fn signature_of(segment: &str, alg: Alg) -> Option<SecureVec> {
    decode(segment).filter(|signature| {
        !signature.is_empty() && alg.signature_len().is_none_or(|len| signature.len() == len)
    })
}

/// The members of one JSON object as their original raw tokens, in document order, duplicates kept. Read with
/// [`sonic_rs::from_slice_borrowed_native`], so the whole document is validated as a native DOM parse would
/// validate it, and no DOM is built.
pub(crate) struct Members<'a> {
    entries: Vec<(&'a str, BorrowedRaw<'a>)>,
}

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Entries;
        impl<'de> Visitor<'de> for Entries {
            type Value = Members<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut entries = Vec::new();
                while let Some(name) = map.next_key::<&'de str>()? {
                    entries.push((name, map.next_value::<BorrowedRaw<'de>>()?));
                }
                Ok(Members { entries })
            }
        }
        decoder.deserialize_map(Entries)
    }
}

impl<'a> Members<'a> {
    /// The number of members, duplicates counted.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The raw value of the first member named `name`.
    pub(crate) fn get(&self, name: &str) -> Option<BorrowedRaw<'a>> {
        self.entries
            .iter()
            .find(|(member, _)| *member == name)
            .map(|(_, raw)| *raw)
    }

    /// Whether no member name repeats.
    pub(crate) fn unique(&self) -> bool {
        if self.entries.len() <= MAX_LINEAR_MEMBERS {
            return self.entries.iter().enumerate().all(|(index, (name, _))| {
                !self.entries[..index].iter().any(|(prior, _)| prior == name)
            });
        }

        let mut names = HashSet::with_capacity(self.entries.len());
        self.entries.iter().all(|(name, _)| names.insert(*name))
    }

    /// Whether some member named `name` is the string `want`.
    pub(crate) fn any_text_is(&self, name: &str, want: &str) -> bool {
        self.entries
            .iter()
            .any(|(member, raw)| *member == name && text_of(*raw).is_some_and(|text| text == want))
    }

    /// The string member named `name`.
    pub(crate) fn text(&self, name: &str) -> Option<Cow<'a, str>> {
        self.get(name).and_then(text_of)
    }

    /// Whether the member named `name`, when present, is the boolean `true`.
    pub(crate) fn absent_or_true(&self, name: &str) -> bool {
        self.get(name)
            .is_none_or(|raw| raw.kind() == JsonType::Boolean && raw.as_json() == "true")
    }
}

#[cfg(test)]
#[test]
fn raw_member_uniqueness_across_small_and_large_objects() {
    for count in [15, 16, 17] {
        let distinct = (0..count)
            .map(|index| format!(r#""member{index}":0"#))
            .collect::<Vec<_>>()
            .join(",");
        for (suffix, expected) in [("", true), (r#","member\u0030":1"#, false)] {
            let object = format!("{{{distinct}{suffix}}}");
            let mut arena = SecureVec::zeroed(object.len());
            let members =
                sonic_rs::from_slice_borrowed::<Members<'_>>(object.as_bytes(), &mut arena)
                    .unwrap();
            assert_eq!(members.unique(), expected, "{object}");
        }
    }
}

/// The decoded text of a raw JSON string token: borrowed when it holds no escape.
pub(crate) fn text_of(raw: BorrowedRaw<'_>) -> Option<Cow<'_, str>> {
    if raw.kind() != JsonType::String {
        return None;
    }
    let json = raw.as_json();
    let content = json.strip_prefix('"')?.strip_suffix('"')?;
    if !content.contains('\\') {
        return Some(Cow::Borrowed(content));
    }
    let mut arena = SecureVec::zeroed(json.len());
    let text = sonic_rs::from_slice_borrowed::<&str>(json.as_bytes(), &mut arena).ok()?;
    Some(Cow::Owned(text.to_owned()))
}

/// Which way a NumericDate with a fraction is taken to whole seconds.
#[derive(Clone, Copy)]
pub(crate) enum Round {
    Down,
    Up,
}

/// 2^64: the first whole number no u64 holds.
const BEYOND_U64: f64 = 18_446_744_073_709_551_616.0;

/// A NumericDate (RFC 7519 section 2: seconds since the epoch, not necessarily an integer) in whole seconds: an
/// integer exactly as written; any other finite, non-negative number below 2^64 rounded `round` (its f64 value).
/// A negative date, or one no u64 holds, is `None`.
pub(crate) fn whole_seconds(number: &Number, round: Round) -> Option<u64> {
    if let Some(seconds) = number.as_u64() {
        return Some(seconds);
    }
    let value = number.as_f64()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let whole = match round {
        Round::Down => value.floor(),
        Round::Up => value.ceil(),
    };
    // In range, so the conversion is exact.
    (whole < BEYOND_U64).then_some(whole as u64)
}

/// [`whole_seconds`] of a raw JSON member; `None` when it is not a number.
pub(crate) fn date_of(raw: BorrowedRaw<'_>, round: Round) -> Option<u64> {
    if raw.kind() != JsonType::Number {
        return None;
    }
    whole_seconds(&sonic_rs::from_str::<Number>(raw.as_json()).ok()?, round)
}

/// The three segments of a compact JWS, not yet decoded.
pub(crate) struct Compact<'t> {
    /// `<header>.<payload>` as presented: the bytes the signature covers.
    pub signing_input: &'t str,
    header: &'t str,
    payload: &'t str,
    signature: &'t str,
}

impl<'t> Compact<'t> {
    /// Split `text` into exactly three dot-separated segments, the first two nonempty.
    pub(crate) fn split(text: &'t str) -> Option<Compact<'t>> {
        let mut parts = text.split('.');
        let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || header.is_empty() || payload.is_empty() {
            return None;
        }
        Some(Compact {
            signing_input: &text[..header.len() + 1 + payload.len()],
            header,
            payload,
            signature,
        })
    }

    /// The decoded header and payload, in guarded memory.
    pub(crate) fn decode(&self) -> Option<Claims> {
        let header = decode(self.header)?;
        let payload = decode(self.payload)?;
        Some(Claims {
            header_arena: SecureVec::zeroed(header.len()),
            payload_arena: SecureVec::zeroed(payload.len()),
            header,
            payload,
        })
    }

    /// A nonempty decoded signature of the length required by the selected algorithm.
    pub(crate) fn signature_for(&self, alg: Alg) -> Option<SecureVec> {
        signature_of(self.signature, alg)
    }
}

/// A JWS's decoded header and payload, and the arenas their escaped strings decode into.
pub(crate) struct Claims {
    header: SecureVec,
    payload: SecureVec,
    header_arena: SecureVec,
    payload_arena: SecureVec,
}

impl Claims {
    /// The members of the header and of the payload, both of which must be JSON objects.
    pub(crate) fn read(&mut self) -> Option<(Members<'_>, Members<'_>)> {
        let Claims {
            header,
            payload,
            header_arena,
            payload_arena,
        } = self;
        let header =
            sonic_rs::from_slice_borrowed_native::<Members<'_>>(&header[..], &mut header_arena[..])
                .ok()?;
        let payload = sonic_rs::from_slice_borrowed_native::<Members<'_>>(
            &payload[..],
            &mut payload_arena[..],
        )
        .ok()?;
        Some((header, payload))
    }
}

/// A compact JWS with decoded claims and a borrowed signature segment.
pub(crate) struct Jws<'t> {
    /// `<header>.<payload>` as presented: the bytes the signature covers.
    pub signing_input: &'t str,
    pub header: Value,
    pub payload: Value,
    signature: &'t str,
}

impl<'t> Jws<'t> {
    /// Read a compact JWS with a JSON-object header and payload. In production this reads DPoP proofs only (an
    /// access token is read by the borrowed [`Compact`] reader; the tests' DOM oracle reads one with this). The
    /// signature segment is kept undecoded: [`Jws::signature_for`] judges it for the algorithm.
    /// The base64 decoder writes into guarded bytes. Sonic's owned JSON values retain separate ordinary heap
    /// copies of the decoded header and payload.
    pub(crate) fn parse(text: &'t str) -> Option<Jws<'t>> {
        let mut parts = text.split('.');
        let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || header.is_empty() || payload.is_empty() {
            return None;
        }
        #[cfg(test)]
        dom_work::bump(2);
        let header_value: Value = sonic_rs::from_slice(&decode(header)?).ok()?;
        let payload_value: Value = sonic_rs::from_slice(&decode(payload)?).ok()?;
        if !header_value.is_object() || !payload_value.is_object() {
            return None;
        }
        Some(Jws {
            signing_input: &text[..header.len() + 1 + payload.len()],
            header: header_value,
            payload: payload_value,
            signature,
        })
    }

    #[cfg(test)]
    /// The DOM oracle's issuer test: whether any `iss` member (a repeated one included) is `issuer`, as the
    /// borrowed reader's `any_text_is` answers before it routes a token.
    pub(crate) fn names_issuer(&self, issuer: &str) -> bool {
        self.payload.as_object().is_some_and(|claims| {
            claims
                .iter()
                .any(|(name, value)| name == "iss" && value.as_str() == Some(issuer))
        })
    }

    /// Member names must be unique in both JOSE objects before their values are interpreted.
    pub(crate) fn has_unique_members(&self) -> bool {
        unique_object(&self.header) && unique_object(&self.payload)
    }

    /// JWTs require base64url-encoded payloads (RFC 7797 section 7).
    pub(crate) fn encoded_payload(&self) -> bool {
        self.header
            .get("b64")
            .is_none_or(|v| v.as_bool() == Some(true))
    }

    /// A string member of the header.
    pub(crate) fn header_str(&self, name: &str) -> Option<&str> {
        self.header.get(name).and_then(|v| v.as_str())
    }

    /// A string member of the payload.
    pub(crate) fn claim_str(&self, name: &str) -> Option<&str> {
        self.payload.get(name).and_then(|v| v.as_str())
    }

    /// A NumericDate member of the payload (RFC 7519 section 2) in whole seconds, rounded `round` ([`whole_seconds`]).
    pub(crate) fn claim_date(&self, name: &str, round: Round) -> Option<u64> {
        self.payload
            .get(name)
            .and_then(|v| v.as_number())
            .and_then(|n| whole_seconds(&n, round))
    }

    /// A nonempty decoded signature of the length required by the selected algorithm.
    pub(crate) fn signature_for(&self, alg: Alg) -> Option<SecureVec> {
        signature_of(self.signature, alg)
    }
}
