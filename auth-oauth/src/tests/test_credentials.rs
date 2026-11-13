// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only credentials, made when the tests run so no key or secret is committed.
//!
//! - [`rsa_pkcs8_pem`]: an RSA-2048 PKCS#8 private key, generated once per test process from the
//!   OS random source (`ring::rand::SystemRandom`) and cached, so the RS256 signing paths sign with
//!   a real key and the keygen cost is paid once. No crate in the lock generates RSA keys (`ring`
//!   only signs and verifies with them, and the fleet's one crypto backend is `ring`), so the key is
//!   built here from `num-bigint`, already in the closure through `busbar-contract`: two random
//!   1024-bit primes (small-prime sieve, then Miller-Rabin), `e = 65537`, and the CRT components,
//!   DER-encoded as a PKCS#8 `PrivateKeyInfo`. `ring` checks the components' consistency when the
//!   plugin opens the key, so a malformed key cannot pass silently.
//! - [`verify_rs256`]: checks an RS256 signature under that key's public half.
//! - [`synthetic_secret`]: an obviously synthetic per-call client secret.
//!
//! Shared by this crate's unit tests and, by `#[path]`, by `busbar-auth-oauth-plugin`'s tests.

use std::sync::OnceLock;

use base64::Engine as _;
use num_bigint::BigUint;
use ring::rand::{SecureRandom, SystemRandom};

/// The generated key: its PEM, and its public modulus and exponent (big-endian).
struct TestRsaKey {
    pem: String,
    n: Vec<u8>,
    e: Vec<u8>,
}

fn key() -> &'static TestRsaKey {
    static KEY: OnceLock<TestRsaKey> = OnceLock::new();
    KEY.get_or_init(generate)
}

/// A test-only RSA-2048 PKCS#8 private key, PEM-armored (`BEGIN PRIVATE KEY`, 64-column body),
/// generated for this test process. It grants no access anywhere.
pub(crate) fn rsa_pkcs8_pem() -> &'static str {
    &key().pem
}

/// Whether `signature` is the RS256 (RSASSA-PKCS1-v1_5, SHA-256) signature of `message` under the
/// public half of [`rsa_pkcs8_pem`].
pub(crate) fn verify_rs256(message: &[u8], signature: &[u8]) -> bool {
    let k = key();
    ring::signature::RsaPublicKeyComponents {
        n: k.n.as_slice(),
        e: k.e.as_slice(),
    }
    .verify(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        message,
        signature,
    )
    .is_ok()
}

/// An obviously synthetic secret, unique per call: `test-only-<tag>-<16 random hex digits>`.
pub(crate) fn synthetic_secret(tag: &str) -> String {
    let mut bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("the OS random source");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("test-only-{tag}-{hex}")
}

const PRIME_BITS: u64 = 1024;
const E: u32 = 65_537;
/// Miller-Rabin rounds with random bases: a composite survives with probability below 4^-40.
const MR_ROUNDS: usize = 40;

fn generate() -> TestRsaKey {
    let rng = SystemRandom::new();
    let e = BigUint::from(E);
    let one = BigUint::from(1u32);
    let (p, q) = loop {
        let a = prime(&rng, &e);
        let b = prime(&rng, &e);
        // PKCS#1 orders nothing, but `ring` takes p > q (the CRT coefficient is q^-1 mod p).
        if a > b {
            break (a, b);
        }
        if b > a {
            break (b, a);
        }
    };
    let n = &p * &q;
    assert_eq!(
        n.bits(),
        2 * PRIME_BITS,
        "two top-bits-set primes give a 2048-bit n"
    );
    let p1 = &p - &one;
    let q1 = &q - &one;
    // d = e^-1 mod lcm(p-1, q-1), the FIPS 186 private exponent.
    let lambda = (&p1 * &q1) / gcd(&p1, &q1);
    let d = e.modinv(&lambda).expect("e is prime to p-1 and q-1");
    let dp = &d % &p1;
    let dq = &d % &q1;
    let qinv = q.modinv(&p).expect("distinct primes are coprime");

    let rsa_private_key = der_sequence(&[
        der_uint(&BigUint::from(0u32)),
        der_uint(&n),
        der_uint(&e),
        der_uint(&d),
        der_uint(&p),
        der_uint(&q),
        der_uint(&dp),
        der_uint(&dq),
        der_uint(&qinv),
    ]);
    // rsaEncryption, 1.2.840.113549.1.1.1, with NULL parameters.
    let algorithm = der_sequence(&[
        vec![
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        ],
        vec![0x05, 0x00],
    ]);
    let pkcs8 = der_sequence(&[
        der_uint(&BigUint::from(0u32)),
        algorithm,
        der_tlv(0x04, &rsa_private_key),
    ]);

    let body = base64::engine::general_purpose::STANDARD.encode(&pkcs8);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    TestRsaKey {
        pem,
        n: n.to_bytes_be(),
        e: e.to_bytes_be(),
    }
}

/// A random `PRIME_BITS`-bit prime with its top two bits set and `p - 1` prime to `e`.
fn prime(rng: &SystemRandom, e: &BigUint) -> BigUint {
    let one = BigUint::from(1u32);
    loop {
        let mut bytes = [0u8; (PRIME_BITS / 8) as usize];
        rng.fill(&mut bytes).expect("the OS random source");
        bytes[0] |= 0xc0;
        bytes[bytes.len() - 1] |= 0x01;
        let candidate = BigUint::from_bytes_be(&bytes);
        if SMALL_PRIMES
            .iter()
            .any(|&s| (&candidate % s) == BigUint::from(0u32))
        {
            continue;
        }
        if ((&candidate - &one) % e) == BigUint::from(0u32) {
            continue;
        }
        if probably_prime(rng, &candidate) {
            return candidate;
        }
    }
}

/// Miller-Rabin with `MR_ROUNDS` random bases in [2, n-2], for odd `n` > 3.
fn probably_prime(rng: &SystemRandom, n: &BigUint) -> bool {
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    let n1 = n - &one;
    let s = n1.trailing_zeros().expect("n - 1 is even and nonzero");
    let d = &n1 >> s;
    let n3 = n - &BigUint::from(3u32);
    'rounds: for _ in 0..MR_ROUNDS {
        let mut bytes = [0u8; (PRIME_BITS / 8) as usize];
        rng.fill(&mut bytes).expect("the OS random source");
        let a = BigUint::from_bytes_be(&bytes) % &n3 + &two;
        let mut x = a.modpow(&d, n);
        if x == one || x == n1 {
            continue;
        }
        for _ in 1..s {
            x = x.modpow(&two, n);
            if x == n1 {
                continue 'rounds;
            }
        }
        return false;
    }
    true
}

fn gcd(a: &BigUint, b: &BigUint) -> BigUint {
    let (mut a, mut b) = (a.clone(), b.clone());
    while b != BigUint::from(0u32) {
        let r = &a % &b;
        a = b;
        b = r;
    }
    a
}

/// A DER INTEGER for a non-negative value: minimal big-endian, a leading zero when the top bit is set.
fn der_uint(v: &BigUint) -> Vec<u8> {
    let mut bytes = v.to_bytes_be();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der_tlv(0x02, &bytes)
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &parts.concat())
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let len_bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(value);
    out
}

/// The odd primes below 1000, for the sieve ahead of Miller-Rabin.
const SMALL_PRIMES: [u32; 167] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
    557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659,
    661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797,
    809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929,
    937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
];
