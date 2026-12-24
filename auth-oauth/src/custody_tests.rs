// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Secret-custody and native-JSON-parity tests.

use super::*;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[test]
fn escaped_service_account_members_preserve_the_signed_request() {
    let plain = Script::new(1_000, SERVICE_ACCOUNT).reply(200, &[], OK_TOKEN);
    let escaped = Script::new(
        1_000,
        r#"{"client_\u0065mail":"sa\u0040p.iam","private_\u006bey":"-----BEGIN PRIVATE KEY-----\n\u0041AEC\nAw==\n-----END PRIVATE KEY-----\n"}"#,
    )
    .reply(200, &[], OK_TOKEN);
    mint_with(&plain, JWT, &Ask::default()).unwrap();
    mint_with(&escaped, JWT, &Ask::default()).unwrap();
    assert_eq!(
        *escaped.signed.lock().unwrap(),
        *plain.signed.lock().unwrap()
    );
    assert_eq!(escaped.posts(), plain.posts());
}

#[test]
fn grant_decode_keeps_duplicate_null_and_complete_document_rules() {
    for body in [
        br#"{"access":"a","access":"b","expires_at":1}"#.as_slice(),
        br#"{"access":"a","acc\u0065ss":"b","expires_at":1}"#,
        br#"{"access":"a","refresh":null,"refresh":"later","expires_at":1}"#,
        br#"{"access":"a","refresh":null,"refr\u0065sh":"later","expires_at":1}"#,
        br#"{"access":"a","expires_at":18446744073709551616}"#,
        br#"{"access":"a","expires_at":"1"}"#,
        br#"{"access":"a","expires_at":1,"unknown":{"v":"bad\q"}}"#,
        br#"{"access":"a","expires_at":1,"unknown":"\ud800"}"#,
        br#"{"access":"a","expires_at":1} trailing"#,
        b"{\"access\":\"a\",\"expires_at\":1,\"unknown\":\"\xff\"}",
    ] {
        assert!(Grant::decode(body).is_none());
    }
    let held = Grant::decode(
        br#"{"access":"a\u0062","refresh":null,"expires_at":18446744073709551615,"scope":null,"unknown":[{"x":"\u0061"}]}"#,
    )
    .unwrap();
    assert_eq!(held.access.as_slice(), b"ab");
    assert!(held.refresh.is_none());
    assert_eq!(held.expires_at, u64::MAX);
    assert!(held.scope.is_none());
}

#[test]
fn token_decode_keeps_first_entry_even_after_null_and_checks_the_whole_body() {
    for body in [
        br#"{"access_token":"first","access_token":"second"}"#.as_slice(),
        br#"{"access_token":"first","access_\u0074oken":"second"}"#,
        br#"{"access_token":"first","token_type":null,"token_type":"mac"}"#,
    ] {
        assert_eq!(token::parse(body).unwrap().access.as_slice(), b"first");
    }
    for body in [
        br#"{"access_token":null,"access_token":"second"}"#.as_slice(),
        br#"{"access_token":null,"access_\u0074oken":"second"}"#,
    ] {
        assert_eq!(
            fail_of(token::parse(body)).error(),
            errors::EMPTY_ACCESS_TOKEN
        );
    }
    for body in [
        br#"{"access_token":"first","unknown":{"v":"bad\q"}}"#.as_slice(),
        br#"{"access_token":"first","unknown":"\ud800"}"#,
        br#"{"access_token":"first"} trailing"#,
        b"{\"access_token\":\"first\",\"unknown\":\"\xff\"}",
    ] {
        assert_eq!(fail_of(token::parse(body)).error(), errors::MINT_FAILED);
    }
}

#[test]
fn token_projection_validates_object_and_nonobject_roots() {
    let token = token::parse(b" \t\r\n{\"access_token\":\"first\"}\r\n ").unwrap();
    assert_eq!(token.access.as_slice(), b"first");

    for body in [
        b" \t\r\n[{\"access_token\":\"nested\"}]\r\n ".as_slice(),
        br#" "a\u0062" "#,
        b" null ",
        b"\tfalse\r",
        b" 42\n",
    ] {
        assert_eq!(
            fail_of(token::parse(body)).error(),
            errors::EMPTY_ACCESS_TOKEN
        );
    }
    for body in [
        b" \t\r\n".as_slice(),
        b" \x0c{\"access_token\":\"first\"}",
        br#"[{"access_token":"nested","unknown":"bad\q"}]"#,
        b"null trailing",
    ] {
        assert_eq!(fail_of(token::parse(body)).error(), errors::MINT_FAILED);
    }
}

#[test]
fn ignored_grant_subtrees_keep_the_existing_typed_decoder_depth_policy() {
    #[derive(serde::Deserialize)]
    struct Previous {
        access: String,
        expires_at: u64,
    }
    for depth in [1, 64, 127, 128, 129] {
        let body = format!(
            "{{\"access\":\"a\",\"expires_at\":1,\"unknown\":{}0{}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let mut de = serde_json::Deserializer::from_slice(body.as_bytes());
        de.disable_recursion_limit();
        let previous = <Previous as serde::Deserialize>::deserialize(&mut de).and_then(|v| {
            de.end()?;
            Ok(v)
        });
        let expected_ok = previous.is_ok()
            && !busbar_plugin_sdk::json::exceeds_max_depth(
                body.as_bytes(),
                busbar_plugin_sdk::json::MAX_JSON_DEPTH,
            );
        assert_eq!(Grant::decode(body.as_bytes()).is_some(), expected_ok);
        if let Ok(previous) = previous {
            assert_eq!((previous.access.as_str(), previous.expires_at), ("a", 1));
        }
    }
    for depth in [256, 1_024] {
        let body = format!(
            "{{\"access\":\"a\",\"expires_at\":1,\"unknown\":{}0{}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        assert!(Grant::decode(body.as_bytes()).is_none(), "depth={depth}");
    }
}

#[test]
fn token_response_keeps_the_original_native_document_numeric_and_depth_acceptance() {
    for numeric in [
        "0",
        "-0",
        "1e400",
        "1e-400",
        "18446744073709551616",
        "0.12345678901234567890123456789",
    ] {
        let body = format!("{{\"access_token\":\"t\",\"unknown\":{numeric}}}");
        assert_eq!(
            token::parse(body.as_bytes()).is_ok(),
            serde_json::from_slice::<serde_json::Value>(body.as_bytes()).is_ok(),
            "native numeric acceptance for {numeric}"
        );
    }
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            for depth in [1, 64, 127, 128, 129, 256] {
                let body = format!(
                    "{{\"access_token\":\"t\",\"unknown\":{}0{}}}",
                    "[".repeat(depth),
                    "]".repeat(depth)
                );
                let native_ok = !busbar_plugin_sdk::json::exceeds_max_depth(
                    body.as_bytes(),
                    busbar_plugin_sdk::json::MAX_JSON_DEPTH,
                ) && {
                    let mut de = serde_json::Deserializer::from_slice(body.as_bytes());
                    de.disable_recursion_limit();
                    <serde_json::Value as serde::Deserialize>::deserialize(&mut de)
                        .and_then(|_| de.end())
                        .is_ok()
                };
                assert_eq!(
                    token::parse(body.as_bytes()).is_ok(),
                    native_ok,
                    "original native depth acceptance at {depth}"
                );
            }
        })
        .expect("isolated depth test thread")
        .join()
        .expect("depth test thread must not overflow");
}

#[test]
fn token_refresh_strings_preserve_utf8_and_decode_escapes() {
    for (body, expected) in [
        (
            "{\"access_token\":\"t\",\"refresh_token\":\"r/e\u{301}🧪\"}",
            "r/e\u{301}🧪",
        ),
        (
            r#"{"access_token":"t","refresh_token":"r\/\u0065\u0301\ud83e\uddea"}"#,
            "r/e\u{301}🧪",
        ),
        (r#"{"access_token":"t","refresh_token":"r\"\\x"}"#, "r\"\\x"),
    ] {
        let token = token::parse(body.as_bytes()).unwrap();
        assert_eq!(token.refresh.as_deref(), Some(expected.as_bytes()));
    }
}

#[test]
fn native_token_projection_keeps_first_shape_null_and_scalar_conversions() {
    for (wire, expected) in [
        ("1e3", 1_000),
        ("1.9", 1),
        ("-0", 0),
        ("18446744073709551616", u64::MAX),
        ("null", crate::token::SILENT_EXPIRES_IN_S),
        ("true", 0),
        ("[]", 0),
        ("{}", 0),
        ("\" 7.5 \"", 7),
        ("\"0.99999999999999999\"", 0), // Rounds to 1.0 in f64.
    ] {
        let body = format!(
            r#"{{"access_token":"a\u0062","expires_in":{wire},"token_type":null,"token_type":"mac"}}"#
        );
        let token = token::parse(body.as_bytes()).unwrap();
        assert_eq!(token.access.as_slice(), b"ab");
        assert_eq!(token.expires_in, expected, "expires_in {wire}");
    }
    for body in [
        br#"{"access_token":{},"access_token":"later"}"#.as_slice(),
        br#"{"access_token":null,"access_\u0074oken":"later"}"#,
    ] {
        assert_eq!(
            fail_of(token::parse(body)).error(),
            errors::EMPTY_ACCESS_TOKEN
        );
    }
    let token = token::parse(br#"{"access_token":"a","refresh_token":null,"refresh_token":"later","scope":null,"scope":"later"}"#).unwrap();
    assert!(token.refresh.is_none());
    assert!(token.scope.is_none());
}
