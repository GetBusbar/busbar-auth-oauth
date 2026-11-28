// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Consumer shape and custody cases; Linux Q24 runs require the sanctioned jemalloc settings.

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
    for depth in [1, 64, 127, 128, 129, 256, 1_024] {
        let body = format!(
            "{{\"access\":\"a\",\"expires_at\":1,\"unknown\":{}0{}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let previous = sonic_rs::from_slice::<Previous>(body.as_bytes());
        assert_eq!(Grant::decode(body.as_bytes()).is_some(), previous.is_ok());
        if let Ok(previous) = previous {
            assert_eq!((previous.access.as_str(), previous.expires_at), ("a", 1));
        }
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
            sonic_rs::from_slice::<sonic_rs::Value>(body.as_bytes()).is_ok(),
            "native numeric acceptance for {numeric}"
        );
    }
    for depth in [1, 64, 127, 128, 129, 256] {
        let body = format!(
            "{{\"access_token\":\"t\",\"unknown\":{}0{}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        assert_eq!(
            token::parse(body.as_bytes()).is_ok(),
            sonic_rs::from_slice::<sonic_rs::Value>(body.as_bytes()).is_ok(),
            "original native depth acceptance at {depth}"
        );
    }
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
        ("null", 0),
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

#[cfg(target_os = "linux")]
mod q24 {
    use super::*;
    use busbar_plugin_test::canary_scan::{WipeProof, CANARY_LEN, OFFSET, PAYLOAD_LEN};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::MutexGuard;

    fn wipe_proof() -> (MutexGuard<'static, ()>, WipeProof) {
        // Each scanner excludes only its own read buffer. Another concurrent scan could copy our canary.
        static SCAN: Mutex<()> = Mutex::new(());
        let guard = SCAN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard, WipeProof::new_text())
    }

    fn document(proof: &WipeProof, escaped: bool, prefix: &[u8], suffix: &[u8]) -> SecureVec {
        let mut credential = SecureVec::zeroed(PAYLOAD_LEN);
        credential.fill(b'P');
        proof.write_canary(&mut credential[OFFSET..OFFSET + CANARY_LEN]);
        let mut input = SecureVec::new();
        input.extend_from_slice(prefix);
        if escaped {
            // Escape the first filler byte so the decoder runs and the canary stays visible on the wire.
            input.extend_from_slice(br"\u0050");
            input.extend_from_slice(&credential[1..]);
        } else {
            input.extend_from_slice(&credential);
        }
        input.extend_from_slice(suffix);
        input
    }

    #[test]
    fn grant_roundtrip_releases_plain_escaped_and_serialized_credential_copies() {
        for escaped in [false, true] {
            let (_scan, mut proof) = wipe_proof();
            {
                let input = document(&proof, escaped, br#"{"access":""#, br#"","expires_at":1}"#);
                proof.assert_held("OAuth live grant input");
                let held = Grant::decode(&input).unwrap();
                assert_eq!(held.access.len(), PAYLOAD_LEN);
                let encoded = held.encode().unwrap();
                std::hint::black_box(encoded.as_slice());
            }
            proof.assert_absent("OAuth grant decode and encode final-owner drop");
        }
    }

    #[test]
    fn malformed_later_grant_members_drop_decoder_scratch_and_error_excerpts() {
        for suffix in [
            br#"","expires_at":"wrong"}"#.as_slice(),
            br#"","expires_at":1,"unknown":"bad\q"}"#,
            br#"","expires_at":1,"access":"duplicate"}"#,
            br#"","expires_at":1} trailing"#,
        ] {
            let (_scan, mut proof) = wipe_proof();
            {
                // Decode an escape in the credential while leaving the canary visible on the wire.
                let input = document(&proof, false, br#"{"access":"\u0050"#, suffix);
                proof.assert_held("OAuth live malformed grant input");
                assert!(Grant::decode(&input).is_none());
            }
            proof.assert_absent("OAuth escaped grant refusal after credential decode");
        }
    }

    #[derive(Default)]
    struct PendingPost(AtomicBool);

    impl Io for PendingPost {
        fn now_s(&self) -> u64 {
            1
        }
        fn sign_rs256(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, Fail> {
            panic!("the exchange must not sign")
        }
        fn random(&self, _: &mut [u8]) -> Result<(), Fail> {
            panic!("the exchange must not draw random bytes")
        }
        fn sha256(&self, _: &[u8]) -> Result<[u8; 32], Fail> {
            panic!("the exchange must not hash")
        }
        async fn secret(&self, _: SecretHandle) -> Result<SecureVec, NeedErr> {
            panic!("the exchange must not resolve a secret")
        }
        async fn post(&self, call: &TokenCall<'_>) -> Result<TokenReply, NeedErr> {
            self.0.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
            std::hint::black_box(call.body);
            panic!("pending POST resumed")
        }
    }

    #[test]
    fn cancelling_pending_refresh_drops_decoded_grant_and_live_form() {
        let (_scan, proof) = wipe_proof();
        let io = PendingPost::default();
        let binding = binding(CONNECTION);
        let ask = {
            let input = document(
                &proof,
                true,
                br#"{"access":"public","refresh":""#,
                br#"","expires_at":0}"#,
            );
            let records = grant_records(&[&input], 0);
            Ask::parse(&binding, records.as_bytes()).unwrap()
        };
        let mut operation = Box::pin(mint::outbound(&io, &binding, ask));
        let mut context = Context::from_waker(Waker::noop());
        assert!(operation.as_mut().poll(&mut context).is_pending());
        assert!(io.0.load(Ordering::SeqCst));
        drop(operation);
        proof.assert_absent("OAuth pending refresh cancellation with decoded grant and form");
    }

    #[test]
    fn pending_refresh_has_released_the_serialized_grant_and_obsolete_access_token() {
        let (_scan, proof) = wipe_proof();
        let io = PendingPost::default();
        let binding = binding(CONNECTION);
        let ask = {
            let input = document(
                &proof,
                false,
                br#"{"access":""#,
                br#"","refresh":"still-needed","expires_at":0}"#,
            );
            let records = grant_records(&[&input], 0);
            Ask::parse(&binding, records.as_bytes()).unwrap()
        };
        let mut operation = Box::pin(mint::outbound(&io, &binding, ask));
        let mut context = Context::from_waker(Waker::noop());
        assert!(operation.as_mut().poll(&mut context).is_pending());
        assert!(io.0.load(Ordering::SeqCst));
        proof.assert_absent("OAuth obsolete grant bytes during pending refresh");
        drop(operation);
    }

    #[test]
    fn pending_callback_has_released_the_consumed_query_and_sealed_state() {
        let (_scan, proof) = wipe_proof();
        let input = {
            let query = document(&proof, false, b"code=test-code&state=", b"");
            let mut state = SecureVec::from(STATE.as_bytes());
            let start = STATE.find(STATE_VERIFIER).unwrap();
            proof.write_canary(&mut state[start..start + CANARY_LEN]);
            let records = complete_input(credential_text(&query), credential_text(&state));
            login_in(kind::LOGIN_COMPLETE, &records)
        };
        let io = PendingPost::default();
        let binding = binding(CONNECTION);
        let mut operation = Box::pin(connect::login(&io, binding.connection().unwrap(), input));
        let mut context = Context::from_waker(Waker::noop());
        assert!(operation.as_mut().poll(&mut context).is_pending());
        assert!(io.0.load(Ordering::SeqCst));
        // The POST carries the marker once in code_verifier. The callback state query value stays out
        // of the POST, so either retained input would add a second copy.
        assert_eq!(
            proof.canary_copies("OAuth consumed login inputs during pending callback"),
            1,
        );
        drop(operation);
    }

    /// Run `f` from a frame 96 KiB below the caller. Whatever the JSON decoder leaves in its dead frames
    /// sits below that frame, where the scan's own frames and the test's later calls never overwrite it,
    /// so only a scrub in the decoding code itself can clear it.
    #[inline(never)]
    fn from_deep_frame<R>(levels: u32, f: impl FnOnce() -> R) -> R {
        let mut block = [0_u8; 4096];
        std::hint::black_box(&mut block);
        let out = if levels > 0 {
            from_deep_frame(std::hint::black_box(levels - 1), f)
        } else {
            f()
        };
        std::hint::black_box(&mut block);
        out
    }

    const DEEP_FRAMES: u32 = 24;

    #[test]
    fn grant_decode_leaves_no_credential_lanes_in_dead_stack_frames() {
        for escaped in [false, true] {
            let (_scan, mut proof) = wipe_proof();
            {
                let input = document(&proof, escaped, br#"{"access":""#, br#"","expires_at":1}"#);
                proof.assert_held("OAuth live grant input");
                let held = from_deep_frame(DEEP_FRAMES, || Grant::decode(&input));
                assert_eq!(held.unwrap().access.len(), PAYLOAD_LEN);
            }
            proof.assert_absent("OAuth grant decode stack residue below a deep caller");
        }
    }

    #[test]
    fn token_parse_leaves_no_credential_lanes_in_dead_stack_frames() {
        for escaped in [false, true] {
            let (_scan, mut proof) = wipe_proof();
            {
                let body = document(
                    &proof,
                    escaped,
                    br#"{"access_token":""#,
                    br#"","token_type":"bEaReR"}"#,
                );
                proof.assert_held("OAuth live token response body");
                let token = from_deep_frame(DEEP_FRAMES, || token::parse(&body));
                assert_eq!(token.unwrap().access.len(), PAYLOAD_LEN);
            }
            proof.assert_absent("OAuth token parse stack residue below a deep caller");
        }
    }

    #[test]
    fn service_account_decode_leaves_no_key_lanes_in_dead_stack_frames() {
        let Binding::Jwt(cfg) = binding(JWT) else {
            panic!("expected a jwt-bearer binding");
        };
        for escaped in [false, true] {
            let (_scan, mut proof) = wipe_proof();
            {
                let credential = document(
                    &proof,
                    escaped,
                    br#"{"client_email":"sa@p.iam","private_key":""#,
                    br#""}"#,
                );
                proof.assert_held("OAuth live service-account credential");
                // The key is not valid base64, so the vet refuses; the decode ran either way.
                let outcome = from_deep_frame(DEEP_FRAMES, || crate::jwt::vet(&cfg, &credential));
                drop(std::hint::black_box(outcome));
            }
            proof.assert_absent("OAuth service-account decode stack residue below a deep caller");
        }
    }

    /// Leave one copy of the canary in this frame, dead once it returns, as a spilled decoder lane is.
    #[inline(never)]
    fn plant_on_stack(proof: &WipeProof) {
        let mut block = [b'P'; PAYLOAD_LEN];
        proof.write_canary(&mut block[OFFSET..OFFSET + CANARY_LEN]);
        std::hint::black_box(&mut block);
    }

    /// The control for the three deep-frame tests above (which pass with or without the scrub in the
    /// unoptimised test build, so they alone cannot show they would go red): the same scan finds a
    /// canary left in a dead frame below a deep caller, and `scrub_stack` called from that caller's
    /// frame, as the decode sites call it, clears it.
    #[test]
    fn deep_frame_scan_finds_dead_stack_residue_that_scrub_stack_clears() {
        {
            let (_scan, proof) = wipe_proof();
            from_deep_frame(DEEP_FRAMES, || plant_on_stack(&proof));
            let copies = proof.canary_copies("unscrubbed dead stack frame below a deep caller");
            assert!(
                copies > 0,
                "the scan did not find a canary left in a dead stack frame below a deep caller, so \
                 the deep-frame stack tests would be blind"
            );
        }
        let (_scan, proof) = wipe_proof();
        from_deep_frame(DEEP_FRAMES, || {
            plant_on_stack(&proof);
            crate::io::scrub_stack();
        });
        proof.assert_absent(
            "scrub_stack below a deep caller after a dead stack frame held the canary",
        );
    }

    #[test]
    fn ordinary_decoded_grant_copy_is_detected_by_the_same_scanner() {
        let (_scan, proof) = wipe_proof();
        let raw = {
            let input = document(&proof, true, br#"{"access":""#, br#"","expires_at":1}"#);
            Grant::decode(&input).unwrap().access.as_slice().to_vec()
        };
        drop(std::hint::black_box(raw));
        assert!(proof.canary_copies("OAuth unwiped final-owner negative control") > 0);
    }

    #[test]
    fn native_token_success_drops_raw_decoded_and_final_credential_copies() {
        for escaped in [false, true] {
            let (_scan, mut proof) = wipe_proof();
            {
                let body = document(
                    &proof,
                    escaped,
                    br#"{"access_token":""#,
                    br#"","token_type":"bEaReR"}"#,
                );
                proof.assert_held("OAuth live successful token response body");
                let token = token::parse(&body).unwrap();
                assert_eq!(token.access.len(), PAYLOAD_LEN);
                std::hint::black_box(token.access.as_slice());
            }
            proof.assert_absent("OAuth native token success and final owner drop");
        }
    }

    #[test]
    fn native_token_late_failure_retains_only_the_sanitized_consumer_error() {
        const MALFORMED_JSON: &str = "the token endpoint answered a body that is not JSON";
        for (suffix, expected_text) in [
            (br#"","unknown":"bad\q"}"#.as_slice(), MALFORMED_JSON),
            (br#"","unknown":"\ud800"}"#, MALFORMED_JSON),
            (br#""} trailing"#, MALFORMED_JSON),
            (
                br#"","token_type":"mac"}"#,
                "the token endpoint answered a token_type that is not bearer",
            ),
        ] {
            let (_scan, mut proof) = wipe_proof();
            let (fail, text) = {
                let body = document(&proof, false, br#"{"access_token":"\u0050"#, suffix);
                proof.assert_held("OAuth live token response body");
                let fail = fail_of(token::parse(&body));
                assert_eq!(fail.error(), errors::MINT_FAILED);
                let text = fail.text().to_owned();
                (fail, text)
            };
            proof.assert_absent("OAuth native token late refusal with retained Fail/text");
            assert_eq!(text, expected_text);
            std::hint::black_box((&fail, &text));
        }
    }

    struct ImmediateReply {
        reply: Mutex<Option<TokenReply>>,
        form_release: Mutex<Option<WipeProof>>,
    }

    impl Io for ImmediateReply {
        fn now_s(&self) -> u64 {
            let proof = self.form_release.lock().unwrap().take();
            if let Some(proof) = proof {
                assert!(
                    self.reply.lock().unwrap().is_none(),
                    "POST must have returned"
                );
                proof.assert_absent("OAuth form before interpreting the token endpoint error");
            }
            1
        }
        fn sign_rs256(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, Fail> {
            panic!("error projection must not sign")
        }
        fn random(&self, _: &mut [u8]) -> Result<(), Fail> {
            panic!("error projection must not draw random bytes")
        }
        fn sha256(&self, _: &[u8]) -> Result<[u8; 32], Fail> {
            panic!("error projection must not hash")
        }
        async fn secret(&self, _: SecretHandle) -> Result<SecureVec, NeedErr> {
            panic!("error projection must not resolve another secret")
        }
        async fn post(&self, _: &TokenCall<'_>) -> Result<TokenReply, NeedErr> {
            Ok(self.reply.lock().unwrap().take().unwrap())
        }
    }

    #[test]
    fn token_exchange_wipes_the_form_before_interpreting_an_error_reply() {
        let (_scan, proof) = wipe_proof();
        let form = {
            let credential = document(&proof, false, b"", b"");
            let form = Form::new().pair("client_secret", credential_text(&credential));
            assert!(form.bytes().ends_with(&credential));
            form
        };
        let io = ImmediateReply {
            reply: Mutex::new(Some(TokenReply {
                status: 503,
                headers: vec![],
                body: SecureVec::from(br#"{"error":"server_error"}"#.as_slice()),
            })),
            form_release: Mutex::new(Some(proof)),
        };
        let result = block_on(token::exchange(
            &io,
            "https://idp.example/token",
            form,
            1_048_576,
            token::GrantUse::Outbound,
        ));
        let Err(token::Rejected::Fail(fail)) = result else {
            panic!("503 must be a failed mint");
        };
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::FAILED, failed::F_UPSTREAM)
        );
        assert!(
            io.form_release.lock().unwrap().is_none(),
            "error handling must observe form release"
        );
    }

    #[test]
    fn native_error_body_wipes_the_credential_and_reports_only_public_details() {
        for (suffix, expected_text) in [
            (
                br#"","error":"server_error"}"#.as_slice(),
                "the token endpoint returned an error (status 503, error server_error)",
            ),
            (
                br#"","late":"bad\q"}"#,
                "the token endpoint returned an error (status 503)",
            ),
        ] {
            let (_scan, mut proof) = wipe_proof();
            let (fail, text) = {
                // Keep the canary literal so the scanner can find it in both wire and decoded bytes.
                let body = document(&proof, false, br#"{"private":"\u0050"#, suffix);
                proof.assert_held("OAuth live error response body");
                let io = ImmediateReply {
                    reply: Mutex::new(Some(TokenReply {
                        status: 503,
                        headers: vec![],
                        body,
                    })),
                    form_release: Mutex::new(None),
                };
                let result = block_on(token::exchange(
                    &io,
                    "https://idp.example/token",
                    Form::new(),
                    1_048_576,
                    token::GrantUse::Outbound,
                ));
                let fail = match result {
                    Err(token::Rejected::Fail(fail)) => fail,
                    _ => panic!("503 must be a failed mint"),
                };
                assert_eq!(
                    (fail.status(), fail.code()),
                    (Status::FAILED, failed::F_UPSTREAM)
                );
                let text = fail.text().to_owned();
                (fail, text)
            };
            proof.assert_absent("OAuth native error body with retained Fail/text");
            assert_eq!(text, expected_text);
            std::hint::black_box((&fail, &text));
        }
    }
}
