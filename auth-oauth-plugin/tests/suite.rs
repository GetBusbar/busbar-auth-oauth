// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `oauth` plugin through the SDK's auth suite and `migrate` suite (IF section 14), on the safe test host: the
//! generic cases (describe, open, close, the entry guard, zeroize) on the plugin's own `PLUGIN` and, in CI, its
//! release cdylib through admit (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! The token-endpoint behaviour (the mint, the refresh, the login, the Retry-After facts) is held by the unit tests
//! in `auth-oauth/src/tests.rs`, over a scripted host; the suite has no outbound or login case type.

use busbar_auth_oauth::PLUGIN;
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_test::suites::harness::{status_code, Harness, InstanceLimits, OpenPurpose};
use busbar_plugin_test::suites::{self, MigrateCase, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

/// A client-credentials binding in operator form: the credential is a secret reference core binds.
const CLIENT: &[u8] = br#"{"style":"oauth-client-credentials","credential":{"env":"OAUTH_CLIENT"},"settings":{"token_url":"https://idp.example/token","scope":"read"}}"#;

/// A per-caller connection: a public client, no credential.
const CONNECTION: &[u8] = br#"{"style":"caller-connection","settings":{"issuer":"https://as.example","resource":"https://rs.example","client_id":"cid","redirect_uri":"https://busbar.example/cb","authorization_endpoint":"https://as.example/authorize","token_endpoint":"https://as.example/token","scopes":["a"]}}"#;

fn client_needs() -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret("/credential", b"client:secret");
    needs
}

#[test]
fn the_client_credentials_image_passes_the_generic_auth_suite() {
    suites::auth(&PLUGIN, CLIENT, client_needs(), &[]);
}

#[test]
fn the_connection_image_passes_the_generic_auth_suite() {
    suites::auth(&PLUGIN, CONNECTION, FakeNeeds::new(), &[]);
}

/// The loader refuses any describe that states a retired item (D_CRED_HEADER and the rest of the 1.6 retired list), so
/// admitting the image is the proof that its describe states none; the verifier carriers are stated by D_CARRIER alone.
#[test]
fn the_admitted_describe_states_no_retired_item() {
    Harness::admit(&PLUGIN, FakeNeeds::new())
        .expect("a describe with a retired item is refused at admit");
}

/// A 1.5.5 provider key the style does not read is dropped on `open` and the canonical bag is handed back.
#[test]
fn a_legacy_provider_key_the_style_does_not_read_is_dropped_and_handed_back() {
    suites::migrate(
        &PLUGIN,
        br#"{"style":"oauth-client-credentials","credential":{"env":"OAUTH_CLIENT"},"settings":{"token_url":"https://idp.example/token","scope":"read","subject":"x","token_uri":"https://old.example/t"}}"#,
        client_needs(),
        MigrateExpect::Settled {
            config: Some(CLIENT),
            core_cfg: &[],
        },
    );
}

#[test]
fn an_absent_settings_object_is_filled_in() {
    suites::migrate(
        &PLUGIN,
        br#"{"style":"jwt-bearer","credential":{"env":"SA_KEY"}}"#,
        {
            let mut needs = FakeNeeds::new();
            needs.secret("/credential", SERVICE_ACCOUNT);
            needs
        },
        MigrateExpect::Settled {
            config: Some(br#"{"style":"jwt-bearer","credential":{"env":"SA_KEY"},"settings":{}}"#),
            core_cfg: &[],
        },
    );
}

#[test]
fn the_canonical_bag_is_current_and_nothing_is_handed_back() {
    suites::migrate(
        &PLUGIN,
        CLIENT,
        client_needs(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
    suites::migrate(
        &PLUGIN,
        CONNECTION,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// A bag in no shape this plugin knows is refused `R_CONFIG` (`open` writes nothing): the flat 1.x instance
/// settings name no style, a typo is not silently defaulted, a key the style does not read is not ignored.
#[test]
fn a_bag_in_no_known_shape_is_refused() {
    for bag in [
        &br#"{"token_url":"https://idp.example/token"}"#[..],
        br#"{"style":"basic","settings":{}}"#,
        br#"{"style":"caller-connection","credential":{"env":"X"},"settings":{}}"#,
        br#"{"style":"oauth-client-credentials","credential":{"env":"X"},"settings":{"token_url":"https://idp.example/t","resource":"r"}}"#,
        b"null",
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            client_needs(),
            MigrateExpect::Refused(R_CONFIG),
        );
    }
}

// LEGACY-KEYFILE-MARKER r2 (adopted) with AUTH-OAUTH-SELFMIGRATE §2: core's migration plan marks a 1.5.5 jwt-bearer
// binding's credential as carrying its 1.5.5 value, and on that one converting open the plugin sees
// `"$migrated": {"legacy": ["/credential"]}` in its bag (`Harness::mark_legacy`, as core does); core strips the
// marker from the settled answer. The plugin classifies and converts the slot only when the marker names it. An
// unmarked credential (a `{file:}` reference whose bytes ARE the key, or any 1.6 binding) is never classified and
// never rewritten, so key bytes never reach config.yaml. A marker the plugin cannot honour in the bag itself (a
// malformed list, another member) is held by the unit tests: core writes only well-formed markers and refuses a
// pointer that is not a D_SECRET_PATH.

/// A 1.5.5 jwt-bearer binding as core's config migration writes it (the marker comes from the plan, not the bag).
const JWT_1_5_5: &[u8] = br#"{"style":"jwt-bearer","credential":{"env":"SA_PATH"},"settings":{}}"#;

/// The secret slot core marks.
const LEGACY: &[&str] = &["/credential"];

/// The one report line of a conversion. It never names the path.
const KEY_FILE_NOTE: &str = "credential: a 1.5.5 key-file path became a file reference";

/// A well-formed service account in the jwt-bearer shape (nothing here signs with it): its key body is the base64
/// of KEY-BYTES, which marks its key material (`open` judges a key that does not base64-decode).
const SERVICE_ACCOUNT: &[u8] = br#"{"type":"service_account","client_email":"sa@p.iam","private_key":"-----BEGIN PRIVATE KEY-----\nS0VZLUJZVEVT\n-----END PRIVATE KEY-----\n"}"#;

/// Key-file contents that are not a service-account JSON (they do not start with `{`).
const NOT_JSON_KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nKEY-BYTES\n-----END PRIVATE KEY-----\n";

fn resolving(value: &[u8]) -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret("/credential", value);
    needs
}

/// `text` as a JSON string body (the characters these cases use that JSON escapes).
fn json_text(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// The converted bag: the binding with its credential a file reference to `path`, verbatim, as core hands the
/// settled CONFIG back: re-encoded by core's JSON, whose objects keep their members in key order (busbar
/// dd39de9dbd, sonic-rs `sort_keys`).
fn file_bag(path: &str) -> String {
    format!(
        r#"{{"credential":{{"file":"{}"}},"settings":{{}},"style":"jwt-bearer"}}"#,
        json_text(path)
    )
}

/// How one open of a bag runs.
#[derive(Clone, Copy)]
enum Boot {
    /// The unstamped first boot's converting open, with core's marker on the credential.
    Marked,
    /// A stamped boot's open: no marker, nothing converted.
    Stamped,
}

/// What one open of `bag` answered: the settled CONFIG core writes back (None = nothing) and every line the plugin
/// logged. Panics when the open is refused.
fn open(bag: &[u8], resolved: &[u8], boot: Boot) -> (Option<String>, Vec<String>) {
    let harness = Harness::admit(&PLUGIN, resolving(resolved)).expect("the image is admitted");
    let opened = match boot {
        Boot::Marked => {
            harness.mark_legacy("jwt", LEGACY);
            harness.open_converting("jwt", bag)
        }
        Boot::Stamped => harness.open("jwt", bag),
    };
    if let Err(error) = opened {
        panic!("the binding opens: {error:?}");
    }
    let settled = harness.settled("jwt").map(|settled| {
        std::str::from_utf8(&settled.config_json)
            .expect("the settled CONFIG is text")
            .to_owned()
    });
    let logs = harness
        .logs()
        .into_iter()
        .map(|line| line.message)
        .collect();
    (settled, logs)
}

/// The refusal of the marked converting open of `bag`, as its debug text.
fn refused_marked_open(bag: &[u8], resolved: &[u8]) -> String {
    let harness = Harness::admit(&PLUGIN, resolving(resolved)).expect("the image is admitted");
    harness.mark_legacy("jwt", LEGACY);
    let Err(error) = harness.open_converting("jwt", bag) else {
        panic!("the binding opened: {}", String::from_utf8_lossy(bag));
    };
    assert_eq!(status_code(&error), Some(R_CONFIG), "{error:?}");
    assert!(harness.settled("jwt").is_none());
    format!("{error:?}")
}

/// The settled CONFIG holds neither core's marker nor any of the credential's key bytes.
fn assert_clean(config: &str) {
    assert!(
        !config.contains("$migrated"),
        "the marker reached the write-back: {config}"
    );
    assert!(
        !config.contains("KEY-BYTES")
            && !config.contains("S0VZLUJZVEVT")
            && !config.contains("PRIVATE KEY"),
        "key bytes reached the write-back: {config}"
    );
}

/// The marked converting migration through the SDK suite (fixed point and newer cases included).
fn migrate_marked(resolved: &[u8], config: Option<&[u8]>) {
    suites::migrate_legacy(
        &PLUGIN,
        MigrateCase {
            bag: JWT_1_5_5,
            purpose: OpenPurpose::ConvertUnstamped,
            limits: InstanceLimits::default(),
        },
        LEGACY,
        resolving(resolved),
        MigrateExpect::Settled {
            config,
            core_cfg: &[],
        },
    );
}

#[test]
fn a_marked_1_5_5_key_file_path_becomes_a_file_reference() {
    let (config, logs) = open(JWT_1_5_5, b"/abs/key.json", Boot::Marked);
    let config = config.expect("the converted bag is handed back through Open::settled");
    assert_eq!(config, file_bag("/abs/key.json"));
    assert_clean(&config);
    assert_eq!(
        logs.iter().filter(|line| *line == KEY_FILE_NOTE).count(),
        1,
        "one report line: {logs:?}"
    );
    assert!(
        logs.iter().all(|line| !line.contains("key.json")),
        "no line names the path: {logs:?}"
    );
}

/// The same conversion is a fixed point: after the restart core binds the file reference and the file secret reads
/// the key file's CONTENTS (not the 1.5.5 path text), so the reopened bag opens, converts nothing and answers no
/// CONFIG. (The SDK migration suite's fixed-point case reopens with the path text still resolving, which `open`
/// now refuses as not a service-account key, as 1.5.5 boot did; so the fixed point is driven here.)
#[test]
fn the_marked_conversion_is_a_fixed_point_once_the_restart_reads_the_file() {
    let (converted, _) = open(JWT_1_5_5, b"/abs/key.json", Boot::Marked);
    let converted = converted.expect("the converted bag is handed back");
    assert_eq!(converted, file_bag("/abs/key.json"));
    let (again, logs) = open(converted.as_bytes(), SERVICE_ACCOUNT, Boot::Stamped);
    assert_eq!(again, None, "the converted bag is a fixed point");
    assert!(logs.iter().all(|line| line != KEY_FILE_NOTE), "{logs:?}");
}

#[cfg(unix)]
#[test]
fn a_marked_symlinked_key_file_keeps_the_symlink_path_not_its_target() {
    let dir =
        std::env::temp_dir().join(format!("auth-oauth-keyfile-marker-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("sa.json");
    std::fs::write(&key, SERVICE_ACCOUNT).unwrap();
    let link = dir.join("sa-link.json");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&key, &link).unwrap();
    let link_text = link.to_str().expect("a UTF-8 test path").to_owned();
    let (config, _) = open(JWT_1_5_5, link_text.as_bytes(), Boot::Marked);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(config.as_deref(), Some(file_bag(&link_text).as_str()));
}

/// The 1.5.5 resolver trimmed trailing CR/LF only: spaces and leading characters are kept (a leading newline then
/// fails core's leak guard, as 1.5.5 failed to read such a path).
#[test]
fn a_marked_key_file_path_loses_only_its_trailing_cr_lf() {
    for (resolved, path) in [
        (&b" key.json "[..], " key.json "),
        (b"key.json\r\n", "key.json"),
        (b"key.json\n\r\n", "key.json"),
        (b"\nkey.json", "\nkey.json"),
        (b"\r\n/abs/key.json\n", "\r\n/abs/key.json"),
    ] {
        let (config, _) = open(JWT_1_5_5, resolved, Boot::Marked);
        assert_eq!(
            config.as_deref(),
            Some(file_bag(path).as_str()),
            "{resolved:?}"
        );
    }
}

#[test]
fn a_marked_empty_credential_is_refused_naming_the_credential() {
    for resolved in [&b""[..], b"\r\n"] {
        let text = refused_marked_open(JWT_1_5_5, resolved);
        assert!(text.contains("credential: empty"), "{text}");
    }
}

/// A marked slot whose text is an inline key is never rewritten: the plugin answers no CONFIG, core settles the
/// bag as bound (#432), and the write-back holds neither the marker nor key bytes.
#[test]
fn a_marked_credential_that_resolves_to_an_inline_key_is_not_converted() {
    let mut inline = b" \r\n".to_vec();
    inline.extend_from_slice(SERVICE_ACCOUNT);
    let (config, logs) = open(JWT_1_5_5, &inline, Boot::Marked);
    if let Some(config) = &config {
        assert_eq!(
            config.as_bytes(),
            JWT_1_5_5,
            "the bag as bound, never a rewrite"
        );
        assert_clean(config);
    }
    assert!(logs.iter().all(|line| line != KEY_FILE_NOTE), "{logs:?}");
    migrate_marked(&inline, None);
}

/// The marker names only this plugin's jwt-bearer credential: on another style it is refused CONFIG naming
/// `$migrated`, never acted on.
#[test]
fn a_marker_on_a_style_with_no_1_5_5_key_file_is_refused() {
    let client = br#"{"style":"oauth-client-credentials","credential":{"env":"X"},"settings":{"token_url":"https://idp.example/token"}}"#;
    let text = refused_marked_open(client, b"/abs/key.json");
    assert!(text.contains("$migrated"), "{text}");
}

/// The refusal of a stamped (unmarked) open of `bag` whose credential resolves to `resolved`, as its debug text:
/// refused `R_CONFIG`, nothing settled, none of `marks` echoed, nothing logged as a conversion.
fn refused_stamped_open(bag: &[u8], resolved: &[u8], marks: &[&str]) -> String {
    let harness = Harness::admit(&PLUGIN, resolving(resolved)).expect("the image is admitted");
    let Err(error) = harness.open("jwt", bag) else {
        panic!("the binding opened: {}", String::from_utf8_lossy(bag));
    };
    assert_eq!(status_code(&error), Some(R_CONFIG), "{error:?}");
    assert!(harness.settled("jwt").is_none(), "nothing is answered back");
    let text = format!("{error:?}");
    for mark in marks {
        assert!(!text.contains(mark), "the credential is echoed: {text}");
    }
    assert!(
        harness
            .logs()
            .iter()
            .all(|line| line.message != KEY_FILE_NOTE),
        "an unmarked credential is never converted"
    );
    text
}

/// PM ruling (security): an unmarked credential is never classified. A `{file:}` reference resolves to the key
/// itself; contents that are not a service-account JSON are never rewritten, and `open` refuses them (as 1.5.5
/// refused them at boot), echoing none of them.
#[test]
fn an_unmarked_file_reference_to_a_non_json_key_is_never_rewritten_and_is_refused_at_open() {
    let file_ref = file_bag("/abs/key.pem");
    let text = refused_stamped_open(file_ref.as_bytes(), NOT_JSON_KEY, &["KEY-BYTES"]);
    assert!(text.contains("not a service-account key"), "{text}");
}

/// An unmarked binding is never classified, whatever its credential resolves to: a value that is not a
/// service-account JSON is refused at open, never converted.
#[test]
fn an_unmarked_credential_that_reads_like_a_path_is_not_converted_and_is_refused_at_open() {
    for resolved in [&b"/abs/key.json"[..], b"not json", b""] {
        let text = refused_stamped_open(JWT_1_5_5, resolved, &["/abs/key.json", "not json"]);
        assert!(
            text.contains("not a service-account key"),
            "{resolved:?}: {text}"
        );
        assert!(
            text.contains("api_key: {file: <path>}"),
            "{resolved:?}: {text}"
        );
    }
}

/// No other style is affected: an unmarked client credential that reads like a path is not converted.
#[test]
fn a_client_credentials_credential_is_never_converted() {
    let (config, _) = open(CLIENT, b"/abs/key.json:client-secret", Boot::Stamped);
    assert_eq!(config, None);
}

/// 1.5.5 refused a malformed provider credential at boot (`egress_auth::*::build`): `open` judges the credential
/// as a mint reads it, so boot refuses it, naming the shape and echoing none of it; a well-formed one opens.
#[test]
fn open_refuses_a_credential_no_mint_could_use_without_echo() {
    for (bag, resolved, want) in [
        (
            CLIENT,
            &b"no-colon-SECRET-MARK"[..],
            "client_id:client_secret",
        ),
        (CLIENT, b":SECRET-MARK", "client_id:client_secret"),
        (CLIENT, b"SECRET-MARK:", "client_id:client_secret"),
        (
            JWT_1_5_5,
            br#"{"client_email":"a@b","private_key":"SECRET-MARK"}"#,
            "private_key does not base64-decode",
        ),
        (
            JWT_1_5_5,
            br#"{"client_email":"","private_key":"AAEC"}"#,
            "names no client_email",
        ),
        (
            JWT_1_5_5,
            b"client-id:SECRET-MARK",
            "not a service-account key",
        ),
    ] {
        let text = refused_stamped_open(bag, resolved, &["SECRET-MARK"]);
        assert!(text.contains(want), "{want}: {text}");
    }
    assert_eq!(
        open(CLIENT, b"client:secret:with:colons", Boot::Stamped).0,
        None
    );
    assert_eq!(open(JWT_1_5_5, SERVICE_ACCOUNT, Boot::Stamped).0, None);
}
