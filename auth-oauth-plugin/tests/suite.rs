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
use busbar_plugin_test::suites::harness::{status_code, Harness};
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

/// A client-credentials binding in operator form: the credential is a secret reference core binds.
const CLIENT: &[u8] = br#"{"style":"oauth-client-credentials","credential":{"env":"OAUTH_CLIENT"},"settings":{"token_url":"https://idp.example/token","scope":"read"}}"#;

/// A per-caller connection: a public client, no credential.
const CONNECTION: &[u8] = br#"{"style":"oauth-connection","settings":{"issuer":"https://as.example","resource":"https://mcp.example","client_id":"cid","redirect_uri":"https://busbar.example/cb","authorization_endpoint":"https://as.example/authorize","token_endpoint":"https://as.example/token","scopes":["a"]}}"#;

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

/// A forwarded key the style does not read is dropped on `open` and the canonical bag is handed back.
#[test]
fn a_forwarded_key_the_style_does_not_read_is_dropped_and_handed_back() {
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
            needs.secret("/credential", b"{}");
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
        br#"{"style":"oauth-connection","credential":{"env":"X"},"settings":{}}"#,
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

// LEGACY-KEYFILE-MARKER r1 (W06 DES-1) with AUTH-OAUTH-SELFMIGRATE §2: core's config migration, the only code that
// sees the 1.5.5 form, marks a 1.5.5 jwt-bearer credential whose text was a key FILENAME with
// `"$migrated": {"filename": ["/credential"]}`. The plugin converts the slot to `{file: <path>}` only when the marker
// names it, and drops the marker from the settled bag. An unmarked credential (a `{file:}` reference whose bytes ARE
// the key, or any 1.6 binding) is never classified and never rewritten, so key bytes never reach config.yaml.

/// A 1.5.5 jwt-bearer binding as core's config migration writes it, the credential marked as a 1.5.5 filename.
const MARKED: &[u8] = br#"{"style":"jwt-bearer","credential":{"env":"SA_PATH"},"settings":{},"$migrated":{"filename":["/credential"]}}"#;

/// The same binding unmarked: the marker dropped, nothing converted.
const UNMARKED: &[u8] = br#"{"style":"jwt-bearer","credential":{"env":"SA_PATH"},"settings":{}}"#;

/// The one report line of a conversion. It never names the path.
const KEY_FILE_NOTE: &str = "credential: a 1.5.5 key-file path became a file reference";

/// A service account in the jwt-bearer shape (nothing here signs with it). KEY-BYTES marks its key material.
const SERVICE_ACCOUNT: &[u8] = br#"{"type":"service_account","client_email":"sa@p.iam","private_key":"-----BEGIN PRIVATE KEY-----\nKEY-BYTES\n-----END PRIVATE KEY-----\n"}"#;

/// Key-file contents that are not a service-account JSON (they do not start with `{`).
const NOT_JSON_KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nKEY-BYTES\n-----END PRIVATE KEY-----\n";

fn resolving(value: &[u8]) -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret("/credential", value);
    needs
}

/// The converted bag: the binding with its credential a file reference to `path`, verbatim, and no marker.
fn file_bag(path: &str) -> String {
    format!(r#"{{"style":"jwt-bearer","credential":{{"file":"{path}"}},"settings":{{}}}}"#)
}

/// What one migrating open of `bag` answered: the settled CONFIG core writes back (None = nothing) and every line
/// the plugin logged; panics when the open is refused.
fn migrating_open(bag: &[u8], resolved: &[u8]) -> (Option<String>, Vec<String>) {
    let harness = Harness::admit(&PLUGIN, resolving(resolved))
        .ok()
        .expect("the image is admitted");
    if let Err(error) = harness.open_converting("jwt", bag) {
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

/// The refusal of one migrating open of `bag`, as its debug text.
fn refused_open(bag: &[u8], resolved: &[u8]) -> String {
    let harness = Harness::admit(&PLUGIN, resolving(resolved))
        .ok()
        .expect("the image is admitted");
    let Err(error) = harness.open_converting("jwt", bag) else {
        panic!("the binding opened: {}", String::from_utf8_lossy(bag));
    };
    assert_eq!(status_code(&error), Some(R_CONFIG), "{error:?}");
    assert!(harness.settled("jwt").is_none());
    format!("{error:?}")
}

/// The settled CONFIG holds none of the credential's key bytes.
fn assert_no_key_bytes(config: &str) {
    assert!(
        !config.contains("KEY-BYTES") && !config.contains("PRIVATE KEY"),
        "key bytes reached the write-back: {config}"
    );
}

#[test]
fn a_marked_1_5_5_key_file_path_becomes_a_file_reference_and_the_marker_is_dropped() {
    let (config, logs) = migrating_open(MARKED, b"/abs/key.json");
    let config = config.expect("the converted bag is handed back through Open::settled");
    assert_eq!(config, file_bag("/abs/key.json"));
    assert!(!config.contains("$migrated"));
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
    let (config, _) = migrating_open(MARKED, link_text.as_bytes());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(config.as_deref(), Some(file_bag(&link_text).as_str()));
}

#[test]
fn a_marked_key_file_path_keeps_its_spaces_and_loses_only_its_outer_cr_lf() {
    for (resolved, path) in [
        (&b" key.json "[..], " key.json "),
        (b"key.json\r\n", "key.json"),
        (b"\r\n/abs/key.json\n", "/abs/key.json"),
        (b"\n key.json \r", " key.json "),
    ] {
        let (config, _) = migrating_open(MARKED, resolved);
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
        let text = refused_open(MARKED, resolved);
        assert!(text.contains("credential: empty"), "{text}");
    }
}

/// A marked slot whose text is (now) an inline key is never rewritten: the marker is dropped and the key stays
/// behind its reference, so the write-back holds no key bytes.
#[test]
fn a_marked_credential_that_resolves_to_an_inline_key_is_not_converted() {
    let mut inline = b" \r\n".to_vec();
    inline.extend_from_slice(SERVICE_ACCOUNT);
    let (config, logs) = migrating_open(MARKED, &inline);
    let config = config.expect("the marker is dropped, so the bag changed");
    assert_eq!(config.as_bytes(), UNMARKED);
    assert_no_key_bytes(&config);
    assert!(logs.iter().all(|line| line != KEY_FILE_NOTE), "{logs:?}");
}

/// PM ruling (security): an unmarked credential is never classified. A `{file:}` reference resolves to the key
/// itself; contents that do not start with `{` are left for the mint to refuse, never rewritten.
#[test]
fn an_unmarked_file_reference_to_a_non_json_key_is_never_rewritten() {
    let file_ref = file_bag("/abs/key.pem");
    let (config, _) = migrating_open(file_ref.as_bytes(), NOT_JSON_KEY);
    if let Some(config) = &config {
        assert_eq!(config, &file_ref, "an echo of the bag, never a rewrite");
        assert_no_key_bytes(config);
    }
    suites::migrate(
        &PLUGIN,
        file_ref.as_bytes(),
        resolving(NOT_JSON_KEY),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// An unmarked binding is never classified, whatever its credential resolves to (a 1.6 binding, or one core did
/// not mark).
#[test]
fn an_unmarked_credential_that_reads_like_a_path_is_not_converted() {
    for resolved in [&b"/abs/key.json"[..], b"not json", b""] {
        suites::migrate(
            &PLUGIN,
            UNMARKED,
            resolving(resolved),
            MigrateExpect::Settled {
                config: None,
                core_cfg: &[],
            },
        );
    }
}

/// The marker names positions of this plugin's 1.5.5 jwt-bearer credential only; anything else is refused CONFIG
/// naming `$migrated`, never acted on.
#[test]
fn a_marker_this_plugin_cannot_honour_is_refused() {
    for bag in [
        &br#"{"style":"jwt-bearer","credential":{"env":"SA_PATH"},"settings":{},"$migrated":{"filename":["/settings/scope"]}}"#[..],
        br#"{"style":"jwt-bearer","credential":{"env":"SA_PATH"},"settings":{},"$migrated":{"filename":[]}}"#,
        br#"{"style":"jwt-bearer","credential":{"env":"SA_PATH"},"settings":{},"$migrated":{"filename":["/credential"],"other":1}}"#,
        br#"{"style":"oauth-client-credentials","credential":{"env":"X"},"settings":{"token_url":"https://idp.example/token"},"$migrated":{"filename":["/credential"]}}"#,
    ] {
        let text = refused_open(bag, b"/abs/key.json");
        assert!(text.contains("$migrated"), "{text}");
    }
}

/// No other style is affected: an unmarked client credential that reads like a path is not converted.
#[test]
fn a_client_credentials_credential_is_never_converted() {
    suites::migrate(
        &PLUGIN,
        CLIENT,
        resolving(b"/abs/key.json"),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}
