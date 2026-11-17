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

// AUTH-OAUTH-SELFMIGRATE (LIFECYCLE-A-PLAN §WP2): a 1.5.5 jwt-bearer credential that resolves to a key-file path is
// converted by the plugin's own `open` into a `{file: <path>}` reference handed back through `Open::settled`; core
// writes it back and restarts, and the restarted boot reads the key through the file secret.

/// A 1.5.5 jwt-bearer binding as core's config migration writes it: the credential is the provider's former
/// `api_key` reference.
const JWT_1_5_5: &[u8] = br#"{"style":"jwt-bearer","credential":{"env":"SA_PATH"},"settings":{}}"#;

/// The one report line of a conversion. It never names the path.
const KEY_FILE_NOTE: &str = "credential: a 1.5.5 key-file path became a file reference";

/// A service account in the jwt-bearer shape (nothing here signs with it).
const SERVICE_ACCOUNT: &[u8] = br#"{"type":"service_account","client_email":"sa@p.iam","private_key":"-----BEGIN PRIVATE KEY-----\nAAEC\nAw==\n-----END PRIVATE KEY-----\n"}"#;

fn resolving(value: &[u8]) -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret("/credential", value);
    needs
}

/// The converted bag: the 1.5.5 binding with its credential a file reference to `path`, verbatim.
fn file_bag(path: &str) -> String {
    format!(r#"{{"style":"jwt-bearer","credential":{{"file":"{path}"}},"settings":{{}}}}"#)
}

/// Open the 1.5.5 binding as the first boot does (unstamped, converting) with its credential resolving to
/// `resolved`: the settled CONFIG core writes back, and every line the plugin logged.
fn first_boot(resolved: &[u8]) -> (String, Vec<String>) {
    let harness = Harness::admit(&PLUGIN, resolving(resolved))
        .ok()
        .expect("the image is admitted");
    if let Err(error) = harness.open_converting("jwt", JWT_1_5_5) {
        panic!("the 1.5.5 binding opens: {error:?}");
    }
    let settled = harness
        .settled("jwt")
        .expect("the converted bag is handed back through Open::settled");
    let config = std::str::from_utf8(&settled.config_json)
        .expect("the settled CONFIG is text")
        .to_owned();
    let logs = harness
        .logs()
        .into_iter()
        .map(|line| line.message)
        .collect();
    (config, logs)
}

#[test]
fn a_1_5_5_absolute_key_file_path_becomes_a_file_reference_with_one_report_line() {
    let (config, logs) = first_boot(b"/abs/key.json");
    assert_eq!(config, file_bag("/abs/key.json"));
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
fn a_1_5_5_symlinked_key_file_keeps_the_symlink_path_not_its_target() {
    let dir = std::env::temp_dir().join(format!("auth-oauth-selfmigrate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("sa.json");
    std::fs::write(&key, SERVICE_ACCOUNT).unwrap();
    let link = dir.join("sa-link.json");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&key, &link).unwrap();
    let link_text = link.to_str().expect("a UTF-8 test path").to_owned();
    let (config, _) = first_boot(link_text.as_bytes());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(config, file_bag(&link_text));
}

#[test]
fn a_1_5_5_key_file_path_keeps_its_spaces() {
    let (config, _) = first_boot(b" key.json ");
    assert_eq!(config, file_bag(" key.json "));
}

#[test]
fn the_1_5_5_resolver_strips_only_the_outer_cr_lf_of_a_key_file_path() {
    for (resolved, path) in [
        (&b"key.json\r\n"[..], "key.json"),
        (b"\r\n/abs/key.json\n", "/abs/key.json"),
        (b"\n key.json \r", " key.json "),
    ] {
        let (config, _) = first_boot(resolved);
        assert_eq!(config, file_bag(path), "{resolved:?}");
    }
}

#[test]
fn an_empty_1_5_5_jwt_bearer_credential_is_refused_naming_the_credential() {
    for resolved in [&b""[..], b"\r\n"] {
        let harness = Harness::admit(&PLUGIN, resolving(resolved))
            .ok()
            .expect("the image is admitted");
        let Err(error) = harness.open_converting("jwt", JWT_1_5_5) else {
            panic!("an empty credential opened: {resolved:?}");
        };
        assert_eq!(status_code(&error), Some(R_CONFIG), "{error:?}");
        assert!(
            format!("{error:?}").contains("credential: empty"),
            "{error:?}"
        );
        assert!(harness.settled("jwt").is_none());
    }
}

/// The current form, an inline service-account JSON, is not converted: the bag is canonical.
#[test]
fn an_inline_service_account_key_is_not_converted() {
    let mut inline = b" \r\n".to_vec();
    inline.extend_from_slice(SERVICE_ACCOUNT);
    suites::migrate(
        &PLUGIN,
        JWT_1_5_5,
        resolving(&inline),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// After the restart the binding names the file; core resolves it to the key and the plugin converts nothing.
#[test]
fn the_restarted_file_reference_resolving_to_the_key_is_canonical() {
    let restarted = file_bag("/abs/key.json");
    suites::migrate(
        &PLUGIN,
        restarted.as_bytes(),
        resolving(SERVICE_ACCOUNT),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// No other style is affected: a client credential that reads like a path is not converted.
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
