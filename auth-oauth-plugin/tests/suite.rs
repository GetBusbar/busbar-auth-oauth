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
