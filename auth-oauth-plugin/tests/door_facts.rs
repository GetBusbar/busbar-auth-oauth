// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the OAuth door states about itself, read through the safe test host: its Statement's
//! rendering (`busbar_plugin_test::rendering_of`) and the host's own bind refusals
//! (`Host::open`), over the linked door and the dropped-in cdylib. Moved from `conformance.rs`
//! (SDK-SAFE-TEST-HOST section 6): the assertions, expected values and cases are unchanged; only the
//! access expressions changed (a read of the rendering for a read of the raw Statement).

use busbar_contract::abi::mechanism::rendering;
use busbar_plugin_test::{rendering_of, Auth, ConnTable, Host, Image, LoadError, Refused};

/// The lib name of the dropped-in cdylib (`busbar-auth-oauth-plugin`'s `[lib]`).
const LIB: &str = "busbar_auth_oauth_plugin";

fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

/// The door's Statement, read back from its rendering.
fn declared() -> rendering::Read {
    let stated = rendering_of(busbar_auth_oauth::door).expect("the door renders its Statement");
    rendering::read(&stated).expect("the rendering reads back")
}

/// THE DIAGNOSTIC TABLE: each `diag` index names its 1.5.5 catalog code (the indices are
/// `instance::diag`, pinned to 0, 1, 2 by the crate's own unit test).
#[test]
fn the_diag_indices_name_their_catalog_codes() {
    let facts = declared();
    let ids: Vec<&str> = facts.diag_ids.iter().map(String::as_str).collect();
    assert_eq!(
        ids,
        ["BUSBAR-4014", "BUSBAR-4015", "BUSBAR-4016"],
        "OAUTH_TOKEN_INVALID_BYTES, OAUTH_EMPTY_TOKEN, OAUTH_MINT_FAILED"
    );
}

#[test]
fn actual_oauth_serving_requires_connection_table_both_doors() {
    let want = Refused::Load(LoadError::NoConnectionTable {
        plugin: "busbar-auth-oauth".into(),
        needs: declared().needs.len(),
    });
    let serving = || host().conns(ConnTable::NoNeeds);
    assert_eq!(
        serving()
            .open(
                Image::<Auth>::linked(busbar_auth_oauth::door),
                "conformance",
                b"{}"
            )
            .err(),
        Some(want.clone())
    );
    assert_eq!(
        serving()
            .open(
                Image::<Auth>::cdylib(LIB, busbar_auth_oauth::door),
                "conformance",
                b"{}"
            )
            .err(),
        Some(want)
    );
    // An explicit probe continues to bind without a serving table.
    let probe = host();
    if let Err(Refused::Load(refused)) = probe.open(
        Image::<Auth>::linked(busbar_auth_oauth::door),
        "conformance",
        b"{}",
    ) {
        panic!("a probe bind refused the door at load: {refused:?}");
    }
}

#[test]
fn every_actual_outbound_style_has_a_grant_case() {
    let cases: serde_json::Value = serde_json::from_str(include_str!("conformance.json")).unwrap();
    let mut cases: Vec<_> = cases["auth"]["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["style"].as_str().unwrap().to_owned())
        .collect();
    let tail = rendering::read_auth_tail(&declared().kind_tail).expect("the auth tail reads back");
    let mut declared: Vec<_> = tail.styles.into_iter().map(|style| style.name).collect();
    declared.sort();
    cases.sort();
    assert_eq!(declared, cases);
}
