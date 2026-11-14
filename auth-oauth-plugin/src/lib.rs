// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `oauth` auth as a droppable busbar plugin: the `cdylib` a signed tarball carries
//! (`kind: auth`, key `oauth`). The logic crate exposes only its registration entry, and its door
//! (`busbar_auth_oauth::door`) is exported as this image's ONE symbol, `busbar_plugin_door`
//! (`export_door!`), so the library carries exactly the door a busbar build links.
//!
//! This crate is `deny`, not `forbid`: the export macro's `#[unsafe(no_mangle)]` is the one
//! reviewed exemption (a `forbid` cannot be lifted for it). No other `unsafe` exists here.

#![deny(unsafe_code)]

pub use busbar_auth_oauth::{door, MACRO_DOOR};

/// The exported door: the macro's `#[no_mangle]` symbol is the one exemption.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[expect(
    unsafe_code,
    reason = "the export macro emits the one no_mangle symbol"
)]
mod exported {
    busbar_contract::export_door!(busbar_auth_oauth::door);
}
