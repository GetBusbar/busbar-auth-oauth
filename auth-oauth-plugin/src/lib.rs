// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Dropped-in cdylib wrapper exporting `busbar_plugin` only under the `dropped-in` feature so linked builds carry no duplicate symbol.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_auth_oauth::PLUGIN);
