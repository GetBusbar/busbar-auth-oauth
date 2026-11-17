// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings shapes this plugin accepted before the current one. The plugin migrates its own settings (ARC-5):
//! core never knows these shapes. There is no `migrate` method or entry (round 31): [`settle`] is called from
//! `open` and `check` on every load path and `open` hands the canonical bag back through `Open::settled`. The plugin
//! holds no data of its own, so there is no data marker to refuse as newer.
//!
//! The shapes handled:
//! - an absent or `null` `settings` becomes `{}`;
//! - a forwarded key (`token_url`, `token_uri`, `scope`, `subject`: core copies them from the 1.5.5 provider entry
//!   into every binding's settings) that the binding's style does not read is dropped, with one report line per key
//!   (the Azure `oauth-client-credentials` template carries `token_url` and `scope`; a `jwt-bearer` binding takes
//!   `scope` and `subject`; every other style ignores them as it always did);
//! - a key that is `null` is the same as absent.
//!
//! A flat bag with no `style` (the 1.x instance settings, whose style arrived with each `open_outbound`) names no
//! binding: it is refused `R_CONFIG`, naming `style`.

use busbar_plugin_abi::fail::Fail;

use crate::config::{config_refusal, drop_unread, Bag, Binding, Style};

/// A bag brought to the current shape.
pub(crate) struct Settled {
    /// One report line per conversion step taken (never a value).
    pub notes: Vec<String>,
    /// Whether the bag was converted: the canonical bag then goes back through `Open::settled`.
    pub changed: bool,
    /// The canonical bag, JSON.
    pub canonical: Vec<u8>,
}

impl Settled {
    /// The canonical bag.
    pub(crate) fn bag(&self) -> &[u8] {
        &self.canonical
    }
}

/// `config` in any shape this plugin has taken, as the current one.
///
/// # Errors
/// `R_CONFIG`, naming the field and never echoing a value, for a bag in no known shape or one that fails the
/// style's own checks.
pub(crate) fn settle(config: &[u8]) -> Result<Settled, Fail> {
    let mut bag: Bag = sonic_rs::from_slice(config)
        .map_err(|_| config_refusal("config: expected {style, credential, settings}"))?;
    let mut notes = Vec::new();
    let mut changed = false;
    if bag.settings.is_none() {
        bag.settings = Some(Default::default());
        changed = true;
    }
    let style = bag.style.as_deref().and_then(Style::from_word);
    if let (Some(style), Some(settings)) = (style, bag.settings.as_mut()) {
        for key in drop_unread(style, settings) {
            notes.push(format!(
                "settings.{key}: not used by the {} style; dropped",
                style.word()
            ));
            changed = true;
        }
    }
    // The checks the style makes of its settings run on the converted bag, so a refusal names what is left.
    Binding::from_bag(&bag)?;
    let canonical = sonic_rs::to_vec(&bag)
        .map_err(|_| config_refusal("config: the converted bag could not be written"))?;
    Ok(Settled {
        notes,
        changed,
        canonical,
    })
}
