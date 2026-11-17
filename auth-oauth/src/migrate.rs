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
//!
//! **The 1.5.5 jwt-bearer key file** (AUTH-OAUTH-SELFMIGRATE, LIFECYCLE-A-PLAN §WP2). Core's config migration moves
//! a 1.5.5 provider's `api_key` reference into the binding's `credential` unchanged. 1.5.5 read the resolved text
//! of a `jwt-bearer` credential as an inline service-account JSON when it `trim_start()`s to `{`, and otherwise as
//! the name of a key file, used exactly as written. [`key_file`] runs in `open` (it needs the SECRET Need, so
//! `check` does not run it) and reproduces that rule: a key-file name becomes the explicit file reference
//! `{"file": <name>}`, the canonical bag goes back through `Open::settled`, and core writes it back and restarts;
//! the restarted boot reads the key through the file secret. Only the name is classified: the plugin reads no file.

use busbar_plugin_abi::fail::Fail;
use serde::Serialize;

use crate::config::{config_refusal, drop_unread, Bag, Binding, Settings, Style};
use crate::io::Io;

/// The report line of a converted 1.5.5 key-file credential. It never names the path.
pub(crate) const KEY_FILE_NOTE: &str = "credential: a 1.5.5 key-file path became a file reference";

/// What an instance whose credential was converted answers every mint until a restart loads the file reference.
pub(crate) const RESTART_TEXT: &str =
    "credential: converted to a file reference; restart to load it";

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

/// A jwt-bearer credential's resolved text, as 1.5.5 classified it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyText<'a> {
    /// It `trim_start()`s to `{`: an inline service-account JSON, the current form.
    Inline,
    /// Anything else: the name of a 1.5.5 key file, exactly as written (outer CR/LF stripped, spaces kept).
    KeyFile(&'a str),
}

/// `bytes` without its leading and its trailing run of CR and LF: the 1.5.5 source resolver's trim. Spaces and
/// everything inside are kept.
fn resolver_trim(bytes: &[u8]) -> &[u8] {
    let newline = |b: &u8| *b == b'\r' || *b == b'\n';
    let start = bytes
        .iter()
        .position(|b| !newline(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !newline(b))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

/// The 1.5.5 classification of a jwt-bearer credential's resolved text.
///
/// # Errors
/// `R_CONFIG`, naming `credential` and never echoing the value: the text is empty once its outer CR/LF are
/// stripped, or it is not UTF-8 and not an inline JSON (a key-file name is text).
pub(crate) fn classify(resolved: &[u8]) -> Result<KeyText<'_>, Fail> {
    let text = resolver_trim(resolved);
    if text.is_empty() {
        return Err(config_refusal("credential: empty"));
    }
    match core::str::from_utf8(text) {
        Ok(text) if text.trim_start().starts_with('{') => Ok(KeyText::Inline),
        Ok(text) => Ok(KeyText::KeyFile(text)),
        // An inline JSON that is not UTF-8 is the mint's refusal, as before.
        Err(_) if text.trim_ascii_start().starts_with(b"{") => Ok(KeyText::Inline),
        Err(_) => Err(config_refusal(
            "credential: not UTF-8 text, so neither a service-account key nor a key-file path",
        )),
    }
}

/// The canonical bag with its credential an explicit file reference.
#[derive(Serialize)]
struct FileBag<'a> {
    style: &'a str,
    credential: FileRef<'a>,
    settings: &'a Option<Settings>,
}

/// The file secret's reference, as the operator writes it.
#[derive(Serialize)]
struct FileRef<'a> {
    file: &'a str,
}

impl Settled {
    /// The canonical bag's credential replaced with `{"file": path}` (the same bytes), marked changed, with one
    /// report line that never names the path.
    fn convert_key_file(&mut self, path: &str) -> Result<(), Fail> {
        let bag: Bag = sonic_rs::from_slice(&self.canonical)
            .map_err(|_| config_refusal("config: expected {style, credential, settings}"))?;
        let converted = FileBag {
            style: bag.style.as_deref().unwrap_or_default(),
            credential: FileRef { file: path },
            settings: &bag.settings,
        };
        self.canonical = sonic_rs::to_vec(&converted)
            .map_err(|_| config_refusal("config: the converted bag could not be written"))?;
        self.changed = true;
        self.notes.push(KEY_FILE_NOTE.to_owned());
        Ok(())
    }
}

/// `open`'s 1.5.5 key-file step for `binding`, whose bag `settled` holds. A `jwt-bearer` credential is resolved
/// once (the SECRET Need) and classified: a key-file name converts the canonical bag, and the answer is `true`
/// (the instance must not mint until a restart loads the file reference). Every other style, and an inline key,
/// is left as it is (`false`); nothing resolved is kept.
///
/// # Errors
/// The SECRET Need's own failure; [`classify`]'s refusals.
pub(crate) async fn key_file<I: Io>(
    io: &I,
    binding: &Binding,
    settled: &mut Settled,
) -> Result<bool, Fail> {
    let Binding::Jwt(jwt) = binding else {
        return Ok(false);
    };
    let resolved = io.secret(jwt.credential).await.map_err(Fail::from)?;
    match classify(&resolved)? {
        KeyText::Inline => Ok(false),
        KeyText::KeyFile(path) => {
            settled.convert_key_file(path)?;
            Ok(true)
        }
    }
}
