// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings shapes this plugin accepted before the current one. The plugin migrates its own settings (ARC-5):
//! core never knows these shapes. There is no `migrate` method or entry (round 31): [`settle`] is called from
//! `open` and `check` on every load path and `open` hands the canonical bag back through `Plugin::settled`. The plugin
//! holds no data of its own, so there is no data marker to refuse as newer.
//!
//! The shapes handled:
//! - an absent or `null` outbound `settings` becomes `{}`;
//! - a 1.5.5 shared key (`token_url`, `token_uri`, `scope`, `subject`: a 1.5.5 binding carried them whatever its
//!   style) that the binding's style does not read is dropped, with one report line per key
//!   (`oauth-client-credentials` reads `token_url` and `scope`, `jwt-bearer` reads `token_uri`, `scope` and
//!   `subject`, and `token-exchange` reads `token_url`);
//! - a key that is `null` is the same as absent.
//!
//! A flat bag with no `style` (the 1.x instance settings, whose style arrived with each `open_outbound`) names no
//! binding: it is refused `R_CONFIG`, naming `style`.
//!
//! **The 1.5.5 jwt-bearer key file** (AUTH-OAUTH-SELFMIGRATE §2, LEGACY-KEYFILE-MARKER r2). 1.5.5 read the resolved
//! text of a `jwt-bearer` credential, trailing CR/LF trimmed, as an inline service-account JSON when it
//! `trim_start()`s to `{`, and otherwise as the name of a key file. The plugin cannot see a reference's form (core
//! hands it `{"$secret": n}`), so it never guesses: core's config migration writes `"$migrated": {"legacy":
//! ["/credential"]}` into the bag on the one migrating open, and only a slot that marker names is classified.
//! [`prepare_credential`] runs in `open` (it needs the SECRET Need) and turns a marked key-file name into the
//! explicit file reference `{"file": <name>}`. The canonical bag carries no marker and goes back through
//! `Plugin::settled`. Core writes it back and restarts, and the restarted boot reads the key through the file secret.
//! Open validates an unmarked service-account credential in its original form. The plugin reads no file.

use busbar_plugin_sdk::fail::Fail;
use serde::Serialize;
use sonic_rs::{JsonContainerTrait, JsonValueTrait};

use crate::config::{config_refusal, drop_unread, Bag, Binding, Instance, Settings, Style, SHAPES};
use crate::io::Io;
use crate::{jwt, mint};

/// The report line of a converted 1.5.5 key-file credential. It never names the path.
pub(crate) const KEY_FILE_NOTE: &str = "credential: a 1.5.5 key-file path became a file reference";

/// What an instance whose credential was converted answers every mint until a restart loads the file reference.
pub(crate) const RESTART_TEXT: &str =
    "credential: converted to a file reference; restart to load it";

/// This plugin's one secret slot (D_SECRET_PATH): the only position core's marker may name.
const CREDENTIAL_SLOT: &str = "/credential";

/// A bag brought to the current shape.
pub(crate) struct Settled {
    /// One report line per conversion step taken (never a value).
    pub notes: Vec<String>,
    /// Whether the bag was converted: the canonical bag then goes back through `Plugin::settled`.
    pub changed: bool,
    /// The canonical bag, JSON. It never carries core's `$migrated` marker.
    pub canonical: Vec<u8>,
    /// Whether core's marker named the credential slot as still carrying its 1.5.5 value.
    pub legacy_credential: bool,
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
/// `R_CONFIG`, naming the shape or field without echoing a value, for a bag in no known shape, one that fails the
/// style's own checks, or a `$migrated` marker this plugin cannot honour.
pub(crate) fn settle(config: &[u8]) -> Result<Settled, Fail> {
    let mut bag: Bag = sonic_rs::from_slice(config).map_err(|_| config_refusal(SHAPES))?;
    let mut notes = Vec::new();
    let mut changed = false;
    // Core's marker is a fact about this open, never part of the canonical bag: it is dropped here. Dropping it is
    // not a change: core strips it from whatever it settles (an unchanged converting open settles as bound, #432).
    let marker = bag.migrated.take();
    // An access-token verifier names no settings; an outbound binding's absent settings are `{}`.
    if bag.settings.is_none() && bag.verify.is_none() {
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
    // The checks the style (or the verifier) makes of its settings run on the converted bag, so a refusal names what
    // is left.
    Instance::from_bag(&bag)?;
    let legacy_credential = match &marker {
        Some(marker) => legacy_slots(marker, style)?,
        None => false,
    };
    let canonical = sonic_rs::to_vec(&bag)
        .map_err(|_| config_refusal("config: the converted bag could not be written"))?;
    Ok(Settled {
        notes,
        changed,
        canonical,
        legacy_credential,
    })
}

/// Whether core's marker names the credential slot, refusing a marker this plugin cannot honour: anything but a
/// `legacy` list, an empty list, a position other than the credential slot, or a style with no 1.5.5 key file.
fn legacy_slots(marker: &sonic_rs::Value, style: Option<Style>) -> Result<bool, Fail> {
    let only_legacy = marker
        .as_object()
        .is_some_and(|members| members.len() == 1 && marker.get("legacy").is_some());
    if !only_legacy {
        return Err(config_refusal(
            "$migrated: only the core-written {\"legacy\": [...]} marker is defined",
        ));
    }
    let Some(pointers) = marker.get("legacy").and_then(|l| l.as_array()) else {
        return Err(config_refusal(
            "$migrated.legacy: must be a list of pointers",
        ));
    };
    if pointers.is_empty() {
        return Err(config_refusal("$migrated.legacy: names no position"));
    }
    if !pointers
        .iter()
        .all(|pointer| pointer.as_str() == Some(CREDENTIAL_SLOT))
    {
        return Err(config_refusal(
            "$migrated.legacy: names a position that is not this plugin's credential",
        ));
    }
    // The schema's `uniqueItems`: the one slot named twice is refused here too.
    if pointers.len() > 1 {
        return Err(config_refusal(
            "$migrated.legacy: names the credential position more than once",
        ));
    }
    match style {
        Some(Style::JwtBearer) => Ok(true),
        Some(other) => Err(config_refusal(format!(
            "$migrated: the {} style has no 1.5.5 key-file credential",
            other.word()
        ))),
        None => Err(config_refusal("$migrated: the bag names no style")),
    }
}

/// A marked jwt-bearer credential's resolved text, as 1.5.5 classified it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyText<'a> {
    /// It `trim_start()`s to `{`: an inline service-account JSON, the current form.
    Inline,
    /// Anything else: the name of a 1.5.5 key file, exactly as written (trailing CR/LF stripped, everything else
    /// kept).
    KeyFile(&'a str),
}

/// `bytes` without its trailing run of CR and LF: the 1.5.5 resolver's trim (`config/secret.rs:125`). Leading
/// characters, spaces and everything inside are kept.
fn resolver_trim(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|b| *b != b'\r' && *b != b'\n')
        .map_or(0, |i| i + 1);
    &bytes[..end]
}

/// Upper bound on a migrated key-file path length so resolved key material is never written as a file ref.
const MAX_KEY_FILE_PATH_BYTES: usize = 4_096;

/// Beyond this length, text made only of base64 characters is taken for an encoded key, not a path.
const MAX_BASE64_LIKE_PATH_BYTES: usize = 256;

fn looks_like_key_file_path(text: &str) -> bool {
    // A bare base64 PKCS#8 body or base64 service-account JSON has no `.` and only base64 characters.
    let base64_like = text.len() > MAX_BASE64_LIKE_PATH_BYTES
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                || b.is_ascii_whitespace()
        });
    text.len() <= MAX_KEY_FILE_PATH_BYTES
        && !base64_like
        && !text.starts_with('\u{feff}')
        && !text.contains('\0')
        && !text.contains("-----BEGIN")
}

/// The 1.5.5 classification of a marked jwt-bearer credential's resolved text.
///
/// # Errors
/// `R_CONFIG`, naming `credential` and never echoing the value: the text is empty once its trailing CR/LF are
/// stripped, or it is not UTF-8 and not an inline JSON (a key-file name is text), or it looks like raw key
/// material rather than a path.
pub(crate) fn classify(resolved: &[u8]) -> Result<KeyText<'_>, Fail> {
    let text = resolver_trim(resolved);
    if text.is_empty() {
        return Err(config_refusal("credential: empty"));
    }
    match core::str::from_utf8(text) {
        Ok(text) if text.trim_start().starts_with('{') => Ok(KeyText::Inline),
        Ok(text) if looks_like_key_file_path(text) => Ok(KeyText::KeyFile(text)),
        Ok(_) => Err(config_refusal(
            "credential: not a valid service-account JSON or key-file path",
        )),
        // Preserve the inline classification so open reports a malformed service account.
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

/// Judge the credential of `binding` during open. For a marked `jwt-bearer` credential, use one secret read to
/// classify the original bytes and validate an inline key. A marked key-file name converts the canonical bag and
/// returns `true` so the instance waits for a restart to load the file reference. All other bindings follow the
/// ordinary open validation. Nothing resolved is kept.
///
/// # Errors
/// The SECRET Need's own failure or a credential classification, conversion, or validation failure.
pub(crate) async fn prepare_credential<I: Io>(
    io: &I,
    binding: &Binding,
    settled: &mut Settled,
) -> Result<bool, Fail> {
    match binding {
        Binding::Jwt(cfg) if settled.legacy_credential => {
            let resolved = io.secret(cfg.credential).await.map_err(Fail::from)?;
            match classify(&resolved)? {
                KeyText::Inline => {
                    jwt::vet(cfg, &resolved)?;
                    Ok(false)
                }
                KeyText::KeyFile(path) => {
                    settled.convert_key_file(path)?;
                    Ok(true)
                }
            }
        }
        _ => {
            mint::vet(io, binding).await?;
            Ok(false)
        }
    }
}
