// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Settings normalization and marked 1.5.5 `jwt-bearer` key-file migration.
//! Only credentials explicitly named by core's `$migrated` marker are classified; unmarked values are never rewritten.

use busbar_plugin_sdk::fail::Fail;
use serde::Serialize;
use sonic_rs::{JsonContainerTrait, JsonValueTrait};

use crate::config::{config_refusal, drop_unread, Bag, Binding, Instance, Settings, Style, SHAPES};
use crate::io::Io;
use crate::{jwt, mint};

pub(crate) const KEY_FILE_NOTE: &str = "credential: a 1.5.5 key-file path became a file reference";

pub(crate) const RESTART_TEXT: &str =
    "credential: converted to a file reference; restart to load it";

const CREDENTIAL_SLOT: &str = "/credential";

pub(crate) struct Settled {
    pub notes: Vec<String>,
    pub changed: bool,
    pub canonical: Vec<u8>,
    pub legacy_credential: bool,
}

impl Settled {
    pub(crate) fn bag(&self) -> &[u8] {
        &self.canonical
    }
}

pub(crate) fn settle(config: &[u8]) -> Result<Settled, Fail> {
    let mut bag: Bag = sonic_rs::from_slice(config).map_err(|_| config_refusal(SHAPES))?;
    let mut notes = Vec::new();
    let mut changed = false;
    // Strip `$migrated` without marking `changed`; core strips it regardless when settling unchanged bags.
    let marker = bag.migrated.take();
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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyText<'a> {
    Inline,
    KeyFile(&'a str),
}

// Match 1.5.5 secret resolver trimming: strip trailing CR/LF only, keeping leading/internal whitespace.
fn resolver_trim(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|b| *b != b'\r' && *b != b'\n')
        .map_or(0, |i| i + 1);
    &bytes[..end]
}

// Reject raw key material so secret bytes are never written back as a file reference.
const MAX_KEY_FILE_PATH_BYTES: usize = 4_096;
const MAX_BASE64_LIKE_PATH_BYTES: usize = 256;

fn looks_like_key_file_path(text: &str) -> bool {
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
        // Preserve inline classification so open reports a malformed service account.
        Err(_) if text.trim_ascii_start().starts_with(b"{") => Ok(KeyText::Inline),
        Err(_) => Err(config_refusal(
            "credential: not UTF-8 text, so neither a service-account key nor a key-file path",
        )),
    }
}

#[derive(Serialize)]
struct FileBag<'a> {
    style: &'a str,
    credential: FileRef<'a>,
    settings: &'a Option<Settings>,
}

#[derive(Serialize)]
struct FileRef<'a> {
    file: &'a str,
}

impl Settled {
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

// Returns true when a marked 1.5.5 key-file path was rewritten to `{file: ...}` and awaits restart.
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
