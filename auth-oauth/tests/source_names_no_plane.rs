// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BA-C1 and OP-C1: an auth plugin knows only how to talk to core. Its sources name no plane, no upstream product a
//! plane serves and no type of a plane, and say nothing of what a plane does (core authenticates, then calls the
//! plane; the two have no concept of each other). Its dependency-source allowlist names no other plugin's
//! repository: it depends on none.
//!
//! The scan reads the files as text, word by word (a word is a run of ASCII letters and digits, compared without
//! case), so `McpOAuthCfg` is the word `mcpoauthcfg` and `explanation` is not `plane`.

use std::path::{Path, PathBuf};

/// The words no source of this repository may hold: the plane terms, the planes' upstream products and catalog
/// templates, and the one plane type an earlier revision named.
const BANNED: &[&str] = &[
    "plane",
    "planes",
    "mcp",
    "llm",
    "llms",
    "a2a",
    "model",
    "models",
    "anthropic",
    "openai",
    "gemini",
    "bedrock",
    "vertex",
    "azure",
    "mcpoauthcfg",
];

/// The word-list scans: this file lists the banned words, and the LR-185 abi-names scan lists the SDK wire
/// paths (one of them the kind tag `plane::tag`), so these are the sources not scanned.
const WORD_LISTS: &[&str] = &["tests/source_names_no_plane.rs", "tests/no_abi_names.rs"];

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every file under `dir` (recursively), sorted. A crate with no `tests` directory has none to scan.
fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.exists() {
        return;
    }
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| {
            entry
                .unwrap_or_else(|e| panic!("cannot read an entry in {}: {e}", dir.display()))
                .path()
        })
        .collect();
    paths.sort();
    for path in paths {
        let metadata = std::fs::metadata(&path)
            .unwrap_or_else(|e| panic!("cannot read metadata for {}: {e}", path.display()));
        if metadata.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// The sources the scan reads: both crates' `src` and `tests`, and the settings schema.
fn sources() -> Vec<PathBuf> {
    let logic = crate_dir();
    let image = logic.join("..").join("auth-oauth-plugin");
    let mut files = Vec::new();
    for dir in [
        logic.join("src"),
        logic.join("tests"),
        image.join("src"),
        image.join("tests"),
    ] {
        files_under(&dir, &mut files);
    }
    files.push(logic.join("schema.json"));
    let lists: Vec<PathBuf> = WORD_LISTS.iter().map(|l| logic.join(l)).collect();
    files.retain(|f| !lists.contains(f));
    files
}

/// The banned words of `text`, each with its 1-based line.
fn banned_words(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        for word in line.split(|c: char| !c.is_ascii_alphanumeric()) {
            let lower = word.to_ascii_lowercase();
            if BANNED.contains(&lower.as_str()) {
                found.push((n + 1, lower));
            }
        }
    }
    found
}

#[test]
fn the_scan_finds_a_plane_word_and_passes_a_neutral_one() {
    assert_eq!(
        banned_words("/// `caller-connection` settings: today's `McpOAuthCfg`, field for field."),
        vec![(1, "mcpoauthcfg".to_owned())]
    );
    assert_eq!(
        banned_words("core renders its connect-again\nanswer to the plane"),
        vec![(2, "plane".to_owned())]
    );
    assert!(banned_words("an explanation of the explained planet").is_empty());
}

#[test]
fn no_source_names_a_plane_or_what_a_plane_does() {
    let files = sources();
    assert!(
        files.contains(&crate_dir().join("src/config.rs")),
        "the scan reads the plugin's sources"
    );
    let mut hits = Vec::new();
    for file in &files {
        let text =
            std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        for (line, word) in banned_words(&text) {
            hits.push(format!("{}:{line}: {word}", file.display()));
        }
    }
    assert!(
        hits.is_empty(),
        "plane words in the plugin's sources:\n{}",
        hits.join("\n")
    );
}

#[test]
fn the_dependency_sources_name_no_other_plugin_repository() {
    let deny =
        std::fs::read_to_string(crate_dir().join("..").join("deny.toml")).expect("deny.toml");
    let allow = deny
        .split_once("allow-git = [")
        .and_then(|(_, rest)| rest.split_once("\n]"))
        .map(|(list, _)| list)
        .expect("deny.toml has an allow-git list");
    let repos: Vec<&str> = allow
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('"'))
        .map(|l| l.trim_end_matches(',').trim_matches('"'))
        .collect();
    assert!(
        repos.contains(&"https://github.com/GetBusbar/busbar.git"),
        "core is allowed"
    );
    let plugins: Vec<&&str> = repos
        .iter()
        .filter(|r| r.starts_with("https://github.com/GetBusbar/busbar-"))
        .collect();
    assert!(
        plugins.is_empty(),
        "allow-git names other plugin repositories: {plugins:?}"
    );
}

#[test]
fn the_locked_sdk_matches_the_declared_runtime() {
    let runtime = include_str!("../../.busbar-ref")
        .split_whitespace()
        .next()
        .expect("the runtime selector includes a tag or revision");
    let abi = include_str!("../../Cargo.lock")
        .split("[[package]]")
        .find(|entry| {
            entry
                .lines()
                .any(|line| line == r#"name = "busbar-plugin-sdk""#)
        })
        .expect("the lockfile includes the plugin ABI");
    let source = abi
        .lines()
        .find_map(|line| line.strip_prefix(r#"source = ""#))
        .and_then(|value| value.strip_suffix('"'))
        .expect("the locked plugin ABI records its source");
    let locked = source
        .rsplit_once('#')
        .expect("the locked ABI names its commit")
        .1;
    // The runtime selector is the engine tag NAME (`engine-green`, docs/PLUGIN-PINNING.md) or, for a pinned
    // build, a 40-hex revision. The SDK dependency and the lock's source must name that same selector.
    let resolved_host = std::env::var("BUSBAR_CORE_DEV_SHA")
        .ok()
        .filter(|sha| !sha.is_empty());
    let by_rev = runtime.len() == 40 && runtime.bytes().all(|b| b.is_ascii_hexdigit());
    let declared = include_str!("../../Cargo.toml")
        .lines()
        .find(|line| line.starts_with("busbar-plugin-sdk = "))
        .expect("the workspace declares the plugin SDK");
    let key = if by_rev { "rev" } else { "tag" };
    if runtime != "candidate" {
        assert!(
            declared.contains(&format!(r#"{key} = "{runtime}""#)),
            "the SDK dependency must be selected by {key} `{runtime}`: {declared}"
        );
        if by_rev {
            assert_eq!(
                locked, runtime,
                "the lock must match the declared host revision"
            );
        } else {
            assert!(
                source.contains(&format!("?tag={runtime}#")),
                "the lock must select the SDK by tag `{runtime}`: {source}"
            );
        }
    }
    if let Some(host) = resolved_host {
        assert_eq!(
            locked, host,
            "the dropped-in image and its selected host need a matching wire contract"
        );
    }
}
