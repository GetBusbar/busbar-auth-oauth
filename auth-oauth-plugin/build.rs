// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const BANNED_CRYPTO: &[&str] = &[
    "rustls",
    "rustls-webpki",
    "tokio-rustls",
    "hyper-rustls",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "sha1",
    "sha2",
    "sha3",
    "md-5",
    "md5",
    "hmac",
    "aes",
    "aes-gcm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "digest",
    "hkdf",
    "pbkdf2",
    "p256",
    "p384",
    "p521",
    "rsa",
    "ed25519",
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "blake2",
    "blake3",
    "aead",
    "rcgen",
    "x509-parser",
    "str0m-aws-lc-rs",
    "str0m-rust-crypto",
    "str0m-openssl",
    "str0m-apple-crypto",
    "str0m-wincrypto",
];

fn is_banned(name: &str) -> bool {
    BANNED_CRYPTO.contains(&name)
}

fn is_banned_ident(ident: &str) -> bool {
    BANNED_CRYPTO.iter().any(|crate_name| {
        crate_name.len() == ident.len()
            && crate_name
                .bytes()
                .zip(ident.bytes())
                .all(|(a, b)| (a == b'-' && b == b'_') || a == b)
    })
}

fn find_lockfile(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(cur) = dir {
        let candidate = cur.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = cur.parent();
    }
    None
}

fn strip_toml_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return raw[..i].trim(),
            _ => {}
        }
        i += 1;
    }
    raw.trim()
}

fn split_toml_dotted(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if in_double {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            } else if ch == '"' {
                in_double = false;
            } else {
                current.push(ch);
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '.' => {
                    let seg = current.trim();
                    if !seg.is_empty() {
                        parts.push(seg.to_owned());
                    }
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
    }
    let seg = current.trim();
    if !seg.is_empty() {
        parts.push(seg.to_owned());
    }
    parts
}

fn split_toml_kv(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'=' if !in_double && !in_single => {
                return Some((line[..i].trim(), line[i + 1..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_toml_string_literal(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if ch == '"' {
                return Some(out);
            } else {
                out.push(ch);
            }
        }
        None
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        rest.find('\'').map(|end| rest[..end].to_owned())
    } else {
        None
    }
}

fn parse_inline_table(rhs: &str) -> Vec<(String, String)> {
    let trimmed = rhs.trim();
    let Some(after_open) = trimmed.strip_prefix('{') else {
        return Vec::new();
    };
    let inner = after_open.strip_suffix('}').unwrap_or(after_open);
    let bytes = inner.as_bytes();
    let mut entries = Vec::new();
    let mut start = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut depth = 0usize;
    let mut i = 0;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let is_sep = !at_end && !in_double && !in_single && depth == 0 && bytes[i] == b',';
        if at_end || is_sep {
            let entry = inner[start..i].trim();
            if let Some((k, v)) = split_toml_kv(entry) {
                let parts = split_toml_dotted(k);
                let mut iter = parts.into_iter();
                if let (Some(key), None) = (iter.next(), iter.next()) {
                    entries.push((key, v.to_owned()));
                }
            }
            start = i + 1;
        } else {
            match bytes[i] {
                b'\\' if in_double => {
                    i += 2;
                    continue;
                }
                b'"' if !in_single => in_double = !in_double,
                b'\'' if !in_double => in_single = !in_single,
                b'[' | b'{' if !in_double && !in_single => depth += 1,
                b']' | b'}' if !in_double && !in_single => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }
    entries
}

fn dep_section_offset(path: &[String], include_dev: bool, workspace_only: bool) -> Option<usize> {
    if workspace_only {
        return (path.len() >= 2 && path[0] == "workspace" && path[1] == "dependencies")
            .then_some(2);
    }
    if let Some(first) = path.first().map(String::as_str) {
        if matches!(first, "dependencies" | "build-dependencies")
            || (include_dev && first == "dev-dependencies")
        {
            return Some(1);
        }
        if first == "target"
            && path.get(2).is_some_and(|s| {
                matches!(s.as_str(), "dependencies" | "build-dependencies")
                    || (include_dev && s == "dev-dependencies")
            })
        {
            return Some(3);
        }
    }
    None
}

fn parse_dep_entries(
    manifest: &str,
    include_dev: bool,
    workspace_only: bool,
) -> BTreeMap<(Vec<String>, String), (Option<String>, bool)> {
    let mut current_table: Vec<String> = Vec::new();
    let mut entries: BTreeMap<(Vec<String>, String), (Option<String>, bool)> = BTreeMap::new();

    for raw in manifest.lines() {
        let line = strip_toml_comment(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if line.starts_with("[[") {
                current_table.clear();
                continue;
            }
            let header = line[1..line.len() - 1].trim();
            current_table = split_toml_dotted(header);
            if let Some(dep_idx) = dep_section_offset(&current_table, include_dev, workspace_only) {
                if let Some(dep_key) = current_table.get(dep_idx) {
                    entries
                        .entry((current_table[..dep_idx].to_vec(), dep_key.clone()))
                        .or_insert((None, false));
                }
            }
            continue;
        }
        let Some((lhs, rhs)) = split_toml_kv(line) else {
            continue;
        };
        let lhs_parts = split_toml_dotted(lhs);
        if lhs_parts.is_empty() {
            continue;
        }
        let mut full_path = Vec::with_capacity(current_table.len() + lhs_parts.len());
        full_path.extend(current_table.iter().cloned());
        full_path.extend(lhs_parts);
        let Some(dep_idx) = dep_section_offset(&full_path, include_dev, workspace_only) else {
            continue;
        };
        let Some(dep_key) = full_path.get(dep_idx).cloned() else {
            continue;
        };
        let scope = full_path[..dep_idx].to_vec();
        let rest = &full_path[dep_idx + 1..];
        let state = entries.entry((scope, dep_key)).or_insert((None, false));
        match rest {
            [] => {
                for (k, v) in parse_inline_table(rhs) {
                    match k.as_str() {
                        "package" => {
                            if let Some(pkg) = parse_toml_string_literal(&v) {
                                state.0 = Some(pkg);
                            }
                        }
                        "workspace" if v == "true" => {
                            state.1 = true;
                        }
                        _ => {}
                    }
                }
            }
            [sub] if sub == "package" => {
                if let Some(pkg) = parse_toml_string_literal(rhs) {
                    state.0 = Some(pkg);
                }
            }
            [sub] if sub == "workspace" && rhs.trim() == "true" => {
                state.1 = true;
            }
            _ => {}
        }
    }
    entries
}

fn parse_workspace_dep_renames(manifest_dir: &Path) -> (Option<PathBuf>, BTreeMap<String, String>) {
    let mut dir = manifest_dir.parent();
    for _ in 0..5 {
        let Some(cur) = dir else {
            break;
        };
        let candidate = cur.join("Cargo.toml");
        if candidate.is_file() {
            if let Ok(text) = fs::read_to_string(&candidate) {
                if text.lines().any(|l| strip_toml_comment(l) == "[workspace]") {
                    let mut renames = BTreeMap::new();
                    for ((_, dep_key), (pkg, _)) in parse_dep_entries(&text, false, true) {
                        if let Some(real_pkg) = pkg {
                            renames.insert(dep_key, real_pkg);
                        }
                    }
                    return (Some(candidate), renames);
                }
            }
        }
        dir = cur.parent();
    }
    (None, BTreeMap::new())
}

fn parse_direct_deps(
    manifest: &str,
    include_dev: bool,
    workspace_renames: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    for ((_, dep_key), (pkg, uses_workspace)) in parse_dep_entries(manifest, include_dev, false) {
        let resolved = match pkg {
            Some(real_pkg) => real_pkg,
            None if uses_workspace => workspace_renames.get(&dep_key).cloned().unwrap_or(dep_key),
            None => dep_key,
        };
        deps.insert(resolved);
    }
    deps
}

fn parse_lock_graph(lock: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_deps = false;

    for raw in lock.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            current = None;
            in_deps = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                current = Some(name.to_owned());
                graph.entry(name.to_owned()).or_default();
            }
            continue;
        }
        if line.starts_with("dependencies = [") {
            in_deps = !line.ends_with(']');
            continue;
        }
        if in_deps {
            if line == "]" {
                in_deps = false;
                continue;
            }
            if let (Some(pkg), Some(start)) = (current.as_ref(), line.find('"')) {
                let tail = &line[start + 1..];
                if let Some(end) = tail.find('"') {
                    if let Some(dep) = tail[..end].split_whitespace().next() {
                        graph.entry(pkg.clone()).or_default().insert(dep.to_owned());
                    }
                }
            }
        }
    }
    graph
}

fn check_lock_bfs(
    pkg_name: &str,
    direct_deps: &BTreeSet<String>,
    dev_only_deps: &BTreeSet<String>,
    lock_path: &Path,
) {
    let Ok(lock_text) = fs::read_to_string(lock_path) else {
        return;
    };
    let graph = parse_lock_graph(&lock_text);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    for dep in direct_deps {
        if visited.insert(dep.clone()) {
            queue.push_back(vec![pkg_name.to_owned(), dep.clone()]);
        }
    }
    if let Some(lock_deps) = graph.get(pkg_name) {
        for dep in lock_deps {
            if !dev_only_deps.contains(dep) && visited.insert(dep.clone()) {
                queue.push_back(vec![pkg_name.to_owned(), dep.clone()]);
            }
        }
    }
    while let Some(path) = queue.pop_front() {
        let Some(node) = path.last() else {
            continue;
        };
        if is_banned(node) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' reachable via {}",
                node,
                path.join(" -> ")
            );
        }
        if let Some(neighbors) = graph.get(node) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    let mut next_path = path.clone();
                    next_path.push(next.clone());
                    queue.push_back(next_path);
                }
            }
        }
    }
}

fn scan_source_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if name == "tests" {
                continue;
            }
            scan_source_dir(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if name == "tests.rs" || name.starts_with("test_") {
                continue;
            }
            scan_source_file(&path);
        }
    }
}

fn scan_source_file(path: &Path) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let mut in_block_comment = false;
    let mut pending_cfg_test = false;
    let mut test_brace_depth: usize = 0;

    for (idx, raw_line) in text.lines().enumerate() {
        let code = strip_comments(raw_line, &mut in_block_comment);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if test_brace_depth > 0 {
            for ch in trimmed.chars() {
                if ch == '{' {
                    test_brace_depth += 1;
                } else if ch == '}' {
                    test_brace_depth = test_brace_depth.saturating_sub(1);
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("#[cfg(test)]") {
            let r = rest.trim();
            if r.contains('{') {
                let opens = r.chars().filter(|&c| c == '{').count();
                let closes = r.chars().filter(|&c| c == '}').count();
                test_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
            } else {
                pending_cfg_test = !r.ends_with(';');
            }
            continue;
        }
        if pending_cfg_test {
            if trimmed.starts_with("#[") {
                continue;
            }
            if trimmed.contains('{') {
                let opens = trimmed.chars().filter(|&c| c == '{').count();
                let closes = trimmed.chars().filter(|&c| c == '}').count();
                test_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
                continue;
            }
            if trimmed.ends_with(';') {
                pending_cfg_test = false;
                continue;
            }
            continue;
        }
        if let Some(hit) = find_banned_reference(trimmed) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto reference '{}' at {}:{}",
                hit,
                path.display(),
                idx + 1
            );
        }
    }
}

fn strip_comments(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_banned_reference(line: &str) -> Option<&str> {
    if let Some(after) = line.strip_prefix("extern crate ") {
        let name = after
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        if is_banned_ident(name) {
            return Some(name);
        }
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &line[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j + 1 < bytes.len()
                && bytes[j] == b':'
                && bytes[j + 1] == b':'
                && is_banned_ident(ident)
            {
                return Some(ident);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn main() {
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=src");
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let pkg_name = env::var("CARGO_PKG_NAME").expect("Cargo sets CARGO_PKG_NAME");
    let include_dev = env::var_os("CARGO_PRIMARY_PACKAGE").is_some()
        || env::var("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV")
            .map(|v| v == "1")
            .unwrap_or(false);

    let manifest_path = manifest_dir.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
    let (ws_manifest, workspace_renames) = parse_workspace_dep_renames(&manifest_dir);
    if let Some(ws_path) = ws_manifest {
        println!("cargo::rerun-if-changed={}", ws_path.display());
    }
    let direct_deps = parse_direct_deps(&manifest, include_dev, &workspace_renames);
    let dev_only_deps: BTreeSet<String> = if include_dev {
        BTreeSet::new()
    } else {
        parse_direct_deps(&manifest, true, &workspace_renames)
            .difference(&direct_deps)
            .cloned()
            .collect()
    };
    for dep in &direct_deps {
        if is_banned(dep) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' declared directly in {}",
                dep,
                manifest_path.display()
            );
        }
    }

    if let Some(lock_path) = find_lockfile(&manifest_dir) {
        println!("cargo::rerun-if-changed={}", lock_path.display());
        check_lock_bfs(&pkg_name, &direct_deps, &dev_only_deps, &lock_path);
    }

    scan_source_dir(&manifest_dir.join("src"));
}
