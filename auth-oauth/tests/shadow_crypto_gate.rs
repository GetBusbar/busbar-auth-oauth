// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compiles the shadow-crypto gate (`build.rs`) and runs it against fixture packages it must refuse or pass.

use std::env::consts::EXE_SUFFIX;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/build.rs");
const PLUGIN_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "-plugin/build.rs");
const INCLUDE_DEV: &str = "BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV";

struct Package<'a> {
    manifest: &'a str,
    lock: Option<&'a [u8]>,
    lib: &'a str,
}

const CLEAN: Package<'static> = Package {
    manifest: "[package]\nname = \"subject\"\n",
    lock: Some(b"[[package]]\nname = \"subject\"\nversion = \"0.0.0\"\n"),
    lib: "",
};

const BANNED_DEV_DEPENDENCY: Package<'static> = Package {
    manifest: "[package]\nname = \"subject\"\n\n[dev-dependencies]\nring = \"0.17\"\n",
    lock: Some(
        b"[[package]]\nname = \"ring\"\nversion = \"0.17.0\"\n\n[[package]]\nname = \"subject\"\n\
          version = \"0.0.0\"\ndependencies = [\n \"ring\",\n]\n",
    ),
    lib: "",
};

struct Gate {
    bin: PathBuf,
    // Outside the target directory: the gate walks up from the package and must not find this workspace's lock.
    package: PathBuf,
}

impl Gate {
    // `name` keeps parallel tests out of each other's directories.
    fn build(name: &str) -> Gate {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("shadow-crypto-gate")
            .join(name);
        fs::create_dir_all(&dir).expect("create the gate directory");
        let bin = dir.join(format!("gate{EXE_SUFFIX}"));
        let beside_cargo = Path::new(env!("CARGO")).with_file_name(format!("rustc{EXE_SUFFIX}"));
        let rustc = if beside_cargo.is_file() {
            beside_cargo
        } else {
            PathBuf::from("rustc")
        };
        let out = Command::new(rustc)
            .args(["--edition", "2021", "--crate-name", "gate", "-o"])
            .arg(&bin)
            .arg(SCRIPT)
            .output()
            .expect("rustc runs");
        assert!(
            out.status.success(),
            "build.rs compiles: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let package = std::env::temp_dir().join(format!(
            "busbar-auth-oauth-gate-{name}-{}",
            std::process::id()
        ));
        Gate { bin, package }
    }

    fn run(&self, package: &Package<'_>, vars: &[(&str, &str)]) -> Output {
        let _ = fs::remove_dir_all(&self.package);
        fs::create_dir_all(self.package.join("src")).expect("create the package");
        fs::write(self.package.join("Cargo.toml"), package.manifest).expect("write the manifest");
        fs::write(self.package.join("src").join("lib.rs"), package.lib).expect("write the source");
        if let Some(lock) = package.lock {
            fs::write(self.package.join("Cargo.lock"), lock).expect("write the lockfile");
        }
        Command::new(&self.bin)
            .env("CARGO_MANIFEST_DIR", &self.package)
            .env("CARGO_PKG_NAME", "subject")
            .env_remove("CARGO_PRIMARY_PACKAGE")
            .env_remove(INCLUDE_DEV)
            .envs(vars.iter().copied())
            .output()
            .expect("the gate runs")
    }

    fn passes(&self, package: &Package<'_>, vars: &[(&str, &str)]) -> bool {
        let out = self.run(package, vars);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() || stderr.contains("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE"),
            "a refusal must be the gate's own: {stderr}"
        );
        out.status.success()
    }

    // The sources the gate lets through.
    fn passed<'s>(&self, sources: &[&'s str]) -> Vec<&'s str> {
        sources
            .iter()
            .copied()
            .filter(|&lib| self.passes(&Package { lib, ..CLEAN }, &[]))
            .collect()
    }

    fn refuses_all(&self, sources: &[&str]) {
        let passed = self.passed(sources);
        assert!(passed.is_empty(), "the gate let these through: {passed:#?}");
    }

    fn passes_all(&self, sources: &[&str]) {
        assert_eq!(self.passed(sources), sources);
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.package);
    }
}

#[test]
fn both_crates_run_the_same_gate() {
    let read = |path: &str| fs::read_to_string(path).expect("read a build script");
    assert!(
        read(SCRIPT) == read(PLUGIN_SCRIPT),
        "auth-oauth/build.rs and auth-oauth-plugin/build.rs must be identical"
    );
}

#[test]
fn a_missing_or_unreadable_lockfile_is_refused() {
    let gate = Gate::build("lockfile");
    assert!(gate.passes(&CLEAN, &[]), "a readable clean lock passes");
    assert!(
        !gate.passes(
            &Package {
                lock: None,
                ..CLEAN
            },
            &[]
        ),
        "no lockfile"
    );
    let not_text = Package {
        lock: Some(b"\xff\xfe"),
        ..CLEAN
    };
    assert!(!gate.passes(&not_text, &[]), "an unreadable lockfile");
}

#[test]
fn a_brace_in_a_literal_does_not_extend_a_test_item() {
    Gate::build("literal-braces").refuses_all(&[
        "#[cfg(test)]\nmod t {\n    const C: char = '{';\n}\nfn p() { ring::digest(); }\n",
        "#[cfg(test)]\nmod t {\n    const C: u8 = b'{';\n}\nfn p() { ring::digest(); }\n",
        "#[cfg(test)]\nmod t {\n    const S: &str = \"\\\"{\";\n}\nfn p() { ring::digest(); }\n",
        "#[cfg(test)]\nmod t {\n    const S: &str = r#\"\"{\"#;\n}\nfn p() { ring::digest(); }\n",
        "#[cfg(test)]\nmod t {\n    const S: &str = \"\n{\n\";\n}\nfn p() { ring::digest(); }\n",
    ]);
}

#[test]
fn a_test_item_ends_where_its_own_syntax_ends() {
    let gate = Gate::build("test-items");
    gate.refuses_all(&[
        "struct S {\n    #[cfg(test)]\n    x: u8,\n}\nfn p() {\n    ring::digest();\n}\n",
        "struct S {\n    #[cfg(test)]\n    x: u8\n}\nfn p() {\n    ring::digest();\n}\n",
        "enum E {\n    #[cfg(test)]\n    A,\n    B,\n}\nfn p() {\n    ring::digest();\n}\n",
        "fn f(\n    #[cfg(test)]\n    a: u8,\n    b: u8,\n) {\n    ring::digest();\n}\n",
        "fn f(v: u8) {\n    match v {\n        #[cfg(test)]\n        0 => (),\n        _ => {\n            \
         ring::digest();\n        }\n    }\n}\n",
        "#[cfg(test)] mod t { fn f() {} } fn p() { ring::digest(); }\n",
    ]);
    gate.passes_all(&[
        "#[cfg(test)]\nfn f(\n    a: u8,\n) {\n    ring::digest();\n}\n",
        "#[cfg(test)]\n#[inline]\npub(crate) fn f<A, B>(a: A, b: B) {\n    ring::digest();\n}\n",
        "#[cfg(test)]\nimpl<A, B> T for S<A, B>\nwhere\n    A: C,\n    B: C,\n{\n    fn f() { ring::digest(); }\n}\n",
        "#[cfg(test)]\nuse ring::{digest, hmac};\n",
        "fn f(v: E) {\n    match v {\n        #[cfg(test)]\n        E::A { b } => {\n            \
         ring::digest(b);\n        }\n        _ => {}\n    }\n}\n",
        "fn f() {\n    #[cfg(test)]\n    let x = if a { 1 } else { ring::digest() };\n}\n",
    ]);
}

#[test]
fn a_comment_marker_in_a_literal_is_not_a_comment() {
    let gate = Gate::build("comment-markers");
    gate.refuses_all(&[
        "const A: &str = \"*/*\";\nfn p() { ring::digest(); }\n",
        "fn p() { let _ = (\"https://x\", ring::digest()); }\n",
        "fn p() { let _ = (r#\"\"//\"#, ring::digest()); }\n",
        "fn p<'a>(x: &'a str) { let _ = ('\"', '\\'', ring::digest()); }\n",
    ]);
    gate.passes_all(&[
        "/* outer /* inner */ ring::digest() */\nfn p() {}\n",
        "// ring::digest()\nfn p() { let _ = \"ring::digest()\"; }\n",
    ]);
}

#[test]
fn a_banned_crate_is_found_at_the_root_of_every_import_form() {
    let gate = Gate::build("imports");
    gate.refuses_all(&[
        "use ring as r;\n",
        "use openssl;\n",
        "use ::ring as r;\n",
        "use ::openssl;\n",
        "use ::ring::digest;\n",
        "use ::{ring as r, std::fmt};\n",
        "use {std::fmt, ::ring as r};\n",
        "pub use ::ring;\n",
        "pub use ring;\n",
        "pub(crate) use ring as r;\n",
        "extern crate ring;\n",
        "pub extern crate ring;\n",
        "extern crate aws_lc_rs as crypto;\n",
        "use {ring as r, std::fmt};\n",
        "use {\n    std::{fmt, io},\n    ring as r,\n};\n",
        "use r#ring as r;\n",
    ]);
    gate.passes_all(&[
        "use crate::digest;\n",
        "use crate::{digest, cipher as c};\n",
        "use std::{fmt, io};\n",
        "use ::std::{fmt, io};\n",
        "fn p() { let digest = 1; let _ = digest; }\n",
    ]);
}

#[test]
fn the_dev_dependency_switch_is_the_only_one_and_this_workspace_turns_it_on() {
    let gate = Gate::build("dev-dependencies");
    assert!(gate.passes(&BANNED_DEV_DEPENDENCY, &[]));
    assert!(gate.passes(&BANNED_DEV_DEPENDENCY, &[(INCLUDE_DEV, "0")]));
    assert!(!gate.passes(&BANNED_DEV_DEPENDENCY, &[(INCLUDE_DEV, "1")]));
    // Cargo sets this for rustc, never for a running build script.
    assert!(gate.passes(&BANNED_DEV_DEPENDENCY, &[("CARGO_PRIMARY_PACKAGE", "1")]));
    let switched_on = format!("{INCLUDE_DEV} = \"1\"");
    assert!(
        include_str!("../../.cargo/config.toml")
            .lines()
            .any(|line| line == switched_on),
        "a plain build of this workspace judges its dev-dependencies"
    );
}

#[test]
fn the_gate_reruns_when_the_dev_dependency_switch_changes() {
    let out = Gate::build("rerun").run(&CLEAN, &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let directive = format!("cargo::rerun-if-env-changed={INCLUDE_DEV}");
    assert!(stdout.lines().any(|line| line == directive), "{stdout}");
}
