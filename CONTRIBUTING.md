# Contributing to busbar-auth-oauth

Thanks for your interest in improving `busbar-auth-oauth`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

This Cargo workspace has two crates. `auth-oauth/` implements the plugin, and
`auth-oauth-plugin/` packages it as a droppable `kind: auth` plugin. The workspace
pins its Busbar SDK dependencies to a concrete revision in `Cargo.toml` and
`Cargo.lock`. The `candidate` selector in `.busbar-ref` tells CI which engine tag
to resolve when updating that pin. A dropped-in plugin must carry the mechanism and
auth fingerprints expected by that host.

`busbar-release plugin heal` renders fleet configuration using the fleet template
(`example-private/busbar-release/template/`), Busbar's plugin registry, and Busbar's
dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`).
Make fleet configuration changes in those sources.
[Busbar plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)

## This repo tests itself against busbar

CI runs formatting, strict Clippy, dependency checks, and this repository's Rust
tests. The SDK auth and migration suites exercise the linked `PLUGIN` through
the safe test host. `.busbar-ref` identifies the intended published runtime.
Shared CI selects the development artifact for `BUSBAR_CORE_DEV_SHA` when that
variable is set. Otherwise, it uses the published development artifact for the
pinned revision, falling back to the latest published development artifact when
the pinned artifact is unavailable. The `busbar.core.sha` property in the JUnit
report records the core revision selected for the run.

When updating the runtime pin, take the matching fleet dependency rows, allowed Git
sources, and lockfile together. The plugin and its host use the same wire contract.

Keep product assertions in this repository. Retain cases that check the plugin's
response to refused inputs and failed operations. Declare any required service
backends or test-only features in this repository's registry entry.

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Run the workspace tests using the command in [Tests](README.md#tests). To build
the droppable plugin, use the command in [Build](README.md#build).

Add or update tests for any behavior change, and update the README when you
change behavior or config. Keep commits focused and describe what changed, why,
and how it was verified.
