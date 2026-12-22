# busbar-auth-oauth

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-auth-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

OAuth for Busbar: a `kind: auth` plugin (canonical name `busbar-auth-oauth`, config alias `oauth`) that mints or presents OAuth bearers for upstream calls in four styles, and can also verify the RFC 9068 access tokens an external authorization server issues. It is linked into the default Busbar 1.6.0 distribution, and is also packageable as a signed plugin tarball for core-only builds.

| kind | canonical name | alias | crate | Busbar | license |
|---|---|---|---|---|---|
| `auth` | `busbar-auth-oauth` | `oauth` | `busbar-auth-oauth-plugin` | 1.6.0 | Apache-2.0 |

## What it does

One instance is one of two shapes:

- **An outbound binding**, `{style, credential, settings}`. Three styles mint a token from the operator's credential and present it as `Authorization: Bearer`. The fourth, `caller-connection`, presents the token each caller obtained by connecting through a PKCE authorization-code login, and refreshes it with the caller's refresh token. No style forwards the credential a caller presented to Busbar.
- **An access-token verifier**, `{verify: {...}}`. It judges the JWT access tokens of one external authorization server, DPoP-bound ones included, and can sit in `auth.chain`.

| Style | RFC | Credential |
|---|---|---|
| `jwt-bearer` | RFC 7523 (Google service-account profile) | Service-account JSON with `client_email` and a PKCS#8 RSA `private_key` |
| `oauth-client-credentials` | RFC 6749 §4.4 | `client_id:client_secret` |
| `token-exchange` | RFC 8693 | Busbar's subject token |
| `caller-connection` | RFC 6749 + PKCE `S256`, RFC 8707, RFC 9207; discovery via RFC 9728, RFC 8414, RFC 7591 | None (public client), or the client secret of a pre-registered `client_id` in the discovered form |

## Installation and enabling (Busbar 1.6.0)

`busbar-auth-oauth` is linked into the default `busbar` 1.6.0 binary. Default builds need no `plugins.enabled: true` and no tarball. Name the module as `oauth` (or `busbar-auth-oauth`) in `identity-providers:`, use a style word in a provider's short form, or give a registration an inline `auth:` form such as `connection: {...}` (below).

For a minimal or core-only build, package this repository's `cdylib` as a signed `.tar.gz` (see [Build](#build)), drop it into `plugins.dir`, and enable plugins:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar verifies first-party signed tarballs against its embedded release Ed25519 key. `busbar --list-plugins` inventories the tarballs in `plugins.dir` and reports each one's admission status from its manifest, without loading plugin code; `busbar --validate` checks a config. See [plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) and [verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md).

## Configuration (1.6.0 YAML)

The instance's `settings:` map is the plugin's own config, passed through verbatim. Secret references (`credential: { env: ... }`, `{ file: ... }`, or a secret plugin) are resolved by Busbar; the plugin receives only a handle (`{"$secret": n}`) and reads the value when it needs it (see [Security](#security) for the one secret a discovered connection keeps).

### Outbound binding: a named instance

Define the binding once under `identity-providers:` and bind it to a provider by name:

```yaml
identity-providers:
  entra:
    module: oauth
    settings:
      style: oauth-client-credentials
      credential: { env: ENTRA_CLIENT }          # client_id:client_secret
      settings:
        token_url: https://login.microsoftonline.com/MY-TENANT/oauth2/v2.0/token
        scope: https://cognitiveservices.azure.com/.default

providers:
  azure-entra:
    auth: entra
```

A `jwt-bearer` binding takes the service-account JSON as its credential. Use a file reference to read it from disk; the plugin opens no file itself:

```yaml
identity-providers:
  vertex:
    module: oauth
    settings:
      style: jwt-bearer
      credential: { file: /run/secrets/vertex-sa.json }
      settings: {}                               # scope defaults to cloud-platform
```

Provider entries may also use the short form (`api_key:` plus `auth: jwt-bearer` or `auth: oauth-client-credentials` and that style's keys); Busbar turns it into an implicit instance of this module.

### Outbound binding: a caller connection

A registration's inline `auth: { connection: {...} }` form opens a `caller-connection` instance. Busbar owns `redirect_uri`, the optional `credential`, and the `resource` default (the registration's `url`). Every other key goes to this plugin and must be one of the `caller-connection` keys below. This example discovers the authorization server:

```yaml
tools:
  format: 2
  servers:
    docs:
      url: https://docs.example/mcp
      upstream_credentials: connection
      auth:
        connection:
          redirect_uri: https://busbar.example/connect/docs/callback
          scopes: [docs:read]
          # resource: defaults to https://docs.example/mcp
```

### Access-token verifier

```yaml
identity-providers:
  corp-as:
    module: oauth
    settings:
      verify:
        issuer: https://as.example.com
        jwks_url: https://as.example.com/.well-known/jwks.json

auth:
  chain: [corp-as]
  role_bindings:
    corp-as:
      "*": { allowed_pools: [default] }
```

### Settings reference

Top-level keys of an instance's `settings:`. Unknown keys and mistyped values are refused (a malformed document can get a generic shape refusal that names no field).

| Key | Type | Required | Notes |
|---|---|---|---|
| `style` | string | for a binding | `jwt-bearer`, `oauth-client-credentials`, `token-exchange` or `caller-connection`. An unknown or missing style is refused. |
| `credential` | secret reference | all styles except `caller-connection` | See the style table above. In the discovered `caller-connection` form, supplying a `credential` requires a non-blank pre-registered `client_id` (and therefore pinned `issuer`); config validation refuses a `credential` without `client_id`. |
| `settings` | map | no | The style's settings (below). Absent or `null` is `{}`. |
| `verify` | map | for a verifier | Excludes `style`, `credential` and `settings`. |

Binding `settings` by style. A key a style does not read is refused by name, except the shared keys `token_url`, `token_uri`, `scope` and `subject`, which a style that does not read them drops with a note before validation (see [Upgrading older settings](#upgrading-older-settings)). A missing or blank required key is refused as "required"; an optional key may be omitted, but a blank value is refused.

| Key | Type | Styles | Required / default | Validation |
|---|---|---|---|---|
| `token_uri` | string | `jwt-bearer` | optional; the dial target. Default: the credential's own `token_uri`, else `https://oauth2.googleapis.com/token` | http(s) URL, no userinfo, no fragment; plaintext only toward loopback |
| `scope` | string | `jwt-bearer`, `oauth-client-credentials` | optional. `jwt-bearer` default `https://www.googleapis.com/auth/cloud-platform`; client credentials sends no scope when omitted | non-blank |
| `subject` | string | `jwt-bearer` | optional; adds the `sub` claim | non-blank |
| `token_url` | string | `oauth-client-credentials`, `token-exchange` | **required** | as `token_uri` |
| `resource` | string | `token-exchange`, `caller-connection` | **required** (a registration's `connection` form defaults it to the registration's `url`) | discovered `caller-connection`: as `token_uri` |
| `subject_token_type` | string | `token-exchange` | default `urn:ietf:params:oauth:token-type:access_token` | non-blank |
| `issuer` | string | `caller-connection` | **required** in the configured form; in the discovered form, an optional pin (required beside `client_id`) | discovered pin: as `token_uri` |
| `client_id` | string | `caller-connection` | **required** in the configured form; optional in the discovered form | non-blank |
| `redirect_uri` | string | `caller-connection` | **required** | non-blank |
| `authorization_endpoint` | string | `caller-connection` | configured form; named together with `token_endpoint` or not at all | as `token_uri`; its query may not repeat a login parameter, and `response_mode` must be `query` |
| `token_endpoint` | string | `caller-connection` | configured form | as `token_uri` |
| `scopes` | list of strings | `caller-connection` | optional | entries non-blank |
| `client_id_metadata_document` | string | `caller-connection` | discovered form only | `https` URL with a path other than `/`, no fragment, no userinfo |
| `token_endpoint_auth_method` | string | `oauth-client-credentials`, `caller-connection` | `oauth-client-credentials`: default `client_secret_post`; `caller-connection`: default `client_secret_basic` when a credential is set | `client_secret_basic` or `client_secret_post`; on `caller-connection`, refused without a credential |
| `max_response_bytes` | integer | all | default `262144` (256 KiB) | 1024 to 1048576 |

`verify` settings:

| Key | Type | Required / default | Validation |
|---|---|---|---|
| `issuer` | string | **required** | non-blank; compared to the token's `iss` exactly, never dialled |
| `jwks_url` | string | **required** | http(s) URL, no userinfo; plaintext only toward loopback |
| `jwks_ttl_secs` | integer | default `3600` | 1 to 86400 |
| `max_response_bytes` | integer | default `262144` | 1024 to 1048576 |

Refusals are `R_CONFIG`. They name the field at fault where one is known and never echo its value, except that an endpoint refusal may name the URL's parsed host. The full JSON Schema is [`auth-oauth/schema.json`](auth-oauth/schema.json).

## Behavior

### Minting

An outbound call makes at most one token-endpoint request. On success the plugin answers `authorization: Bearer <token>` and the token's lifetime from `expires_in` (3600 seconds when the endpoint states none). When the endpoint answers an error treated as an upstream failure, the plugin reports its `Retry-After` if the header parses; an outbound HTTP 401, 403, or 400 `invalid_client` is a credential refusal and carries none. Busbar core owns the credential cache, single-flight, refresh-ahead margin, failure backoff and rate floor; the plugin keeps no schedule or timing state. Diagnostics for an error answer carry the HTTP status and a sanitized OAuth `error` code (RFC 6749 §5.2), except an HTTP 400 `invalid_grant`, which omits the status (ordinary mints report the code alone; a caller-connection refresh returns `R_CONNECT_REQUIRED`, and an authorization-code exchange reports that the code or its binding was rejected); response bodies and secrets never appear in error text or logs.

- **`jwt-bearer`** signs an RS256 assertion with `iss`, `aud`, `iat`, `exp` and `scope`, and `sub` only when `subject` is set. The host performs the signature; the plugin holds no signing primitive. The audience is the credential's own `token_uri`, else the configured `token_uri`, else `https://oauth2.googleapis.com/token`.
- **`oauth-client-credentials`** posts the RFC 6749 §4.4 grant. An omitted `scope` leaves the request unscoped. The client authenticates as `token_endpoint_auth_method` states (RFC 6749 §2.3.1): `client_secret_post` (the default, as earlier releases sent it) puts `client_id` and `client_secret` in the form; `client_secret_basic` sends them, form-encoded, as an HTTP Basic `authorization` header and leaves them out of the form.
- **`token-exchange`** posts an RFC 8693 exchange bound to `resource`, with the per-call scope Busbar asks for; each scope is cached separately by core.
- **`caller-connection`** presents the caller's stored grant while its remaining validity meets core's margin, and otherwise refreshes it at the grant's own token endpoint with the same client. A caller with no grant, or a dead refresh token, is answered "connect required". Each `caller-connection` answers core's challenge step: a caller with no grant is let through to the upstream once, and the upstream's `Bearer` challenge starts the connection.

Errors this plugin numbers (catalog: [`docs/diagnostics.json`](docs/diagnostics.json)): `1` a token containing bytes outside visible ASCII, `2` a 2xx response whose `access_token` is missing, empty or not a string, `3` a failed mint (unreachable endpoint, error answer, or a 2xx answer that is unusable, such as a body that is not JSON or a `token_type` that is not bearer).

### Caller connections: configured or discovered

Naming both `authorization_endpoint` and `token_endpoint` (with `issuer` and `client_id`) is the **configured** form: a public PKCE client. Naming neither is the **discovered** form. Naming one without the other is refused.

In the discovered form each login:

1. Reads the protected resource metadata (RFC 9728) at the `resource_metadata` URL of the upstream's `Bearer` challenge (only on the resource's own origin, where a named document that is missing refuses the login; a URL on another origin is ignored), or at `/.well-known/oauth-protected-resource` inserted into `resource`, then at its root. The document's `resource` must be `resource` itself or an origin-and-path prefix of it, and is sent unchanged as the RFC 8707 resource indicator.
2. Picks an authorization server from its `authorization_servers`: the entry equal to `issuer` when that pin is configured (a list without it refuses the login), else the first usable entry (`https`, or `http` toward loopback, with no query, fragment or user information). Fetches that server's RFC 8414 metadata (`/.well-known/oauth-authorization-server`, then the OpenID Connect locations). Its `issuer` must match exactly, and it must state PKCE `S256`. A 4xx answer means no document there and the next location is tried, except 408 and 429, which fail the login.
3. Treats an upstream that publishes no resource metadata as a 2025-03-26 server: its origin is the authorization server, with `/authorize`, `/token` and `/register` when it publishes no metadata either.
4. Picks the client: the configured `client_id` (the instance credential as its secret, sent `client_secret_basic` unless `token_endpoint_auth_method: client_secret_post`); else the client of the caller's earlier grant when it names the same issuer and token endpoint (public or confidential; a client the server may not hold alone is reused only while the server states `iss`, and a public client the instance remembers as rejected is skipped); else `client_id_metadata_document` when the server states `client_id_metadata_document_supported`; else a public client this instance already registered for the same issuer, token endpoint and redirect URI; else a dynamic client registration (RFC 7591). Registration asks for the first of `none`, `client_secret_basic` and `client_secret_post`, in that order, that the server lists in `token_endpoint_auth_methods_supported` (`client_secret_basic` when that field is absent; a list naming none of the three, an empty one included, fails the registration). Only public registrations are remembered; a confidential one is reused only through an eligible earlier grant.
5. Asks for the scope the host supplies for the login, else the challenge's `scope` (joined with the scope already granted on a step-up), else `scopes`, else the resource metadata's `scopes_supported`, else none. When a token response omits `scope`, the grant keeps the requested scope.

Mix-up defence (RFC 9207): a server that states `authorization_response_iss_parameter_supported` must return `iss`, and a client the server does not hold alone (a configured client or a client metadata document) is used only with a server that states it. A configured `client_id` in the discovered form needs `issuer`, which pins the authorization server: a login that finds another is refused, so the client and its secret are never presented elsewhere. The pin also applies to pending logins and stored grants after reconfiguration. If a token endpoint rejects a public client, the instance skips that client on a later step-up while it remembers the rejection.

Known limit: an authorization server that states no `iss` support is still used with a client registered with it alone (the 2025-03-26 back-compat path needs this), so the RFC 9207 defence does not cover a server that relays a registration it proxies.

### Access-token verifier

The verifier judges RFC 9068 JWT access tokens (`typ` `at+jwt` or `application/at+jwt`). The token's `iss` must equal `issuer` exactly, and its signature must verify under a key of the set at `jwks_url`. The set is fetched at open (an unreachable server at boot is a warning, not a refusal), on each refresh every `jwks_ttl_secs`, and when a token names a key id the set does not hold. The answer states the token's subject, its `client_id` and `scope` when the token carries them, and the verdict facts: its audience as the opaque text of `aud` (one audience within the reportable length bound; a token naming several, or one whose audience exceeds the bound, states none), whether it is sender-constrained, and its expiry. A NumericDate need not be an integer (RFC 7519): a fractional `exp` is rounded down, `nbf` up, and a DPoP proof's `iat` down.

A token whose `cnf` names a `jkt` (RFC 9449 DPoP) is accepted only under the `DPoP` scheme with exactly one valid `DPoP` proof for this method and `https` URL, signed by the key the token is bound to, no older than 5 minutes and no more than 1 minute ahead, carrying the token's `ath`; the proof's `jti` is single use. The same token presented as a bearer or without its proof is refused, as is an unbound token under `DPoP` and any other confirmation method. Busbar strips both carriers (`Authorization`, `DPoP`) from every upstream request. Tokens Busbar issues are judged by core and never reach this plugin. A verifier refuses outbound calls and logins; an outbound binding answers every verification "not mine".

## Security

- **Fail closed.** A missing required setting, or a blank, mistyped or unknown one, refuses the instance at config (unread legacy shared keys are dropped instead). At open the plugin reads a `jwt-bearer` or `oauth-client-credentials` credential once and refuses, without echoing it, a malformed `client_id:client_secret` pair or a value that is not usable service-account JSON (`client_email`, `token_uri`, PEM or base64 key encoding). The host checks the RSA key structure when it signs; `token-exchange` and `caller-connection` credentials are not checked at open.
- **Transport.** Every configured endpoint (and a service account's own `token_uri` when no `token_uri` setting overrides the dial target; with an override, the account's value is only the assertion audience and must be non-blank) must be `http(s)` with no userinfo; plaintext `http` is refused unless the host is `localhost` or a loopback literal (127.0.0.0/8, `::1`, IPv4-mapped loopback). `client_id_metadata_document` is `https` only. Every discovered URL follows the same rules.
- **Egress.** Busbar's connector performs every dial. Configured token endpoints are in the `provider` egress class. A discovered connection's metadata reads (resource and authorization server), dynamic client registration, code exchange and refresh, and a verifier's key set are in the `open-web` class. Busbar never dials the discovered authorization endpoint: the plugin returns the authorization URL for the caller's browser to visit. A private or loopback destination is refused by the host's destination guard unless the instance lists the origin under its core-owned `private_reach`, or `outbound.block_private_addresses` is `false`. Cloud metadata destinations, IPv4 and IPv6 link-local included, are refused in every class and nothing admits them. See Busbar's [configuration reference](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md).
- **Credentials.** The plugin keeps only the secret handle and reads the value per call, with one exception: a discovered connection using a confidential client carries that client's resolved secret in its sealed login state and in the caller's stored grant, and refreshes with the grant's copy. Minted tokens are held in secure buffers. Minted bearer fields keep their sensitive flag and secure-connection requirement through the host. The crate is `#![forbid(unsafe_code)]`.
- **Signed delivery.** Dropped-in tarballs are verified against Busbar's release key: [verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md), [plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Upgrading older settings

The plugin converts its own older settings on open; see the [1.6 migration guide](https://getbusbar.com/docs/migration-1-6/) for the rest of the config.

- An older binding carried `token_url`, `token_uri`, `scope` and `subject` whatever its style. A style that does not read one of these drops it, logging one line per key. A flat settings map with no `style` is refused.
- An older `jwt-bearer` credential that names a key file is converted on the first boot of the upgrade. Busbar's migration marks the credential as carrying its legacy value, and only a marked credential is classified: trailing CR/LF removed; text that starts with `{` after any leading whitespace is an inline key and stays as written; empty text is refused "credential: empty"; other text that is not UTF-8 is refused; any other text becomes `{file: <path>}` with the path exactly as written. The converted config is written back and Busbar restarts; until then the instance refuses every mint with "credential: converted to a file reference; restart to load it". An unmarked credential is never converted: one that does not parse as service-account JSON is refused "credential: service-account JSON is invalid: not a service-account key" at open, and a blank `client_email`, an invalid `token_uri` or a bad key encoding gets its own refusal.

## Conformance and testing

[`testing/conformance/cases.toml`](testing/conformance/cases.toml) drives the built image through Busbar's conformance runner: the describe items (error catalog, endpoint positions), open and check refusals, settings migration, egress classes, and the caller-connection login, including RFC 9207 issuer checks and provider error mapping. [`auth-oauth-plugin/tests/wire_golden.rs`](auth-oauth-plugin/tests/wire_golden.rs) records the wire exchange against [`wire_golden.txt`](auth-oauth-plugin/tests/wire_golden.txt).

## Build

```bash
cargo build --release -p busbar-auth-oauth-plugin --features dropped-in
```

The `dropped-in` feature exports the `busbar_plugin` symbol for the droppable `cdylib`. It is off by default so a Busbar build that links this crate carries no symbol.

## Tests

```bash
cargo test --workspace --locked
```

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
