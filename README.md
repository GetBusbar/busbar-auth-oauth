<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-oauth

First-party signed kind:auth plugin cdylib: the oauth auth, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `oauth` | `busbar-auth-oauth-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-auth-oauth` provides four outbound OAuth styles through the `oauth` auth module. Three mint a bearer from a credential configured for the binding. The `oauth-connection` style presents the caller's own OAuth grant.

## Config

| Style | Credential | Plugin settings |
|---|---|---|
| `jwt-bearer` | Service-account JSON containing `client_email` and a PKCS#8 RSA `private_key` | `token_uri?`, `scope?`, `subject?`, `max_response_bytes?` |
| `oauth-client-credentials` | `client_id:client_secret` | `token_url`, `scope?`, `max_response_bytes?` |
| `oauth-token-exchange` | Busbar's subject token | `token_url`, `resource`, `subject_token_type?`, `max_response_bytes?` |
| `oauth-connection` | None (public client) | `issuer`, `resource`, `client_id`, `redirect_uri`, `authorization_endpoint`, `token_endpoint`, `scopes?`, `max_response_bytes?` |

`jwt-bearer` uses the Google service-account profile of RFC 7523 with RS256 and the `iss`, `aud`, `iat`, `exp` and `scope` claims. The default scope is `https://www.googleapis.com/auth/cloud-platform`. It includes `sub` only when `subject` is configured. The host resolves key files through `api_key: {file: <path>}` and passes the JSON to the plugin. At `open`, the plugin checks the service-account fields and decodes `private_key` from a PEM block with matching `PRIVATE KEY` boundaries. It also accepts bare standard-base64 PKCS#8 DER for compatibility with 1.5.5. The host signer checks the decoded RSA key when it signs an assertion. The credential's own `token_uri` supplies the assertion audience and must be nonblank when present. By default it also supplies the dial target and must be a fragment-free HTTP or HTTPS URL. With a separate dial target configured in `settings.token_uri`, the credential may use an opaque audience.

Client credentials use RFC 6749 section 4.4. An omitted scope leaves the request unscoped. Token exchange uses RFC 8693 with the configured `resource`. When a request supplies a scope and the issuer reports the granted scope, the grant must contain only requested permissions. `subject_token_type` defaults to `urn:ietf:params:oauth:token-type:access_token`.

`oauth-connection` uses the authorization code flow with PKCE so each caller can consent to the upstream authorization server. Configure the upstream connection and register its callback URI with the authorization server. The pinned host builds the callback from its public URL and the path in `redirect_uri`. The plugin uses that host-provided URI for both authorization and code exchange. The browser uses the fragment-free HTTP or HTTPS `authorization_endpoint`, which may include extension query parameters. The plugin applies the same URL grammar to `token_endpoint`. For a native caller connection, the host fetches `token_endpoint` under its default verified TLS policy and requires HTTPS. Keep the login fields (`response_type`, `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`, and `resource`) out of the authorization query. The callback reads the authorization response from its query. Omit `response_mode` or supply a single `response_mode=query`. The pinned host supplies no per-login scope. Set `scopes` on the connection, or use one fixed `scope` query parameter when `scopes` is empty. For other ABI callers, a nonblank login scope overrides `scopes` and conflicts with a fixed `scope` parameter. Omit `credential` for this public client. For `oauth-connection`, the pinned host reads the verified caller’s stored grant for this upstream on each presentation. The plugin reuses the access token while it is live and meets the minimum lifetime supplied on that call. The pinned host supplies zero on this caller-grant route, so an existing access token is refreshed on expiry. A successful refresh reports the new token’s full lifetime and returns an updated grant that the host stores before presentation. The pinned host can store up to 65,488 bytes of serialized grant, including the access token, refresh token, expiry and scope. If the issuer rotates a refresh token and the replacement grant exceeds this limit, the caller may need to connect again. When the issuer omits `expires_in`, the plugin uses one hour. It refreshes the grant once the access token expires or falls below that minimum. The caller must connect again if the grant is missing, if the grant needs refreshing and has no refresh token, or if the authorization server rejects the refresh token as invalid.

For native caller connections, core requires the plane instance to have a public URL and `auth.signing_key` to resolve to at least 32 bytes. Core uses these to create `StoreConnections` and mount the registered callback route.

`max_response_bytes` caps token and key-set response bodies. It defaults to 256 KiB and accepts 1024 through 1048576 bytes. The pinned host's native upstream connection uses the default. Direct ABI callers can set the cap for `oauth-connection`. For the three shared binding styles, set it on an explicit named auth instance. Named instances have no native caller-connection callback. The pinned host also fits the body, response headers and record framing into a 1 MiB buffer, so a response can hit the host limit below the configured body cap.

Blank values are refused by name. Settings with the wrong type can yield a generic configuration-shape error. Unknown keys are refused. At `open`, each legacy shared key (`token_url`, `token_uri`, `scope`, `subject`) that the configured style does not read is dropped with an INFO migration note.

For `jwt-bearer`, `oauth-client-credentials`, and `oauth-token-exchange`, the host caches minted credentials per binding and upstream. Token exchange also keys its cache by scope. A request with no cached token waits for a mint. While a cached token is still live, a request can trigger a refresh and continue with that token. Once the cached token expires, requests wait for a replacement or receive the cached failure while that key is backing off. The host’s `auth.outbound` settings control the mint interval and maximum hold time. A token response may carry a `Retry-After` delay for the host’s retry policy. Minted bearer fields retain their sensitive flag and secure-connection requirement through the host.

## Access-token verifier

An instance configured as `{verify: {issuer, jwks_url, jwks_ttl_secs?, max_response_bytes?}}` judges the access tokens one external authorization server issues (RFC 9068 JWT access tokens, `typ` `at+jwt`). It takes no `style`, `credential` or `settings`. The token's `iss` must equal `issuer` exactly. Its signature must verify under a key of the set at `jwks_url`. The verifier fetches that set at open and when the host requests a refresh. A token naming an unknown key ID can trigger a host refresh subject to its cooldown. A successful refresh reports `jwks_ttl_secs` (default 3600) as the suggested time until the next refresh. The pinned host handles unknown-key refreshes and does not schedule a periodic fetch from that suggestion. A token that omits its key ID must match exactly one candidate key by algorithm. The verifier returns the token’s `sub` verbatim as the caller subject. For native caller connections, the pinned host keys grants by plane plugin, plane instance, subject, and upstream. Issuers accepted on the same plane and upstream must agree on which caller each subject ID identifies. The answer also states the token’s expiry, includes `client_id` and `scope` when their claims are strings, and reports a sender constraint when the token is bound. It reports an audience fact when `aud` is a string or a one-element string array, and that string is at most 512 bytes. The fact preserves the audience text as written.

The plugin’s `verify` ABI supports external DPoP (RFC 9449). For a token whose `cnf` names a `jkt`, it requires the `DPoP` scheme with exactly one valid `dpop` proof for this method and `https` URL, signed by the key the token is bound to, no older than 5 minutes and no more than 1 minute ahead, carrying the token's `ath`. The verifier returns a `REPLAY` claim for the proof’s key thumbprint and `jti`. A host invoking the ABI directly must claim it atomically before admitting the request and refuse reuse for the returned lifetime. The same token presented as a bearer, or without its proof, is refused, as is an unbound token under `DPoP` and any other confirmation method. On the pinned host’s native DATA path, core’s own issuer handles DPoP before the verifier chain, so native DPoP is limited to Busbar-issued tokens. Core also judges Busbar-issued bearer tokens.

## Token endpoint egress

Configured token and authorization endpoints require HTTPS, with HTTP allowed for loopback only. Token requests declare the `provider` egress class. The host checks the destination and applies the selected route’s permissions. A provider’s `allow_private: true` applies only to its own configured origin. The host ignores the legacy global `advanced.allow_destinations` list and always refuses cloud metadata and link-local destinations. The verifier fetches its public key set in the `open-web` class, which requires HTTPS.

## Differences from 1.5.5

- A 1.5.5 `jwt-bearer` credential that names a key file is converted on the first boot of the upgrade. The boot's config migration marks the binding's credential as carrying its 1.5.5 value. To classify a marked credential, the plugin strips trailing CR/LF and checks whether the first non-whitespace character is `{`. Inline JSON keeps its original bytes. An empty value after stripping CR/LF is refused with `credential: empty`. Other nonempty UTF-8 text becomes `{file: <path>}` with leading characters and spaces preserved. Busbar writes the converted config back and restarts. Until then, the instance refuses every mint with `credential: converted to a file reference; restart to load it`. After restart, the file secret follows symlinks and reads regular files. The resolved credential and the host’s record framing must fit a 1 MiB buffer for the plugin to receive it. The plugin validates unmarked credentials in their original form at `open`. It refuses malformed client-credential pairs and service-account JSON or PEM errors without echoing the credential.

- The host checks a cached bearer’s expiry before returning it. Its configurable mint interval defaults to five seconds per cache key. It can serve a still-live bearer during a refresh and shares one in-flight mint among requests for a missing or expired value.

## Build

The `candidate` tag in `.busbar-ref` selects the host. CI resolves it and updates the SDK revision. The checked-in SDK pin is recorded in `Cargo.toml` and `Cargo.lock`. At that pin the development loader admits images with matching wire fingerprints. Release-engine admission requires a promoted contract, and that revision has no promoted auth contract.

```bash
cargo build --release --locked -p busbar-auth-oauth-plugin --features dropped-in
```

## Tests

The integration suites exercise the linked `PLUGIN`. Nextest runs each test in its own process. On Linux the credential wipe tests require jemalloc to keep freed pages mapped.

```bash
_RJEM_MALLOC_CONF=dirty_decay_ms:-1,muzzy_decay_ms:-1 cargo nextest run --locked --workspace --all-features
```

## License

Apache-2.0. See [LICENSE](LICENSE).
