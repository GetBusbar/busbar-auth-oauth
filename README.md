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

| Style | Credential | Settings |
|---|---|---|
| `jwt-bearer` | Service-account JSON containing `client_email` and a PKCS#8 RSA `private_key` | `token_uri?`, `scope?`, `subject?`, `max_response_bytes?` |
| `oauth-client-credentials` | `client_id:client_secret` | `token_url`, `scope?`, `max_response_bytes?` |
| `oauth-token-exchange` | Busbar's subject token | `token_url`, `resource`, `subject_token_type?`, `max_response_bytes?` |
| `oauth-connection` | None (public client) | `issuer`, `resource`, `client_id`, `redirect_uri`, `authorization_endpoint`, `token_endpoint`, `scopes?`, `max_response_bytes?` |

`jwt-bearer` uses the Google service-account profile of RFC 7523 with RS256 and the `iss`, `aud`, `iat`, `exp` and `scope` claims. The default scope is `https://www.googleapis.com/auth/cloud-platform`. It includes `sub` only when `subject` is configured. The host resolves key files through `api_key: {file: <path>}` and passes the JSON to the plugin. The plugin checks the service-account fields and decodes the PEM at `open`. The host signer checks the decoded RSA key when it signs an assertion. A host-judged `token_uri` selects the dial target. The credential's own `token_uri` remains the assertion audience.

Client credentials use RFC 6749 section 4.4. An omitted scope leaves the request unscoped. Token exchange uses RFC 8693, binds the result to `resource`, and caches each request's scope separately. `subject_token_type` defaults to `urn:ietf:params:oauth:token-type:access_token`.

`oauth-connection` uses the authorization code flow with PKCE so each caller can consent to the upstream authorization server. Configure the callback URI that Busbar serves for `redirect_uri`, and provide HTTP or HTTPS URLs for both endpoints. Omit `credential` for this public client. Busbar reuses the caller's stored access token while it is live and meets the host's refresh-ahead minimum. A successful refresh reports the new token’s full lifetime to the host. When the issuer omits `expires_in`, the plugin uses one hour. It refreshes the grant once the access token expires or falls below that minimum. The caller must connect again if the grant is missing, if the grant needs refreshing and has no refresh token, or if the authorization server rejects the refresh token as invalid.

`max_response_bytes` defaults to 256 KiB and accepts 1024 through 1048576 bytes. Blank values are refused by name. Settings with the wrong type can yield a generic configuration-shape error. Unknown keys are refused. At `open`, each legacy shared key (`token_url`, `token_uri`, `scope`, `subject`) that the configured style does not read is dropped with an INFO migration note.

Scheduled styles refuse a request before the first token is available and refresh ahead of expiry, with a maximum refresh interval of 24 hours and a minimum of 5 seconds between mints. A token is never presented at or past its expiry: a request that finds it expired waits for the refresh, which is brought forward (after a host suspend, for example), or fails at once when the refresh has failed and is backing off. Token exchange mints on demand and backs off after a failed exchange (30 seconds, or the endpoint's `Retry-After` up to 300 seconds); while one scope backs off an outage of the token endpoint, a request for a scope not yet exchanged fails at once instead of reaching the endpoint. Minted bearer fields retain their sensitive flag and secure-connection requirement through the host.

## Access-token verifier

An instance configured as `{verify: {issuer, jwks_url, jwks_ttl_secs?, max_response_bytes?}}` judges the access tokens one external authorization server issues (RFC 9068 JWT access tokens, `typ` `at+jwt`). It takes no `style`, `credential` or `settings`. The token's `iss` must equal `issuer` exactly. Its signature must verify under a key of the set at `jwks_url` (fetched at open, again every `jwks_ttl_secs`, default 3600, and when a token names a key id the set does not hold). A token that omits its key ID must match exactly one candidate key by algorithm. The answer states the token's subject, `client_id`, `scope`, sender constraint and expiry. It reports an audience fact when `aud` is a string or a one-element string array, and that string is at most 512 bytes. The fact preserves the audience text as written.

A token whose `cnf` names a `jkt` (RFC 9449 DPoP) is accepted only under the `DPoP` scheme with exactly one valid `dpop` proof for this method and `https` URL, signed by the key the token is bound to, no older than 5 minutes and no more than 1 minute ahead, carrying the token's `ath`; the proof's `jti` is single use. The same token presented as a bearer, or without its proof, is refused, as is an unbound token under `DPoP` and any other confirmation method. Tokens Busbar issues are judged by core and never reach this plugin.

## Token endpoint egress

Both token endpoint needs are in the `provider` egress class, the class of a dial to an upstream data source. A token endpoint on a private, loopback, link-local or other non-public address is refused by the host connector unless `advanced.allow_destinations` names it (an in-cluster identity provider, for example); once named, it mints, over `http` as well as `https`. A public endpoint needs no entry.

## Differences from 1.5.5

- A 1.5.5 `jwt-bearer` credential that names a key file is converted on the first boot of the upgrade. The boot's config migration marks the binding's credential as carrying its 1.5.5 value. To classify a marked credential, the plugin strips trailing CR/LF and checks whether the first non-whitespace character is `{`. Inline JSON keeps its original bytes. An empty value after stripping CR/LF is refused with `credential: empty`. Other nonempty UTF-8 text becomes `{file: <path>}` with leading characters and spaces preserved. Busbar writes the converted config back and restarts. Until then, the instance refuses every mint with `credential: converted to a file reference; restart to load it`. After restart, the file secret follows symlinks and reads regular files up to 16 MiB − 64 bytes (4 MiB in 1.5.5). The plugin validates unmarked credentials in their original form at `open`. It refuses malformed client-credential pairs and service-account JSON or PEM errors without echoing the credential.

- A scheduled style (`jwt-bearer`, `oauth-client-credentials`) never presents a token at or past its expiry (RFC 6750 §3.1). 1.5.5 presented the cached bearer whatever its expiry until a refresh landed, so after a host suspend, or while refreshes failed past expiry, it sent an expired token and the upstream answered 401. Now a request that finds the token expired waits while the refresh is brought forward (no sooner than 5 seconds after the last mint), and fails closed at once, naming the expired token, when that refresh has failed; the 30-second retry after a failed mint is unchanged.
- A scheduled style re-mints no more often than once every 5 seconds. 1.5.5 re-minted a token of `expires_in` 1 or 2 about once a second (half its life, at least 1 second), so a provider issuing very short tokens drove a tight mint loop. Such a provider still mints and its token is presented while it lives; a request after it expires waits for the next mint. A token living 10 seconds or more keeps 1.5.5's schedule exactly.

## Build

```bash
cargo build --release --locked -p busbar-auth-oauth-plugin --features dropped-in
```

## Tests

The integration suites exercise the linked `PLUGIN`. Use Nextest to run each test in its own process.

```bash
cargo nextest run --locked --workspace --all-features
```

## License

Apache-2.0. See [LICENSE](LICENSE).
