# akwaba-id-oidc

Protocol core of the OpenID Connect authorization code flow used by [Akwaba ID](https://github.com/nionsisre/akwaba-id), independent of any web framework.

- PKCE (RFC 7636), method `S256` only; `plain` is refused (`verify_pkce_s256`, `s256_challenge`).
- Redirect URIs compared by exact string equality with a registered value (RFC 9700).
- Authorization codes: random, short lived, bound to client, account, redirect URI and PKCE challenge, redeemable once. A second redemption is reported as a replay, so that the caller revokes what the first one issued (RFC 9700, 4.5).

Used by [`akwaba-id-server`](https://crates.io/crates/akwaba-id-server). License: Apache-2.0.
