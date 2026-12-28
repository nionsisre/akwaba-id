# akwaba-id-tokens

Signed tokens, signing keys and published metadata for [Akwaba ID](https://github.com/nionsisre/akwaba-id).

- Signing with EdDSA over Ed25519 (RFC 8037), ES256 (RFC 7518) or RS256, or, resistant to quantum computers, ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204). No home-made cryptography: the crate only arranges keys, claims and documents on top of established libraries.
- Key identifiers as JWK thumbprints (RFC 7638), key rotation with retired keys kept in the JWKS until removed, and the OpenID discovery document.
- Verification pins the algorithm to the key named by `kid` and checks issuer, audience and expiry, including for ID tokens of external providers.

Used by [`akwaba-id-server`](https://crates.io/crates/akwaba-id-server). License: Apache-2.0.
