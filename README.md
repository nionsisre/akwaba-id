# Self-hosted OpenID Connect provider with a proved authorization model

Work in progress, not ready for use.

A multi-tenant identity provider written in Rust whose authorization decisions are
specified and proved in Lean 4, then checked against the running code.

## What is proved (`proofs/`)

The model covers accounts scoped to the operator or to one organization, account
levels, application role ranks, invitations, role grants and revocations, enabling
applications per organization, account deletion, token revocation and sign-in.
For every role policy:

| Theorem | Meaning |
|---|---|
| `default_deny` | No administrative action without the permission it requires |
| `invite_no_escalation` | Nobody invites above their own level |
| `role_confined`, `admin_confined` | An organization account acts only inside its organization, never on a more powerful account, never grants a rank above its own |
| `confinement` | Over any sequence of requests by accounts of one organization, nothing outside that organization changes: no outside account, role or token appears, moves or disappears |
| `delete_complete`, `revoke_complete` | A deleted account leaves no account, role or token behind |
| `login_sound`, `claims_sound`, `claims_gated` | A token belongs to the account that signed in and carries only ranks it holds on the requested application, none if the organization has not enabled it |

Lean core only (no Mathlib), no `sorry`, no warning; the theorems depend only on
the standard axioms `propext` and `Quot.sound`. `proofs/Authz/Examples.lean` replays
a classic multi-tenant flaw (administration routes guarded only by authentication):
every attack is refused, checked by the Lean kernel.

## How the code is tied to the proofs

`crates/authz` is a line by line port of the Lean model. `crates/authz/tests/differential.rs`
draws random states, accounts, policies and requests, and compares every Rust answer
(decision, resulting state, token claims) with the compiled Lean model
(`proofs/Difftest.lean`). One million cases agree; the harness catches each of five
deliberately injected faults. This follows the verification-guided approach used
for the Cedar policy language.

## Protocol core (`crates/oidc-core`)

PKCE with `S256` only (constant-time check, RFC 7636 test vector), single-use
authorization codes bound to client, account, redirect URI and challenge, replay
reported for revocation, exact redirect URI matching (RFC 9700).

## Signed tokens (`crates/tokens`)

EdDSA over Ed25519 (RFC 8037) through `ed25519-dalek` and `jsonwebtoken`, key
identifiers as JWK thumbprints (RFC 7638, RFC 8037 test vectors), key rotation with
retired keys kept for verification, JWK Set and OpenID discovery document. Verification
pins the algorithm, issuer and audience and requires `exp`; forged payloads, `alg: none`
and foreign keys are refused.

## Build and test

```
cd proofs && lake build && lake build difftest && cd ..
cargo test --workspace
AUTHZ_DIFF_CASES=1000000 cargo test --release -p authz --test differential
```

## License

Apache License 2.0, see `LICENSE`.
