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

## HTTP server (`crates/server`)

axum server wiring the three crates above: `/authorize` (sign-in form, code bound to
PKCE `S256`), `/token` (code exchange, refresh), `/userinfo`, `/revoke` (RFC 7009),
`/jwks` and `/.well-known/openid-configuration`. Every token is issued through the
proved model: `Login` must be authorized, and the ranks in the token are those the
model records. Revoking, deleting an account or disabling an application takes effect
at once on `/userinfo` and on refresh.

Following RFC 9700: errors about the client or the redirect URI are shown, never
redirected; `iss` in every authorization response (RFC 9207); a replayed code revokes
what it issued; refresh tokens rotate and reuse of a spent one revokes the whole
family; repeated parameters are refused; Argon2id passwords with equal work for
unknown logins; a sign-in form is dropped after five wrong passwords; `no-store`,
CSP and anti-framing headers.

State is a journal of events applied by a single function, live and on replay, so
the state rebuilt after a restart is the state before it; for the authorization model
the journal is a trace of `(actor, action)` steps, the object the confinement theorem
speaks about. With a database (SQLite, WAL, `synchronous=FULL`, file mode 0600) a
request is answered only once its events are on disk; snapshots compact the journal.
Nothing secret is stored: codes, refresh tokens and sign-in requests are kept as
SHA-256 digests, signed tokens are never stored. Every end-to-end test runs on a
database and finally checks that the state rebuilt from it equals the live state.

```
server gen-key signing.key
printf %s 'password' | server hash-password
server run config.json
```

## Build and test

```
cd proofs && lake build && lake build difftest && cd ..
cargo test --workspace
AUTHZ_DIFF_CASES=1000000 cargo test --release -p authz --test differential
```

## License

Apache License 2.0, see `LICENSE`.
