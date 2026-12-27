<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/out/svg/akwaba-id-logo-dark.svg">
  <img alt="Akwaba ID" src="design/out/svg/akwaba-id-logo.svg" height="96">
</picture>

### The identity provider whose authorization is proved.

Self-hosted OpenID Connect, written in Rust, with a multi-tenant authorization model<br>
specified and proved in Lean 4, then checked against the running code.

[![License](https://img.shields.io/badge/license-Apache--2.0-C2512E?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024-1E1A17?style=flat-square&logo=rust)](Cargo.toml)
[![Lean 4](https://img.shields.io/badge/proved%20in-Lean%204-1E1A17?style=flat-square)](proofs/)
[![Theorems](https://img.shields.io/badge/theorems-54%2C%200%20sorry-C2512E?style=flat-square)](proofs/)
[![OpenID Connect](https://img.shields.io/badge/OpenID-Connect-1E1A17?style=flat-square&logo=openid)](https://openid.net/connect/)
[![Version](https://img.shields.io/badge/version-1.0.1-E0714C?style=flat-square)](CHANGELOG.md)
[![crates.io](https://img.shields.io/badge/crates.io-akwaba--id--server-1E1A17?style=flat-square&logo=rust)](https://crates.io/crates/akwaba-id-server)
[![OpenID conformance](https://img.shields.io/badge/OpenID%20conformance-Basic%20%26%20Config%20OP-1E1A17?style=flat-square)](#status-and-roadmap)

[Why](#why-akwaba-id) · [Features](#features) · [Quick start](#quick-start) · [Architecture](#architecture) · [Roadmap](#status-and-roadmap) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/console-accounts-dark.png">
  <img alt="The administration console" src="docs/images/console-accounts-light.png" width="860">
</picture>

</div>

<br>

*Akwaba* means *welcome* in Baoulé, the greeting heard all over Côte d'Ivoire.

## Why Akwaba ID

The worst flaws of multi-tenant systems are rarely broken cryptography. They are broken
authorization: an administrator of one customer who can reach another, a role granted
above the granter's own, a deleted account whose tokens still work. Identity providers
test these rules; Akwaba ID **proves** them.

- **The rules are theorems.** Who may invite, grant, revoke, delete or sign in is a
  model written in Lean 4, with 54 theorems: no escalation, confinement of every
  organization, complete deletion and revocation, tokens that carry only what the model
  grants, no account taken over through an external identity, no directory group giving
  more than the administrator it acts for. No `sorry`, no axiom beyond Lean's standard ones.
- **The code is the model.** The Rust authorization crate is a line by line port, compared
  with the compiled Lean model on a million random cases. Every request the server
  accepts goes through it, and the server's state is a journal of the model's steps.
- **No shared secrets.** Applications can authenticate with their own keys
  (`private_key_jwt`), bind their tokens to a key (DPoP) so a stolen token is useless, and
  call each other on a user's behalf (token exchange), each step decided by the model.
- **Small and auditable.** One binary, one SQLite file, about 6,400 lines of Rust, no
  JavaScript on the sign-in page, cryptography from vetted RustCrypto crates.

## Features

| Area | What you get |
|---|---|
| **Protocols** | OpenID Connect authorization code flow with PKCE `S256`, discovery, JWKS, userinfo, refresh token rotation with reuse detection, revocation (RFC 7009), `iss` in responses (RFC 9207), RFC 9700 hardening |
| **Passkeys** | WebAuthn sign-in with fingerprint, face or device PIN, user verification required, only public keys stored, counters checked against cloned authenticators, `amr` in ID tokens; added from the console with the current password |
| **Two-step sign-in** | Authenticator apps (TOTP, RFC 6238) after the password, secrets encrypted under a vault-sealed key, each code once, ten single-use recovery codes, per-account attempt limit, `amr` `otp` and `mfa` |
| **External providers** | Sign-in through Google, Microsoft Entra ID, GitLab, Okta, Keycloak or any OpenID Connect provider, and GitHub (OAuth, the account's number as identity), as a client with PKCE `S256`, `nonce`, `state` bound to the browser and ID tokens checked against the provider's keys (RS256, ES256, EdDSA); an external identity opens only the account that linked it, from the console with its password; the second step still applies |
| **SAML 2.0** | Identity provider for applications that speak SAML only (Web Browser SSO, HTTP-Redirect and HTTP-POST): assertions signed with RSA-SHA256, written directly in canonical form and checked in CI by `xmlsec1`; no XML signature is ever verified, requests are read without DTD and answered at the provider's registered address only; signing in is the model's `Login` |
| **Directories** | Passwords checked by Active Directory, OpenLDAP, FreeIPA or 389 DS, by a bind over LDAPS or StartTLS (rustls, AWS-LC): UPN or DN template, or search by a service account, inputs escaped (RFC 4514, 4515), empty passwords never sent; accounts and roles optionally provisioned from the person's groups, as requests of an administrator account the model authorizes |
| **Consent** | Third-party applications ask the person before their first sign-in, scope by scope; remembered, listed and withdrawn from the console; `prompt=consent`, `consent_required`; `userinfo` releases claims by the token's scopes |
| **Account recovery** | Address confirmation and password reset by mail (SMTP over TLS), single-use links bound to the address, same answer whether or not an account exists, signed out everywhere after a reset |
| **Single sign-on** | Browser sessions (`__Host-` cookie, only its SHA-256 stored), `prompt=none` and `prompt=login`, `max_age`, `auth_time` and `sid` in ID tokens, RP-Initiated Logout with confirmation when the request does not prove the session, sessions ended with the account's tokens |
| **Client authentication** | Public clients, `client_secret_basic`, `private_key_jwt` (RFC 7523, with the 7523bis audience rule) |
| **Sender-constrained tokens** | DPoP (RFC 9449) for access and public clients' refresh tokens |
| **Delegation** | Token exchange (RFC 8693) with the `act` chain, through the model |
| **Multi-tenancy** | Organizations, account levels, per-application role ranks, applications enabled per organization |
| **Signing** | EdDSA (Ed25519), ES256, or post-quantum ML-DSA-44/65/87 (FIPS 204); RFC 7638 key ids, rotation across algorithms |
| **Secrets at rest** | Built-in vault: XChaCha20-Poly1305 envelope, Argon2id passphrase slots, keys bound to their purpose |
| **Administration** | Web console (Vue), command line client, JSON API, all decided by the model, applications included: registration, settings, secret rotation, retirement |
| **Sign-in page** | Twelve languages including Arabic (right to left), dark mode, WCAG 2.2 AA contrast, server-rendered, works without JavaScript |
| **Operations** | `/health`, Prometheus `/metrics`, JSON access log without queries or identifiers, per-login backoff and per-address rate limits, online verified backups, hardened systemd unit and distroless image |
| **Storage** | SQLite journal (WAL, `synchronous=FULL`), state rebuilt by replay, nothing secret stored |

<table>
  <tr>
    <td><img alt="Sign-in page in English" src="docs/images/signin-en-light.png" width="260"></td>
    <td><img alt="Sign-in page in Arabic" src="docs/images/signin-ar-light.png" width="260"></td>
    <td><img alt="Sign-in page in Japanese, dark mode" src="docs/images/signin-ja-dark.png" width="260"></td>
  </tr>
</table>

## Quick start

Three ways to run it: install the binary from crates.io, run the published Docker image,
or build from this repository. Each gives the same `akwaba-id` binary.

### From crates.io

The server is published as [`akwaba-id-server`](https://crates.io/crates/akwaba-id-server),
which installs the `akwaba-id` binary. It needs a recent stable Rust and a C compiler (for
AWS-LC); `--locked` builds with the exact dependency versions that were tested.

```sh
cargo install akwaba-id-server --locked
akwaba-id gen-key signing.key                   # Ed25519 signing key, mode 0600
printf %s 'choose a long password' | akwaba-id hash-password
curl -fsSLO https://raw.githubusercontent.com/nionsisre/akwaba-id/v1.4.0/examples/config.json
# paste the hash into "password_hash"
akwaba-id run config.json
```

To upgrade, run `cargo install akwaba-id-server --locked` again. The building blocks are
published too, for use as libraries:

| Crate | What it holds |
|---|---|
| [`akwaba-id-authz`](https://crates.io/crates/akwaba-id-authz) | the authorization model, line by line port of the Lean model |
| [`akwaba-id-oidc`](https://crates.io/crates/akwaba-id-oidc) | PKCE, single-use authorization codes, exact redirect URI matching |
| [`akwaba-id-tokens`](https://crates.io/crates/akwaba-id-tokens) | signed tokens (EdDSA, ES256, RS256, ML-DSA), key rotation, JWKS, discovery |
| [`akwaba-id-server`](https://crates.io/crates/akwaba-id-server) | the HTTP server, journal, vault, sign-in pages, console and command line |

### From source

```sh
cargo build --release
B=target/release/akwaba-id

$B gen-key signing.key                          # Ed25519 signing key, mode 0600
printf %s 'choose a long password' | $B hash-password
cp examples/config.json config.json             # paste the hash into "password_hash"
$B run config.json
```

Then open <http://127.0.0.1:8484/console/> and sign in as `admin`. The discovery
document is at `/.well-known/openid-configuration`. For production (TLS proxy,
monitoring, backups, key rotation), see [docs/OPERATIONS.md](docs/OPERATIONS.md).

To keep the signing key encrypted, create a vault first and seal the key in it:

```sh
$B vault init vault.json < passphrase.txt
$B gen-key signing.key --vault vault.json < passphrase.txt
```

### With Docker

Each version is published as a multi-platform image (`linux/amd64`, `linux/arm64`):
`ghcr.io/nionsisre/akwaba-id`, tagged `1.4.0`, `1.4`, `1` and `latest`. It holds the
server only, runs as an unprivileged user, and keeps its state in `/var/lib/akwaba-id`.

```sh
I=ghcr.io/nionsisre/akwaba-id:1
docker volume create akwaba
docker run --rm -v akwaba:/var/lib/akwaba-id $I gen-key /var/lib/akwaba-id/signing.key
HASH=$(printf %s 'choose a long password' | docker run --rm -i $I hash-password)
jq --arg h "$HASH" '.bind = "0.0.0.0:8484"
  | .signing_key = "/var/lib/akwaba-id/signing.key"
  | .database = "/var/lib/akwaba-id/akwaba-id.sqlite"
  | .accounts[0].password_hash = $h' examples/config.json > config.json

docker run -d --name akwaba-id --read-only --restart unless-stopped \
  -p 127.0.0.1:8484:8484 -v akwaba:/var/lib/akwaba-id \
  -v "$PWD/config.json:/etc/akwaba-id/config.json:ro" $I
```

The console is then at <http://127.0.0.1:8484/console/>, as above. The image has no shell:
probe `GET /health` from the orchestrator. Behind a TLS proxy, set `issuer` to the public
`https://` address and `trusted_proxies` (see [docs/OPERATIONS.md](docs/OPERATIONS.md)).
CI runs these same steps on every change. Each image carries its build provenance:

```sh
gh attestation verify oci://ghcr.io/nionsisre/akwaba-id:1.4.0 -R nionsisre/akwaba-id
```

## Architecture

```
proofs/            Lean 4 model and its 54 theorems, plus the differential test driver
crates/authz       the model in Rust, line by line, compared with Lean on random cases
crates/oidc-core   authorization codes, PKCE, redirect URI rules
crates/tokens      signed tokens, keys, client assertions and DPoP proofs
crates/server      HTTP server, journal, vault, sign-in pages, console, command line
console/           source of the administration console (Vue, TypeScript)
fuzz/              fuzz targets for the whole server and for token verification
deploy/            systemd unit, container image, backup script
docs/              operations guide
```

## Status and roadmap

Version 1.0.0 (27 December 2026) is the first stable version: the protocol core, the
proofs, client authentication without shared secrets, passkeys and authenticator apps,
consent, account recovery, the vault, the administration and the operations tooling,
covered by 147 tests, fuzzing and differential testing against the Lean model. From
1.0, the configuration format, the administration API, the stored state and the command
line change incompatibly only in a new major version. Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

Version 1.1.0 adds sign-in through external OpenID Connect providers (Google,
Microsoft Entra ID and any conforming provider), each identity linked by the account
holder, with the link's rules proved in the model.

Version 1.4.0 adds a SAML 2.0 identity provider for applications that speak SAML
only: it signs assertions it writes itself in canonical form, never verifies a third
party's XML signature, and signing in stays the model's `Login`.

Version 1.3.0 adds sign-in through GitHub, and provisions accounts and roles from
the person's directory groups,
as requests of an administrator account the operator names: whatever the directory
says, it can do nothing that account could not, which `proofs/Authz/Provision.lean`
proves over the whole synchronization.

Version 1.2.0 lets an LDAP directory (Active Directory, OpenLDAP, FreeIPA, 389 DS)
check the passwords of the accounts that name it; the accounts and their rights stay
the model's.

- [x] post-quantum readiness: ML-DSA signatures (FIPS 204) as an option, hybrid
  X25519MLKEM768 key exchange for outgoing connections
- [x] OpenID Foundation conformance suite: the Basic OP and Config OP profiles pass
  (Basic OP: every module completes, none fails); certification itself is not yet
  requested
- [x] stable configuration format and administration API
- [x] sign-in through external OpenID Connect providers, the link proved in the model
- [x] sign-in through GitHub
- [x] SAML 2.0 identity provider
- [x] LDAP and Active Directory as a password source
- [x] accounts and roles provisioned from directory groups, bounded by proof
- [ ] review of the eleven translations by native speakers
- [ ] independent security review
- [ ] OpenID certification (Basic OP, Config OP)

## Technical design

### What is proved (`proofs/`)

The model covers accounts scoped to the operator or to one organization, account
levels, application role ranks, invitations, role grants and revocations, enabling
applications per organization, account deletion, token revocation, sign-in, and
external identity providers with the identities linked to accounts. For every role
policy:

| Theorem | Meaning |
|---|---|
| `default_deny` | No administrative action without the permission it requires |
| `invite_no_escalation` | Nobody invites above their own level |
| `role_confined`, `admin_confined` | An organization account acts only inside its organization, never on a more powerful account, never grants a rank above its own |
| `confinement` | Over any sequence of requests by accounts of one organization, nothing outside that organization changes: no outside account, role or token appears, moves or disappears, and the application registry stays as it was |
| `apps_central`, `retire_complete` | Only operator accounts register, change or retire applications; a retired application leaves no enablement, role or token behind |
| `login_registered`, `enable_registered` | Nobody signs in to, and no organization enables, an application that is not registered |
| `delete_complete`, `revoke_complete` | A deleted account leaves no account, role or token behind |
| `login_sound`, `claims_sound`, `claims_gated` | A token belongs to the account that signed in and carries only ranks it holds on the requested application, none if the organization has not enabled it |
| `link_no_takeover`, `unlink_no_takeover` | Only the account itself, or an administrator who manages it, links an external identity to it or unlinks one |
| `link_fresh`, `links_unique_run` | An external identity already linked is never linked again: in every reachable state, each one names at most one account |
| `external_login_one_account`, `external_login_sound` | Signing in through an external identity opens exactly the account it is linked to, and the token belongs to that account |
| `providers_central`, `retire_provider_complete`, `delete_unlinks` | Only operator accounts register or retire external providers; a retired provider or a deleted account leaves no link behind |
| `confinement_links` | Accounts of one organization never touch the links of accounts outside it, nor the provider registry |

Lean core only (no Mathlib), no `sorry`, no warning; the theorems depend only on
the standard axioms `propext` and `Quot.sound`. `proofs/Authz/Examples.lean` replays
a classic multi-tenant flaw (administration routes guarded only by authentication):
every attack is refused, checked by the Lean kernel.

### How the code is tied to the proofs

`crates/authz` is a line by line port of the Lean model. `crates/authz/tests/differential.rs`
draws random states, accounts, policies and requests, and compares every Rust answer
(decision, resulting state, token claims) with the compiled Lean model
(`proofs/Difftest.lean`). One million cases agree; the harness catches each of five
deliberately injected faults. This follows the verification-guided approach used
for the Cedar policy language.

### Protocol core (`crates/oidc-core`)

PKCE with `S256` only (constant-time check, RFC 7636 test vector), single-use
authorization codes bound to client, account, redirect URI and challenge, replay
reported for revocation, exact redirect URI matching (RFC 9700).

PKCE is required of every application by default. A confidential application may be
registered with `"pkce_optional": true`, for OpenID Connect clients that do not send it;
such a client then protects itself against code injection with its `nonce`, as RFC 9700
(2.1.1) allows. A verifier sent for a code issued without a challenge is refused, which
closes the PKCE downgrade. A public application cannot have the option. Authorization
requests are accepted by `GET` and by form `POST` (OpenID Connect Core 3.1.2.1).

### Signed tokens (`crates/tokens`)

EdDSA over Ed25519 (RFC 8037) or ES256, ECDSA over P-256 (RFC 7518), through
`ed25519-dalek`, `p256` and `jsonwebtoken` with its pure-Rust backend; or ML-DSA-44,
ML-DSA-65 and ML-DSA-87 (FIPS 204), lattice signatures that a quantum computer does not
break, through `aws-lc-rs` (AWS-LC, the cryptography of the AWS services), with
the `AKP` key type and the algorithm names of the IETF JOSE draft for ML-DSA. Clients
may authenticate (`private_key_jwt`) and bind their tokens (DPoP) with ML-DSA keys too.
An ML-DSA-65 ID token is about 5 kB, against 0.5 kB with EdDSA: choose it when the
applications that verify the tokens support it. Key identifiers
are JWK thumbprints (RFC 7638), checked against the RFC 8037 and RFC 7515 test vectors
and against an independent implementation. Key rotation keeps retired keys for
verification, and they may use another algorithm, so changing algorithm is a rotation.
JWK Set and OpenID discovery document; discovery announces the active key's
algorithm, then those of the keys kept for ID tokens. OpenID Connect requires every
provider to offer RS256 for ID tokens: an RSA key (3072 bits, signed through `aws-lc-rs`)
listed in `id_token_signing_keys` signs the ID tokens of the applications registered with
`"id_token_alg": "RS256"`, and only those; access tokens and the other applications keep
the active key. Verification pins the algorithm to the key named by `kid`, checks issuer
and audience and requires `exp`; forged payloads, `alg: none`, relabelled algorithms
and foreign keys are refused.

### HTTP server (`crates/server`)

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

Applications authenticate in one of three ways: public clients by PKCE alone,
confidential clients with a secret (`client_secret_basic`, kept as a SHA-256 digest; in
the form, `client_secret_post`, only for an application registered with
`"secret_post": true`),
or, without any shared secret, with `private_key_jwt` (RFC 7523): the client is
registered with its public keys (`"jwks": [...]`, Ed25519 or P-256) and signs a short
assertion for each request. Following RFC 7523bis, the assertion's audience must be the
issuer identifier alone, as a string, which closes the audience confusion found in
2025; it lives at most five minutes, names its key or has only one candidate, and its
`jti` is accepted once. The used `jti` go through the journal, so a replay is refused
after a restart too. A JWK holding a private key is rejected at startup.

External OpenID Connect providers (`"providers"` in the configuration, see the
operations guide) make the server a client: the button on the sign-in page sends the
person to the provider with PKCE `S256`, a `state` and a `nonce`, the verifier in a
`__Host-` cookie of that browser only; the code comes back to `/upstream/callback`, is
exchanged at the provider's token endpoint, and the ID token is checked against the
provider's published keys (issuer, audience, `azp`, expiry, `nonce`; keys fetched again
when the provider rotates them). The identity then opens an account only if the model's
`ExternalLogin` allows it: it must have been linked, by the account itself, from the
console, after its current password and a round trip to the provider. No account is
created from an external identity, and none is found by its address, the usual way to
take an account over. An account with an authenticator app is still asked for its code.

An account's password may be checked by an LDAP directory instead (`"directories"` in
the configuration, then `"directory"` in the account's credentials): a bind over LDAPS
or StartTLS, as the login turned into a name by a template (the Active Directory UPN
`{login}@corp.example`, or a DN with the login escaped as RFC 4514 requires) or found
by a service account's search (filter escaped as RFC 4515 requires, exactly one
entry). The directory only answers whether the password is right: the account, its
organization, level and roles remain the model's, so nothing in the directory can
widen what an account may do. An empty password, which many directories accept as an
anonymous bind, is never sent. An unreachable directory makes the sign-in say so,
without counting a failed attempt; directory accounts change their password in the
directory and get no reset mail.

Tokens can be bound to a key with DPoP (RFC 9449). A client that sends a `DPoP` proof
to `/token` receives an access token of type `DPoP` carrying the thumbprint of its key
(`cnf.jkt`); `/userinfo`, the administration API and `/account/password` then accept it
only with the `DPoP` scheme and a fresh proof by that key, for that request and that
token, so a stolen token is useless on its own. A public client's refresh token is bound
the same way and is refused, untouched, without a proof. Proofs are accepted once, the
used ones going through the journal like client assertions. `tokens::SignKey` has the
client side: `dpop_proof` and `client_assertion`.

A service can call another on a user's behalf with token exchange (RFC 8693). A client
that authenticates (not a public one) and lists the target in its `exchange_to` presents
a user's access token it received and obtains an access token of the same user for the
target. The new token goes through the model like a sign-in (`Login` for the target
application: the user must be allowed there and gets the model's ranks), names the
clients that passed it on in `act`, expires no later than the token presented, comes
without a refresh token, and is refused for a revoked token or for a DPoP-bound one
without a proof of its key.

A successful sign-in opens a browser session: a random cookie named
`__Host-akwaba-session` (`Secure`, `HttpOnly`, `SameSite=Lax`, whole site, no domain),
of which only the SHA-256 is stored. While it lives (`session_ttl`, 8 hours by default,
never extended) `/authorize` signs the person in to any application the model allows
without the form; `prompt=login` and `max_age` ask again, `prompt=none` never shows a
page and answers `login_required` instead. A new sign-in replaces the previous session,
so a cookie planted before it is worth nothing. ID tokens carry `auth_time` and `sid`.
Revoking an account's tokens, deleting it, signing out or changing the password ends its
sessions too. `/logout` implements RP-Initiated Logout 1.0: with a valid `id_token_hint`
(expired or not) for the person signed in, the session ends at once; otherwise the person
confirms on a page, so a third-party site cannot sign anyone out. The person is sent
back only to an address listed in the client's `post_logout_redirect_uris`.

State is a journal of events applied by a single function, live and on replay, so
the state rebuilt after a restart is the state before it; for the authorization model
the journal is a trace of `(actor, action)` steps, the object the confinement theorem
speaks about. With a database (SQLite, WAL, `synchronous=FULL`, file mode 0600) a
request is answered only once its events are on disk; snapshots compact the journal.
Nothing secret is stored: codes, refresh tokens and sign-in requests are kept as
SHA-256 digests, signed tokens are never stored. Every end-to-end test runs on a
database and finally checks that the state rebuilt from it equals the live state.

Administration goes through the same model. With an `admin` section naming a
registered client (the console) and a level threshold per permission, the server
serves `GET /admin/state` and `POST /admin/actions`. The bearer must be a live access
token issued to the console, so who may administer is first decided by the model's
`Login`; each action (`Invite`, `EnableApp`, `GrantRole`, `DeleteUser`, ...) is then
applied only if `authorize` accepts it for that account, and stored before the answer.
An organization administrator sees and changes only its organization and cannot grant
above its own rank, as the theorems state. Actions are JSON only, which a cross-site
form cannot send.

Passkeys (WebAuthn Level 3) need no secret on the server either: an account adds one
from the console, after giving its current password (a stolen access token alone cannot
plant one; a wrong password burns the token), and the server keeps the credential's
public key, checked like a client key (Ed25519 or P-256, valid point). The sign-in page
offers the passkey button when the browser supports it; the page stays a plain form
without its small script (`passkey.js`, served by the server, no inline code). Each
page carries its own challenge, used once; user verification is required; a signature
counter that does not grow is refused as a possible clone; the user handle is an opaque
digest, not the account number. The relying party is the issuer's host name, so
passkeys need a domain name (or `localhost`), not an IP address. ID tokens say how the
person signed in: `amr` is `pwd`, or `hwk` (a security key) or `swk` (a synced passkey)
with `mfa`. The CBOR the browser sends is read by a strict decoder of about a hundred
lines (definite lengths, bounded depth, no duplicate keys, no tags), not a general
library; attestation is `none`, so no vendor certificate is trusted or needed.

An application registered as third party (`consent`) shows a consent page after the
sign-in: its name, and what it asks in words (who you are, your email, staying signed
in) or by the scope's name for its own scopes. Only the browser session that signed in
can answer, once. The answer is remembered per account and application; a request for
a new scope, or `prompt=consent`, asks again, and `prompt=none` gets
`consent_required` instead of a page. The person lists and withdraws consents in the
console; withdrawing ends the application's refresh tokens. Access tokens carry their
scopes (RFC 9068) and `userinfo` releases the email only for the `email` scope. Pages
with a form tell the browser, in their CSP, that the form may lead to this server and
to the application's registered address only.

An account may add an authenticator app from the console (current password, then a QR
code, then a first code that proves the app). Afterwards the password leads to a second
page asking for the app's code. Unlike a passkey, a TOTP secret has to be kept by the
server: it is encrypted with XChaCha20-Poly1305 under a key sealed in the vault
(`akwaba-id gen-totp-key`) and bound to the account, so the database alone yields no
secret. A code is accepted once (its time step must be later than the last one used),
one step of clock drift either way. Ten recovery codes are shown once and stored as
digests. Wrong codes count against the request (five, then it ends) and against the
account across requests. Without a TOTP key in the configuration, apps are not offered.

With mail configured, a new address receives a confirmation link, and the sign-in page
offers "Forgot your password?". A reset link goes only to a confirmed address, works
once and for 30 minutes, stops working if the address changes or a newer link is sent,
and at most one is sent per minute. The reset page answers the same whether or not the
login exists, before any mail is sent. Following a link changes nothing by itself: the
page asks for a click (or the new password), so a mail scanner opening links does not
spend them. After a reset the account is signed out everywhere. `userinfo` gives
`email_verified` with the address.

Applications live in the journal too. Those of the configuration are stored on first
start; afterwards `POST /admin/apps` registers one (`public`, `secret` or `keys`; for
`secret` the server generates the secret, shows it once and stores only its SHA-256),
`PUT /admin/apps/{client_id}` changes its settings or rotates its secret, and
`DELETE /admin/apps/{client_id}` retires it with its enablements, roles, tokens and
refresh tokens. Each is a step of the model (`RegisterApp`, `UpdateApp`, `RetireApp`),
open to operator accounts holding `manage_apps` only. Redirect addresses must be
`https`, `http` on a loopback address, or a native application's private-use scheme,
without fragment or user information. The console's own application cannot be retired.

Credentials live in the same journal. The accounts of the configuration are stored
on first start; afterwards `POST /admin/credentials` creates or resets an account's
login, password and e-mail, and signs it out everywhere. It is allowed exactly when
the model would let the acting account revoke the target's tokens, so an organization
administrator can never take over an operator or another organization's account by
resetting its password. `POST /account/password` lets an account change its own
password with its current one; a wrong current password burns the token presented,
so a stolen token gives one guess. Passwords are stored only as Argon2id hashes, of 12
characters at least. When credentials change or an account is deleted, the journal
is compacted and the write-ahead log truncated, with SQLite's `secure_delete`: no old
hash and no deleted account's e-mail stays in the database files.

```json
"admin": { "client_id": "console", "manage_users": 10, "manage_org_apps": 0, "manage_app_roles": 10 }
```

```
curl -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' \
     -d '{"GrantRole":{"target":4,"client":1,"rank":2}}' https://id.example/admin/actions
```

When `admin` is configured, the server also serves the web console at `/console/`
(Vue, built from `console/` into `crates/server/assets/console/` and embedded in the
binary, so building the server needs no Node.js). It signs in as a public client with
the authorization code flow and PKCE, keeps its tokens in memory only, checks `state`
and `iss` on the way back, and runs under its own policy: its own script and style,
requests to this server only, never framed. Its texts come in the same twelve languages
as the sign-in page, and the type checker refuses a catalog with a missing text.

The same API has a command line client, `akwaba-id admin`, for scripts and servers
without a browser. It never touches the database: each command is a request that the
model decides for the account whose access token it presents, so the command line has
no more power than the web console.

```
export AKWABA_ID_ISSUER=https://id.example AKWABA_ID_TOKEN_FILE=~/.akwaba-id/token
akwaba-id admin state
akwaba-id admin invite --id 7 --org 3 --level 2
akwaba-id admin grant --user 7 --client 1 --rank 2
akwaba-id admin --json revoke-tokens --user 7
akwaba-id admin set-credentials --user 7 --login awa --email awa@example.org < password.txt
```

Output is a table, or JSON with `--json`; exit codes are stable (0 done, 2 refused by the
model, 3 token missing or expired, 4 conflict). Plain `http://` is refused except to
the local machine.

```
akwaba-id gen-key signing.key ES256
printf %s 'password' | akwaba-id hash-password
akwaba-id run config.json
```

`gen-key` writes an Ed25519 seed (32 bytes, the default), with `ES256` a P-256 key in
PKCS#8 DER, with `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` an ML-DSA seed (32 bytes after
a short header naming the parameter set), or with `RS256` a 3072-bit RSA key in PKCS#8
DER, for `id_token_signing_keys`; the server recognises each. To change key or algorithm, generate a new
key, make it `signing_key` and list the previous one in `retired_signing_keys` until the
tokens it signed have expired.

#### Secrets at rest

Signing keys can be sealed by a vault, so that a copy of the disk or of a backup does not
give them away:

```
akwaba-id vault init vault.json < passphrase.txt
akwaba-id gen-key signing.key ES256 --vault vault.json < passphrase.txt
akwaba-id vault seal vault.json old.key old.sealed < passphrase.txt
```

The vault uses envelope encryption: a random 256-bit master key seals each key file with
XChaCha20-Poly1305, and is itself stored only sealed, once per passphrase slot, under a
key derived with Argon2id (64 MiB, 3 passes). Several slots let several operators unseal
the server; `vault add-passphrase` and `vault remove-passphrase` change passphrases
without touching the sealed files. Every ciphertext is bound to its vault and to its
purpose, so a sealed file cannot be moved to another vault or used as another kind of
secret, and a wrong passphrase looks the same as an altered file. Passphrases are read
from standard input only, never from arguments or the environment.

In the configuration, `"vault": {"file": "vault.json", "passphrase_file": "..."}`
points to the vault and, optionally, to a file holding the passphrase, such as a systemd
credential; without `passphrase_file`, the server reads it from standard input at
startup. The master key is wiped from memory once the signing keys are loaded.

### Build and test

```
cd proofs && lake build && lake build difftest && cd ..
cargo test --workspace
AUTHZ_DIFF_CASES=1000000 cargo test --release -p akwaba-id-authz --test differential
cargo deny check
```

The console is rebuilt with `cd console && npm ci && npm run build`; commit the files it
writes in `crates/server/assets/console/`.

`cargo deny check` applies `deny.toml`: every RustSec advisory fails the check, only
permissive licenses compatible with Apache-2.0 are accepted, and dependencies come from
crates.io only.

### Fuzzing

```
cargo +nightly fuzz run --fuzz-dir fuzz http -- -max_total_time=2400
cargo +nightly fuzz run --fuzz-dir fuzz verify -- -max_total_time=1200
```

`http` drives the whole server with sequences of requests: raw and structured requests, the
sign-in and authorization-code flow, token exchange, refresh, revocation, the account and
admin endpoints, and clock jumps. Codes and tokens returned by the server are fed back into
later steps. The oracle is no panic and no 5xx answer. `verify` checks signed tokens, arbitrary
or mutated: no panic, and a mutated token that verifies must carry exactly the signed claims.
Under `cfg(fuzzing)` password hashing uses cheap Argon2 parameters, so the fuzzer is not
bottlenecked by it. With `FUZZ_STATS` set, `http` prints `method path status` for every
answer, to see which paths a corpus reaches.

## License

Apache License 2.0, see `LICENSE`.

The wordmark is set in IBM Plex Sans (SIL Open Font License 1.1), converted to outlines.
The interface icons are from Font Awesome Free 7 by Fonticons, Inc., under CC BY 4.0
(https://fontawesome.com/license/free); each file in `crates/server/assets/icons` keeps its
attribution.
