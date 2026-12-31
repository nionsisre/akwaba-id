# Changelog

All notable changes to Akwaba ID are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). From 1.0, the configuration format, the
administration API, the stored state and the command line change incompatibly only in a
new major version.

## [Unreleased]

## [1.7.0] - 2026-12-31

### Added

- `branding.hide_secured_by`: leaves the footer's "secured by {product}" line out.
- `branding.background_file`/`branding.background_content_type`: an image served at
  `/branding/background` for a deployment's `extra_css` to use as the page background
  (an SVG may animate itself, with no script).
- `branding.fonts`: font files served at `/branding/fonts/{name}` for `extra_css`'s
  `@font-face` rules.
- `branding.texts`: a deployment's own messages, by language and message name.
- `branding.particles`: an optional decorative layer of drifting, linked dots behind
  the card, drawn by this server's own script on a canvas.

### Changed

- The pages allow fonts from this server (`font-src 'self'`); before, every font was
  refused, `extra_css`'s `@font-face` rules included.
- With `branding.product_name` set, every message naming "Akwaba ID" names the product
  instead (sign-out question, mails), not the footer's "secured by" line alone.
- Every page allows this server's own scripts (`script-src 'self'`), for the language
  switch and the optional particles.
- The language switch is the list alone, named by its `aria-label`: a small script
  from this server (`lang-select.js`) hides its button and applies the language as
  soon as it is picked. With scripts blocked, the button stays and works as before.
- `footer_links` form their own group in the card's footer, after the "secured by"
  line, instead of following it on the same line.

## [1.6.0] - 2026-12-30

### Added

- `branding.logo_light`/`branding.logo_dark`: a fixed pair of light/dark logo images,
  for a logo whose two color-scheme variants are different artwork rather than one
  recolorable shape.
- `branding.client_icons`: a small icon next to "Continue to {app}" and on the
  authorization page, keyed by the OAuth `client_id`.
- `branding.extra_css`: a deployment's own CSS rules, appended after the built-in
  stylesheet and `accent`'s own rule (backgrounds, decorations, `@font-face`).

### Changed

- The authorization page: a single focused card instead of sharing the sign-in page's
  two-panel layout, naming the signed-in account ("Signed in as {email}", "Account:
  {login}") above the list of requested permissions, each with a checkmark and its own
  scope identifier, and a dedicated Deny button.
- The language switch and any `footer_links` move from a page-level footer into the
  card itself, on every page.
- The sign-in form's fields show a short example as a placeholder; the border around a
  focused field is thinner.
- Minimum field height reduced to 42px (was 48px).

### Fixed

- Typed text no longer renders under a field's icon (a CSS rule earlier in the source
  was overriding the icon's own padding).
- The logo is centered above the sign-in form.
- `branding.product_name` now replaces "Akwaba ID" in the footer's "Secured by" line,
  as already documented.

## [1.5.2] - 2026-12-29

### Fixed

- The README shows its logo, screenshots and links on crates.io: they now use absolute URLs.
  No change to the code.

## [1.5.1] - 2026-12-28

### Changed

- Branding tests and comments use neutral example values; no change to the code that runs.
- `akwaba-id-server` requires the libraries of its own version, and the project site names
  the current version.

## [1.5.0] - 2026-12-28

### Added

- `branding` in the configuration: a deployment's own look (product name, logo,
  accent color, an image beside the sign-in and consent forms, the favicon, extra
  footer links), replacing Akwaba ID's own on every page it serves; absent, nothing
  changes. Every asset is read once at startup and served by this app alone, so that
  no page needs `img-src` relaxed in its Content-Security-Policy. A deployment that
  sets its own accent is responsible for its contrast; `run` warns (not refuses) when
  a plain `#rrggbb` pair comes up short of WCAG AA (4.5:1).

## [1.4.1] - 2026-12-28

### Fixed

- crates.io pages of `akwaba-id-authz`, `akwaba-id-oidc` and `akwaba-id-tokens` now show
  a README describing each library; no change to the code.

## [1.4.0] - 2026-12-27

### Added

- SAML 2.0 identity provider (Web Browser SSO, HTTP-Redirect and HTTP-POST bindings),
  for the service providers of `saml`: assertions signed with RSA-SHA256 by the RS256
  key, written in canonical form and checked in CI by `xmlsec1`; metadata at
  `/saml/metadata`. Requests are read without DTD and answered at the registered
  address only; no XML signature is ever verified. Signing in is the model's `Login`.

## [1.3.0] - 2026-12-27

### Added

- Sign-in through GitHub and GitHub Enterprise Server (`"kind": "github"` in a
  provider): OAuth with PKCE, the access token used once to read the account and
  dropped, the account's number as identity, so a renamed account keeps its link. Linked
  and used like any provider.

- Accounts and roles provisioned from directory groups (`provision` in a directory):
  at each sign-in, the person's groups become requests of an administrator account
  the operator names, each authorized by the model; refused ones are not applied. A
  person in no account group cannot sign in and is signed out everywhere.
- Proofs: `provision_levels` and `provision_ranks` (`proofs/Authz/Provision.lean`), over
  any sequence of one account's requests: no account created above the level it may
  invite to, and, for an organization's administrator, no role created above the rank
  it held before. 54 theorems.

### Tests

- The LDAP client over TLS, against OpenLDAP with a test authority: LDAPS and StartTLS
  work; an unknown authority, or an address the certificate does not name, is an error,
  never an accepted password.

## [1.2.0] - 2026-12-27

### Added

- Passwords checked by an LDAP directory (Active Directory, OpenLDAP, FreeIPA, 389 DS),
  declared under `directories`: bind over LDAPS or StartTLS, by a template (UPN or DN)
  or after a search by a service account, inputs escaped as RFC 4514 and 4515 require,
  empty passwords never sent. Accounts name their directory with `directory` in the
  configuration, `/admin/credentials` or the console.
- The current password asked before sensitive changes (passkeys, authenticator apps,
  linked accounts) is the directory's for those accounts; they change it in the
  directory and get no reset mail. An unreachable directory answers 503 and counts as
  no failed attempt.
- CI checks the LDAP client against a real OpenLDAP server.

## [1.1.0] - 2026-12-27

### Added

- Sign-in through external OpenID Connect providers (Google, Microsoft Entra ID, GitLab,
  Okta, Keycloak and any conforming provider), declared under `providers` in the
  configuration. The server is then a client with PKCE `S256`, `nonce` and a `state`
  bound to the browser, and checks ID tokens against the provider's keys, RSA included.
- Linked accounts: an account links an identity of a provider from the console, after its
  current password, and may then sign in with it; it may unlink it. An authenticator app
  is still asked after the provider. No account is created or found by address.
- The model and its proofs: providers, links and `ExternalLogin` in `proofs/Authz`,
  18 new theorems (no takeover, one account per identity in every reachable state,
  sound external sign-in, confinement of links), mirrored in `crates/authz` and covered
  by the differential test.
- Administration API: `UnlinkIdentity` for an administrator who manages the account.

## [1.0.1] - 2026-12-27

### Fixed

- Container image: `/var/lib/akwaba-id` now exists in the image and belongs to the
  unprivileged user, so a new volume mounted there is writable; with 1.0.0 the server
  could not create its database in a volume. CI now starts the image read-only with a
  volume, restarts it and checks that the state was kept.

### Added

- Multi-platform image (`linux/amd64`, `linux/arm64`) published on
  `ghcr.io/nionsisre/akwaba-id` for each version, with build provenance and SBOM.

## [1.0.0] - 2026-12-27

First stable version. It passes the OpenID Foundation's conformance suite for the Basic
OP and Config OP certification profiles.

### Added

- `pkce_optional` for confidential applications (configuration file and administration
  API), off by default: such a client may leave out PKCE, its `nonce` then protecting it
  (RFC 9700, 2.1.1); a verifier for a code issued without a challenge is refused. Public
  clients always use PKCE. Needed by OpenID Connect relying parties that do not send PKCE.
- `client_secret_post` for applications registered with `secret_post` (off by default),
  one authentication method per request.
- Authorization requests by form `POST` (OpenID Connect Core 3.1.2.1).
- RS256 ID tokens, which OpenID Connect requires providers to offer: `gen-key <file>
  RS256` writes a 3072-bit RSA key, `id_token_signing_keys` publishes it beside the active
  key, and applications registered with `id_token_alg: "RS256"` get their ID tokens
  signed with it (through `aws-lc-rs`). Discovery lists every ID token algorithm.
- Post-quantum signatures: signing keys, client keys (`private_key_jwt`) and DPoP keys
  may be ML-DSA-44, ML-DSA-65 or ML-DSA-87 (FIPS 204), published as `AKP` JWKs (IETF
  JOSE draft for ML-DSA), through `aws-lc-rs`. Moving to them is a key rotation.
- Hybrid post-quantum key exchange (X25519MLKEM768) preferred by the command line client
  and for outgoing mail; TLS moves from ring to AWS-LC.
- Passkeys (WebAuthn level 3): registration from the console, sign-in without a password,
  strict CBOR decoding, ES256 and EdDSA keys, signature counter checks, `amr` per RFC 8176.
- Authenticator apps (TOTP, RFC 6238) as a second sign-in step. Secrets are encrypted with
  XChaCha20-Poly1305 under a key sealed in the vault and bound to the account; each code
  is accepted once; ten single-use recovery codes; per-account attempt limit.
- Consent for third-party applications, remembered per account and withdrawable from the
  console. Access tokens carry the granted `scope` (RFC 9068); userinfo releases the
  address only for the `email` scope.
- Account recovery by mail: password reset and address verification with single-use
  tokens bound to the address, sent over SMTP with TLS. Pages never reveal whether an
  account exists.
- Administrator reset of lost second factors, decided by the authorization model like any
  other administrative action; `akwaba-id admin reset-factors`.
- Rate limits: exponential backoff per login across pages and requests, token bucket per
  address; `X-Forwarded-For` is trusted only from configured proxies.
- Operations: `/health`, Prometheus `/metrics` behind a bearer token, JSON access log
  without query strings, online backups (`akwaba-id backup`), Docker image, hardened
  systemd unit, backup rotation script, and an operations guide (`docs/OPERATIONS.md`).
- Single sign-on session and RP-initiated logout.
- Applications in the model: registration and settings from the API, the console and the
  command line.
- Continuous integration: proofs, formatting, lints, tests, differential test against the
  Lean model, dependency policy, and a check that the committed console matches its build.

### Earlier work

- Authorization model proved in Lean and ported to Rust, tied by differential tests.
- Authorization code flow with PKCE, refresh token rotation, userinfo, revocation, JWKS
  and discovery; EdDSA and ES256 signing with rotation.
- Event journal in SQLite with snapshots; credentials and administration through the
  journal and the proved model.
- Vault for signing keys, command line administration, web console.
- Client authentication without shared secrets (`private_key_jwt`, DPoP) and token
  exchange for delegation between services.
- Sign-in pages in twelve languages, with dark mode; fuzz targets for the HTTP server and
  token verification; dependency audit with cargo-deny.
