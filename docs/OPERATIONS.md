# Operating Akwaba ID

This guide covers running Akwaba ID in production: the deployment, the reverse proxy,
monitoring, backups, key rotation and upgrades.

## Deployment

Akwaba ID is a single binary with no runtime dependencies. The web console is built into
it. Two ready setups are in `deploy/`:

| File | Use |
|---|---|
| `deploy/akwaba-id.service` | systemd unit: dynamic user, private state directory, strict sandbox, vault passphrase as an encrypted credential |
| `deploy/Dockerfile` | distroless image, unprivileged user, state in `/var/lib/akwaba-id` |
| `deploy/backup.sh` | daily online backup with rotation |

A production configuration differs from `examples/config.json` in a few places:

```json
{
  "issuer": "https://id.example.com",
  "bind": "127.0.0.1:8484",
  "signing_key": "signing.key.sealed",
  "retired_signing_keys": [],
  "vault": { "file": "vault.json", "passphrase_file": "/run/credentials/akwaba-id.service/vault-passphrase" },
  "database": "akwaba-id.sqlite",
  "trusted_proxies": ["127.0.0.1"],
  "metrics_token": "a random string of at least 32 characters",
  "clients": [ { "client_id": "console", "num": 1, "redirect_uris": ["https://id.example.com/console/"] } ],
  "accounts": [ { "login": "admin", "password_hash": "...", "id": 1, "level": 0 } ],
  "admin": { "client_id": "console", "manage_users": 0, "manage_org_apps": 0, "manage_app_roles": 0, "manage_apps": 0 }
}
```

- The issuer must be an `https` URL with a host name: passkeys are bound to it.
- Authenticator apps (TOTP) need a key sealed in the vault:
  `akwaba-id gen-totp-key totp.key.sealed --vault vault.json`, then
  `"totp_key": "totp.key.sealed"`. Back it up with the vault: without it, the accounts'
  apps no longer verify (each person can still sign in with a recovery code, then
  remove and add the app again).
- With an `smtp` section, people can confirm their address and reset a forgotten
  password by mail; without it, neither is offered and an administrator sets passwords:

  ```json
  "smtp": { "host": "smtp.example.com", "security": "starttls", "username": "id@example.com",
            "password_file": "/run/credentials/akwaba-id.service/smtp-password",
            "from": "Akwaba ID <id@example.com>" }
  ```

  `security` is `starttls` (port 587) or `tls` (port 465); there is no unencrypted mode.
  Messages are sent in the background: a page never waits for the mail server, so its
  timing does not reveal whether an account exists. A failed delivery is logged without
  the address.
- Clients and accounts in the file seed an empty database. Afterwards the database is the
  authority: applications and accounts are managed from the console, the command line or
  the API, and a client removed there does not come back on restart.

## Reverse proxy and TLS

Akwaba ID listens in plain HTTP on a local address; a reverse proxy terminates TLS.
Choose one that offers the hybrid post-quantum key exchange `X25519MLKEM768` (recent
Caddy, nginx with OpenSSL 3.5 or later, HAProxy with AWS-LC), so that what a browser sends
cannot be recorded today and decrypted later.

- Forward the `Host` unchanged and set `X-Forwarded-For`.
- List the proxy's address in `trusted_proxies`. The server then believes the last
  address of `X-Forwarded-For` that is not itself a trusted proxy, for rate limiting and
  for the access log. Without the list, the header is ignored.
- Do not cache responses, and do not strip the security headers the server sets.

## Monitoring

| Endpoint | What it says |
|---|---|
| `GET /health` | `200 {"status":"ok"}` when the state is reachable and the database answers, `503` otherwise. Unauthenticated, tells nothing about accounts. |
| `GET /metrics` | Prometheus text format, served only when `metrics_token` is set, with `Authorization: Bearer <metrics_token>`. Gauges: users, live sessions, applications, passkeys, refresh tokens. Counters: password and passkey sign-ins (succeeded, failed, throttled), requests refused by the rate limit, server errors. |

Suggested alerts: `akwaba_responses_5xx_total` increasing; `akwaba_sign_in_throttled_total`
or `akwaba_rate_limited_total` rising fast (password guessing); `/health` failing.

### Access log

Each request writes one JSON line on standard error (the journal, under systemd):

```json
{"t":1798185600,"ip":"198.51.100.7","method":"POST","path":"/token","status":200,"ms":3}
```

The query string is never logged (it carries authorization codes and states), nor any
header, body, login or account number. Set `"access_log": false` to turn it off.

### Audit trail

Every change of state is an event in the journal, in order: accounts, sign-ins, sessions,
applications, passkeys, token revocations. The administration API's `GET /admin/state`
gives the current state; the recent events are the `journal` table of the database, one
JSON event per row, readable with any SQLite client on a backup copy:

```sh
sqlite3 copy.sqlite "SELECT seq, event FROM journal ORDER BY seq" > events.jsonl
```

Every 10,000 events the journal is folded into a snapshot and the events before it are
dropped, and deleting an account folds it at once, so that what the account was is not
kept anywhere. The daily backups are therefore the history; the access log gives the
time of each request.

## Rate limits

| Limit | Rule |
|---|---|
| Per login | after 5 failed passwords for the same login, each new attempt waits twice as long as the previous one, up to 15 minutes. Applies to any login string, existing or not, so it reveals nothing about which accounts exist. A passkey still signs in meanwhile; a success clears the count. |
| Per address | requests that change state (`POST`, `PUT`, `DELETE`): 60 at once, refilled by one per second; beyond, `429` with `Retry-After`. |

Both are in memory: a restart clears them. Add limits at the proxy for anything else.

## Backups

```sh
akwaba-id backup /var/lib/akwaba-id/akwaba-id.sqlite /var/backups/akwaba-id/copy.sqlite
```

The copy is taken while the server runs (it does not block it), is private to its owner,
never overwrites a file, and is opened and replayed before the command succeeds, so a
copy that exists is a copy that loads. `deploy/backup.sh` does this daily and keeps 14
copies.

The database holds no secret: passwords are Argon2id hashes, client secrets and session
cookies are stored as digests, passkeys as public keys. Back up the vault and the sealed
signing keys too, once and separately: without them, the tokens already issued cannot be
verified, and new ones would be signed by a new key.

### Restore

1. Stop the server.
2. Replace the database file with the copy (and remove any `-wal` and `-shm` files next
   to the old one).
3. Start the server. It replays the journal; sessions and tokens issued after the copy
   are gone, so those people sign in again.

## Signing key rotation

1. Create the new key: `akwaba-id gen-key signing-2.key.sealed --vault vault.json`
   (`ES256` after the file name for a P-256 key, `ML-DSA-65` for a post-quantum key).
2. In the configuration, move the current `signing_key` into `retired_signing_keys` and
   set `signing_key` to the new file. Restart.
3. New tokens are signed with the new key; the JWKS publishes both, so tokens signed
   before keep verifying.
4. After the longest token lifetime (the refresh token's), remove the retired key from
   the list and restart.

Changing algorithm (EdDSA, ES256, ML-DSA) is a rotation like any other. Before moving
to ML-DSA, check that every application verifying the tokens accepts the `AKP` key type
and the `ML-DSA-*` algorithms: the discovery document announces only the active key's.

## Vault passphrase rotation

```sh
akwaba-id vault add-passphrase vault.json      # current, then new passphrase on stdin
akwaba-id vault slots vault.json
akwaba-id vault remove-passphrase vault.json <old slot>
```

The sealed keys do not change; only the slot holding the data key does.

## External providers

Accounts may sign in through an external OpenID Connect provider once they linked an
identity there (console, "Linked accounts"). Register the server at the provider as a
web application (confidential client) with the redirect address
`<issuer>/upstream/callback`, then declare it:

```json
"providers": [
  {
    "name": "google",
    "num": 1,
    "label": "Google",
    "issuer": "https://accounts.google.com",
    "client_id": "1234567890-abc.apps.googleusercontent.com",
    "client_secret_file": "/etc/akwaba-id/google-secret"
  }
]
```

- `name` is lowercase letters, digits and dashes; `num` identifies the provider in the
  authorization model and must not be reused for another provider.
- `issuer` must be exactly the `issuer` of the provider's discovery document. For
  Microsoft Entra ID, use the tenant's own issuer
  (`https://login.microsoftonline.com/<tenant id>/v2.0`); the multi-tenant `common`
  endpoint is not accepted, its ID tokens naming each tenant as issuer.
- `scope` is `openid email` by default; the address is only shown to the account, when
  the provider says it verified it. It is never used to find an account.
- Without `client_secret_file` the server is a public client and relies on PKCE alone.

The server fetches each provider's discovery document and keys at startup and every hour,
and again when an ID token names a key it does not hold. A provider removed from the
configuration no longer appears on the sign-in page; its links stay until unlinked.
Unlinking (console, or `UnlinkIdentity` on `/admin/actions` by an administrator who
manages the account) erases what was kept of the identity from the database.

### GitHub

GitHub speaks OAuth 2.0, not OpenID Connect: declare it with `"kind": "github"`. Create
an OAuth app (GitHub, Settings, Developer settings, OAuth Apps) with the callback
`<issuer>/upstream/callback`, then:

```json
"providers": [
  {
    "kind": "github",
    "name": "github",
    "num": 2,
    "label": "GitHub",
    "client_id": "Ov23li0123456789abcd",
    "client_secret_file": "/etc/akwaba-id/github-secret"
  }
]
```

- The code (with PKCE `S256` and `state`, as for any provider) is exchanged for an access
  token, used once to read the account (`GET /user`), then dropped; no scope is asked,
  the public account data being enough.
- The identity is the account's number, not its login: renaming a GitHub account keeps
  the link, and a login given up and taken by someone else opens nothing.
- For a GitHub Enterprise Server, set `issuer` to its address
  (`https://github.example.com`); the API is then read under `/api/v3`.
- The client secret is required.

## SAML 2.0

For an application that speaks SAML only, the server is its identity provider. It
signs with the RS256 key (`id_token_signing_keys`), whose certificate it publishes.
Make one from the key (PKCS#8 DER, as `akwaba-id gen-key` writes it):

```sh
openssl pkey -inform DER -in /etc/akwaba-id/rs256.key -out rs256.pem
openssl req -x509 -new -key rs256.pem -subj "/CN=akwaba-id" -days 3650 -out /etc/akwaba-id/saml.crt
shred -u rs256.pem
```

Then declare the service providers:

```json
"saml": {
  "certificate_file": "/etc/akwaba-id/saml.crt",
  "service_providers": [
    {
      "entity_id": "https://wiki.example.com/saml/metadata",
      "acs_url": "https://wiki.example.com/saml/acs",
      "num": 30,
      "name_id": "persistent"
    }
  ]
}
```

- Give the application the metadata at `<issuer>/saml/metadata`: entity ID (that same
  address), certificate, and the sign-in address `<issuer>/saml/sso` (HTTP-Redirect
  and HTTP-POST bindings).
- `num` is the application in the authorization model, registered at start like any
  application and distinct from every OpenID Connect client's. An organization enables
  it and roles apply to it as for any application: signing in is the model's `Login`,
  refused for an account the model does not allow.
- `name_id`: `persistent` (the account's identifier, the `sub` of OpenID Connect) or
  `email` (the account's address, only once verified). A verified address is also
  sent as the `email` attribute.
- Answers go only to `acs_url`, by HTTP-POST; a request naming another address, an
  unknown provider, another binding or carrying a DTD is refused. Requests need not be
  signed and their signatures are not checked: they only name the provider, and the
  answer can only reach its registered address.
- The assertion is signed (RSA-SHA256, exclusive canonicalization), valid five minutes,
  for that provider alone (`Audience`, `Recipient`, `InResponseTo`). The browser
  session is used (`ForceAuthn` asks for a new sign-in); sign-out at the application is
  the application's own, single logout is not supported.

## Branding

By default every deployment shows the same pages: Akwaba ID's own name, logo and
accent. `branding` replaces any of that, on every page this server renders:

```json
"branding": {
  "product_name": "Acme Accounts",
  "logo_svg_file": "/etc/akwaba-id/logo.svg",
  "accent": "#512da8",
  "accent_hover": "#4527a0",
  "on_accent": "#ffffff",
  "side_panel_file": "/etc/akwaba-id/panel.jpg",
  "side_panel_content_type": "image/jpeg",
  "extra_css_file": "/etc/akwaba-id/extra.css",
  "favicon_ico_file": "/etc/akwaba-id/favicon.ico",
  "icon_svg_file": "/etc/akwaba-id/icon.svg",
  "apple_touch_icon_file": "/etc/akwaba-id/apple-touch-icon.png",
  "footer_links": [["Privacy", "https://example.com/privacy"], ["Terms", "https://example.com/terms"]],
  "hide_secured_by": false,
  "background_file": "/etc/akwaba-id/background.svg",
  "background_content_type": "image/svg+xml",
  "fonts": {"Brand-Regular.woff2": "/etc/akwaba-id/fonts/Brand-Regular.woff2"},
  "texts": {"fr": {"title": "Se connecter à Acme"}, "en": {"consent_deny": "Cancel"}},
  "particles": {"colors": ["#512da8", "#ffb300"], "count": 80, "link_color": "#bbbbbb"}
}
```

- Every file is read once, at startup, and served by this app alone (`/branding/panel`
  for the side panel, the usual `/favicon.ico`, `/icon.svg` and
  `/apple-touch-icon.png`): a page's Content-Security-Policy stays `img-src 'self'`,
  nothing is ever fetched from elsewhere.
- `accent`, `accent_hover` and `on_accent` go together, or not at all: the same three
  colors replace Akwaba ID's own in light and dark alike (its own built-in palette
  instead shifts between the two, which three colors cannot do). You are responsible
  for their contrast; `run` only warns, it does not refuse a plain `#rrggbb` pair that
  comes up short of WCAG AA (4.5:1) for `accent` against `on_accent`. A named CSS
  color or `rgb()` is accepted but not checked (its contrast is not computed).
- `side_panel_file` and `side_panel_content_type` (`image/jpeg`, `image/png` or
  `image/webp`) go together, or not at all. The image is shown beside every page
  this server renders, on viewports wide enough for it — not the sign-in form alone.
- `logo_svg_file` replaces the built-in logo markup exactly, so it can carry its own
  `<style>` for light and dark (`@media (prefers-color-scheme: dark)`), the same as
  for a background image.
- `extra_css_file` is appended after `accent`'s own rule, in every page's `<style>`:
  anything a fixed `accent`/`side_panel` pair cannot express (a page background, a
  decorative shape, an `@font-face`). It is not validated the way `accent` is — a
  deployment names its own file, not attacker input — so a mistake here can break a
  page's layout. It stays CSS only: the pages' policy allows no script but this
  server's own (`script-src 'self'`).
- `footer_links` are plain label/address pairs, grouped at the end of the card's
  footer, after the "secured by Akwaba ID" line; `hide_secured_by` leaves that line
  out.
- `background_file` and `background_content_type` (`image/jpeg`, `image/png`,
  `image/webp` or `image/svg+xml`) go together, or not at all. The image is served at
  `/branding/background` and used only where `extra_css_file` names it, for instance
  `body{background:url(branding/background) bottom/100% auto no-repeat}`. An SVG may
  animate itself with its own CSS: it plays as a background image, with no script.
- `fonts` maps a file name (letters, digits, `-`, `_`, `.`, ending in `.woff2` or
  `.woff`) to its path; it is served at `/branding/fonts/{name}` for `extra_css_file`'s
  `@font-face` rules, for instance `src:url(branding/fonts/Brand-Regular.woff2)`. The
  pages allow fonts from this server only (`font-src 'self'`): a `data:` URL or a font
  from another origin is refused by the browser.
- `texts` replaces messages, by language code and message name (the fields of `Txt` in
  `crates/server/src/i18n.rs`, `title`, `login`, `consent_title`, the mails' subjects
  and bodies...). `run` refuses an unknown language or message name. With
  `product_name` set, every message that names "Akwaba ID" names the product instead,
  mails included; `texts` then applies on top, for instance where the sentence needs
  rewording around the new name.
- `particles` adds a decorative layer of drifting dots, joined by a line when close,
  behind the card on every page, drawn by this server's own `particles.js` on a
  `<canvas>` (hidden from assistive technologies, no pointer events, one still frame
  when reduced motion is asked for). Every field is optional: `colors` (dots pick one
  at random), `count` and `area` (about `count` dots per `area` thousand square
  pixels, 500 at most), `size` (largest radius), `opacity`, `speed`,
  `link_distance`, `link_color`, `link_opacity`, `link_width`. Without `particles`,
  pages have no canvas and load no such script.
- The language switch is a list, with a button that `lang-select.js` (served by this
  server) hides, so that picking a language applies it at once; with scripts blocked,
  the button stays and works the same.

## Directories (LDAP, Active Directory)

An account's password may be checked by an LDAP directory. Declare the directory, then
give the account `"directory"` instead of `"password_hash"` (in the configuration, or
with `/admin/credentials` and the console, "Password: checked by the directory").

Active Directory, binding with the user principal name:

```json
"directories": [
  {
    "name": "corp",
    "url": "ldaps://dc1.corp.example:636",
    "user_template": "{login}@corp.example",
    "ca_file": "/etc/akwaba-id/corp-ca.pem"
  }
]
```

OpenLDAP or any directory where the login is not in the DN, through a search by a
service account with read access:

```json
"directories": [
  {
    "name": "ldap",
    "url": "ldap://ldap.example.org:389",
    "starttls": true,
    "search": {
      "base": "dc=example,dc=org",
      "filter": "(&(objectClass=inetOrgPerson)(uid={login}))",
      "bind_dn": "cn=akwaba,ou=services,dc=example,dc=org",
      "password_file": "/etc/akwaba-id/ldap-service-password"
    }
  }
]
```

- The connection is LDAPS, or LDAP with `starttls`; plain LDAP is accepted only to a
  directory on the same machine. `ca_file` names the internal authority that signed the
  directory's certificate; without it, the public web authorities are trusted.
- For Active Directory, `(&(objectClass=user)(sAMAccountName={login}))` is the usual
  search filter. A disabled, locked or expired account fails its bind, so it cannot sign
  in; its tokens live until they expire, or until revoked (`akwaba-id admin revoke-tokens --user N`).
- The directory only checks passwords. Accounts, organizations, levels and roles are
  managed here, through the model, as for any account. Passkeys and authenticator apps
  work on top of a directory password.
- `timeout` (seconds, 5 by default) bounds each step. When the directory cannot be
  reached, sign-in pages say the service is unavailable and nothing is counted against
  the account.

### Provisioning from groups

With `provision`, a person the directory knows signs in without an account made by
hand: their groups decide whether an account is created, where, and which roles it
holds. Nothing is done by the directory itself. Each change is a request of the
administrator account `acting_as` (the Invite, GrantRole, RevokeRole and RevokeTokens of
the administration API), authorized by the model exactly as if that account made it;
a refused request is not applied, and is logged (`provisioning_refused`). So no group
can give more than that account may: use an organization's administrator to keep the
directory inside that organization.

```json
"directories": [
  {
    "name": "corp",
    "url": "ldaps://dc1.corp.example:636",
    "ca_file": "/etc/akwaba-id/corp-ca.pem",
    "search": {
      "base": "dc=corp,dc=example",
      "filter": "(&(objectClass=user)(sAMAccountName={login}))",
      "bind_dn": "CN=akwaba,OU=Services,DC=corp,DC=example",
      "password_file": "/etc/akwaba-id/ldap-service-password"
    },
    "provision": {
      "acting_as": 12,
      "accounts": [
        { "group": "CN=Akwaba users,OU=Groups,DC=corp,DC=example", "org": 3, "level": 20 }
      ],
      "roles": [
        { "group": "CN=Billing,OU=Groups,DC=corp,DC=example", "client": 4, "rank": 2 }
      ]
    }
  }
]
```

- The groups come from `groups_attribute` (`memberOf` by default), read with the
  service account in search mode, or as the person with a DN template. A UPN template
  cannot name the entry: use search mode to provision from Active Directory.
- Groups are compared as the directory writes them, without case. `memberOf` lists
  direct membership only; nested groups are not followed.
- At each sign-in of a person the directory knows: an unknown login gets an account from
  the first account rule whose group the person is in (next free identifier, the
  scope and level of the rule); each role a rule names is granted or revoked so that it
  is held exactly while the person is in a group giving it. Roles no rule names are
  never touched.
- A person in no account group cannot sign in; their account is kept, and its tokens
  are revoked. Moving between account rules does not change an existing account's
  organization or level.
- Changes happen at sign-in: someone removed from a group keeps the role until their
  next sign-in or until their tokens expire. Revoke their tokens for an immediate stop.

## Upgrades

Before 1.0 the configuration format and the administration API may change between
versions; read the changelog. The database schema is versioned and the server refuses a
database it does not know rather than guess. Back up before upgrading.
