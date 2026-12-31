//! Command line entry point.
//!
//! ```text
//! akwaba-id run <config.json>        serve
//! akwaba-id hash-password            read a password on stdin, print its Argon2id hash
//! akwaba-id secret-digest           read a client secret on stdin, print its digest
//! akwaba-id gen-key <file> [alg] [--vault <vault>]
//!                                    write a new signing key (mode 0600); alg is EdDSA
//!                                    (default, 32-byte seed), ES256 (PKCS#8 DER) or, resistant
//!                                    to quantum computers, ML-DSA-44, ML-DSA-65 or ML-DSA-87
//!                                    (FIPS 204, 32-byte seed); with a vault, the key is
//!                                    written sealed
//! akwaba-id vault init <vault>       create a vault (passphrase on stdin)
//! akwaba-id vault seal <vault> <key> <sealed>
//!                                    seal an existing key file (passphrase on stdin)
//! akwaba-id vault add-passphrase <vault>
//!                                    add a slot (current then new passphrase on stdin)
//! akwaba-id vault remove-passphrase <vault> <slot>
//!                                    remove a slot (a passphrase of another slot on stdin)
//! akwaba-id vault slots <vault>      list the slots (passphrase on stdin)
//! akwaba-id gen-totp-key <file> --vault <vault>
//!                                    key encrypting authenticator app secrets, sealed
//! akwaba-id backup <database> <file> consistent copy of the database, while it runs
//! akwaba-id admin ...                administration API client (`akwaba-id admin` for help)
//! ```
//!
//! Passphrases are read from standard input, one per line, so that they never appear in
//! the process list or the shell history: pipe them from `systemd-ask-password` or a
//! file readable by the operator only. At startup, the configuration's `vault` gives the
//! vault file and optionally `passphrase_file` (for instance a systemd credential);
//! without it, the passphrase is the first line of standard input.

#![forbid(unsafe_code)]

mod admin_cli;

use authz::{Scope, User};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use server::branding::{self, Accent, Asset, Branding};
use server::vault::{self, Kdf, Vault};
use server::{Account, AdminConfig, App, Client, Config, LevelPolicy};
use std::io::Read;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    issuer: String,
    bind: String,
    /// Path of the key written by `gen-key`: it signs every new token.
    signing_key: String,
    /// Keys of other algorithms for the ID tokens of the applications asking for them
    /// (`id_token_alg`): an RS256 key, which OpenID Connect requires providers to offer.
    #[serde(default)]
    id_token_signing_keys: Vec<String>,
    /// Keys signed with before a rotation, still accepted until their tokens expire.
    #[serde(default)]
    retired_signing_keys: Vec<String>,
    /// SQLite database file. Without it, state is kept in memory and lost on restart.
    database: Option<String>,
    #[serde(default = "d_access")]
    access_ttl: u64,
    #[serde(default = "d_access")]
    id_ttl: u64,
    #[serde(default = "d_refresh")]
    refresh_ttl: u64,
    /// Lifetime of a browser session (single sign-on), in seconds; 8 hours by default.
    #[serde(default = "d_session")]
    session_ttl: u64,
    /// Reverse proxies in front of the server, whose `X-Forwarded-For` is believed.
    #[serde(default)]
    trusted_proxies: Vec<std::net::IpAddr>,
    /// Bearer token of `/metrics` (at least 32 characters); absent, no `/metrics`.
    #[serde(default)]
    metrics_token: Option<String>,
    /// One JSON line per request on standard error; on by default.
    #[serde(default = "d_true")]
    access_log: bool,
    /// Outgoing mail; absent, no password reset or address verification.
    smtp: Option<FileSmtp>,
    /// Sealed key of authenticator app secrets (`gen-totp-key`); absent, no TOTP.
    totp_key: Option<String>,
    clients: Vec<FileClient>,
    accounts: Vec<FileAccount>,
    #[serde(default)]
    org_apps: Vec<(u64, u64)>,
    #[serde(default)]
    app_roles: Vec<(u64, u64, u64)>,
    /// Administration API; absent, `/admin` is not served.
    admin: Option<FileAdmin>,
    /// Vault that sealed the signing keys; absent, key files are read as they are.
    vault: Option<FileVault>,
    /// External OpenID Connect providers, for accounts that link an identity there.
    #[serde(default)]
    providers: Vec<FileProvider>,
    /// LDAP directories (Active Directory, OpenLDAP) that check the passwords of the
    /// accounts naming them.
    #[serde(default)]
    directories: Vec<FileDirectory>,
    /// SAML 2.0 identity provider for the service providers listed.
    saml: Option<FileSaml>,
    /// A deployment's own look, replacing Akwaba ID's on every page; absent, nothing
    /// changes.
    branding: Option<FileBranding>,
}

/// See `server::branding::Branding`, which this becomes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBranding {
    product_name: Option<String>,
    /// Read once at startup; the file's own content is the logo markup.
    logo_svg_file: Option<String>,
    /// `logo_light_file`/`logo_light_content_type` and `logo_dark_file`/
    /// `logo_dark_content_type` each go together, or not at all; `content_type` is
    /// `image/jpeg`, `image/png`, `image/webp` or `image/svg+xml`. Set together with
    /// `logo_svg_file`, they take over from it (see `Branding::logo_light`).
    logo_light_file: Option<String>,
    logo_light_content_type: Option<String>,
    logo_dark_file: Option<String>,
    logo_dark_content_type: Option<String>,
    /// `accent`, `accent_hover` and `on_accent` go together, or not at all.
    accent: Option<String>,
    accent_hover: Option<String>,
    on_accent: Option<String>,
    /// `side_panel_file` and `side_panel_content_type` go together, or not at all.
    side_panel_file: Option<String>,
    /// `image/jpeg`, `image/png` or `image/webp`.
    side_panel_content_type: Option<String>,
    /// See `server::branding::Branding::extra_css`.
    extra_css_file: Option<String>,
    favicon_ico_file: Option<String>,
    icon_svg_file: Option<String>,
    apple_touch_icon_file: Option<String>,
    /// Extra links in the card's footer (label, address).
    #[serde(default)]
    footer_links: Vec<(String, String)>,
    /// See `server::branding::Branding::hide_secured_by`.
    #[serde(default)]
    hide_secured_by: bool,
    /// `background_file` and `background_content_type` go together, or not at all;
    /// `image/jpeg`, `image/png`, `image/webp` or `image/svg+xml`. See
    /// `server::branding::Branding::background`.
    background_file: Option<String>,
    background_content_type: Option<String>,
    /// See `server::branding::Branding::client_icons`, keyed by `client_id`.
    #[serde(default)]
    client_icons: std::collections::HashMap<String, FileClientIcon>,
    /// Messages replaced, by language code (`fr`) then message name (`title`); see
    /// `server::branding::Branding::texts`.
    #[serde(default)]
    texts: std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    /// Font files by served name (`Brand-Regular.woff2`), each a `.woff2` or `.woff`
    /// file's path; see `server::branding::Branding::fonts`.
    #[serde(default)]
    fonts: std::collections::HashMap<String, String>,
    /// See `server::branding::Branding::particles`.
    particles: Option<FileParticles>,
}

/// See `server::branding::Particles`; every field is optional.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileParticles {
    colors: Option<Vec<String>>,
    count: Option<u32>,
    area: Option<u32>,
    size: Option<f64>,
    opacity: Option<f64>,
    speed: Option<f64>,
    link_distance: Option<f64>,
    link_color: Option<String>,
    link_opacity: Option<f64>,
    link_width: Option<f64>,
}

/// `file` and `content_type` go together; `content_type` is `image/jpeg`, `image/png`,
/// `image/webp` or `image/svg+xml`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileClientIcon {
    file: String,
    content_type: String,
}

/// The identity provider signs with the RS256 key (`id_token_signing_keys`); its certificate is
/// published in `/saml/metadata`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSaml {
    /// PEM certificate of the RS256 key (`openssl req -x509 -key ...`).
    certificate_file: String,
    service_providers: Vec<FileSp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSp {
    /// Its entity ID, the `Issuer` of its requests.
    entity_id: String,
    /// Its Assertion Consumer Service (HTTP-POST binding).
    acs_url: String,
    /// Its application in the authorization model, distinct from every client's.
    num: u64,
    /// `persistent` (the account's identifier, by default) or `email`.
    #[serde(default)]
    name_id: server::saml::NameId,
}

/// An LDAP directory. Either `user_template` (bind as the login turned into a name) or
/// `search` (find the entry with a service account, then bind as it).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDirectory {
    /// Short name, in the accounts it serves.
    name: String,
    /// `ldaps://dc1.corp.example:636`, or `ldap://...` with `starttls`.
    url: String,
    #[serde(default)]
    starttls: bool,
    /// `{login}@corp.example` (Active Directory) or
    /// `uid={login},ou=people,dc=example,dc=org`.
    user_template: Option<String>,
    search: Option<FileSearch>,
    /// PEM file of the authorities the directory's certificate chains to (an internal
    /// authority, typically); absent, the public web authorities.
    ca_file: Option<String>,
    /// Seconds per step; 5 by default.
    #[serde(default = "d_dir_timeout")]
    timeout: u64,
    /// Accounts and roles created from the person's groups, at sign-in.
    provision: Option<FileProvision>,
}

/// Requests made, at each sign-in, by the administrator account `acting_as`: they are
/// authorized by the model like any of its requests.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileProvision {
    acting_as: u64,
    /// The attribute listing an entry's groups; `memberOf` by default.
    #[serde(default = "d_groups_attribute")]
    groups_attribute: String,
    /// The first rule whose group the person is in creates the account.
    #[serde(default)]
    accounts: Vec<FileAccountRule>,
    /// Each role is held exactly while the person is in one of the groups giving it.
    #[serde(default)]
    roles: Vec<FileRoleRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAccountRule {
    group: String,
    /// The organization; absent, the operator.
    org: Option<u64>,
    level: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRoleRule {
    group: String,
    client: u64,
    rank: u64,
}

fn d_groups_attribute() -> String {
    "memberOf".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSearch {
    /// `dc=corp,dc=example`.
    base: String,
    /// `(&(objectClass=user)(sAMAccountName={login}))`.
    filter: String,
    /// The service account.
    bind_dn: String,
    /// File holding its password.
    password_file: String,
}

fn d_dir_timeout() -> u64 {
    5
}

/// An external OpenID Connect provider. Register this server there as a confidential
/// client with the redirect address `<issuer>/upstream/callback`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileProvider {
    /// `oidc` (by default) or `github`.
    #[serde(default)]
    kind: server::upstream::Kind,
    /// Short name, lowercase (`google`).
    name: String,
    /// Identifier in the authorization model, distinct for each provider.
    num: u64,
    /// What the sign-in button names (`Google`).
    label: String,
    /// The provider's issuer, exactly as its discovery document gives it; for GitHub,
    /// `https://github.com` by default, or a GitHub Enterprise Server's address.
    issuer: Option<String>,
    client_id: String,
    /// File holding the client secret; absent for a public client (PKCE alone).
    client_secret_file: Option<String>,
    /// Scopes asked; `openid email` by default, none for GitHub.
    scope: Option<String>,
}

/// Outgoing mail, for password reset and address verification.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSmtp {
    host: String,
    /// 465 for `tls`, 587 for `starttls` by default.
    port: Option<u16>,
    security: server::mail::Security,
    username: Option<String>,
    /// File holding the password (for instance a systemd credential).
    password_file: Option<String>,
    /// `Akwaba ID <id@example.com>`.
    from: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileVault {
    file: String,
    /// File holding the passphrase; absent, it is the first line of standard input.
    passphrase_file: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAdmin {
    /// A registered client: the administration console.
    client_id: String,
    /// Largest account level holding each permission (smaller is more powerful).
    manage_users: u64,
    manage_org_apps: u64,
    manage_app_roles: u64,
    /// Registering and retiring applications; level 0 (the top operator) by default.
    #[serde(default)]
    manage_apps: u64,
}

fn d_access() -> u64 {
    300
}
fn d_session() -> u64 {
    8 * 3600
}
fn d_refresh() -> u64 {
    30 * 24 * 3600
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileClient {
    client_id: String,
    num: u64,
    redirect_uris: Vec<String>,
    /// Output of `secret-digest`; absent for public clients.
    secret_digest: Option<String>,
    /// Public JWKs (Ed25519 or P-256) of a client that authenticates with
    /// `private_key_jwt`, instead of a secret.
    #[serde(default)]
    jwks: Vec<serde_json::Value>,
    /// Clients this one may exchange its users' access tokens for (RFC 8693).
    #[serde(default)]
    exchange_to: Vec<String>,
    /// Where people may be sent back after logout.
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    /// A third-party application: ask the person's consent.
    #[serde(default)]
    consent: bool,
    /// A confidential client that may leave out PKCE, its `nonce` then being its
    /// protection (RFC 9700, 2.1.1). Off by default; refused for a public client.
    #[serde(default)]
    pkce_optional: bool,
    /// A client with a secret that may send it in the form (`client_secret_post`).
    #[serde(default)]
    secret_post: bool,
    /// Algorithm of its ID tokens, one of the server's keys (`RS256`, for instance);
    /// absent, the signing key's.
    #[serde(default)]
    id_token_alg: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAccount {
    login: String,
    /// Output of `hash-password`; absent for an account of a directory.
    #[serde(default)]
    password_hash: String,
    /// The directory that checks its password, by name.
    #[serde(default)]
    directory: Option<String>,
    id: u64,
    /// Organization identifier, absent for operator accounts.
    org: Option<u64>,
    level: u64,
    email: Option<String>,
}

/// Passphrases from standard input, one per line (at most `n`).
fn stdin_passphrases(n: usize) -> Result<Vec<Zeroizing<String>>, String> {
    let mut s = Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())?;
    let v: Vec<_> = s
        .lines()
        .take(n)
        .map(|l| Zeroizing::new(l.trim_end_matches('\r').to_owned()))
        .collect();
    if v.len() < n || v.iter().any(|p| p.is_empty()) {
        return Err(format!(
            "expected {n} passphrase(s) on standard input, one per line"
        ));
    }
    Ok(v)
}

fn unlock(path: &str, passphrase: Option<&str>) -> Result<Vault, String> {
    let json = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let p = match passphrase {
        Some(p) => Zeroizing::new(p.to_owned()),
        None => stdin_passphrases(1)?.remove(0),
    };
    Vault::unlock(&json, &p).map_err(|e| format!("{path}: {e}"))
}

/// Write a vault file in place: a new file of mode 0600 renamed over the old one.
fn write_vault(path: &str, v: &Vault) -> Result<(), String> {
    let tmp = format!("{path}.new");
    let _ = std::fs::remove_file(&tmp);
    write_secret(&tmp, v.to_json().as_bytes()).map_err(|e| format!("{tmp}: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{path}: {e}"))
}

fn vault_command(args: &[String]) -> Result<(), String> {
    match (args.first().map(String::as_str), args.len()) {
        (Some("init"), 2) => {
            if std::path::Path::new(&args[1]).exists() {
                return Err(format!("{}: already exists", args[1]));
            }
            let p = stdin_passphrases(1)?.remove(0);
            let v = Vault::create(&p, Kdf::STRONG)?;
            write_secret(&args[1], v.to_json().as_bytes()).map_err(|e| format!("{}: {e}", args[1]))
        }
        (Some("seal"), 4) => {
            let v = unlock(&args[1], None)?;
            let key =
                Zeroizing::new(std::fs::read(&args[2]).map_err(|e| format!("{}: {e}", args[2]))?);
            if vault::is_sealed(&key) {
                return Err(format!("{}: already sealed", args[2]));
            }
            read_raw_key(&key).map_err(|e| format!("{}: {e}", args[2]))?;
            let sealed = v.seal(vault::SIGNING_KEY, &key)?;
            write_secret(&args[3], sealed.as_bytes()).map_err(|e| format!("{}: {e}", args[3]))?;
            eprintln!("sealed; now delete {} securely", args[2]);
            Ok(())
        }
        (Some("add-passphrase"), 2) => {
            let mut p = stdin_passphrases(2)?;
            let mut v = unlock(&args[1], Some(&p[0]))?;
            let id = v.add_slot(&p.remove(1), Kdf::STRONG)?;
            write_vault(&args[1], &v)?;
            eprintln!("slot {id} added");
            Ok(())
        }
        (Some("remove-passphrase"), 3) => {
            let id: u32 = args[2]
                .parse()
                .map_err(|_| format!("{}: not a slot number", args[2]))?;
            let mut v = unlock(&args[1], None)?;
            v.remove_slot(id)?;
            write_vault(&args[1], &v)
        }
        (Some("slots"), 2) => {
            for (id, k) in unlock(&args[1], None)?.slots() {
                println!("slot {id}: argon2id m={} KiB t={} p={}", k.m_kib, k.t, k.p);
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

const USAGE: &str = "usage: akwaba-id run <config.json> | hash-password | secret-digest | admin ... \
| gen-key <file> [EdDSA|ES256|ML-DSA-44|ML-DSA-65|ML-DSA-87|RS256] [--vault <vault>] | vault init <vault> | vault seal <vault> <key> <sealed> \
| vault add-passphrase <vault> | vault remove-passphrase <vault> <slot> | vault slots <vault> | backup <database> <file> | gen-totp-key <file> --vault <vault>";

fn stdin_line() -> Result<String, String> {
    let mut s = String::new();
    std::io::stdin()
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())?;
    Ok(s.trim_end_matches(['\r', '\n']).to_owned())
}

fn d_true() -> bool {
    true
}

/// Reads the files a deployment's `branding` names, once, at startup; `None`
/// (absent in the configuration) leaves `Branding::default()`, Akwaba ID's own look.
fn load_branding(f: Option<FileBranding>) -> Result<Branding, String> {
    let Some(f) = f else {
        return Ok(Branding::default());
    };
    let bytes = |path: &str| -> Result<std::sync::Arc<[u8]>, String> {
        Ok(std::fs::read(path)
            .map_err(|e| format!("{path}: {e}"))?
            .into())
    };
    let text = |path: &str| -> Result<String, String> {
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
    };
    let accent = match (f.accent, f.accent_hover, f.on_accent) {
        (None, None, None) => None,
        (Some(accent), Some(hover), Some(on_accent)) => {
            for c in [&accent, &hover, &on_accent] {
                if !branding::color_acceptable(c) {
                    return Err(format!("branding: {c:?} is not an acceptable color"));
                }
            }
            if let Some(ratio) = branding::hex_contrast(&accent, &on_accent)
                && ratio < 4.5
            {
                eprintln!(
                    "warning: branding's accent {accent} on {on_accent} has a contrast \
ratio of {ratio:.1}:1, short of the 4.5:1 WCAG AA asks of button text"
                );
            }
            Some(Accent {
                accent,
                hover,
                on_accent,
            })
        }
        _ => return Err("branding: accent, accent_hover and on_accent go together".into()),
    };
    let side_panel = match (&f.side_panel_file, f.side_panel_content_type.as_deref()) {
        (None, None) => None,
        (Some(path), Some(ct)) => {
            let content_type: &'static str = match ct {
                "image/jpeg" => "image/jpeg",
                "image/png" => "image/png",
                "image/webp" => "image/webp",
                other => {
                    return Err(format!(
                        "branding: side_panel_content_type {other:?} is not \
image/jpeg, image/png or image/webp"
                    ));
                }
            };
            Some(Asset {
                bytes: bytes(path)?,
                content_type,
            })
        }
        _ => {
            return Err("branding: side_panel_file and side_panel_content_type go together".into());
        }
    };
    let image_content_type = |label: &str, ct: &str| -> Result<&'static str, String> {
        match ct {
            "image/jpeg" => Ok("image/jpeg"),
            "image/png" => Ok("image/png"),
            "image/webp" => Ok("image/webp"),
            "image/svg+xml" => Ok("image/svg+xml"),
            other => Err(format!(
                "branding: {label} {other:?} is not image/jpeg, image/png, image/webp \
or image/svg+xml"
            )),
        }
    };
    let mut client_icons = std::collections::HashMap::with_capacity(f.client_icons.len());
    for (client_id, icon) in &f.client_icons {
        let content_type = image_content_type(
            &format!("client_icons[{client_id:?}].content_type"),
            &icon.content_type,
        )?;
        client_icons.insert(
            client_id.clone(),
            Asset {
                bytes: bytes(&icon.file)?,
                content_type,
            },
        );
    }
    let logo_light = match (&f.logo_light_file, f.logo_light_content_type.as_deref()) {
        (None, None) => None,
        (Some(path), Some(ct)) => Some(Asset {
            bytes: bytes(path)?,
            content_type: image_content_type("logo_light_content_type", ct)?,
        }),
        _ => {
            return Err("branding: logo_light_file and logo_light_content_type go together".into());
        }
    };
    let logo_dark = match (&f.logo_dark_file, f.logo_dark_content_type.as_deref()) {
        (None, None) => None,
        (Some(path), Some(ct)) => Some(Asset {
            bytes: bytes(path)?,
            content_type: image_content_type("logo_dark_content_type", ct)?,
        }),
        _ => {
            return Err("branding: logo_dark_file and logo_dark_content_type go together".into());
        }
    };
    let mut fonts = std::collections::HashMap::with_capacity(f.fonts.len());
    for (name, path) in &f.fonts {
        let content_type = if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            || name.starts_with('.')
        {
            return Err(format!(
                "branding: fonts name {name:?} may only have letters, digits, '-', '_' and '.'"
            ));
        } else if name.ends_with(".woff2") {
            "font/woff2"
        } else if name.ends_with(".woff") {
            "font/woff"
        } else {
            return Err(format!(
                "branding: fonts name {name:?} must end in .woff2 or .woff"
            ));
        };
        fonts.insert(
            name.clone(),
            Asset {
                bytes: bytes(path)?,
                content_type,
            },
        );
    }
    let particles = match f.particles {
        None => None,
        Some(p) => {
            let d = branding::Particles::default();
            let colors = p.colors.unwrap_or(d.colors);
            let link_color = p.link_color.unwrap_or(d.link_color);
            for c in colors.iter().chain([&link_color]) {
                if !branding::color_acceptable(c) {
                    return Err(format!(
                        "branding: particles color {c:?} is not a CSS color"
                    ));
                }
            }
            if colors.is_empty() {
                return Err("branding: particles colors is empty".into());
            }
            let out = branding::Particles {
                colors,
                count: p.count.unwrap_or(d.count).min(500),
                area: p.area.unwrap_or(d.area).max(1),
                size: p.size.unwrap_or(d.size),
                opacity: p.opacity.unwrap_or(d.opacity),
                speed: p.speed.unwrap_or(d.speed),
                link_distance: p.link_distance.unwrap_or(d.link_distance),
                link_color,
                link_opacity: p.link_opacity.unwrap_or(d.link_opacity),
                link_width: p.link_width.unwrap_or(d.link_width),
            };
            let finite_in = |v: f64, lo: f64, hi: f64| v.is_finite() && (lo..=hi).contains(&v);
            if !(finite_in(out.size, 0.0, 100.0)
                && finite_in(out.opacity, 0.0, 1.0)
                && finite_in(out.speed, 0.0, 20.0)
                && finite_in(out.link_distance, 0.0, 1000.0)
                && finite_in(out.link_opacity, 0.0, 1.0)
                && finite_in(out.link_width, 0.0, 20.0))
            {
                return Err(
                    "branding: particles size (0 to 100), opacity (0 to 1), speed \
(0 to 20), link_distance (0 to 1000), link_opacity (0 to 1) or link_width (0 to 20) \
is out of range"
                        .into(),
                );
            }
            Some(out)
        }
    };
    let texts = load_texts(f.product_name.as_deref(), &f.texts)?;
    let background = match (&f.background_file, f.background_content_type.as_deref()) {
        (None, None) => None,
        (Some(path), Some(ct)) => Some(Asset {
            bytes: bytes(path)?,
            content_type: image_content_type("background_content_type", ct)?,
        }),
        _ => {
            return Err("branding: background_file and background_content_type go together".into());
        }
    };
    Ok(Branding {
        product_name: f.product_name,
        logo_svg: f.logo_svg_file.as_deref().map(text).transpose()?,
        logo_light,
        logo_dark,
        accent,
        side_panel,
        extra_css: f.extra_css_file.as_deref().map(text).transpose()?,
        favicon_ico: f
            .favicon_ico_file
            .as_deref()
            .map(|p| -> Result<Asset, String> {
                Ok(Asset {
                    bytes: bytes(p)?,
                    content_type: "image/x-icon",
                })
            })
            .transpose()?,
        icon_svg: f
            .icon_svg_file
            .as_deref()
            .map(text)
            .transpose()?
            .map(Into::into),
        apple_touch_icon: f
            .apple_touch_icon_file
            .as_deref()
            .map(|p| -> Result<Asset, String> {
                Ok(Asset {
                    bytes: bytes(p)?,
                    content_type: "image/png",
                })
            })
            .transpose()?,
        footer_links: f.footer_links,
        hide_secured_by: f.hide_secured_by,
        background,
        texts,
        fonts,
        particles,
        client_icons,
    })
}

/// `Branding::texts`: for every language, its built-in messages with `product` in
/// place of "Akwaba ID", then `texts`'s own for that language on top. Only languages
/// that end up differing from the built-in messages get an entry. The messages are
/// read once at startup and live as long as the server, hence `Box::leak`.
fn load_texts(
    product: Option<&str>,
    texts: &std::collections::HashMap<String, std::collections::HashMap<String, String>>,
) -> Result<std::collections::HashMap<server::i18n::Lang, &'static server::i18n::Txt>, String> {
    use server::i18n::{Lang, Txt};
    for code in texts.keys() {
        if Lang::from_code(code).is_none_or(|l| l.code() != code) {
            let all: Vec<&str> = Lang::ALL.iter().map(|l| l.code()).collect();
            return Err(format!(
                "branding: texts language {code:?} is not one of {}",
                all.join(", ")
            ));
        }
    }
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let mut out = std::collections::HashMap::new();
    for lang in Lang::ALL {
        let own = texts.get(lang.code());
        if product.is_none() && own.is_none() {
            continue;
        }
        let mut t: Txt = lang.txt().clone();
        if let Some(p) = product {
            t.each_mut(|v| {
                if v.contains("Akwaba ID") {
                    *v = leak(v.replace("Akwaba ID", p));
                }
            });
        }
        for (key, value) in own.into_iter().flatten() {
            match t.field_mut(key) {
                Some(v) => *v = leak(value.clone()),
                None => {
                    return Err(format!(
                        "branding: texts.{}.{key} is not a message name (see Txt in \
crates/server/src/i18n.rs)",
                        lang.code()
                    ));
                }
            }
        }
        out.insert(lang, &*Box::leak(Box::new(t)));
    }
    Ok(out)
}

fn load(path: &str) -> Result<(App, String), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let f: FileConfig = serde_json::from_str(&raw).map_err(|e| format!("{path}: {e}"))?;
    if f.metrics_token.as_ref().is_some_and(|t| t.len() < 32) {
        return Err(format!(
            "{path}: metrics_token must have at least 32 characters"
        ));
    }
    let vault = match &f.vault {
        Some(fv) => {
            let p = match &fv.passphrase_file {
                Some(pf) => {
                    let s = Zeroizing::new(
                        std::fs::read_to_string(pf).map_err(|e| format!("{pf}: {e}"))?,
                    );
                    Some(Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned()))
                }
                None => None,
            };
            Some(unlock(&fv.file, p.as_deref().map(String::as_str))?)
        }
        None => None,
    };
    let mut keys = tokens::KeySet::new(read_key(&f.signing_key, vault.as_ref())?);
    for path in &f.retired_signing_keys {
        keys.retire(read_key(path, vault.as_ref())?);
    }
    for path in &f.id_token_signing_keys {
        keys.add_id_token_key(read_key(path, vault.as_ref())?)
            .map_err(|e| format!("{path}: {e}"))?;
    }
    let totp_key = match &f.totp_key {
        Some(path) => {
            let v = vault
                .as_ref()
                .ok_or(format!("{path}: totp_key needs a vault"))?;
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let k = v
                .open(server::totp::VAULT_PURPOSE, &bytes)
                .map_err(|e| format!("{path}: {e}"))?;
            Some(std::sync::Arc::new(server::totp::SecretKey::new(&k)?))
        }
        None => None,
    };
    // The master key is wiped here: the signing keys and the TOTP key are all that the
    // server keeps.
    drop(vault);

    let mut clients = Vec::new();
    for c in f.clients {
        let secret_sha256 = match c.secret_digest {
            Some(d) => {
                let b = URL_SAFE_NO_PAD
                    .decode(d)
                    .map_err(|e| format!("{}: {e}", c.client_id))?;
                Some(
                    b.try_into()
                        .map_err(|_| format!("{}: bad secret digest", c.client_id))?,
                )
            }
            None => None,
        };
        if secret_sha256.is_some() && !c.jwks.is_empty() {
            return Err(format!(
                "{}: a client has a secret or keys, not both",
                c.client_id
            ));
        }
        if c.pkce_optional && secret_sha256.is_none() && c.jwks.is_empty() {
            return Err(format!("{}: a public client always uses PKCE", c.client_id));
        }
        if c.secret_post && secret_sha256.is_none() {
            return Err(format!(
                "{}: secret_post needs a client secret",
                c.client_id
            ));
        }
        let id_token_alg = match &c.id_token_alg {
            None => None,
            Some(a) => match tokens::Alg::parse(a) {
                Some(a) if keys.id_token_algs().contains(&a) => Some(a),
                _ => {
                    return Err(format!(
                        "{}: no signing key for id_token_alg {a}",
                        c.client_id
                    ));
                }
            },
        };
        let keys = c
            .jwks
            .iter()
            .map(tokens::ClientKey::from_jwk)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", c.client_id))?;
        clients.push(Client {
            client_id: c.client_id,
            num: c.num,
            redirect_uris: c.redirect_uris,
            secret_sha256,
            keys,
            exchange_to: c.exchange_to,
            post_logout_redirect_uris: c.post_logout_redirect_uris,
            consent: c.consent,
            pkce_optional: c.pkce_optional,
            secret_post: c.secret_post,
            id_token_alg,
        });
    }
    for c in &clients {
        if let Some(t) = c
            .exchange_to
            .iter()
            .find(|t| !clients.iter().any(|k| k.client_id == **t))
        {
            return Err(format!(
                "{}: exchange_to names an unknown client {t}",
                c.client_id
            ));
        }
    }
    let accounts: Vec<Account> = f
        .accounts
        .into_iter()
        .map(|a| Account {
            login: a.login,
            password_hash: a.password_hash,
            user: User {
                id: a.id,
                scope: a.org.map_or(Scope::Central, Scope::Org),
                level: a.level,
            },
            email: a.email,
            directory: a.directory,
        })
        .collect();
    for a in &accounts {
        match &a.directory {
            Some(d) if !f.directories.iter().any(|x| &x.name == d) => {
                return Err(format!("account {}: unknown directory {d}", a.login));
            }
            Some(_) if !a.password_hash.is_empty() => {
                return Err(format!(
                    "account {}: a directory account has no password_hash",
                    a.login
                ));
            }
            None if a.password_hash.is_empty() => {
                return Err(format!("account {}: password_hash missing", a.login));
            }
            _ => {}
        }
    }
    let model = authz::State {
        users: accounts.iter().map(|a| a.user).collect(),
        org_apps: f.org_apps,
        app_roles: f.app_roles,
        tokens: Vec::new(),
        apps: Vec::new(),
        providers: Vec::new(),
        links: Vec::new(),
    };
    let admin = match f.admin {
        Some(a) => {
            if !clients.iter().any(|c| c.client_id == a.client_id) {
                return Err(format!(
                    "admin client {} is not a registered client",
                    a.client_id
                ));
            }
            let policy = LevelPolicy {
                manage_users: a.manage_users,
                manage_org_apps: a.manage_org_apps,
                manage_app_roles: a.manage_app_roles,
                manage_apps: a.manage_apps,
            };
            Some(AdminConfig {
                client_id: a.client_id,
                policy,
            })
        }
        None => None,
    };
    let smtp: Option<std::sync::Arc<dyn server::mail::Outbox>> = match f.smtp {
        Some(m) => {
            let password = match &m.password_file {
                Some(pf) => {
                    let s = Zeroizing::new(
                        std::fs::read_to_string(pf).map_err(|e| format!("{pf}: {e}"))?,
                    );
                    Some(Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned()))
                }
                None => None,
            };
            let port = m.port.unwrap_or(match m.security {
                server::mail::Security::Tls => 465,
                server::mail::Security::Starttls => 587,
            });
            Some(std::sync::Arc::new(server::mail::Smtp::new(
                server::mail::SmtpConfig {
                    host: m.host,
                    port,
                    security: m.security,
                    username: m.username,
                    password,
                    from: m.from,
                },
            )?))
        }
        None => None,
    };
    let mut providers = Vec::new();
    for p in f.providers {
        let client_secret = match &p.client_secret_file {
            Some(sf) => {
                let s =
                    Zeroizing::new(std::fs::read_to_string(sf).map_err(|e| format!("{sf}: {e}"))?);
                Some(Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned()))
            }
            None => None,
        };
        use server::upstream::Kind;
        let issuer = match (p.kind, p.issuer) {
            (_, Some(i)) => i,
            (Kind::Github, None) => server::upstream::GITHUB.into(),
            (Kind::Oidc, None) => return Err(format!("provider {}: issuer missing", p.name)),
        };
        let scope = p.scope.unwrap_or_else(|| match p.kind {
            Kind::Oidc => "openid email".into(),
            Kind::Github => String::new(),
        });
        providers.push(server::upstream::Provider {
            kind: p.kind,
            num: p.num,
            name: p.name,
            label: p.label,
            issuer,
            client_id: p.client_id,
            client_secret,
            scope,
        });
    }
    let mut directories: Vec<std::sync::Arc<dyn server::directory::Directory>> = Vec::new();
    let mut provision = Vec::new();
    let saml = match &f.saml {
        None => None,
        Some(s) => {
            use rustls::pki_types::CertificateDer;
            use rustls::pki_types::pem::PemObject;
            let pem = std::fs::read(&s.certificate_file)
                .map_err(|e| format!("{}: {e}", s.certificate_file))?;
            let cert = CertificateDer::pem_slice_iter(&pem)
                .next()
                .ok_or_else(|| format!("{}: no certificate", s.certificate_file))?
                .map_err(|e| format!("{}: {e}", s.certificate_file))?;
            Some(server::saml::Idp {
                certificate: cert.to_vec(),
                sps: s
                    .service_providers
                    .iter()
                    .map(|p| server::saml::Sp {
                        entity_id: p.entity_id.clone(),
                        acs_url: p.acs_url.clone(),
                        num: p.num,
                        name_id: p.name_id,
                    })
                    .collect(),
            })
        }
    };
    for d in &f.directories {
        use server::directory::{BindName, DirectoryConfig, Ldap};
        let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
        let bind = match (&d.user_template, &d.search) {
            (Some(t), None) if t.contains("{login}") => BindName::Template(t.clone()),
            (None, Some(s)) if s.filter.contains("{login}") => {
                let pw = Zeroizing::new(
                    String::from_utf8(read(&s.password_file)?)
                        .map_err(|_| format!("{}: not UTF-8", s.password_file))?,
                );
                BindName::Search {
                    base: s.base.clone(),
                    filter: s.filter.clone(),
                    bind_dn: s.bind_dn.clone(),
                    bind_password: Zeroizing::new(pw.trim_end_matches(['\r', '\n']).to_owned()),
                }
            }
            _ => {
                return Err(format!(
                    "directory {}: give user_template or search, with {{login}}",
                    d.name
                ));
            }
        };
        if f.directories.iter().filter(|x| x.name == d.name).count() > 1 {
            return Err(format!("directory {} is configured twice", d.name));
        }
        let ca_pem = match &d.ca_file {
            Some(p) => read(p)?,
            None => Vec::new(),
        };
        if let Some(p) = &d.provision {
            if admin.is_none() {
                return Err(format!(
                    "directory {}: provisioning needs the administration policy (admin)",
                    d.name
                ));
            }
            provision.push(server::provision::Provision {
                directory: d.name.clone(),
                acting_as: p.acting_as,
                accounts: p
                    .accounts
                    .iter()
                    .map(|r| server::provision::AccountRule {
                        group: r.group.clone(),
                        scope: r.org.map_or(Scope::Central, Scope::Org),
                        level: r.level,
                    })
                    .collect(),
                roles: p
                    .roles
                    .iter()
                    .map(|r| server::provision::RoleRule {
                        group: r.group.clone(),
                        client: r.client,
                        rank: r.rank,
                    })
                    .collect(),
            });
        }
        directories.push(std::sync::Arc::new(Ldap::new(DirectoryConfig {
            name: d.name.clone(),
            url: d.url.clone(),
            starttls: d.starttls,
            bind,
            ca_pem,
            timeout: std::time::Duration::from_secs(d.timeout.max(1)),
            groups_attribute: d.provision.as_ref().map(|p| p.groups_attribute.clone()),
        })?));
    }
    let branding = load_branding(f.branding)?;
    let cfg = Config {
        issuer: f.issuer,
        directories,
        provision,
        saml,
        admin,
        clients,
        accounts,
        access_ttl: f.access_ttl,
        id_ttl: f.id_ttl,
        refresh_ttl: f.refresh_ttl,
        session_ttl: f.session_ttl,
        trusted_proxies: f.trusted_proxies,
        outbox: smtp,
        totp_key,
        metrics_token: f.metrics_token,
        access_log: f.access_log,
        upstream: (!providers.is_empty())
            .then(|| std::sync::Arc::new(server::upstream::Http::new()) as _),
        providers,
        branding,
    };
    let app = match &f.database {
        Some(db) => App::open(cfg, keys, model, server::system_clock(), db)?,
        None => {
            eprintln!("warning: no database configured, state is lost on restart");
            App::new(cfg, keys, model, server::system_clock())?
        }
    };
    for login in app.ignored_accounts() {
        eprintln!("warning: account {login} differs from the stored one; the stored one is used");
    }
    Ok((app, f.bind))
}

/// A key file is either a 32-byte Ed25519 seed or a P-256 key in PKCS#8 DER, as it is or
/// sealed by the vault.
fn read_key(path: &str, vault: Option<&Vault>) -> Result<tokens::SignKey, String> {
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| format!("{path}: {e}"))?);
    let raw = match (vault::is_sealed(&bytes), vault) {
        (true, Some(v)) => v
            .open(vault::SIGNING_KEY, &bytes)
            .map_err(|e| format!("{path}: {e}"))?,
        (true, None) => return Err(format!("{path}: sealed key, but no vault is configured")),
        (false, v) => {
            if v.is_some() {
                eprintln!("warning: {path} is not sealed; seal it with `akwaba-id vault seal`");
            }
            bytes
        }
    };
    read_raw_key(&raw).map_err(|e| format!("{path}: {e}"))
}

fn read_raw_key(bytes: &[u8]) -> Result<tokens::SignKey, String> {
    tokens::SignKey::from_file_bytes(bytes)
}

fn new_key(alg: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    match tokens::Alg::parse(alg) {
        Some(tokens::Alg::EdDSA) => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
            let k = Zeroizing::new(seed.to_vec());
            zeroize::Zeroize::zeroize(&mut seed);
            Ok(k)
        }
        Some(tokens::Alg::ES256) => {
            Ok(Zeroizing::new(tokens::p256_pkcs8(&tokens::p256_scalar()?)?))
        }
        Some(a @ (tokens::Alg::MlDsa44 | tokens::Alg::MlDsa65 | tokens::Alg::MlDsa87)) => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut()).map_err(|e| e.to_string())?;
            let mut file = Zeroizing::new(tokens::ML_DSA_FILE_PREFIX.to_vec());
            file.extend_from_slice(&a.name().as_bytes()[7..]);
            file.extend_from_slice(seed.as_ref());
            Ok(file)
        }
        Some(tokens::Alg::RS256) => Ok(Zeroizing::new(tokens::rsa_pkcs8()?)),
        None => Err(format!(
            "unknown algorithm {alg}, expected EdDSA, ES256, ML-DSA-44, ML-DSA-65, ML-DSA-87 or RS256"
        )),
    }
}

#[cfg(unix)]
fn write_secret(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(data)
}

#[cfg(not(unix))]
fn write_secret(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(data)
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("run") if args.len() == 3 => {
            let (app, bind) = load(&args[2])?;
            app.warm_providers();
            let listener = tokio::net::TcpListener::bind(&bind)
                .await
                .map_err(|e| format!("{bind}: {e}"))?;
            eprintln!("listening on {bind}");
            axum::serve(
                listener,
                server::router(app).into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|e| e.to_string())
        }
        Some("hash-password") => {
            println!("{}", server::hash_password(&stdin_line()?)?);
            Ok(())
        }
        Some("secret-digest") => {
            println!("{}", server::secret_digest(&stdin_line()?));
            Ok(())
        }
        Some("gen-key") if (3..=6).contains(&args.len()) => {
            let mut rest: Vec<&str> = args[3..].iter().map(String::as_str).collect();
            let vault_path = match rest.iter().position(|a| *a == "--vault") {
                Some(i) if i + 1 < rest.len() => {
                    let p = rest[i + 1].to_owned();
                    rest.drain(i..=i + 1);
                    Some(p)
                }
                Some(_) => return Err(USAGE.into()),
                None => None,
            };
            if rest.len() > 1 {
                return Err(USAGE.into());
            }
            let key = new_key(rest.first().copied().unwrap_or("EdDSA"))?;
            let out: Zeroizing<Vec<u8>> = match vault_path {
                Some(vp) => Zeroizing::new(
                    unlock(&vp, None)?
                        .seal(vault::SIGNING_KEY, &key)?
                        .into_bytes(),
                ),
                None => key,
            };
            write_secret(&args[2], &out).map_err(|e| format!("{}: {e}", args[2]))
        }
        Some("gen-totp-key") if args.len() == 5 && args[3] == "--vault" => {
            let mut k = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *k).map_err(|e| e.to_string())?;
            let sealed = unlock(&args[4], None)?.seal(server::totp::VAULT_PURPOSE, &*k)?;
            write_secret(&args[2], sealed.as_bytes()).map_err(|e| format!("{}: {e}", args[2]))
        }
        Some("backup") if args.len() == 4 => {
            server::store::Store::backup(&args[2], &args[3])?;
            eprintln!("{} written and checked", args[3]);
            Ok(())
        }
        Some("vault") => vault_command(&args[2..]),
        Some("admin") => std::process::exit(admin_cli::run(&args[2..])),
        _ => Err(USAGE.into()),
    }
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use server::i18n::Lang;
    use std::collections::HashMap;

    #[test]
    fn texts_take_the_product_name_then_the_configured_messages() {
        let texts = HashMap::from([(
            "fr".to_owned(),
            HashMap::from([(
                "title".to_owned(),
                "Se connecter à l'application".to_owned(),
            )]),
        )]);
        let t = load_texts(Some("Comptes Exemple"), &texts).unwrap();
        assert_eq!(t[&Lang::Fr].title, "Se connecter à l'application");
        assert!(t[&Lang::Fr].secured_by.contains("Comptes Exemple"));
        assert!(t[&Lang::En].mail_reset_body.ends_with("Comptes Exemple"));
        assert!(!t[&Lang::De].signout_question.contains("Akwaba ID"));
        assert_eq!(
            t.len(),
            Lang::ALL.len(),
            "a product name changes every language"
        );
        assert!(load_texts(None, &HashMap::new()).unwrap().is_empty());
        let bad = HashMap::from([(
            "fr".to_owned(),
            HashMap::from([("nope".to_owned(), String::new())]),
        )]);
        assert!(
            load_texts(None, &bad)
                .unwrap_err()
                .contains("texts.fr.nope")
        );
        let bad = HashMap::from([("fr-CA".to_owned(), HashMap::new())]);
        assert!(load_texts(None, &bad).is_err());
    }
}
