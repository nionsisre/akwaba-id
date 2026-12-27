//! Passwords checked by an LDAP directory: OpenLDAP, Active Directory, FreeIPA, 389 DS.
//!
//! An account of the model whose credentials name a directory has no password here: its
//! password is checked by a bind to the directory, over TLS (LDAPS, or StartTLS; plain
//! LDAP only to a directory on this machine). The account itself, its organization, level
//! and roles stay the model's: the directory only says whether the password is right, so
//! nothing the directory holds can widen what an account may do. Disabling a person in the
//! directory stops their next sign-in; their tokens live until they expire or are revoked.
//!
//! The bind name comes from the login in one of two ways: a template
//! (`{login}@corp.example`, the Active Directory UPN, or a DN such as
//! `uid={login},ou=people,dc=example,dc=org`, the login escaped as RFC 4514 requires), or a
//! search by a service account (`(sAMAccountName={login})`, escaped as RFC 4515 requires),
//! which must find exactly one entry.
//!
//! With `groups_attribute` (`memberOf`), the same exchange also reads the person's
//! groups, for provisioning (`provision`): with the service account in search mode, or
//! as the person, after the bind, when the template is a DN.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// How a login becomes the name the directory binds.
#[derive(Clone)]
pub enum BindName {
    /// `{login}` replaced: a DN when the template holds `=`, the login then escaped as an
    /// attribute value (RFC 4514); otherwise taken as it is (`{login}@corp.example`).
    Template(String),
    /// A search under `base` with `filter` (`{login}` escaped, RFC 4515), bound as
    /// `bind_dn`; exactly one entry must match, and its DN is bound.
    Search {
        base: String,
        filter: String,
        bind_dn: String,
        bind_password: Zeroizing<String>,
    },
}

#[derive(Clone)]
pub struct DirectoryConfig {
    /// Short name, in the credentials of the accounts it serves.
    pub name: String,
    /// `ldaps://host:636`, or `ldap://host:389` with `starttls`.
    pub url: String,
    pub starttls: bool,
    pub bind: BindName,
    /// Certificates (PEM) of the authorities the directory's certificate may chain to;
    /// empty, the public web authorities.
    pub ca_pem: Vec<u8>,
    /// Longest wait for each step (connection, bind, search).
    pub timeout: Duration,
    /// Attribute listing the groups of an entry (`memberOf`), read when set.
    pub groups_attribute: Option<String>,
}

impl std::fmt::Debug for DirectoryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectoryConfig")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("starttls", &self.starttls)
            .finish_non_exhaustive()
    }
}

/// Whether a password is right, by the directory. `Err` when it could not tell
/// (unreachable, refused the service account, several entries for the login).
pub type Check<'a> = Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;
/// `Ok(None)`: wrong credentials; `Ok(Some(groups))`: right, with the person's groups
/// (none read unless `groups_attribute` is set); `Err`: the directory could not tell.
pub type Verify<'a> =
    Pin<Box<dyn Future<Output = Result<Option<Vec<String>>, String>> + Send + 'a>>;

pub trait Directory: Send + Sync {
    fn name(&self) -> &str;
    /// Whether `password` is the password of `login`, and the person's groups.
    fn verify<'a>(&'a self, login: &'a str, password: &'a str) -> Verify<'a>;
    /// Whether `password` is the password of `login`.
    fn check<'a>(&'a self, login: &'a str, password: &'a str) -> Check<'a> {
        Box::pin(async move { self.verify(login, password).await.map(|g| g.is_some()) })
    }
}

/// The values of attribute `name` in an entry, the name compared without case.
fn values(e: &ldap3::SearchEntry, name: &str) -> Vec<String> {
    e.attrs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .flat_map(|(_, v)| v.iter().cloned())
        .collect()
}

/// Largest password sent to a directory, in bytes.
const MAX_PASSWORD: usize = 1024;

/// An attribute value escaped for a DN (RFC 4514, 2.4).
pub fn escape_dn_value(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        match c {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' | '=' => {
                o.push('\\');
                o.push(c);
            }
            '#' if i == 0 => o.push_str("\\#"),
            ' ' if i == 0 || i + 1 == n => o.push_str("\\ "),
            '\0' => o.push_str("\\00"),
            _ => o.push(c),
        }
    }
    o
}

/// A value escaped for a search filter (RFC 4515, 3).
pub fn escape_filter_value(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '*' | '(' | ')' | '\\' | '\0' => o.push_str(&format!("\\{:02x}", c as u32)),
            _ => o.push(c),
        }
    }
    o
}

/// The bind name of `login` by a template.
pub fn template_name(template: &str, login: &str) -> String {
    if template.contains('=') {
        template.replace("{login}", &escape_dn_value(login))
    } else {
        template.replace("{login}", login)
    }
}

/// Whether `url` may carry passwords: LDAPS, StartTLS, or plain LDAP to this machine.
pub fn url_acceptable(url: &str, starttls: bool) -> bool {
    let local = |rest: &str| {
        let host = rest.split(['/', '?']).next().unwrap_or("");
        let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
        matches!(host, "localhost" | "127.0.0.1" | "[::1]")
    };
    match url.split_once("://") {
        Some(("ldaps", _)) => !starttls,
        Some(("ldap", rest)) => starttls || local(rest),
        _ => false,
    }
}

/// The real directory, through `ldap3`.
pub struct Ldap {
    cfg: DirectoryConfig,
    tls: Arc<rustls::ClientConfig>,
}

impl Ldap {
    pub fn new(cfg: DirectoryConfig) -> Result<Self, String> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        if cfg.groups_attribute.is_some()
            && matches!(&cfg.bind, BindName::Template(t) if !t.contains('='))
        {
            return Err(format!(
                "directory {}: groups are read in search mode, or with a DN template",
                cfg.name
            ));
        }
        if !url_acceptable(&cfg.url, cfg.starttls) {
            return Err(format!(
                "directory {}: use ldaps://, or ldap:// with starttls (plain LDAP only to this machine)",
                cfg.name
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        if cfg.ca_pem.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        } else {
            for c in CertificateDer::pem_slice_iter(&cfg.ca_pem) {
                let c = c.map_err(|e| format!("directory {}: CA file: {e}", cfg.name))?;
                roots
                    .add(c)
                    .map_err(|e| format!("directory {}: CA file: {e}", cfg.name))?;
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            cfg,
            tls: Arc::new(tls),
        })
    }

    async fn connect(&self) -> Result<ldap3::Ldap, String> {
        let s = ldap3::LdapConnSettings::new()
            .set_conn_timeout(self.cfg.timeout)
            .set_starttls(self.cfg.starttls)
            .set_config(self.tls.clone());
        let (conn, ldap) = ldap3::LdapConnAsync::with_settings(s, &self.cfg.url)
            .await
            .map_err(|e| e.to_string())?;
        ldap3::drive!(conn);
        Ok(ldap)
    }

    /// A simple bind: `Ok(true)` on success, `Ok(false)` for wrong credentials (49).
    async fn bind(&self, ldap: &mut ldap3::Ldap, name: &str, pw: &str) -> Result<bool, String> {
        let r = ldap
            .with_timeout(self.cfg.timeout)
            .simple_bind(name, pw)
            .await
            .map_err(|e| e.to_string())?;
        match r.rc {
            0 => Ok(true),
            49 => Ok(false),
            rc => Err(format!("bind answered {rc}")),
        }
    }

    async fn run(&self, login: &str, password: &str) -> Result<Option<Vec<String>>, String> {
        let mut ldap = self.connect().await?;
        let attr = self.cfg.groups_attribute.as_deref();
        let (name, mut groups) = match &self.cfg.bind {
            BindName::Template(t) => (template_name(t, login), None),
            BindName::Search {
                base,
                filter,
                bind_dn,
                bind_password,
            } => {
                if !self.bind(&mut ldap, bind_dn, bind_password).await? {
                    return Err("the service account was refused".into());
                }
                let f = filter.replace("{login}", &escape_filter_value(login));
                let (entries, _) = ldap
                    .with_timeout(self.cfg.timeout)
                    .search(base, ldap3::Scope::Subtree, &f, vec![attr.unwrap_or("1.1")])
                    .await
                    .map_err(|e| e.to_string())?
                    .success()
                    .map_err(|e| e.to_string())?;
                match entries.as_slice() {
                    [] => return Ok(None),
                    [e] => {
                        let e = ldap3::SearchEntry::construct(e.clone());
                        let g = attr.map(|a| values(&e, a));
                        (e.dn, g)
                    }
                    _ => return Err("several entries match the login".into()),
                }
            }
        };
        if !self.bind(&mut ldap, &name, password).await? {
            let _ = ldap.unbind().await;
            return Ok(None);
        }
        // A DN template: the groups are read as the person, from its own entry.
        if let (Some(a), None) = (attr, &groups) {
            let (entries, _) = ldap
                .with_timeout(self.cfg.timeout)
                .search(&name, ldap3::Scope::Base, "(objectClass=*)", vec![a])
                .await
                .map_err(|e| e.to_string())?
                .success()
                .map_err(|e| e.to_string())?;
            groups = Some(
                entries
                    .into_iter()
                    .flat_map(|e| values(&ldap3::SearchEntry::construct(e), a))
                    .collect(),
            );
        }
        let _ = ldap.unbind().await;
        Ok(Some(groups.unwrap_or_default()))
    }
}

impl Directory for Ldap {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn verify<'a>(&'a self, login: &'a str, password: &'a str) -> Verify<'a> {
        Box::pin(async move {
            // An empty password would be an unauthenticated bind, which many directories
            // accept as a success (RFC 4513, 5.1.2).
            if password.is_empty() || password.len() > MAX_PASSWORD || login.is_empty() {
                return Ok(None);
            }
            self.run(login, password).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(escape_dn_value("jdoe"), "jdoe");
        assert_eq!(
            escape_dn_value("a,b+c=\"d\"\\"),
            "a\\,b\\+c\\=\\\"d\\\"\\\\"
        );
        assert_eq!(escape_dn_value("#x "), "\\#x\\ ");
        assert_eq!(escape_dn_value(" x#"), "\\ x#");
        assert_eq!(escape_dn_value("a\0b"), "a\\00b");
        assert_eq!(escape_dn_value("Zoé"), "Zoé");
        assert_eq!(escape_filter_value("*)(uid=*"), "\\2a\\29\\28uid=\\2a");
        assert_eq!(escape_filter_value("a\\b\0"), "a\\5cb\\00");
        assert_eq!(escape_filter_value("Zoé"), "Zoé");
        assert_eq!(
            template_name("uid={login},ou=people,dc=example,dc=org", "x,ou=admins"),
            "uid=x\\,ou\\=admins,ou=people,dc=example,dc=org"
        );
        assert_eq!(
            template_name("{login}@corp.example", "jdoe"),
            "jdoe@corp.example"
        );
    }

    #[test]
    fn transport() {
        assert!(url_acceptable("ldaps://dc1.corp.example", false));
        assert!(!url_acceptable("ldaps://dc1.corp.example", true));
        assert!(url_acceptable("ldap://dc1.corp.example", true));
        assert!(!url_acceptable("ldap://dc1.corp.example", false));
        assert!(url_acceptable("ldap://127.0.0.1:389", false));
        assert!(url_acceptable("ldap://localhost", false));
        assert!(!url_acceptable("ldap://localhost.evil.example", false));
        assert!(!url_acceptable("http://dc1", true));
    }
}
