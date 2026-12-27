//! The LDAP client against a real directory. Runs when `AKWABA_TEST_LDAP_URL` names one
//! (CI starts OpenLDAP with the entries of `ldap_fixture.ldif`); otherwise it is skipped.

use server::directory::{BindName, Directory, DirectoryConfig, Ldap};
use std::time::Duration;
use zeroize::Zeroizing;

/// Skipped without a directory, except where one is required (the CI job that starts it).
fn skip(var: &str) {
    assert!(
        std::env::var_os("AKWABA_TEST_LDAP_REQUIRED").is_none(),
        "{var} is not set, and a directory is required"
    );
    eprintln!("skipped: {var} not set");
}

fn dir(bind: BindName) -> Option<Ldap> {
    let url = std::env::var("AKWABA_TEST_LDAP_URL").ok()?;
    Some(
        Ldap::new(DirectoryConfig {
            name: "test".into(),
            url,
            starttls: false,
            bind,
            ca_pem: Vec::new(),
            timeout: Duration::from_secs(5),
            groups_attribute: None,
        })
        .unwrap(),
    )
}

async fn checks(d: &Ldap) {
    assert_eq!(d.check("jdoe", "jdoe directory pass").await, Ok(true));
    assert_eq!(d.check("jdoe", "wrong").await, Ok(false));
    // An empty password would be an unauthenticated bind: never a success.
    assert_eq!(d.check("jdoe", "").await, Ok(false));
    assert_eq!(d.check("nobody", "jdoe directory pass").await, Ok(false));
    // Injection through the login finds or binds nobody else.
    assert_ne!(d.check("*", "jdoe directory pass").await, Ok(true));
    assert_ne!(
        d.check("jdoe,ou=users", "jdoe directory pass").await,
        Ok(true)
    );
}

#[tokio::test]
async fn template_bind() {
    let Some(d) = dir(BindName::Template(
        "uid={login},ou=people,dc=example,dc=org".into(),
    )) else {
        skip("AKWABA_TEST_LDAP_URL");
        return;
    };
    checks(&d).await;
}

#[tokio::test]
async fn search_then_bind() {
    let Some(d) = dir(BindName::Search {
        base: "dc=example,dc=org".into(),
        filter: "(&(objectClass=inetOrgPerson)(uid={login}))".into(),
        bind_dn: "cn=admin,dc=example,dc=org".into(),
        bind_password: Zeroizing::new("admin directory pass".into()),
    }) else {
        skip("AKWABA_TEST_LDAP_URL");
        return;
    };
    checks(&d).await;
    // A refused service account is an error, not a wrong password.
    let bad = dir(BindName::Search {
        base: "dc=example,dc=org".into(),
        filter: "(uid={login})".into(),
        bind_dn: "cn=admin,dc=example,dc=org".into(),
        bind_password: Zeroizing::new("wrong".into()),
    })
    .unwrap();
    assert!(bad.check("jdoe", "jdoe directory pass").await.is_err());
}

// ---------------------------------------------------------------- TLS
// CI starts the directory with a certificate for `localhost` only, signed by a test
// authority (`AKWABA_TEST_LDAP_CA`): LDAPS on 636, StartTLS on 389.

fn tls_dir(url: &str, starttls: bool, with_ca: bool) -> Option<Ldap> {
    let ca = std::env::var("AKWABA_TEST_LDAP_CA").ok()?;
    let ca_pem = if with_ca {
        std::fs::read(ca).unwrap()
    } else {
        Vec::new()
    };
    Some(
        Ldap::new(DirectoryConfig {
            name: "test".into(),
            url: url.into(),
            starttls,
            bind: BindName::Template("uid={login},ou=people,dc=example,dc=org".into()),
            ca_pem,
            timeout: Duration::from_secs(5),
            groups_attribute: None,
        })
        .unwrap(),
    )
}

#[tokio::test]
async fn ldaps_with_the_directory_authority() {
    let Some(d) = tls_dir("ldaps://localhost:636", false, true) else {
        skip("AKWABA_TEST_LDAP_CA");
        return;
    };
    checks(&d).await;
}

#[tokio::test]
async fn starttls_with_the_directory_authority() {
    let Some(d) = tls_dir("ldap://localhost:389", true, true) else {
        skip("AKWABA_TEST_LDAP_CA");
        return;
    };
    checks(&d).await;
}

#[tokio::test]
async fn an_unknown_authority_is_refused() {
    // Without the test authority, only the public web authorities are trusted.
    for (url, starttls) in [
        ("ldaps://localhost:636", false),
        ("ldap://localhost:389", true),
    ] {
        let Some(d) = tls_dir(url, starttls, false) else {
            skip("AKWABA_TEST_LDAP_CA");
            return;
        };
        let r = d.check("jdoe", "jdoe directory pass").await;
        assert!(r.is_err(), "{url}: {r:?}");
    }
}

#[tokio::test]
async fn a_name_the_certificate_does_not_cover_is_refused() {
    // The certificate names `localhost`, not the address.
    for (url, starttls) in [
        ("ldaps://127.0.0.1:636", false),
        ("ldap://127.0.0.1:389", true),
    ] {
        let Some(d) = tls_dir(url, starttls, true) else {
            skip("AKWABA_TEST_LDAP_CA");
            return;
        };
        let r = d.check("jdoe", "jdoe directory pass").await;
        assert!(r.is_err(), "{url}: {r:?}");
    }
}

// ---------------------------------------------------------------- groups

fn with_groups(bind: BindName) -> Option<Ldap> {
    let url = std::env::var("AKWABA_TEST_LDAP_URL").ok()?;
    Some(
        Ldap::new(DirectoryConfig {
            name: "test".into(),
            url,
            starttls: false,
            bind,
            ca_pem: Vec::new(),
            timeout: Duration::from_secs(5),
            groups_attribute: Some("memberOf".into()),
        })
        .unwrap(),
    )
}

async fn group_checks(d: &Ldap) {
    let g = d
        .verify("jdoe", "jdoe directory pass")
        .await
        .unwrap()
        .unwrap();
    assert!(
        g.iter()
            .any(|x| x.eq_ignore_ascii_case("cn=staff,ou=groups,dc=example,dc=org")),
        "{g:?}"
    );
    assert_eq!(d.verify("jdoe", "wrong").await, Ok(None));
    assert_eq!(d.verify("jdoe", "").await, Ok(None));
}

#[tokio::test]
async fn groups_read_by_the_service_account() {
    let Some(d) = with_groups(BindName::Search {
        base: "dc=example,dc=org".into(),
        filter: "(&(objectClass=inetOrgPerson)(uid={login}))".into(),
        bind_dn: "cn=admin,dc=example,dc=org".into(),
        bind_password: Zeroizing::new("admin directory pass".into()),
    }) else {
        skip("AKWABA_TEST_LDAP_URL");
        return;
    };
    group_checks(&d).await;
}

#[tokio::test]
async fn groups_read_by_the_person() {
    let Some(d) = with_groups(BindName::Template(
        "uid={login},ou=people,dc=example,dc=org".into(),
    )) else {
        skip("AKWABA_TEST_LDAP_URL");
        return;
    };
    group_checks(&d).await;
}

#[test]
fn groups_need_a_name_to_read_them_under() {
    // A UPN template binds without naming an entry: there is nothing to read groups from.
    let r = Ldap::new(DirectoryConfig {
        name: "ad".into(),
        url: "ldaps://dc.corp.example".into(),
        starttls: false,
        bind: BindName::Template("{login}@corp.example".into()),
        ca_pem: Vec::new(),
        timeout: Duration::from_secs(5),
        groups_attribute: Some("memberOf".into()),
    });
    assert!(r.is_err());
}
