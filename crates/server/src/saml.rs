//! SAML 2.0 identity provider (Web Browser SSO profile), for applications that speak SAML
//! only.
//!
//! The server reads an `AuthnRequest` (HTTP-Redirect or HTTP-POST binding) from a service
//! provider of the configuration, signs the person in as for OpenID Connect, and answers
//! with a `Response` whose `Assertion` is signed (RSA-SHA256 by the RS256 key, enveloped
//! signature, exclusive canonicalization), posted to the provider's registered address.
//!
//! What it never does is verify an XML signature: requests are not trusted for anything
//! but naming a registered provider, whose own address alone receives the answer. The
//! XML signed here is the server's own, written directly in canonical form (Exclusive XML
//! Canonicalization 1.0: no self-closing tags, attributes in order, only the namespaces
//! used, nothing between elements), so that what is digested is exactly what is sent.
//!
//! Signing in through SAML is the model's `Login` to the provider's application, like
//! any sign-in: refused, no assertion is made.

use authz::ClientId;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use tokens::KeySet;

const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
pub const HTTP_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

/// Largest request accepted, inflated, in bytes.
const MAX_REQUEST: usize = 64 * 1024;
/// How long an assertion may be presented, in seconds.
pub const ASSERTION_TTL: u64 = 300;

/// What identifies the person to a provider.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NameId {
    /// The account's identifier, as the `sub` of OpenID Connect.
    #[default]
    Persistent,
    /// The account's address, once verified; without one, no assertion.
    Email,
}

/// A service provider of the configuration.
#[derive(Clone, Debug)]
pub struct Sp {
    /// Its entity ID, which its requests name as `Issuer`.
    pub entity_id: String,
    /// Its Assertion Consumer Service (HTTP-POST): the only address answers go to.
    pub acs_url: String,
    /// Its application in the authorization model.
    pub num: ClientId,
    pub name_id: NameId,
}

/// The identity provider: the signing certificate (of the RS256 key) and its providers.
#[derive(Clone, Debug)]
pub struct Idp {
    /// X.509 certificate (DER) of the RS256 key, published in the metadata.
    pub certificate: Vec<u8>,
    pub sps: Vec<Sp>,
}

impl Idp {
    pub fn sp(&self, entity_id: &str) -> Option<&Sp> {
        self.sps.iter().find(|s| s.entity_id == entity_id)
    }

    /// The certificate must be the RS256 key's.
    pub fn check(&self, keys: &KeySet) -> Result<(), String> {
        use x509_parser::prelude::*;
        let (_, cert) = X509Certificate::from_der(&self.certificate)
            .map_err(|_| "the SAML certificate is not an X.509 certificate".to_owned())?;
        let n = match cert.public_key().parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(k)) => {
                let m = k.modulus;
                m[m.iter().take_while(|b| **b == 0).count()..].to_vec()
            }
            _ => return Err("the SAML certificate is not of an RSA key".into()),
        };
        if keys.rsa_modulus().as_deref() != Some(n.as_slice()) {
            return Err("the SAML certificate is not of the RS256 key".into());
        }
        for (i, sp) in self.sps.iter().enumerate() {
            if !sp.acs_url.starts_with("https://") && !sp.acs_url.starts_with("http://localhost") {
                return Err(format!(
                    "SAML provider {}: the ACS is not HTTPS",
                    sp.entity_id
                ));
            }
            if sp.acs_url.contains(['"', '\'', ' ', ';', '<', '>']) {
                return Err(format!(
                    "SAML provider {}: the ACS is not acceptable",
                    sp.entity_id
                ));
            }
            if self.sps[..i]
                .iter()
                .any(|o| o.entity_id == sp.entity_id || o.num == sp.num)
            {
                return Err(format!(
                    "SAML provider {} is configured twice",
                    sp.entity_id
                ));
            }
        }
        Ok(())
    }
}

/// An `AuthnRequest`, what is used of it.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub issuer: String,
    /// `AssertionConsumerServiceURL`, if given: it must be the registered one.
    pub acs: Option<String>,
    pub force_authn: bool,
    pub is_passive: bool,
}

/// `SAMLRequest` of the HTTP-Redirect binding: base64 of raw DEFLATE.
pub fn parse_redirect(b64: &str) -> Result<Request, String> {
    let raw = STANDARD.decode(b64.trim()).map_err(|_| "not base64")?;
    let xml = miniz_oxide::inflate::decompress_to_vec_with_limit(&raw, MAX_REQUEST)
        .map_err(|_| "not DEFLATE, or too large")?;
    parse(std::str::from_utf8(&xml).map_err(|_| "not UTF-8")?)
}

/// `SAMLRequest` of the HTTP-POST binding: base64.
pub fn parse_post(b64: &str) -> Result<Request, String> {
    let s: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let xml = STANDARD.decode(s).map_err(|_| "not base64")?;
    if xml.len() > MAX_REQUEST {
        return Err("too large".into());
    }
    parse(std::str::from_utf8(&xml).map_err(|_| "not UTF-8")?)
}

fn id_acceptable(id: &str) -> bool {
    (1..=256).contains(&id.len())
        && id
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn parse(xml: &str) -> Result<Request, String> {
    // No DTD: no entities, nothing fetched; a bounded tree.
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 2000,
    };
    let doc = roxmltree::Document::parse_with_options(xml, opts).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(PROTOCOL) || root.tag_name().name() != "AuthnRequest" {
        return Err("not an AuthnRequest".into());
    }
    if root.attribute("Version") != Some("2.0") {
        return Err("not SAML 2.0".into());
    }
    let id = root
        .attribute("ID")
        .filter(|i| id_acceptable(i))
        .ok_or("bad ID")?;
    if let Some(b) = root.attribute("ProtocolBinding")
        && b != HTTP_POST
    {
        return Err("only the HTTP-POST binding answers".into());
    }
    let issuer = root
        .children()
        .find(|n| n.tag_name().namespace() == Some(ASSERTION) && n.tag_name().name() == "Issuer")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.len() <= 1024)
        .ok_or("no Issuer")?;
    let flag = |a| matches!(root.attribute(a), Some("true" | "1"));
    Ok(Request {
        id: id.to_owned(),
        issuer: issuer.to_owned(),
        acs: root
            .attribute("AssertionConsumerServiceURL")
            .map(str::to_owned),
        force_authn: flag("ForceAuthn"),
        is_passive: flag("IsPassive"),
    })
}

// ---------------------------------------------------------------- canonical XML

/// Text content, escaped as Canonical XML writes it.
fn text(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '\r' => o.push_str("&#xD;"),
            _ => o.push(c),
        }
    }
    o
}

/// An attribute value, escaped as Canonical XML writes it.
fn attr(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '"' => o.push_str("&quot;"),
            '\t' => o.push_str("&#x9;"),
            '\n' => o.push_str("&#xA;"),
            '\r' => o.push_str("&#xD;"),
            _ => o.push(c),
        }
    }
    o
}

/// An element in canonical form: `ns` its namespace declaration (if it is the first
/// element using the prefix), attributes unqualified and sorted by name.
fn el(name: &str, ns: Option<(&str, &str)>, attrs: &[(&str, &str)], body: &str) -> String {
    let mut a: Vec<&(&str, &str)> = attrs.iter().collect();
    a.sort_by(|x, y| x.0.cmp(y.0));
    let mut o = format!("<{name}");
    if let Some((p, uri)) = ns {
        o.push_str(&format!(" xmlns:{p}=\"{}\"", attr(uri)));
    }
    for (k, v) in a {
        o.push_str(&format!(" {k}=\"{}\"", attr(v)));
    }
    o.push('>');
    o.push_str(body);
    o.push_str(&format!("</{name}>"));
    o
}

/// `2026-12-27T12:00:00Z`.
pub fn instant(t: u64) -> String {
    let (days, secs) = (t / 86400, t % 86400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// A fresh identifier (an NCName).
pub fn fresh_id() -> Result<String, String> {
    let mut b = [0u8; 20];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(format!(
        "_{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    ))
}

/// What the assertion says.
pub struct Assertion<'a> {
    /// This identity provider's entity ID.
    pub idp: &'a str,
    pub sp: &'a Sp,
    pub in_response_to: &'a str,
    pub name_id: &'a str,
    /// The account's verified address, as the `email` attribute.
    pub email: Option<&'a str>,
    /// The browser session (`sid`), as `SessionIndex`.
    pub session: &'a str,
    pub auth_time: u64,
    pub now: u64,
}

/// The signed `Response`, as sent.
pub fn response(keys: &KeySet, cert: &[u8], a: &Assertion<'_>) -> Result<String, String> {
    let (rid, aid) = (fresh_id()?, fresh_id()?);
    let now = instant(a.now);
    let until = instant(a.now + ASSERTION_TTL);
    let s = |n: &str| format!("saml:{n}");
    let issuer = el(&s("Issuer"), None, &[], &text(a.idp));
    let format = match a.sp.name_id {
        NameId::Persistent => PERSISTENT,
        NameId::Email => EMAIL,
    };
    let subject = el(
        &s("Subject"),
        None,
        &[],
        &(el(&s("NameID"), None, &[("Format", format)], &text(a.name_id))
            + &el(
                &s("SubjectConfirmation"),
                None,
                &[("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")],
                &el(
                    &s("SubjectConfirmationData"),
                    None,
                    &[
                        ("InResponseTo", a.in_response_to),
                        ("NotOnOrAfter", &until),
                        ("Recipient", &a.sp.acs_url),
                    ],
                    "",
                ),
            )),
    );
    let conditions = el(
        &s("Conditions"),
        None,
        &[
            ("NotBefore", &instant(a.now.saturating_sub(60))),
            ("NotOnOrAfter", &until),
        ],
        &el(
            &s("AudienceRestriction"),
            None,
            &[],
            &el(&s("Audience"), None, &[], &text(&a.sp.entity_id)),
        ),
    );
    let authn = el(
        &s("AuthnStatement"),
        None,
        &[
            ("AuthnInstant", &instant(a.auth_time)),
            ("SessionIndex", a.session),
        ],
        &el(
            &s("AuthnContext"),
            None,
            &[],
            &el(
                &s("AuthnContextClassRef"),
                None,
                &[],
                "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
            ),
        ),
    );
    let attrs = a.email.map_or(String::new(), |e| {
        el(
            &s("AttributeStatement"),
            None,
            &[],
            &el(
                &s("Attribute"),
                None,
                &[
                    ("Name", "email"),
                    (
                        "NameFormat",
                        "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
                    ),
                ],
                &el(&s("AttributeValue"), None, &[], &text(e)),
            ),
        )
    });
    let rest = subject + &conditions + &authn + &attrs;
    let aattrs = [
        ("ID", aid.as_str()),
        ("IssueInstant", now.as_str()),
        ("Version", "2.0"),
    ];
    // The digest is of the assertion without its signature (enveloped transform).
    let unsigned = el(
        "saml:Assertion",
        Some(("saml", ASSERTION)),
        &aattrs,
        &(issuer.clone() + &rest),
    );
    let digest = STANDARD.encode(Sha256::digest(unsigned.as_bytes()));
    let d = |n: &str| format!("ds:{n}");
    let signed_info = el(
        &d("SignedInfo"),
        Some(("ds", DSIG)),
        &[],
        &(el(
            &d("CanonicalizationMethod"),
            None,
            &[("Algorithm", EXC_C14N)],
            "",
        ) + &el(
            &d("SignatureMethod"),
            None,
            &[(
                "Algorithm",
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            )],
            "",
        ) + &el(
            &d("Reference"),
            None,
            &[("URI", &format!("#{aid}"))],
            &(el(
                &d("Transforms"),
                None,
                &[],
                &(el(
                    &d("Transform"),
                    None,
                    &[(
                        "Algorithm",
                        "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                    )],
                    "",
                ) + &el(&d("Transform"), None, &[("Algorithm", EXC_C14N)], "")),
            ) + &el(
                &d("DigestMethod"),
                None,
                &[("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256")],
                "",
            ) + &el(&d("DigestValue"), None, &[], &digest)),
        )),
    );
    let sig = STANDARD.encode(keys.rsa_sha256_sign(signed_info.as_bytes())?);
    let signature = el(
        &d("Signature"),
        Some(("ds", DSIG)),
        &[],
        &(signed_info
            + &el(&d("SignatureValue"), None, &[], &sig)
            + &el(
                &d("KeyInfo"),
                None,
                &[],
                &el(
                    &d("X509Data"),
                    None,
                    &[],
                    &el(&d("X509Certificate"), None, &[], &STANDARD.encode(cert)),
                ),
            )),
    );
    // The signature goes right after the assertion's Issuer.
    let assertion = el(
        "saml:Assertion",
        Some(("saml", ASSERTION)),
        &aattrs,
        &(issuer.clone() + &signature + &rest),
    );
    let status = el(
        "samlp:Status",
        None,
        &[],
        &el(
            "samlp:StatusCode",
            None,
            &[("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")],
            "",
        ),
    );
    Ok(el(
        "samlp:Response",
        Some(("samlp", PROTOCOL)),
        &[
            ("Destination", &a.sp.acs_url),
            ("ID", &rid),
            ("InResponseTo", a.in_response_to),
            ("IssueInstant", &now),
            ("Version", "2.0"),
        ],
        &(el("saml:Issuer", Some(("saml", ASSERTION)), &[], &text(a.idp)) + &status + &assertion),
    ))
}

/// The identity provider's metadata.
pub fn metadata(entity_id: &str, sso: &str, cert: &[u8]) -> String {
    let md = |n: &str| format!("md:{n}");
    let key = el(
        &md("KeyDescriptor"),
        None,
        &[("use", "signing")],
        &el(
            "ds:KeyInfo",
            Some(("ds", DSIG)),
            &[],
            &el(
                "ds:X509Data",
                None,
                &[],
                &el("ds:X509Certificate", None, &[], &STANDARD.encode(cert)),
            ),
        ),
    );
    let services = [HTTP_REDIRECT, HTTP_POST]
        .iter()
        .map(|b| {
            el(
                &md("SingleSignOnService"),
                None,
                &[("Binding", b), ("Location", sso)],
                "",
            )
        })
        .collect::<String>();
    let formats = [PERSISTENT, EMAIL]
        .iter()
        .map(|f| el(&md("NameIDFormat"), None, &[], f))
        .collect::<String>();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}",
        el(
            &md("EntityDescriptor"),
            Some(("md", "urn:oasis:names:tc:SAML:2.0:metadata")),
            &[("entityID", entity_id)],
            &el(
                &md("IDPSSODescriptor"),
                None,
                &[
                    ("WantAuthnRequestsSigned", "false"),
                    ("protocolSupportEnumeration", PROTOCOL),
                ],
                &(key + &formats + &services),
            ),
        )
    )
}

/// The page that posts the response to the provider: a form, sent by a script the page's
/// policy allows by its hash, or by hand.
pub const POST_SCRIPT: &str = "document.forms[0].submit()";

pub fn post_page(acs: &str, response_b64: &str, relay_state: Option<&str>, button: &str) -> String {
    let relay = relay_state.map_or(String::new(), |r| {
        format!(
            "<input type=\"hidden\" name=\"RelayState\" value=\"{}\">",
            attr(r)
        )
    });
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>SAML</title></head><body>\
         <form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"SAMLResponse\" \
         value=\"{response_b64}\">{relay}<noscript><button type=\"submit\">{}</button></noscript>\
         </form><script>{POST_SCRIPT}</script></body></html>",
        attr(acs),
        text(button)
    )
}

/// `script-src` allowing `POST_SCRIPT` alone.
pub fn post_script_src() -> String {
    format!(
        "script-src 'sha256-{}'; ",
        STANDARD.encode(Sha256::digest(POST_SCRIPT.as_bytes()))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instants() {
        assert_eq!(instant(0), "1970-01-01T00:00:00Z");
        assert_eq!(instant(1_900_000_000), "2030-03-17T17:46:40Z");
        assert_eq!(instant(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn requests() {
        let x = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_abc" Version="2.0" IssueInstant="2026-12-27T12:00:00Z" AssertionConsumerServiceURL="https://sp.example/acs" ForceAuthn="true"><saml:Issuer> https://sp.example/meta </saml:Issuer></samlp:AuthnRequest>"#;
        let r = parse(x).unwrap();
        assert_eq!(r.id, "_abc");
        assert_eq!(r.issuer, "https://sp.example/meta");
        assert_eq!(r.acs.as_deref(), Some("https://sp.example/acs"));
        assert!(r.force_authn && !r.is_passive);
        let deflated = miniz_oxide::deflate::compress_to_vec(x.as_bytes(), 6);
        assert_eq!(parse_redirect(&STANDARD.encode(deflated)).unwrap(), r);
        assert_eq!(parse_post(&STANDARD.encode(x)).unwrap(), r);
        // A DTD (entities, external references) is refused outright.
        let dtd = format!("<!DOCTYPE x [<!ENTITY e \"boom\">]>{x}");
        assert!(parse(&dtd).is_err());
        assert!(parse(&x.replace("ID=\"_abc\"", "ID=\"1&lt;x\"")).is_err());
        assert!(parse(&x.replace("AuthnRequest", "LogoutRequest")).is_err());
        assert!(parse(&x.replace(PROTOCOL, "urn:other")).is_err());
        let other = x.replace(
            "ForceAuthn",
            "ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact\" X",
        );
        assert!(parse(&other).is_err());
        // A bomb inflating past the limit is refused.
        let bomb = miniz_oxide::deflate::compress_to_vec(&vec![b' '; MAX_REQUEST + 1], 10);
        assert!(parse_redirect(&STANDARD.encode(bomb)).is_err());
    }

    #[test]
    fn canonical_elements() {
        // Attributes by name (code point order), values and text escaped as Canonical XML.
        assert_eq!(
            el(
                "a:b",
                Some(("a", "urn:x")),
                &[("z", "1"), ("Y", "\"<&\n")],
                &text("t&<>\r")
            ),
            "<a:b xmlns:a=\"urn:x\" Y=\"&quot;&lt;&amp;&#xA;\" z=\"1\">t&amp;&lt;&gt;&#xD;</a:b>"
        );
    }
}
