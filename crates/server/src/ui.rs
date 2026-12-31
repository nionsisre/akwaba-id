//! Pages shown to people: the sign-in form and the error pages.
//!
//! Rendered on the server, without any script (the policy forbids them): the form works
//! with password managers, screen readers and scripts disabled. Accessibility targets
//! WCAG 2.2 AA: contrasts checked for both themes, visible focus, 48 px targets, labels
//! and autocomplete on every field, errors announced and tied to the fields, logical
//! properties so that right-to-left languages mirror the layout.

use crate::branding::Branding;
use crate::html_escape;
use crate::i18n::{Lang, Msg, Txt};

const LOGO: &str = include_str!("../assets/logo.svg");
// Font Awesome Free 7 icons (CC BY 4.0, attribution kept in each file).
const ICON_ALERT: &str = include_str!("../assets/icons/circle-exclamation.svg");
const ICON_LOCK: &str = include_str!("../assets/icons/lock.svg");
const ICON_KEY: &str = include_str!("../assets/icons/key.svg");
const ICON_USER: &str = include_str!("../assets/icons/user.svg");
const ICON_ARROW_RIGHT: &str = include_str!("../assets/icons/arrow-right.svg");
const ICON_SHIELD: &str = include_str!("../assets/icons/shield-halved.svg");
const ICON_CHECK: &str = include_str!("../assets/icons/check.svg");

/// An icon inline, hidden from assistive technologies (the text beside it says it all).
fn icon(svg: &str) -> String {
    svg.replacen(
        "<svg ",
        "<svg class=\"ico\" aria-hidden=\"true\" focusable=\"false\" ",
        1,
    )
}
pub const FAVICON_ICO: &[u8] = include_bytes!("../assets/favicon.ico");
pub const ICON_SVG: &str = include_str!("../assets/icon.svg");

/// The requesting application's own icon, shown before its name in "Continue to
/// {app}" when a deployment registered one for this `client_id` (see
/// `Branding::client_icons`); empty otherwise, exactly as before this existed.
fn app_icon(branding: &Branding, client_id: &str) -> String {
    if branding.client_icons.contains_key(client_id) {
        format!(
            "<img class=\"app-icon\" src=\"/branding/apps/{}\" alt=\"\">",
            html_escape(client_id)
        )
    } else {
        String::new()
    }
}
pub const APPLE_TOUCH_ICON: &[u8] = include_bytes!("../assets/apple-touch-icon.png");
// The administration console, built from `console/` with `npm run build`.
pub const CONSOLE_HTML: &[u8] = include_bytes!("../assets/console/index.html");
pub const CONSOLE_JS: &[u8] = include_bytes!("../assets/console/app.js");
pub const CONSOLE_CSS: &[u8] = include_bytes!("../assets/console/app.css");

// Laterite palette. WCAG contrasts, light then dark theme: text 17.3 and 14.0, secondary
// text 6.7 and 7.4 at least, field borders 4.2 and 3.7, button text 4.7 and 5.5, error
// text 7.3 and 8.7, focus ring 4.2 and 5.5 at least (AA: 4.5 for text, 3 for the rest).
const STYLE: &str = "\
:root{color-scheme:light dark;--bg:#F6F2EC;--card:#FFFFFF;--ink:#1E1A17;--muted:#5C534B;--line:#857A70;\
--accent:#C2512E;--on-accent:#FFFFFF;--accent-hover:#A6431F;--err-bg:#FBEEE9;--err:#8A3115;\
--tile:#1E1A17;--roof:#EFE6D8;--shadow:0 1px 2px rgba(30,26,23,.06),0 8px 34px rgba(30,26,23,.08)}\
@media (prefers-color-scheme:dark){:root{--bg:#141210;--card:#1E1A17;--ink:#EFE6D8;--muted:#B3A898;--line:#7E7368;\
--accent:#E0714C;--on-accent:#1E1A17;--accent-hover:#EB8B69;--err-bg:#3A211A;--err:#F5B9A3;\
--tile:#2B2520;--roof:#EFE6D8;--shadow:0 0 0 1px #2E2823}}\
*{box-sizing:border-box}\
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}\
body{margin:0;min-height:100vh;min-height:100dvh;display:flex;flex-direction:column;align-items:center;\
justify-content:center;gap:21px;padding:34px 13px;background:var(--bg);color:var(--ink);\
font:1rem/1.5 system-ui,-apple-system,\"Segoe UI\",Roboto,\"Noto Sans\",\"Helvetica Neue\",Arial,sans-serif}\
main{width:100%;max-width:25rem;background:var(--card);border-radius:13px;box-shadow:var(--shadow);padding:34px}\
.logo{display:block;height:34px;width:auto;margin-inline:auto;margin-block-end:34px;text-align:center}\
.logo .tile{fill:var(--tile)}.logo .roof{stroke:var(--roof)}.logo .key,.logo .id{fill:var(--accent)}\
.logo .word{fill:var(--ink)}\
.logo img{height:100%;width:auto}.logo .logo-dark{display:none}\
@media (prefers-color-scheme:dark){.logo .logo-light{display:none}.logo .logo-dark{display:inline}}\
h1{display:flex;align-items:center;gap:13px;font-size:.8125rem;font-weight:500;letter-spacing:.02em;\
color:var(--muted);margin:0 0 13px}\
h1::before,h1::after{content:\"\";flex:1;border-top:1px solid var(--rule,#E6DFD6)}\
.sub{margin:0 0 21px;color:var(--muted);text-align:center;font-size:1rem;display:flex;align-items:center;\
justify-content:center;flex-wrap:wrap;gap:.3em}.sub bdi{color:var(--ink);font-weight:700}\
.app-icon{width:1.25em;height:1.25em;vertical-align:middle;border-radius:3px;object-fit:cover}\
.app-id{margin:0 0 21px;display:flex;flex-direction:column;align-items:center;gap:8px;\
color:var(--muted);font-size:.875rem;text-align:center}\
.app-id .app-icon{width:2.5rem;height:2.5rem;border-radius:6px}\
.app-id bdi{color:var(--ink);font-weight:700;font-size:1rem}\
.control{position:relative}\
.control .ico{position:absolute;inset-inline-start:13px;top:50%;transform:translateY(-50%);color:var(--muted)}\
.primary{display:flex;align-items:center;justify-content:center;gap:8px}\
.ico{width:1em;height:1em;flex:none;fill:currentColor}\
.alert .ico{margin-block-start:.25em}.alert{display:flex;gap:8px;align-items:flex-start;margin:21px 0 0;padding:13px;border-radius:8px;background:var(--err-bg);color:var(--err);\
border-inline-start:4px solid var(--accent);font-weight:500}\
form.signin{margin-block-start:21px}\
label{display:block;font-weight:600;font-size:.9375rem;margin:0 0 5px}\
.field+.field{margin-block-start:21px}\
input:not([type=hidden]),select{width:100%;min-height:42px;padding:0 13px;font:inherit;color:var(--ink);\
background:var(--card);border:1px solid var(--line);border-radius:8px}\
input[aria-invalid=true]{border-color:var(--accent);border-width:2px}\
.control input{padding-inline-start:40px}\
button{min-height:48px;padding:0 21px;font:inherit;font-weight:600;border-radius:8px;cursor:pointer}\
.primary{width:100%;margin-block-start:34px;border:0;background:var(--accent);color:var(--on-accent)}\
.primary:hover{background:var(--accent-hover)}\
[hidden]{display:none!important}\
.or{display:flex;align-items:center;gap:13px;margin:21px 0;color:var(--muted);font-size:.875rem}\
.or::before,.or::after{content:\"\";flex:1;border-top:1px solid var(--rule,#E6DFD6)}\
.forgot{margin:-6px 0 16px;font-size:.875rem;text-align:end}.forgot a{color:var(--ink)}\
.scopes{margin:0 0 20px;padding-inline-start:20px;line-height:1.6}.scopes code{font-size:.9em}\
.note{margin:16px 0 0;font-size:.875rem;color:var(--muted)}.field .note{margin-top:6px}form .secondary{margin-top:10px}\
.secondary{width:100%;display:flex;align-items:center;justify-content:center;gap:8px;background:transparent;\
color:var(--ink);border:1px solid var(--line)}.secondary:hover{border-color:var(--ink)}\
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}\
input:focus-visible,select:focus-visible{outline:2px solid var(--accent);outline-offset:0;border-color:var(--accent);border-width:0}\
.card-footer{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:13px;\
margin-block-start:34px;color:var(--muted);font-size:.875rem}\
.lang-switch{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\
.lang-switch select{width:auto;min-height:auto;padding:0;margin:0;border:none;background:transparent;\
font:inherit;font-size:inherit;color:inherit;cursor:pointer}\
.lang-switch button{min-height:auto;padding:0;margin:0;background:transparent;color:inherit;border:none;\
font:inherit;font-size:inherit;text-decoration:underline;cursor:pointer}\
.sec{margin:0;display:inline-flex;align-items:center;gap:5px}.sec .ico{width:.8125em;height:.8125em}\
.sec a{color:inherit}\
.footer-links{margin:0;display:flex;flex-wrap:wrap;gap:13px}\
.particles{position:fixed;inset:0;z-index:0;width:100%;height:100%;pointer-events:none}\
.particles~main{position:relative;z-index:1}\
.footer-links a{color:inherit;text-decoration:none}.footer-links a:hover{text-decoration:underline}\
@media (max-width:30rem){body{justify-content:flex-start;padding-block-start:21px}main{padding:21px;box-shadow:none}}\
@media (forced-colors:active){.primary,.secondary,.lang-switch button{border:1px solid ButtonText}.alert{border:1px solid CanvasText}}\
@media print{.card-footer{display:none}main{box-shadow:none}}\
main.wide{padding:0;overflow:hidden;display:flex;flex-wrap:wrap}\
main.wide>.content{flex:1 1 100%;padding:34px}\
main.wide>.side{display:none;background-size:cover;background-position:center}\
@media (min-width:60rem){main.wide{max-width:62.5rem}main.wide>.content{flex:0 0 50%}main.wide>.side{display:block;flex:0 0 50%}}\
main.card{max-width:37.5rem;padding:0;overflow:hidden}\
.card-header{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:34px 34px 20px}\
.card-header .title{display:flex;align-items:center;gap:13px}\
.card-header .title .ico{width:1.25rem;height:1.25rem;color:var(--accent);flex:none}\
.card-header h1{font-size:1.15rem;font-weight:600;color:var(--ink);letter-spacing:normal;margin:0}\
.card-header h1::before,.card-header h1::after{content:none}\
.header-logo{width:4em;height:auto}\
.header-logo .logo-dark{display:none}\
@media (prefers-color-scheme:dark){.header-logo .logo-light{display:none}.header-logo .logo-dark{display:inline}}\
main.card hr{border:none;height:1px;background:var(--line);opacity:.3;margin:0}\
.card-body{padding:24px 34px 34px}\
.app-request{margin:0 0 24px}\
.app-request .app-name{color:var(--ink);font-weight:700}\
.connected-as{font-size:.875rem;color:var(--muted);margin:4px 0 0}\
.user-info{background:color-mix(in srgb,var(--accent) 8%,transparent);\
border:1px solid color-mix(in srgb,var(--accent) 20%,transparent);border-radius:8px;\
padding:13px 16px;margin:0 0 24px;font-size:.875rem;color:var(--ink)}\
.scope-list{margin:0 0 28px}\
.scope-list h2{font-size:.8rem;text-transform:uppercase;letter-spacing:.02em;color:var(--muted);margin:0 0 13px}\
.scope-item{display:flex;align-items:center;gap:8px;padding:8px 0;border-bottom:1px solid var(--line);\
font-size:.9rem}\
.scope-item:last-child{border-bottom:none}\
.scope-item .ico{color:#28C76F;flex:none;width:.85rem;height:.85rem}\
.scope-desc{color:var(--muted);font-size:.8rem;margin-inline-start:auto}\
.actions{display:flex;flex-direction:column;gap:13px}\
.btn-deny{width:100%;margin:0;background:transparent;color:var(--muted);border:1px solid var(--line);\
transition:border-color .2s,color .2s}\
.btn-deny:hover{border-color:var(--accent);color:var(--accent)}";

/// `branding.side_panel`, when set and `two_panel` is true, is shown beside the page:
/// one image, one deployment, so one choice rather than a setting per page. `two_panel`
/// is false for the authorization page, which stays a single focused card even when a
/// side panel is configured for the sign-in page — a dense consent screen does not
/// benefit from the same decorative treatment as an inviting sign-in form.
fn page(lang: Lang, title: &str, main: &str, branding: &Branding, two_panel: bool) -> String {
    let product = branding.product_name.as_deref().unwrap_or("Akwaba ID");
    let logo = match (&branding.logo_light, &branding.logo_dark) {
        (Some(_), Some(_)) => format!(
            "<span class=\"logo\"><img class=\"logo-light\" src=\"/branding/logo-light\" alt=\"{p}\">\
<img class=\"logo-dark\" src=\"/branding/logo-dark\" alt=\"{p}\"></span>",
            p = html_escape(product)
        ),
        _ => branding.logo_svg.as_deref().unwrap_or(LOGO).to_owned(),
    };
    let accent_css = branding
        .accent
        .as_ref()
        .map(|a| a.css())
        .unwrap_or_default();
    let extra_css = branding.extra_css.as_deref().unwrap_or_default();
    let (main_open, logo_slot, side_div): (&str, &str, String) = if !two_panel {
        ("<main class=\"card\">", "", String::new())
    } else if branding.side_panel.is_some() {
        (
            "<main class=\"wide\">",
            logo.as_str(),
            "<div class=\"side\" style=\"background-image:url(branding/panel)\"></div>".to_owned(),
        )
    } else {
        ("<main>", logo.as_str(), String::new())
    };
    // The decorative particles, when configured: a canvas before the card, which the
    // stylesheet keeps under it, and this server's own script that draws on it.
    let (particles_canvas, particles_script) = match &branding.particles {
        Some(p) => (
            format!(
                "<canvas class=\"particles\" aria-hidden=\"true\" data-particles=\"{}\"></canvas>",
                html_escape(&serde_json::to_string(p).unwrap_or_default())
            ),
            "<script src=\"particles.js\" defer></script>",
        ),
        None => (String::new(), ""),
    };
    format!(
        "<!DOCTYPE html><html lang=\"{tag}\" dir=\"{dir}\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"color-scheme\" content=\"light dark\"><meta name=\"robots\" content=\"noindex,nofollow\">\
<title>{title} | {product}</title>\
<link rel=\"icon\" href=\"favicon.ico\" sizes=\"48x48\"><link rel=\"icon\" href=\"icon.svg\" type=\"image/svg+xml\">\
<link rel=\"apple-touch-icon\" href=\"apple-touch-icon.png\"><style>{STYLE}{accent_css}{extra_css}</style></head>\
<body>{particles_canvas}{main_open}<div class=\"content\">{logo_slot}{main}</div>{side_div}</main>\
{particles_script}</body></html>",
        tag = lang.tag(),
        dir = if lang.rtl() { "rtl" } else { "ltr" },
        title = html_escape(title),
        product = html_escape(product),
    )
}

/// A refused attempt: with a password (the login is kept in the field) or a passkey.
#[derive(Clone, Copy, Debug)]
pub enum Failed<'a> {
    Password(&'a str),
    Passkey,
    /// Too many failed passwords for this login for now.
    Throttled(&'a str),
    /// The identity at this provider (its label) is linked to no account.
    NotLinked(&'a str),
    /// Signing in at this provider did not succeed (declined, or refused).
    Upstream(&'a str),
    /// The directory knows the person, but its groups give no account here.
    NotAllowed,
}

/// One button per external provider, each its own form (the request and the
/// language go with it).
fn external_buttons(
    lang: Lang,
    r: &str,
    providers: &[(String, String)],
    branding: &Branding,
) -> String {
    if providers.is_empty() {
        return String::new();
    }
    let t = branding.txt(lang);
    let buttons: String = providers
        .iter()
        .map(|(name, label)| {
            format!(
                "<form class=\"external\" method=\"post\" action=\"authorize\">\
<input type=\"hidden\" name=\"request\" value=\"{r}\"><input type=\"hidden\" name=\"lang\" value=\"{code}\">\
<button type=\"submit\" class=\"secondary\" name=\"provider\" value=\"{name}\">{text}</button></form>",
                code = lang.code(),
                name = html_escape(name),
                text = html_escape(&t.provider_button.replace("{provider}", label)),
            )
        })
        .collect();
    format!(
        "<p class=\"or\"><span>{}</span></p>{buttons}",
        html_escape(t.or)
    )
}

/// The sign-in form. `passkey`: the page's WebAuthn challenge and relying party, when
/// passkeys can be offered.
#[allow(clippy::too_many_arguments)]
pub fn login(
    lang: Lang,
    request: &str,
    client_id: &str,
    failed: Option<Failed<'_>>,
    passkey: Option<(&str, &str)>,
    reset: bool,
    providers: &[(String, String)],
    branding: &Branding,
) -> String {
    let t = branding.txt(lang);
    let r = html_escape(request);
    let forgot = if reset {
        format!(
            "<p class=\"forgot\"><a href=\"reset?lang={}\">{}</a></p>",
            lang.code(),
            html_escape(t.forgot)
        )
    } else {
        String::new()
    };
    let app_id = format!(
        "<div class=\"app-id\">{icon}<p><bdi>{name}</bdi></p></div>",
        icon = app_icon(branding, client_id),
        name = html_escape(client_id)
    );
    let continue_label = html_escape(t.continue_button)
        .replace("{app}", &format!("<bdi>{}</bdi>", html_escape(client_id)));
    let (failed_login, message) = match failed {
        Some(Failed::Password(l)) => (Some(l), t.incorrect),
        Some(Failed::Throttled(l)) => (Some(l), t.throttled),
        _ => (None, t.incorrect),
    };
    let (alert, invalid, login_value, focus_login, focus_pw) = match failed_login {
        Some(l) => (
            format!(
                "<p class=\"alert\" id=\"err\" role=\"alert\">{}<span>{}</span></p>",
                icon(ICON_ALERT),
                html_escape(message)
            ),
            " aria-invalid=\"true\" aria-describedby=\"err\"",
            format!(" value=\"{}\"", html_escape(l)),
            "",
            " autofocus",
        ),
        None if matches!(
            failed,
            Some(Failed::Passkey | Failed::NotLinked(_) | Failed::Upstream(_) | Failed::NotAllowed)
        ) =>
        {
            let m = match failed {
                Some(Failed::NotLinked(p)) => t.not_linked.replace("{provider}", p),
                Some(Failed::Upstream(p)) => t.upstream_failed.replace("{provider}", p),
                Some(Failed::NotAllowed) => t.not_allowed.to_owned(),
                _ => t.passkey_failed.to_owned(),
            };
            (
                format!(
                    "<p class=\"alert\" id=\"err\" role=\"alert\">{}<span>{}</span></p>",
                    icon(ICON_ALERT),
                    html_escape(&m)
                ),
                "",
                String::new(),
                " autofocus",
                "",
            )
        }
        None => (String::new(), "", String::new(), " autofocus", ""),
    };
    // Hidden until the script finds WebAuthn in the browser: without it, the page is the
    // password form alone.
    let passkey = passkey.map_or(String::new(), |(ch, rp)| {
        format!(
            "<form id=\"passkey\" class=\"passkey\" method=\"post\" action=\"authorize\" hidden \
data-challenge=\"{ch}\" data-rp=\"{rp}\"><input type=\"hidden\" name=\"request\" value=\"{r}\">\
<input type=\"hidden\" name=\"lang\" value=\"{code}\"><input type=\"hidden\" name=\"credential\">\
<input type=\"hidden\" name=\"client_data\"><input type=\"hidden\" name=\"authenticator_data\">\
<input type=\"hidden\" name=\"signature\"><input type=\"hidden\" name=\"user_handle\">\
<p class=\"or\"><span>{or}</span></p><button type=\"submit\" class=\"secondary\">{key}{label}</button>\
<p class=\"alert\" role=\"status\" hidden>{alert_icon}<span>{failed}</span></p></form>\
<script src=\"passkey.js\" defer></script>",
            ch = html_escape(ch),
            rp = html_escape(rp),
            code = lang.code(),
            or = html_escape(t.or),
            key = icon(ICON_KEY),
            label = html_escape(t.passkey_button),
            alert_icon = icon(ICON_ALERT),
            failed = html_escape(t.passkey_failed),
        )
    });
    let mut main = format!(
        "<h1>{title}</h1>{app_id}{alert}\
<form class=\"signin\" method=\"post\" action=\"authorize\"><input type=\"hidden\" name=\"request\" value=\"{r}\">\
<input type=\"hidden\" name=\"lang\" value=\"{code}\">\
<div class=\"field\"><label for=\"login\">{login}</label><div class=\"control\">{user_ico}\
<input id=\"login\" name=\"login\" autocomplete=\"username\" placeholder=\"{login_ph}\" \
autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" dir=\"auto\" required{login_value}{invalid}{focus_login}></div></div>\
<div class=\"field\"><label for=\"password\">{password}</label><div class=\"control\">{lock_ico}\
<input id=\"password\" name=\"password\" type=\"password\" placeholder=\"{password_ph}\" \
autocomplete=\"current-password\" required{invalid}{focus_pw}></div></div>{forgot}\
<button class=\"primary\" type=\"submit\">{continue_label}{arrow}</button></form>{passkey}{external}",
        title = html_escape(t.title),
        code = lang.code(),
        login = html_escape(t.login),
        password = html_escape(t.password),
        login_ph = html_escape(t.login_placeholder),
        password_ph = html_escape(t.password_placeholder),
        user_ico = icon(ICON_USER),
        lock_ico = icon(ICON_LOCK),
        arrow = icon(ICON_ARROW_RIGHT),
        external = external_buttons(lang, &r, providers, branding),
    );
    main.push_str(&card_footer(lang, t, &r, branding));
    page(lang, t.title, &main, branding, true)
}

/// The language switch, plus "secured by {product}" (unless `hide_secured_by`) and any
/// `footer_links` in a group of their own, shared by every page. The switch is a
/// `<select>` named by its `aria-label` and a submit button; `lang-select.js`, when it
/// runs, hides the button and submits on change instead, so without scripts the form
/// still works exactly as before.
fn card_footer(lang: Lang, t: &Txt, request: &str, branding: &Branding) -> String {
    let product = branding.product_name.as_deref().unwrap_or("Akwaba ID");
    let options: String = Lang::ALL
        .iter()
        .map(|l| {
            let sel = if *l == lang { " selected" } else { "" };
            format!(
                "<option value=\"{c}\" lang=\"{g}\"{sel}>{n}</option>",
                c = l.code(),
                g = l.tag(),
                n = l.name()
            )
        })
        .collect();
    let extra_links: String = branding
        .footer_links
        .iter()
        .map(|(label, url)| {
            format!(
                "<a href=\"{}\" target=\"_blank\" rel=\"noopener\">{}</a>",
                html_escape(url),
                html_escape(label)
            )
        })
        .collect();
    let sec = if branding.hide_secured_by {
        String::new()
    } else {
        format!(
            "<p class=\"sec\">{lock}{sec}</p>",
            lock = icon(ICON_LOCK),
            sec = html_escape(t.secured_by).replace("Akwaba ID", &html_escape(product)),
        )
    };
    let links = if extra_links.is_empty() {
        String::new()
    } else {
        format!("<p class=\"footer-links\">{extra_links}</p>")
    };
    format!(
        "<div class=\"card-footer\">\
<form class=\"lang-switch\" method=\"post\" action=\"authorize\"><input type=\"hidden\" name=\"request\" value=\"{r}\">\
<select id=\"lang\" name=\"lang\" aria-label=\"{label}\">{options}</select>\
<button type=\"submit\">{change}</button></form>\
{sec}{links}</div><script src=\"lang-select.js\" defer></script>",
        r = html_escape(request),
        label = html_escape(t.language),
        change = html_escape(t.change),
    )
}

/// Logout confirmation, shown when the request does not prove which session it ends
/// (no valid `id_token_hint`): a cross-site page cannot sign someone out unasked.
pub fn signout_confirm(lang: Lang, hidden: &[(&str, &str)], branding: &Branding) -> String {
    let t = branding.txt(lang);
    let fields: String = hidden
        .iter()
        .map(|(k, v)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                html_escape(k),
                html_escape(v)
            )
        })
        .collect();
    let main = format!(
        "<h1>{title}</h1><p class=\"sub\">{q}</p><form method=\"post\" action=\"logout\">{fields}\
<input type=\"hidden\" name=\"confirm\" value=\"1\"><input type=\"hidden\" name=\"lang\" value=\"{code}\">\
<button class=\"primary\" type=\"submit\" autofocus>{button}</button></form>",
        title = html_escape(t.signout_title),
        q = html_escape(t.signout_question),
        code = lang.code(),
        button = html_escape(t.signout_button),
    );
    page(lang, t.signout_title, &main, branding, true)
}

/// Ask the person to allow a third-party application the scopes it requests: a single
/// focused card (not the sign-in page's two-panel layout even if a side panel is
/// configured), naming the signed-in account before listing what it would grant.
pub fn consent(
    lang: Lang,
    request: &str,
    client_id: &str,
    scopes: &[&str],
    login: &str,
    identity: &str,
    branding: &Branding,
) -> String {
    let t = branding.txt(lang);
    let product = branding.product_name.as_deref().unwrap_or("Akwaba ID");
    let app = format!(
        "{}<bdi class=\"app-name\">{}</bdi>",
        app_icon(branding, client_id),
        html_escape(client_id)
    );
    let logo = match &branding.logo_svg {
        Some(svg) => svg.clone(),
        None => match (&branding.logo_light, &branding.logo_dark) {
            (Some(_), Some(_)) => format!(
                "<span class=\"header-logo\"><img class=\"logo-light\" src=\"/branding/logo-light\" alt=\"{p}\">\
<img class=\"logo-dark\" src=\"/branding/logo-dark\" alt=\"{p}\"></span>",
                p = html_escape(product)
            ),
            _ => String::new(),
        },
    };
    let items: String = scopes
        .iter()
        .map(|s| {
            let desc = match *s {
                "openid" => html_escape(t.scope_openid),
                "profile" => html_escape(t.scope_profile),
                "email" => html_escape(t.scope_email),
                "offline_access" => html_escape(t.scope_offline),
                other => format!("{} {}", html_escape(t.scope_other), html_escape(other)),
            };
            format!(
                "<div class=\"scope-item\">{check}<strong>{s}</strong><span class=\"scope-desc\">{desc}</span></div>",
                check = icon(ICON_CHECK),
                s = html_escape(s),
            )
        })
        .collect();
    let main = format!(
        "<div class=\"card-header\"><div class=\"title\">{shield}<h1>{title}</h1></div>{logo}</div><hr>\
<div class=\"card-body\">\
<div class=\"app-request\"><p>{question}</p><p class=\"connected-as\">{connected}</p></div>\
<div class=\"user-info\">{account}</div>\
<div class=\"scope-list\"><h2>{heading}</h2>{items}</div>\
<div class=\"actions\">\
<form method=\"post\" action=\"authorize\" style=\"width:100%\"><input type=\"hidden\" name=\"request\" value=\"{r}\">\
<input type=\"hidden\" name=\"lang\" value=\"{code}\">\
<button class=\"primary\" type=\"submit\" name=\"consent\" value=\"allow\" autofocus>{allow}</button></form>\
<form method=\"post\" action=\"authorize\" style=\"width:100%\"><input type=\"hidden\" name=\"request\" value=\"{r}\">\
<input type=\"hidden\" name=\"lang\" value=\"{code}\">\
<button class=\"btn-deny\" type=\"submit\" name=\"consent\" value=\"deny\">{deny}</button></form>\
</div>{footer}</div>",
        shield = icon(ICON_SHIELD),
        title = html_escape(t.consent_title),
        question = html_escape(t.consent_question).replace("{app}", &app),
        connected = html_escape(t.connected_as).replace("{who}", &html_escape(identity)),
        account = html_escape(t.account_label).replace("{who}", &html_escape(login)),
        heading = html_escape(t.scopes_heading),
        r = html_escape(request),
        code = lang.code(),
        allow = html_escape(t.consent_allow),
        deny = html_escape(t.consent_deny),
        footer = card_footer(lang, t, request, branding),
    );
    page(lang, t.consent_title, &main, branding, false)
}

fn hidden(k: &str, v: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
        html_escape(k),
        html_escape(v)
    )
}

fn alert(text: &str) -> String {
    format!(
        "<p class=\"alert\" id=\"err\" role=\"alert\">{}<span>{}</span></p>",
        icon(ICON_ALERT),
        html_escape(text)
    )
}

/// A page that only tells something.
pub fn notice(lang: Lang, title: &str, text: &str, branding: &Branding) -> String {
    let main = format!(
        "<h1>{}</h1><p class=\"sub\" role=\"status\">{}</p>",
        html_escape(title),
        html_escape(text)
    );
    page(lang, title, &main, branding, true)
}

/// The second step of sign-in: the authenticator app's code, or a recovery code.
pub fn second_factor(lang: Lang, request: &str, wrong: bool, branding: &Branding) -> String {
    let t = branding.txt(lang);
    let (err, invalid) = if wrong {
        (
            alert(t.otp_wrong),
            " aria-invalid=\"true\" aria-describedby=\"err\"",
        )
    } else {
        (String::new(), "")
    };
    let main = format!(
        "<h1>{title}</h1><p class=\"sub\">{text}</p>{err}<form class=\"signin\" method=\"post\" action=\"authorize\">{req}{lang}\
<div class=\"field\"><label for=\"otp\">{label}</label><input id=\"otp\" name=\"otp\" autocomplete=\"one-time-code\" \
autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" dir=\"ltr\" maxlength=\"20\" required autofocus{invalid}>\
<p class=\"note\">{recovery}</p></div>\
<button class=\"primary\" type=\"submit\">{submit}</button></form>",
        title = html_escape(t.otp_title),
        text = html_escape(t.otp_text),
        req = hidden("request", request),
        lang = hidden("lang", lang.code()),
        label = html_escape(t.otp_label),
        recovery = html_escape(t.otp_recovery),
        submit = html_escape(t.otp_submit),
    );
    page(lang, t.otp_title, &main, branding, true)
}

/// Ask for a reset link. `sent`: the request was taken (whether or not an account
/// matched: the page is the same either way).
pub fn reset_request(lang: Lang, sent: bool, branding: &Branding) -> String {
    let t = branding.txt(lang);
    if sent {
        return notice(lang, t.reset_title, t.reset_sent, branding);
    }
    let main = format!(
        "<h1>{title}</h1><p class=\"sub\">{intro}</p><form class=\"signin\" method=\"post\" action=\"reset\">{lang}\
<div class=\"field\"><label for=\"login\">{login}</label><div class=\"control\">{user_ico}\
<input id=\"login\" name=\"login\" autocomplete=\"username\" \
autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" dir=\"auto\" required autofocus></div></div>\
<button class=\"primary\" type=\"submit\">{send}</button></form>",
        title = html_escape(t.reset_title),
        intro = html_escape(t.reset_intro),
        lang = hidden("lang", lang.code()),
        login = html_escape(t.login),
        user_ico = icon(ICON_USER),
        send = html_escape(t.reset_send),
    );
    page(lang, t.reset_title, &main, branding, true)
}

/// Choose the new password, with the link's token. `error`: why the last try failed.
pub fn reset_new(lang: Lang, token: &str, error: Option<&str>, branding: &Branding) -> String {
    let t = branding.txt(lang);
    let (err, invalid) = match error {
        Some(e) => (alert(e), " aria-invalid=\"true\" aria-describedby=\"err\""),
        None => (String::new(), ""),
    };
    let main = format!(
        "<h1>{title}</h1>{err}<form method=\"post\" action=\"new\">{tok}{lang}\
<input type=\"text\" name=\"username\" autocomplete=\"username\" hidden>\
<div class=\"field\"><label for=\"password\">{new}</label><div class=\"control\">{lock_ico}\
<input id=\"password\" name=\"password\" type=\"password\" \
autocomplete=\"new-password\" minlength=\"12\" required autofocus aria-describedby=\"rules\"{invalid}></div>\
<p id=\"rules\" class=\"note\">{rules}</p></div>\
<div class=\"field\"><label for=\"again\">{again}</label><div class=\"control\">{lock_ico2}\
<input id=\"again\" name=\"again\" type=\"password\" \
autocomplete=\"new-password\" minlength=\"12\" required{invalid}></div></div>\
<button class=\"primary\" type=\"submit\">{submit}</button></form>",
        title = html_escape(t.reset_title),
        tok = hidden("t", token),
        lang = hidden("lang", lang.code()),
        new = html_escape(t.new_password),
        rules = html_escape(t.password_rules),
        again = html_escape(t.confirm_password),
        submit = html_escape(t.reset_submit),
        lock_ico = icon(ICON_LOCK),
        lock_ico2 = icon(ICON_LOCK),
    );
    page(lang, t.reset_title, &main, branding, true)
}

/// Confirm an address: a button, so that a mail scanner following the link changes
/// nothing.
pub fn verify_confirm(lang: Lang, token: &str, email: &str, branding: &Branding) -> String {
    let t = branding.txt(lang);
    let main = format!(
        "<h1>{title}</h1><p class=\"sub\">{text}</p><p><bdi dir=\"ltr\"><strong>{email}</strong></bdi></p>\
<form method=\"post\" action=\"verify-email\">{tok}{lang}\
<button class=\"primary\" type=\"submit\" autofocus>{button}</button></form>",
        title = html_escape(t.verify_title),
        text = html_escape(t.verify_text),
        email = html_escape(email),
        tok = hidden("t", token),
        lang = hidden("lang", lang.code()),
        button = html_escape(t.verify_button),
    );
    page(lang, t.verify_title, &main, branding, true)
}

/// After logout, when the application gave no address to return to.
pub fn signed_out(lang: Lang, branding: &Branding) -> String {
    let t = branding.txt(lang);
    let main = format!(
        "<h1>{}</h1><p class=\"sub\">{}</p>",
        html_escape(t.signed_out_title),
        html_escape(t.signed_out_text)
    );
    page(lang, t.signed_out_title, &main, branding, true)
}

/// An error page: the request cannot go on, the person is told what to do.
pub fn error(lang: Lang, m: Msg, branding: &Branding) -> String {
    let t = branding.txt(lang);
    let main = format!(
        "<h1>{}</h1><p class=\"alert\" role=\"alert\">{}<span>{}</span></p>",
        html_escape(t.error_title),
        icon(ICON_ALERT),
        html_escape(t.msg(m))
    );
    page(lang, t.error_title, &main, branding, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_escape_and_mirror() {
        let b = Branding::default();
        let p = login(
            Lang::Ar,
            "r\"<",
            "app<x>",
            Some(Failed::Password("a\"b")),
            None,
            false,
            &[],
            &b,
        );
        assert!(p.contains("lang=\"ar\" dir=\"rtl\""));
        assert!(p.contains("name=\"request\" value=\"r&quot;&lt;\""));
        assert!(p.contains("<bdi>app&lt;x&gt;</bdi>"));
        assert!(p.contains("value=\"a&quot;b\""));
        assert!(p.contains("role=\"alert\""));
        assert!(
            !p.contains("passkey.js"),
            "no passkey offered, no passkey script"
        );
        assert!(
            p.contains("<script src=\"lang-select.js\" defer></script>"),
            "the language switch's own script"
        );
        assert!(
            p.contains("<select id=\"lang\" name=\"lang\" aria-label=\"")
                && !p.contains("<label for=\"lang\">"),
            "the list alone, named by its aria-label"
        );
        assert!(p.contains("Akwaba ID"), "unbranded: the built-in name");
        // With passkeys: the script, hidden form, escaped challenge and relying party.
        let p = login(
            Lang::En,
            "r",
            "app",
            Some(Failed::Passkey),
            Some(("c\"h", "id<x")),
            true,
            &[],
            &b,
        );
        assert!(p.contains("<script src=\"passkey.js\" defer></script>"));
        assert!(p.contains("data-challenge=\"c&quot;h\" data-rp=\"id&lt;x\""));
        assert!(p.contains(
            "id=\"passkey\" class=\"passkey\" method=\"post\" action=\"authorize\" hidden"
        ));
        assert!(p.contains("The passkey could not be used"));
        assert!(p.contains("<a href=\"reset?lang=en\">Forgot your password?</a>"));
        // External providers: one button each, the request with it, names escaped.
        let ps = [("google".to_owned(), "Go<o>gle".to_owned())];
        let p = login(
            Lang::Fr,
            "r",
            "app",
            Some(Failed::NotLinked("Go<o>gle")),
            None,
            false,
            &ps,
            &b,
        );
        assert!(p.contains(
            "name=\"provider\" value=\"google\">Se connecter avec Go&lt;o&gt;gle</button>"
        ));
        assert!(p.contains("Ce compte Go&lt;o&gt;gle n’est lié à aucun compte ici."));
        // The password form, the language switch and the provider's own form.
        assert_eq!(p.matches("name=\"request\" value=\"r\"").count(), 3);
        let p = login(
            Lang::En,
            "r",
            "app",
            Some(Failed::Upstream("Google")),
            None,
            false,
            &ps,
            &b,
        );
        assert!(p.contains("Signing in with Google did not succeed."));
        let e = error(Lang::Fr, Msg::Expired, &b);
        assert!(e.contains("lang=\"fr\" dir=\"ltr\"") && e.contains("a expiré"));
    }

    #[test]
    fn branding_replaces_the_built_in_look() {
        let plain = Branding::default();
        let p = login(Lang::Fr, "r", "app", None, None, false, &[], &plain);
        assert!(p.contains("<main>"), "no side panel: the plain layout");
        assert!(!p.contains("class=\"wide\""));

        let branded = Branding {
            product_name: Some("Comptes Exemple".to_owned()),
            logo_svg: Some("<svg class=\"example-logo\"></svg>".to_owned()),
            accent: Some(crate::branding::Accent {
                accent: "#512da8".to_owned(),
                hover: "#4527a0".to_owned(),
                on_accent: "#fff".to_owned(),
            }),
            side_panel: Some(crate::branding::Asset {
                bytes: std::sync::Arc::from(&b"..."[..]),
                content_type: "image/jpeg",
            }),
            footer_links: vec![
                (
                    "Confidentialité".to_owned(),
                    "https://policies.example/privacy".to_owned(),
                ),
                (
                    "CGU".to_owned(),
                    "https://policies.example/terms".to_owned(),
                ),
            ],
            ..Branding::default()
        };
        let p = login(Lang::Fr, "r", "app", None, None, false, &[], &branded);
        assert!(p.contains("Comptes Exemple") && !p.contains("| Akwaba ID"));
        assert!(p.contains("<svg class=\"example-logo\"></svg>"));
        assert!(p.contains(":root{--accent:#512da8;--accent-hover:#4527a0;--on-accent:#fff}"));
        assert!(p.contains("class=\"wide\""));
        assert!(p.contains("url(branding/panel)"));
        assert!(p.contains(
            "<p class=\"footer-links\"><a href=\"https://policies.example/privacy\" \
target=\"_blank\" rel=\"noopener\">Confidentialité</a><a href=\"https://policies.example/terms\" \
target=\"_blank\" rel=\"noopener\">CGU</a></p>"
        ));
        assert!(
            p.contains("<p class=\"sec\">"),
            "secured by: shown by default"
        );
        let hidden = Branding {
            hide_secured_by: true,
            ..branded
        };
        let p = login(Lang::Fr, "r", "app", None, None, false, &[], &hidden);
        assert!(!p.contains("<p class=\"sec\">") && p.contains("class=\"footer-links\""));
    }

    #[test]
    fn particles_only_when_configured() {
        let plain = Branding::default();
        let p = login(Lang::En, "r", "app", None, None, false, &[], &plain);
        assert!(!p.contains("canvas") && !p.contains("particles.js"));
        let b = Branding {
            particles: Some(crate::branding::Particles::default()),
            ..Branding::default()
        };
        let p = login(Lang::En, "r", "app", None, None, false, &[], &b);
        assert!(p.contains(
            "<canvas class=\"particles\" aria-hidden=\"true\" data-particles=\"{&quot;colors&quot;:"
        ));
        assert!(p.contains("<script src=\"particles.js\" defer></script></body>"));
        assert!(p.find("<canvas").unwrap() < p.find("<main").unwrap());
    }

    #[test]
    fn extra_css_follows_accent_in_the_style_block() {
        let b = Branding {
            accent: Some(crate::branding::Accent {
                accent: "#512da8".to_owned(),
                hover: "#4527a0".to_owned(),
                on_accent: "#fff".to_owned(),
            }),
            extra_css: Some("body{background:red}".to_owned()),
            ..Branding::default()
        };
        let p = login(Lang::Fr, "r", "app", None, None, false, &[], &b);
        let style_open = p.find("<style>").unwrap();
        let style_close = p.find("</style>").unwrap();
        let style = &p[style_open..style_close];
        assert!(
            style.find(":root{--accent").unwrap() < style.find("body{background:red}").unwrap()
        );

        let unbranded = Branding::default();
        let p = login(Lang::Fr, "r", "app", None, None, false, &[], &unbranded);
        assert!(!p.contains("background:red"));
    }
}
