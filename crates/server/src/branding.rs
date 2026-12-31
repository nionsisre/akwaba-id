//! A deployment's own look, replacing Akwaba ID's on every page it serves. Absent
//! (`Branding::default()`), nothing changes: a single operator's server, most
//! deployments, needs none of this.
//!
//! Every asset here is read once at startup from a file the deployment names, and
//! served by this app alone (`/branding/panel`, the favicon routes): an image or
//! script fetched from elsewhere would need `img-src`/`script-src` relaxed in the
//! pages' Content-Security-Policy, which this feature does not ask for.

use std::collections::HashMap;
use std::sync::Arc;

use crate::i18n::{Lang, Txt};

#[derive(Clone, Debug, Default)]
pub struct Branding {
    /// Replaces "Akwaba ID" after the page's own title, and in the footer's
    /// "secured by" line.
    pub product_name: Option<String>,
    /// Replaces the built-in logo atop the card: inline markup (usually SVG with a
    /// `currentColor`-style fill so it reads on both color schemes), spliced directly
    /// into the page so it inherits the page's own CSS.
    pub logo_svg: Option<String>,
    /// Replaces the built-in logo with a fixed pair of images instead — one shown only
    /// in light mode, one only in dark — for a logo whose two color-scheme variants
    /// are genuinely different artwork rather than a single recolorable shape. Takes
    /// over from `logo_svg` when both `logo_light` and `logo_dark` are set; served at
    /// `/branding/logo-light` and `/branding/logo-dark`.
    pub logo_light: Option<Asset>,
    pub logo_dark: Option<Asset>,
    /// The accent color, its hover shade, and the text atop it. A deployment setting
    /// this is responsible for sufficient contrast (WCAG AA, 4.5:1) between `accent`
    /// and `on_accent`, and between `accent` and both the light and dark card
    /// backgrounds it is also used against (a border, a focus ring): `load` only
    /// warns when the colors are plain `#rrggbb` and the first ratio comes up short,
    /// it does not refuse a color it cannot compute from.
    pub accent: Option<Accent>,
    /// An image beside the sign-in and consent forms, on wide viewports.
    pub side_panel: Option<Asset>,
    /// Appended after the built-in stylesheet and `accent`'s own rule, in every page's
    /// `<style>`: a deployment's own rules (backgrounds, decorations, `@font-face`),
    /// read once at startup like every other branding asset. `color_acceptable` is not
    /// applied here — unlike `accent`, this is not a single color slotted into a fixed
    /// declaration, so there is no safe way to constrain it short of a CSS parser; a
    /// deployment's own file is not attacker input.
    pub extra_css: Option<String>,
    /// Replace the built-in favicon, SVG icon and Apple touch icon; a deployment sets
    /// none, some or all three.
    pub favicon_ico: Option<Asset>,
    pub icon_svg: Option<Arc<str>>,
    pub apple_touch_icon: Option<Asset>,
    /// Extra links in the card's footer (label, address), grouped apart from the
    /// "secured by Akwaba ID" line.
    pub footer_links: Vec<(String, String)>,
    /// Leaves out the footer's "secured by {product}" line, for a deployment whose own
    /// legal links (`footer_links`) are all it wants there.
    pub hide_secured_by: bool,
    /// An image a deployment's `extra_css` can use as the page background (for
    /// instance `body{background:url(branding/background) center/cover}`), served at
    /// `/branding/background`; the built-in stylesheet never refers to it. An SVG may
    /// carry its own CSS animations: they play as a background image, with no script.
    pub background: Option<Asset>,
    /// The deployment's own messages, by language: each built from the language's
    /// built-in messages with `product_name` in place of "Akwaba ID", then with the
    /// configured `texts` on top. A language with nothing to change has no entry, and
    /// `txt` falls back to the built-in messages.
    pub texts: HashMap<Lang, &'static Txt>,
    /// Font files a deployment's `extra_css` can load with `@font-face`, by file name,
    /// served at `/branding/fonts/{name}`: the pages allow fonts from this server only
    /// (`font-src 'self'`), never a `data:` URL or another origin.
    pub fonts: HashMap<String, Asset>,
    /// A decorative layer of drifting, linked dots behind the card, drawn by this
    /// server's own `particles.js` on a `<canvas>`; absent, no canvas and no script.
    pub particles: Option<Particles>,
    /// A small icon next to "Continue to {app}" on the sign-in and consent pages,
    /// keyed by the OAuth `client_id`; an application with no entry here shows no
    /// icon, exactly as before this field existed. Served at `/branding/apps/{client_id}`.
    pub client_icons: HashMap<String, Asset>,
}

impl Branding {
    /// The messages of `lang` for this deployment.
    pub fn txt(&self, lang: Lang) -> &Txt {
        self.texts.get(&lang).copied().unwrap_or_else(|| lang.txt())
    }
}

/// See `Branding::particles`. Every field has a default, so `{}` is a valid choice;
/// colors are checked with `color_acceptable` when the configuration is read.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Particles {
    /// Dot colors, each dot drawing one at random.
    pub colors: Vec<String>,
    /// About `count` dots for every `area` thousand square CSS pixels of viewport (the
    /// density rule of particles.js), 500 at most.
    pub count: u32,
    pub area: u32,
    /// Largest dot radius, in CSS pixels (each dot draws a radius up to it).
    pub size: f64,
    /// Largest dot opacity, between 0 and 1.
    pub opacity: f64,
    /// Drift, in CSS pixels per frame.
    pub speed: f64,
    /// Dots closer than this, in CSS pixels, are joined by a line.
    pub link_distance: f64,
    pub link_color: String,
    pub link_opacity: f64,
    pub link_width: f64,
}

impl Default for Particles {
    fn default() -> Self {
        Particles {
            colors: vec!["#9e9aad".to_owned()],
            count: 80,
            area: 800,
            size: 3.0,
            opacity: 0.5,
            speed: 0.3,
            link_distance: 150.0,
            link_color: "#9e9aad".to_owned(),
            link_opacity: 0.3,
            link_width: 1.0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Accent {
    pub accent: String,
    pub hover: String,
    pub on_accent: String,
}

/// Bytes read from a file at startup, with the content type they are served as.
#[derive(Clone, Debug)]
pub struct Asset {
    pub bytes: Arc<[u8]>,
    pub content_type: &'static str,
}

impl Accent {
    /// Overrides `--accent`, `--accent-hover` and `--on-accent` for both color
    /// schemes: a deployment's colors are assumed to work on either, since it chose
    /// one pair for both (Akwaba ID's own built-in palette instead shifts between
    /// them, which a single configured pair cannot do without more than three
    /// colors — out of scope here).
    pub(crate) fn css(&self) -> String {
        format!(
            ":root{{--accent:{a};--accent-hover:{h};--on-accent:{o}}}\
@media (prefers-color-scheme:dark){{:root{{--accent:{a};--accent-hover:{h};--on-accent:{o}}}}}",
            a = self.accent,
            h = self.hover,
            o = self.on_accent,
        )
    }
}

/// A conservative charset for a CSS color so that it cannot close the declaration it
/// is placed in: hex colors and the ASCII letters of named colors (`rebeccapurple`),
/// nothing else.
pub fn color_acceptable(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || c == '#'
                || c == '('
                || c == ')'
                || c == ','
                || c == '.'
                || c == '%'
                || c == ' '
                || c == '-'
        })
}

/// The WCAG contrast ratio of two plain `#rrggbb` (or `#rgb`) colors; `None` for
/// anything else (a named color, `rgb(...)`), which this does not try to resolve.
pub fn hex_contrast(a: &str, b: &str) -> Option<f64> {
    let la = relative_luminance(hex_rgb(a)?);
    let lb = relative_luminance(hex_rgb(b)?);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    Some((hi + 0.05) / (lo + 0.05))
}

fn hex_rgb(s: &str) -> Option<(u8, u8, u8)> {
    let s = s.strip_prefix('#')?;
    let expand = |c: char| u8::from_str_radix(&c.to_string().repeat(2), 16).ok();
    match s.len() {
        3 => {
            let mut it = s.chars();
            Some((
                expand(it.next()?)?,
                expand(it.next()?)?,
                expand(it.next()?)?,
            ))
        }
        6 => {
            let byte = |i: usize| u8::from_str_radix(&s[i..i + 2], 16).ok();
            Some((byte(0)?, byte(2)?, byte(4)?))
        }
        _ => None,
    }
}

fn relative_luminance((r, g, b): (u8, u8, u8)) -> f64 {
    let c = |v: u8| {
        let v = v as f64 / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * c(r) + 0.7152 * c(g) + 0.0722 * c(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contrast_known_pairs() {
        // Black on white: the maximum ratio, 21:1.
        assert!((hex_contrast("#000000", "#ffffff").unwrap() - 21.0).abs() < 1e-9);
        // A color against itself: no contrast at all.
        assert!((hex_contrast("#512da8", "#512da8").unwrap() - 1.0).abs() < 1e-9);
        // White text on a deep violet accent passes AA (4.5:1) for normal text.
        assert!(hex_contrast("#512da8", "#ffffff").unwrap() >= 4.5);
        // Not a plain hex color: no answer, not a wrong one.
        assert_eq!(hex_contrast("rebeccapurple", "#ffffff"), None);
        assert_eq!(hex_contrast("#512da8", "rgb(0,0,0)"), None);
    }

    #[test]
    fn color_charset() {
        assert!(color_acceptable("#512da8"));
        assert!(color_acceptable("rebeccapurple"));
        assert!(color_acceptable("rgb(81, 45, 168)"));
        assert!(!color_acceptable("red;}body{display:none"));
        assert!(!color_acceptable(""));
    }
}

#[cfg(test)]
mod texts_tests {
    use super::*;

    #[test]
    fn txt_falls_back_to_the_built_in_messages() {
        let mut fr = Lang::Fr.txt().clone();
        fr.title = "Se connecter à l'application";
        let b = Branding {
            texts: HashMap::from([(Lang::Fr, &*Box::leak(Box::new(fr)))]),
            ..Branding::default()
        };
        assert_eq!(b.txt(Lang::Fr).title, "Se connecter à l'application");
        assert_eq!(b.txt(Lang::Fr).submit, Lang::Fr.txt().submit);
        assert_eq!(b.txt(Lang::En).title, Lang::En.txt().title);
    }

    #[test]
    fn every_message_has_a_name() {
        let mut t = Lang::En.txt().clone();
        for k in Txt::KEYS {
            *t.field_mut(k).expect(k) = "x";
        }
        let mut n = 0;
        t.each_mut(|v| {
            assert_eq!(*v, "x");
            n += 1;
        });
        assert_eq!(n, Txt::KEYS.len());
        assert!(t.field_mut("nope").is_none());
    }
}
