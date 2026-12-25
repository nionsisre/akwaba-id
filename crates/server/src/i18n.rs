//! Languages of the pages shown to people.
//!
//! Every language is a `Txt`, so a missing message is a compile error. The language is
//! chosen from the OpenID Connect `ui_locales` parameter, then `Accept-Language`, then
//! English; the sign-in form carries the choice and offers a switch.

/// A supported language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Fr,
    Es,
    Pt,
    De,
    Ar,
    Zh,
    Hi,
    Bn,
    Ru,
    Ja,
    Sw,
}

/// Messages of the pages, in one language.
pub struct Txt {
    /// Title of the sign-in page.
    pub title: &'static str,
    /// Sign-in button.
    pub submit: &'static str,
    /// Under the title; `{app}` is replaced by the application.
    pub continue_to: &'static str,
    pub login: &'static str,
    pub password: &'static str,
    pub incorrect: &'static str,
    pub language: &'static str,
    /// Button of the language switch.
    pub change: &'static str,
    pub error_title: &'static str,
    pub invalid_request: &'static str,
    pub repeated: &'static str,
    pub unknown_app: &'static str,
    pub bad_redirect: &'static str,
    pub unavailable: &'static str,
    pub expired: &'static str,
    pub too_many: &'static str,
    pub secured_by: &'static str,
    /// Logout confirmation: title, question, button.
    pub signout_title: &'static str,
    pub signout_question: &'static str,
    pub signout_button: &'static str,
    /// After logout.
    pub signed_out_title: &'static str,
    pub signed_out_text: &'static str,
}

/// An error shown on a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg {
    InvalidRequest,
    Repeated,
    UnknownApp,
    BadRedirect,
    Unavailable,
    Expired,
    TooMany,
}

impl Txt {
    pub fn msg(&self, m: Msg) -> &'static str {
        match m {
            Msg::InvalidRequest => self.invalid_request,
            Msg::Repeated => self.repeated,
            Msg::UnknownApp => self.unknown_app,
            Msg::BadRedirect => self.bad_redirect,
            Msg::Unavailable => self.unavailable,
            Msg::Expired => self.expired,
            Msg::TooMany => self.too_many,
        }
    }
}

impl Lang {
    pub const ALL: [Lang; 12] = [
        Lang::En,
        Lang::Fr,
        Lang::Es,
        Lang::Pt,
        Lang::De,
        Lang::Ar,
        Lang::Zh,
        Lang::Hi,
        Lang::Bn,
        Lang::Ru,
        Lang::Ja,
        Lang::Sw,
    ];

    /// Code used in forms and matched against requested languages (primary subtag).
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Fr => "fr",
            Lang::Es => "es",
            Lang::Pt => "pt",
            Lang::De => "de",
            Lang::Ar => "ar",
            Lang::Zh => "zh",
            Lang::Hi => "hi",
            Lang::Bn => "bn",
            Lang::Ru => "ru",
            Lang::Ja => "ja",
            Lang::Sw => "sw",
        }
    }

    /// Value of the HTML `lang` attribute.
    pub fn tag(self) -> &'static str {
        match self {
            Lang::Pt => "pt-BR",
            Lang::Zh => "zh-Hans",
            l => l.code(),
        }
    }

    /// Name of the language in itself, for the switch.
    pub fn name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Fr => "Français",
            Lang::Es => "Español",
            Lang::Pt => "Português",
            Lang::De => "Deutsch",
            Lang::Ar => "العربية",
            Lang::Zh => "中文（简体）",
            Lang::Hi => "हिन्दी",
            Lang::Bn => "বাংলা",
            Lang::Ru => "Русский",
            Lang::Ja => "日本語",
            Lang::Sw => "Kiswahili",
        }
    }

    pub fn rtl(self) -> bool {
        self == Lang::Ar
    }

    pub fn from_code(s: &str) -> Option<Lang> {
        let primary = s.trim().split(['-', '_']).next()?.to_ascii_lowercase();
        Lang::ALL.into_iter().find(|l| l.code() == primary)
    }

    /// First supported language of `ui_locales` (space separated, in order of preference),
    /// else of `Accept-Language` (by quality, ties in order), else English.
    pub fn negotiate(ui_locales: Option<&str>, accept_language: Option<&str>) -> Lang {
        if let Some(l) =
            ui_locales.and_then(|u| u.split_ascii_whitespace().find_map(Lang::from_code))
        {
            return l;
        }
        let mut ranked: Vec<(u16, &str)> = accept_language
            .unwrap_or_default()
            .split(',')
            .filter_map(|item| {
                let mut parts = item.split(';');
                let tag = parts.next()?.trim();
                let q =
                    parts
                        .find_map(|p| p.trim().strip_prefix("q="))
                        .map_or(Some(1000), |q| {
                            q.trim()
                                .parse::<f32>()
                                .ok()
                                .map(|q| (q.clamp(0.0, 1.0) * 1000.0) as u16)
                        })?;
                (q > 0 && !tag.is_empty()).then_some((q, tag))
            })
            .collect();
        ranked.sort_by_key(|r| std::cmp::Reverse(r.0)); // stable: ties keep their order
        ranked
            .into_iter()
            .find_map(|(_, t)| Lang::from_code(t))
            .unwrap_or(Lang::En)
    }

    pub fn txt(self) -> &'static Txt {
        match self {
            Lang::En => &EN,
            Lang::Fr => &FR,
            Lang::Es => &ES,
            Lang::Pt => &PT,
            Lang::De => &DE,
            Lang::Ar => &AR,
            Lang::Zh => &ZH,
            Lang::Hi => &HI,
            Lang::Bn => &BN,
            Lang::Ru => &RU,
            Lang::Ja => &JA,
            Lang::Sw => &SW,
        }
    }
}

static EN: Txt = Txt {
    title: "Sign in",
    submit: "Sign in",
    continue_to: "to continue to {app}",
    login: "Username or email",
    password: "Password",
    incorrect: "Incorrect username or password.",
    language: "Language",
    change: "Change",
    error_title: "Something went wrong",
    invalid_request: "Invalid request.",
    repeated: "Invalid request: a parameter is repeated.",
    unknown_app: "Unknown application.",
    bad_redirect: "This redirect address is not registered for the application.",
    unavailable: "Temporarily unavailable. Please try again in a moment.",
    expired: "This sign-in page has expired. Go back to the application and try again.",
    too_many: "Too many attempts. Go back to the application and try again.",
    secured_by: "Secured by Akwaba ID",
    signout_title: "Sign out",
    signout_question: "Sign out of Akwaba ID on this device?",
    signout_button: "Sign out",
    signed_out_title: "Signed out",
    signed_out_text: "You are signed out. You can close this page.",
};

// French typography: a no-break space before the colon.
static FR: Txt = Txt {
    title: "Se connecter",
    submit: "Se connecter",
    continue_to: "pour continuer vers {app}",
    login: "Identifiant ou adresse e-mail",
    password: "Mot de passe",
    incorrect: "Identifiant ou mot de passe incorrect.",
    language: "Langue",
    change: "Changer",
    error_title: "Une erreur est survenue",
    invalid_request: "Requête invalide.",
    repeated: "Requête invalide\u{a0}: un paramètre est répété.",
    unknown_app: "Application inconnue.",
    bad_redirect: "Cette adresse de redirection n'est pas enregistrée pour l'application.",
    unavailable: "Service momentanément indisponible. Réessayez dans un instant.",
    expired: "Cette page de connexion a expiré. Revenez à l'application et réessayez.",
    too_many: "Trop de tentatives. Revenez à l'application et réessayez.",
    secured_by: "Connexion sécurisée par Akwaba ID",
    signout_title: "Se déconnecter",
    signout_question: "Se déconnecter d'Akwaba ID sur cet appareil\u{a0}?",
    signout_button: "Se déconnecter",
    signed_out_title: "Déconnecté",
    signed_out_text: "Vous êtes déconnecté. Vous pouvez fermer cette page.",
};

static ES: Txt = Txt {
    title: "Iniciar sesión",
    submit: "Iniciar sesión",
    continue_to: "para continuar en {app}",
    login: "Usuario o correo electrónico",
    password: "Contraseña",
    incorrect: "Usuario o contraseña incorrectos.",
    language: "Idioma",
    change: "Cambiar",
    error_title: "Se ha producido un error",
    invalid_request: "Solicitud no válida.",
    repeated: "Solicitud no válida: hay un parámetro repetido.",
    unknown_app: "Aplicación desconocida.",
    bad_redirect: "Esta dirección de redirección no está registrada para la aplicación.",
    unavailable: "Servicio no disponible temporalmente. Inténtalo de nuevo en unos instantes.",
    expired: "Esta página de inicio de sesión ha caducado. Vuelve a la aplicación e inténtalo de nuevo.",
    too_many: "Demasiados intentos. Vuelve a la aplicación e inténtalo de nuevo.",
    secured_by: "Protegido por Akwaba ID",
    signout_title: "Cerrar sesión",
    signout_question: "¿Cerrar la sesión de Akwaba ID en este dispositivo?",
    signout_button: "Cerrar sesión",
    signed_out_title: "Sesión cerrada",
    signed_out_text: "Has cerrado la sesión. Puedes cerrar esta página.",
};

static PT: Txt = Txt {
    title: "Entrar",
    submit: "Entrar",
    continue_to: "para continuar em {app}",
    login: "Nome de usuário ou e-mail",
    password: "Senha",
    incorrect: "Nome de usuário ou senha incorretos.",
    language: "Idioma",
    change: "Alterar",
    error_title: "Ocorreu um erro",
    invalid_request: "Solicitação inválida.",
    repeated: "Solicitação inválida: há um parâmetro repetido.",
    unknown_app: "Aplicativo desconhecido.",
    bad_redirect: "Este endereço de redirecionamento não está registrado para o aplicativo.",
    unavailable: "Serviço temporariamente indisponível. Tente novamente em instantes.",
    expired: "Esta página de login expirou. Volte ao aplicativo e tente novamente.",
    too_many: "Muitas tentativas. Volte ao aplicativo e tente novamente.",
    secured_by: "Protegido por Akwaba ID",
    signout_title: "Sair",
    signout_question: "Sair do Akwaba ID neste dispositivo?",
    signout_button: "Sair",
    signed_out_title: "Você saiu",
    signed_out_text: "Você saiu da sua conta. Pode fechar esta página.",
};

static DE: Txt = Txt {
    title: "Anmelden",
    submit: "Anmelden",
    continue_to: "um mit {app} fortzufahren",
    login: "Benutzername oder E-Mail-Adresse",
    password: "Passwort",
    incorrect: "Benutzername oder Passwort ist falsch.",
    language: "Sprache",
    change: "Ändern",
    error_title: "Es ist ein Fehler aufgetreten",
    invalid_request: "Ungültige Anfrage.",
    repeated: "Ungültige Anfrage: Ein Parameter ist doppelt vorhanden.",
    unknown_app: "Unbekannte Anwendung.",
    bad_redirect: "Diese Weiterleitungsadresse ist für die Anwendung nicht registriert.",
    unavailable: "Vorübergehend nicht verfügbar. Bitte versuchen Sie es gleich noch einmal.",
    expired: "Diese Anmeldeseite ist abgelaufen. Kehren Sie zur Anwendung zurück und versuchen Sie es erneut.",
    too_many: "Zu viele Versuche. Kehren Sie zur Anwendung zurück und versuchen Sie es erneut.",
    secured_by: "Geschützt durch Akwaba ID",
    signout_title: "Abmelden",
    signout_question: "Bei Akwaba ID auf diesem Gerät abmelden?",
    signout_button: "Abmelden",
    signed_out_title: "Abgemeldet",
    signed_out_text: "Sie sind abgemeldet. Sie können diese Seite schließen.",
};

static AR: Txt = Txt {
    title: "تسجيل الدخول",
    submit: "تسجيل الدخول",
    continue_to: "للمتابعة إلى {app}",
    login: "اسم المستخدم أو البريد الإلكتروني",
    password: "كلمة المرور",
    incorrect: "اسم المستخدم أو كلمة المرور غير صحيحة.",
    language: "اللغة",
    change: "تغيير",
    error_title: "حدث خطأ",
    invalid_request: "طلب غير صالح.",
    repeated: "طلب غير صالح: هناك معامل مكرر.",
    unknown_app: "تطبيق غير معروف.",
    bad_redirect: "عنوان إعادة التوجيه هذا غير مسجل لهذا التطبيق.",
    unavailable: "الخدمة غير متاحة مؤقتًا. يُرجى المحاولة مرة أخرى بعد قليل.",
    expired: "انتهت صلاحية صفحة تسجيل الدخول هذه. ارجع إلى التطبيق وحاول مرة أخرى.",
    too_many: "محاولات كثيرة جدًا. ارجع إلى التطبيق وحاول مرة أخرى.",
    secured_by: "محمي بواسطة Akwaba ID",
    signout_title: "تسجيل الخروج",
    signout_question: "هل تريد تسجيل الخروج من Akwaba ID على هذا الجهاز؟",
    signout_button: "تسجيل الخروج",
    signed_out_title: "تم تسجيل الخروج",
    signed_out_text: "لقد سجّلت الخروج. يمكنك إغلاق هذه الصفحة.",
};

static ZH: Txt = Txt {
    title: "登录",
    submit: "登录",
    continue_to: "以继续使用 {app}",
    login: "用户名或电子邮件",
    password: "密码",
    incorrect: "用户名或密码错误。",
    language: "语言",
    change: "切换",
    error_title: "出错了",
    invalid_request: "请求无效。",
    repeated: "请求无效：参数重复。",
    unknown_app: "未知应用。",
    bad_redirect: "此重定向地址未在该应用中注册。",
    unavailable: "服务暂时不可用，请稍后重试。",
    expired: "此登录页面已过期。请返回应用后重试。",
    too_many: "尝试次数过多。请返回应用后重试。",
    secured_by: "由 Akwaba ID 提供安全保护",
    signout_title: "退出登录",
    signout_question: "要在此设备上退出 Akwaba ID 吗？",
    signout_button: "退出登录",
    signed_out_title: "已退出登录",
    signed_out_text: "您已退出登录，可以关闭此页面。",
};

static HI: Txt = Txt {
    title: "साइन इन करें",
    submit: "साइन इन करें",
    continue_to: "{app} पर जारी रखने के लिए",
    login: "उपयोगकर्ता नाम या ईमेल",
    password: "पासवर्ड",
    incorrect: "उपयोगकर्ता नाम या पासवर्ड गलत है।",
    language: "भाषा",
    change: "बदलें",
    error_title: "कुछ गलत हो गया",
    invalid_request: "अमान्य अनुरोध।",
    repeated: "अमान्य अनुरोध: एक पैरामीटर दोहराया गया है।",
    unknown_app: "अज्ञात ऐप्लिकेशन।",
    bad_redirect: "यह रीडायरेक्ट पता इस ऐप्लिकेशन के लिए पंजीकृत नहीं है।",
    unavailable: "सेवा अस्थायी रूप से उपलब्ध नहीं है। कृपया थोड़ी देर बाद फिर से प्रयास करें।",
    expired: "यह साइन-इन पेज समाप्त हो गया है। ऐप्लिकेशन पर वापस जाएँ और फिर से प्रयास करें।",
    too_many: "बहुत अधिक प्रयास। ऐप्लिकेशन पर वापस जाएँ और फिर से प्रयास करें।",
    secured_by: "Akwaba ID द्वारा सुरक्षित",
    signout_title: "साइन आउट करें",
    signout_question: "क्या इस डिवाइस पर Akwaba ID से साइन आउट करना है?",
    signout_button: "साइन आउट करें",
    signed_out_title: "साइन आउट हो गया",
    signed_out_text: "आप साइन आउट हो गए हैं। आप यह पेज बंद कर सकते हैं।",
};

static BN: Txt = Txt {
    title: "সাইন ইন করুন",
    submit: "সাইন ইন করুন",
    continue_to: "{app}-এ চালিয়ে যেতে",
    login: "ব্যবহারকারীর নাম বা ইমেল",
    password: "পাসওয়ার্ড",
    incorrect: "ব্যবহারকারীর নাম বা পাসওয়ার্ড ভুল।",
    language: "ভাষা",
    change: "পরিবর্তন করুন",
    error_title: "কোনো সমস্যা হয়েছে",
    invalid_request: "অবৈধ অনুরোধ।",
    repeated: "অবৈধ অনুরোধ: একটি প্যারামিটার পুনরাবৃত্ত হয়েছে।",
    unknown_app: "অজানা অ্যাপ্লিকেশন।",
    bad_redirect: "এই রিডাইরেক্ট ঠিকানাটি অ্যাপ্লিকেশনের জন্য নিবন্ধিত নয়।",
    unavailable: "পরিষেবাটি সাময়িকভাবে অনুপলব্ধ। কিছুক্ষণ পরে আবার চেষ্টা করুন।",
    expired: "এই সাইন-ইন পৃষ্ঠার মেয়াদ শেষ হয়ে গেছে। অ্যাপ্লিকেশনে ফিরে গিয়ে আবার চেষ্টা করুন।",
    too_many: "অনেক বেশি চেষ্টা করা হয়েছে। অ্যাপ্লিকেশনে ফিরে গিয়ে আবার চেষ্টা করুন।",
    secured_by: "Akwaba ID দ্বারা সুরক্ষিত",
    signout_title: "সাইন আউট করুন",
    signout_question: "এই ডিভাইসে Akwaba ID থেকে সাইন আউট করবেন?",
    signout_button: "সাইন আউট করুন",
    signed_out_title: "সাইন আউট হয়েছে",
    signed_out_text: "আপনি সাইন আউট হয়েছেন। আপনি এই পাতাটি বন্ধ করতে পারেন।",
};

static RU: Txt = Txt {
    title: "Вход",
    submit: "Войти",
    continue_to: "чтобы продолжить в {app}",
    login: "Имя пользователя или эл. почта",
    password: "Пароль",
    incorrect: "Неверное имя пользователя или пароль.",
    language: "Язык",
    change: "Изменить",
    error_title: "Произошла ошибка",
    invalid_request: "Недопустимый запрос.",
    repeated: "Недопустимый запрос: параметр повторяется.",
    unknown_app: "Неизвестное приложение.",
    bad_redirect: "Этот адрес перенаправления не зарегистрирован для приложения.",
    unavailable: "Сервис временно недоступен. Повторите попытку чуть позже.",
    expired: "Срок действия этой страницы входа истёк. Вернитесь в приложение и повторите попытку.",
    too_many: "Слишком много попыток. Вернитесь в приложение и повторите попытку.",
    secured_by: "Защищено Akwaba ID",
    signout_title: "Выйти",
    signout_question: "Выйти из Akwaba ID на этом устройстве?",
    signout_button: "Выйти",
    signed_out_title: "Вы вышли",
    signed_out_text: "Вы вышли из системы. Эту страницу можно закрыть.",
};

static JA: Txt = Txt {
    title: "サインイン",
    submit: "サインイン",
    continue_to: "{app} に進むには",
    login: "ユーザー名またはメールアドレス",
    password: "パスワード",
    incorrect: "ユーザー名またはパスワードが正しくありません。",
    language: "言語",
    change: "変更",
    error_title: "エラーが発生しました",
    invalid_request: "無効なリクエストです。",
    repeated: "無効なリクエストです：パラメーターが重複しています。",
    unknown_app: "不明なアプリケーションです。",
    bad_redirect: "このリダイレクト先は、このアプリケーションに登録されていません。",
    unavailable: "一時的に利用できません。しばらくしてからもう一度お試しください。",
    expired: "このサインインページの有効期限が切れました。アプリケーションに戻って、もう一度お試しください。",
    too_many: "試行回数が多すぎます。アプリケーションに戻って、もう一度お試しください。",
    secured_by: "Akwaba ID で保護されています",
    signout_title: "サインアウト",
    signout_question: "このデバイスで Akwaba ID からサインアウトしますか？",
    signout_button: "サインアウト",
    signed_out_title: "サインアウトしました",
    signed_out_text: "サインアウトしました。このページは閉じてかまいません。",
};

static SW: Txt = Txt {
    title: "Ingia",
    submit: "Ingia",
    continue_to: "ili kuendelea kwenye {app}",
    login: "Jina la mtumiaji au barua pepe",
    password: "Nenosiri",
    incorrect: "Jina la mtumiaji au nenosiri si sahihi.",
    language: "Lugha",
    change: "Badilisha",
    error_title: "Hitilafu imetokea",
    invalid_request: "Ombi si halali.",
    repeated: "Ombi si halali: kigezo kimerudiwa.",
    unknown_app: "Programu haijulikani.",
    bad_redirect: "Anwani hii ya kuelekeza haijasajiliwa kwa programu hii.",
    unavailable: "Huduma haipatikani kwa muda. Tafadhali jaribu tena baada ya muda mfupi.",
    expired: "Ukurasa huu wa kuingia umepitwa na wakati. Rudi kwenye programu kisha ujaribu tena.",
    too_many: "Majaribio mengi mno. Rudi kwenye programu kisha ujaribu tena.",
    secured_by: "Inalindwa na Akwaba ID",
    signout_title: "Toka",
    signout_question: "Toka kwenye Akwaba ID kwenye kifaa hiki?",
    signout_button: "Toka",
    signed_out_title: "Umetoka",
    signed_out_text: "Umetoka. Unaweza kufunga ukurasa huu.",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation() {
        assert_eq!(Lang::negotiate(Some("xx fr-CA en"), Some("de")), Lang::Fr);
        assert_eq!(
            Lang::negotiate(Some("xx"), Some("de-DE,de;q=0.9")),
            Lang::De
        );
        assert_eq!(
            Lang::negotiate(None, Some("en;q=0.5, ja;q=0.8, ar")),
            Lang::Ar
        );
        assert_eq!(Lang::negotiate(None, Some("ja;q=0, pt-PT;q=0.3")), Lang::Pt);
        assert_eq!(Lang::negotiate(None, Some("zh-TW, en;q=0.9")), Lang::Zh);
        assert_eq!(Lang::negotiate(None, Some("*, it;q=0.9")), Lang::En);
        assert_eq!(Lang::negotiate(None, Some(";;,q=,;q=x")), Lang::En);
        assert_eq!(Lang::negotiate(None, None), Lang::En);
        assert_eq!(Lang::from_code("SW_ke"), Some(Lang::Sw));
    }

    #[test]
    fn every_language_is_complete() {
        for l in Lang::ALL {
            let t = l.txt();
            assert_eq!(Lang::from_code(l.code()), Some(l));
            assert_eq!(t.continue_to.matches("{app}").count(), 1, "{l:?}");
            for s in [
                t.title,
                t.submit,
                t.continue_to,
                t.login,
                t.password,
                t.incorrect,
                t.language,
                t.change,
                t.error_title,
                t.invalid_request,
                t.repeated,
                t.unknown_app,
                t.bad_redirect,
                t.unavailable,
                t.expired,
                t.too_many,
                t.secured_by,
                t.signout_title,
                t.signout_question,
                t.signout_button,
                t.signed_out_title,
                t.signed_out_text,
            ] {
                assert!(!s.trim().is_empty(), "{l:?}");
                assert!(!s.contains(['<', '>', '&', '"']), "{l:?}: {s}");
            }
            assert!(t.secured_by.contains("Akwaba ID"));
        }
    }
}
