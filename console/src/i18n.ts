import { createI18n } from 'vue-i18n'
import en from './locales/en'
import fr from './locales/fr'
import es from './locales/es'
import pt from './locales/pt'
import de from './locales/de'
import ar from './locales/ar'
import zh from './locales/zh'
import hi from './locales/hi'
import bn from './locales/bn'
import ru from './locales/ru'
import ja from './locales/ja'
import sw from './locales/sw'

// The twelve languages of the sign-in page. Every catalog has the keys of `en` (checked
// by the type checker through `Catalog`).
type Catalog = typeof en

export const LANGS: [string, string][] = [
  ['en', 'English'], ['fr', 'Français'], ['es', 'Español'], ['pt', 'Português'], ['de', 'Deutsch'], ['ar', 'العربية'],
  ['zh', '中文（简体）'], ['hi', 'हिन्दी'], ['bn', 'বাংলা'], ['ru', 'Русский'], ['ja', '日本語'], ['sw', 'Kiswahili'],
]
const TAGS: Record<string, string> = { pt: 'pt-BR', zh: 'zh-Hans' }
export const htmlTag = (l: string) => TAGS[l] ?? l

function preferred(): string {
  const codes = LANGS.map(([c]) => c)
  for (const l of navigator.languages ?? [navigator.language]) {
    const p = l.toLowerCase().split(/[-_]/)[0]
    if (codes.includes(p)) return p
  }
  return 'en'
}

export const i18n = createI18n({ legacy: false, locale: preferred(), fallbackLocale: 'en', messages: { en, fr, es, pt, de, ar, zh, hi, bn, ru, ja, sw } satisfies Record<string, Catalog> })

export function setLang(l: string) {
  i18n.global.locale.value = l as 'en'
  document.documentElement.lang = htmlTag(l)
  document.documentElement.dir = l === 'ar' ? 'rtl' : 'ltr'
}
