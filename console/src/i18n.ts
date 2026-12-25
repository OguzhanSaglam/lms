import en from './en'

export type Lang = 'tr' | 'en'
const stored = () => { try { return localStorage.getItem('lms.lang') } catch { return null } }
export const lang: Lang = (stored() as Lang) ?? (navigator.language.startsWith('tr') ? 'tr' : 'en')
export const locale = lang === 'tr' ? 'tr-TR' : 'en-GB'
document.documentElement.lang = lang

// Dil sayfa açılırken seçilir; değiştirince sayfa yenilenir, böylece modül düzeyindeki etiketler de doğru dilde kurulur.
export function setLang(l: Lang) { try { localStorage.setItem('lms.lang', l) } catch { /* gizli pencere */ } location.reload() }

// tx, Türkçe metni anahtar olarak kullanır. {0} değer, {0|tekil|çoğul} İngilizce çoğul biçimidir.
export function tx(key: string, ...args: unknown[]): string {
  const s = lang === 'tr' ? key : (en as Record<string, string>)[key] ?? key
  return args.length ? s.replace(/\{(\d+)(?:\|([^|}]*)\|([^}]*))?\}/g, (_, i, one, many) => (one === undefined ? String(args[i] ?? '') : String(args[i]) === '1' ? one : many)) : s
}
