// Konsolun gerçek sunucuya karşı uçtan uca denemesi: ilk giriş, iki adımlı doğrulama, kurulum adımları ve bütün sayfalar.
// Kullanım: node e2e/smoke.mjs <adres> <e-posta> <parola> [ekran görüntüsü klasörü]
import { createHmac } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs'
import { chromium } from 'playwright-core'

const [url, email, password, shots = '/tmp/lms-shots'] = process.argv.slice(2)
mkdirSync(shots, { recursive: true })
const totp = (secret, at = Date.now()) => {
  const bits = [...secret.replace(/[\s=]/g, '')].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('')
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2))), t = Buffer.alloc(8); t.writeBigUInt64BE(BigInt(Math.floor(at / 30000)))
  const h = createHmac('sha1', key).update(t).digest(), o = h[19] & 15
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0')
}
const problems = []
const browser = await chromium.launch({ executablePath: process.env.CHROME ?? '/usr/bin/google-chrome', args: ['--no-sandbox'] })
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: 'tr-TR', ignoreHTTPSErrors: !!process.env.INSECURE })
const page = await ctx.newPage()
let at = 'giriş'
page.on('pageerror', e => problems.push(`${at}: sayfa hatası ${e.message}`))
page.on('response', r => { if (r.url().includes('/api/') && r.status() >= 400 && !r.url().includes('/auth/')) problems.push(`${at}: HTTP ${r.status()} ${r.request().method()} ${r.url().replace(url, '')}`) })
const step = async (name, f) => { at = name; await f(); console.log('tamam', name) }
const btn = (n, root = page) => root.getByRole('button', { name: n, exact: true }).first()

await page.goto(url)
const secretFile = shots + '/totp'
await step('hatalı parola', async () => {
  await page.getByLabel('E-posta').fill(email); await page.getByLabel('Parola').fill('yanlis-parola-123'); await btn('Giriş yap').click()
  await page.getByRole('alert').waitFor(); await page.screenshot({ path: shots + '/giris.png' })
})
await step('giriş ve iki adımlı doğrulama', async () => {
  await page.getByLabel('Parola').fill(password); await btn('Giriş yap').click(); await page.getByLabel('6 haneli kod').waitFor()
  const s = page.locator('.secret'); if (await s.count()) writeFileSync(secretFile, (await s.textContent()).trim())
  if (!existsSync(secretFile)) throw new Error('doğrulama anahtarı yok')
  const enter = async at => { await page.getByLabel('6 haneli kod').fill(totp(readFileSync(secretFile, 'utf8'), at)); await btn('Doğrula').click() }
  await enter(Date.now())
  try { await page.locator('.rail').waitFor({ timeout: 4000 }) } catch { await enter(Date.now() + 30000); await page.locator('.rail').waitFor() } // aynı kod ikinci kez kabul edilmez
})
const nav = async (key, sel = '.head h1') => { await page.goto(url + '/#' + key); await page.locator(sel).first().waitFor(); await page.waitForTimeout(350) }
const dialog = page.locator('.dialog').last()
export async function fill(open, fields, submit) {
  await btn(open).click(); await dialog.waitFor()
  for (const [l, v, kind] of fields) {
    const f = dialog.getByLabel(new RegExp('^\\s*' + l.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).first()
    if (kind === 'sel') { await page.waitForFunction(e => e.options.length > 1, await f.elementHandle()); await f.selectOption(v) } else if (kind === 'file') await f.setInputFiles(v)
    else if (kind === 'ck') await dialog.getByText(l, { exact: false }).first().click()
    else await f.fill(v)
  }
  await btn(submit ?? open, dialog).click()
  try { await dialog.waitFor({ state: 'detached', timeout: 15000 }) } catch { problems.push(`${at}: form kapanmadı: ${await dialog.locator('.err').allTextContents()}`); await page.keyboard.press('Escape') }
}
if (process.env.SETUP) {
  const { setup } = await import(process.env.SETUP); await setup({ page, nav, fill, btn, step, shots, url })
}
const TABS = { genel: [], cihazlar: [], politikalar: [], yamalar: ['Tüm katalog', 'Dağıtımlar', 'Katalog kaynakları'], yazilim: ['Paketler'], mobil: ['Profiller', 'Uygulamalar', 'Komutlar'], deneyim: [], talepler: ['Bana atanan', 'Tümü'], varliklar: ['Lisanslar'], izleme: ['İzlenen cihazlar'], olaylar: ['Log arama', 'Kurallar', 'Kaynaklar'], zafiyetler: [], tehditler: ['Müdahaleler', 'Veri koruma', 'Koruma kuralları'], erisim: ['Hesaplar', 'Uzak oturumlar', 'Uzak oturum kuralı'], raporlar: [], denetim: [], ayarlar: ['Roller', 'Dizin', 'Mobil bağlantı', 'Şubeler', 'Gruplar', 'Kayıt kodları', 'Bildirimler'] }
const inspect = async name => {
  await page.waitForTimeout(450)
  const t = await page.locator('main').innerText()
  for (const bad of ['undefined', 'NaN', '[object Object]', 'Invalid Date', 'Liste yüklenemedi']) if (t.includes(bad)) problems.push(`${name}: ekranda "${bad}"`)
  const over = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth); if (over > 0) problems.push(`${name}: ${over}px yatay taşma`)
  await page.screenshot({ path: `${shots}/${name.replace(/[^\p{L}\d]+/gu, '-')}.png` })
}
const all = async size => { for (const [k, tabs] of Object.entries(TABS)) { at = `${size} ${k}`; await nav(k); await inspect(at); for (const t of tabs) { at = `${size} ${k} ${t}`; await page.getByRole('tab', { name: t, exact: true }).click(); await inspect(at) } } }
await step('bütün sayfalar, masaüstü', () => all('masaustu'))
await step('destek ayarları', async () => { await nav('talepler'); await btn('Destek ayarları').click(); for (const t of ['Hizmet kataloğu', 'Çözüm süreleri', 'Çalışma saatleri', 'Ekipler', 'Otomasyon']) { await page.getByRole('tab', { name: t, exact: true }).click(); await inspect('destek ' + t) } })
await step('denetim zinciri', async () => { await nav('denetim'); await btn('Bütünlüğü doğrula').click(); await page.getByText('kayıt sağlam').waitFor() })
await page.setViewportSize({ width: 390, height: 844 })
await step('bütün sayfalar, telefon', () => all('telefon'))
await browser.close()
console.log(problems.length ? 'SORUNLAR\n' + problems.join('\n') : 'SORUN YOK')
process.exit(problems.length ? 1 : 0)
