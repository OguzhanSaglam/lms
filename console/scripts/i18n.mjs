// Koddaki tx('…') anahtarlarıyla en.ts sözlüğünü karşılaştırır; çevirisi eksik ya da artık kullanılmayan metni gösterir.
import { readFileSync, readdirSync } from 'node:fs'
const dir = new URL('../src/', import.meta.url)
const used = new Set(), same = /^(Windows( MSI| EXE)?|macOS( PKG| \((Apple|Intel)\))?|Linux( DEB| RPM| \(ARM\))?|Android|Slack|Microsoft Teams|IP|LMS|Pilot|CVSS|MITRE( ATT&CK)?|Risk|SHA-256|HTTP|SNMP|Ping|Port|Problem|Platform|Alarm|Wi-Fi|VPN|Ctrl K|ms)$/
for (const f of readdirSync(dir)) if (/\.tsx?$/.test(f) && f !== 'en.ts') for (const m of readFileSync(new URL(f, dir), 'utf8').matchAll(/\btx\('((?:[^'\\]|\\.)*)'/g)) used.add(m[1])
const have = new Set([...readFileSync(new URL('en.ts', dir), 'utf8').matchAll(/^ {2}'((?:[^'\\]|\\.)*)': /gm)].map(m => m[1]))
const missing = [...used].filter(k => !have.has(k) && !same.test(k)), stale = [...have].filter(k => !used.has(k))
if (missing.length) console.log('Çevirisi yok:\n  ' + missing.join('\n  '))
if (stale.length) console.log('Kullanılmıyor:\n  ' + stale.join('\n  '))
console.log(`${used.size} metin, ${missing.length} eksik`)
process.exit(missing.length ? 1 : 0)
