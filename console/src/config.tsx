import { tx } from './i18n'
import { useEffect, useRef, useState } from 'react'
import { api, binary, post, useApi, type Row } from './api'
import { Cini, Confirm, Create, Facts, Head, Resource, Sheet, State, Tabs, ago, day, n, stateLabel, useAct, useApp, when, type Field } from './ui'

const ROLE: Row = { admin: tx('Yönetici'), technician: tx('Teknisyen'), helpdesk: tx('Yardım masası'), security: tx('Güvenlik'), viewer: tx('Salt okunur'), auditor: tx('Denetçi'), user: tx('Son kullanıcı') }
export const roleName = (r: string) => ROLE[r] ?? r
const feedState = (s: string) => <State kind={s === 'ok' ? 'ok' : s === 'error' ? 'crit' : 'info'}>{s === 'ok' ? tx('Güncel') : s === 'error' ? tx('Alınamadı') : tx('Bekliyor')}</State>

export function Toggle({ path, on }: { path: string; on: boolean }) {
  const { act, busy } = useAct()
  return <button className="link" disabled={busy} onClick={e => { e.stopPropagation(); act(path, { is_active: !on }, on ? tx('Kapatıldı') : tx('Açıldı'), 'PATCH') }}>{on ? tx('Devre dışı bırak') : tx('Etkinleştir')}</button>
}

// ---- Kimlik ----
export function RoleButton() {
  return <Create label={tx('Rol oluştur')} sub={tx('Kendinizde olmayan bir yetkiyi veremezsiniz.')} fields={[{ k: 'name', l: tx('Rol adı'), req: true }, { k: 'description', l: tx('Açıklama') }, { k: 'permissions', l: tx('Yetkiler'), t: 'refs', ref: '/permissions', label: r => r.description }]}
    submit={v => post('/roles', { ...v, permissions: v.permissions ?? [] })} saved={tx('Rol oluşturuldu')} />
}
export function Directory({ w }: { w: boolean }) {
  const { act, busy } = useAct()
  return <Resource path="/sync-sources" action={w && <Create label={tx('Dizin bağla')} title={tx('Active Directory ya da LDAP bağla')} sub={tx('Kullanıcılar 15 dakikada bir eşitlenir. Dizinden silinen kişinin erişimi kapanır.')} fields={[
    { k: 'name', l: tx('Ad'), req: true }, { k: 'url', l: tx('Adres'), req: true, help: tx('Örnek: ldaps://dc01.kurum.local:636') }, { k: 'base_dn', l: tx('Arama kökü'), req: true, help: tx('Örnek: OU=Personel,DC=kurum,DC=local') },
    { k: 'bind_dn', l: tx('Servis hesabı'), req: true }, { k: 'bind_password', l: tx('Servis hesabı parolası'), t: 'pass', req: true }, { k: 'filter', l: tx('Filtre') }, { k: 'role_id', l: tx('Yeni kullanıcılara verilecek rol'), t: 'ref', ref: '/roles', label: r => roleName(r.name) }]}
    submit={({ name, role_id, ...config }) => post('/sync-sources', { name, role_id, config })} saved={tx('Dizin bağlandı')} />}
    cols={[{ h: tx('Dizin'), k: 'name' }, { h: tx('Durum'), r: r => <>{feedState(r.status)}{r.last_error && <small>{r.last_error}</small>}</> }, { h: tx('Son eşitleme'), r: r => ago(r.last_sync_at) || tx('Henüz yapılmadı') }, { h: tx('İşlem'), r: r => w && <button className="link" disabled={busy} onClick={() => act(`/sync-sources/${r.id}/run`, {}, tx('Dizin eşitlendi'))}>{tx('Şimdi eşitle')}</button> }]}
    empty={<><h3>{tx('Bağlı dizin yok')}</h3>{tx('Active Directory bağlayınca kullanıcılar kendi kurum parolalarıyla girer.')}</>} />
}
// Telefonların Apple ve Google bağlantısı. Sertifika ve kayıt yalnızca kurumun kendi hesabıyla alınabilir.
export function MobileLinks({ w }: { w: boolean }) {
  const { data } = useApi<Row>('/mdm/connectors', ['mdm.']), { toast } = useApp()
  const get = (n: string) => (data?.data ?? data ?? []).find?.((x: Row) => x.name === n)?.public as Row | undefined, a = get('apple'), g = get('android')
  const days = a ? Math.floor((new Date(a.expires_at).getTime() - Date.now()) / 864e5) : 0
  const csr = async () => { try { const r = await post('/mdm/apple/csr', {}); const l = document.createElement('a'); l.href = 'data:application/pkcs10;base64,' + btoa(r.csr_pem); l.download = 'lms-push.csr'; l.click(); toast(tx('Sertifika isteği indirildi')) } catch (e: any) { toast(e.message, 'crit') } }
  const signup = async () => { try { const r = await post('/mdm/android/signup', {}); window.open(r.url, '_blank', 'noopener') } catch (e: any) { toast(e.message, 'crit') } }
  return <div className="links">
    <section><h2>iPhone / iPad</h2>{a ? <Facts items={[[tx('Durum'), <State kind={days < 0 ? 'crit' : days < 30 ? 'warn' : 'ok'}>{days < 0 ? tx('Sertifikanın süresi doldu') : days < 30 ? tx('Sertifika {0} gün içinde dolacak', days) : tx('Bağlı')}</State>], [tx('Geçerlilik'), day(a.expires_at)], [tx('Konu'), <span className="mono">{a.topic}</span>]]} /> : <p>{tx('Bağlantı için kurumunuzun Apple hesabıyla alacağı MDM Push sertifikası gerekir. Sertifika yılda bir, aynı hesapla yenilenir.')}</p>}
      {w && <div className="row wrap"><button className="btn" onClick={csr}>{tx('Sertifika isteği indir')}</button><Create label={tx('Sertifikayı yükle')} fields={[{ k: 'certificate_pem', l: tx('Sertifika (PEM)'), t: 'area', req: true, help: tx('identity.apple.com/pushcert adresinden indirilen dosyanın içeriği') }, { k: 'key_pem', l: tx('Özel anahtar (PEM)'), t: 'area', help: tx('İsteği başka bir araçla oluşturduysanız doldurun.') }]} submit={v => api('PUT', '/mdm/apple', v)} saved={tx('Apple bağlantısı kuruldu')} /></div>}</section>
    <section><h2>Android</h2>{g ? <Facts items={[[tx('Durum'), <State kind={g.enterprise ? 'ok' : 'info'}>{g.enterprise ? tx('Bağlı') : tx('Kurumsal kayıt bekleniyor')}</State>], [tx('Kurum'), g.enterprise], [tx('Servis hesabı'), g.account]]} /> : <p>{tx('Bağlantı için Google Cloud projesinde Android Management API açık olmalı ve bir servis hesabı anahtarı gerekir.')}</p>}
      {w && <div className="row wrap"><Create label={tx('Servis hesabını ekle')} primary={!g} fields={[{ k: 'service_account_json', l: tx('Servis hesabı dosyası (JSON)'), t: 'area', req: true }]} submit={v => api('PUT', '/mdm/android', v)} saved={tx('Google bağlantısı kuruldu')} />{g && !g.enterprise && <button className="btn primary" onClick={signup}>{tx('Kurumsal kaydı başlat')}</button>}</div>}</section></div>
}
export const Replication = ({ site }: { site: Row }) => <Create label={tx('İndirme ayarı')} primary={false} title={tx('{0} içerik sunucusu', site.name)} sub={tx('Büyük içerikler yalnızca bu aralıkta ve bu hızla iner. Saatleri boş bırakırsanız her zaman iner.')}
  init={{ window_start: site.node.window_start, window_end: site.node.window_end, mbps: (site.node.bandwidth_kbps ?? 0) / 1000 }} fields={[{ k: 'window_start', l: tx('Başlangıç saati'), def: '' }, { k: 'window_end', l: tx('Bitiş saati'), def: '' }, { k: 'mbps', l: tx('Hız sınırı (Mbit/sn, 0 sınırsız)'), t: 'num', def: 0 }]}
  submit={v => api('PUT', `/sites/${site.id}/replication`, { window_start: v.window_start ?? '', window_end: v.window_end ?? '', bandwidth_kbps: Math.round((v.mbps ?? 0) * 1000) })} saved={tx('İndirme ayarı kaydedildi')} />

export function VerifyAudit() {
  const [r, set] = useState<Row | null>(null), { toast } = useApp(), [busy, setBusy] = useState(false)
  return <>{r && <State kind={r.intact ? 'ok' : 'crit'}>{r.intact ? tx('{0} kayıt sağlam', n(r.checked)) : tx('Zincir {0} numaralı kayıtta bozuk', r.first_broken_seq ?? 'son')}</State>}
    <button className="btn" disabled={busy} onClick={async () => { setBusy(true); try { set(await api('GET', '/audit-events/verify')) } catch (e: any) { toast(e.message, 'crit') } finally { setBusy(false) } }}>{tx('Bütünlüğü doğrula')}</button></>
}

// ---- Destek ayarları ----
const PRI: [string, string][] = [['critical', tx('Kritik')], ['high', tx('Yüksek')], ['medium', tx('Orta')], ['low', tx('Düşük')]]
const DAYS = [tx('Pazar'), tx('Pazartesi'), tx('Salı'), tx('Çarşamba'), tx('Perşembe'), tx('Cuma'), tx('Cumartesi')]
const TRIG: [string, string][] = [['itsm.ticket.created', tx('Talep açılınca')], ['endpoint.enrolled', tx('Cihaz kaydolunca')], ['endpoint.compliance.changed', tx('Politika uyumu değişince')], ['siem.alert.raised', tx('Güvenlik olayı açılınca')], ['vuln.found', tx('Zafiyet bulununca')], ['edr.threat.detected', tx('Tehdit görülünce')], ['patch.deployment.updated', tx('Yama dağıtımı değişince')], ['monitoring.alert.raised', tx('İzleme alarmı çıkınca')], ['dlp.alert.raised', tx('Veri koruma olayı olunca')]]
const itemFields: Field[] = [{ k: 'name', l: tx('Ad'), req: true }, { k: 'description', l: tx('Açıklama'), t: 'area' }, { k: 'team_id', l: tx('İlgilenecek ekip'), t: 'ref', ref: '/teams' }, { k: 'approver_ids', l: tx('Onaylayanlar (seçim sırasıyla)'), t: 'refs', ref: '/users?status=active&limit=500', label: r => r.display_name }]
export function Itsm({ back }: { back: () => void }) {
  const [tab, setTab] = useState('kat')
  return <><Head title={tx('Destek ayarları')} text={tx('Katalog, çözüm süreleri, ekipler ve otomatik talepler')}><button className="btn" onClick={back}>{tx('Taleplere dön')}</button>
    {tab === 'kat' && <Create label={tx('Katalog öğesi ekle')} fields={itemFields} submit={v => post('/catalog/items', v)} saved={tx('Katalog öğesi eklendi')} />}
    {tab === 'ekip' && <Create label={tx('Ekip oluştur')} fields={[{ k: 'name', l: tx('Ekip adı'), req: true }, { k: 'member_ids', l: tx('Üyeler'), t: 'refs', ref: '/technicians' }]} submit={v => post('/teams', v)} saved={tx('Ekip oluşturuldu')} />}
    {tab === 'oto' && <Create label={tx('Otomasyon ekle')} sub={tx('Metinlerde {{hostname}} gibi olay alanlarını kullanabilirsiniz.')} fields={[{ k: 'name', l: tx('Ad'), req: true }, { k: 'trigger', l: tx('Ne olunca'), t: 'sel', def: TRIG[0][0], opts: TRIG }, { k: 'field', l: tx('Koşul alanı'), help: tx('Örnek: severity') }, { k: 'op', l: tx('Koşul'), t: 'sel', def: 'eq', opts: [['eq', tx('eşittir')], ['ne', tx('eşit değildir')], ['in', tx('şunlardan biri')], ['contains', tx('içerir')]], show: v => v.field }, { k: 'value', l: tx('Değer'), show: v => v.field }, { k: 'title', l: tx('Açılacak talebin konusu'), req: true, show: v => v.trigger !== TRIG[0][0] }, { k: 'description', l: tx('Açıklama'), t: 'area', show: v => v.trigger !== TRIG[0][0] }, { k: 'priority', l: tx('Öncelik'), t: 'sel', def: 'medium', opts: PRI, show: v => v.trigger !== TRIG[0][0] }, { k: 'team', l: tx('Ekip'), t: 'ref', ref: '/teams', req: true }]}
      submit={async ({ name, trigger, field, op, value, team, ...a }) => { const t = (await api('GET', '/teams?limit=200')).data.find((x: Row) => x.id === team)?.name; return post('/automation-rules', { name, trigger, conditions: field ? [{ field, op, value: value ?? '' }] : [], action: { type: trigger === TRIG[0][0] ? 'assign' : 'create_ticket', team: t, ...a } }) }} saved={tx('Otomasyon eklendi')} />}</Head>
    <Tabs at={tab} set={setTab} tabs={[['kat', tx('Hizmet kataloğu')], ['sla', tx('Çözüm süreleri')], ['tak', tx('Çalışma saatleri')], ['ekip', tx('Ekipler')], ['oto', tx('Otomasyon')]]} />
    {tab === 'kat' && <Resource key="k" path="/catalog/items" cols={[{ h: tx('Öğe'), r: r => <><strong>{r.name}</strong><small>{r.description}</small></> }, { h: tx('Ekip'), k: 'team_name' }, { h: tx('Onay'), r: r => r.approver_names?.join(', ') || tx('Gerekmiyor') }, { h: tx('İşlem'), r: r => <Create label={tx('Düzenle')} primary={false} title={r.name} init={r} fields={itemFields} submit={v => api('PUT', `/catalog/items/${r.id}`, v)} saved={tx('Katalog öğesi güncellendi')} /> }]} />}
    {tab === 'sla' && <Resource key="s" path="/sla/policies" cols={[{ h: tx('Öncelik'), r: r => <State s={r.priority} /> }, { h: tx('İlk yanıt'), r: r => tx('{0} saat', n(r.response_hours)), num: true, m: 'label' }, { h: tx('Çözüm'), r: r => tx('{0} saat', n(r.resolution_hours)), num: true, m: 'label' }, { h: tx('Takvim'), r: r => r.calendar_name ?? '7/24' }, { h: tx('İşlem'), r: r => <Create label={tx('Değiştir')} primary={false} title={tx('{0} öncelik', stateLabel(r.priority))} sub={tx('Yeni süre bundan sonra açılan taleplere uygulanır.')} init={r} fields={[{ k: 'response_hours', l: tx('İlk yanıt (saat)'), t: 'num', req: true }, { k: 'resolution_hours', l: tx('Çözüm (saat)'), t: 'num', req: true }]} submit={v => api('PUT', `/sla/policies/${r.id}`, v)} saved={tx('Süre güncellendi')} /> }]} />}
    {tab === 'tak' && <Resource key="t" path="/sla/calendars" cols={[{ h: tx('Takvim'), r: r => <><strong>{r.name}</strong><small>{r.timezone}</small></> }, { h: tx('Saatler'), r: r => Object.entries(r.hours as Record<string, [string, string]>).map(([d, h]) => <small key={d}>{tx('{0} {1} ile {2} arası', DAYS[+d], h[0], h[1])}</small>) }, { h: tx('Tatil'), r: r => tx('{0} gün', n(r.holidays?.length ?? 0)), num: true, m: 'label' }, { h: tx('İşlem'), r: r => <Create label={tx('Değiştir')} primary={false} title={r.name} init={{ timezone: r.timezone, hours: JSON.stringify(r.hours, null, 1), holidays: (r.holidays ?? []).join(', ') }} fields={[{ k: 'timezone', l: tx('Saat dilimi'), req: true }, { k: 'hours', l: tx('Çalışma saatleri (JSON, 0 pazar)'), t: 'json', req: true }, { k: 'holidays', l: tx('Resmî tatiller'), t: 'area', help: tx('Virgülle ayırın. Örnek: 2027-01-01, 2027-04-23') }]} submit={v => api('PUT', `/sla/calendars/${r.id}`, { ...v, holidays: (v.holidays ?? '').split(',').map((x: string) => x.trim()).filter(Boolean) })} saved={tx('Takvim güncellendi')} /> }]} />}
    {tab === 'ekip' && <Resource key="e" path="/teams" cols={[{ h: tx('Ekip'), k: 'name' }, { h: tx('Üye'), r: r => n(r.member_ids?.length ?? 0), num: true, m: 'label' }, { h: tx('Oluşturma'), r: r => day(r.created_at) }]} />}
    {tab === 'oto' && <Resource key="o" path="/automation-rules" cols={[{ h: tx('Otomasyon'), r: r => <><strong>{r.name}</strong><small>{TRIG.find(t => t[0] === r.trigger)?.[1]}</small></> }, { h: tx('Durum'), r: r => <State s={r.is_active ? 'active' : 'disabled'} /> }, { h: tx('Ne yapar'), r: r => r.action.type === 'assign' ? tx('{0} ekibine atar', r.action.team) : tx('{0} ekibine talep açar', r.action.team) }, { h: tx('İşlem'), r: r => <Toggle path={`/automation-rules/${r.id}`} on={r.is_active} /> }]} />}</>
}

// ---- Yama katalog kaynakları ----
export function PatchFeeds({ w }: { w: boolean }) {
  const { act, busy } = useAct()
  return <Resource path="/patch-feeds" topics={['patch.']} action={w && <><Create label={tx('Kaynak ekle')} sub={tx('Kaynaklar günde bir eşitlenir.')} fields={[{ k: 'name', l: tx('Ad'), req: true }, { k: 'type', l: tx('Tür'), t: 'sel', def: 'msrc', opts: [['msrc', tx('Microsoft güvenlik güncellemeleri')], ['apt', tx('Debian/Ubuntu deposu')], ['json', tx('JSON katalog')]] }, { k: 'os_type', l: tx('Sistem'), t: 'sel', def: 'windows', opts: [['windows', 'Windows'], ['linux', 'Linux'], ['macos', 'macOS']] }, { k: 'url', l: tx('Adres'), req: true, help: tx('Microsoft için: https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{month}') }, { k: 'options', l: tx('Seçenekler (JSON)'), t: 'json' }]} submit={v => post('/patch-feeds', v)} saved={tx('Kaynak eklendi')} />
    <Create label={tx('Elle yama ekle')} primary={false} fields={[{ k: 'vendor_id', l: tx('Yama kimliği'), req: true, help: tx('Örnek: KB5048652') }, { k: 'title', l: tx('Başlık'), req: true }, { k: 'os_type', l: tx('Sistem'), t: 'sel', def: 'windows', opts: [['windows', 'Windows'], ['linux', 'Linux'], ['macos', 'macOS']] }, { k: 'severity', l: tx('Önem'), t: 'sel', def: 'high', opts: PRI }, { k: 'cvss_score', l: tx('CVSS puanı'), t: 'num' }, { k: 'detection', l: tx('Kurulu mu kontrolü (JSON)'), t: 'json', req: true, help: tx('Örnek: {"type":"kb","name":"KB5048652"} ya da {"type":"dpkg","name":"openssl","fixed_version":"3.0.2-0ubuntu1.18"}') }, { k: 'download_url', l: tx('Dosya adresi') }, { k: 'sha256', l: 'SHA-256', req: true, show: v => v.download_url }]} submit={v => post('/patches', v)} saved={tx('Yama eklendi')} /></>}
    cols={[{ h: tx('Kaynak'), r: r => <><strong>{r.name}</strong><small>{r.url}</small></> }, { h: tx('Durum'), r: r => <>{feedState(r.status)}{r.last_error && <small>{r.last_error}</small>}</> }, { h: tx('Yama'), r: r => n(r.patch_count), num: true, m: 'label' }, { h: tx('Son eşitleme'), r: r => ago(r.last_sync_at) }, { h: tx('İşlem'), r: r => w && <button className="link" disabled={busy} onClick={() => act(`/patch-feeds/${r.id}/sync`, {}, tx('Katalog güncellendi'))}>{tx('Şimdi eşitle')}</button> }]}
    empty={<><h3>{tx('Katalog kaynağı yok')}</h3>{tx('Yamaların listelenmesi için bir kaynak ekleyin.')}</>} />
}

// ---- SIEM kaynakları ----
export function SiemSources() {
  const { can } = useApp(), w = can('siem.manage'), [tok, setTok] = useState<Row | null>(null)
  return <><section><h2>{tx('Log kaynakları')}</h2><Resource path="/siem/sources" action={w && <Create label={tx('Kaynak ekle')} title={tx('HTTP log kaynağı ekle')} sub={tx('Syslog gönderen cihazlar için kayıt gerekmez, sunucunun 6514 portuna TLS ile yönlendirin.')} fields={[{ k: 'name', l: tx('Ad'), req: true }]} submit={v => post('/siem/sources', v)} saved={tx('Kaynak eklendi')} onDone={setTok} />} cols={[{ h: tx('Kaynak'), k: 'name' }, { h: tx('Durum'), r: r => <State s={r.is_active ? 'active' : 'disabled'} /> }, { h: tx('Eklenme'), r: r => day(r.created_at) }]} empty={tx('Henüz HTTP kaynağı yok.')} /></section>
    <section style={{ marginTop: 40 }}><h2>{tx('Tehdit listeleri')}</h2><Resource path="/siem/threat-feeds" action={w && <Create label={tx('Liste ekle')} primary={false} sub={tx('Satır başına bir IP ya da alan adı içeren liste.')} fields={[{ k: 'name', l: tx('Ad'), req: true }, { k: 'url', l: tx('Adres'), req: true }]} submit={v => post('/siem/threat-feeds', v)} saved={tx('Liste eklendi')} />} cols={[{ h: tx('Liste'), r: r => <><strong>{r.name}</strong><small>{r.url}</small></> }, { h: tx('Durum'), r: r => feedState(r.status ?? (r.last_error ? 'error' : r.last_sync_at ? 'ok' : 'pending')) }, { h: tx('Son eşitleme'), r: r => ago(r.last_sync_at) }]} empty={tx('Tehdit listesi eklenmemiş.')} /></section>
    <section style={{ marginTop: 40 }}><h2>{tx('Ayrıştırma kalıpları')}</h2><Resource path="/siem/parse-profiles" action={w && <Create label={tx('Kalıp ekle')} primary={false} fields={[{ k: 'name', l: tx('Ad'), req: true }, { k: 'pattern', l: tx('Düzenli ifade'), t: 'area', req: true, help: tx('Adlandırılmış gruplar alan olur. Örnek: src=(?P<source_ip>\\S+)') }, { k: 'fields', l: tx('Sabit alanlar (JSON)'), t: 'json' }, { k: 'priority', l: tx('Sıra'), t: 'num', def: 100 }]} submit={v => post('/siem/parse-profiles', v)} saved={tx('Kalıp eklendi')} />} cols={[{ h: tx('Kalıp'), k: 'name' }, { h: tx('İfade'), r: r => <span className="mono">{r.pattern}</span>, m: 'hide' }, { h: tx('Sıra'), k: 'priority', num: true, m: 'label' }]} /></section>
    {tok && <Sheet title={tx('Kaynak anahtarı')} sub={tx('Anahtar yalnızca şimdi gösterilir.')} close={() => setTok(null)}><div className="secret">{tok.token}</div><section><h3>{tx('Örnek gönderim')}</h3><pre>{`curl -H "Authorization: Bearer ${tok.token}" \\\n  --data-binary @app.log ${location.origin}/api/v1/siem/ingest`}</pre></section></Sheet>}</>
}

// ---- Uzak oturum ----
export function RemotePolicy({ w }: { w: boolean }) {
  const { data: d } = useApi('/pam/remote-policy')
  return <><Facts items={d ? [[tx('En uzun oturum'), tx('{0} dakika', n(d.max_minutes))], [tx('Ekran kaydı'), d.record ? tx('Her oturum kaydedilir') : tx('Kapalı')], [tx('Son değişiklik'), when(d.updated_at)]] : []} />
    {w && d && <div style={{ marginTop: 20 }}><Create key={d.updated_at} label={tx('Kuralı değiştir')} init={d} fields={[{ k: 'max_minutes', l: tx('En uzun oturum (dakika)'), t: 'num', req: true }, { k: 'record', l: tx('Oturumları kaydet'), t: 'bool' }]} submit={v => api('PUT', '/pam/remote-policy', { record: false, ...v })} saved={tx('Kural güncellendi')} /></div>}</>
}
// Kayıt biçimi: [ms uint32][uzunluk uint32][JPEG kare]...
export function Player({ s, close }: { s: Row; close: () => void }) {
  const cv = useRef<HTMLCanvasElement>(null), [fr, setFr] = useState<{ at: number; b: Blob }[] | null>(null), [i, setI] = useState(0), [on, setOn] = useState(true), [err, setErr] = useState('')
  useEffect(() => {
    binary(`/remote/sessions/${s.id}/recording`).then(buf => {
      const v = new DataView(buf), out: { at: number; b: Blob }[] = []
      for (let o = 0; o + 8 <= buf.byteLength;) { const len = v.getUint32(o + 4); out.push({ at: v.getUint32(o), b: new Blob([buf.slice(o + 8, o + 8 + len)], { type: 'image/jpeg' }) }); o += 8 + len }
      setFr(out)
    }, e => setErr(e.message))
  }, [s.id])
  useEffect(() => { let ok = true; if (fr?.[i]) createImageBitmap(fr[i].b).then(b => { const c = cv.current; if (ok && c) { c.width = b.width; c.height = b.height; c.getContext('2d')!.drawImage(b, 0, 0) } }).catch(() => {}); return () => { ok = false } }, [fr, i])
  useEffect(() => { if (!on || !fr || i >= fr.length - 1) return; const t = setTimeout(() => setI(i + 1), Math.min(2000, fr[i + 1].at - fr[i].at)); return () => clearTimeout(t) }, [on, fr, i])
  const clock = (ms: number) => `${Math.floor(ms / 60000)}:${String(Math.floor(ms / 1000) % 60).padStart(2, '0')}`
  return <Sheet title={tx('{0} oturum kaydı', s.hostname)} sub={`${s.admin_email}, ${when(s.created_at)}`} close={close}>
    <div className="remote">{fr?.length ? <canvas ref={cv} /> : <span>{err || (fr ? tx('Kayıtta görüntü yok.') : tx('Kayıt çözülüyor'))}</span>}</div>
    {fr && fr.length > 0 && <div className="row"><button className="btn" onClick={() => { if (i >= fr.length - 1) setI(0); setOn(!on || i >= fr.length - 1) }}>{on && i < fr.length - 1 ? tx('Duraklat') : tx('Oynat')}</button><input type="range" aria-label={tx('Kayıt konumu')} min={0} max={fr.length - 1} value={i} onChange={e => { setOn(false); setI(+e.target.value) }} style={{ flex: 1 }} /><span className="muted">{clock(fr[i].at)} / {clock(fr[fr.length - 1].at)}</span></div>}</Sheet>
}

// ---- İzlenen cihaz ----
export function NodeMetrics({ n: x, close, w }: { n: Row; close: () => void; w: boolean }) {
  const { data, error } = useApi(`/monitoring/nodes/${x.id}/metrics`)
  const v: [number, string][] = data?.data?.result?.[0]?.values ?? [], y = v.map(p => +p[1]), max = Math.max(1, ...y)
  return <Sheet title={x.name} sub={x.ip} close={close} actions={w && <Confirm label={tx('İzlemeyi bırak')} title={tx('{0} izlemeden çıkarılsın mı?', x.name)} text={tx('Açık alarmı kapanır, geçmiş ölçümler saklama süresi boyunca kalır.')} danger saved={tx('İzleme bırakıldı')} action={async () => { await api('DELETE', `/monitoring/nodes/${x.id}`); close() }} />}>
    <Facts items={[[tx('Durum'), <State s={x.state} />], [tx('Yanıt süresi'), x.latency_ms != null && n(x.latency_ms) + ' ms'], [tx('Kontrol'), String(x.check ?? '').toUpperCase() + (x.port ? ' ' + x.port : '')], [tx('Bağlı olduğu'), x.parent_name], [tx('Son kontrol'), ago(x.last_check_at)]]} />
    <section><h3>{tx('Son 24 saat yanıt süresi')}</h3>{v.length > 1 ? <div className="chart"><svg viewBox="0 0 600 150" height={150} width="100%" preserveAspectRatio="none" role="img" aria-label={tx('En yüksek {0} milisaniye', n(max))}><polyline fill="none" stroke="var(--cobalt)" strokeWidth={2} vectorEffect="non-scaling-stroke" points={v.map((p, i) => `${(600 * i) / (v.length - 1)},${146 - (140 * +p[1]) / max}`).join(' ')} /></svg><small className="muted">{tx('En yüksek')} {n(max)} ms</small></div> : <div className="empty">{error ?? tx('Ölçüm birikince eğri burada oluşur.')}</div>}</section></Sheet>
}

// ---- Anketler ----
export function Surveys({ back, w }: { back: () => void; w: boolean }) {
  const { toast } = useApp()
  const link = (t: string) => `${location.origin}/#anket-${t}`
  return <><Head title={tx('Çalışan anketleri')} text={tx('Yanıtlar isimsizdir. Bağlantıyı e-posta ya da intranet üzerinden paylaşın.')}><button className="btn" onClick={back}>{tx('Puanlara dön')}</button>{w && <Create label={tx('Anket oluştur')} fields={[{ k: 'question', l: tx('Soru'), req: true, help: tx('Örnek: Bilgisayarınızdan bu ay ne kadar memnunsunuz?') }]} submit={v => post('/dex/surveys', v)} saved={tx('Anket oluşturuldu')} />}</Head>
    <Resource path="/dex/surveys" cols={[{ h: tx('Soru'), k: 'question' }, { h: tx('Yanıt'), r: r => n(r.responses), num: true, m: 'label' }, { h: tx('Ortalama'), r: r => r.average != null && `${n(r.average)} / 5`, num: true, m: 'label' }, { h: tx('Tarih'), r: r => day(r.created_at) }, { h: tx('İşlem'), r: r => <button className="link" onClick={() => navigator.clipboard.writeText(link(r.public_token)).then(() => toast(tx('Bağlantı kopyalandı')), () => toast(link(r.public_token), 'info'))}>{tx('Bağlantıyı kopyala')}</button> }]} empty={<><h3>{tx('Anket yok')}</h3>{tx('Tek soruluk bir anketle başlayın.')}</>} /></>
}
export function PublicSurvey({ token }: { token: string }) {
  const { data, error } = useApi('/dex/survey-responses?token=' + encodeURIComponent(token)), [sent, setSent] = useState(false), [err, setErr] = useState(''), [score, setScore] = useState(0)
  return <div className="login"><div className="cini"><Cini /><h1>{tx('Görüşünüz bize yön verir')}</h1></div>
    {sent ? <div className="f"><h2 style={{ fontSize: 26 }}>{tx('Teşekkürler')}</h2><p className="muted">{tx('Yanıtınız isimsiz olarak kaydedildi. Bu sayfayı kapatabilirsiniz.')}</p></div>
      : <form className="f" onSubmit={async e => { e.preventDefault(); setErr(''); try { await post('/dex/survey-responses', { token, score, comment: new FormData(e.currentTarget).get('comment') ?? '' }); setSent(true) } catch (x: any) { setErr(x.message) } }}>
        <h2 style={{ fontSize: 26 }}>{data?.question ?? error ?? tx('Yükleniyor')}</h2>
        {data && <><div className="seg" role="group" aria-label={tx('Puan, 1 en düşük, 5 en yüksek')}>{[1, 2, 3, 4, 5].map(x => <button type="button" key={x} aria-pressed={x === score} onClick={() => setScore(x)}>{x}</button>)}</div><p className="muted">{tx('1 en düşük, 5 en yüksek')}</p>
          <label className="fl"><span>{tx('Eklemek istedikleriniz')}<small> {tx('(isteğe bağlı)')}</small></span><textarea name="comment" maxLength={2000} /></label>{err && <p className="err" role="alert">{err}</p>}<button className="btn primary" disabled={!score}>{tx('Gönder')}</button></>}</form>}</div>
}
