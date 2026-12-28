import { tx } from './i18n'
import { useState } from 'react'
import { api, post, useApi, type Row } from './api'
import { Confirm, Create, Facts, Head, Meter, Resource, Sheet, State, Table, Tabs, ago, bytes, day, n, pct, useAct, useApp, when, type Field } from './ui'
import { Remote } from './security'
import { PatchFeeds, Surveys } from './config'

const OS: [string, string][] = [['windows', 'Windows'], ['macos', 'macOS'], ['linux', 'Linux']]
const SEV: [string, string][] = [['critical', tx('Kritik')], ['high', tx('Yüksek')], ['medium', tx('Orta')], ['low', tx('Düşük')]]
const osName = (r: Row) => (OS.find(o => o[0] === r.os_type)?.[1] ?? r.os_type ?? '') + (r.os_version ? ' ' + r.os_version : '')
export const enrollFields: Field[] = [
  { k: 'site_id', l: tx('Şube'), t: 'ref', ref: '/sites', req: true },
  { k: 'kind', l: tx('Ne kaydedilecek'), t: 'sel', def: 'device', opts: [['device', tx('Cihaz')], ['distribution_node', tx('Şube içerik sunucusu')]] },
  { k: 'max_uses', l: tx('Kaç cihaz kullanabilir'), t: 'num', def: 1, help: tx('Toplu dağıtımda aynı kod birden çok cihazda kullanılabilir.') },
  { k: 'valid_hours', l: tx('Geçerlilik (saat)'), t: 'num', def: 24 },
]
export function EnrollButton() {
  const [code, setCode] = useState<Row | null>(null)
  return <><Create label={tx('Cihaz ekle')} title={tx('Kayıt kodu üret')} sub={tx('Agent kurulurken bu kod bir kez girilir ve cihaz kendi sertifikasını alır.')} fields={enrollFields} submit={v => post('/enrollments', v)} saved={tx('Kayıt kodu üretildi')} onDone={setCode} />
    {code && <Sheet title={tx('Kayıt kodunuz hazır')} sub={tx('{0} tarihine kadar geçerli. Kod yalnızca şimdi gösterilir.', when(code.expires_at))} close={() => setCode(null)}><div className="secret">{code.code}</div><Install code={code} /></Sheet>}</>
}
// Install, kurulum paketini işletim sistemine göre anlatır; komutlar sessiz (GPO, Intune, Jamf) kurulumda da aynen çalışır.
function Install({ code }: { code: Row }) {
  const [os, set] = useState('windows'), url = code.agent_url ?? 'https://agent.kurum.local'
  const setup = JSON.stringify({ server: url, code: code.code, ca: code.ca_pem ?? '' })
  return <><Tabs at={os} set={set} tabs={OS} />
    {code.ca_pem && os !== 'macos' && <section><h3>{tx('1. Sunucu sertifikasını indirin')}</h3><a className="btn" download="ca.pem" href={'data:application/x-pem-file;base64,' + btoa(code.ca_pem)}>ca.pem</a></section>}
    {os === 'windows' && <section><h3>{tx('2. Yönetici komut isteminde çalıştırın')}</h3><pre>{`msiexec /i lms-agent.msi /qn ^\n  SERVER=${url} ^\n  CODE=${code.code} ^\n  CA=C:\\ca.pem`}</pre></section>}
    {os === 'linux' && <section><h3>{tx('2. Cihazda çalıştırın')}</h3><pre>{`sudo ./lms-agent install --server ${url} \\\n  --ca ca.pem --code ${code.code}`}</pre></section>}
    {os === 'macos' && <section><h3>{tx('Terminalde çalıştırın')}</h3><pre>{`D="/Library/Application Support/LMS"\nsudo mkdir -p "$D"\necho '${btoa(setup)}' | base64 -d | \\\n  sudo tee "$D/setup.json" >/dev/null\nsudo installer -pkg lms-agent.pkg -target /`}</pre><p>{tx('Uzaktan ekran için kullanıcı bir kez Sistem Ayarları > Gizlilik ve Güvenlik bölümünden izin verir.')}</p></section>}</>
}

export function Devices({ id, q }: { id?: string; q: Row }) {
  const { go, can } = useApp(), sites = useApi('/sites')
  return <><Head title={tx('Cihazlar')} text={tx('Kayıtlı tüm bilgisayarlar ve sunucular')}>{can('endpoint.enroll') && <EnrollButton />}</Head>
    <Resource key={q.site_id ?? ''} path="/devices" init={q} topics={['endpoint.']} search={tx('Ad, seri no ya da kullanıcı ara')} open={r => go('cihazlar-' + r.id)}
      filters={[{ k: 'site_id', l: tx('Şube'), opts: (sites.data?.data ?? []).map((s: Row) => [s.id, s.name]) }, { k: 'compliance_state', l: tx('Uyum'), opts: [['compliant', tx('Uyumlu')], ['non_compliant', tx('Uyumsuz')], ['pending', tx('Bekliyor')]] }, { k: 'os_type', l: tx('Sistem'), opts: OS }, { k: 'status', l: tx('Durum'), opts: [['active', tx('Aktif')], ['offline', tx('Çevrimdışı')], ['retired', tx('Emekli')]] }]}
      cols={[{ h: tx('Cihaz'), r: r => <><strong>{r.hostname}</strong><small>{r.primary_user}</small></> }, { h: tx('Durum'), r: r => <State s={r.status} /> }, { h: tx('Politika'), r: r => <State s={r.compliance_state} /> }, { h: tx('Sistem'), r: osName, m: 'hide' }, { h: tx('Şube'), k: 'site_name' }, { h: tx('Son görülme'), r: r => ago(r.last_seen_at) }]}
      empty={<><h3>{tx('Eşleşen cihaz yok')}</h3>{tx('Filtreleri kaldırın ya da kayıt kodu üretip yeni bir cihaz ekleyin.')}</>} />
    {id && <Device id={id} close={() => go('cihazlar')} />}</>
}

const TASK: Record<string, string> = { 'patch.scan': tx('Yama taraması'), 'patch.install': tx('Yama kurulumu'), 'software.install': tx('Yazılım kurulumu'), 'software.uninstall': tx('Yazılım kaldırma'), 'edr.isolate': tx('Ağdan yalıtma'), 'edr.unisolate': tx('Yalıtmayı kaldırma'), 'edr.kill_process': tx('Süreç sonlandırma'), 'pam.rotate_local_admin': tx('Yerel yönetici parolası'), 'agent.decommission': tx('Kaydı kapatma'), 'agent.update': tx('Agent güncelleme') }
function Device({ id, close }: { id: string; close: () => void }) {
  const { data: d, error } = useApi(`/devices/${id}`, ['endpoint.', 'agent.', 'edr.']), [tab, setTab] = useState('ozet'), [remote, setRemote] = useState<Row | null>(null)
  const { act, busy } = useAct(), { can } = useApp()
  if (!d) return <Sheet title={error ? tx('Cihaz açılamadı') : tx('Yükleniyor')} close={close}>{error}</Sheet>
  const inv = d.inventory, hw = inv?.hardware ?? {}
  return <Sheet title={d.hostname} sub={`${osName(d)}, ${d.site_name ?? tx('şube atanmamış')}`} close={close} actions={d.status !== 'retired' && <>
    {can('remote.session.start') && <button className="btn primary" disabled={busy} onClick={async () => { const r = await act('/remote/sessions', { device_id: id, reason: tx('Uzaktan destek') }, tx('Kullanıcı onayı istendi')); if (r) setRemote(r) }}>{tx('Uzaktan bağlan')}</button>}
    {can('endpoint.device.manage') && <button className="btn" disabled={busy} onClick={() => act(`/devices/${id}/refresh`, {}, tx('Cihazdan yenileme istendi'))}>{tx('Şimdi yenile')}</button>}
    {can('edr.contain') && <Confirm label={tx('Ağdan yalıt')} title={tx('{0} ağdan yalıtılsın mı?', d.hostname)} text={tx('Cihaz yalnızca yönetim sunucusuyla konuşabilir. Yalıtmayı sonradan kaldırabilirsiniz.')} danger saved={tx('Yalıtma komutu gönderildi')} fields={[{ k: 'reason', l: tx('Gerekçe'), req: true }]} action={v => post('/edr/containment', { device_id: id, action: 'isolate', ...v })} />}
    {can('endpoint.device.manage') && <Confirm label={tx('Emekliye ayır')} title={tx('{0} emekliye ayrılsın mı?', d.hostname)} text={tx('Sertifikası iptal edilir, politikaları kaldırılır ve lisansları boşa çıkar. Geçmiş kayıtları saklanır.')} saved={tx('Cihaz emekliye ayrıldı')} danger action={() => post(`/devices/${id}/retire`)} />}</>}>
    <div><Tabs at={tab} set={setTab} tabs={[['ozet', tx('Özet')], ['yama', tx('Yamalar')], ['yazilim', tx('Yazılım')], ['gorev', tx('Görevler')], ['zafiyet', tx('Zafiyetler')]]} />
      {tab === 'ozet' && <div style={{ display: 'grid', gap: 28 }}>
        <Facts items={[[tx('Durum'), <State s={d.status} />], [tx('Politika uyumu'), <State s={d.compliance_state} />], [tx('Son görülme'), ago(d.last_seen_at)], [tx('Kullanıcı'), d.primary_user], [tx('Seri no'), d.serial_number], [tx('Agent sürümü'), d.agent_version], [tx('İşlemci'), hw.cpu_model], [tx('Bellek'), hw.memory_bytes && bytes(hw.memory_bytes)], [tx('Disk'), hw.disk_total_bytes && tx('{0} boş, {1} toplam', bytes(hw.disk_free_bytes), bytes(hw.disk_total_bytes))], [tx('IP adresi'), inv?.network?.addresses?.join(', ')]]} />
        <section><h3>{tx('Politikalar')}</h3><Table rows={d.policies} cols={[{ h: tx('Politika'), r: r => <><strong>{r.name}</strong>{r.error && <small>{r.error}</small>}</> }, { h: tx('Durum'), r: r => <State s={r.state} /> }, { h: tx('Sürüm'), r: r => `${r.applied_version ?? 0} / ${r.version}`, num: true, m: 'label' }]} empty={tx('Bu cihaza atanmış politika yok.')} /></section></div>}
      {tab === 'yama' && <Resource path={`/patch-state?device_id=${id}`} filters={[{ k: 'state', l: tx('Durum'), opts: [['missing', tx('Eksik')], ['installed', tx('Kurulu')], ['failed', tx('Başarısız')]] }]} cols={[{ h: tx('Yama'), r: r => <><strong>{r.vendor_id}</strong><small>{r.title}</small></> }, { h: tx('Önem'), r: r => <State s={r.severity} /> }, { h: tx('Durum'), r: r => <State s={r.state} /> }]} empty={tx('Tarama sonucu henüz gelmedi.')} />}
      {tab === 'yazilim' && <Resource path={`/devices/${id}/software`} search={tx('Yazılım ara')} cols={[{ h: tx('Yazılım'), r: r => <><strong>{r.name}</strong><small>{r.publisher}</small></> }, { h: tx('Sürüm'), k: 'version' }]} />}
      {tab === 'gorev' && <Table rows={d.tasks} cols={[{ h: tx('Görev'), r: r => <><strong>{TASK[r.type] ?? r.type}</strong>{r.error && <small>{r.error}</small>}</> }, { h: tx('Durum'), r: r => <State s={r.state} /> }, { h: tx('Zaman'), r: r => ago(r.updated_at) }]} empty={tx('Bu cihaza gönderilmiş görev yok.')} />}
      {tab === 'zafiyet' && <Resource path={`/device-vulnerabilities?device_id=${id}`} cols={[{ h: tx('Zafiyet'), r: r => <><strong>{r.cve_id}</strong><small>{r.title}</small></> }, { h: tx('Önem'), r: r => <State s={r.severity} /> }, { h: tx('Durum'), r: r => <State s={r.state} /> }]} empty={tx('Açık zafiyet bulunmadı.')} />}
    </div>{remote && <Remote session={remote} close={() => setRemote(null)} />}</Sheet>
}

// ---- Politikalar ----
const polFields: Field[] = [
  { k: 'name', l: tx('Politika adı'), req: true },
  { k: 'type', l: tx('Tür'), t: 'sel', def: 'security', opts: [['security', tx('Güvenlik')], ['config', tx('Yapılandırma')], ['patch', tx('Yama')]] },
  { k: 'firewall', l: tx('Güvenlik duvarı açık olsun'), t: 'bool', def: true, show: v => v.type === 'security' },
  { k: 'disk_encryption', l: tx('Disk şifrelemesi açık olsun'), t: 'bool', def: true, show: v => v.type === 'security' },
  { k: 'screen_lock_minutes', l: tx('Ekran kaç dakikada kilitlensin'), t: 'num', def: 10, show: v => v.type === 'security' },
  { k: 'password_min_length', l: tx('En kısa parola uzunluğu'), t: 'num', def: 12, show: v => v.type === 'security' },
  { k: 'files', l: tx('Dosya ayarları (JSON)'), t: 'json', show: v => v.type === 'config', help: tx('Örnek: [{"path":"/etc/motd","content":"Kurum bilgisayarı","mode":"0644"}]') },
  { k: 'scan_interval_hours', l: tx('Kaç saatte bir taransın'), t: 'num', def: 24, show: v => v.type === 'patch' },
]
const polBody = (v: Row) => { const { name, type, ...settings } = v; return { name, type, definition: { settings } } }
export function Policies() {
  const { can } = useApp(), [sel, setSel] = useState<Row | null>(null), w = can('endpoint.policy.manage')
  return <><Head title={tx('Politikalar')} text={tx('Cihazların nasıl yapılandırılacağını belirler. Her değişiklik yeni bir sürüm olarak yayımlanır.')}>{w && <Create label={tx('Politika oluştur')} fields={polFields} submit={v => post('/policies', polBody(v))} saved={tx('Politika oluşturuldu')} />}</Head>
    <Resource path="/policies" topics={['endpoint.']} search={tx('Politika ara')} open={setSel} cols={[{ h: tx('Politika'), k: 'name' }, { h: tx('Tür'), r: r => ({ security: tx('Güvenlik'), config: tx('Yapılandırma'), patch: tx('Yama'), dlp: tx('Veri koruma') } as Row)[r.type] }, { h: tx('Sürüm'), k: 'version', num: true, m: 'label' }, { h: tx('Uyumlu'), num: true, m: 'label', r: r => n(r.compliant_count) }, { h: tx('Uyumsuz'), num: true, m: 'label', r: r => n(r.non_compliant_count) }]} />
    {sel && <Policy p={sel} close={() => setSel(null)} w={w} />}</>
}
function Policy({ p, close, w }: { p: Row; close: () => void; w: boolean }) {
  const { data } = useApi(`/policies/${p.id}/compliance`, ['endpoint.'])
  return <Sheet title={p.name} sub={tx('Sürüm {0}', p.version)} close={close} actions={w && <>
    <Create label={tx('Hedef ata')} primary={false} sub={tx('Seçtiğiniz hedefteki cihazlar politikayı bir sonraki bağlantıda alır.')} fields={[{ k: 'target', l: tx('Hedef'), t: 'target' }]} submit={v => post(`/policies/${p.id}/assign`, v)} saved={tx('Politika atandı')} />
    <Create label={tx('Yeni sürüm yayımla')} primary={false} fields={polFields.filter(f => f.k !== 'type')} init={{ name: p.name, type: p.type, ...p.definition?.settings, files: p.definition?.settings?.files && JSON.stringify(p.definition.settings.files, null, 1) }} submit={v => api('PUT', `/policies/${p.id}`, polBody({ ...v, type: p.type }))} saved={tx('Yeni sürüm yayımlandı')} /></>}>
    {data && <Facts items={[[tx('Uyumlu'), n(data.compliant)], [tx('Uyumsuz'), n(data.non_compliant)], [tx('Bekleyen'), n(data.pending)]]} />}
    <section><h3>{tx('Uyumsuz cihazlar')}</h3><Table rows={data?.failing} cols={[{ h: tx('Cihaz'), k: 'hostname' }, { h: tx('Neden'), k: 'error' }]} empty={tx('Uyumsuz cihaz yok.')} /></section>
    <section><h3>{tx('Ayarlar')}</h3><pre>{JSON.stringify(p.definition?.settings, null, 2)}</pre></section></Sheet>
}

// ---- Yamalar ----
const schedule: Field[] = [
  { k: 'window_start', l: tx('Bakım penceresi başlangıcı'), def: '20:00', help: tx('Cihazın yerel saati. Kurulum yalnızca bu aralıkta çalışır.') }, { k: 'window_end', l: tx('Bakım penceresi bitişi'), def: '06:00' },
  { k: 'reboot_policy', l: tx('Yeniden başlatma'), t: 'sel', def: 'window', opts: [['window', tx('Bakım penceresinde')], ['prompt', tx('Kullanıcıya sor')], ['never', tx('Yapma, yalnızca bildir')]] }]
export function Waves({ d }: { d: Row }) {
  return <div className="waves">{(d.wave_stats ?? []).map((w: Row) => <div key={w.wave_no} className={w.wave_no === d.current_wave && d.status !== 'completed' ? 'now' : ''} title={tx('{0} başarılı, {1} başarısız, toplam {2}', w.succeeded, w.failed, w.total)}>
    <i style={{ width: (100 * w.succeeded) / Math.max(1, w.total) + '%' }} />{w.failed > 0 && <i className="bad" style={{ width: Math.max(2, (100 * w.failed) / Math.max(1, w.total)) + '%' }} />}<span>{w.wave_no === 1 && w.percent < 100 ? 'Pilot' : w.percent === 100 ? tx('Tümü') : pct(w.percent)}, {tx('{0} cihaz', n(w.total))}</span></div>)}</div>
}
export function Patches({ id }: { id?: string }) {
  const { can, go } = useApp(), [tab, setTab] = useState('missing'), w = can('patch.deploy')
  const dep = useApi('/patch-deployments?limit=20', ['patch.'])
  const live = (dep.data?.data ?? []).filter((d: Row) => d.status === 'running' || d.status === 'paused')
  return <><Head title={tx('Yamalar')} text={tx('Önce küçük bir pilot grup, sonra dalga dalga tüm filo. Bir dalgada hata oranı sınırı aşılırsa dağıtım kendiliğinden durur.')}>
    {can('patch.scan') && <Create label={tx('Tara')} primary={false} title={tx('Yama taraması başlat')} fields={[{ k: 'target', l: tx('Hedef'), t: 'target' }]} submit={v => post('/patch-scans', v)} saved={tx('Tarama başlatıldı')} />}
    {w && <Create label={tx('Dağıtım planla')} title={tx('Yama dağıtımı planla')} fields={[{ k: 'name', l: tx('Dağıtım adı'), req: true }, { k: 'patch_ids', l: tx('Yamalar'), t: 'refs', ref: '/patches?missing=true&limit=100', label: r => `${r.vendor_id}: ${r.title}`, req: true }, { k: 'target', l: tx('Hedef'), t: 'target' }, { k: 'waves', l: tx('Dalgalar'), t: 'sel', def: '5,25,100', opts: [['5,25,100', tx('%5 pilot, %25, tümü')], ['10,100', tx('%10 pilot, tümü')], ['100', tx('Tek seferde tümü')]] }, { k: 'soak', l: tx('Dalgalar arası bekleme (saat)'), t: 'num', def: 24 }, { k: 'max_failure_percent', l: tx('Durdurma sınırı (% hata)'), t: 'num', def: 10 }, ...schedule]}
      submit={({ waves, soak, window_start, window_end, ...v }) => post('/patch-deployments', { ...v, waves: String(waves).split(',').map(p => ({ percent: +p, soak_minutes: soak * 60 })), maintenance_window: { start: window_start, end: window_end } })} saved={tx('Dağıtım başlatıldı')} />}</Head>
    {live.length > 0 && <div className="plan">{live.map((d: Row) => <article key={d.id}><div><button onClick={() => go('yamalar-' + d.id)}>{d.name}</button><div className="muted"><State s={d.status} /></div></div><Waves d={d} /><div className="muted">{n(d.succeeded)} / {n(d.total)} {tx('cihaz')}</div></article>)}</div>}
    <Tabs at={tab} set={setTab} tabs={[['missing', tx('Eksik yamalar')], ['all', tx('Tüm katalog')], ['dep', tx('Dağıtımlar')], ['feed', tx('Katalog kaynakları')]]} />
    {tab === 'feed' ? <PatchFeeds w={w} /> : tab === 'dep' ? <Table rows={dep.data?.data} open={r => go('yamalar-' + r.id)} cols={[{ h: tx('Dağıtım'), k: 'name' }, { h: tx('Durum'), r: r => <State s={r.status} /> }, { h: tx('Başarılı'), num: true, m: 'label', r: r => `${n(r.succeeded)} / ${n(r.total)}` }, { h: tx('Başarısız'), num: true, m: 'label', r: r => n(r.failed) }, { h: tx('Başlangıç'), r: r => ago(r.created_at) }]} empty={<><h3>{tx('Dağıtım yok')}</h3>{tx('Eksik yamaları seçip ilk dağıtımı planlayın.')}</>} />
      : <Resource key={tab} path={tab === 'missing' ? '/patches?missing=true' : '/patches'} topics={['patch.']} search={tx('KB numarası ya da ad ara')} filters={[{ k: 'severity', l: tx('Önem'), opts: SEV }, { k: 'os', l: tx('Sistem'), opts: OS }]}
        cols={[{ h: tx('Yama'), r: r => <><strong>{r.vendor_id}</strong><small>{r.title}</small></> }, { h: tx('Önem'), r: r => <State s={r.severity} /> }, { h: 'CVSS', r: r => n(r.cvss_score), num: true, m: 'label' }, { h: tx('Saldırıda kullanılıyor'), r: r => r.exploited && <State kind="crit">{tx('Aktif saldırı')}</State> }, { h: tx('Eksik cihaz'), r: r => n(r.missing_count), num: true, m: 'label' }, { h: tx('Yayın'), r: r => day(r.release_date), m: 'hide' }]} />}
    {id && <Deployment id={id} close={() => go('yamalar')} />}</>
}
function Deployment({ id, close }: { id: string; close: () => void }) {
  const { data: d } = useApi(`/patch-deployments/${id}`, ['patch.', 'agent.']), { act, busy } = useAct(), { can } = useApp()
  if (!d) return <Sheet title={tx('Yükleniyor')} close={close}>{null}</Sheet>
  const go = (a: string, m: string) => <button className={'btn' + (a === 'resume' ? ' primary' : a === 'cancel' ? ' danger' : '')} disabled={busy} onClick={() => act(`/patch-deployments/${id}/${a}`, {}, m)}>{({ pause: tx('Duraklat'), resume: tx('Sürdür'), cancel: tx('İptal et'), retry: tx('Başarısızları yeniden dene') } as Row)[a]}</button>
  return <Sheet title={d.name} sub={<State s={d.status}>{d.pause_reason || undefined}</State>} close={close} actions={can('patch.deploy') && <>{d.status === 'paused' && go('resume', 'Dağıtım sürüyor')}{d.status === 'running' && go('pause', 'Dağıtım duraklatıldı')}{d.failed > 0 && go('retry', 'Başarısız cihazlar yeniden sıraya alındı')}{['running', 'paused'].includes(d.status) && go('cancel', 'Dağıtım iptal edildi')}</>}>
    <Waves d={d} /><Facts items={[[tx('Başarılı'), n(d.succeeded)], [tx('Başarısız'), n(d.failed)], [tx('Bekleyen'), n(d.total - d.succeeded - d.failed)], [tx('Bakım penceresi'), d.maintenance_window?.start && tx('{0} ile {1} arası', d.maintenance_window.start, d.maintenance_window.end)], [tx('Durdurma sınırı'), tx('{0} hata', pct(d.max_failure_percent))]]} />
    <section><h3>{tx('Yamalar')}</h3><Table rows={d.patches} cols={[{ h: tx('Yama'), r: r => <><strong>{r.vendor_id}</strong><small>{r.title}</small></> }, { h: tx('Önem'), r: r => <State s={r.severity} /> }]} /></section>
    <section><h3>{tx('Cihazlar')}</h3><Resource path={`/patch-deployments/${id}/targets`} topics={['agent.', 'patch.']} filters={[{ k: 'state', l: tx('Durum'), opts: [['failed', tx('Başarısız')], ['done', tx('Tamamlandı')], ['pending', tx('Bekliyor')], ['running', tx('Sürüyor')]] }]} cols={[{ h: tx('Cihaz'), r: r => <><strong>{r.hostname}</strong>{r.last_error && <small>{r.last_error}</small>}</> }, { h: tx('Dalga'), k: 'wave_no', num: true, m: 'label' }, { h: tx('Durum'), r: r => <State s={r.state} /> }, { h: tx('Deneme'), k: 'attempts', num: true, m: 'label' }]} /></section></Sheet>
}

// ---- Yazılım ----
export function Software() {
  const { can } = useApp(), [tab, setTab] = useState('dep'), w = can('software.manage')
  return <><Head title={tx('Yazılım dağıtımı')} text={tx('Paket bir kez yüklenir, şubelere tek kopya iner ve cihazlara yerel ağdan dağılır.')}>{w && <>
    <Create label={tx('Paket yükle')} primary={false} fields={[{ k: 'file', l: tx('Kurulum dosyası'), t: 'file', req: true }, { k: 'name', l: tx('Yazılım adı'), req: true }, { k: 'vendor', l: tx('Üretici') }, { k: 'version', l: tx('Sürüm'), req: true }, { k: 'type', l: tx('Paket türü'), t: 'sel', def: 'msi', opts: [['msi', 'Windows MSI'], ['exe', 'Windows EXE'], ['pkg', 'macOS PKG'], ['deb', 'Linux DEB'], ['rpm', 'Linux RPM'], ['script', tx('Betik')], ['agent', tx('LMS Agent sürümü')]] }, { k: 'install_args', l: tx('Sessiz kurulum parametreleri'), show: v => v.type !== 'agent' }, { k: 'uninstall_args', l: tx('Sessiz kaldırma parametreleri'), show: v => ['exe', 'script'].includes(v.type) }, { k: 'detection_rule', l: tx('Kurulu mu kontrolü (JSON)'), t: 'json', show: v => v.type !== 'agent', help: tx('Örnek: {"type":"app","name":"7-Zip%","fixed_version":"24.08"}') }, { k: 'platform', l: 'Platform', t: 'sel', def: 'windows/amd64', show: v => v.type === 'agent', opts: [['windows/amd64', 'Windows'], ['darwin/arm64', 'macOS (Apple)'], ['darwin/amd64', 'macOS (Intel)'], ['linux/amd64', 'Linux'], ['linux/arm64', 'Linux (ARM)']] }, { k: 'signature', l: tx('İmza'), req: true, show: v => v.type === 'agent', help: tx('lms sign-agent komutunun çıktısı') }]}
      submit={v => { const f = new FormData(); Object.entries(v).filter(e => e[0] !== 'file').forEach(([k, x]) => f.append(k, typeof x === 'string' ? x : JSON.stringify(x))); f.append('file', v.file); return post('/packages', f) }} saved={tx('Paket yüklendi')} />
    <Create label={tx('Dağıtım başlat')} fields={[{ k: 'name', l: tx('Dağıtım adı'), req: true }, { k: 'package_version_id', l: tx('Paket'), t: 'ref', ref: '/packages?limit=200', label: r => `${r.name} ${r.version}`, req: true }, { k: 'action', l: tx('İşlem'), t: 'sel', def: 'install', opts: [['install', tx('Kur')], ['uninstall', tx('Kaldır')]] }, { k: 'target', l: tx('Hedef'), t: 'target' }, ...schedule]}
      submit={({ window_start, window_end, ...v }) => post('/software-deployments', { ...v, maintenance_window: { start: window_start, end: window_end } })} saved={tx('Dağıtım başlatıldı')} /></>}</Head>
    <Tabs at={tab} set={setTab} tabs={[['dep', tx('Dağıtımlar')], ['pkg', tx('Paketler')]]} />
    {tab === 'dep' ? <Resource key="d" path="/software-deployments" topics={['software.', 'agent.']} cols={[{ h: tx('Dağıtım'), r: r => <><strong>{r.name}</strong><small>{r.package_name} {r.version}</small></> }, { h: tx('Durum'), r: r => <State s={r.status} /> }, { h: tx('İlerleme'), r: r => <>{n(r.succeeded)} / {n(r.total)}<Meter ok={r.succeeded} bad={r.failed} total={r.total} /></> }, { h: tx('Başlangıç'), r: r => ago(r.created_at) }]} empty={<><h3>{tx('Dağıtım yok')}</h3>{tx('Önce bir paket yükleyin, ardından hedef cihazları seçin.')}</>} />
      : <Resource key="p" path="/packages" search={tx('Paket ara')} cols={[{ h: tx('Paket'), r: r => <><strong>{r.name} {r.version}</strong><small>{r.vendor}</small></> }, { h: tx('Tür'), r: r => r.type?.toUpperCase() }, { h: tx('Boyut'), r: r => bytes(r.size), num: true }, { h: tx('Zararlı taraması'), r: r => <State s={r.scan_status} /> }, { h: 'SHA-256', r: r => <span className="mono">{r.content_hash?.slice(0, 16)}</span>, m: 'hide' }]} />}</>
}

const PROFILE: [string, string][] = [['wifi', 'Wi-Fi'], ['vpn', 'VPN'], ['email', tx('E-posta')], ['restrictions', tx('Kısıtlamalar')]]
const PLAT: [string, string][] = [['ios', 'iPhone / iPad'], ['android', 'Android']]
const is = (t: string) => (v: Row) => v.type === t
const profileFields: Field[] = [
  { k: 'name', l: tx('Profil adı'), req: true }, { k: 'type', l: tx('Tür'), t: 'sel', def: 'wifi', opts: PROFILE }, { k: 'platform', l: 'Platform', t: 'sel', def: 'all', opts: [['all', tx('Tümü')], ...PLAT] },
  { k: 'ssid', l: tx('Ağ adı (SSID)'), req: true, show: is('wifi') }, { k: 'security', l: tx('Güvenlik'), t: 'sel', def: 'wpa', opts: [['wpa', 'WPA2'], ['wpa3', 'WPA3'], ['open', tx('Şifresiz')]], show: is('wifi') }, { k: 'password', l: tx('Ağ parolası'), t: 'pass', show: v => v.type === 'wifi' && v.security !== 'open' }, { k: 'hidden', l: tx('Gizli ağ'), t: 'bool', show: is('wifi') },
  { k: 'server', l: tx('VPN sunucusu'), help: tx('iPhone için IKEv2 sunucu adresi'), show: is('vpn') }, { k: 'local_id', l: tx('Yerel kimlik'), show: is('vpn') }, { k: 'shared_secret', l: tx('Ortak anahtar'), t: 'pass', show: is('vpn') }, { k: 'android_package', l: tx('Android VPN uygulaması'), help: tx('Örnek: com.wireguard.android'), show: is('vpn') }, { k: 'always_on', l: tx('VPN kopunca interneti kes (Android)'), t: 'bool', show: is('vpn') },
  { k: 'host', l: tx('Exchange sunucusu'), req: true, show: is('email') }, { k: 'domain', l: tx('Etki alanı'), show: is('email') },
  { k: 'passcode_min_length', l: tx('En az parola uzunluğu'), t: 'num', show: is('restrictions') }, { k: 'max_failed_attempts', l: tx('Kaç yanlış denemede silinsin'), t: 'num', show: is('restrictions') }, { k: 'auto_lock_minutes', l: tx('Otomatik kilit (dakika)'), t: 'num', show: is('restrictions') },
  { k: 'block_camera', l: tx('Kamerayı kapat'), t: 'bool', show: is('restrictions') }, { k: 'block_screenshots', l: tx('Ekran görüntüsünü engelle'), t: 'bool', show: is('restrictions') }, { k: 'block_cloud_backup', l: tx('iCloud yedeğini engelle'), t: 'bool', show: is('restrictions') }, { k: 'block_usb_data', l: tx('USB veri aktarımını engelle (Android)'), t: 'bool', show: is('restrictions') }, { k: 'block_app_install', l: tx('Uygulama yüklemeyi engelle'), t: 'bool', show: is('restrictions') },
]
const CMD: Row = { lock: tx('Kilitle'), wipe: tx('Sil'), retire: tx('Yönetimden çıkar'), locate: tx('Konum iste'), install_profile: tx('Profil yükle'), remove_profile: tx('Profili kaldır'), install_app: tx('Uygulama yükle'), remove_app: tx('Uygulamayı kaldır'), clear_passcode: tx('Ekran parolasını sıfırla'), restart: tx('Yeniden başlat'), lost_on: tx('Kayıp modunu aç'), lost_off: tx('Kayıp modunu kapat'), refresh: tx('Bilgileri yenile'), security_info: tx('Güvenlik bilgisi'), renew: tx('Sertifikayı yenile') }

function MobileDevice({ r, w, close }: { r: Row; w: boolean; close: () => void }) {
  const { act } = useAct(), send = (type: string) => act('/mdm/commands', { device_id: r.id, type }, tx('{0} komutu gönderildi', CMD[type]))
  const pick = (type: string, path: string) => <Create label={CMD[type]} primary={false} fields={[{ k: 'ref_id', l: type.endsWith('app') ? tx('Uygulama') : tx('Profil'), t: 'ref', ref: path, req: true }]} submit={v => post('/mdm/commands', { device_id: r.id, type, ...v })} saved={tx('{0} komutu gönderildi', CMD[type])} />
  const real = r.connector !== 'client', d = r.details ?? {}
  return <Sheet title={r.name} sub={r.user_email} close={close}>
    <Facts items={[[tx('Durum'), <State s={r.status} />], [tx('Güvenlik'), r.compromised ? <State kind="crit">{tx('Kırılmış sistem')}</State> : <State s={r.compliant ? 'compliant' : 'non_compliant'} />], [tx('Model'), r.model], [tx('Sistem'), `${r.platform === 'ios' ? 'iOS' : 'Android'} ${r.os_version ?? ''}`], [tx('Seri numarası'), r.serial_number], [tx('Sahibi'), r.ownership === 'personal' ? tx('Kişisel') : tx('Kurum')], [tx('Bağlantı'), { apple: 'Apple MDM', android: 'Android Enterprise', client: tx('LMS istemcisi') }[r.connector as string]], [tx('Güvenlik yaması'), d.security_patch], [tx('Son görülme'), ago(r.last_seen_at)], [tx('Bildirim hatası'), r.push_error]]} />
    {w && r.status === 'enrolled' && <><section><h3>{tx('Uzaktan komut')}</h3><div className="row wrap"><button className="btn" onClick={() => send('lock')}>{CMD.lock}</button>
      {real && <><button className="btn" onClick={() => send('refresh')}>{CMD.refresh}</button><button className="btn" onClick={() => send('restart')}>{CMD.restart}</button><button className="btn" onClick={() => send('clear_passcode')}>{CMD.clear_passcode}</button><button className="btn" onClick={() => send('lost_on')}>{CMD.lost_on}</button><button className="btn" onClick={() => send('lost_off')}>{CMD.lost_off}</button></>}
      {r.connector !== 'android' && <button className="btn" onClick={() => send('locate')}>{CMD.locate}</button>}</div></section>
      <section><h3>{tx('Profil ve uygulama')}</h3><div className="row wrap">{pick('install_profile', '/mdm/profiles')}{pick('install_app', '/mdm/apps')}{real && <>{pick('remove_profile', '/mdm/profiles')}{pick('remove_app', '/mdm/apps')}</>}</div></section>
      <section><h3>{tx('Kaldırma')}</h3><div className="row wrap">{real && <Confirm label={CMD.retire} title={tx('{0} yönetimden çıkarılsın mı?', r.name)} text={r.connector === 'android' && r.ownership !== 'personal' ? tx('Kuruma ait Android cihaz yönetimden çıkınca tamamen silinir.') : tx('Yalnızca kurumun yüklediği profil ve uygulamalar silinir, kişisel veriler kalır.')} danger saved={tx('{0} komutu gönderildi', CMD.retire)} action={() => post('/mdm/commands', { device_id: r.id, type: 'retire' })} />}
        <Confirm label={CMD.wipe} title={tx('{0} silinsin mi?', r.name)} text={tx('Cihazdaki kurumsal veriler kalıcı olarak silinir. Bu işlem geri alınamaz.')} danger saved={tx('Silme komutu gönderildi')} action={() => post('/mdm/commands', { device_id: r.id, type: 'wipe' })} /></div></section></>}
    {w && r.status !== 'enrolled' && <Confirm label={tx('Kaydı sil')} title={tx('{0} kaydı silinsin mi?', r.name)} text={tx('Cihaz kaydı ve komut geçmişi silinir.')} danger saved={tx('Kayıt silindi')} action={() => api('DELETE', '/mdm/devices/' + r.id)} />}
  </Sheet>
}

export function Mobile() {
  const { can } = useApp(), [tab, setTab] = useState('dev'), w = can('mdm.manage'), [made, setMade] = useState<Row | null>(null), [open, setOpen] = useState<Row | null>(null)
  return <><Head title={tx('Mobil cihazlar')} text={tx('Telefon ve tabletlerin kaydı, profilleri ve uzaktan komutları')}>{w && <><Create label={tx('Profil oluştur')} primary={false} fields={profileFields} submit={({ name, type, platform, ...payload }) => post('/mdm/profiles', { name, type, platform, payload })} saved={tx('Profil oluşturuldu')} />
    <Create label={tx('Uygulama ekle')} primary={false} fields={[{ k: 'name', l: tx('Uygulama adı'), req: true }, { k: 'platform', l: 'Platform', t: 'sel', def: 'ios', opts: PLAT }, { k: 'store_id', l: tx('Mağaza kimliği'), req: true, help: tx('iPhone: App Store numarası (618783545). Android: paket adı (com.Slack).') }, { k: 'bundle_id', l: 'Bundle ID', help: tx('iPhone uygulamasını uzaktan kaldırmak için gerekir.'), show: v => v.platform === 'ios' }]} submit={v => post('/mdm/apps', v)} saved={tx('Uygulama eklendi')} />
    <Create label={tx('Cihaz kaydet')} fields={[{ k: 'name', l: tx('Cihaz adı'), req: true }, { k: 'platform', l: 'Platform', t: 'sel', def: 'ios', opts: PLAT }, { k: 'ownership', l: tx('Sahibi'), t: 'sel', def: 'company', opts: [['company', tx('Kurum')], ['personal', tx('Kişisel')]] }, { k: 'user_email', l: tx('Kullanıcı e-postası'), t: 'email' }, { k: 'site_id', l: tx('Şube'), t: 'ref', ref: '/sites', req: true }]} submit={v => post('/mdm/devices', v)} saved={tx('Kayıt bağlantısı oluşturuldu')} onDone={setMade} /></>}</Head>
    {made && <Sheet title={made.name} sub={tx('Kayıt bağlantısı 24 saat geçerlidir ve tek cihazda kullanılır.')} close={() => setMade(null)}>
      {made.qr_png ? <><section><h3>{made.connector === 'android' ? tx('Yeni telefonun kurulum ekranında ya da Ayarlar > Google > Cihaz politikası içinde okutun') : tx('Telefonun kamerasıyla okutun, inen profili Ayarlar bölümünden yükleyin')}</h3><img className="qr" src={made.qr_png} alt={tx('Kayıt QR kodu')} /></section><section><h3>{tx('Ya da bu adresi telefonda açın')}</h3><pre>{made.enrollment_url}</pre></section></>
        : <section><h3>{tx('Bu platformun bağlantısı kurulmamış')}</h3><p>{tx('Ayarlar > Mobil bağlantı bölümünden Apple ya da Google bağlantısını kurun. Kurulana kadar yalnızca LMS istemcisi olan cihazlar kaydolabilir.')}</p><pre>{made.enrollment_url + '\n' + made.enrollment_token}</pre></section>}</Sheet>}
    {open && <MobileDevice r={open} w={w} close={() => setOpen(null)} />}
    <Tabs at={tab} set={setTab} tabs={[['dev', tx('Cihazlar')], ['pro', tx('Profiller')], ['app', tx('Uygulamalar')], ['cmd', tx('Komutlar')]]} />
    {tab === 'dev' && <Resource key="d" path="/mdm/devices" topics={['mdm.']} search={tx('Cihaz ya da kullanıcı ara')} open={setOpen} cols={[{ h: tx('Cihaz'), r: r => <><strong>{r.name}</strong><small>{r.user_email}</small></> }, { h: tx('Durum'), r: r => <State s={r.status} /> }, { h: tx('Güvenlik'), r: r => r.compromised ? <State kind="crit">{tx('Kırılmış sistem')}</State> : r.compliant ? <State kind="ok">{tx('Sorun yok')}</State> : <State s="non_compliant" /> }, { h: tx('Model'), r: r => r.model, m: 'hide' }, { h: tx('Sistem'), r: r => `${r.platform === 'ios' ? 'iOS' : 'Android'} ${r.os_version ?? ''}` }, { h: tx('Son görülme'), r: r => ago(r.last_seen_at) }]} />}
    {tab === 'pro' && <Resource key="p" path="/mdm/profiles" cols={[{ h: tx('Profil'), k: 'name' }, { h: tx('Tür'), r: r => PROFILE.find(x => x[0] === r.type)?.[1] }, { h: 'Platform', r: r => PLAT.find(x => x[0] === r.platform)?.[1] ?? tx('Tümü') }, { h: tx('Oluşturulma'), r: r => ago(r.created_at) }]} />}
    {tab === 'app' && <Resource key="a" path="/mdm/apps" cols={[{ h: tx('Uygulama'), k: 'name' }, { h: 'Platform', r: r => PLAT.find(x => x[0] === r.platform)?.[1] }, { h: tx('Mağaza kimliği'), r: r => <span className="mono">{r.store_id}</span> }]} />}
    {tab === 'cmd' && <Resource key="c" path="/mdm/commands" topics={['mdm.']} cols={[{ h: tx('Cihaz'), k: 'device_name' }, { h: tx('Komut'), r: r => CMD[r.type] ?? r.type }, { h: tx('Durum'), r: r => <><State s={r.state} />{r.result?.error && <small>{r.result.error}</small>}{r.result?.latitude != null && <small>{r.result.latitude}, {r.result.longitude}</small>}</> }, { h: tx('Zaman'), r: r => ago(r.created_at) }]} />}</>
}

export function Dex() {
  const { can } = useApp(), [tab, setTab] = useState('puan')
  if (tab === 'anket') return <Surveys back={() => setTab('puan')} w={can('dex.manage')} />
  return <><Head title={tx('Çalışan deneyimi')} text={tx('Açılış süresi, çökme ve donmalardan hesaplanan günlük puan. Düşük puanlı cihazlar önce listelenir.')}><button className="btn" onClick={() => setTab('anket')}>{tx('Anketler')}</button></Head>
    <Resource path="/dex/scores" topics={['dex.']} search={tx('Cihaz ara')} cols={[{ h: tx('Cihaz'), k: 'hostname' }, { h: tx('Puan'), r: r => <State kind={r.score >= 80 ? 'ok' : r.score >= 60 ? 'warn' : 'crit'}>{n(r.score)}</State> }, { h: tx('Açılış'), r: r => tx('{0} sn', n(r.boot_ms / 1000)), num: true, m: 'label' }, { h: tx('Çökme'), r: r => n(r.crash_count), num: true, m: 'label' }, { h: tx('Donma'), r: r => n(r.hang_count), num: true, m: 'label' }, { h: tx('Gün'), r: r => day(r.day), m: 'hide' }]} empty={<><h3>{tx('Puan oluşmadı')}</h3>{tx('Agent\'lar ilk günlük ölçümlerini gönderdiğinde puanlar burada görünür.')}</>} /></>
}
