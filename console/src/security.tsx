import { tx } from './i18n'
import { useEffect, useRef, useState } from 'react'
import { api, getToken, ping, post, useApi, type Row } from './api'
import { Player, RemotePolicy, SiemSources, Toggle } from './config'
import { Create, Dialog, Facts, Form, Head, Resource, Sheet, State, Table, Tabs, Tile, ago, n, pct, useAct, useApp, when } from './ui'

const SEV: [string, string][] = [['critical', tx('Kritik')], ['high', tx('Yüksek')], ['medium', tx('Orta')], ['low', tx('Düşük')]]
const risk = (v: number) => <State kind={v >= 70 ? 'crit' : v >= 40 ? 'warn' : 'ok'}>{n(v)}</State>

export function Incidents({ id }: { id?: string }) {
  const { go, can } = useApp(), [tab, setTab] = useState('olay')
  return <><Head title={tx('Güvenlik olayları')} text={tx('Loglar korelasyon kurallarından geçer, ilişkili kayıtlar tek olayda birleşir.')}>{can('siem.manage') && tab === 'kural' && <Create label={tx('Kural ekle')} fields={[{ k: 'name', l: tx('Kural adı'), req: true }, { k: 'severity', l: tx('Önem'), t: 'sel', def: 'high', opts: SEV }, { k: 'definition', l: tx('Tanım (JSON)'), t: 'json', req: true, help: tx('Örnek: {"match":{"event.action":"login","event.outcome":"failure"},"group_by":["source.ip"],"window_sec":300,"threshold":50,"then":{"match":{"event.outcome":"success"}}}') }]} submit={v => post('/siem/rules', v)} saved={tx('Kural eklendi')} />}</Head>
    <Tabs at={tab} set={setTab} tabs={[['olay', tx('Olaylar')], ['log', tx('Log arama')], ['kural', tx('Kurallar')], ['kaynak', tx('Kaynaklar')]]} />
    {tab === 'olay' && <Resource key="o" path="/siem/incidents" topics={['siem.']} search={tx('Olay ara')} open={r => go('olaylar-' + r.id)} filters={[{ k: 'status', l: tx('Durum'), opts: [['new', tx('Yeni')], ['investigating', tx('İnceleniyor')], ['resolved', tx('Çözüldü')], ['false_positive', tx('Yanlış alarm')]] }, { k: 'severity', l: tx('Önem'), opts: SEV }]}
      cols={[{ h: tx('Olay'), r: r => <><strong>{r.title}</strong><small>{r.rule_name}</small></> }, { h: 'Risk', r: r => risk(r.risk_score) }, { h: tx('Durum'), r: r => <State s={r.status} /> }, { h: tx('Kayıt'), r: r => n(r.event_count), num: true, m: 'label' }, { h: tx('Son görülme'), r: r => ago(r.last_seen_at) }]} empty={<><h3>{tx('Olay yok')}</h3>{tx('Kurallara takılan bir hareket görüldüğünde burada açılır.')}</>} />}
    {tab === 'log' && <Logs />}
    {tab === 'kaynak' && <SiemSources />}
    {tab === 'kural' && <Resource key="k" path="/siem/rules" cols={[{ h: tx('Kural'), k: 'name' }, { h: tx('Önem'), r: r => <State s={r.severity} /> }, { h: tx('Durum'), r: r => <State s={r.is_active ? 'active' : 'disabled'} /> }, { h: 'MITRE', r: r => (r.mitre_tactics ?? []).join(', '), m: 'hide' }, { h: tx('İşlem'), r: r => can('siem.manage') && <Toggle path={`/siem/rules/${r.id}`} on={r.is_active} /> }]} />}
    {id && <Incident id={id} close={() => go('olaylar')} />}</>
}
function Logs() {
  const [q, setQ] = useState(''), [r, setR] = useState<Row | null>(null), [err, setErr] = useState('')
  const run = async () => { setErr(''); try { setR(await post('/siem/search', { q, minutes: 1440, size: 100 })) } catch (e: any) { setErr(e.message) } }
  return <><form className="filters" onSubmit={e => { e.preventDefault(); run() }}><input type="search" aria-label={tx('Log ara')} placeholder={tx('Örnek: source.ip:10.4.2.18 AND event.outcome:failure')} value={q} onChange={e => setQ(e.target.value)} style={{ maxWidth: 'none' }} /><button className="btn primary">{tx('Ara')}</button></form>
    {err && <p className="err">{err}</p>}{r ? <Table rows={r.data} cols={[{ h: tx('Kayıt'), r: x => <><strong>{x.message}</strong><small>{x['source.ip']} {x['user.name']}</small></> }, { h: tx('Kaynak'), k: 'log.source' }, { h: tx('Zaman'), r: x => when(x['@timestamp']) }]} empty={tx('Son 24 saatte eşleşen kayıt yok.')} /> : <div className="empty">{tx('Son 24 saatin logları içinde arayın.')}</div>}</>
}
function Incident({ id, close }: { id: string; close: () => void }) {
  const { data: d, error } = useApi(`/siem/incidents/${id}`, ['siem.']), { act, busy } = useAct(), { can, go } = useApp()
  if (!d) return <Sheet title={error ? tx('Olay açılamadı') : tx('Yükleniyor')} close={close}>{error}</Sheet>
  const set = (status: string, m: string) => act(`/siem/incidents/${id}`, { status }, m, 'PATCH')
  return <Sheet title={d.title} sub={d.rule_name} close={close} actions={can('siem.manage') && <>
    {d.status === 'new' && <button className="btn primary" disabled={busy} onClick={() => set('investigating', tx('Olay size atandı'))}>{tx('İncelemeye al')}</button>}
    {['new', 'investigating'].includes(d.status) && <><button className="btn" disabled={busy} onClick={() => set('resolved', tx('Olay çözüldü'))}>{tx('Çözüldü')}</button><button className="btn" disabled={busy} onClick={() => set('false_positive', tx('Yanlış alarm olarak kapatıldı'))}>{tx('Yanlış alarm')}</button></>}
    {d.entities?.device_id && <button className="btn" onClick={() => go('cihazlar-' + d.entities.device_id)}>{tx('Cihazı aç')}</button>}</>}>
    <Facts items={[[tx('Risk puanı'), risk(d.risk_score)], [tx('Durum'), <State s={d.status} />], [tx('Önem'), <State s={d.severity} />], [tx('İlk görülme'), when(d.first_seen_at)], [tx('Son görülme'), when(d.last_seen_at)], [tx('Kayıt sayısı'), n(d.event_count)], ['MITRE ATT&CK', (d.mitre_tactics ?? []).join(', ')], [tx('Üstlenen'), d.assigned_name], ...Object.entries(d.entities ?? {}).filter(e => e[0] !== 'device_id').map(([k, v]) => [({ 'source.ip': tx('Kaynak IP'), 'user.name': tx('Kullanıcı'), 'host.name': tx('Bilgisayar') } as Row)[k] ?? k, String(v)] as [string, string])]} />
    <section><h3>{tx('Olay akışı')}</h3><ul className="feed">{(d.events ?? []).map((e: Row, i: number) => <li key={i}><Tile k={e.outcome === 'failure' ? 'crit' : e.outcome === 'success' ? 'warn' : 'info'} /><div><p>{e.summary}</p><small>{when(e.occurred_at)}</small></div></li>)}</ul></section></Sheet>
}

export function Vulns() {
  const { can } = useApp(), [sel, setSel] = useState<Row | null>(null)
  return <><Head title={tx('Zafiyetler')} text={tx('Önce saldırılarda kullanılanlar, sonra kullanılma olasılığı yüksek olanlar')}>{can('vulnerability.manage') && <Create label={tx('Zafiyet tanımı ekle')} primary={false} fields={[{ k: 'cve_id', l: tx('CVE numarası'), req: true }, { k: 'title', l: tx('Başlık'), req: true }, { k: 'cvss', l: tx('CVSS puanı'), t: 'num', req: true }, { k: 'epss', l: tx('EPSS olasılığı (0 ile 1 arası)'), t: 'num' }, { k: 'product', l: tx('Etkilenen yazılım'), req: true }, { k: 'fixed_version', l: tx('Düzeltilen sürüm'), req: true }]} submit={v => post('/vulnerabilities', v)} saved={tx('Zafiyet eklendi')} />}</Head>
    <Resource path="/vulnerabilities" topics={['vuln.']} search={tx('CVE ya da yazılım ara')} open={setSel} filters={[{ k: 'severity', l: tx('Önem'), opts: SEV }]} cols={[{ h: tx('Zafiyet'), r: r => <><strong>{r.cve_id}</strong><small>{r.title}</small></> }, { h: tx('Önem'), r: r => <State s={r.severity} /> }, { h: 'CVSS', r: r => n(r.cvss), num: true, m: 'label' }, { h: tx('Kullanılma olasılığı'), r: r => r.kev ? <State kind="crit">{tx('Saldırılarda görüldü')}</State> : r.epss != null && pct(r.epss * 100) }, { h: tx('Etkilenen cihaz'), r: r => n(r.affected_count), num: true, m: 'label' }]} />
    {sel && <Sheet title={sel.cve_id} sub={sel.title} close={() => setSel(null)}><Facts items={[[tx('Önem'), <State s={sel.severity} />], ['CVSS', n(sel.cvss)], [tx('Etkilenen yazılım'), sel.product], [tx('Düzeltilen sürüm'), sel.fixed_version]]} /><section><h3>{tx('Etkilenen cihazlar')}</h3><Resource path={`/device-vulnerabilities?vulnerability_id=${sel.id}`} cols={[{ h: tx('Cihaz'), k: 'hostname' }, { h: tx('Bulunan sürüm'), k: 'found_version' }, { h: tx('Durum'), r: r => <State s={r.state} /> }]} /></section></Sheet>}</>
}

export function Threats() {
  const { can, go } = useApp(), [tab, setTab] = useState('edr'), { act } = useAct()
  return <><Head title={tx('Tehdit ve veri koruma')} text={tx('Uç noktalardaki şüpheli süreçler ve hassas veri hareketleri')}>{tab === 'dlp' && can('dlp.manage') && <Create label={tx('Koruma kuralı ekle')} fields={[{ k: 'name', l: tx('Kural adı'), req: true }, { k: 'kind', l: tx('Tür'), t: 'sel', def: 'usb', opts: [['usb', tx('USB depolama')], ['content', tx('Hassas içerik')]] }, { k: 'action', l: tx('Ne yapılsın'), t: 'sel', def: 'block', opts: [['block', tx('Engelle')], ['report', tx('Yalnızca bildir')]] }, { k: 'patterns', l: tx('Aranacak desenler (JSON)'), t: 'json', show: v => v.kind === 'content', help: tx('Örnek: [{"name":"TC kimlik no","regex":"\\\\b[1-9][0-9]{10}\\\\b"}]') }, { k: 'paths', l: tx('Taranacak klasörler (JSON)'), t: 'json', show: v => v.kind === 'content' }, { k: 'target', l: tx('Hedef'), t: 'target' }]} submit={v => post('/dlp/policies', v)} saved={tx('Koruma kuralı yayımlandı')} />}</Head>
    <Tabs at={tab} set={setTab} tabs={[['edr', tx('Tehditler')], ['act', tx('Müdahaleler')], ['dlp', tx('Veri koruma')], ['pol', tx('Koruma kuralları')]]} />
    {tab === 'edr' && <Resource key="e" path="/edr/threats" topics={['edr.']} open={r => go('cihazlar-' + r.device_id)} filters={[{ k: 'status', l: tx('Durum'), opts: [['open', tx('Açık')], ['contained', tx('Yalıtıldı')], ['resolved', tx('Çözüldü')]] }]} cols={[{ h: tx('Tehdit'), r: r => <><strong>{r.title}</strong><small>{r.hostname}</small></> }, { h: tx('Önem'), r: r => <State s={r.severity} /> }, { h: tx('Durum'), r: r => <State s={r.status} /> }, { h: tx('Zaman'), r: r => ago(r.detected_at) }, { h: tx('İşlem'), r: r => can('edr.contain') && r.status !== 'resolved' && <button className="link" onClick={e => { e.stopPropagation(); act(`/edr/threats/${r.id}/resolve`, {}, tx('Tehdit kapatıldı')) }}>{tx('Çözüldü say')}</button> }]} empty={<><h3>{tx('Tehdit yok')}</h3>{tx('Uç noktalarda şüpheli bir süreç görülmedi.')}</>} />}
    {tab === 'act' && <Resource key="a" path="/edr/containment" topics={['edr.', 'agent.']} cols={[{ h: tx('Cihaz'), r: r => <><strong>{r.hostname}</strong><small>{r.reason}</small></> }, { h: tx('Komut'), r: r => ({ isolate: tx('Ağdan yalıt'), unisolate: tx('Yalıtmayı kaldır'), kill_process: tx('Süreci sonlandır') } as Row)[r.action] }, { h: tx('Durum'), r: r => <State s={r.state} /> }, { h: tx('Zaman'), r: r => ago(r.created_at) }, { h: tx('İşlem'), r: r => can('edr.contain') && r.action === 'isolate' && r.state === 'done' && <button className="link" onClick={() => act('/edr/containment', { device_id: r.device_id, action: 'unisolate', reason: tx('İnceleme tamamlandı') }, tx('Yalıtmayı kaldırma komutu gönderildi'))}>{tx('Yalıtmayı kaldır')}</button> }]} />}
    {tab === 'dlp' && <Resource key="d" path="/dlp/events" topics={['dlp.']} cols={[{ h: tx('Olay'), r: r => <><strong>{r.rule_name}</strong><small>{r.hostname}{r.file_path && ', ' + r.file_path}</small></> }, { h: tx('Sonuç'), r: r => <State s={r.action_taken} /> }, { h: tx('Zaman'), r: r => ago(r.occurred_at) }]} />}
    {tab === 'pol' && <Resource key="p" path="/dlp/policies" cols={[{ h: tx('Kural'), k: 'name' }, { h: tx('Tür'), r: r => r.kind === 'usb' ? tx('USB depolama') : tx('Hassas içerik') }, { h: tx('Davranış'), r: r => r.action === 'block' ? tx('Engeller') : tx('Bildirir') }]} />}</>
}

export function Access() {
  const { can, me } = useApp(), [tab, setTab] = useState('oturum'), { act, busy } = useAct(), [secret, setSecret] = useState<Row | null>(null), [play, setPlay] = useState<Row | null>(null), w = can('pam.manage')
  return <><Head title={tx('Ayrıcalıklı erişim')} text={tx('Parolalar kasada şifreli durur. Görmek için gerekçe ve onay gerekir, kullanımdan sonra parola değişir.')}>
    {w && <Create label={tx('Kasa oluştur')} primary={false} fields={[{ k: 'name', l: tx('Kasa adı'), req: true }]} submit={v => post('/pam/vaults', v)} saved={tx('Kasa oluşturuldu')} />}
    {w && <Create label={tx('Kasaya ekle')} primary={false} fields={[{ k: 'vault_id', l: tx('Kasa'), t: 'ref', ref: '/pam/vaults', req: true }, { k: 'name', l: tx('Ad'), req: true }, { k: 'type', l: tx('Tür'), t: 'sel', def: 'password', opts: [['password', tx('Parola')], ['key', tx('Anahtar')], ['cert', tx('Sertifika')]] }, { k: 'username', l: tx('Kullanıcı adı') }, { k: 'value', l: tx('Gizli değer'), t: 'pass', req: true }, { k: 'device_id', l: tx('Ait olduğu cihaz'), t: 'ref', ref: '/devices?limit=500' }, { k: 'rotation_days', l: tx('Kaç günde bir değişsin'), t: 'num' }]} submit={v => post('/pam/secrets', v)} saved={tx('Kasaya eklendi')} />}
    {can('pam.session.request') && <Create label={tx('Erişim iste')} fields={[{ k: 'secret_id', l: tx('Hesap'), t: 'ref', ref: '/pam/secrets?limit=500', req: true }, { k: 'reason', l: tx('Neden gerekiyor'), t: 'area', req: true }, { k: 'duration_minutes', l: tx('Süre (dakika)'), t: 'num', def: 60 }]} submit={v => post('/pam/sessions', v)} saved={tx('Erişim isteği gönderildi')} />}</Head>
    <Tabs at={tab} set={setTab} tabs={[['oturum', tx('Erişim istekleri')], ['kasa', tx('Hesaplar')], ['kayit', tx('Uzak oturumlar')], ['kural', tx('Uzak oturum kuralı')]]} />
    {tab === 'oturum' && <Resource key="o" path="/pam/sessions" topics={['pam.']} cols={[{ h: tx('İstek'), r: r => <><strong>{r.secret_name}</strong><small>{r.requester_email}: {r.reason}</small></> }, { h: tx('Durum'), r: r => <State s={r.state} /> }, { h: tx('Bitiş'), r: r => r.expires_at && r.state === 'active' && ago(r.expires_at) }, { h: tx('İşlem'), r: r => <span className="row">
      {r.state === 'requested' && r.requester_id !== me.id && can('pam.session.approve') && <><button className="btn primary" disabled={busy} onClick={() => act(`/pam/sessions/${r.id}/approve`, {}, tx('Erişim onaylandı'))}>{tx('Onayla')}</button><button className="btn" disabled={busy} onClick={() => act(`/pam/sessions/${r.id}/deny`, {}, tx('Erişim reddedildi'))}>{tx('Reddet')}</button></>}
      {['approved', 'active'].includes(r.state) && r.requester_id === me.id && <><button className="btn primary" disabled={busy} onClick={async () => { const x = await act(`/pam/sessions/${r.id}/reveal`, {}, tx('Parola açıldı ve kayda geçti')); if (x) setSecret(x) }}>{tx('Parolayı göster')}</button><button className="btn" disabled={busy} onClick={() => act(`/pam/sessions/${r.id}/end`, {}, tx('Erişim bitirildi'))}>{tx('Bitir')}</button></>}</span> }]} empty={<><h3>{tx('Erişim isteği yok')}</h3>{tx('Bir hesabın parolasına ihtiyacınız olduğunda erişim isteyin.')}</>} />}
    {tab === 'kasa' && <Resource key="k" path="/pam/secrets" search={tx('Hesap ara')} cols={[{ h: tx('Hesap'), r: r => <><strong>{r.name}</strong><small>{r.username}</small></> }, { h: tx('Kasa'), k: 'vault_name' }, { h: tx('Son değişim'), r: r => ago(r.last_rotated_at), m: 'label' }, { h: tx('İşlem'), r: r => w && r.device_id && <button className="link" onClick={() => act(`/pam/secrets/${r.id}/rotate`, {}, tx('Parola değişimi başlatıldı'))}>{tx('Şimdi değiştir')}</button> }]} />}
    {tab === 'kayit' && <Resource key="r" path="/remote/sessions" topics={['remote.']} cols={[{ h: tx('Oturum'), r: r => <><strong>{r.hostname}</strong><small>{r.admin_email}</small></> }, { h: tx('Durum'), r: r => <State s={r.state} /> }, { h: tx('Neden'), k: 'reason', m: 'hide' }, { h: tx('Zaman'), r: r => ago(r.created_at) }, { h: tx('Görüntü kaydı'), r: r => r.recording_key || r.has_recording ? (can('remote.recording.read') ? <button className="link" onClick={() => setPlay(r)}>{tx('İzle')}</button> : tx('Var')) : '' }]} />}
    {tab === 'kural' && <RemotePolicy w={w} />}
    {play && <Player s={play} close={() => setPlay(null)} />}
    {secret && <Dialog title={secret.username || tx('Parola')} sub={tx('Bu pencere 30 saniye sonra kapanır. Görüntüleme denetim kaydına yazıldı.')} close={() => setSecret(null)}><AutoClose f={() => setSecret(null)} /><div className="secret">{secret.value}</div></Dialog>}</>
}
function AutoClose({ f }: { f: () => void }) { useEffect(() => { const t = setTimeout(f, 30000); return () => clearTimeout(t) }, []); return null }

// Uzak ekran: kareler relay üzerinden JPEG olarak gelir, doğrudan cihaza bağlantı kurulmaz.
export function Remote({ session, close }: { session: Row; close: () => void }) {
  const cv = useRef<HTMLCanvasElement>(null), ws = useRef<WebSocket | null>(null)
  const [st, setSt] = useState('waiting_consent'), [chat, setChat] = useState<Row[]>([]), { toast } = useApp()
  useEffect(() => {
    const s = new WebSocket(location.origin.replace(/^http/, 'ws') + `/api/v1/remote/sessions/${session.id}/ws`)
    ws.current = s; s.binaryType = 'blob'
    s.onopen = () => s.send(JSON.stringify({ token: getToken() }))
    s.onmessage = async m => {
      if (typeof m.data === 'string') { const d = JSON.parse(m.data); if (d.type === 'state') { setSt(d.state); if (d.reason) toast(d.reason) } else if (d.type === 'chat') setChat(c => [...c, d]); return }
      const b = await createImageBitmap(m.data), c = cv.current
      if (c) { if (c.width !== b.width) { c.width = b.width; c.height = b.height } c.getContext('2d')!.drawImage(b, 0, 0) }
    }
    s.onclose = () => setSt(x => (x === 'denied' ? x : 'ended'))
    return () => s.close()
  }, [session.id])
  const send = (o: Row) => ws.current?.readyState === 1 && ws.current.send(JSON.stringify(o))
  const at = (e: React.MouseEvent) => { const b = cv.current!.getBoundingClientRect(); return { x: (e.clientX - b.left) / b.width, y: (e.clientY - b.top) / b.height } }
  const msg: Row = { waiting_consent: tx('Kullanıcının ekranında onay penceresi açıldı. Onay verince ekran burada görünür.'), denied: tx('Kullanıcı bağlantıyı reddetti.'), ended: tx('Oturum bitti.') }
  return <Sheet title={tx('{0} uzak oturumu', session.hostname)} sub={<State s={st} />} close={() => { api('DELETE', `/remote/sessions/${session.id}`).catch(() => {}).finally(() => ping('remote.')); close() }}>
    <div className="remote" tabIndex={0} onKeyDown={e => { if (st === 'active' && e.key !== 'Escape' && e.key !== 'Tab') { e.preventDefault(); send({ type: 'key', key: e.key }) } }}>{st === 'active' ? <canvas ref={cv} onMouseDown={e => send({ type: 'mouse', action: 'down', button: e.button, ...at(e) })} onMouseUp={e => send({ type: 'mouse', action: 'up', button: e.button, ...at(e) })} onMouseMove={e => e.buttons > 0 && send({ type: 'mouse', action: 'move', ...at(e) })} onContextMenu={e => e.preventDefault()} /> : <span>{msg[st] ?? tx('Bağlanıyor')}</span>}</div>
    {session.recorded && <p className="muted">{tx('Bu oturum kaydediliyor.')}</p>}
    {st === 'active' && <section><h3>{tx('Kullanıcıya yaz')}</h3><ul className="feed">{chat.map((c, i) => <li key={i}><Tile k={c.from === 'admin' ? 'ok' : 'info'} /><p>{c.text}</p></li>)}</ul><Form key={chat.length} fields={[{ k: 'text', l: tx('Mesaj'), req: true }]} label={tx('Gönder')} submit={async v => { send({ type: 'chat', text: v.text }); setChat(c => [...c, { from: 'admin', text: v.text }]) }} done={() => {}} /></section>}
  </Sheet>
}
