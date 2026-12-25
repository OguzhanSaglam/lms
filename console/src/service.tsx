import { tx } from './i18n'
import { useState } from 'react'
import { api, post, useApi, type Row } from './api'
import { Itsm, NodeMetrics } from './config'
import { Create, Facts, Form, Head, Resource, Sheet, State, Table, Tabs, Tile, ago, day, kindOf, n, stateLabel, useAct, useApp, when, type Field } from './ui'

export const TYPE: [string, string][] = [['incident', tx('Arıza')], ['request', tx('İstek')], ['problem', 'Problem'], ['change', tx('Değişiklik')]]
const PRI: [string, string][] = [['critical', tx('Kritik')], ['high', tx('Yüksek')], ['medium', tx('Orta')], ['low', tx('Düşük')]]
const STAT: [string, string][] = ['new', 'assigned', 'in_progress', 'on_hold', 'awaiting_approval', 'resolved', 'closed'].map(s => [s, stateLabel(s)])
const FIELD: Row = { status: tx('Durum'), assignee_id: tx('Sorumlu'), priority: tx('Öncelik'), team_id: tx('Ekip'), resolution: tx('Çözüm'), title: tx('Başlık') }

export function Tickets({ id }: { id?: string }) {
  const { go, can, me } = useApp(), [tab, setTab] = useState('acik')
  const base: Row = { acik: '/tickets?open=true', bana: `/tickets?open=true&assignee_id=${me.id}`, tum: '/tickets' }
  if (tab === 'ayar') return <Itsm back={() => setTab('acik')} />
  const fields: Field[] = [{ k: 'title', l: tx('Konu'), req: true }, { k: 'description', l: tx('Ne oldu'), t: 'area' }, { k: 'type', l: tx('Tür'), t: 'sel', def: 'incident', opts: TYPE }, { k: 'priority', l: tx('Öncelik'), t: 'sel', def: 'medium', opts: PRI }]
  if (can('endpoint.device.read')) fields.push({ k: 'device_id', l: tx('İlgili cihaz'), t: 'ref', ref: '/devices?limit=500' })
  return <><Head title={tx('Destek talepleri')} text={tx('Arıza ve istekler, çözüm süreleriyle birlikte')}>
    <Create label={tx('Katalogdan iste')} primary={false} sub={tx('Onay gereken istekler ilgili kişilere sırayla gider.')} fields={[{ k: 'catalog_item_id', l: tx('Ne istiyorsunuz'), t: 'ref', ref: '/catalog/items', req: true }, { k: 'description', l: tx('Açıklama'), t: 'area' }]} submit={v => post('/catalog/requests', v)} saved={tx('İsteğiniz alındı')} />
    <Create label={tx('Talep aç')} fields={fields} submit={v => post('/tickets', v)} saved={tx('Talep açıldı')} onDone={r => go('talepler-' + r.id)} />{can('itsm.configure') && <button className="btn" onClick={() => setTab('ayar')}>{tx('Destek ayarları')}</button>}</Head>
    <Tabs at={tab} set={setTab} tabs={[['acik', tx('Açık')], ['bana', tx('Bana atanan')], ['tum', tx('Tümü')]]} />
    <Resource key={tab} path={base[tab]} topics={['itsm.']} search={tx('Numara ya da konu ara')} open={r => go('talepler-' + r.id)} filters={[{ k: 'status', l: tx('Durum'), opts: STAT }, { k: 'priority', l: tx('Öncelik'), opts: PRI }, { k: 'type', l: tx('Tür'), opts: TYPE }]}
      cols={[{ h: tx('Talep'), r: r => <><strong>{r.title}</strong><small>{r.ticket_no}{r.requester_name && ', ' + r.requester_name}</small></> }, { h: tx('Durum'), r: r => <State s={r.status} /> }, { h: tx('Öncelik'), r: r => <State s={r.priority} /> }, { h: tx('Sorumlu'), r: r => r.assignee_name ?? r.team_name }, { h: tx('Çözüm süresi'), r: r => r.sla_state !== 'none' && <State s={r.sla_state}>{['resolved', 'closed'].includes(r.status) ? undefined : ago(r.due_at)}</State> }]}
      empty={<><h3>{tx('Talep yok')}</h3>{tx('Bu görünümde bekleyen talep bulunmuyor.')}</>} />
    {id && <Ticket id={id} close={() => go('talepler')} />}</>
}

function Ticket({ id, close }: { id: string; close: () => void }) {
  const { data: t, reload, error } = useApi(`/tickets/${id}`, ['itsm.']), { act, busy } = useAct(), { can, go, me } = useApp(), [internal, setInternal] = useState(false)
  if (!t) return <Sheet title={error ? tx('Talep açılamadı') : tx('Yükleniyor')} close={close}>{error}</Sheet>
  const w = can('itsm.manage')
  const mine = (t.approvals ?? []).find((a: Row) => a.state === 'pending' && a.approver_id === me.id && a.active)
  const NEXT: Row = { assigned: tx('Ata'), in_progress: tx('İşleme al'), on_hold: tx('Beklet'), resolved: tx('Çözüldü'), closed: tx('Kapat') }
  const feed = [...(t.comments ?? []).map((c: Row) => ({ ...c, c: 1 })), ...(t.history ?? [])].sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
  return <Sheet title={t.title} sub={`${t.ticket_no}, ${TYPE.find(x => x[0] === t.type)?.[1]}`} close={close} actions={<>
    {mine && <><button className="btn primary" disabled={busy} onClick={() => act(`/tickets/${id}/approve`, { decision: 'approved' }, tx('Talep onaylandı'))}>{tx('Onayla')}</button><button className="btn danger" disabled={busy} onClick={() => act(`/tickets/${id}/approve`, { decision: 'rejected' }, tx('Talep reddedildi'))}>{tx('Reddet')}</button></>}
    {w && (t.transitions ?? []).filter((s: string) => s !== 'assigned').map((s: string, i: number) => s === 'resolved'
      ? <Create key={s} label={tx('Çözüldü')} primary={i === 0 && !mine} title={tx('Talebi çöz')} fields={[{ k: 'resolution', l: tx('Nasıl çözüldü'), t: 'area', req: true }]} submit={v => api('PATCH', `/tickets/${id}`, { status: 'resolved', ...v })} saved={tx('Talep çözüldü')} />
      : <button key={s} className={'btn' + (i === 0 && !mine ? ' primary' : '')} disabled={busy} onClick={() => act(`/tickets/${id}`, { status: s }, tx('Durum: {0}', stateLabel(s)), 'PATCH')}>{t.status === 'resolved' && s === 'in_progress' ? tx('Yeniden aç') : NEXT[s] ?? stateLabel(s)}</button>)}
    {w && <Create label={tx('Ata')} primary={false} title={tx('Sorumlu belirle')} init={{ assignee_id: t.assignee_id, team_id: t.team_id, priority: t.priority }} fields={[{ k: 'assignee_id', l: tx('Kişi'), t: 'ref', ref: '/technicians' }, { k: 'team_id', l: tx('Ekip'), t: 'ref', ref: '/teams' }, { k: 'priority', l: tx('Öncelik'), t: 'sel', opts: PRI, req: true }]} submit={v => api('PATCH', `/tickets/${id}`, v)} saved={tx('Talep güncellendi')} />}</>}>
    <Facts items={[[tx('Durum'), <State s={t.status} />], [tx('Öncelik'), <State s={t.priority} />], [tx('Çözüm süresi'), t.sla_state !== 'none' && <State s={t.sla_state}>{when(t.due_at)}</State>], [tx('Sorumlu'), t.assignee_name], [tx('Ekip'), t.team_name], [tx('Talep eden'), t.requester_name], [tx('Cihaz'), t.device_id && <button className="link" onClick={() => go('cihazlar-' + t.device_id)}>{t.hostname}</button>], [tx('Oluşturulma zamanı'), when(t.created_at)]]} />
    {t.description && <p style={{ whiteSpace: 'pre-wrap' }}>{t.description}</p>}
    {t.approvals?.length > 0 && <section><h3>{tx('Onay zinciri')}</h3><Table rows={t.approvals} cols={[{ h: tx('Onaylayan'), k: 'approver_name' }, { h: tx('Karar'), r: r => <State s={r.state} /> }, { h: tx('Zaman'), r: r => when(r.decided_at) }]} /></section>}
    <section><h3>{tx('Yazışma')}</h3><Form key={(t.comments ?? []).length} fields={[{ k: 'body', l: tx('Yanıtınız'), t: 'area', req: true }]} label={internal ? tx('Not ekle') : tx('Yanıtla')} submit={v => post(`/tickets/${id}/comments`, { ...v, is_internal: internal })} done={reload} />
      {w && <label className="ck"><input type="checkbox" checked={internal} onChange={e => setInternal(e.target.checked)} />{tx('Yalnızca ekip görsün')}</label>}</section>
    <ul className="feed">{feed.map((x, i) => <li key={i}><Tile k={x.c ? (x.is_internal ? 'warn' : 'ok') : 'off'} /><div>{x.c ? <p>{x.body}</p> : <p>{FIELD[x.field] ?? x.field}: {x.old_value ? tx('{0} yerine {1}', stateLabel(x.old_value), stateLabel(x.new_value ?? '')) : stateLabel(x.new_value ?? '')}</p>}<small>{x.author_name ?? x.changed_by}, {ago(x.created_at)}{x.is_internal ? tx(', ekip içi not') : ''}</small></div></li>)}</ul></Sheet>
}

export function Assets() {
  const { can } = useApp(), [tab, setTab] = useState('var'), [sel, setSel] = useState<Row | null>(null), w = can('asset.manage')
  const types: [string, string][] = [['computer', tx('Bilgisayar')], ['server', tx('Sunucu')], ['network', tx('Ağ cihazı')], ['peripheral', tx('Çevre birimi')], ['service', tx('Servis')], ['other', tx('Diğer')]]
  const st: [string, string][] = ['in_stock', 'in_use', 'in_repair', 'retired', 'disposed'].map(s => [s, stateLabel(s)])
  return <><Head title={tx('Varlıklar ve lisanslar')} text={tx('Kayıtlı cihazlar otomatik varlık olur. Lisans kullanımı kurulu yazılımlardan hesaplanır.')}>{w && (tab === 'lis'
    ? <Create label={tx('Lisans ekle')} fields={[{ k: 'product', l: tx('Ürün adı'), req: true }, { k: 'match_pattern', l: tx('Yazılım listesinde nasıl görünür'), req: true, help: tx('Örnek: Microsoft Office%') }, { k: 'total_seats', l: tx('Satın alınan adet'), t: 'num', req: true }, { k: 'expiry_date', l: tx('Bitiş tarihi'), t: 'date' }]} submit={v => post('/licenses', v)} saved={tx('Lisans eklendi')} />
    : <Create label={tx('Varlık ekle')} fields={[{ k: 'asset_tag', l: tx('Demirbaş no'), req: true }, { k: 'name', l: tx('Ad'), req: true }, { k: 'type', l: tx('Tür'), t: 'sel', def: 'computer', opts: types }, { k: 'status', l: tx('Durum'), t: 'sel', def: 'in_stock', opts: st }, { k: 'serial_number', l: tx('Seri no') }, { k: 'site_id', l: tx('Şube'), t: 'ref', ref: '/sites' }, { k: 'user_email', l: tx('Zimmetli kişi'), t: 'email' }, { k: 'purchase_date', l: tx('Satın alma'), t: 'date' }, { k: 'warranty_end', l: tx('Garanti bitişi'), t: 'date' }]} submit={v => post('/assets', v)} saved={tx('Varlık eklendi')} />)}</Head>
    <Tabs at={tab} set={setTab} tabs={[['var', tx('Varlıklar')], ['lis', tx('Lisanslar')]]} />
    {tab === 'var' ? <Resource key="v" path="/assets" topics={['endpoint.']} search={tx('Demirbaş, ad ya da seri no ara')} open={setSel} filters={[{ k: 'type', l: tx('Tür'), opts: types }, { k: 'status', l: tx('Durum'), opts: st }]} cols={[{ h: tx('Varlık'), r: r => <><strong>{r.name}</strong><small>{r.asset_tag}</small></> }, { h: tx('Durum'), r: r => <State s={r.status} /> }, { h: tx('Tür'), r: r => types.find(t => t[0] === r.type)?.[1] }, { h: tx('Zimmet'), k: 'user_email' }, { h: tx('Garanti'), r: r => day(r.warranty_end), m: 'label' }]} />
      : <Resource key="l" path="/licenses" cols={[{ h: tx('Ürün'), k: 'product' }, { h: tx('Durum'), r: r => <State s={r.compliant ? 'fits' : 'over'} /> }, { h: tx('Kurulu'), r: r => n(r.used_seats), num: true, m: 'label' }, { h: tx('Satın alınan'), r: r => n(r.total_seats), num: true, m: 'label' }, { h: tx('Bitiş'), r: r => day(r.expiry_date), m: 'label' }]} />}
    {sel && <Asset a={sel} close={() => setSel(null)} w={w} />}</>
}
function Asset({ a, close, w }: { a: Row; close: () => void; w: boolean }) {
  const { data } = useApi(`/assets/${a.id}`), rel: Row = { runs_on: tx('üzerinde çalışır'), depends_on: tx('bağımlıdır'), connected_to: tx('bağlıdır') }
  return <Sheet title={a.name} sub={a.asset_tag} close={close} actions={w && <Create label={tx('İlişki ekle')} primary={false} fields={[{ k: 'relation_type', l: tx('İlişki'), t: 'sel', def: 'depends_on', opts: [['runs_on', tx('Şunun üzerinde çalışır')], ['depends_on', tx('Şuna bağımlıdır')], ['connected_to', tx('Şuna bağlıdır')]] }, { k: 'to_asset_id', l: tx('Diğer varlık'), t: 'ref', ref: '/assets?limit=500', req: true }]} submit={v => post(`/assets/${a.id}/relationships`, v)} saved={tx('İlişki eklendi')} />}>
    <Facts items={[[tx('Durum'), <State s={a.status} />], [tx('Seri no'), a.serial_number], [tx('Zimmet'), a.user_email], [tx('Satın alma'), day(a.purchase_date)], [tx('Garanti bitişi'), day(a.warranty_end)]]} />
    <section><h3>{tx('Etki haritası')}</h3><Table rows={data?.relationships} cols={[{ h: tx('Kaynak'), k: 'from_name' }, { h: tx('İlişki'), r: r => rel[r.relation_type] }, { h: tx('Hedef'), k: 'to_name' }]} empty={tx('Bu varlık için ilişki tanımlanmamış.')} /></section></Sheet>
}

export function Monitoring() {
  const { can } = useApp(), [tab, setTab] = useState('alarm'), [node, setNode] = useState<Row | null>(null), { act } = useAct(), w = can('monitoring.manage')
  return <><Head title={tx('Ağ ve sunucu izleme')} text={tx('Aynı kök nedene bağlı kesintiler tek alarm altında toplanır.')}>{w && <>
    <Create label={tx('Ağı tara')} primary={false} fields={[{ k: 'cidr', l: tx('IP aralığı'), req: true, help: tx('Örnek: 10.20.0.0/24, en fazla 1.024 adres') }, { k: 'site_id', l: tx('Şube'), t: 'ref', ref: '/sites' }]} submit={v => post('/monitoring/discover', v)} saved={tx('Ağ taraması başladı')} />
    <Create label={tx('Cihaz ekle')} fields={[{ k: 'name', l: tx('Ad'), req: true }, { k: 'ip', l: tx('IP ya da ana makine'), req: true }, { k: 'type', l: tx('Tür'), t: 'sel', def: 'server', opts: [['server', tx('Sunucu')], ['switch', tx('Anahtar')], ['router', tx('Yönlendirici')], ['firewall', tx('Güvenlik duvarı')], ['app', tx('Uygulama')]] }, { k: 'check', l: tx('Kontrol yöntemi'), t: 'sel', def: 'tcp', opts: [['icmp', 'Ping'], ['tcp', tx('TCP portu')], ['http', 'HTTP'], ['snmp', 'SNMP']] }, { k: 'port', l: 'Port', t: 'num', show: v => v.check === 'tcp' || v.check === 'http' }, { k: 'parent_id', l: tx('Bağlı olduğu cihaz'), t: 'ref', ref: '/monitoring/nodes?limit=500' }, { k: 'site_id', l: tx('Şube'), t: 'ref', ref: '/sites' }]} submit={v => post('/monitoring/nodes', v)} saved={tx('İzleme başladı')} /></>}</Head>
    <Tabs at={tab} set={setTab} tabs={[['alarm', tx('Alarmlar')], ['node', tx('İzlenen cihazlar')]]} />
    {tab === 'alarm' ? <Resource key="a" path="/monitoring/alarms?root=true" topics={['monitoring.']} filters={[{ k: 'state', l: tx('Durum'), opts: [['active', tx('Aktif')], ['acked', tx('Üstlenildi')], ['cleared', tx('Kapandı')]] }]} cols={[{ h: 'Alarm', r: r => <><strong>{r.node_name}</strong><small>{r.message}{r.suppressed_count > 0 && tx(' Bu yüzden {0} cihaza daha ulaşılamıyor.', n(r.suppressed_count))}</small></> }, { h: tx('Önem'), r: r => <State s={r.severity} /> }, { h: tx('Durum'), r: r => <State kind={r.state === 'active' ? 'crit' : kindOf(r.state)}>{r.state === 'active' ? tx('Açık') : undefined}</State> }, { h: tx('Başlangıç'), r: r => ago(r.first_seen_at) }, { h: tx('İşlem'), r: r => w && r.state === 'active' && <button className="link" onClick={() => act(`/monitoring/alarms/${r.id}/ack`, {}, tx('Alarm üstlenildi'))}>{tx('Üstlen')}</button> }]} empty={<><h3>{tx('Açık alarm yok')}</h3>{tx('İzlenen tüm cihazlar yanıt veriyor.')}</>} />
      : <Resource key="n" path="/monitoring/nodes" topics={['monitoring.']} search={tx('Ad ya da IP ara')} open={setNode} cols={[{ h: tx('Cihaz'), r: r => <><strong>{r.name}</strong><small>{r.ip}</small></> }, { h: tx('Durum'), r: r => <State s={r.state} /> }, { h: tx('Yanıt süresi'), r: r => r.latency_ms != null && n(r.latency_ms) + ' ms', num: true, m: 'label' }, { h: tx('Bağlı olduğu'), k: 'parent_name', m: 'label' }, { h: tx('Son kontrol'), r: r => ago(r.last_check_at) }]} />}
    {node && <NodeMetrics n={node} close={() => setNode(null)} w={w} />}</>
}
