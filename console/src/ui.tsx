import { tx, locale, lang, setLang } from './i18n'
import { createContext, useContext, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { X } from 'lucide-react'
import { api, ping, useApi, type Me, type Row } from './api'

// ---- Biçimlendirme ----
const nf = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 })
export const n = (v: any) => (v == null ? '' : nf.format(v))
export const pct = (v: any) => (v == null ? '' : lang === 'tr' ? '%' + n(v) : n(v) + '%')
const rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' })
export function ago(v?: string | null) {
  if (!v) return ''
  const s = (new Date(v).getTime() - Date.now()) / 1000, a = Math.abs(s)
  if (a < 60) return s > 0 ? tx('birazdan') : tx('az önce')
  if (a < 3600) return rtf.format(Math.round(s / 60), 'minute')
  if (a < 86400) return rtf.format(Math.round(s / 3600), 'hour')
  if (a < 2592000) return rtf.format(Math.round(s / 86400), 'day')
  return day(v)
}
export const day = (v?: string | null) => (v ? new Date(v).toLocaleDateString(locale, { day: 'numeric', month: 'short', year: 'numeric' }) : '')
export const when = (v?: string | null) => (v ? new Date(v).toLocaleString(locale, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : '')
export const bytes = (b: number) => (b >= 1e9 ? n(b / 1e9) + ' GB' : b >= 1e6 ? n(Math.round(b / 1e6)) + ' MB' : n(Math.ceil(b / 1e3)) + ' KB')

// ---- Durum: tüm konsolda aynı karo dili ----
export type Kind = 'ok' | 'warn' | 'crit' | 'off' | 'info'
const T: Record<string, [Kind, string]> = {
  active: ['ok', tx('Aktif')], offline: ['off', tx('Çevrimdışı')], retired: ['off', tx('Emekli')], compliant: ['ok', tx('Uyumlu')], non_compliant: ['crit', tx('Uyumsuz')],
  pending: ['info', tx('Bekliyor')], unknown: ['off', tx('Bilinmiyor')], critical: ['crit', tx('Kritik')], high: ['crit', tx('Yüksek')], medium: ['warn', tx('Orta')], low: ['ok', tx('Düşük')], info: ['info', tx('Bilgi')],
  new: ['info', tx('Yeni')], assigned: ['info', tx('Atandı')], in_progress: ['ok', tx('İşlemde')], on_hold: ['warn', tx('Beklemede')], resolved: ['ok', tx('Çözüldü')], closed: ['off', tx('Kapandı')], cancelled: ['off', tx('İptal')],
  awaiting_approval: ['warn', tx('Onay bekliyor')], rejected: ['crit', tx('Reddedildi')], investigating: ['warn', tx('İnceleniyor')], false_positive: ['off', tx('Yanlış alarm')],
  running: ['ok', tx('Sürüyor')], paused: ['warn', tx('Duraklatıldı')], completed: ['ok', tx('Tamamlandı')], failed: ['crit', tx('Başarısız')], scheduled: ['info', tx('Planlandı')], done: ['ok', tx('Tamamlandı')],
  queued: ['info', tx('Kuyrukta')], delivered: ['info', tx('İletildi')], downloading: ['info', tx('İndiriliyor')], verifying: ['info', tx('Doğrulanıyor')], expired: ['off', tx('Süresi doldu')], sent: ['info', tx('Gönderildi')],
  missing: ['crit', tx('Eksik')], installed: ['ok', tx('Kurulu')], pending_reboot: ['warn', tx('Yeniden başlatma bekliyor')], requested: ['warn', tx('Onay bekliyor')], approved: ['info', tx('Onaylandı')], denied: ['crit', tx('Reddedildi')], ended: ['off', tx('Bitti')],
  waiting_consent: ['warn', tx('Kullanıcı onayı bekleniyor')], up: ['ok', tx('Çalışıyor')], down: ['crit', tx('Yanıt vermiyor')], degraded: ['warn', tx('Yavaş')], acked: ['warn', tx('Üstlenildi')], cleared: ['off', tx('Kapandı')],
  clean: ['ok', tx('Temiz')], infected: ['crit', tx('Zararlı')], skipped: ['warn', tx('Taranmadı')], success: ['ok', tx('Başarılı')], failure: ['warn', tx('Başarısız')], enrolled: ['ok', tx('Kayıtlı')], blocked: ['crit', tx('Engellendi')], reported: ['warn', tx('Raporlandı')],
  used: ['off', tx('Kullanıldı')], revoked: ['off', tx('İptal edildi')], open: ['crit', tx('Açık')], contained: ['warn', tx('Yalıtıldı')], met: ['ok', tx('Süresinde')], breached: ['crit', tx('SLA aşıldı')], at_risk: ['warn', tx('SLA riskte')], none: ['off', tx('SLA yok')],
  in_stock: ['info', tx('Depoda')], in_use: ['ok', tx('Kullanımda')], in_repair: ['warn', tx('Onarımda')], disposed: ['off', tx('Elden çıkarıldı')], disabled: ['off', tx('Kapalı')], remediated: ['ok', tx('Giderildi')],
  yes: ['ok', tx('Evet')], no: ['off', tx('Hayır')], over: ['crit', tx('Lisans aşımı')], fits: ['ok', tx('Uygun')], error: ['crit', tx('Hata')],
}
export const stateLabel = (s: string) => T[s]?.[1] ?? s
export const kindOf = (s: string): Kind => T[s]?.[0] ?? 'off'
export const Tile = ({ k }: { k: Kind }) => <i className={'tile ' + k} />
export function State({ s, kind, children }: { s?: string; kind?: Kind; children?: ReactNode }) {
  return <span className="state"><Tile k={kind ?? kindOf(s ?? '')} />{children ?? stateLabel(s ?? '')}</span>
}

// ---- Bağlam ----
type App = { me: Me; can: (p: string) => boolean; go: (hash: string) => void; toast: (m: string, k?: Kind) => void }
export const AppCtx = createContext<App>(null!)
export const useApp = () => useContext(AppCtx)

export function useAct() {
  const { toast } = useApp()
  const [busy, setBusy] = useState(false)
  const act = async (path: string, body: unknown, done: string, method = 'POST') => {
    setBusy(true)
    try { const r = await api(method, path, body); toast(done); ping('*'); return r ?? true } catch (e: any) { toast(e.message, 'crit') } finally { setBusy(false) }
  }
  return { act, busy }
}

// ---- Katmanlar: odak kapanı ve Escape ----
function useLayer(close: () => void) {
  const ref = useRef<HTMLDivElement>(null)
  const cb = useRef(close)
  cb.current = close
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null
    const el = ref.current!
    const first = window.matchMedia('(pointer: coarse)').matches ? null : el.querySelector<HTMLElement>('input,select,textarea')
    ;(first ?? el).focus({ preventScroll: true })
    const key = (e: KeyboardEvent) => {
      const layers = document.querySelectorAll('[data-layer]')
      if (layers[layers.length - 1] !== el) return
      if (e.key === 'Escape') cb.current()
      if (e.key !== 'Tab') return
      const f = [...el.querySelectorAll<HTMLElement>('a[href],button:not(:disabled),input,select,textarea,[tabindex="0"]')].filter(x => x.offsetParent)
      if (!f.length) return
      if (e.shiftKey && (document.activeElement === f[0] || document.activeElement === el)) { e.preventDefault(); f[f.length - 1].focus() }
      else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus() }
    }
    document.addEventListener('keydown', key)
    document.body.style.overflow = 'hidden'
    return () => {
      document.removeEventListener('keydown', key)
      if (document.querySelectorAll('[data-layer]').length <= 1) document.body.style.overflow = ''
      prev?.focus?.({ preventScroll: true })
    }
  }, [])
  return ref
}

export function Sheet({ title, sub, actions, close, children }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; close: () => void; children: ReactNode }) {
  const ref = useLayer(close), id = useId()
  return createPortal(<div className="scrim" onMouseDown={e => { if (e.target === e.currentTarget) close() }}>
    <div className="sheet" role="dialog" aria-modal="true" aria-labelledby={id} data-layer tabIndex={-1} ref={ref}>
      <header><div><h2 id={id}>{title}</h2>{sub && <div className="muted">{sub}</div>}{actions && <div className="row" style={{ marginTop: 13 }}>{actions}</div>}</div>
        <button className="icon" onClick={close} aria-label={tx('Kapat')}><X /></button></header>
      <div className="body">{children}</div>
    </div></div>, document.body)
}

export function Dialog({ title, sub, close, children }: { title: string; sub?: string; close: () => void; children: ReactNode }) {
  const ref = useLayer(close), id = useId()
  return createPortal(<div className="scrim center" onMouseDown={e => { if (e.target === e.currentTarget) close() }}>
    <div className="dialog" role="dialog" aria-modal="true" aria-labelledby={id} data-layer tabIndex={-1} ref={ref}><h2 id={id}>{title}</h2>{sub && <p>{sub}</p>}{children}</div></div>, document.body)
}

export function Palette({ close, children }: { close: () => void; children: ReactNode }) {
  const ref = useLayer(close)
  return createPortal(<div className="scrim center" onMouseDown={e => { if (e.target === e.currentTarget) close() }}>
    <div className="palette" role="dialog" aria-modal="true" aria-label={tx('Bul ve git')} data-layer tabIndex={-1} ref={ref}>{children}</div></div>, document.body)
}

// ---- Tablo ----
export type Col = { h: string; k?: string; r?: (r: Row) => ReactNode; num?: boolean; m?: 'hide' | 'label' }
export function Table({ cols, rows, open, empty }: { cols: Col[]; rows?: Row[]; open?: (r: Row) => void; empty?: ReactNode }) {
  if (!rows) return <div className="empty" role="status">{tx('Yükleniyor')}</div>
  if (!rows.length) return <div className="empty">{empty ?? <><h3>{tx('Kayıt yok')}</h3>{tx('Bu görünümde gösterilecek bir şey bulunmuyor.')}</>}</div>
  return <table className="t"><thead><tr>{cols.map(c => <th key={c.h} className={c.num ? 'num' : ''}>{c.h}</th>)}</tr></thead>
    <tbody>{rows.map((r, i) => <tr key={r.id ?? i} className={open ? 'click' : ''} tabIndex={open ? 0 : undefined}
      onClick={open && (() => open(r))} onKeyDown={open && (e => { if (e.key === 'Enter' && e.target === e.currentTarget) open(r) })}>
      {cols.map((c, j) => <td key={c.h} data-l={c.h} className={[c.num ? 'num' : '', c.m ?? ''].join(' ').trim()}>{c.r ? c.r(r) : j === 0 ? <strong>{r[c.k!]}</strong> : r[c.k!]}</td>)}</tr>)}</tbody></table>
}

// ---- Form ----
export type Field = {
  k: string; l: string; t?: 'text' | 'area' | 'num' | 'sel' | 'ref' | 'refs' | 'json' | 'bool' | 'date' | 'file' | 'pass' | 'target' | 'email'
  opts?: [string, string][]; ref?: string; label?: (r: Row) => string; req?: boolean; help?: string; def?: any; show?: (v: Row) => boolean
}
type FP = { f: Field; v: any; set: (v: any) => void }
const refLabel = (f: Field) => f.label ?? ((r: Row) => r.name ?? r.hostname ?? r.title ?? r.email)
function RefField({ f, v, set }: FP) {
  const { data } = useApi(f.ref!)
  return <select value={v ?? ''} onChange={e => set(e.target.value)} required={f.req}><option value="">{tx('Seçin')}</option>{(data?.data ?? []).map((r: Row) => <option key={r.id} value={r.id}>{refLabel(f)(r)}</option>)}</select>
}
function RefsField({ f, v, set }: FP) {
  const { data } = useApi(f.ref!)
  const sel: string[] = v ?? []
  return <div className="picks" role="group" aria-label={f.l}>{(data?.data ?? []).map((r: Row) => <label className="ck" key={r.id}>
    <input type="checkbox" checked={sel.includes(r.id)} onChange={e => set(e.target.checked ? [...sel, r.id] : sel.filter(x => x !== r.id))} />{refLabel(f)(r)}</label>)}
    {data && !data.data.length && <span className="muted">{tx('Seçenek yok')}</span>}</div>
}
const targetRefs: Record<string, string> = { site: '/sites', group: '/groups', device: '/devices?limit=500' }
function TargetField({ v, set }: FP) {
  return <div style={{ display: 'grid', gap: 8 }}>
    <select value={v.type} onChange={e => set({ ...v, type: e.target.value, ids: [] })} aria-label={tx('Hedef türü')}><option value="all">{tx('Yetkili olduğum tüm cihazlar')}</option><option value="site">{tx('Seçili şubeler')}</option><option value="group">{tx('Seçili gruplar')}</option><option value="device">{tx('Seçili cihazlar')}</option></select>
    {v.type !== 'all' && <RefsField key={v.type} f={{ k: 'ids', l: tx('Hedefler'), ref: targetRefs[v.type] }} v={v.ids} set={ids => set({ ...v, ids })} />}
    <select value={v.os_type ?? ''} onChange={e => set({ ...v, os_type: e.target.value || undefined })} aria-label={tx('İşletim sistemi')}><option value="">{tx('Tüm işletim sistemleri')}</option><option value="windows">Windows</option><option value="macos">macOS</option><option value="linux">Linux</option></select>
  </div>
}
function Input({ f, v, set }: FP) {
  switch (f.t) {
    case 'area': case 'json': return <textarea value={v ?? ''} onChange={e => set(e.target.value)} required={f.req} spellCheck={f.t === 'area'} />
    case 'sel': return <select value={v ?? ''} onChange={e => set(e.target.value)} required={f.req}>{f.def === undefined && <option value="">{tx('Seçin')}</option>}{f.opts!.map(o => <option key={o[0]} value={o[0]}>{o[1]}</option>)}</select>
    case 'ref': return <RefField f={f} v={v} set={set} />
    case 'file': return <input type="file" onChange={e => set(e.target.files?.[0])} required={f.req} />
    default: {
      const types: Record<string, string> = { num: 'number', date: 'date', pass: 'password', email: 'email' }
      return <input type={types[f.t ?? ''] ?? 'text'} step="any" autoComplete={f.t === 'pass' ? 'new-password' : 'off'} value={v ?? ''} onChange={e => set(e.target.value)} required={f.req} />
    }
  }
}
export function Form({ fields, submit, label, done, cancel, init }: { fields: Field[]; submit: (v: Row) => Promise<any>; label: string; done: (r: any) => void; cancel?: () => void; init?: Row }) {
  const [v, setV] = useState<Row>(() => ({ ...Object.fromEntries(fields.map(f => [f.k, f.def ?? (f.t === 'target' ? { type: 'all', ids: [] } : undefined)])), ...init }))
  const [err, setErr] = useState(''), [busy, setBusy] = useState(false)
  const put = (k: string) => (x: any) => setV(p => ({ ...p, [k]: x }))
  const shown = fields.filter(f => !f.show || f.show(v))
  return <form className="f" onSubmit={async e => {
    e.preventDefault(); setErr(''); setBusy(true)
    try {
      const out: Row = {}
      for (const f of shown) {
        let x = v[f.k]
        if (x === undefined || x === '') continue
        if (f.t === 'json') { try { x = JSON.parse(x) } catch { throw new Error(f.l + tx(': JSON biçimi geçersiz')) } }
        if (f.t === 'num') x = Number(x)
        out[f.k] = x
      }
      done(await submit(out))
    } catch (x: any) { setErr(x.message) } finally { setBusy(false) }
  }}>
    {shown.map(f => {
      if (f.t === 'bool') return <label className="ck" key={f.k}><input type="checkbox" checked={!!v[f.k]} onChange={e => put(f.k)(e.target.checked)} />{f.l}</label>
      const group = f.t === 'refs' || f.t === 'target', W = group ? 'div' : 'label'
      return <W className="fl" key={f.k}><span>{f.l}{!f.req && f.t !== 'target' && f.def === undefined && <small> {tx('(isteğe bağlı)')}</small>}</span>
        {f.t === 'refs' ? <RefsField f={f} v={v[f.k]} set={put(f.k)} /> : f.t === 'target' ? <TargetField f={f} v={v[f.k]} set={put(f.k)} /> : <Input f={f} v={v[f.k]} set={put(f.k)} />}
        {f.help && <small>{f.help}</small>}</W>
    })}
    {err && <p className="err" role="alert">{err}</p>}
    <div className="foot">{cancel && <button type="button" className="btn" onClick={cancel}>{tx('Vazgeç')}</button>}<button className="btn primary" disabled={busy}>{label}</button></div>
  </form>
}

export function Create({ label, title, sub, fields, submit, saved, primary = true, onDone, init }: { label: string; title?: string; sub?: string; fields: Field[]; submit: (v: Row) => Promise<any>; saved: string; primary?: boolean; onDone?: (r: any) => void; init?: Row }) {
  const [on, set] = useState(false), { toast } = useApp()
  return <><button className={'btn' + (primary ? ' primary' : '')} onClick={() => set(true)}>{label}</button>
    {on && <Dialog title={title ?? label} sub={sub} close={() => set(false)}><Form fields={fields} init={init} submit={submit} label={label} cancel={() => set(false)} done={r => { set(false); toast(saved); ping('*'); onDone?.(r) }} /></Dialog>}</>
}

export function Confirm({ label, title, text, action, danger, fields = [], saved }: { label: string; title: string; text: string; danger?: boolean; fields?: Field[]; saved: string; action: (v: Row) => Promise<any> }) {
  const [on, set] = useState(false), { toast } = useApp()
  return <><button className={'btn' + (danger ? ' danger' : '')} onClick={() => set(true)}>{label}</button>
    {on && <Dialog title={title} sub={text} close={() => set(false)}><Form fields={fields} submit={action} label={label} cancel={() => set(false)} done={() => { set(false); toast(saved); ping('*') }} /></Dialog>}</>
}

export function Head({ title, text, children }: { title: ReactNode; text?: ReactNode; children?: ReactNode }) {
  return <div className="head"><div><h1>{title}</h1>{text && <p>{text}</p>}</div>{children && <div className="actions">{children}</div>}</div>
}
export function Tabs({ tabs, at, set }: { tabs: [string, string][]; at: string; set: (k: string) => void }) {
  return <div className="tabs" role="tablist">{tabs.map(([k, l]) => <button key={k} role="tab" aria-selected={k === at} onClick={() => set(k)}>{l}</button>)}</div>
}
export const Facts = ({ items }: { items: [string, ReactNode][] }) => <dl className="facts">{items.filter(i => i[1] != null && i[1] !== '').map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>

export function Meter({ ok, bad, total }: { ok: number; bad: number; total: number }) {
  const p = (x: number) => (total ? (100 * x) / total : 0) + '%'
  return <span className="meter" role="img" aria-label={tx('{0} başarılı, {1} başarısız, toplam {2}', ok, bad, total)}><i style={{ width: p(ok) }} /><i className="bad" style={{ width: p(bad) }} /></span>
}

// ---- Filtrelenebilir, sayfalı liste ----
export type Filter = { k: string; l: string; opts: [string, string][] }
export function Resource({ path, cols, filters = [], search, open, empty, topics = [], action, init = {} }: { path: string; cols: Col[]; filters?: Filter[]; search?: string; open?: (r: Row) => void; empty?: ReactNode; topics?: string[]; action?: ReactNode; init?: Row }) {
  const [f, setF] = useState<Row>(init), [q, setQ] = useState(''), [dq, setDq] = useState('')
  const [more, setMore] = useState<Row[]>([]), [cur, setCur] = useState<string | null>(null)
  useEffect(() => { const t = setTimeout(() => setDq(q), 250); return () => clearTimeout(t) }, [q])
  const qs = useMemo(() => {
    const p = new URLSearchParams(Object.entries({ ...f, search: dq }).filter(e => e[1]) as [string, string][])
    return path + (p.size ? (path.includes('?') ? '&' : '?') + p : '')
  }, [path, f, dq])
  const { data, error, loading, reload } = useApi(qs, topics)
  useEffect(() => { setMore([]); setCur(data?.next_cursor ?? null) }, [data])
  return <>
    {(search || filters.length > 0 || action) && <div className="filters">
      {search && <input type="search" placeholder={search} aria-label={search} value={q} onChange={e => setQ(e.target.value)} />}
      {filters.map(x => <select key={x.k} aria-label={x.l} value={f[x.k] ?? ''} onChange={e => setF({ ...f, [x.k]: e.target.value })}><option value="">{x.l}{tx(': tümü')}</option>{x.opts.map(o => <option key={o[0]} value={o[0]}>{o[1]}</option>)}</select>)}
      {action}</div>}
    {error && !data ? <div className="empty"><h3>{tx('Liste yüklenemedi')}</h3>{error} <button className="link" onClick={reload}>{tx('Yeniden dene')}</button></div>
      : <div aria-busy={loading}><Table cols={cols} rows={data && [...data.data, ...more]} open={open} empty={empty} /></div>}
    {cur && <button className="btn more" onClick={async () => { const d = await api('GET', qs + (qs.includes('?') ? '&' : '?') + 'cursor=' + cur); setMore(m => [...m, ...d.data]); setCur(d.next_cursor) }}>{tx('Daha fazla göster')}</button>}
  </>
}

// ---- Grafikler ----
function useWidth() {
  const ref = useRef<HTMLDivElement>(null), [w, set] = useState(0)
  useEffect(() => { const ro = new ResizeObserver(e => set(e[0].contentRect.width)); ro.observe(ref.current!); return () => ro.disconnect() }, [])
  return [ref, w] as const
}
const short = (d: string) => new Date(d).toLocaleDateString(locale, { day: 'numeric', month: 'short' })

export function Trend({ data, target }: { data: { day: string; value: number }[]; target: number }) {
  const [ref, w] = useWidth(), [at, setAt] = useState<number | null>(null)
  const H = 210, L = 34, R = 52, B = 24, lo = Math.max(0, Math.floor((Math.min(target, ...data.map(d => d.value)) - 4) / 10) * 10)
  const x = (i: number) => L + (i * (w - L - R)) / Math.max(1, data.length - 1), y = (v: number) => 10 + ((100 - v) * (H - B - 10)) / (100 - lo)
  const last = data[data.length - 1], p = at == null ? null : data[at]
  return <div className="chart" ref={ref}>{w > 0 && last && <svg height={H} role="img" aria-label={tx('Yama uyumu, son değer yüzde {0}, hedef yüzde {1}', last.value, target)}
    onPointerMove={e => { const b = e.currentTarget.getBoundingClientRect(); setAt(Math.max(0, Math.min(data.length - 1, Math.round(((e.clientX - b.left - L) / (w - L - R)) * (data.length - 1))))) }} onPointerLeave={() => setAt(null)}>
    {[lo, (lo + 100) / 2, 100].map(t => <g key={t}><line className="grid" x1={L} x2={w - R} y1={y(t)} y2={y(t)} /><text x={L - 7} y={y(t) + 4} textAnchor="end">{t}</text></g>)}
    <line x1={L} x2={w - R} y1={y(target)} y2={y(target)} stroke="var(--ink-2)" strokeDasharray="2 4" /><text x={L + 4} y={y(target) - 6}>{tx('Hedef {0}', pct(target))}</text>
    <polyline fill="none" stroke="var(--cobalt)" strokeWidth={2.25} strokeLinejoin="round" points={data.map((d, i) => x(i) + ',' + y(d.value)).join(' ')} />
    <circle cx={x(data.length - 1)} cy={y(last.value)} r={4.5} fill="var(--cobalt)" stroke="var(--bg)" strokeWidth={2} />
    <text x={x(data.length - 1) + 9} y={y(last.value) + 5} style={{ fill: 'var(--ink)', fontWeight: 620, fontSize: 14 }}>{pct(last.value)}</text>
    <text x={L} y={H - 4}>{short(data[0].day)}</text>{data.length > 1 && <text x={w - R} y={H - 4} textAnchor="end">{short(last.day)}</text>}
    {p && <><line x1={x(at!)} x2={x(at!)} y1={10} y2={H - B} stroke="var(--line-strong)" /><circle cx={x(at!)} cy={y(p.value)} r={4} fill="var(--bg)" stroke="var(--cobalt)" strokeWidth={2} /></>}
  </svg>}{p && <div className="tip" style={{ position: 'absolute', left: Math.min(x(at!) + 10, w - 130), top: 8 }}><b>{pct(p.value)}</b>{short(p.day)}</div>}</div>
}

export function PairBars({ data, a, b }: { data: { day: string; a: number; b: number }[]; a: string; b: string }) {
  const [ref, w] = useWidth(), [at, setAt] = useState<number | null>(null)
  const H = 176, L = 28, B = 24, max = Math.max(5, ...data.flatMap(d => [d.a, d.b])), y = (v: number) => (v * (H - B - 8)) / max
  const step = (w - L) / Math.max(1, data.length), bw = Math.max(3, Math.min(13, (step - 8) / 2)), p = at == null ? null : data[at]
  return <div className="chart" ref={ref}><div className="key"><State kind="ok">{a}</State><State kind="info">{b}</State></div>
    {w > 0 && <svg height={H} role="img" aria-label={tx('Günlük {0} ve {1} sayıları', a, b)} onPointerLeave={() => setAt(null)}>
      {[0, Math.round(max / 2), max].map(t => <g key={t}><line className="grid" x1={L} x2={w} y1={H - B - y(t)} y2={H - B - y(t)} /><text x={L - 7} y={H - B - y(t) + 4} textAnchor="end">{t}</text></g>)}
      {data.map((d, i) => {
        const c = L + step * (i + .5)
        return <g key={d.day} onPointerEnter={() => setAt(i)} opacity={at == null || at === i ? 1 : .45}>
          <rect x={c - step / 2} y={0} width={step} height={H} fill="transparent" />
          <rect x={c - bw - 1} width={bw} y={H - B - y(d.a)} height={y(d.a)} rx={2} fill="var(--cobalt)" /><rect x={c + 1} width={bw} y={H - B - y(d.b)} height={y(d.b)} rx={2} fill="var(--turq)" />
          {(i === 0 || i === data.length - 1) && <text x={i ? w : L} textAnchor={i ? 'end' : 'start'} y={H - 4}>{short(d.day)}</text>}</g>
      })}
    </svg>}{p && <div className="tip" style={{ position: 'absolute', left: Math.max(0, Math.min(L + step * at! - 40, w - 150)), top: 26 }}><b>{short(p.day)}</b>{a}: {p.a}<br />{b}: {p.b}</div>}</div>
}

// Görünür çini örgüsü: Selçuklu geometrisinden sekiz kollu yıldız ve haç karoları.
export function Cini() {
  const id = useId().replace(/[^a-z0-9]/gi, '')
  const star = (cx: number, cy: number, r: number) => {
    let s = ''
    for (let i = 0; i < 16; i++) { const a = (Math.PI * i) / 8, q = i % 2 ? r * .765 : r; s += (i ? 'L' : 'M') + (cx + q * Math.cos(a)).toFixed(2) + ' ' + (cy + q * Math.sin(a)).toFixed(2) }
    return s + 'Z'
  }
  const corners = [[0, 0], [132, 0], [0, 132], [132, 132]]
  return <svg aria-hidden="true"><defs>
    <pattern id={id} width="132" height="132" patternUnits="userSpaceOnUse">
      <rect width="132" height="132" fill="#17267f" />
      {corners.map(([x, y], i) => <g key={i}><path d={star(x, y, 66)} fill="#2f55d4" stroke="#8ea4f2" strokeWidth="1.5" /><path d={star(x, y, 34)} fill="#0b8489" stroke="#fff" strokeWidth="1.2" /><path d={star(x, y, 12)} fill="#d8432e" /></g>)}
      <path d={star(66, 66, 25)} fill="none" stroke="#8ea4f2" strokeWidth="1.5" /><path d={star(66, 66, 11)} fill="#fff" />
    </pattern>
    <linearGradient id={id + 'g'} x1="0" y1="0" x2="0" y2="1"><stop offset=".3" stopColor="#17267f" stopOpacity="0" /><stop offset=".82" stopColor="#17267f" /></linearGradient></defs>
    <rect width="100%" height="100%" fill={`url(#${id})`} /><rect width="100%" height="100%" fill={`url(#${id}g)`} /></svg>
}
export const Mark = () => <svg viewBox="0 0 26 26" aria-hidden="true">{[0, 1, 2, 3, 4, 5, 6, 7, 8].map(i => <rect key={i} x={(i % 3) * 9} y={Math.floor(i / 3) * 9} width="8" height="8" rx="1.6" fill={i === 4 ? '#ff7a66' : '#fff'} />)}</svg>

export const LangSwitch = () => <button type="button" className="lang" title={tx('Dil')} aria-label={lang === 'tr' ? 'Switch to English' : 'Türkçeye geç'} onClick={() => setLang(lang === 'tr' ? 'en' : 'tr')}>{lang === 'tr' ? 'EN' : 'TR'}</button>
