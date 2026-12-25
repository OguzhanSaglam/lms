import { tx, locale } from './i18n'
import { Component, StrictMode, useCallback, useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { LayoutGrid, LifeBuoy, LogOut, Menu, MonitorSmartphone, Search, ShieldAlert } from 'lucide-react'
import './styles.css'
import { api, connectLive, post, refresh, setToken, useApi, whenLoggedOut, type Me, type Row } from './api'
import { AppCtx, Cini, LangSwitch, Mark, Palette, Tile, n, useApp, type Kind } from './ui'
import { Overview } from './overview'
import { Devices, Dex, Mobile, Patches, Policies, Software } from './endpoints'
import { Assets, Monitoring, Tickets } from './service'
import { Access, Incidents, Threats, Vulns } from './security'
import { Audit, Reports, Settings } from './admin'
import { PublicSurvey } from './config'

type Page = { k: string; l: string; p?: string; g: string; c: (x: { id?: string; q: Row }) => React.ReactNode }
const PAGES: Page[] = [
  { k: 'genel', l: tx('Genel bakış'), p: 'report.read', g: '', c: () => <Overview /> },
  { k: 'cihazlar', l: tx('Cihazlar'), p: 'endpoint.device.read', g: tx('Uç noktalar'), c: x => <Devices {...x} /> },
  { k: 'politikalar', l: tx('Politikalar'), p: 'endpoint.policy.read', g: tx('Uç noktalar'), c: () => <Policies /> },
  { k: 'yamalar', l: tx('Yamalar'), p: 'patch.read', g: tx('Uç noktalar'), c: x => <Patches {...x} /> },
  { k: 'yazilim', l: tx('Yazılım'), p: 'software.read', g: tx('Uç noktalar'), c: () => <Software /> },
  { k: 'mobil', l: tx('Mobil'), p: 'mdm.read', g: tx('Uç noktalar'), c: () => <Mobile /> },
  { k: 'deneyim', l: tx('Çalışan deneyimi'), p: 'dex.read', g: tx('Uç noktalar'), c: () => <Dex /> },
  { k: 'talepler', l: tx('Destek talepleri'), g: tx('Hizmet'), c: x => <Tickets {...x} /> },
  { k: 'varliklar', l: tx('Varlıklar'), p: 'asset.read', g: tx('Hizmet'), c: () => <Assets /> },
  { k: 'izleme', l: tx('İzleme'), p: 'monitoring.read', g: tx('Hizmet'), c: () => <Monitoring /> },
  { k: 'olaylar', l: tx('Güvenlik olayları'), p: 'siem.read', g: tx('Güvenlik'), c: x => <Incidents {...x} /> },
  { k: 'zafiyetler', l: tx('Zafiyetler'), p: 'vulnerability.read', g: tx('Güvenlik'), c: () => <Vulns /> },
  { k: 'tehditler', l: tx('Tehdit ve veri'), p: 'edr.read', g: tx('Güvenlik'), c: () => <Threats /> },
  { k: 'erisim', l: tx('Ayrıcalıklı erişim'), p: 'pam.read', g: tx('Güvenlik'), c: () => <Access /> },
  { k: 'raporlar', l: tx('Raporlar'), p: 'report.read', g: tx('Yönetim'), c: () => <Reports /> },
  { k: 'denetim', l: tx('Denetim kaydı'), p: 'audit.read', g: tx('Yönetim'), c: () => <Audit /> },
  { k: 'ayarlar', l: tx('Ayarlar'), p: 'identity.read', g: tx('Yönetim'), c: x => <Settings {...x} /> },
]

function Login({ done }: { done: () => void }) {
  const [step, setStep] = useState<Row | null>(null), [err, setErr] = useState(''), [busy, setBusy] = useState(false), cfg = useApi('/auth/config')
  return <div className="login"><div className="cini"><Cini /><h1>{tx('Tüm filonuz tek bakışta')}</h1></div>
    <div className="corner"><LangSwitch /></div>
    <form className="f" onSubmit={async e => {
      e.preventDefault(); setErr(''); setBusy(true)
      const v = Object.fromEntries(new FormData(e.currentTarget)) as Row
      try {
        const r = await api('POST', step ? '/auth/mfa' : '/auth/login', step ? { challenge: step.challenge, code: v.code } : v)
        if (r.access_token) { setToken(r.access_token); done() } else setStep(r)
      } catch (x: any) { setErr(x.message) } finally { setBusy(false) }
    }}>
      <h2 style={{ fontSize: 26 }}>{step ? tx('İki adımlı doğrulama') : tx('Giriş yapın')}</h2>
      {!step ? <>{cfg.data?.oidc && <button type="button" className="btn primary" onClick={() => { location.href = '/api/v1/auth/oidc/start' }}>{tx('Kurumsal hesapla giriş')}</button>}
        <label className="fl">{tx('E-posta')}<input name="email" type="email" autoComplete="username" required /></label>
        <label className="fl">{tx('Parola')}<input name="password" type="password" autoComplete="current-password" required /></label></> : <>
        {step.enroll && <><p className="muted">{tx('Doğrulama uygulamanızda yeni hesap ekleyin ve bu anahtarı girin.')}</p><div className="secret" style={{ fontSize: 16 }}>{step.secret}</div></>}
        <label className="fl">{tx('6 haneli kod')}<input key="code" name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required autoFocus /></label></>}
      {err && <p className="err" role="alert">{err}</p>}
      <button className={'btn' + (cfg.data?.oidc && !step ? '' : ' primary')} disabled={busy}>{step ? tx('Doğrula') : tx('Giriş yap')}</button>
    </form></div>
}

function Jump({ close, pages }: { close: () => void; pages: Page[] }) {
  const { go, can } = useApp(), [q, setQ] = useState(''), [i, setI] = useState(0), [dq, setDq] = useState('')
  useEffect(() => { const t = setTimeout(() => setDq(q.trim()), 200); return () => clearTimeout(t) }, [q])
  const s = dq.length > 1 ? encodeURIComponent(dq) : ''
  const dev = useApi(s && can('endpoint.device.read') ? '/devices?limit=6&search=' + s : null), tk = useApi(s ? '/tickets?limit=5&search=' + s : null)
  const lo = (x: string) => x.toLocaleLowerCase(locale)
  const items = [...pages.filter(p => lo(p.l).includes(lo(q))).map(p => [p.l, p.g || tx('Sayfa'), p.k]), ...(s ? (dev.data?.data ?? []).map((d: Row) => [d.hostname, tx('Cihaz, ') + (d.site_name ?? ''), 'cihazlar-' + d.id]) : []), ...(s ? (tk.data?.data ?? []).map((t: Row) => [t.title, t.ticket_no, 'talepler-' + t.id]) : [])] as string[][]
  const pick = (x?: string[]) => { if (x) { close(); go(x[2]) } }
  return <Palette close={close}><input type="text" value={q} placeholder={tx('Sayfa, cihaz ya da talep ara')} aria-label={tx('Bul ve git')} autoFocus onChange={e => { setQ(e.target.value); setI(0) }} onKeyDown={e => { if (e.key === 'ArrowDown') { e.preventDefault(); setI(Math.min(i + 1, items.length - 1)) } if (e.key === 'ArrowUp') { e.preventDefault(); setI(Math.max(i - 1, 0)) } if (e.key === 'Enter') pick(items[i]) }} />
    <ul>{items.map((x, k) => <li key={x[2]}><button className={k === i ? 'on' : ''} onMouseMove={() => setI(k)} onClick={() => pick(x)}><span>{x[0]}</span><small>{x[1]}</small></button></li>)}{!items.length && <li className="empty" style={{ padding: 16 }}>{tx('Eşleşme yok.')}</li>}</ul></Palette>
}

// Bir sayfadaki beklenmeyen hata bütün konsolu boşaltmasın: yalnızca o sayfa yerine açıklama gösterilir.
class Guard extends Component<{ children: React.ReactNode }, { err?: Error }> {
  state: { err?: Error } = {}
  static getDerivedStateFromError(err: Error) { return { err } }
  render() {
    return this.state.err ? <div className="empty"><h3>{tx('Bu sayfa açılamadı')}</h3>{tx('Beklenmeyen bir hata oluştu. Sayfayı yenileyin; sürerse bu iletiyi yöneticinize gösterin:')} <span className="mono">{this.state.err.message}</span> <button className="link" onClick={() => location.reload()}>{tx('Yenile')}</button></div> : this.props.children
  }
}

function Shell({ me }: { me: Me }) {
  const [hash, setHash] = useState(location.hash.slice(1)), [q, setQ] = useState<Row>({}), [menu, setMenu] = useState(false), [jump, setJump] = useState(false), [live, setLive] = useState(false)
  const [toasts, setToasts] = useState<{ id: number; m: string; k: Kind }[]>([])
  useEffect(() => { const f = () => setHash(location.hash.slice(1)); addEventListener('hashchange', f); return () => removeEventListener('hashchange', f) }, [])
  useEffect(() => connectLive(setLive), [])
  useEffect(() => { const f = (e: KeyboardEvent) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setJump(true) } }; addEventListener('keydown', f); return () => removeEventListener('keydown', f) }, [])
  const can = useCallback((p: string) => me.grants.some(g => g.p.includes('*') || g.p.includes(p)), [me])
  const toast = useCallback((m: string, k: Kind = 'ok') => { const id = Date.now() + Math.random(); setToasts(t => [...t, { id, m, k }]); setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), k === 'crit' ? 7000 : 3500) }, [])
  const go = useCallback((h: string) => { const [path, qs] = h.split('?'); setQ(Object.fromEntries(new URLSearchParams(qs))); setMenu(false); if (location.hash.slice(1).split('-')[0] !== path.split('-')[0]) scrollTo(0, 0); location.hash = path }, [])
  const ctx = useMemo(() => ({ me, can, go, toast }), [me, can, go, toast])
  const pages = PAGES.filter(p => !p.p || can(p.p))
  const [key, ...rest] = (hash || pages[0].k).split('-'), page = pages.find(p => p.k === key) ?? pages[0]
  const inc = useApi(can('siem.read') ? '/siem/incidents?status=new&limit=1&total=true' : null, ['siem.'])
  const count: Row = { olaylar: inc.data?.total }
  const tab = (k: string, l: string, I: typeof Menu) => pages.some(p => p.k === k) && <button aria-current={!menu && page.k === k ? 'page' : undefined} onClick={() => go(k)}><I />{l}</button>
  return <AppCtx value={ctx}><div className="shell">
    <aside className={'rail' + (menu ? ' open' : '')}><div className="brand"><Mark />LMS</div>
      <nav aria-label={tx('Ana gezinme')}>{pages.map((p, i) => <div key={p.k}>{p.g && p.g !== pages[i - 1]?.g && <h3>{p.g}</h3>}<button className="nav" aria-current={p.k === page.k ? 'page' : undefined} onClick={() => go(p.k)}>{p.l}{count[p.k] > 0 && <span className="count">{n(count[p.k])}</span>}</button></div>)}</nav>
      <div className="me"><span title={me.email}>{me.name || me.email}</span><LangSwitch /><button className="icon" aria-label={tx('Çıkış yap')} onClick={async () => { await post('/auth/logout').catch(() => {}); location.reload() }}><LogOut /></button></div></aside>
    <main className="main"><div className="bar"><button className="jump" onClick={() => setJump(true)}><Search />{tx('Bul ve git')}<kbd>Ctrl K</kbd></button>
      <span className="live"><Tile k={live ? 'ok' : 'off'} />{live ? tx('Canlı') : tx('Bağlantı bekleniyor')}</span></div>
      <Guard key={page.k}><div>{page.c({ id: rest.join('-') || undefined, q })}</div></Guard></main>
    <div className="tabbar" role="navigation" aria-label={tx('Hızlı gezinme')}>{tab('genel', tx('Genel'), LayoutGrid)}{tab('cihazlar', tx('Cihazlar'), MonitorSmartphone)}{tab('talepler', tx('Talepler'), LifeBuoy)}{tab('olaylar', tx('Olaylar'), ShieldAlert)}<button aria-expanded={menu} aria-current={menu ? 'page' : undefined} onClick={() => setMenu(!menu)}><Menu />{tx('Menü')}</button></div>
    {jump && <Jump close={() => setJump(false)} pages={pages} />}
    <div className="toasts" role="status">{toasts.map(t => <div className="toast" key={t.id}><Tile k={t.k} />{t.m}</div>)}</div>
  </div></AppCtx>
}

function Root() {
  const [me, setMe] = useState<Me | null | undefined>()
  const load = useCallback(() => api<Me>('GET', '/me').then(setMe, () => setMe(null)), [])
  useEffect(() => { whenLoggedOut(() => setMe(null)); refresh().then(ok => (ok ? load() : setMe(null))) }, [load])
  return me === undefined ? null : me ? <Shell me={me} /> : <Login done={load} />
}
const survey = location.hash.match(/^#anket-(.+)$/)?.[1] // oturum gerektirmeyen anonim anket sayfası
createRoot(document.getElementById('root')!).render(<StrictMode>{survey ? <PublicSurvey token={survey} /> : <Root />}</StrictMode>)
