import { tx, locale } from './i18n'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useApi, type Row } from './api'
import { Head, PairBars, Tile, Trend, ago, n, useApp, type Kind } from './ui'

// Cihaz demeti: [id, bilgisayar adı, şube, işletim sistemi, bağlantı, politika, yama, risk]
// Kodlar: 0 sağlam, 1 dikkat, 2 kritik, 3 çevrimdışı ya da bilinmiyor.
type Dev = [string, string, string, string, number, number, number, number]
const KINDS: Kind[] = ['ok', 'warn', 'crit', 'off']
const LENS: { k: string; l: string; f: (d: Dev) => number; names: string[] }[] = [
  { k: 'all', l: tx('Genel durum'), f: d => { const w = Math.max(...[d[5], d[6], d[7]].map(x => (x === 3 ? 0 : x))); return w || (d[4] === 3 ? 3 : 0) }, names: [tx('Sağlam'), tx('Dikkat istiyor'), tx('Kritik'), tx('Çevrimdışı')] },
  { k: 'patch', l: tx('Yama'), f: d => d[6], names: [tx('Güncel'), tx('Eksik yama var'), tx('Kritik yama eksik'), tx('Taranmadı')] },
  { k: 'policy', l: tx('Politika'), f: d => d[5], names: [tx('Uyumlu'), tx('Uygulanıyor'), tx('Uyumsuz'), tx('Bilinmiyor')] },
  { k: 'risk', l: tx('Zafiyet ve tehdit'), f: d => d[7], names: [tx('Açık bulunmadı'), tx('Yüksek riskli açık'), tx('Kritik açık ya da tehdit'), tx('Bilinmiyor')] },
  { k: 'conn', l: tx('Bağlantı'), f: d => d[4], names: [tx('Çevrimiçi'), tx('Geciken'), tx('Kopuk'), tx('Çevrimdışı')] },
]
const RANK = [2, 1, 0, 3] // kritik önce, sağlam sonra, çevrimdışı en sonda

// Şubeleri satırlara dizer: aynı satırdaki bloklar eşit yükseklikte olur ve satır genişliği tam dolar.
function layout(sites: { s: Row; k: number }[], total: number) {
  if (sites.reduce((a, x) => a + x.k, 0) <= 150) return [sites.map(x => ({ ...x, cols: Math.min(total, x.k, Math.max(6, Math.ceil(Math.sqrt(x.k * 5)))) }))] // küçük filo: bloklar yan yana akar
  const phone = total < 50, lines: (typeof sites)[] = []
  const all = sites.reduce((a, x) => a + x.k, 0)
  for (let i = 0; i < sites.length;) {
    const big = sites[i].k > all * .12
    const take = phone ? (big ? 1 : 2) : i === 0 ? (sites[0].k > all * .7 ? 1 : 2) : 4
    lines.push(sites.slice(i, i + take)); i += take
  }
  return lines.map(line => {
    const free = total - (line.length - 1) * 2, sum = line.reduce((a, x) => a + x.k, 0), least = 13
    for (let rows = Math.max(1, Math.ceil(sum / free)); ; rows++) {
      const cols = line.map(x => Math.max(least, Math.ceil(x.k / rows))), used = cols.reduce((a, b) => a + b, 0)
      if (used <= free) return line.map((x, i) => ({ ...x, cols: cols[i] + (i ? 0 : Math.min(free - used, 4)) }))
    }
  })
}

function Site({ site, devs, lens, size, step, cols, hover }: { site: Row; devs: Dev[]; lens: (typeof LENS)[0]; size: number; step: number; cols: number; hover: (t: { x: number; y: number; d: Dev; s: number } | null) => void }) {
  const ref = useRef<HTMLCanvasElement>(null), { go } = useApp()
  const list = useMemo(() => devs.map(d => [d, lens.f(d)] as const).sort((a, b) => RANK[a[1]] - RANK[b[1]] || (a[0][1] < b[0][1] ? -1 : 1)), [devs, lens])
  const w = cols * step - (step - size), h = Math.ceil(list.length / cols) * step
  useEffect(() => {
    const draw = () => {
      const c = ref.current!, r = devicePixelRatio || 1, g = c.getContext('2d')!
      const probe = document.createElement('i'); c.parentElement!.append(probe)
      const col = (v: string) => { probe.style.color = `var(${v})`; return getComputedStyle(probe).color }
      const [ok, warn, crit, off, bg] = ['--cobalt', '--ochre', '--coral', '--hollow', '--bg'].map(col); probe.remove()
      c.width = w * r; c.height = h * r; g.scale(r, r)
      list.forEach(([, s], i) => {
        const x = (i % cols) * step, y = Math.floor(i / cols) * step
        g.beginPath(); g.roundRect(x, y, size, size, 2)
        if (s === 3) { g.strokeStyle = off; g.lineWidth = 1.4; g.beginPath(); g.roundRect(x + .7, y + .7, size - 1.4, size - 1.4, 1.6); g.stroke(); return }
        g.fillStyle = [ok, warn, crit][s]
        if (s === 1) { g.globalAlpha = .42; g.fill(); g.globalAlpha = 1; g.save(); g.clip(); g.beginPath(); g.moveTo(x, y); g.lineTo(x + size, y); g.lineTo(x, y + size); g.fill(); g.restore() }
        else g.fill()
        if (s === 2) { g.fillStyle = bg; const q = size * .34; g.fillRect(x + (size - q) / 2, y + (size - q) / 2, q, q) }
      })
    }
    draw()
    const mq = matchMedia('(prefers-color-scheme: dark)'), mo = new MutationObserver(draw)
    mq.addEventListener('change', draw); mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
    return () => { mq.removeEventListener('change', draw); mo.disconnect() }
  }, [list, w, h, cols, size, step])
  const hit = (e: React.PointerEvent | React.MouseEvent) => { const b = ref.current!.getBoundingClientRect(); const k = b.width / w; return list[Math.floor((e.clientY - b.top) / k / step) * cols + Math.floor((e.clientX - b.left) / k / step)] }
  const need = list.filter(x => x[1] === 1 || x[1] === 2).length
  return <div className="site" style={{ width: w }}>
    <button onClick={() => go('cihazlar?site_id=' + site.id)}><b>{site.name}</b><span className="muted">{tx('{0} cihaz', n(list.length))}{need > 0 && tx(', {0} sorunlu', n(need))}</span></button>
    <canvas ref={ref} style={{ width: w, aspectRatio: `${w}/${h}` }} role="img" aria-label={tx('{0}: {1} cihaz, {2} tanesi ilgi istiyor', site.name, list.length, need)}
      onPointerMove={e => { if (e.pointerType !== 'mouse') return; const d = hit(e); hover(d ? { x: e.clientX, y: e.clientY, d: d[0], s: d[1] } : null) }}
      onPointerLeave={() => hover(null)} onClick={e => { const d = hit(e); if (d) go('cihazlar-' + d[0][0]) }} />
  </div>
}

export function Overview() {
  const { can, go } = useApp()
  const fleet = useApi<{ sites: Row[]; devices: Dev[] }>('/reports/fleet', ['endpoint.', 'patch.', 'vuln.', 'edr.'])
  const ov = useApi('/reports/overview', ['itsm.', 'patch.'])
  const [k, setK] = useState('all'), [tip, setTip] = useState<{ x: number; y: number; d: Dev; s: number } | null>(null)
  const box = useRef<HTMLDivElement>(null), [width, setWidth] = useState(0)
  useEffect(() => { const ro = new ResizeObserver(e => setWidth(e[0].contentRect.width)); ro.observe(box.current!); return () => ro.disconnect() }, [])
  const lens = LENS.find(l => l.k === k)!
  const by = useMemo(() => { const m = new Map<string, Dev[]>(); fleet.data?.devices.forEach(d => { const a = m.get(d[2]); if (a) a.push(d); else m.set(d[2], [d]) }); return m }, [fleet.data])
  const cnt = useMemo(() => { const c = [0, 0, 0, 0]; fleet.data?.devices.forEach(d => c[lens.f(d)]++); return c }, [fleet.data, lens])
  const phone = width < 620, count = fleet.data?.devices.length ?? 0
  const size = phone ? (count <= 150 ? 15 : 9) : count <= 150 ? 22 : count <= 600 ? 15 : 11, step = size + (size > 11 ? 4 : phone ? 2 : 3) // küçük filoda karolar büyür
  const lines = useMemo(() => width > 0 && fleet.data ? layout(fleet.data.sites.filter(s => by.has(s.id)).map(s => ({ s, k: by.get(s.id)!.length })).sort((a, b) => b.k - a.k), Math.floor((width + step - size) / step)) : [], [fleet.data, by, width, size, step])
  const total = fleet.data?.devices.length ?? 0, need = cnt[1] + cnt[2]
  const title = !fleet.data ? tx('Filo yükleniyor') : !total ? tx('Henüz kayıtlı cihaz yok') : need ? tx('{0} cihaz ilgi bekliyor', n(need)) : tx('Tüm cihazlar yolunda')
  return <>
    <Head title={title} text={total ? tx('{0} cihazdan {1} tanesi {2}. Bir karoya dokunarak cihaza gidin.', n(total), n(cnt[0]), lens.names[0].toLocaleLowerCase(locale)) : fleet.data ? tx('Kayıt kodu üretip agent kurduğunuzda cihazlar burada karo karo belirir.') : fleet.error}>
      {total > 0 && <div className="seg" role="group" aria-label={tx('Filoya bakış')}>{LENS.map(l => <button key={l.k} aria-pressed={l.k === k} onClick={() => setK(l.k)}>{l.l}</button>)}</div>}
      {fleet.data && !total && <button className="btn primary" onClick={() => go('ayarlar-enroll')}>{tx('Kayıt kodu üret')}</button>}
    </Head>
    <div className={'fleet' + (count <= 150 ? ' few' : '')} ref={box}>{lines.map((line, i) => <div key={i}>{line.map(x => <Site key={x.s.id} site={x.s} devs={by.get(x.s.id)!} lens={lens} size={size} step={step} cols={x.cols} hover={setTip} />)}</div>)}</div>
    {total > 0 && <div className="legend">{[2, 1, 0, 3].map(i => cnt[i] > 0 && <span className="state" key={i}><Tile k={KINDS[i]} />{lens.names[i]} <b>{n(cnt[i])}</b></span>)}</div>}
    {tip && <div className="tip" style={{ left: Math.min(tip.x + 14, innerWidth - 220), top: Math.min(tip.y + 16, innerHeight - 70) }}><b>{tip.d[1]}</b>{lens.names[tip.s]}</div>}
    <div className="cols">
      <Waiting />
      <div style={{ display: 'grid', gap: 44, alignContent: 'start' }}>
        {can('patch.read') && <section><h2>{tx('Yama uyumu')}</h2><p>{tx('Kritik ve yüksek önemdeki yamaların kurulu olduğu cihaz oranı')}</p>{ov.data?.patch_trend?.length ? <Trend data={ov.data.patch_trend} target={95} /> : <div className="empty">{tx('İlk taramadan sonra günlük eğri burada oluşur.')}</div>}</section>}
        {can('itsm.read') && <section><h2>{tx('Destek akışı')}</h2><p>{tx('Son iki haftada açılan ve çözülen talepler')}</p>{ov.data?.ticket_flow?.length ? <PairBars data={ov.data.ticket_flow.map((d: Row) => ({ day: d.day, a: d.opened, b: d.resolved }))} a={tx('Açılan')} b={tx('Çözülen')} /> : <div className="empty">{tx('Henüz talep yok.')}</div>}</section>}
      </div>
    </div>
  </>
}

// Kullanıcının kararını bekleyen işler; yalnızca yetkili olduğu kaynaklar sorulur.
function Waiting() {
  const { can, go } = useApp()
  const inc = useApi(can('siem.read') ? '/siem/incidents?status=new&limit=5' : null, ['siem.'])
  const pam = useApi(can('pam.session.approve') ? '/pam/sessions?state=requested&limit=5' : null, ['pam.'])
  const dep = useApi(can('patch.read') ? '/patch-deployments?status=paused&limit=5' : null, ['patch.'])
  const app = useApi('/approvals?state=pending&limit=5', ['itsm.'])
  const tk = useApi(can('itsm.read') ? '/tickets?sla_state=breached&limit=5' : null, ['itsm.'])
  const items: { k: Kind; t: string; s: string; at: string; go: string }[] = [
    ...(inc.data?.data ?? []).map((r: Row) => ({ k: r.severity === 'critical' || r.severity === 'high' ? 'crit' : 'warn', t: r.title, s: tx('Güvenlik olayı, risk puanı {0}', r.risk_score), at: r.last_seen_at, go: 'olaylar-' + r.id })),
    ...(pam.data?.data ?? []).map((r: Row) => ({ k: 'warn', t: tx('{0} erişim istiyor: {1}', r.requester_email, r.secret_name), s: r.reason, at: r.created_at, go: 'erisim' })),
    ...(dep.data?.data ?? []).map((r: Row) => ({ k: 'warn', t: tx('{0} dağıtımı durdu', r.name), s: tx('{0}. dalgada {1} cihaz başarısız oldu', r.current_wave, n(r.failed)), at: r.updated_at, go: 'yamalar-' + r.id })),
    ...(app.data?.data ?? []).map((r: Row) => ({ k: 'info', t: r.title, s: tx('{0} numaralı talep onayınızı bekliyor', r.ticket_no), at: r.created_at, go: 'talepler-' + r.ticket_id })),
    ...(tk.data?.data ?? []).map((r: Row) => ({ k: 'crit', t: r.title, s: tx('{0} çözüm süresini aştı', r.ticket_no), at: r.due_at, go: 'talepler-' + r.id })),
  ] as any
  return <section><h2>{tx('Kararınızı bekleyenler')}</h2><p>{items.length ? tx('Bir satır açarak doğrudan ilgili kayda gidin') : ''}</p>
    {items.length ? <ul className="todo">{items.map((x, i) => <li key={i}><button onClick={() => go(x.go)}><Tile k={x.k} /><strong>{x.t}</strong><small>{x.s}</small><time>{ago(x.at)}</time></button></li>)}</ul>
      : <div className="empty"><h3>{tx('Bekleyen iş yok')}</h3>{tx('Onay, durmuş dağıtım ya da yeni güvenlik olayı çıktığında burada görünür.')}</div>}</section>
}
