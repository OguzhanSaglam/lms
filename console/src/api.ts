import { lang, tx } from './i18n'
import { useCallback, useEffect, useRef, useState } from 'react'

export type Row = Record<string, any>
export type Me = { id: string; email: string; name: string; grants: { s: string; i?: string; p: string[] }[] }

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) { super(message); this.status = status }
}

let token = ''
let refreshing: Promise<boolean> | null = null
let onLogout = () => {}
export const setToken = (t: string) => { token = t }
export const getToken = () => token
export const whenLoggedOut = (f: () => void) => { onLogout = f }

// Erişim token'ı yalnızca bellekte tutulur; yenileme token'ı HttpOnly çerezdedir.
export function refresh(): Promise<boolean> {
  refreshing ??= fetch('/api/v1/auth/refresh', { method: 'POST', headers: { 'X-Requested-With': 'lms' } })
    .then(async r => { if (!r.ok) return false; token = (await r.json()).access_token; return true })
    .catch(() => false)
    .finally(() => { refreshing = null })
  return refreshing
}

export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const idem = method === 'POST' ? crypto.randomUUID() : ''
  const send = () => {
    const h: Record<string, string> = { Authorization: 'Bearer ' + token, 'Accept-Language': lang }
    if (idem) h['Idempotency-Key'] = idem
    const form = body instanceof FormData
    if (body !== undefined && !form) h['Content-Type'] = 'application/json'
    return fetch('/api/v1' + path, { method, headers: h, body: form ? body : body === undefined ? undefined : JSON.stringify(body) })
  }
  let r: Response
  try {
    r = await send()
    if (r.status === 401 && token) {
      if (await refresh()) r = await send()
      else { token = ''; onLogout() }
    }
  } catch { throw new ApiError(0, tx('Sunucuya ulaşılamıyor. Bağlantınızı kontrol edip yeniden deneyin.')) }
  if (r.status === 204) return undefined as T
  const data = await r.json().catch(() => null)
  if (!r.ok) throw new ApiError(r.status, data?.detail || data?.title || tx('İstek başarısız oldu (') + r.status + ')')
  return data
}

// Oturum kaydı gibi ikili içerik; token yenileme api() ile aynıdır.
export async function binary(path: string): Promise<ArrayBuffer> {
  const get = () => fetch('/api/v1' + path, { headers: { Authorization: 'Bearer ' + token, 'Accept-Language': lang } })
  let r = await get()
  if (r.status === 401 && await refresh()) r = await get()
  if (!r.ok) throw new ApiError(r.status, (await r.json().catch(() => null))?.detail ?? tx('Kayıt açılamadı'))
  return r.arrayBuffer()
}

export const post = (path: string, body: unknown = {}) => api('POST', path, body)

// ---- Canlı güncellemeler: olay gelince ilgili görünümler yeniden yüklenir ----
const subs = new Set<(topic: string) => void>()
export const ping = (topic: string) => subs.forEach(f => f(topic))
export function connectLive(status: (on: boolean) => void) {
  let stop = false, wait = 1000, timer = 0
  let sock: WebSocket | null = null
  const open = () => {
    if (stop) return
    // Token URL'e yazılmaz; ilk mesajla gönderilir.
    const s = sock = new WebSocket(location.origin.replace(/^http/, 'ws') + '/api/v1/ws')
    s.onopen = () => s.send(JSON.stringify({ token }))
    s.onmessage = m => { const d = JSON.parse(m.data); if (d.type === 'ready') { wait = 1000; status(true) } else ping(d.type) }
    s.onclose = () => {
      status(false)
      if (stop) return
      timer = window.setTimeout(async () => { await refresh(); open() }, wait)
      wait = Math.min(wait * 2, 30000)
    }
  }
  open()
  return () => { stop = true; clearTimeout(timer); sock?.close() }
}

export function useApi<T = any>(path: string | null, topics: string[] = []) {
  const [s, set] = useState<{ data?: T; error?: string; loading: boolean }>({ loading: !!path })
  const seq = useRef(0)
  const load = useCallback(() => {
    if (!path) return
    const n = ++seq.current
    set(p => ({ ...p, loading: true }))
    api<T>('GET', path).then(
      data => { if (n === seq.current) set({ data, loading: false }) },
      e => { if (n === seq.current) set(p => ({ ...p, error: e.message, loading: false })) })
  }, [path])
  useEffect(() => { set({ loading: !!path }); load() }, [load, path])
  const key = topics.join()
  useEffect(() => {
    let t = 0
    const f = (topic: string) => {
      if (topic === '*' || key.split(',').some(k => k && topic.startsWith(k))) { clearTimeout(t); t = window.setTimeout(load, 300) }
    }
    subs.add(f)
    return () => { subs.delete(f); clearTimeout(t) }
  }, [key, load])
  return { ...s, reload: load }
}
