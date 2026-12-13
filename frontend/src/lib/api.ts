// Demo build: there is no server. Every call is answered by the in-browser demo backend (lib/demo),
// which keeps the same routes, rules and response shapes as the original Sfera API.
import { ApiError } from './errors'
import { handle, type DemoResult } from './demo/server'

export { ApiError }

const TOKEN_KEY = 'sfera.session'

let onUnauthorized: (() => void) | null = null
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}

export function storedToken(): string | null {
  try {
    const raw = localStorage.getItem(TOKEN_KEY)
    return raw ? (JSON.parse(raw).token as string) : null
  } catch {
    return null
  }
}

const latency = () => new Promise((r) => setTimeout(r, 120 + Math.random() * 180))

function call(method: string, path: string, body?: unknown): DemoResult {
  const token = storedToken()
  try {
    return handle(method, path, body, token)
  } catch (e) {
    if (e instanceof ApiError && e.status === 401 && token && !path.startsWith('/api/auth/login')) onUnauthorized?.()
    throw e
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  await latency()
  const res = call(method, path, body)
  if (res.kind === 'json') return structuredClone(res.body) as T
  return res.content as T
}

function saveFile(name: string, type: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body ?? {}),
  put: <T>(path: string, body: unknown) => request<T>('PUT', path, body),
  patch: <T>(path: string, body: unknown) => request<T>('PATCH', path, body),
  del: <T>(path: string, body?: unknown) => request<T>('DELETE', path, body),

  /** "Uploads" source: only file names are read; nothing leaves the browser. Progress is simulated. */
  async upload<T>(path: string, form: FormData, onProgress: (pct: number) => void): Promise<T> {
    for (const pct of [12, 35, 61, 84, 100]) {
      await new Promise((r) => setTimeout(r, 140))
      onProgress(pct)
    }
    const res = call('POST', path, form)
    return (res.kind === 'json' ? res.body : null) as T
  },

  /**
   * CSV exports download directly; reports open as a printable page ("Save as PDF").
   * The work runs synchronously inside the click so the browser allows the new tab.
   */
  async download(path: string, fallbackName: string) {
    const res = call('GET', path)
    if (res.kind !== 'file') throw new ApiError(500, 'Report generation failed')
    if (res.open) {
      const win = window.open('', '_blank')
      if (win) {
        win.document.open()
        win.document.write(res.content)
        win.document.close()
        return
      }
    }
    saveFile(res.name || fallbackName, res.type, res.content)
  },
}

export const SESSION_KEY = TOKEN_KEY
