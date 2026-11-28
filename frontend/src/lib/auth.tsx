import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { api, SESSION_KEY, setUnauthorizedHandler } from './api'
import type { Session } from './types'

interface AuthState {
  session: Session | null
  login: (email: string, password: string, tenantId?: string) => Promise<Session>
  register: (input: { fullName: string; email: string; password: string; organization: string; industry?: string }) => Promise<Session>
  switchTenant: (tenantId: string) => Promise<void>
  logout: () => void
  canWrite: boolean
  isAdmin: boolean
}

const AuthContext = createContext<AuthState | null>(null)

function load(): Session | null {
  try {
    const raw = localStorage.getItem(SESSION_KEY)
    if (!raw) return null
    const s = JSON.parse(raw) as Session
    return new Date(s.expiresAt).getTime() > Date.now() ? s : null
  } catch {
    return null
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(load)
  const qc = useQueryClient()

  const persist = useCallback((s: Session | null) => {
    if (s) localStorage.setItem(SESSION_KEY, JSON.stringify(s))
    else localStorage.removeItem(SESSION_KEY)
    setSession(s)
  }, [])

  const logout = useCallback(() => {
    persist(null)
    qc.clear()
  }, [persist, qc])

  useEffect(() => setUnauthorizedHandler(logout), [logout])

  const value = useMemo<AuthState>(() => ({
    session,
    async login(email, password, tenantId) {
      const s = await api.post<Session>('/api/auth/login', { email, password, tenantId })
      persist(s)
      return s
    },
    async register(input) {
      const s = await api.post<Session>('/api/auth/register', input)
      persist(s)
      return s
    },
    async switchTenant(tenantId) {
      const s = await api.post<Session>('/api/auth/switch-tenant', { tenantId })
      qc.clear()
      persist(s)
    },
    logout,
    canWrite: session?.activeTenant.role !== 'VIEWER',
    isAdmin: session?.activeTenant.role === 'ADMIN',
  }), [session, persist, logout, qc])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider')
  return ctx
}
