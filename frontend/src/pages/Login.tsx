import { useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, Building2, KeyRound, Mail, ShieldCheck, User } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { DemoAccount, Session } from '../lib/types'
import { OrbitalEmblem, Wordmark } from '../components/Brand'
import { Button, Input, Label } from '../components/ui'
import { cn } from '../lib/format'

type Mode = 'login' | 'register' | 'pick'

export default function LoginPage() {
  const { login, register, switchTenant } = useAuth()
  const navigate = useNavigate()
  const [mode, setMode] = useState<Mode>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [fullName, setFullName] = useState('')
  const [organization, setOrganization] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [pending, setPending] = useState<Session | null>(null)

  const demo = useQuery({ queryKey: ['demo-accounts'], queryFn: () => api.get<DemoAccount[]>('/api/auth/demo-accounts'), retry: false })

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      if (mode === 'register') {
        await register({ fullName, email, password, organization })
        navigate('/')
      } else {
        // Keep the login route mounted while the user picks an organization.
        sessionStorage.setItem('sfera.picking', '1')
        const s = await login(email, password)
        if (s.tenants.length > 1) {
          setPending(s)
          setMode('pick')
        } else {
          sessionStorage.removeItem('sfera.picking')
          navigate('/')
        }
      }
    } catch (err) {
      sessionStorage.removeItem('sfera.picking')
      setError(err instanceof Error ? err.message : 'Sign-in failed')
    } finally {
      setBusy(false)
    }
  }

  async function pick(tenantId: string) {
    setBusy(true)
    try {
      if (tenantId !== pending?.activeTenant.id) await switchTenant(tenantId)
      sessionStorage.removeItem('sfera.picking')
      navigate('/')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not open organization')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="relative grid min-h-full overflow-hidden lg:grid-cols-[1.15fr_1fr]">
      {/* ── Left: brand stage with the rotating orbital emblem ── */}
      <section className="relative hidden overflow-hidden border-r border-line bg-[#05070f] text-[#e8ebf5] lg:flex lg:flex-col">
        <div className="grid-bg absolute inset-0 opacity-40" />
        <div className="orb-a absolute -left-24 top-10 h-96 w-96 rounded-full bg-brand-500/25 blur-[110px]" />
        <div className="orb-b absolute -bottom-24 right-0 h-96 w-96 rounded-full bg-[#d4ff3a]/10 blur-[120px]" />

        <div className="relative z-10 flex items-center justify-between px-12 pt-10">
          <Wordmark />
          <span className="rounded-full border border-white/10 px-3 py-1 font-mono text-[10px] tracking-widest text-white/50">ASPM · v1.0</span>
        </div>

        <div className="relative z-10 flex flex-1 items-center justify-center px-10">
          <OrbitalEmblem className="max-w-[min(560px,58vh)] text-white" />
        </div>

        <div className="relative z-10 grid grid-cols-3 gap-px border-t border-white/10 bg-white/10">
          {[
            ['5', 'free scanners', 'Trivy · Grype · Semgrep · Gitleaks · TruffleHog'],
            ['30/60/90/120', 'day SLA clock', 'per severity, per tenant'],
            ['1-click', 'PDF report', 'per system and per scan'],
          ].map(([big, label, hint]) => (
            <div key={label} className="bg-[#05070f] px-8 py-6">
              <div className="font-display text-xl font-black text-[#d4ff3a]">{big}</div>
              <div className="mt-1 text-xs font-semibold uppercase tracking-[0.18em] text-white/80">{label}</div>
              <div className="mt-1 text-[11px] text-white/40">{hint}</div>
            </div>
          ))}
        </div>
      </section>

      {/* ── Right: forms ── */}
      <section className="relative flex flex-col justify-center px-6 py-12 sm:px-12 lg:px-16">
        <div className="mx-auto w-full max-w-[400px]">
          <div className="mb-10 lg:hidden"><Wordmark /></div>

          {mode === 'pick' && pending ? (
            <div className="fade-up">
              <p className="font-mono text-[11px] uppercase tracking-[0.3em] text-brand-400">Welcome back</p>
              <h1 className="mt-2 font-display text-[28px] font-bold leading-tight">Choose an organization</h1>
              <p className="mt-2 text-sm text-muted">{pending.user.fullName}, you are a member of {pending.tenants.length} organizations.</p>
              <div className="mt-8 flex flex-col gap-2.5">
                {pending.tenants.map((t) => (
                  <button key={t.id} disabled={busy} onClick={() => pick(t.id)}
                    className="group card flex items-center gap-4 px-4 py-3.5 text-left transition hover:border-brand-500/60 hover:bg-panel-2">
                    <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-brand-500 to-[#22d3ee] font-display text-sm font-black text-white">
                      {t.name.split(' ').map((w) => w[0]).slice(0, 2).join('')}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-semibold">{t.name}</div>
                      <div className="text-xs text-muted">{t.industry ?? 'Organization'} · {t.role.toLowerCase()}</div>
                    </div>
                    <ArrowRight className="h-4 w-4 text-faint transition group-hover:translate-x-0.5 group-hover:text-brand-400" />
                  </button>
                ))}
              </div>
              <button className="mt-6 text-xs text-muted hover:text-fg" onClick={() => { setMode('login'); setPending(null) }}>← Use a different account</button>
            </div>
          ) : (
            <div className="fade-up">
              <p className="font-mono text-[11px] uppercase tracking-[0.3em] text-brand-400">
                {mode === 'login' ? 'Secure sign-in' : 'Create workspace'}
              </p>
              <h1 className="mt-2 font-display text-[30px] font-bold leading-[1.1]">
                {mode === 'login' ? <>See every risk.<br />Fix what matters.</> : <>Start securing<br />your systems.</>}
              </h1>
              <p className="mt-3 text-sm text-muted">
                {mode === 'login'
                  ? 'Sign in to your Sfera Security workspace.'
                  : 'Your organization gets its own isolated tenant. You become its admin.'}
              </p>

              <div className="mt-7 grid grid-cols-2 rounded-xl border border-line bg-panel p-1 text-sm">
                {(['login', 'register'] as const).map((m) => (
                  <button key={m} type="button" onClick={() => { setMode(m); setError(null) }}
                    className={cn('h-9 rounded-lg font-medium transition', mode === m ? 'bg-panel-2 text-fg shadow-sm' : 'text-muted hover:text-fg')}>
                    {m === 'login' ? 'Sign in' : 'New organization'}
                  </button>
                ))}
              </div>

              <form onSubmit={onSubmit} className="mt-6 flex flex-col gap-4">
                {mode === 'register' && (
                  <>
                    <label><Label>Full name</Label>
                      <IconInput icon={<User />} value={fullName} onChange={setFullName} placeholder="Ana Petrović" autoComplete="name" required />
                    </label>
                    <label><Label>Organization</Label>
                      <IconInput icon={<Building2 />} value={organization} onChange={setOrganization} placeholder="Acme Fintech" required />
                    </label>
                  </>
                )}
                <label><Label>Work email</Label>
                  <IconInput icon={<Mail />} type="email" value={email} onChange={setEmail} placeholder="you@company.com" autoComplete="email" required />
                </label>
                <label><Label hint={mode === 'register' ? 'min. 10 characters' : undefined}>Password</Label>
                  <IconInput icon={<KeyRound />} type="password" value={password} onChange={setPassword} placeholder="••••••••••"
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'} minLength={mode === 'register' ? 10 : undefined} required />
                </label>

                {error && <div role="alert" className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-sm text-rose-500">{error}</div>}

                <Button type="submit" variant="acid" size="lg" loading={busy} className="mt-1 w-full">
                  {mode === 'login' ? 'Sign in' : 'Create organization'} <ArrowRight className="h-4 w-4" />
                </Button>
              </form>

              {mode === 'login' && demo.data && demo.data.length > 0 && (
                <div className="mt-8">
                  <div className="mb-3 flex items-center gap-3 text-[11px] font-medium uppercase tracking-[0.2em] text-faint">
                    <span className="h-px flex-1 bg-line" /> Demo accounts <span className="h-px flex-1 bg-line" />
                  </div>
                  <div className="flex flex-col gap-2">
                    {demo.data.map((d) => (
                      <button key={d.email} type="button" onClick={() => { setEmail(d.email); setPassword(d.password) }}
                        className="flex items-center gap-3 rounded-xl border border-dashed border-line px-3 py-2.5 text-left transition hover:border-brand-500/50 hover:bg-panel">
                        <ShieldCheck className="h-4 w-4 shrink-0 text-brand-400" />
                        <div className="min-w-0">
                          <div className="truncate font-mono text-xs text-fg">{d.email}</div>
                          <div className="text-[11px] text-muted">{d.description}</div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
        <p className="absolute bottom-6 left-0 right-0 text-center text-[11px] text-faint">© {new Date().getFullYear()} Sfera Security · Tenant-isolated · TLS everywhere</p>
      </section>
    </div>
  )
}

function IconInput({ icon, onChange, ...rest }: { icon: React.ReactElement; onChange: (v: string) => void } &
  Omit<React.InputHTMLAttributes<HTMLInputElement>, 'onChange'>) {
  return (
    <div className="relative">
      <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint [&>svg]:h-4 [&>svg]:w-4">{icon}</span>
      <Input {...rest} onChange={(e) => onChange(e.target.value)} className="h-11 pl-10" />
    </div>
  )
}
