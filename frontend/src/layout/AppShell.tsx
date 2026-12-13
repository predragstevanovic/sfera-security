import { useEffect, useRef, useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { Boxes, Check, ChevronsUpDown, Flag, FlaskConical, LayoutDashboard, LogOut, Moon, Radar, RotateCcw, Settings, ShieldAlert, Sun } from 'lucide-react'
import { resetDemo } from '../lib/demo/db'
import { useAuth } from '../lib/auth'
import { cn } from '../lib/format'
import { Wordmark } from '../components/Brand'
import { useToast } from '../components/ui'

const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/systems', label: 'Systems', icon: Boxes },
  { to: '/findings', label: 'Findings', icon: ShieldAlert },
  { to: '/campaigns', label: 'Campaigns', icon: Flag },
  { to: '/scans', label: 'Scans', icon: Radar },
  { to: '/settings', label: 'Settings', icon: Settings },
]

function useTheme() {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains('dark'))
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
    localStorage.setItem('sfera.theme', dark ? 'dark' : 'light')
  }, [dark])
  return [dark, setDark] as const
}

export default function AppShell() {
  const { session, logout } = useAuth()
  const [dark, setDark] = useTheme()
  const navigate = useNavigate()
  if (!session) return null
  const initials = session.user.fullName.split(' ').map((w) => w[0]).slice(0, 2).join('')

  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r border-line bg-panel/60 px-3 py-5 backdrop-blur md:flex">
        <div className="px-3"><Wordmark /></div>
        <div className="mt-6"><TenantSwitcher /></div>
        <nav className="mt-6 flex flex-col gap-0.5">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end}
              className={({ isActive }) => cn(
                'group relative flex h-10 items-center gap-3 rounded-xl px-3 text-sm font-medium transition',
                isActive ? 'bg-brand-500/12 text-fg' : 'text-muted hover:bg-panel-2 hover:text-fg',
              )}>
              {({ isActive }) => (
                <>
                  {isActive && <span className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r bg-acid" />}
                  <Icon className={cn('h-[18px] w-[18px]', isActive ? 'text-brand-400' : 'text-faint group-hover:text-muted')} />
                  {label}
                </>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="mt-auto flex flex-col gap-3">
          <DemoNotice />
          <div className="flex items-center gap-3 rounded-xl px-2 py-2">
            <div className="flex h-9 w-9 items-center justify-center rounded-full bg-gradient-to-br from-brand-500 to-[#22d3ee] text-xs font-bold text-white">{initials}</div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-medium">{session.user.fullName}</div>
              <div className="truncate text-[11px] text-faint">{session.user.email}</div>
            </div>
            <button onClick={() => setDark(!dark)} className="rounded-lg p-1.5 text-muted hover:bg-panel-2 hover:text-fg" aria-label="Toggle theme">
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <button onClick={() => { logout(); navigate('/login') }} className="rounded-lg p-1.5 text-muted hover:bg-panel-2 hover:text-rose-500" aria-label="Sign out">
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile top bar */}
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-line bg-bg/80 px-4 py-3 backdrop-blur md:hidden">
          <Wordmark compact />
          <div className="flex items-center gap-1">
            <button onClick={() => setDark(!dark)} className="rounded-lg p-2 text-muted" aria-label="Toggle theme">{dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}</button>
            <button onClick={() => { logout(); navigate('/login') }} className="rounded-lg p-2 text-muted" aria-label="Sign out"><LogOut className="h-4 w-4" /></button>
          </div>
        </header>
        <nav className="flex gap-1 overflow-x-auto border-b border-line px-3 py-2 md:hidden">
          {NAV.map(({ to, label, end }) => (
            <NavLink key={to} to={to} end={end} className={({ isActive }) => cn('whitespace-nowrap rounded-lg px-3 py-1.5 text-sm', isActive ? 'bg-brand-500/15 text-fg' : 'text-muted')}>{label}</NavLink>
          ))}
        </nav>
        <div className="border-b border-line px-4 py-2 md:hidden"><TenantSwitcher /></div>
        <div className="border-b border-line px-4 py-2 md:hidden"><DemoNotice /></div>

        <main className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 sm:px-8 sm:py-8">
          <Outlet />
        </main>
      </div>
    </div>
  )
}

function TenantSwitcher() {
  const { session, switchTenant } = useAuth()
  const toast = useToast()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const close = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false)
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [])
  if (!session) return null
  const active = session.activeTenant
  const many = session.tenants.length > 1

  return (
    <div ref={ref} className="relative">
      <button onClick={() => many && setOpen(!open)}
        className={cn('flex w-full items-center gap-3 rounded-xl border border-line bg-panel px-3 py-2.5 text-left transition', many && 'hover:border-brand-500/50')}>
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-brand-500 to-[#22d3ee] font-display text-[11px] font-black text-white">
          {active.name.split(' ').map((w) => w[0]).slice(0, 2).join('')}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-sm font-semibold">{active.name}</div>
          <div className="text-[11px] capitalize text-faint">{active.role.toLowerCase()}</div>
        </div>
        {many && <ChevronsUpDown className="h-4 w-4 text-faint" />}
      </button>
      {open && (
        <div className="card fade-up absolute left-0 right-0 top-full z-40 mt-2 p-1.5">
          <div className="px-2.5 pb-1.5 pt-1 text-[10px] font-semibold uppercase tracking-[0.18em] text-faint">Organizations</div>
          {session.tenants.map((t) => (
            <button key={t.id}
              onClick={async () => {
                setOpen(false)
                if (t.id === active.id) return
                try {
                  await switchTenant(t.id)
                  toast('success', `Switched to ${t.name}`)
                } catch (e) {
                  toast('error', e instanceof Error ? e.message : 'Switch failed')
                }
              }}
              className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-sm hover:bg-panel-2">
              <span className="min-w-0 flex-1 truncate">{t.name}</span>
              <span className="text-[10px] uppercase text-faint">{t.role}</span>
              {t.id === active.id && <Check className="h-3.5 w-3.5 text-acid" />}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

/** Demo build: data lives in this browser; resetting restores the seeded organizations. */
function DemoNotice() {
  const { logout } = useAuth()
  return (
    <div className="rounded-xl border border-dashed border-acid/50 bg-acid/10 px-3 py-2.5 text-[11px] text-muted">
      <div className="flex items-center gap-1.5 font-semibold uppercase tracking-[0.14em] text-lime-700 dark:text-lime-400">
        <FlaskConical className="h-3.5 w-3.5" /> Demo mode
      </div>
      <p className="mt-1">Data is simulated and stored only in this browser.</p>
      <button
        onClick={() => {
          if (!confirm('Reset all demo data to the original state? Your changes in this browser are lost.')) return
          resetDemo()
          logout()
          window.location.assign('/login')
        }}
        className="mt-1.5 inline-flex items-center gap-1 font-medium text-fg hover:text-brand-500">
        <RotateCcw className="h-3 w-3" /> Reset demo data
      </button>
    </div>
  )
}
