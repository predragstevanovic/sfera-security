import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, ArrowUpRight, Clock, Flame, Gauge, ShieldAlert, ShieldOff, Timer, UserRound } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { Dashboard as DashboardData } from '../lib/types'
import { CATEGORIES, SCANNERS, categoryLabel, cn, fmtDate, scannerLabel, severityColor, timeAgo, total } from '../lib/format'
import { Card, CardHeader, ErrorState, PageHeader, PageLoader, ScanStatusBadge, SeverityBar } from '../components/ui'

const tooltipStyle = {
  contentStyle: { background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: 12, fontSize: 12, color: 'var(--text)' },
  labelStyle: { color: 'var(--muted)' },
  cursor: { fill: 'color-mix(in srgb, var(--border) 40%, transparent)' },
}

export default function Dashboard() {
  const { session } = useAuth()
  const q = useQuery({ queryKey: ['dashboard'], queryFn: () => api.get<DashboardData>('/api/dashboard'), refetchInterval: 30_000 })
  if (q.isLoading) return <PageLoader />
  if (q.error || !q.data) return <ErrorState error={q.error} retry={() => q.refetch()} />
  const d = q.data
  const openTotal = total(d.open)

  const slaData = [
    { name: 'Breached', value: d.sla.BREACHED, color: '#f43f5e', key: 'BREACHED' },
    { name: 'At risk', value: d.sla.AT_RISK, color: '#f97316', key: 'AT_RISK' },
    { name: 'On track', value: d.sla.ON_TRACK, color: '#10b981', key: 'ON_TRACK' },
  ]

  return (
    <div className="fade-up">
      <PageHeader
        title="Security posture"
        subtitle={<>{session?.activeTenant.name} · {d.systems} systems · {d.components} components</>}
      />

      {/* KPI strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi icon={<ShieldAlert />} label="Open findings" value={openTotal} hint={`${d.open.critical} critical · ${d.open.high} high`} accent="brand" to="/findings" />
        <Kpi icon={<Clock />} label="SLA breached" value={d.sla.BREACHED} hint={`${d.sla.AT_RISK} more at risk within 7 days`} accent="rose" to="/findings?sla=BREACHED" />
        <Kpi icon={<Gauge />} label="SLA compliance" value={`${d.slaCompliancePct}%`} hint="resolved in SLA, last 90 days" accent="acid" />
        <Kpi icon={<Timer />} label="Mean time to remediate" value={d.mttrDays == null ? '—' : `${d.mttrDays}d`} hint={`${d.resolvedLast30Days} resolved in 30 days`} accent="cyan" />
      </div>

      {/* Remediation focus strip */}
      <div className="mt-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Link to="/findings?priority=P1" className="card group flex items-center gap-4 p-4 transition hover:border-rose-500/40">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-rose-600 font-display text-sm font-bold text-white">P1</span>
          <div><div className="font-display text-2xl font-bold">{d.byPriority.P1}</div><div className="text-[11px] text-muted">fix first · {d.byPriority.P2} more P2</div></div>
        </Link>
        <Link to="/findings?kev=true" className="card group flex items-center gap-4 p-4 transition hover:border-rose-500/40">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-rose-500/12 text-rose-600"><Flame className="h-5 w-5" /></span>
          <div><div className="font-display text-2xl font-bold">{d.kevOpen}</div><div className="text-[11px] text-muted">actively exploited (CISA KEV)</div></div>
        </Link>
        <Link to="/findings?assignee=me" className="card group flex items-center gap-4 p-4 transition hover:border-brand-500/40">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-brand-500/12 text-brand-500"><UserRound className="h-5 w-5" /></span>
          <div><div className="font-display text-2xl font-bold">{d.assignedToMe}</div><div className="text-[11px] text-muted">assigned to me · {d.unassigned} unassigned</div></div>
        </Link>
        <Link to="/findings?status=EXCEPTIONS" className="card group flex items-center gap-4 p-4 transition hover:border-amber-500/40">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-amber-500/15 text-amber-600"><ShieldOff className="h-5 w-5" /></span>
          <div><div className="font-display text-2xl font-bold">{d.acceptedRisk + d.falsePositives}</div><div className="text-[11px] text-muted">{d.acceptedRisk} risk accepted · {d.falsePositives} false positive</div></div>
        </Link>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        {/* Severity mix */}
        <Card className="p-0">
          <CardHeader title="Open by severity" subtitle="Across all systems" />
          <div className="flex flex-col gap-3 px-5 pb-5 pt-4">
            {(['critical', 'high', 'medium', 'low'] as const).map((k) => {
              const sev = k.toUpperCase() as keyof typeof severityColor
              const v = d.open[k]
              return (
                <Link key={k} to={`/findings?severity=${sev}`} className="group">
                  <div className="mb-1.5 flex items-center justify-between text-sm">
                    <span className="flex items-center gap-2 font-medium capitalize text-fg">
                      <span className="h-2.5 w-2.5 rounded-sm" style={{ background: severityColor[sev] }} />{k}
                    </span>
                    <span className="font-mono text-muted group-hover:text-fg">{v}</span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-panel-2">
                    <div className="h-full rounded-full transition-all" style={{ width: `${openTotal ? (v / openTotal) * 100 : 0}%`, background: severityColor[sev] }} />
                  </div>
                </Link>
              )
            })}
          </div>
        </Card>

        {/* Trend */}
        <Card className="p-0 xl:col-span-2">
          <CardHeader title="Remediation trend" subtitle="Last 30 days · new vs. resolved, and the open backlog" />
          <div className="h-[230px] px-2 pb-3 pt-2">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={d.trend} margin={{ left: 0, right: 12, top: 8 }}>
                <defs>
                  <linearGradient id="g-open" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0" stopColor="#7c5cff" stopOpacity={0.35} /><stop offset="1" stopColor="#7c5cff" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="3 3" />
                <XAxis dataKey="date" tickFormatter={(v: string) => v.slice(5)} tickLine={false} axisLine={false} minTickGap={24} />
                <YAxis tickLine={false} axisLine={false} width={36} />
                <Tooltip {...tooltipStyle} />
                <Area type="monotone" dataKey="open" name="Open backlog" stroke="#7c5cff" strokeWidth={2} fill="url(#g-open)" />
                <Area type="monotone" dataKey="opened" name="New" stroke="#f97316" strokeWidth={1.5} fill="transparent" />
                <Area type="monotone" dataKey="resolved" name="Resolved" stroke="#6cc24a" strokeWidth={1.5} fill="transparent" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        {/* SLA donut */}
        <Card className="p-0">
          <CardHeader title="SLA status" subtitle="Open findings vs. remediation deadline" />
          <div className="flex items-center gap-4 px-5 pb-5">
            <div className="relative h-[160px] w-[160px] shrink-0">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={slaData} dataKey="value" innerRadius={52} outerRadius={74} paddingAngle={3} stroke="none" startAngle={90} endAngle={-270}>
                    {slaData.map((s) => <Cell key={s.key} fill={s.color} />)}
                  </Pie>
                  <Tooltip {...tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <span className="font-display text-2xl font-black">{openTotal}</span>
                <span className="text-[10px] uppercase tracking-widest text-faint">open</span>
              </div>
            </div>
            <div className="flex flex-1 flex-col gap-2.5">
              {slaData.map((s) => (
                <Link key={s.key} to={`/findings?sla=${s.key}`} className="flex items-center justify-between rounded-lg px-2 py-1.5 text-sm hover:bg-panel-2">
                  <span className="flex items-center gap-2"><span className="h-2.5 w-2.5 rounded-full" style={{ background: s.color }} />{s.name}</span>
                  <span className="font-mono font-semibold">{s.value}</span>
                </Link>
              ))}
            </div>
          </div>
        </Card>

        {/* By scanner */}
        <Card className="p-0">
          <CardHeader title="By scanner" subtitle="Open findings per free tool" />
          <div className="h-[180px] px-2 pb-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={SCANNERS.map((s) => ({ name: scannerLabel[s], value: d.byScanner[s] ?? 0 }))} layout="vertical" margin={{ left: 8, right: 16 }}>
                <XAxis type="number" hide />
                <YAxis type="category" dataKey="name" tickLine={false} axisLine={false} width={84} />
                <Tooltip {...tooltipStyle} />
                <Bar dataKey="value" name="Open" radius={[0, 6, 6, 0]} fill="#7c5cff" barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        {/* By category */}
        <Card className="p-0">
          <CardHeader title="By category" subtitle="What kind of weakness" />
          <div className="flex flex-col gap-2 px-5 pb-5 pt-3">
            {CATEGORIES.map((c) => {
              const v = d.byCategory[c] ?? 0
              const max = Math.max(1, ...CATEGORIES.map((x) => d.byCategory[x] ?? 0))
              return (
                <Link key={c} to={`/findings?category=${c}`} className="group">
                  <div className="flex items-center justify-between text-[13px]">
                    <span className="text-muted group-hover:text-fg">{categoryLabel[c]}</span>
                    <span className="font-mono text-fg">{v}</span>
                  </div>
                  <div className="mt-1 h-1.5 rounded-full bg-panel-2">
                    <div className="h-full rounded-full bg-gradient-to-r from-brand-500 to-acid" style={{ width: `${(v / max) * 100}%` }} />
                  </div>
                </Link>
              )
            })}
          </div>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <Card className="p-0">
          <CardHeader title="Riskiest systems" subtitle="Risk score 0–100 from severity mix and SLA breaches"
            action={<Link to="/systems" className="text-xs text-brand-400 hover:underline">All systems</Link>} />
          <div className="divide-y divide-line px-5 pb-2 pt-2">
            {d.systemRisk.length === 0 && <p className="py-6 text-center text-sm text-muted">No systems yet.</p>}
            {d.systemRisk.map((s) => (
              <Link key={s.systemId} to={`/systems/${s.systemId}`} className="flex items-center gap-4 py-3 hover:opacity-90">
                <RiskDial score={s.riskScore} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium">{s.name}</span>
                    {s.breached > 0 && <span className="text-[11px] font-semibold text-rose-500">{s.breached} breached</span>}
                  </div>
                  <div className="mt-2"><SeverityBar counts={s.open} /></div>
                </div>
              </Link>
            ))}
          </div>
        </Card>

        <Card className="p-0">
          <CardHeader title="Recent scans" subtitle="Started automatically on link / upload"
            action={<Link to="/scans" className="text-xs text-brand-400 hover:underline">All scans</Link>} />
          <div className="divide-y divide-line px-5 pb-2 pt-2">
            {d.recentScans.length === 0 && <p className="py-6 text-center text-sm text-muted">No scans yet.</p>}
            {d.recentScans.map((s) => (
              <div key={s.id} className="flex items-center gap-3 py-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-panel-2 text-brand-400"><Activity className="h-4 w-4" /></div>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-medium">{s.componentName} <span className="text-faint">· {s.systemName}</span></div>
                  <div className="text-[11px] text-faint">{timeAgo(s.queuedAt)} · {s.newFindings} new · {s.resolvedFindings} resolved</div>
                </div>
                <ScanStatusBadge status={s.status} />
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card className="mt-4 p-0">
        <CardHeader title="Components needing attention" subtitle="Weighted by severity and SLA breaches" />
        <div className="overflow-x-auto px-5 pb-4 pt-3">
          <table className="w-full text-sm">
            <thead className="text-left text-[11px] uppercase tracking-wider text-faint">
              <tr><th className="pb-2 font-medium">Component</th><th className="pb-2 font-medium">System</th><th className="pb-2 font-medium">Crit</th><th className="pb-2 font-medium">High</th><th className="pb-2 font-medium">Med</th><th className="pb-2 font-medium">Low</th><th className="pb-2 font-medium">Breached</th><th /></tr>
            </thead>
            <tbody className="divide-y divide-line">
              {d.topComponents.map((c) => (
                <tr key={c.componentId}>
                  <td className="py-2.5 font-medium">{c.componentName}</td>
                  <td className="py-2.5 text-muted">{c.systemName}</td>
                  <td className="py-2.5 font-mono" style={{ color: severityColor.CRITICAL }}>{c.open.critical}</td>
                  <td className="py-2.5 font-mono" style={{ color: severityColor.HIGH }}>{c.open.high}</td>
                  <td className="py-2.5 font-mono" style={{ color: severityColor.MEDIUM }}>{c.open.medium}</td>
                  <td className="py-2.5 font-mono" style={{ color: severityColor.LOW }}>{c.open.low}</td>
                  <td className={cn('py-2.5 font-mono', c.breached > 0 ? 'text-rose-500' : 'text-faint')}>{c.breached}</td>
                  <td className="py-2.5 text-right">
                    <Link to={`/findings?componentId=${c.componentId}`} className="inline-flex items-center gap-1 text-xs text-brand-400 hover:underline">Findings <ArrowUpRight className="h-3 w-3" /></Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-3 text-[11px] text-faint">Updated {fmtDate(new Date().toISOString())} · refreshes every 30 seconds</p>
        </div>
      </Card>
    </div>
  )
}

function Kpi({ icon, label, value, hint, accent, to }: { icon: React.ReactElement; label: string; value: React.ReactNode; hint: string; accent: 'brand' | 'rose' | 'acid' | 'cyan'; to?: string }) {
  const color = { brand: 'text-brand-400 bg-brand-500/12', rose: 'text-rose-500 bg-rose-500/12', acid: 'text-acid bg-acid/10', cyan: 'text-cyan-400 bg-cyan-400/10' }[accent]
  const body = (
    <Card className="group relative h-full overflow-hidden p-5 transition hover:border-brand-500/40">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-muted">{label}</span>
        <span className={cn('flex h-8 w-8 items-center justify-center rounded-lg [&>svg]:h-4 [&>svg]:w-4', color)}>{icon}</span>
      </div>
      <div className="mt-3 font-display text-[30px] font-bold leading-none tracking-tight">{value}</div>
      <div className="mt-2 text-[11px] text-faint">{hint}</div>
    </Card>
  )
  return to ? <Link to={to}>{body}</Link> : body
}

function RiskDial({ score }: { score: number }) {
  const color = score >= 70 ? '#f43f5e' : score >= 40 ? '#f97316' : score >= 15 ? '#eab308' : '#10b981'
  const c = 2 * Math.PI * 18
  return (
    <div className="relative h-12 w-12 shrink-0">
      <svg viewBox="0 0 44 44" className="h-full w-full -rotate-90">
        <circle cx="22" cy="22" r="18" fill="none" stroke="var(--border)" strokeWidth="4" />
        <circle cx="22" cy="22" r="18" fill="none" stroke={color} strokeWidth="4" strokeDasharray={`${(score / 100) * c} ${c}`} strokeLinecap="round" />
      </svg>
      <span className="absolute inset-0 flex items-center justify-center font-mono text-xs font-semibold">{score}</span>
    </div>
  )
}
