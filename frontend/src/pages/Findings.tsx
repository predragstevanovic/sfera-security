import { useMemo, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef, type SortingState } from '@tanstack/react-table'
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, ExternalLink, Search, ShieldCheck, X } from 'lucide-react'
import { api } from '../lib/api'
import type { ComponentView, FindingView, Page, SystemView } from '../lib/types'
import { CATEGORIES, COMPONENT_TYPES, SCANNERS, SEVERITIES, SLA_STATUSES, categoryLabel, cn, componentTypeLabel, fmtDate, scannerLabel, severityColor, slaLabel } from '../lib/format'
import { Button, Card, Chip, Drawer, EmptyState, ErrorState, Input, PageHeader, Select, SeverityBadge, SlaBadge, Spinner } from '../components/ui'

const MULTI = ['severity', 'sla', 'scanner', 'category', 'componentType'] as const

export default function Findings() {
  const [params, setParams] = useSearchParams()
  const [selected, setSelected] = useState<FindingView | null>(null)
  const [qInput, setQInput] = useState(params.get('q') ?? '')
  const page = Number(params.get('page') ?? 0)
  const sorting: SortingState = [{ id: params.get('sort') ?? 'dueDate', desc: params.get('dir') === 'desc' }]

  const list = (k: string) => params.getAll(k)
  const toggle = (k: string, v: string) => {
    const next = new URLSearchParams(params)
    const cur = next.getAll(k)
    next.delete(k)
    ;(cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v]).forEach((x) => next.append(k, x))
    next.delete('page')
    setParams(next, { replace: true })
  }
  const set = (k: string, v: string | null) => {
    const next = new URLSearchParams(params)
    if (v) next.set(k, v); else next.delete(k)
    if (k !== 'page') next.delete('page')
    setParams(next, { replace: true })
  }

  const query = useMemo(() => {
    const p = new URLSearchParams(params)
    if (!p.get('status')) p.set('status', 'OPEN')
    p.set('size', '25')
    return p.toString()
  }, [params])

  const findings = useQuery({
    queryKey: ['findings', query],
    queryFn: () => api.get<Page<FindingView>>(`/api/findings?${query}`),
    placeholderData: keepPreviousData,
  })
  const components = useQuery({ queryKey: ['components'], queryFn: () => api.get<ComponentView[]>('/api/components') })
  const systems = useQuery({ queryKey: ['systems'], queryFn: () => api.get<SystemView[]>('/api/systems') })

  const columns = useMemo<ColumnDef<FindingView>[]>(() => [
    { id: 'severity', header: 'Severity', cell: ({ row }) => <SeverityBadge severity={row.original.severity} /> },
    {
      id: 'title', header: 'Finding',
      cell: ({ row }) => {
        const f = row.original
        return (
          <div className="min-w-0 max-w-[440px]">
            <div className="truncate font-medium text-fg">{f.title}</div>
            <div className="mt-0.5 truncate font-mono text-[11px] text-faint">
              {f.packageName ? `${f.packageName} ${f.installedVersion ?? ''}${f.fixedVersion ? ` → ${f.fixedVersion}` : ''}` : `${f.filePath ?? ''}${f.lineNumber ? `:${f.lineNumber}` : ''}`}
            </div>
          </div>
        )
      },
    },
    { id: 'component', header: 'Component', enableSorting: false, cell: ({ row }) => <div className="min-w-0"><div className="truncate text-sm">{row.original.componentName}</div><div className="truncate text-[11px] text-faint">{row.original.systemName}</div></div> },
    { id: 'scanner', header: 'Tool', cell: ({ row }) => <div className="text-xs"><div className="font-medium">{scannerLabel[row.original.scanner]}</div><div className="text-faint">{row.original.category ?? ''}</div></div> },
    { id: 'firstSeenAt', header: 'First seen', cell: ({ row }) => <span className="whitespace-nowrap text-xs text-muted">{fmtDate(row.original.firstSeenAt)}</span> },
    { id: 'dueDate', header: 'Due', cell: ({ row }) => <span className="whitespace-nowrap text-xs">{fmtDate(row.original.dueDate)}</span> },
    { id: 'sla', header: 'SLA', enableSorting: false, cell: ({ row }) => <SlaBadge status={row.original.slaStatus} days={row.original.daysRemaining} /> },
  ], [])

  const table = useReactTable({
    data: findings.data?.items ?? [],
    columns,
    getCoreRowModel: getCoreRowModel(),
    manualSorting: true,
    manualPagination: true,
    state: { sorting },
    onSortingChange: (updater) => {
      const next = typeof updater === 'function' ? updater(sorting) : updater
      const s = next[0]
      const p = new URLSearchParams(params)
      if (s) { p.set('sort', s.id); p.set('dir', s.desc ? 'desc' : 'asc') }
      p.delete('page')
      setParams(p, { replace: true })
    },
  })

  const totalCount = findings.data?.total ?? 0
  const pages = Math.max(1, Math.ceil(totalCount / 25))
  const activeFilters = MULTI.reduce((n, k) => n + list(k).length, 0) + (params.get('componentId') ? 1 : 0) + (params.get('systemId') ? 1 : 0) + (params.get('q') ? 1 : 0)
  const status = params.get('status') ?? 'OPEN'

  return (
    <div className="fade-up">
      <PageHeader title="Findings" subtitle="Deduplicated results of every scanner, prioritized by severity and SLA deadline." />

      <Card className="mb-4 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <form className="relative min-w-[240px] flex-1" onSubmit={(e) => { e.preventDefault(); set('q', qInput.trim() || null) }}>
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
            <Input value={qInput} onChange={(e) => setQInput(e.target.value)} placeholder="Search CVE, rule, package or file… (Enter)" className="pl-9" />
          </form>
          <Select value={params.get('systemId') ?? ''} onChange={(e) => set('systemId', e.target.value || null)} className="w-auto min-w-[170px]">
            <option value="">All systems</option>
            {systems.data?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </Select>
          <Select value={params.get('componentId') ?? ''} onChange={(e) => set('componentId', e.target.value || null)} className="w-auto min-w-[170px]">
            <option value="">All components</option>
            {components.data?.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </Select>
          <div className="flex rounded-xl border border-line bg-panel p-0.5 text-xs">
            {(['OPEN', 'RESOLVED', 'ALL'] as const).map((s) => (
              <button key={s} onClick={() => set('status', s === 'OPEN' ? null : s)}
                className={cn('h-8 rounded-lg px-3 font-medium', status === s ? 'bg-panel-2 text-fg' : 'text-muted hover:text-fg')}>
                {s.charAt(0) + s.slice(1).toLowerCase()}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-4 grid gap-3 lg:grid-cols-2">
          <FilterRow label="Severity">
            {SEVERITIES.map((s) => <Chip key={s} active={list('severity').includes(s)} onClick={() => toggle('severity', s)} color={severityColor[s]}>{s.charAt(0) + s.slice(1).toLowerCase()}</Chip>)}
          </FilterRow>
          <FilterRow label="SLA status">
            {SLA_STATUSES.map((s) => <Chip key={s} active={list('sla').includes(s)} onClick={() => toggle('sla', s)}
              color={s === 'BREACHED' ? '#f43f5e' : s === 'AT_RISK' ? '#f97316' : '#10b981'}>{slaLabel[s]}</Chip>)}
          </FilterRow>
          <FilterRow label="Scanner">
            {SCANNERS.map((s) => <Chip key={s} active={list('scanner').includes(s)} onClick={() => toggle('scanner', s)}>{scannerLabel[s]}</Chip>)}
          </FilterRow>
          <FilterRow label="Category">
            {CATEGORIES.map((c) => <Chip key={c} active={list('category').includes(c)} onClick={() => toggle('category', c)}>{c}</Chip>)}
          </FilterRow>
          <FilterRow label="Component type">
            {COMPONENT_TYPES.map((c) => <Chip key={c} active={list('componentType').includes(c)} onClick={() => toggle('componentType', c)}>{componentTypeLabel[c]}</Chip>)}
          </FilterRow>
          {activeFilters > 0 && (
            <div className="flex items-center lg:justify-end">
              <Button size="sm" variant="ghost" onClick={() => { setQInput(''); setParams(new URLSearchParams(), { replace: true }) }}><X className="h-3.5 w-3.5" /> Clear {activeFilters} filter{activeFilters > 1 ? 's' : ''}</Button>
            </div>
          )}
        </div>
      </Card>

      <Card className="overflow-hidden p-0">
        <div className="flex items-center justify-between border-b border-line px-5 py-3 text-sm">
          <span className="text-muted"><b className="font-mono text-fg">{totalCount.toLocaleString()}</b> findings</span>
          {findings.isFetching && <Spinner className="h-4 w-4" />}
        </div>
        {findings.error ? <div className="p-5"><ErrorState error={findings.error} retry={() => findings.refetch()} /></div> : totalCount === 0 && !findings.isLoading ? (
          <EmptyState icon={<ShieldCheck />} title="No findings match" text="Nothing to fix for this filter. Adjust the filters or run a new scan." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                {table.getHeaderGroups().map((hg) => (
                  <tr key={hg.id} className="border-b border-line bg-panel-2/50">
                    {hg.headers.map((h) => {
                      const sortable = h.column.getCanSort()
                      const sorted = h.column.getIsSorted()
                      return (
                        <th key={h.id} className="px-4 py-2.5 text-left text-[11px] font-semibold uppercase tracking-wider text-faint">
                          <button disabled={!sortable} onClick={h.column.getToggleSortingHandler()} className={cn('inline-flex items-center gap-1', sortable && 'hover:text-fg')}>
                            {flexRender(h.column.columnDef.header, h.getContext())}
                            {sorted === 'asc' && <ArrowUp className="h-3 w-3" />}{sorted === 'desc' && <ArrowDown className="h-3 w-3" />}
                          </button>
                        </th>
                      )
                    })}
                  </tr>
                ))}
              </thead>
              <tbody className="divide-y divide-line">
                {table.getRowModel().rows.map((r) => (
                  <tr key={r.id} onClick={() => setSelected(r.original)} className="cursor-pointer transition hover:bg-panel-2/60">
                    {r.getVisibleCells().map((c) => <td key={c.id} className="px-4 py-3 align-middle">{flexRender(c.column.columnDef.cell, c.getContext())}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex items-center justify-between border-t border-line px-5 py-3 text-xs text-muted">
          <span>Page {page + 1} of {pages}</span>
          <div className="flex gap-2">
            <Button size="sm" disabled={page === 0} onClick={() => set('page', String(page - 1))}><ChevronLeft className="h-3.5 w-3.5" /> Prev</Button>
            <Button size="sm" disabled={page + 1 >= pages} onClick={() => set('page', String(page + 1))}>Next <ChevronRight className="h-3.5 w-3.5" /></Button>
          </div>
        </div>
      </Card>

      <Drawer open={!!selected} onClose={() => setSelected(null)}
        title={selected && <div><div className="flex items-center gap-2"><SeverityBadge severity={selected.severity} /><SlaBadge status={selected.slaStatus} days={selected.daysRemaining} /></div>
          <h2 className="mt-2 text-base font-semibold leading-snug">{selected.title}</h2>
          <div className="mt-1 font-mono text-[11px] text-faint">{selected.ruleId}</div></div>}>
        {selected && <FindingDetail f={selected} />}
      </Drawer>
    </div>
  )
}

function FilterRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="w-28 shrink-0 text-[11px] font-semibold uppercase tracking-wider text-faint">{label}</span>
      {children}
    </div>
  )
}

function FindingDetail({ f }: { f: FindingView }) {
  const rows: [string, React.ReactNode][] = [
    ['System', f.systemName], ['Component', f.componentName],
    ['Scanner', `${scannerLabel[f.scanner]}${f.category ? ` · ${categoryLabel[f.category]}` : ''}`],
    ['Location', <span className="font-mono text-xs break-all">{f.filePath ?? '—'}{f.lineNumber ? `:${f.lineNumber}` : ''}</span>],
    ...(f.packageName ? [['Package', <span className="font-mono text-xs">{f.packageName}</span>] as [string, React.ReactNode],
      ['Installed', <span className="font-mono text-xs">{f.installedVersion ?? '—'}</span>] as [string, React.ReactNode],
      ['Fixed in', <span className="font-mono text-xs text-emerald-500">{f.fixedVersion ?? 'no fix yet'}</span>] as [string, React.ReactNode]] : []),
    ['Status', f.status], ['First seen', fmtDate(f.firstSeenAt)], ['Last seen', fmtDate(f.lastSeenAt)],
    ['SLA due', fmtDate(f.dueDate)], ...(f.resolvedAt ? [['Resolved', fmtDate(f.resolvedAt)] as [string, React.ReactNode]] : []),
  ]
  return (
    <div className="flex flex-col gap-6">
      {f.packageName && f.fixedVersion && f.status === 'OPEN' && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm">
          <div className="font-semibold text-emerald-500">Remediation</div>
          <p className="mt-1 text-fg">Upgrade <code className="font-mono">{f.packageName}</code> from <code className="font-mono">{f.installedVersion}</code> to <code className="font-mono">{f.fixedVersion}</code> or later, then re-scan. Sfera resolves the finding automatically.</p>
        </div>
      )}
      <dl className="grid grid-cols-[120px_1fr] gap-x-4 gap-y-2.5 text-sm">
        {rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 text-fg">{v}</dd></div>)}
      </dl>
      {f.description && (
        <div>
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-faint">Description</h4>
          <p className="whitespace-pre-line text-sm leading-relaxed text-muted">{f.description}</p>
        </div>
      )}
      {f.referenceUrl && /^https?:\/\//.test(f.referenceUrl) && (
        <a href={f.referenceUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-sm text-brand-400 hover:underline">
          Reference <ExternalLink className="h-3.5 w-3.5" />
        </a>
      )}
    </div>
  )
}
