import { useMemo, useState } from 'react'
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef, type SortingState } from '@tanstack/react-table'
import { ArrowDown, ArrowUp, Bookmark, ChevronLeft, ChevronRight, Download, Flame, Search, ShieldCheck, Trash2, UserRound, X } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { CampaignView, ComponentView, FindingView, MemberView, Page, SavedViewDto, SystemView, Workflow } from '../lib/types'
import {
  CATEGORIES, COMPONENT_TYPES, PRIORITIES, SCANNERS, SEVERITIES, SLA_STATUSES, WORKFLOWS, cn, componentTypeLabel, fmtDate,
  priorityStyle, scannerLabel, severityColor, slaLabel, statusLabel, workflowLabel,
} from '../lib/format'
import FindingPanel from '../components/FindingPanel'
import { Button, Card, Chip, Drawer, EmptyState, ErrorState, Input, Label, Modal, PageHeader, Select, SeverityBadge, SlaBadge, Spinner, Textarea, useToast } from '../components/ui'

const MULTI = ['severity', 'sla', 'scanner', 'category', 'componentType', 'priority', 'workflow'] as const
const SINGLE = ['componentId', 'systemId', 'q', 'assignee', 'kev', 'campaignId', 'teamId', 'scanId'] as const
type BulkKind = 'ASSIGN' | 'WORKFLOW' | 'CAMPAIGN' | 'ACCEPT_RISK' | 'FALSE_POSITIVE'

export default function Findings() {
  const { canWrite, isAdmin, session } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [params, setParams] = useSearchParams()
  const [selected, setSelected] = useState<FindingView | null>(null)
  const [checked, setChecked] = useState<Set<string>>(new Set())
  const [bulk, setBulk] = useState<BulkKind | null>(null)
  const [saving, setSaving] = useState(false)
  const [qInput, setQInput] = useState(params.get('q') ?? '')
  const page = Number(params.get('page') ?? 0)
  const sorting: SortingState = [{ id: params.get('sort') ?? 'priority', desc: (params.get('dir') ?? 'desc') === 'desc' }]

  const list = (k: string) => params.getAll(k)
  const update = (fn: (p: URLSearchParams) => void) => {
    const next = new URLSearchParams(params)
    fn(next)
    setParams(next, { replace: true })
    setChecked(new Set())
  }
  const toggle = (k: string, v: string) => update((p) => {
    const cur = p.getAll(k)
    p.delete(k)
    ;(cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v]).forEach((x) => p.append(k, x))
    p.delete('page')
  })
  const set = (k: string, v: string | null) => update((p) => {
    if (v) p.set(k, v); else p.delete(k)
    if (k !== 'page') p.delete('page')
  })

  const query = useMemo(() => {
    const p = new URLSearchParams(params)
    if (!p.get('sort')) { p.set('sort', 'priority'); p.set('dir', 'desc') }
    p.set('size', '25')
    return p.toString()
  }, [params])

  const findings = useQuery({ queryKey: ['findings', query], queryFn: () => api.get<Page<FindingView>>(`/api/findings?${query}`), placeholderData: keepPreviousData })
  const components = useQuery({ queryKey: ['components'], queryFn: () => api.get<ComponentView[]>('/api/components') })
  const systems = useQuery({ queryKey: ['systems'], queryFn: () => api.get<SystemView[]>('/api/systems') })
  const campaigns = useQuery({ queryKey: ['campaigns'], queryFn: () => api.get<CampaignView[]>('/api/campaigns') })
  const views = useQuery({ queryKey: ['views'], queryFn: () => api.get<SavedViewDto[]>('/api/views') })

  const items = findings.data?.items ?? []
  const allChecked = items.length > 0 && items.every((f) => checked.has(f.id))

  const columns = useMemo<ColumnDef<FindingView>[]>(() => [
    {
      id: 'select', enableSorting: false,
      header: () => null,
      cell: ({ row }) => (
        <input type="checkbox" aria-label="Select finding" className="h-4 w-4 accent-[var(--color-acid)]" checked={checked.has(row.original.id)}
          onClick={(e) => e.stopPropagation()}
          onChange={() => setChecked((s) => { const n = new Set(s); if (n.has(row.original.id)) n.delete(row.original.id); else n.add(row.original.id); return n })} />
      ),
    },
    {
      id: 'priority', header: 'Priority',
      cell: ({ row }) => (
        <div className="flex items-center gap-1.5">
          <span className={cn('rounded-md px-1.5 py-0.5 font-display text-[11px] font-bold', priorityStyle[row.original.priority])} title={`Risk score ${row.original.priorityScore}/100`}>{row.original.priority}</span>
          {row.original.kev && <span title="CISA Known Exploited Vulnerability"><Flame className="h-4 w-4 text-rose-600" /></span>}
        </div>
      ),
    },
    { id: 'severity', header: 'Severity', cell: ({ row }) => <SeverityBadge severity={row.original.severity} /> },
    {
      id: 'title', header: 'Finding',
      cell: ({ row }) => {
        const f = row.original
        return (
          <div className="min-w-0 max-w-[400px]">
            <div className="truncate font-medium text-fg">{f.title}</div>
            <div className="mt-0.5 truncate text-[11px] text-faint">
              <span className="font-mono">{f.packageName ? `${f.packageName} ${f.installedVersion ?? ''}${f.fixedVersion ? ` → ${f.fixedVersion}` : ''}` : `${f.filePath ?? ''}${f.lineNumber ? `:${f.lineNumber}` : ''}`}</span>
              <span> · {f.componentName}</span>
            </div>
          </div>
        )
      },
    },
    {
      id: 'owner', header: 'Owner', enableSorting: false,
      cell: ({ row }) => (
        <div className="min-w-0 text-xs">
          <div className={cn('truncate', row.original.assigneeName ? 'text-fg' : 'text-faint')}>{row.original.assigneeName ?? 'Unassigned'}</div>
          <div className="truncate text-faint">{row.original.status === 'OPEN' ? workflowLabel[row.original.workflow] : statusLabel[row.original.status]}</div>
        </div>
      ),
    },
    { id: 'scanner', header: 'Tool', cell: ({ row }) => <div className="text-xs"><div className="font-medium">{scannerLabel[row.original.scanner]}</div><div className="text-faint">{row.original.category ?? ''}</div></div> },
    { id: 'dueDate', header: 'Due', cell: ({ row }) => <span className="whitespace-nowrap text-xs">{fmtDate(row.original.dueDate)}</span> },
    { id: 'sla', header: 'SLA', enableSorting: false, cell: ({ row }) => <SlaBadge status={row.original.slaStatus} days={row.original.daysRemaining} /> },
  ], [checked])

  const table = useReactTable({
    data: items, columns, getCoreRowModel: getCoreRowModel(), manualSorting: true, manualPagination: true, state: { sorting },
    onSortingChange: (updater) => {
      const s = (typeof updater === 'function' ? updater(sorting) : updater)[0]
      update((p) => { if (s) { p.set('sort', s.id); p.set('dir', s.desc ? 'desc' : 'asc') } p.delete('page') })
    },
  })

  const totalCount = findings.data?.total ?? 0
  const pages = Math.max(1, Math.ceil(totalCount / 25))
  const activeFilters = MULTI.reduce((n, k) => n + list(k).length, 0) + SINGLE.filter((k) => params.get(k)).length
  const status = params.get('status') ?? 'OPEN'
  const filterQuery = () => { const p = new URLSearchParams(params); p.delete('page'); return p.toString() }

  async function exportCsv() {
    try { await api.download(`/api/findings/export.csv?${filterQuery()}`, 'sfera-findings.csv') }
    catch (e) { toast('error', e instanceof Error ? e.message : 'Export failed') }
  }

  return (
    <div className="fade-up">
      <PageHeader title="Findings" subtitle="Risk-prioritized (severity × exploitation × business impact × SLA), deduplicated across every scanner."
        actions={<>
          <SavedViews views={views.data ?? []} onLoad={(q) => { setParams(new URLSearchParams(q), { replace: true }); setQInput(new URLSearchParams(q).get('q') ?? '') }}
            onSave={() => setSaving(true)} onDelete={async (id) => { await api.del(`/api/views/${id}`); qc.invalidateQueries({ queryKey: ['views'] }) }} />
          <Button onClick={exportCsv}><Download className="h-4 w-4" /> Export CSV</Button>
        </>} />

      <Card className="mb-4 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <form className="relative min-w-[220px] flex-1" onSubmit={(e) => { e.preventDefault(); set('q', qInput.trim() || null) }}>
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
            <Input value={qInput} onChange={(e) => setQInput(e.target.value)} placeholder="Search CVE, rule, package or file… (Enter)" className="pl-9" />
          </form>
          <Select value={params.get('systemId') ?? ''} onChange={(e) => set('systemId', e.target.value || null)} className="w-auto min-w-[150px]">
            <option value="">All systems</option>
            {systems.data?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </Select>
          <Select value={params.get('componentId') ?? ''} onChange={(e) => set('componentId', e.target.value || null)} className="w-auto min-w-[150px]">
            <option value="">All components</option>
            {components.data?.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </Select>
          <Select value={params.get('campaignId') ?? ''} onChange={(e) => set('campaignId', e.target.value || null)} className="w-auto min-w-[150px]">
            <option value="">All campaigns</option>
            {campaigns.data?.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </Select>
          <div className="flex rounded-xl border border-line bg-panel p-0.5 text-xs">
            {(['OPEN', 'EXCEPTIONS', 'RESOLVED', 'ALL'] as const).map((s) => (
              <button key={s} onClick={() => set('status', s === 'OPEN' ? null : s)} className={cn('h-8 rounded-lg px-2.5 font-medium', status === s ? 'bg-panel-2 text-fg' : 'text-muted hover:text-fg')}>
                {s === 'EXCEPTIONS' ? 'Exceptions' : s.charAt(0) + s.slice(1).toLowerCase()}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-4 grid gap-3 xl:grid-cols-2">
          <FilterRow label="Priority">
            {PRIORITIES.map((p) => <Chip key={p} active={list('priority').includes(p)} onClick={() => toggle('priority', p)}>{p}</Chip>)}
            <Chip active={params.get('kev') === 'true'} onClick={() => set('kev', params.get('kev') === 'true' ? null : 'true')} color="#e11d48">Known exploited</Chip>
          </FilterRow>
          <FilterRow label="Owner">
            <Chip active={params.get('assignee') === 'me'} onClick={() => set('assignee', params.get('assignee') === 'me' ? null : 'me')}><UserRound className="h-3 w-3" /> My work</Chip>
            <Chip active={params.get('assignee') === 'none'} onClick={() => set('assignee', params.get('assignee') === 'none' ? null : 'none')}>Unassigned</Chip>
          </FilterRow>
          <FilterRow label="Severity">
            {SEVERITIES.map((s) => <Chip key={s} active={list('severity').includes(s)} onClick={() => toggle('severity', s)} color={severityColor[s]}>{s.charAt(0) + s.slice(1).toLowerCase()}</Chip>)}
          </FilterRow>
          <FilterRow label="SLA status">
            {SLA_STATUSES.map((s) => <Chip key={s} active={list('sla').includes(s)} onClick={() => toggle('sla', s)} color={s === 'BREACHED' ? '#f43f5e' : s === 'AT_RISK' ? '#f97316' : '#10b981'}>{slaLabel[s]}</Chip>)}
          </FilterRow>
          <FilterRow label="Workflow">
            {WORKFLOWS.map((w) => <Chip key={w} active={list('workflow').includes(w)} onClick={() => toggle('workflow', w)}>{workflowLabel[w]}</Chip>)}
          </FilterRow>
          <FilterRow label="Scanner">
            {SCANNERS.map((s) => <Chip key={s} active={list('scanner').includes(s)} onClick={() => toggle('scanner', s)}>{scannerLabel[s]}</Chip>)}
          </FilterRow>
          <FilterRow label="Category">
            {CATEGORIES.map((c) => <Chip key={c} active={list('category').includes(c)} onClick={() => toggle('category', c)}>{c}</Chip>)}
          </FilterRow>
          <FilterRow label="Type">
            {COMPONENT_TYPES.map((c) => <Chip key={c} active={list('componentType').includes(c)} onClick={() => toggle('componentType', c)}>{componentTypeLabel[c]}</Chip>)}
            {activeFilters > 0 && <Button size="sm" variant="ghost" onClick={() => { setQInput(''); update((p) => [...p.keys()].forEach((k) => p.delete(k))) }}><X className="h-3.5 w-3.5" /> Clear {activeFilters}</Button>}
          </FilterRow>
        </div>
      </Card>

      {checked.size > 0 && canWrite && (
        <div className="card fade-up sticky top-3 z-20 mb-3 flex flex-wrap items-center gap-2 border-brand-500/40 px-4 py-2.5">
          <span className="mr-2 text-sm font-semibold">{checked.size} selected</span>
          <Button size="sm" onClick={() => setBulk('ASSIGN')}>Assign</Button>
          <Button size="sm" onClick={() => setBulk('WORKFLOW')}>Set workflow</Button>
          <Button size="sm" onClick={() => setBulk('CAMPAIGN')}>Add to campaign</Button>
          <Button size="sm" onClick={() => setBulk('FALSE_POSITIVE')}>False positive</Button>
          {isAdmin && <Button size="sm" onClick={() => setBulk('ACCEPT_RISK')}>Accept risk</Button>}
          <Button size="sm" variant="ghost" onClick={() => setChecked(new Set())}>Clear</Button>
        </div>
      )}

      <Card className="overflow-hidden p-0">
        <div className="flex items-center justify-between border-b border-line px-5 py-3 text-sm">
          <span className="flex items-center gap-3 text-muted">
            <input type="checkbox" aria-label="Select page" className="h-4 w-4 accent-[var(--color-acid)]" checked={allChecked}
              onChange={() => setChecked(allChecked ? new Set() : new Set(items.map((f) => f.id)))} />
            <b className="font-mono text-fg">{totalCount.toLocaleString()}</b> findings
          </span>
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
                        <th key={h.id} className="px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-wider text-faint">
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
                  <tr key={r.id} onClick={() => setSelected(r.original)} className={cn('cursor-pointer transition hover:bg-panel-2/60', checked.has(r.original.id) && 'bg-brand-500/5')}>
                    {r.getVisibleCells().map((c) => <td key={c.id} className="px-3 py-3 align-middle">{flexRender(c.column.columnDef.cell, c.getContext())}</td>)}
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
        title={selected && <div><div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={selected.severity} /><SlaBadge status={selected.slaStatus} days={selected.daysRemaining} /></div>
          <h2 className="mt-2 text-base font-semibold leading-snug">{selected.title}</h2>
          <div className="mt-1 font-mono text-[11px] text-faint">{selected.ruleId}</div></div>}>
        {selected && <FindingPanel finding={selected} onChange={setSelected} />}
      </Drawer>

      {bulk && <BulkDialog kind={bulk} ids={[...checked]} onClose={() => setBulk(null)}
        onDone={(msg) => { setBulk(null); setChecked(new Set()); toast('success', msg); qc.invalidateQueries() }} meId={session?.user.id} campaigns={campaigns.data ?? []} />}
      {saving && <SaveViewDialog query={filterQuery()} onClose={() => setSaving(false)} onSaved={() => { setSaving(false); qc.invalidateQueries({ queryKey: ['views'] }); toast('success', 'View saved') }} />}
    </div>
  )
}

function FilterRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="w-24 shrink-0 text-[11px] font-semibold uppercase tracking-wider text-faint">{label}</span>
      {children}
    </div>
  )
}

function SavedViews({ views, onLoad, onSave, onDelete }: { views: SavedViewDto[]; onLoad: (q: string) => void; onSave: () => void; onDelete: (id: string) => void }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="relative">
      <Button onClick={() => setOpen(!open)}><Bookmark className="h-4 w-4" /> Views{views.length > 0 && <span className="rounded bg-panel-2 px-1.5 text-[11px]">{views.length}</span>}</Button>
      {open && (
        <div className="card fade-up absolute right-0 top-full z-30 mt-2 w-72 p-1.5" onMouseLeave={() => setOpen(false)}>
          {views.length === 0 && <p className="px-3 py-2 text-xs text-muted">No saved views yet.</p>}
          {views.map((v) => (
            <div key={v.id} className="group flex items-center gap-2 rounded-lg px-2.5 py-2 hover:bg-panel-2">
              <button className="min-w-0 flex-1 truncate text-left text-sm" onClick={() => { onLoad(v.query); setOpen(false) }}>{v.name}</button>
              <button className="text-faint opacity-0 hover:text-rose-500 group-hover:opacity-100" aria-label="Delete view" onClick={() => onDelete(v.id)}><Trash2 className="h-3.5 w-3.5" /></button>
            </div>
          ))}
          <button className="mt-1 w-full rounded-lg border border-dashed border-line px-3 py-2 text-left text-xs font-medium text-brand-500 hover:bg-panel-2" onClick={() => { onSave(); setOpen(false) }}>+ Save current filters as a view</button>
        </div>
      )}
    </div>
  )
}

function SaveViewDialog({ query, onClose, onSaved }: { query: string; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState('')
  return (
    <Modal open onClose={onClose} title="Save view" subtitle="Saves the current filters and sorting. Views are private to you."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!name.trim()}
        onClick={async () => { await api.post('/api/views', { name, query: query || 'status=OPEN' }); onSaved() }}>Save</Button></>}>
      <label><Label>Name</Label><Input autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="P1 known-exploited in payments" /></label>
    </Modal>
  )
}

function BulkDialog({ kind, ids, onClose, onDone, campaigns, meId }: {
  kind: BulkKind; ids: string[]; onClose: () => void; onDone: (msg: string) => void; campaigns: CampaignView[]; meId?: string
}) {
  const toast = useToast()
  const members = useQuery({ queryKey: ['members'], queryFn: () => api.get<MemberView[]>('/api/tenant/members') })
  const [assigneeId, setAssigneeId] = useState(meId ?? '')
  const [workflow, setWorkflow] = useState<Workflow>('IN_PROGRESS')
  const [campaignId, setCampaignId] = useState('')
  const [reason, setReason] = useState('')
  const [expiresOn, setExpiresOn] = useState(() => new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10))
  const [busy, setBusy] = useState(false)
  const needsReason = kind === 'ACCEPT_RISK' || kind === 'FALSE_POSITIVE'
  const title = { ASSIGN: 'Assign owner', WORKFLOW: 'Set workflow', CAMPAIGN: 'Add to campaign', ACCEPT_RISK: 'Accept risk', FALSE_POSITIVE: 'Mark as false positive' }[kind]

  async function run() {
    setBusy(true)
    try {
      const r = await api.post<{ updated: number; skipped: number }>('/api/findings/bulk', { ids, action: kind, assigneeId, workflow, campaignId, reason, expiresOn })
      onDone(`${r.updated} updated${r.skipped ? `, ${r.skipped} skipped` : ''}`)
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Bulk action failed')
    } finally { setBusy(false) }
  }

  return (
    <Modal open onClose={onClose} title={`${title} · ${ids.length} findings`}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={needsReason && reason.trim().length < 3} onClick={run}>Apply</Button></>}>
      <div className="grid gap-3">
        {kind === 'ASSIGN' && <label><Label>Owner</Label><Select value={assigneeId} onChange={(e) => setAssigneeId(e.target.value)}><option value="">Unassigned</option>{members.data?.map((m) => <option key={m.userId} value={m.userId}>{m.fullName}</option>)}</Select></label>}
        {kind === 'WORKFLOW' && <label><Label>Workflow</Label><Select value={workflow} onChange={(e) => setWorkflow(e.target.value as Workflow)}>{WORKFLOWS.map((w) => <option key={w} value={w}>{workflowLabel[w]}</option>)}</Select></label>}
        {kind === 'CAMPAIGN' && <label><Label>Campaign</Label><Select value={campaignId} onChange={(e) => setCampaignId(e.target.value)}><option value="">Remove from campaign</option>{campaigns.filter((c) => c.status === 'ACTIVE').map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</Select></label>}
        {kind === 'ACCEPT_RISK' && <label><Label hint="max 365 days">Expires on</Label><Input type="date" value={expiresOn} onChange={(e) => setExpiresOn(e.target.value)} /></label>}
        {needsReason && <label><Label>Justification</Label><Textarea value={reason} onChange={(e) => setReason(e.target.value)} /></label>}
      </div>
    </Modal>
  )
}
