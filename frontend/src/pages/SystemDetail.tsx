import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, Database, FileDown, FolderUp, GitBranch, Pencil, Plus, Radar, Trash2, Workflow, AppWindow } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ComponentType, ComponentView, SystemView } from '../lib/types'
import { componentTypeLabel, severityColor, timeAgo, total } from '../lib/format'
import AddComponentModal from '../components/AddComponentModal'
import { SystemFormModal } from './Systems'
import { Button, Card, EmptyState, ErrorState, PageLoader, ScanStatusBadge, SeverityBar, useToast } from '../components/ui'

const typeIcon: Record<ComponentType, React.ReactElement> = {
  APPLICATION: <AppWindow className="h-4 w-4" />, DATABASE: <Database className="h-4 w-4" />, DATA_PIPELINE: <Workflow className="h-4 w-4" />,
}

export default function SystemDetail() {
  const { id = '' } = useParams()
  const { canWrite, isAdmin } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [adding, setAdding] = useState(false)
  const [editing, setEditing] = useState(false)
  const [exporting, setExporting] = useState(false)

  const system = useQuery({ queryKey: ['system', id], queryFn: () => api.get<SystemView>(`/api/systems/${id}`) })
  const comps = useQuery({
    queryKey: ['system-components', id],
    queryFn: () => api.get<ComponentView[]>(`/api/systems/${id}/components`),
    // Poll while any scan is running so status and counts update live.
    refetchInterval: (q) => (q.state.data?.some((c) => c.lastScanStatus === 'RUNNING' || c.lastScanStatus === 'QUEUED') ? 4000 : false),
  })

  const scan = useMutation({
    mutationFn: (componentId: string) => api.post(`/api/components/${componentId}/scans`),
    onSuccess: () => { toast('success', 'Scan queued'); qc.invalidateQueries({ queryKey: ['system-components', id] }) },
    onError: (e) => toast('error', e instanceof Error ? e.message : 'Scan failed to start'),
  })
  const remove = useMutation({
    mutationFn: (componentId: string) => api.del(`/api/components/${componentId}`),
    onSuccess: () => { toast('success', 'Component deleted'); qc.invalidateQueries() },
  })

  if (system.isLoading) return <PageLoader />
  if (system.error || !system.data) return <ErrorState error={system.error} />
  const s = system.data

  async function exportPdf() {
    setExporting(true)
    try { await api.download(`/api/reports/systems/${id}.pdf`, 'sfera-report.pdf') }
    catch (e) { toast('error', e instanceof Error ? e.message : 'Export failed') }
    finally { setExporting(false) }
  }

  return (
    <div className="fade-up">
      <Link to="/systems" className="mb-4 inline-flex items-center gap-1.5 text-xs text-muted hover:text-fg"><ArrowLeft className="h-3.5 w-3.5" /> Systems</Link>

      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="font-display text-[24px] font-bold tracking-tight">{s.name}</h1>
          <p className="mt-1 max-w-2xl text-sm text-muted">{s.description}</p>
          <div className="mt-3 flex flex-wrap gap-2 text-[11px]">
            <span className="rounded-md bg-panel-2 px-2 py-0.5 text-muted">Owner: <b className="text-fg">{s.owner || '—'}</b></span>
            <span className="rounded-md bg-panel-2 px-2 py-0.5 text-muted">Criticality: <b className="text-fg">{s.businessCriticality}</b></span>
            <span className="rounded-md bg-panel-2 px-2 py-0.5 text-muted">Risk score: <b className="text-fg">{s.riskScore}/100</b></span>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {canWrite && <Button variant="ghost" onClick={() => setEditing(true)}><Pencil className="h-4 w-4" /> Edit</Button>}
          <Button variant="acid" size="lg" onClick={exportPdf} loading={exporting}><FileDown className="h-4 w-4" /> Export PDF report</Button>
        </div>
      </div>

      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
        {(['critical', 'high', 'medium', 'low'] as const).map((k) => (
          <Link key={k} to={`/findings?systemId=${id}&severity=${k.toUpperCase()}`}>
            <Card className="p-4 transition hover:border-brand-500/40">
              <div className="text-[11px] uppercase tracking-wider text-faint">{k}</div>
              <div className="mt-1 font-display text-2xl font-bold" style={{ color: severityColor[k.toUpperCase() as 'LOW'] }}>{s.openFindings[k]}</div>
            </Card>
          </Link>
        ))}
        <Link to={`/findings?systemId=${id}&sla=BREACHED`}>
          <Card className="p-4 transition hover:border-rose-500/40">
            <div className="text-[11px] uppercase tracking-wider text-faint">SLA breached</div>
            <div className="mt-1 font-display text-2xl font-bold text-rose-500">{s.breached}</div>
          </Card>
        </Link>
      </div>

      <Card className="p-0">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
          <div>
            <h3 className="font-semibold">Components</h3>
            <p className="text-xs text-muted">Repositories, databases and data pipelines. Adding one starts a scan automatically.</p>
          </div>
          {canWrite && <Button variant="primary" onClick={() => setAdding(true)}><Plus className="h-4 w-4" /> Add component</Button>}
        </div>
        {comps.isLoading ? <PageLoader /> : comps.data!.length === 0 ? (
          <EmptyState icon={<Radar />} title="No components yet" text="Link a GitHub repository or upload a folder — Trivy, Grype, Semgrep, Gitleaks and TruffleHog run right away."
            action={canWrite && <Button variant="primary" onClick={() => setAdding(true)}><Plus className="h-4 w-4" /> Add component</Button>} />
        ) : (
          <div className="divide-y divide-line">
            {comps.data!.map((c) => (
              <div key={c.id} className="grid items-center gap-4 px-5 py-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_150px_auto]">
                <div className="flex min-w-0 items-start gap-3">
                  <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-brand-500/10 text-brand-400">{typeIcon[c.componentType]}</div>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-semibold">{c.name}</span>
                      <span className="rounded bg-panel-2 px-1.5 py-0.5 text-[10px] text-muted">{componentTypeLabel[c.componentType]}</span>
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5 truncate font-mono text-[11px] text-faint">
                      {c.sourceType === 'GITHUB' ? <GitBranch className="h-3 w-3 shrink-0" /> : <FolderUp className="h-3 w-3 shrink-0" />}
                      {c.sourceType === 'GITHUB'
                        ? <a href={c.repositoryUrl ?? '#'} target="_blank" rel="noreferrer" className="truncate hover:text-brand-400">{c.repositoryUrl?.replace('https://', '')}</a>
                        : <span className="truncate">{c.archiveName ?? 'no upload yet'}</span>}
                    </div>
                    {c.detectedStack && <div className="mt-1 text-[11px] text-muted">Detected: {c.detectedStack}</div>}
                  </div>
                </div>
                <div>
                  <div className="mb-1.5 flex justify-between text-[11px] text-muted"><span>{total(c.openFindings)} open</span><span>{c.openFindings.critical} crit · {c.openFindings.high} high</span></div>
                  <SeverityBar counts={c.openFindings} />
                </div>
                <div className="flex flex-col gap-1">
                  <ScanStatusBadge status={c.lastScanStatus} />
                  <span className="text-[11px] text-faint">{c.lastScanAt ? `scanned ${timeAgo(c.lastScanAt)}` : ''}</span>
                </div>
                <div className="flex items-center justify-end gap-1">
                  <Link to={`/findings?componentId=${c.id}`}><Button size="sm" variant="ghost">Findings</Button></Link>
                  {canWrite && (
                    <Button size="sm" variant="secondary" onClick={() => scan.mutate(c.id)}
                      disabled={c.lastScanStatus === 'RUNNING' || c.lastScanStatus === 'QUEUED' || (c.sourceType === 'ARCHIVE' && !c.archiveName)}>
                      <Radar className="h-3.5 w-3.5" /> Scan
                    </Button>
                  )}
                  {isAdmin && (
                    <Button size="sm" variant="ghost" aria-label="Delete component"
                      onClick={() => confirm(`Delete ${c.name} and all its findings?`) && remove.mutate(c.id)}>
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {isAdmin && (
        <div className="mt-8 flex justify-end">
          <Button variant="danger" size="sm" onClick={async () => {
            if (!confirm(`Delete system “${s.name}” with all components and findings?`)) return
            await api.del(`/api/systems/${id}`)
            qc.invalidateQueries()
            navigate('/systems')
          }}><Trash2 className="h-3.5 w-3.5" /> Delete system</Button>
        </div>
      )}

      <AddComponentModal systemId={id} open={adding} onClose={() => setAdding(false)} />
      {editing && <SystemFormModal open onClose={() => setEditing(false)} initial={s} />}
    </div>
  )
}
