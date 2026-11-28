import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { FileDown, Radar } from 'lucide-react'
import { api } from '../lib/api'
import type { ScanView } from '../lib/types'
import { fmtDateTime, timeAgo } from '../lib/format'
import { Button, Card, EmptyState, ErrorState, PageHeader, PageLoader, ScanStatusBadge, useToast } from '../components/ui'

export default function Scans() {
  const toast = useToast()
  const [downloading, setDownloading] = useState<string | null>(null)
  const q = useQuery({
    queryKey: ['scans'],
    queryFn: () => api.get<ScanView[]>('/api/scans?limit=100'),
    refetchInterval: (query) => (query.state.data?.some((s) => s.status === 'RUNNING' || s.status === 'QUEUED') ? 4000 : 20_000),
  })

  async function pdf(s: ScanView) {
    setDownloading(s.id)
    try { await api.download(`/api/reports/scans/${s.id}.pdf`, 'sfera-scan.pdf') }
    catch (e) { toast('error', e instanceof Error ? e.message : 'Export failed') }
    finally { setDownloading(null) }
  }

  return (
    <div className="fade-up">
      <PageHeader title="Scans" subtitle="Every scan runs asynchronously on the Sfera worker. New, still-open and resolved findings per run." />
      {q.isLoading ? <PageLoader /> : q.error ? <ErrorState error={q.error} retry={() => q.refetch()} /> : q.data!.length === 0 ? (
        <Card><EmptyState icon={<Radar />} title="No scans yet" text="Add a component to a system — the first scan starts automatically." /></Card>
      ) : (
        <Card className="overflow-hidden p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-line bg-panel-2/50 text-left text-[11px] uppercase tracking-wider text-faint">
                <tr>
                  <th className="px-4 py-2.5 font-semibold">Component</th>
                  <th className="px-4 py-2.5 font-semibold">Status</th>
                  <th className="px-4 py-2.5 font-semibold">Queued</th>
                  <th className="px-4 py-2.5 font-semibold">Duration</th>
                  <th className="px-4 py-2.5 font-semibold">Result</th>
                  <th className="px-4 py-2.5 font-semibold">Scanners</th>
                  <th className="px-4 py-2.5" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {q.data!.map((s) => (
                  <tr key={s.id} className="align-top">
                    <td className="px-4 py-3">
                      <div className="font-medium">{s.componentName}</div>
                      <div className="text-[11px] text-faint">{s.systemId ? <Link to={`/systems/${s.systemId}`} className="hover:text-brand-400">{s.systemName}</Link> : s.systemName} · by {s.triggeredBy ?? 'system'}</div>
                    </td>
                    <td className="px-4 py-3"><ScanStatusBadge status={s.status} />
                      {s.errorMessage && <div className="mt-1 max-w-[260px] text-[11px] leading-snug text-orange-500" title={s.errorMessage}>{s.errorMessage.slice(0, 120)}{s.errorMessage.length > 120 ? '…' : ''}</div>}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-muted" title={fmtDateTime(s.queuedAt)}>{timeAgo(s.queuedAt)}</td>
                    <td className="px-4 py-3 font-mono text-xs">{s.durationSeconds != null ? `${s.durationSeconds}s` : '—'}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs">
                      {s.status === 'COMPLETED' ? <>
                        <span className="font-semibold text-orange-500">{s.newFindings} new</span> · <span className="text-muted">{s.updatedFindings} open</span> · <span className="font-semibold text-emerald-500">{s.resolvedFindings} resolved</span>
                      </> : '—'}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex max-w-[340px] flex-wrap gap-1">
                        {(s.scannerSummary ?? '').split(' · ').filter(Boolean).map((part) => {
                          const [name, val] = part.split(':')
                          return <span key={part} className="rounded-md bg-panel-2 px-1.5 py-0.5 font-mono text-[10px] text-muted">{name.toLowerCase()} <b className={val === 'skipped' ? 'text-orange-500' : 'text-fg'}>{val}</b></span>
                        })}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right">
                      {s.status === 'COMPLETED' && (
                        <div className="flex justify-end gap-1">
                          <Link to={`/findings?scanId=${s.id}&status=ALL`}><Button size="sm" variant="ghost">Findings</Button></Link>
                          <Button size="sm" onClick={() => pdf(s)} loading={downloading === s.id}><FileDown className="h-3.5 w-3.5" /> PDF</Button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  )
}
