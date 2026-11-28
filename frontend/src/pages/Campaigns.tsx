import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { CalendarDays, Flag, Pencil, Plus, Target, Trash2, User } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { CampaignView } from '../lib/types'
import { cn, fmtDate } from '../lib/format'
import { Button, Card, EmptyState, ErrorState, Input, Label, Modal, PageHeader, PageLoader, Select, SeverityBar, Textarea, useToast } from '../components/ui'

export default function Campaigns() {
  const { canWrite, isAdmin } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [editing, setEditing] = useState<CampaignView | 'new' | null>(null)
  const q = useQuery({ queryKey: ['campaigns'], queryFn: () => api.get<CampaignView[]>('/api/campaigns') })

  return (
    <div className="fade-up">
      <PageHeader title="Remediation campaigns" subtitle="Group findings into a goal with an owner and a target date, e.g. “Q1 critical dependency clean-up”, and track progress."
        actions={canWrite && <Button variant="primary" onClick={() => setEditing('new')}><Plus className="h-4 w-4" /> New campaign</Button>} />
      {q.isLoading ? <PageLoader /> : q.error ? <ErrorState error={q.error} retry={() => q.refetch()} /> : q.data!.length === 0 ? (
        <Card><EmptyState icon={<Flag />} title="No campaigns yet" text="Create a campaign, then add findings to it from the Findings page (single or bulk)."
          action={canWrite && <Button variant="primary" onClick={() => setEditing('new')}><Plus className="h-4 w-4" /> New campaign</Button>} /></Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {q.data!.map((c) => (
            <Card key={c.id} className="flex flex-col p-5">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <h3 className="truncate text-base font-semibold">{c.name}</h3>
                    <span className={cn('rounded-md px-2 py-0.5 text-[10px] font-semibold uppercase', c.status === 'COMPLETED' ? 'bg-emerald-500/15 text-emerald-600' : c.overdue ? 'bg-rose-500/15 text-rose-600' : 'bg-acid/20 text-lime-700')}>
                      {c.status === 'COMPLETED' ? 'Completed' : c.overdue ? 'Overdue' : 'Active'}
                    </span>
                  </div>
                  {c.description && <p className="mt-1 line-clamp-2 text-sm text-muted">{c.description}</p>}
                </div>
                <div className="relative h-14 w-14 shrink-0">
                  <svg viewBox="0 0 44 44" className="h-full w-full -rotate-90">
                    <circle cx="22" cy="22" r="18" fill="none" stroke="var(--border)" strokeWidth="4" />
                    <circle cx="22" cy="22" r="18" fill="none" stroke="var(--color-acid)" strokeWidth="4" strokeLinecap="round"
                      strokeDasharray={`${(c.progressPct / 100) * 113.1} 113.1`} />
                  </svg>
                  <span className="absolute inset-0 flex items-center justify-center font-display text-xs font-bold">{c.progressPct}%</span>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-3 text-xs text-muted">
                {c.owner && <span className="flex items-center gap-1"><User className="h-3.5 w-3.5" />{c.owner}</span>}
                {c.targetDate && <span className={cn('flex items-center gap-1', c.overdue && 'font-semibold text-rose-600')}><CalendarDays className="h-3.5 w-3.5" />Target {fmtDate(c.targetDate)}</span>}
                <span className="flex items-center gap-1"><Target className="h-3.5 w-3.5" />{c.done} fixed · {c.exceptions} exceptions · {c.open} open of {c.total}</span>
              </div>
              <div className="mt-3"><SeverityBar counts={c.openBySeverity} /></div>

              <div className="mt-4 flex items-center justify-end gap-1 border-t border-line pt-3">
                <Link to={`/findings?campaignId=${c.id}&status=ALL`}><Button size="sm" variant="ghost">Findings</Button></Link>
                {canWrite && <Button size="sm" variant="ghost" onClick={() => setEditing(c)}><Pencil className="h-3.5 w-3.5" /> Edit</Button>}
                {isAdmin && <Button size="sm" variant="ghost" aria-label="Delete campaign" onClick={async () => {
                  if (!confirm(`Delete campaign “${c.name}”? Findings are kept.`)) return
                  await api.del(`/api/campaigns/${c.id}`); qc.invalidateQueries(); toast('success', 'Campaign deleted')
                }}><Trash2 className="h-3.5 w-3.5" /></Button>}
              </div>
            </Card>
          ))}
        </div>
      )}
      {editing && <CampaignForm initial={editing === 'new' ? null : editing} onClose={() => setEditing(null)} />}
    </div>
  )
}

function CampaignForm({ initial, onClose }: { initial: CampaignView | null; onClose: () => void }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [owner, setOwner] = useState(initial?.owner ?? '')
  const [targetDate, setTargetDate] = useState(initial?.targetDate?.slice(0, 10) ?? '')
  const [status, setStatus] = useState(initial?.status ?? 'ACTIVE')
  const [busy, setBusy] = useState(false)
  async function save() {
    setBusy(true)
    try {
      const body = { name, description, owner, targetDate: targetDate || null, status }
      if (initial) await api.put(`/api/campaigns/${initial.id}`, body)
      else await api.post('/api/campaigns', body)
      qc.invalidateQueries({ queryKey: ['campaigns'] })
      toast('success', initial ? 'Campaign updated' : 'Campaign created')
      onClose()
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Save failed')
    } finally { setBusy(false) }
  }
  return (
    <Modal open onClose={onClose} title={initial ? 'Edit campaign' : 'New campaign'}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!name.trim()} onClick={save}>Save</Button></>}>
      <div className="grid gap-3">
        <label><Label>Name</Label><Input autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="Q1 critical dependency clean-up" /></label>
        <label><Label hint="optional">Goal</Label><Textarea value={description} onChange={(e) => setDescription(e.target.value)} placeholder="What does done look like?" /></label>
        <div className="grid grid-cols-2 gap-3">
          <label><Label>Owner</Label><Input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Platform team" /></label>
          <label><Label>Target date</Label><Input type="date" value={targetDate} onChange={(e) => setTargetDate(e.target.value)} /></label>
        </div>
        {initial && <label><Label>Status</Label><Select value={status} onChange={(e) => setStatus(e.target.value as 'ACTIVE' | 'COMPLETED')}><option value="ACTIVE">Active</option><option value="COMPLETED">Completed</option></Select></label>}
      </div>
    </Modal>
  )
}
