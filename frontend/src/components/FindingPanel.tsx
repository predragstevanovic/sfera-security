import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { CalendarClock, CheckCircle2, ExternalLink, Flame, MessageSquare, RotateCcw, ShieldOff, Trash2, Wrench } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ActivityView, CampaignView, FindingView, MemberView, TeamView, Workflow } from '../lib/types'
import { WORKFLOWS, categoryLabel, cn, fmtDate, fmtDateTime, scannerLabel, statusLabel, timeAgo, workflowLabel } from '../lib/format'
import { Button, Input, Label, Modal, Select, Textarea, useToast } from './ui'
import FixDialog from './FixDialog'

/** Everything a remediator does on one finding: ownership, workflow, exceptions, deadline, discussion. */
export default function FindingPanel({ finding, onChange }: { finding: FindingView; onChange: (f: FindingView) => void }) {
  const { canWrite, isAdmin, session } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [dialog, setDialog] = useState<null | 'accept' | 'fp' | 'reopen' | 'due'>(null)
  const [comment, setComment] = useState('')
  const [fixOpen, setFixOpen] = useState(false)
  const f = finding

  const members = useQuery({ queryKey: ['members'], queryFn: () => api.get<MemberView[]>('/api/tenant/members') })
  const teams = useQuery({ queryKey: ['teams'], queryFn: () => api.get<TeamView[]>('/api/teams') })
  const campaigns = useQuery({ queryKey: ['campaigns'], queryFn: () => api.get<CampaignView[]>('/api/campaigns') })
  const activity = useQuery({ queryKey: ['activity', f.id], queryFn: () => api.get<ActivityView[]>(`/api/findings/${f.id}/activity`) })

  async function act<T extends FindingView>(promise: Promise<T>, ok: string) {
    try {
      const updated = await promise
      onChange(updated)
      toast('success', ok)
      qc.invalidateQueries({ queryKey: ['findings'] })
      qc.invalidateQueries({ queryKey: ['activity', f.id] })
      qc.invalidateQueries({ queryKey: ['dashboard'] })
      qc.invalidateQueries({ queryKey: ['campaigns'] })
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Action failed')
    }
  }
  function fixed(updated: FindingView) {
    onChange(updated)
    for (const key of [['findings'], ['activity', f.id], ['dashboard'], ['campaigns']]) qc.invalidateQueries({ queryKey: key })
  }
  const patch = (body: Record<string, string | null>, ok: string) => act(api.patch<FindingView>(`/api/findings/${f.id}`, body), ok)

  async function addComment() {
    if (!comment.trim()) return
    try {
      await api.post(`/api/findings/${f.id}/comments`, { body: comment })
      setComment('')
      qc.invalidateQueries({ queryKey: ['activity', f.id] })
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Comment failed')
    }
  }

  const isOpen = f.status === 'OPEN'
  const isException = f.status === 'ACCEPTED_RISK' || f.status === 'FALSE_POSITIVE'

  return (
    <div className="flex flex-col gap-6">
      {/* Status strip */}
      <div className="grid grid-cols-3 gap-2 text-center">
        <Stat label="Priority" value={<span className="font-display text-lg font-bold">{f.priority} <span className="text-xs font-medium text-faint">· {f.priorityScore}</span></span>} />
        <Stat label="Exploitation" value={f.kev
          ? <span className="inline-flex items-center gap-1 text-sm font-bold text-rose-600"><Flame className="h-4 w-4" />CISA KEV</span>
          : <span className="text-sm text-muted">{f.epss != null ? `EPSS ${(f.epss * 100).toFixed(1)}%` : 'No intel'}</span>} />
        <Stat label="Status" value={<span className={cn('text-sm font-semibold', isException ? 'text-amber-600' : f.status === 'RESOLVED' ? 'text-emerald-600' : 'text-fg')}>{statusLabel[f.status]}</span>} />
      </div>

      {isException && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm">
          <div className="font-semibold text-amber-700 dark:text-amber-400">{statusLabel[f.status]}{f.exceptionExpiresAt ? ` until ${fmtDate(f.exceptionExpiresAt)}` : ''}</div>
          <p className="mt-1 text-fg">{f.statusReason}</p>
          <p className="mt-1 text-xs text-muted">Approved by {f.exceptionApprovedBy ?? '—'}{f.status === 'ACCEPTED_RISK' ? '. The finding reopens automatically when the acceptance expires.' : '. Stays suppressed in future scans.'}</p>
        </div>
      )}

      {f.packageName && f.fixedVersion && isOpen && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm">
          <div className="font-semibold text-emerald-700 dark:text-emerald-400">Remediation</div>
          <p className="mt-1 text-fg">Upgrade <code className="font-mono">{f.packageName}</code> from <code className="font-mono">{f.installedVersion}</code> to <code className="font-mono">{f.fixedVersion}</code>, set the workflow to <b>Ready for retest</b> and re-scan. Sfera resolves it automatically.</p>
        </div>
      )}

      {/* Ownership & workflow */}
      <section className="grid gap-3 sm:grid-cols-2">
        <label><Label>Owner</Label>
          <Select disabled={!canWrite} value={f.assigneeId ?? ''} onChange={(e) => patch({ assigneeId: e.target.value }, 'Owner updated')}>
            <option value="">Unassigned</option>
            {members.data?.map((m) => <option key={m.userId} value={m.userId}>{m.fullName}{m.userId === session?.user.id ? ' (me)' : ''}</option>)}
          </Select>
        </label>
        <label><Label>Team</Label>
          <Select disabled={!canWrite} value={f.teamId ?? ''} onChange={(e) => patch({ teamId: e.target.value }, 'Team updated')}>
            <option value="">{f.teamName && !f.teamId ? `${f.teamName} (from system)` : 'No team'}</option>
            {teams.data?.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </Select>
        </label>
        <label><Label>Workflow</Label>
          <Select disabled={!canWrite || !isOpen} value={f.workflow} onChange={(e) => patch({ workflow: e.target.value as Workflow }, 'Workflow updated')}>
            {WORKFLOWS.map((w) => <option key={w} value={w}>{workflowLabel[w]}</option>)}
          </Select>
        </label>
        <label><Label>Campaign</Label>
          <Select disabled={!canWrite} value={f.campaignId ?? ''} onChange={(e) => patch({ campaignId: e.target.value }, 'Campaign updated')}>
            <option value="">None</option>
            {campaigns.data?.filter((c) => c.status === 'ACTIVE' || c.id === f.campaignId).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </Select>
        </label>
      </section>

      {isOpen && (
        <Button variant="primary" className="w-full" onClick={() => setFixOpen(true)}>
          <Wrench className="h-4 w-4" /> Fix vulnerability
        </Button>
      )}

      {canWrite && (
        <div className="flex flex-wrap gap-2">
          {isOpen && isAdmin && <Button size="sm" onClick={() => setDialog('accept')}><ShieldOff className="h-3.5 w-3.5" /> Accept risk</Button>}
          {isOpen && <Button size="sm" onClick={() => setDialog('fp')}><CheckCircle2 className="h-3.5 w-3.5" /> False positive</Button>}
          {isOpen && isAdmin && <Button size="sm" onClick={() => setDialog('due')}><CalendarClock className="h-3.5 w-3.5" /> Change deadline</Button>}
          {isException && <Button size="sm" onClick={() => setDialog('reopen')}><RotateCcw className="h-3.5 w-3.5" /> Reopen</Button>}
        </div>
      )}

      {/* Facts */}
      <dl className="grid grid-cols-[120px_1fr] gap-x-4 gap-y-2 text-sm">
        <Row k="System">{f.systemName}</Row>
        <Row k="Component">{f.componentName}</Row>
        <Row k="Scanner">{scannerLabel[f.scanner]}{f.category ? ` · ${categoryLabel[f.category]}` : ''}</Row>
        <Row k="Location"><span className="break-all font-mono text-xs">{f.filePath ?? '—'}{f.lineNumber ? `:${f.lineNumber}` : ''}</span></Row>
        {f.packageName && <Row k="Package"><span className="font-mono text-xs">{f.packageName} {f.installedVersion} → <span className="text-emerald-600">{f.fixedVersion ?? 'no fix yet'}</span></span></Row>}
        <Row k="First seen">{fmtDate(f.firstSeenAt)}</Row>
        <Row k="SLA due">{fmtDate(f.dueDate)}{f.dueDateReason && <span className="block text-xs text-muted">Changed: {f.dueDateReason}</span>}</Row>
        {f.resolvedAt && <Row k="Resolved">{fmtDate(f.resolvedAt)}</Row>}
      </dl>

      {f.description && <p className="whitespace-pre-line text-sm leading-relaxed text-muted">{f.description}</p>}
      {f.referenceUrl && /^https?:\/\//.test(f.referenceUrl) && (
        <a href={f.referenceUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-sm text-brand-500 hover:underline">Reference <ExternalLink className="h-3.5 w-3.5" /></a>
      )}

      {/* Timeline */}
      <section>
        <h4 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-faint"><MessageSquare className="h-3.5 w-3.5" /> Activity</h4>
        <ol className="relative flex flex-col gap-3 border-l border-line pl-4">
          {activity.data?.length === 0 && <li className="text-sm text-muted">No activity yet.</li>}
          {activity.data?.map((a) => (
            <li key={a.id} className="group">
              <span className={cn('absolute -left-[5px] mt-1.5 h-2.5 w-2.5 rounded-full border-2 border-panel', a.kind === 'COMMENT' ? 'bg-brand-500' : 'bg-slate-400')} />
              <div className={cn('text-sm', a.kind === 'COMMENT' ? 'rounded-lg bg-panel-2 px-3 py-2 text-fg' : 'text-muted')}>{a.body}</div>
              <div className="mt-0.5 flex items-center gap-2 text-[11px] text-faint" title={fmtDateTime(a.createdAt)}>
                {a.authorEmail ?? 'system'} · {timeAgo(a.createdAt)}
                {a.kind === 'COMMENT' && (isAdmin || a.authorEmail === session?.user.email) && (
                  <button className="opacity-0 transition group-hover:opacity-100 hover:text-rose-500" aria-label="Delete comment"
                    onClick={async () => { await api.del(`/api/findings/${f.id}/comments/${a.id}`); qc.invalidateQueries({ queryKey: ['activity', f.id] }) }}>
                    <Trash2 className="h-3 w-3" />
                  </button>
                )}
              </div>
            </li>
          ))}
        </ol>
        {canWrite && (
          <div className="mt-4 flex flex-col gap-2">
            <Textarea value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Add a comment: root cause, PR link, retest notes…" />
            <div className="flex justify-end"><Button size="sm" variant="primary" disabled={!comment.trim()} onClick={addComment}>Comment</Button></div>
          </div>
        )}
      </section>

      {fixOpen && <FixDialog finding={f} onClose={() => setFixOpen(false)} onFixed={fixed} />}
      <ExceptionDialogs finding={f} dialog={dialog} close={() => setDialog(null)} act={act} />
    </div>
  )
}

function ExceptionDialogs({ finding, dialog, close, act }: {
  finding: FindingView; dialog: null | 'accept' | 'fp' | 'reopen' | 'due'; close: () => void
  act: (p: Promise<FindingView>, ok: string) => Promise<void>
}) {
  const [reason, setReason] = useState('')
  const [date, setDate] = useState(() => new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10))
  const [busy, setBusy] = useState(false)
  const run = async (p: () => Promise<FindingView>, ok: string) => {
    setBusy(true)
    await act(p(), ok)
    setBusy(false)
    setReason('')
    close()
  }
  const titles = { accept: 'Accept risk', fp: 'Mark as false positive', reopen: 'Reopen finding', due: 'Change SLA deadline' } as const
  const subtitles = {
    accept: 'Time-boxed exception approved by you. The SLA pauses and the finding reopens automatically on expiry.',
    fp: 'The finding is suppressed and stays suppressed in future scans (matched by fingerprint).',
    reopen: 'Revoke the exception. The finding becomes open and counts against the SLA again.',
    due: 'Extend or tighten the remediation deadline. The justification is recorded in the audit trail.',
  } as const
  if (!dialog) return null
  return (
    <Modal open onClose={close} title={titles[dialog]} subtitle={subtitles[dialog]}
      footer={<>
        <Button variant="ghost" onClick={close}>Cancel</Button>
        <Button variant="primary" loading={busy} disabled={reason.trim().length < 3} onClick={() => {
          if (dialog === 'accept') run(() => api.post(`/api/findings/${finding.id}/accept-risk`, { reason, expiresOn: date }), 'Risk accepted')
          if (dialog === 'fp') run(() => api.post(`/api/findings/${finding.id}/false-positive`, { reason }), 'Marked as false positive')
          if (dialog === 'reopen') run(() => api.post(`/api/findings/${finding.id}/reopen`, { reason }), 'Finding reopened')
          if (dialog === 'due') run(() => api.put(`/api/findings/${finding.id}/due-date`, { dueOn: date, reason }), 'Deadline changed')
        }}>Confirm</Button>
      </>}>
      <div className="grid gap-3">
        {(dialog === 'accept' || dialog === 'due') && (
          <label><Label hint={dialog === 'accept' ? 'max 365 days' : `currently ${fmtDate(finding.dueDate)}`}>{dialog === 'accept' ? 'Expires on' : 'New deadline'}</Label>
            <Input type="date" value={date} min={new Date(Date.now() + 864e5).toISOString().slice(0, 10)} onChange={(e) => setDate(e.target.value)} />
          </label>
        )}
        <label><Label>Justification</Label>
          <Textarea value={reason} onChange={(e) => setReason(e.target.value)} autoFocus
            placeholder={dialog === 'accept' ? 'Compensating control, business reason, planned fix…' : dialog === 'fp' ? 'Why is this not exploitable?' : 'Reason'} />
        </label>
      </div>
    </Modal>
  )
}

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return <div className="rounded-xl border border-line bg-panel-2/50 px-2 py-2.5"><div className="text-[10px] uppercase tracking-wider text-faint">{label}</div><div className="mt-1">{value}</div></div>
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return <><dt className="text-muted">{k}</dt><dd className="min-w-0 text-fg">{children}</dd></>
}
