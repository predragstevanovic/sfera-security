import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Boxes, Plus, User } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { Criticality, SystemView, TeamView } from '../lib/types'
import { cn, total } from '../lib/format'
import { Button, Card, EmptyState, ErrorState, Input, Label, Modal, PageHeader, PageLoader, Select, SeverityBar, Textarea, useToast } from '../components/ui'

const critColor: Record<Criticality, string> = {
  CRITICAL: 'text-rose-500 bg-rose-500/10', HIGH: 'text-orange-500 bg-orange-500/10',
  MEDIUM: 'text-yellow-500 bg-yellow-500/10', LOW: 'text-sky-500 bg-sky-500/10',
}

export default function Systems() {
  const { canWrite } = useAuth()
  const [creating, setCreating] = useState(false)
  const q = useQuery({ queryKey: ['systems'], queryFn: () => api.get<SystemView[]>('/api/systems') })

  return (
    <div className="fade-up">
      <PageHeader title="Systems" subtitle="Applications and products of your organization, each made of components."
        actions={canWrite && <Button variant="primary" onClick={() => setCreating(true)}><Plus className="h-4 w-4" /> New system</Button>} />
      {q.isLoading ? <PageLoader /> : q.error ? <ErrorState error={q.error} retry={() => q.refetch()} /> : q.data!.length === 0 ? (
        <Card><EmptyState icon={<Boxes />} title="No systems yet" text="Create a system, then link GitHub repositories or upload code. Scans start automatically."
          action={canWrite && <Button variant="primary" onClick={() => setCreating(true)}><Plus className="h-4 w-4" /> New system</Button>} /></Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 2xl:grid-cols-3">
          {q.data!.map((s) => (
            <Link key={s.id} to={`/systems/${s.id}`}>
              <Card className="group h-full p-5 transition hover:-translate-y-0.5 hover:border-brand-500/50">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="truncate text-base font-semibold group-hover:text-brand-400">{s.name}</h3>
                    <p className="mt-1 line-clamp-2 text-sm text-muted">{s.description || 'No description'}</p>
                  </div>
                  <ScoreBadge score={s.riskScore} />
                </div>
                <div className="mt-4 flex flex-wrap items-center gap-2 text-[11px]">
                  <span className={cn('rounded-md px-2 py-0.5 font-semibold', critColor[s.businessCriticality])}>{s.businessCriticality} criticality</span>
                  <span className="rounded-md bg-panel-2 px-2 py-0.5 text-muted">{s.componentCount} components</span>
                  {s.owner && <span className="flex items-center gap-1 text-muted"><User className="h-3 w-3" />{s.owner}</span>}
                </div>
                <div className="mt-5">
                  <div className="mb-2 flex items-center justify-between text-xs">
                    <span className="text-muted"><b className="font-mono text-fg">{total(s.openFindings)}</b> open findings</span>
                    {s.breached > 0 ? <span className="font-semibold text-rose-500">{s.breached} SLA breached</span> : <span className="text-emerald-500">SLA on track</span>}
                  </div>
                  <SeverityBar counts={s.openFindings} />
                </div>
              </Card>
            </Link>
          ))}
        </div>
      )}
      <SystemFormModal open={creating} onClose={() => setCreating(false)} />
    </div>
  )
}

function ScoreBadge({ score }: { score: number }) {
  const color = score >= 70 ? 'from-rose-500 to-orange-500' : score >= 40 ? 'from-orange-500 to-yellow-500' : score >= 15 ? 'from-yellow-500 to-lime-400' : 'from-emerald-500 to-acid'
  return (
    <div className="flex shrink-0 flex-col items-center">
      <div className={cn('flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br font-display text-base font-black text-[#0a0d18]', color)}>{score}</div>
      <span className="mt-1 text-[9px] uppercase tracking-widest text-faint">risk</span>
    </div>
  )
}

export function SystemFormModal({ open, onClose, initial }: { open: boolean; onClose: () => void; initial?: SystemView }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [owner, setOwner] = useState(initial?.owner ?? '')
  const [criticality, setCriticality] = useState<Criticality>(initial?.businessCriticality ?? 'HIGH')
  const [teamId, setTeamId] = useState(initial?.teamId ?? '')
  const teams = useQuery({ queryKey: ['teams'], queryFn: () => api.get<TeamView[]>('/api/teams'), enabled: open })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function save() {
    setBusy(true)
    setError(null)
    try {
      const body = { name, description, owner, businessCriticality: criticality, teamId: teamId || null }
      if (initial) await api.put(`/api/systems/${initial.id}`, body)
      else await api.post('/api/systems', body)
      toast('success', initial ? 'System updated' : `System “${name}” created`)
      qc.invalidateQueries()
      onClose()
      if (!initial) { setName(''); setDescription(''); setOwner('') }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Save failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open={open} onClose={onClose} title={initial ? 'Edit system' : 'New system'} subtitle="A system groups the components (repositories, databases, pipelines) of one product."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={save} disabled={!name.trim()}>Save</Button></>}>
      <div className="grid gap-4">
        <label><Label>Name</Label><Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Payments Platform" autoFocus /></label>
        <label><Label hint="optional">Description</Label><Textarea value={description} onChange={(e) => setDescription(e.target.value)} placeholder="What does this system do?" /></label>
        <div className="grid grid-cols-2 gap-3">
          <label><Label hint="team or person">Owner</Label><Input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Payments squad" /></label>
          <label><Label>Business criticality</Label>
            <Select value={criticality} onChange={(e) => setCriticality(e.target.value as Criticality)}>
              {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((c) => <option key={c} value={c}>{c.charAt(0) + c.slice(1).toLowerCase()}</option>)}
            </Select>
          </label>
        </div>
        <label><Label hint="owns remediation">Team</Label>
          <Select value={teamId} onChange={(e) => setTeamId(e.target.value)}>
            <option value="">No team</option>
            {teams.data?.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </Select>
        </label>
        {error && <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-sm text-rose-500">{error}</div>}
      </div>
    </Modal>
  )
}
