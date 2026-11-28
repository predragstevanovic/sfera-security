import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Copy, Pencil, Plus, Send, Trash2, UsersRound, Webhook as WebhookIcon } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { TeamView, TenantView, WebhookEvent, WebhookView } from '../lib/types'
import { WEBHOOK_EVENTS, cn, timeAgo } from '../lib/format'
import { Button, Card, CardHeader, Input, Label, Modal, Textarea, useToast } from './ui'

export function TeamsCard() {
  const { isAdmin } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const teams = useQuery({ queryKey: ['teams'], queryFn: () => api.get<TeamView[]>('/api/teams') })
  const [editing, setEditing] = useState<TeamView | 'new' | null>(null)
  return (
    <Card className="p-0">
      <CardHeader title={<span className="flex items-center gap-2"><UsersRound className="h-4 w-4 text-brand-500" /> Teams</span>}
        subtitle="Teams own systems; their open workload and SLA breaches roll up here."
        action={isAdmin && <Button size="sm" variant="primary" onClick={() => setEditing('new')}><Plus className="h-3.5 w-3.5" /> Add team</Button>} />
      <div className="divide-y divide-line px-5 pb-3 pt-2">
        {teams.data?.length === 0 && <p className="py-5 text-center text-sm text-muted">No teams yet.</p>}
        {teams.data?.map((t) => (
          <div key={t.id} className="flex items-center gap-3 py-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-acid/20 font-display text-xs font-bold text-lime-800">{t.name.split(' ').map((w) => w[0]).slice(0, 2).join('')}</div>
            <div className="min-w-0 flex-1">
              <div className="truncate font-medium">{t.name}</div>
              <div className="text-[11px] text-faint">{t.systems} systems · {t.openFindings} open{t.breached > 0 && <span className="text-rose-600"> · {t.breached} breached</span>}</div>
            </div>
            {isAdmin && <>
              <Button size="sm" variant="ghost" aria-label="Edit team" onClick={() => setEditing(t)}><Pencil className="h-3.5 w-3.5" /></Button>
              <Button size="sm" variant="ghost" aria-label="Delete team" onClick={async () => {
                if (!confirm(`Delete team “${t.name}”? Systems and findings stay, just without a team.`)) return
                await api.del(`/api/teams/${t.id}`); qc.invalidateQueries(); toast('success', 'Team deleted')
              }}><Trash2 className="h-3.5 w-3.5" /></Button>
            </>}
          </div>
        ))}
      </div>
      {editing && <TeamForm initial={editing === 'new' ? null : editing} onClose={() => setEditing(null)} />}
    </Card>
  )
}

function TeamForm({ initial, onClose }: { initial: TeamView | null; onClose: () => void }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  return (
    <Modal open onClose={onClose} title={initial ? 'Edit team' : 'Add team'}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!name.trim()} onClick={async () => {
        try {
          if (initial) await api.put(`/api/teams/${initial.id}`, { name, description })
          else await api.post('/api/teams', { name, description })
          qc.invalidateQueries({ queryKey: ['teams'] }); toast('success', 'Team saved'); onClose()
        } catch (e) { toast('error', e instanceof Error ? e.message : 'Save failed') }
      }}>Save</Button></>}>
      <div className="grid gap-3">
        <label><Label>Name</Label><Input autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="Payments squad" /></label>
        <label><Label hint="optional">Description</Label><Textarea value={description} onChange={(e) => setDescription(e.target.value)} /></label>
      </div>
    </Modal>
  )
}

export function WebhooksCard() {
  const toast = useToast()
  const qc = useQueryClient()
  const hooks = useQuery({ queryKey: ['webhooks'], queryFn: () => api.get<WebhookView[]>('/api/webhooks') })
  const [editing, setEditing] = useState<WebhookView | 'new' | null>(null)
  const [secret, setSecret] = useState<string | null>(null)
  const [testing, setTesting] = useState<string | null>(null)
  return (
    <Card className="p-0">
      <CardHeader title={<span className="flex items-center gap-2"><WebhookIcon className="h-4 w-4 text-brand-500" /> Notifications (webhooks)</span>}
        subtitle="Slack, Teams, SIEM or ticketing. Payloads are signed: X-Sfera-Signature = sha256 HMAC of the body."
        action={<Button size="sm" variant="primary" onClick={() => setEditing('new')}><Plus className="h-3.5 w-3.5" /> Add webhook</Button>} />
      <div className="divide-y divide-line px-5 pb-3 pt-2">
        {hooks.data?.length === 0 && <p className="py-5 text-center text-sm text-muted">No webhooks yet.</p>}
        {hooks.data?.map((w) => (
          <div key={w.id} className="flex flex-wrap items-center gap-3 py-3">
            <span className={cn('h-2.5 w-2.5 shrink-0 rounded-full', w.enabled ? 'bg-acid' : 'bg-slate-400')} />
            <div className="min-w-0 flex-1">
              <div className="truncate font-medium">{w.name}</div>
              <div className="truncate font-mono text-[11px] text-faint">{w.url}</div>
              <div className="mt-1 flex flex-wrap gap-1">{w.events.map((e) => <span key={e} className="rounded bg-panel-2 px-1.5 py-0.5 text-[10px] text-muted">{e}</span>)}</div>
            </div>
            <div className="text-right text-[11px] text-faint">{w.lastStatus ? <>{w.lastStatus}<br />{timeAgo(w.lastDeliveryAt)}</> : 'never delivered'}</div>
            <Button size="sm" loading={testing === w.id} onClick={async () => {
              setTesting(w.id)
              try { const r = await api.post<{ status: string }>(`/api/webhooks/${w.id}/test`); toast(r.status.startsWith('HTTP 2') ? 'success' : 'error', `Test: ${r.status}`) }
              finally { setTesting(null); qc.invalidateQueries({ queryKey: ['webhooks'] }) }
            }}><Send className="h-3.5 w-3.5" /> Test</Button>
            <Button size="sm" variant="ghost" aria-label="Edit webhook" onClick={() => setEditing(w)}><Pencil className="h-3.5 w-3.5" /></Button>
            <Button size="sm" variant="ghost" aria-label="Delete webhook" onClick={async () => {
              if (!confirm(`Delete webhook “${w.name}”?`)) return
              await api.del(`/api/webhooks/${w.id}`); qc.invalidateQueries({ queryKey: ['webhooks'] })
            }}><Trash2 className="h-3.5 w-3.5" /></Button>
          </div>
        ))}
      </div>
      {editing && <WebhookForm initial={editing === 'new' ? null : editing} onClose={() => setEditing(null)} onSecret={setSecret} />}
      {secret && (
        <Modal open onClose={() => setSecret(null)} title="Signing secret" subtitle="Store it in the receiver now. It is shown only once."
          footer={<Button variant="primary" onClick={() => setSecret(null)}>Done</Button>}>
          <div className="flex items-center gap-2 rounded-xl border border-line bg-panel-2 px-3 py-2.5 font-mono text-sm">
            <span className="flex-1 break-all">{secret}</span>
            <button onClick={() => { navigator.clipboard.writeText(secret); toast('success', 'Copied') }} aria-label="Copy"><Copy className="h-4 w-4" /></button>
          </div>
        </Modal>
      )}
    </Card>
  )
}

function WebhookForm({ initial, onClose, onSecret }: { initial: WebhookView | null; onClose: () => void; onSecret: (s: string) => void }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [name, setName] = useState(initial?.name ?? '')
  const [url, setUrl] = useState(initial?.url ?? '')
  const [events, setEvents] = useState<WebhookEvent[]>(initial?.events ?? ['FINDING_CRITICAL', 'SLA_BREACHED'])
  const [enabled, setEnabled] = useState(initial?.enabled ?? true)
  const [busy, setBusy] = useState(false)
  async function save() {
    setBusy(true)
    try {
      if (initial) await api.put(`/api/webhooks/${initial.id}`, { name, url, events, enabled })
      else { const w = await api.post<WebhookView>('/api/webhooks', { name, url, events }); if (w.secret) onSecret(w.secret) }
      qc.invalidateQueries({ queryKey: ['webhooks'] })
      onClose()
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Save failed')
    } finally { setBusy(false) }
  }
  return (
    <Modal open onClose={onClose} title={initial ? 'Edit webhook' : 'Add webhook'} subtitle="Public HTTPS endpoints only; internal addresses are blocked."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!name.trim() || !url.trim() || events.length === 0} onClick={save}>Save</Button></>}>
      <div className="grid gap-3">
        <label><Label>Name</Label><Input autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="#sec-alerts Slack" /></label>
        <label><Label>HTTPS URL</Label><Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://hooks.slack.com/services/…" className="font-mono text-[13px]" /></label>
        <div>
          <Label>Events</Label>
          <div className="flex flex-col gap-1.5">
            {WEBHOOK_EVENTS.map((e) => (
              <label key={e.key} className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-[var(--color-acid)]" checked={events.includes(e.key)}
                  onChange={() => setEvents((cur) => cur.includes(e.key) ? cur.filter((x) => x !== e.key) : [...cur, e.key])} />
                {e.label}
              </label>
            ))}
          </div>
        </div>
        {initial && <label className="flex items-center gap-2 text-sm"><input type="checkbox" className="h-4 w-4 accent-[var(--color-acid)]" checked={enabled} onChange={() => setEnabled(!enabled)} />Enabled</label>}
      </div>
    </Modal>
  )
}

export function DangerZone({ tenant }: { tenant: TenantView }) {
  const { session, logout, switchTenant } = useAuth()
  const toast = useToast()
  const [open, setOpen] = useState(false)
  const [slug, setSlug] = useState('')
  const [busy, setBusy] = useState(false)
  async function remove() {
    setBusy(true)
    try {
      await api.del('/api/tenant', { confirmSlug: slug })
      toast('success', `${tenant.name} deleted`)
      const other = session?.tenants.find((t) => t.id !== tenant.id)
      if (other) await switchTenant(other.id)
      else logout()
      window.location.assign('/')
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Delete failed')
    } finally { setBusy(false) }
  }
  return (
    <Card className="border-rose-500/40 p-0">
      <CardHeader title={<span className="flex items-center gap-2 text-rose-600"><AlertTriangle className="h-4 w-4" /> Danger zone</span>}
        subtitle="Permanently delete this organization: systems, components, findings, scans, campaigns, audit log and uploads. User accounts are kept."
        action={<Button size="sm" variant="danger" onClick={() => setOpen(true)}>Delete organization</Button>} />
      <div className="h-5" />
      <Modal open={open} onClose={() => setOpen(false)} title={`Delete ${tenant.name}?`} subtitle="This cannot be undone."
        footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button variant="danger" loading={busy} disabled={slug !== tenant.slug} onClick={remove}>Delete forever</Button></>}>
        <label><Label>Type <code className="font-mono text-fg">{tenant.slug}</code> to confirm</Label><Input value={slug} onChange={(e) => setSlug(e.target.value)} className="font-mono" /></label>
      </Modal>
    </Card>
  )
}
