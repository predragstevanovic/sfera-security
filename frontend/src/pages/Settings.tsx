import { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, ScrollText, Timer, UserPlus, Users } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { AuditView, MemberView, Role, SlaPolicy, TenantView } from '../lib/types'
import { fmtDateTime, severityColor, timeAgo } from '../lib/format'
import { Button, Card, CardHeader, ErrorState, Input, Label, Modal, PageHeader, PageLoader, Select, useToast } from '../components/ui'
import { DangerZone, TeamsCard, WebhooksCard } from '../components/SettingsCards'

export default function SettingsPage() {
  const { isAdmin } = useAuth()
  const tenant = useQuery({ queryKey: ['tenant'], queryFn: () => api.get<TenantView>('/api/tenant') })
  if (tenant.isLoading) return <PageLoader />
  if (tenant.error || !tenant.data) return <ErrorState error={tenant.error} />
  return (
    <div className="fade-up">
      <PageHeader title="Settings" subtitle={`${tenant.data.name} · tenant ${tenant.data.slug}`} />
      <div className="grid gap-4 xl:grid-cols-2">
        <SlaCard tenant={tenant.data} />
        <OrgCard tenant={tenant.data} />
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <MembersCard />
        <TeamsCard />
      </div>
      {isAdmin && <div className="mt-4"><WebhooksCard /></div>}
      <div className="mt-4"><AuditCard /></div>
      {isAdmin && <div className="mt-4"><DangerZone tenant={tenant.data} /></div>}
    </div>
  )
}

function SlaCard({ tenant }: { tenant: TenantView }) {
  const { isAdmin } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [sla, setSla] = useState<SlaPolicy>(tenant.sla)
  const [busy, setBusy] = useState(false)
  useEffect(() => setSla(tenant.sla), [tenant.sla])
  const fields: [keyof SlaPolicy, string, string][] = [
    ['criticalDays', 'Critical', severityColor.CRITICAL], ['highDays', 'High', severityColor.HIGH],
    ['mediumDays', 'Medium', severityColor.MEDIUM], ['lowDays', 'Low', severityColor.LOW],
  ]
  async function save() {
    setBusy(true)
    try {
      await api.put('/api/tenant/sla', sla)
      toast('success', 'SLA policy saved. It applies to newly detected findings.')
      qc.invalidateQueries()
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Save failed')
    } finally { setBusy(false) }
  }
  return (
    <Card className="p-0">
      <CardHeader title={<span className="flex items-center gap-2"><Timer className="h-4 w-4 text-brand-400" /> SLA remediation policy</span>}
        subtitle="Days from first detection until a finding must be fixed." />
      <div className="grid grid-cols-2 gap-3 px-5 pb-5 pt-4 sm:grid-cols-4">
        {fields.map(([k, label, color]) => (
          <label key={k}>
            <Label><span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full" style={{ background: color }} />{label}</span></Label>
            <div className="relative">
              <Input type="number" min={1} max={730} value={sla[k]} disabled={!isAdmin}
                onChange={(e) => setSla({ ...sla, [k]: Number(e.target.value) })} className="pr-10 font-mono" />
              <span className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-xs text-faint">days</span>
            </div>
          </label>
        ))}
      </div>
      {isAdmin && <div className="flex justify-end border-t border-line px-5 py-3"><Button variant="primary" size="sm" onClick={save} loading={busy}>Save policy</Button></div>}
    </Card>
  )
}

function OrgCard({ tenant }: { tenant: TenantView }) {
  const { isAdmin } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [name, setName] = useState(tenant.name)
  const [industry, setIndustry] = useState(tenant.industry ?? '')
  return (
    <Card className="p-0">
      <CardHeader title="Organization" subtitle={`Created ${fmtDateTime(tenant.createdAt)}`} />
      <div className="grid gap-3 px-5 pb-5 pt-4 sm:grid-cols-2">
        <label><Label>Name</Label><Input value={name} onChange={(e) => setName(e.target.value)} disabled={!isAdmin} /></label>
        <label><Label>Industry</Label><Input value={industry} onChange={(e) => setIndustry(e.target.value)} disabled={!isAdmin} /></label>
      </div>
      {isAdmin && (
        <div className="flex justify-end border-t border-line px-5 py-3">
          <Button size="sm" variant="primary" onClick={async () => {
            try { await api.put('/api/tenant', { name, industry }); toast('success', 'Organization updated'); qc.invalidateQueries() }
            catch (e) { toast('error', e instanceof Error ? e.message : 'Save failed') }
          }}>Save</Button>
        </div>
      )}
    </Card>
  )
}

function MembersCard() {
  const { isAdmin, session } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const members = useQuery({ queryKey: ['members'], queryFn: () => api.get<MemberView[]>('/api/tenant/members') })
  const [inviting, setInviting] = useState(false)
  const [email, setEmail] = useState('')
  const [fullName, setFullName] = useState('')
  const [role, setRole] = useState<Role>('ANALYST')
  const [temp, setTemp] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function invite() {
    setBusy(true)
    try {
      const r = await api.post<{ temporaryPassword: string | null }>('/api/tenant/members', { email, fullName, role })
      qc.invalidateQueries({ queryKey: ['members'] })
      if (r.temporaryPassword) setTemp(r.temporaryPassword)
      else { toast('success', `${email} added`); setInviting(false) }
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Invite failed')
    } finally { setBusy(false) }
  }

  return (
    <Card className="p-0">
      <CardHeader title={<span className="flex items-center gap-2"><Users className="h-4 w-4 text-brand-400" /> Members</span>}
        subtitle="Admins manage policy and members, analysts run scans, viewers read only. External providers can be invited too."
        action={isAdmin && <Button size="sm" variant="primary" onClick={() => { setInviting(true); setTemp(null); setEmail(''); setFullName('') }}><UserPlus className="h-3.5 w-3.5" /> Add member</Button>} />
      <div className="overflow-x-auto px-5 pb-4 pt-3">
        <table className="w-full text-sm">
          <thead className="text-left text-[11px] uppercase tracking-wider text-faint"><tr><th className="pb-2">Member</th><th className="pb-2">Role</th><th className="pb-2">Last sign-in</th><th /></tr></thead>
          <tbody className="divide-y divide-line">
            {members.data?.map((m) => (
              <tr key={m.membershipId}>
                <td className="py-2.5"><div className="font-medium">{m.fullName}</div><div className="text-[11px] text-faint">{m.email}</div></td>
                <td className="py-2.5">
                  {isAdmin && m.userId !== session?.user.id ? (
                    <Select value={m.role} className="h-8 w-32 text-xs" onChange={async (e) => {
                      try { await api.patch(`/api/tenant/members/${m.membershipId}`, { role: e.target.value }); qc.invalidateQueries({ queryKey: ['members'] }) }
                      catch (err) { toast('error', err instanceof Error ? err.message : 'Update failed') }
                    }}>
                      {(['ADMIN', 'ANALYST', 'VIEWER'] as const).map((r) => <option key={r} value={r}>{r}</option>)}
                    </Select>
                  ) : <span className="rounded-md bg-panel-2 px-2 py-0.5 text-[11px] font-semibold text-muted">{m.role}</span>}
                </td>
                <td className="py-2.5 text-xs text-muted">{timeAgo(m.lastLoginAt)}</td>
                <td className="py-2.5 text-right">
                  {isAdmin && m.userId !== session?.user.id && (
                    <Button size="sm" variant="ghost" onClick={async () => {
                      if (!confirm(`Remove ${m.email} from this organization?`)) return
                      await api.del(`/api/tenant/members/${m.membershipId}`)
                      qc.invalidateQueries({ queryKey: ['members'] })
                    }}>Remove</Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Modal open={inviting} onClose={() => setInviting(false)} title="Add member" subtitle="New users get a one-time temporary password to share securely."
        footer={temp ? <Button variant="primary" onClick={() => setInviting(false)}>Done</Button> : <><Button variant="ghost" onClick={() => setInviting(false)}>Cancel</Button><Button variant="primary" loading={busy} onClick={invite} disabled={!email || !fullName}>Add</Button></>}>
        {temp ? (
          <div className="flex flex-col gap-3 text-sm">
            <p className="text-muted">Account created for <b className="text-fg">{email}</b>. Share this temporary password over a secure channel. It is shown only once.</p>
            <div className="flex items-center gap-2 rounded-xl border border-line bg-panel-2 px-3 py-2.5 font-mono">
              <span className="flex-1">{temp}</span>
              <button onClick={() => { navigator.clipboard.writeText(temp); toast('success', 'Copied') }} className="text-muted hover:text-fg" aria-label="Copy"><Copy className="h-4 w-4" /></button>
            </div>
          </div>
        ) : (
          <div className="grid gap-3">
            <label><Label>Full name</Label><Input value={fullName} onChange={(e) => setFullName(e.target.value)} /></label>
            <label><Label>Email</Label><Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
            <label><Label>Role</Label>
              <Select value={role} onChange={(e) => setRole(e.target.value as Role)}>
                <option value="ADMIN">Admin — manage policy, members, delete</option>
                <option value="ANALYST">Analyst — add components, run scans</option>
                <option value="VIEWER">Viewer — read only</option>
              </Select>
            </label>
          </div>
        )}
      </Modal>
    </Card>
  )
}

function AuditCard() {
  const audit = useQuery({ queryKey: ['audit'], queryFn: () => api.get<AuditView[]>('/api/tenant/audit?limit=60') })
  return (
    <Card className="p-0">
      <CardHeader title={<span className="flex items-center gap-2"><ScrollText className="h-4 w-4 text-brand-400" /> Audit trail</span>}
        subtitle="Who did what, and when. Supports investigations and compliance evidence." />
      <div className="max-h-[420px] overflow-y-auto px-5 pb-4 pt-3">
        {audit.data?.length === 0 && <p className="py-6 text-center text-sm text-muted">No events yet.</p>}
        <ol className="relative border-l border-line pl-5">
          {audit.data?.map((e) => (
            <li key={e.id} className="mb-4 last:mb-0">
              <span className="absolute -left-[5px] mt-1.5 h-2.5 w-2.5 rounded-full border-2 border-panel bg-brand-500" />
              <div className="flex flex-wrap items-baseline gap-x-2">
                <span className="font-mono text-[11px] font-semibold text-brand-400">{e.action}</span>
                <span className="text-sm text-fg">{e.details}</span>
              </div>
              <div className="text-[11px] text-faint">{e.actorEmail ?? 'system'} · {fmtDateTime(e.createdAt)}</div>
            </li>
          ))}
        </ol>
      </div>
    </Card>
  )
}
