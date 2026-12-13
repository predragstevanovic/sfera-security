import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Check, Copy, Download, ExternalLink, GitPullRequest, Loader2, Wrench } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { FindingView, FixPlan, FixResponse, FixStrategy } from '../lib/types'
import { cn } from '../lib/format'
import { Button, Modal, useToast } from './ui'

const strategyLabel: Record<FixStrategy, string> = {
  DEPENDENCY_UPGRADE: 'Dependency upgrade',
  BASE_IMAGE_UPGRADE: 'Base image upgrade',
  CODE_CHANGE: 'Code change',
  SECRET_ROTATION: 'Secret rotation',
  CONFIG_CHANGE: 'Configuration change',
}

/**
 * "Fix vulnerability": shows Sfera's fix plan for the finding (an automatic patch for
 * dependency bumps, guidance otherwise) and lets the user open a PR or start the fix manually.
 */
export default function FixDialog({ finding, onClose, onFixed }: {
  finding: FindingView; onClose: () => void; onFixed: (f: FindingView) => void
}) {
  const { canWrite } = useAuth()
  const toast = useToast()
  const [busy, setBusy] = useState<null | 'PULL_REQUEST' | 'MANUAL'>(null)
  const [prUrl, setPrUrl] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const plan = useQuery({
    queryKey: ['fix-plan', finding.id],
    queryFn: () => api.get<FixPlan>(`/api/findings/${finding.id}/fix`),
    staleTime: 60_000,
  })
  const p = plan.data

  async function start(mode: 'PULL_REQUEST' | 'MANUAL') {
    setBusy(mode)
    try {
      const res = await api.post<FixResponse>(`/api/findings/${finding.id}/fix`, { mode })
      onFixed(res.finding)
      if (res.result.pullRequestUrl) {
        setPrUrl(res.result.pullRequestUrl)
        toast('success', 'Pull request opened')
      } else if (res.result.mode === 'PULL_REQUEST' && res.result.branch) {
        toast('success', `Demo: pull request simulated on branch ${res.result.branch}. Re-scan the component to resolve the finding.`)
        onClose()
      } else {
        toast('success', 'Fix started: finding moved to In progress')
        onClose()
      }
    } catch (e) {
      toast('error', e instanceof Error ? e.message : 'Fix failed')
    } finally {
      setBusy(null)
    }
  }

  function downloadPatch() {
    if (!p?.patch) return
    const url = URL.createObjectURL(new Blob([p.patch], { type: 'text/x-diff' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `sfera-fix-${finding.ruleId.replace(/[^A-Za-z0-9.-]+/g, '-')}.patch`
    a.click()
    URL.revokeObjectURL(url)
  }

  async function copyPatch() {
    if (!p?.patch) return
    await navigator.clipboard.writeText(p.patch)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <Modal open wide onClose={onClose} title="Fix vulnerability" subtitle={`${finding.ruleId} · ${finding.title}`}
      footer={prUrl ? (
        <Button variant="primary" onClick={onClose}>Done</Button>
      ) : (
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          {canWrite && p && (
            <Button loading={busy === 'MANUAL'} disabled={busy !== null} onClick={() => start('MANUAL')}>
              <Wrench className="h-4 w-4" /> {p.automated ? 'I will apply it' : 'Start fix'}
            </Button>
          )}
          {canWrite && p?.pullRequestAvailable && (
            <Button variant="primary" loading={busy === 'PULL_REQUEST'} disabled={busy !== null} onClick={() => start('PULL_REQUEST')}>
              <GitPullRequest className="h-4 w-4" /> Open pull request
            </Button>
          )}
        </>
      )}>
      {plan.isLoading && (
        <div className="flex items-center gap-2 py-8 text-sm text-muted"><Loader2 className="h-4 w-4 animate-spin" /> Preparing the fix: reading the manifest from the source…</div>
      )}
      {plan.isError && <p className="text-sm text-rose-600">{plan.error instanceof Error ? plan.error.message : 'Could not build a fix plan'}</p>}

      {p && (
        <div className="flex flex-col gap-5">
          {prUrl && (
            <a href={prUrl} target="_blank" rel="noreferrer"
              className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm font-medium text-emerald-700 hover:underline dark:text-emerald-400">
              <GitPullRequest className="h-4 w-4" /> Pull request opened. Merge it and re-scan to resolve the finding. <ExternalLink className="ml-auto h-4 w-4" />
            </a>
          )}

          <div>
            <span className={cn('inline-block rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider',
              p.automated ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400' : 'bg-brand-500/12 text-brand-500')}>
              {p.automated ? 'Automatic fix' : 'Guided fix'} · {strategyLabel[p.strategy]}
            </span>
            <p className="mt-2 text-[15px] font-medium text-fg">{p.summary}</p>
          </div>

          <ol className="flex list-decimal flex-col gap-1.5 pl-5 text-sm text-fg marker:text-faint">
            {p.steps.map((s, i) => <li key={i}>{s}</li>)}
          </ol>

          {p.patch && (
            <section>
              <div className="mb-2 flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-faint">Patch · {p.filePath}</span>
                <div className="flex gap-1.5">
                  <Button size="sm" variant="ghost" onClick={copyPatch}>{copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />} Copy</Button>
                  <Button size="sm" variant="ghost" onClick={downloadPatch}><Download className="h-3.5 w-3.5" /> .patch</Button>
                </div>
              </div>
              <pre className="max-h-72 overflow-auto rounded-xl border border-line bg-panel-2/60 p-3 font-mono text-[12px] leading-relaxed">
                {p.patch.split('\n').map((line, i) => (
                  <div key={i} className={cn(
                    line.startsWith('+') && !line.startsWith('+++') && 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400',
                    line.startsWith('-') && !line.startsWith('---') && 'bg-rose-500/12 text-rose-700 dark:text-rose-400',
                    line.startsWith('@@') && 'text-brand-500',
                  )}>{line || ' '}</div>
                ))}
              </pre>
              <p className="mt-2 text-xs text-muted">Apply locally with <code className="font-mono">git apply sfera-fix.patch</code>.</p>
            </section>
          )}

          {p.automated && !p.pullRequestAvailable && p.pullRequestHint && <p className="text-xs text-muted">{p.pullRequestHint}</p>}
          <p className="text-xs text-faint">Starting a fix moves the finding to <b>In progress</b>. It is resolved only when a re-scan no longer detects it.</p>
        </div>
      )}
    </Modal>
  )
}
