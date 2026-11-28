import { useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { FileArchive, FolderUp, GitBranch, Radar } from 'lucide-react'
import { api } from '../lib/api'
import type { ComponentType, ComponentView, LanguageStack, ScanCadence } from '../lib/types'
import { COMPONENT_TYPES, cn, componentTypeLabel, stackLabel } from '../lib/format'
import { Button, Input, Label, Modal, Select, useToast } from './ui'

type Source = 'GITHUB' | 'FOLDER' | 'ZIP'
const SKIP = /(^|\/)(node_modules|\.git|target|build|dist|\.venv|venv|__pycache__|\.idea|\.gradle)\//

const STACK_FOR_TYPE: Record<ComponentType, LanguageStack> = {
  APPLICATION: 'POLYGLOT', DATABASE: 'SQL_DDL', DATA_PIPELINE: 'DATA_ENGINEERING',
}

export default function AddComponentModal({ systemId, open, onClose }: { systemId: string; open: boolean; onClose: () => void }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [name, setName] = useState('')
  const [type, setType] = useState<ComponentType>('APPLICATION')
  const [stack, setStack] = useState<LanguageStack>('POLYGLOT')
  const [source, setSource] = useState<Source>('GITHUB')
  const [repo, setRepo] = useState('')
  const [branch, setBranch] = useState('')
  const [cadence, setCadence] = useState<ScanCadence>('WEEKLY')
  const [files, setFiles] = useState<File[]>([])
  const [zip, setZip] = useState<File | null>(null)
  const [progress, setProgress] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const folderInput = useRef<HTMLInputElement>(null)

  function reset() {
    setName(''); setRepo(''); setBranch(''); setFiles([]); setZip(null); setProgress(null); setError(null)
  }

  function onRepoChange(v: string) {
    setRepo(v)
    const m = /github\.com\/[^/]+\/([^/.]+)/.exec(v)
    if (m && !name) setName(m[1])
  }

  async function submit() {
    setError(null)
    if (!name.trim()) return setError('Give the component a name')
    if (source === 'GITHUB' && !repo.trim()) return setError('Paste a GitHub repository URL')
    if (source === 'FOLDER' && files.length === 0) return setError('Choose a folder to upload')
    if (source === 'ZIP' && !zip) return setError('Choose a .zip archive')
    setBusy(true)
    try {
      const created = await api.post<ComponentView>(`/api/systems/${systemId}/components`, {
        name: name.trim(), componentType: type, languageStack: stack,
        sourceType: source === 'GITHUB' ? 'GITHUB' : 'ARCHIVE',
        repositoryUrl: source === 'GITHUB' ? repo.trim() : null, branch: branch.trim() || null, scanCadence: cadence,
      })
      if (source !== 'GITHUB') {
        const form = new FormData()
        if (source === 'ZIP' && zip) form.append('file', zip)
        else files.forEach((f) => {
          form.append('files', f)
          form.append('paths', (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name)
        })
        setProgress(0)
        await api.upload(`/api/components/${created.id}/upload`, form, setProgress)
      }
      toast('success', `${name} added. Scan started automatically.`)
      qc.invalidateQueries()
      reset()
      onClose()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not add component')
    } finally {
      setBusy(false)
    }
  }

  const folderName = files[0] ? ((files[0] as File & { webkitRelativePath?: string }).webkitRelativePath || '').split('/')[0] : ''
  const folderBytes = files.reduce((a, f) => a + f.size, 0)

  return (
    <Modal open={open} onClose={() => { if (!busy) { reset(); onClose() } }} wide
      title="Add component"
      subtitle="Link a GitHub repository or upload a folder / .zip. Sfera scans it immediately with Trivy, Grype, Semgrep, Gitleaks and TruffleHog."
      footer={<>
        <Button variant="ghost" onClick={() => { reset(); onClose() }} disabled={busy}>Cancel</Button>
        <Button variant="primary" onClick={submit} loading={busy}><Radar className="h-4 w-4" /> Add & scan</Button>
      </>}>
      <div className="grid gap-5">
        <div className="grid grid-cols-3 gap-2">
          {([
            ['GITHUB', GitBranch, 'GitHub link', 'Public HTTPS repo'],
            ['FOLDER', FolderUp, 'Upload folder', 'Pick a project folder'],
            ['ZIP', FileArchive, 'Upload .zip', 'Packaged source'],
          ] as const).map(([key, Icon, title, hint]) => (
            <button key={key} type="button" onClick={() => setSource(key)}
              className={cn('flex flex-col items-start gap-2 rounded-xl border p-3 text-left transition',
                source === key ? 'border-brand-500 bg-brand-500/10' : 'border-line hover:bg-panel-2')}>
              <Icon className={cn('h-5 w-5', source === key ? 'text-brand-400' : 'text-faint')} />
              <div>
                <div className="text-sm font-semibold">{title}</div>
                <div className="text-[11px] text-muted">{hint}</div>
              </div>
            </button>
          ))}
        </div>

        {source === 'GITHUB' && (
          <div className="grid gap-3 sm:grid-cols-[1fr_160px]">
            <label><Label>Repository URL</Label>
              <Input value={repo} onChange={(e) => onRepoChange(e.target.value)} placeholder="https://github.com/owner/repo" className="font-mono text-[13px]" />
            </label>
            <label><Label hint="optional">Branch</Label>
              <Input value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="main" />
            </label>
          </div>
        )}

        {source === 'FOLDER' && (
          <div>
            <input ref={folderInput} type="file" className="hidden" multiple
              // @ts-expect-error non-standard but universally supported folder picker
              webkitdirectory="" directory=""
              onChange={(e) => {
                const all = Array.from(e.target.files ?? [])
                const kept = all.filter((f) => !SKIP.test((f as File & { webkitRelativePath?: string }).webkitRelativePath || ''))
                setFiles(kept)
                const root = ((kept[0] as File & { webkitRelativePath?: string })?.webkitRelativePath || '').split('/')[0]
                if (root && !name) setName(root)
              }} />
            <button type="button" onClick={() => folderInput.current?.click()}
              className="flex w-full flex-col items-center gap-2 rounded-xl border-2 border-dashed border-line px-4 py-8 text-center transition hover:border-brand-500/60 hover:bg-panel-2">
              <FolderUp className="h-7 w-7 text-brand-400" />
              {files.length > 0
                ? <><span className="font-semibold">{folderName}/</span><span className="text-xs text-muted">{files.length} files · {(folderBytes / 1024 / 1024).toFixed(1)} MB · node_modules, .git, build output skipped</span></>
                : <><span className="font-semibold">Choose a project folder</span><span className="text-xs text-muted">Dependencies and VCS folders are skipped automatically</span></>}
            </button>
          </div>
        )}

        {source === 'ZIP' && (
          <label className="flex cursor-pointer flex-col items-center gap-2 rounded-xl border-2 border-dashed border-line px-4 py-8 text-center transition hover:border-brand-500/60 hover:bg-panel-2">
            <FileArchive className="h-7 w-7 text-brand-400" />
            <span className="font-semibold">{zip ? zip.name : 'Choose a .zip archive'}</span>
            <span className="text-xs text-muted">{zip ? `${(zip.size / 1024 / 1024).toFixed(1)} MB` : 'Up to 100 MB'}</span>
            <input type="file" accept=".zip,application/zip" className="hidden" onChange={(e) => {
              const f = e.target.files?.[0] ?? null
              setZip(f)
              if (f && !name) setName(f.name.replace(/\.zip$/i, ''))
            }} />
          </label>
        )}

        <div className="grid gap-3 sm:grid-cols-4">
          <label><Label>Name</Label><Input value={name} onChange={(e) => setName(e.target.value)} placeholder="payments-api" /></label>
          <label><Label>Type</Label>
            <Select value={type} onChange={(e) => { const t = e.target.value as ComponentType; setType(t); setStack(STACK_FOR_TYPE[t]) }}>
              {COMPONENT_TYPES.map((t) => <option key={t} value={t}>{componentTypeLabel[t]}</option>)}
            </Select>
          </label>
          <label><Label>Re-scan</Label>
            <Select value={cadence} onChange={(e) => setCadence(e.target.value as ScanCadence)}>
              <option value="NONE">Manual only</option>
              <option value="DAILY">Daily</option>
              <option value="WEEKLY">Weekly</option>
            </Select>
          </label>
          <label><Label hint="auto-detected">Stack</Label>
            <Select value={stack} onChange={(e) => setStack(e.target.value as LanguageStack)}>
              {Object.entries(stackLabel).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </Select>
          </label>
        </div>

        {progress != null && (
          <div>
            <div className="mb-1 flex justify-between text-xs text-muted"><span>Uploading…</span><span>{progress}%</span></div>
            <div className="h-1.5 rounded-full bg-panel-2"><div className="h-full rounded-full bg-gradient-to-r from-brand-500 to-acid transition-all" style={{ width: `${progress}%` }} /></div>
          </div>
        )}
        {error && <div role="alert" className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-sm text-rose-500">{error}</div>}
      </div>
    </Modal>
  )
}
