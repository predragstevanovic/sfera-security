import { createContext, useCallback, useContext, useEffect, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from 'react'
import { createPortal } from 'react-dom'
import { AlertTriangle, CheckCircle2, Loader2, X } from 'lucide-react'
import { cn, severityColor, slaLabel } from '../lib/format'
import type { Severity, SlaStatus, ScanStatus } from '../lib/types'

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'acid'

export function Button({ variant = 'secondary', size = 'md', loading, className, children, disabled, ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: 'sm' | 'md' | 'lg'; loading?: boolean }) {
  return (
    <button
      {...rest}
      disabled={disabled || loading}
      className={cn(
        'inline-flex items-center justify-center gap-2 rounded-xl font-medium transition-all duration-150 select-none',
        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/60 focus-visible:ring-offset-2 focus-visible:ring-offset-bg',
        'disabled:cursor-not-allowed disabled:opacity-50 active:scale-[0.98]',
        size === 'sm' && 'h-8 px-3 text-xs',
        size === 'md' && 'h-10 px-4 text-sm',
        size === 'lg' && 'h-12 px-5 text-[15px]',
        variant === 'primary' && 'bg-brand-500 text-white shadow-[0_8px_24px_-10px_rgba(124,92,255,0.9)] hover:bg-brand-600',
        variant === 'acid' && 'bg-acid text-[#0f1a00] font-semibold shadow-[0_10px_30px_-12px_rgba(132,204,22,0.55)] hover:brightness-95',
        variant === 'secondary' && 'border border-line bg-panel text-fg hover:bg-panel-2',
        variant === 'ghost' && 'text-muted hover:bg-panel-2 hover:text-fg',
        variant === 'danger' && 'bg-rose-500/10 text-rose-500 border border-rose-500/30 hover:bg-rose-500/20',
        className,
      )}
    >
      {loading && <Loader2 className="h-4 w-4 animate-spin" />}
      {children}
    </button>
  )
}

export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn('card', className)}>{children}</div>
}

export function CardHeader({ title, subtitle, action }: { title: ReactNode; subtitle?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 px-5 pt-5">
      <div>
        <h3 className="text-[15px] font-semibold text-fg">{title}</h3>
        {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
      </div>
      {action}
    </div>
  )
}

export function Label({ children, hint }: { children: ReactNode; hint?: string }) {
  return (
    <span className="mb-1.5 flex items-baseline justify-between text-xs font-medium text-muted">
      {children}
      {hint && <span className="text-[11px] font-normal text-faint">{hint}</span>}
    </span>
  )
}

const fieldClass = 'h-10 w-full rounded-xl border border-line bg-panel px-3 text-sm text-fg placeholder:text-faint outline-none transition focus:border-brand-500 focus:ring-4 focus:ring-brand-500/15'

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...rest} className={cn(fieldClass, className)} />
}

export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...rest} className={cn(fieldClass, 'cursor-pointer pr-8', className)}>{children}</select>
}

export function Textarea({ className, ...rest }: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...rest} className={cn(fieldClass, 'h-auto min-h-20 py-2', className)} />
}

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const color = severityColor[severity]
  return (
    <span
      className={cn('inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[11px] font-bold tracking-wide', className)}
      style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)`, boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${color} 30%, transparent)` }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />
      {severity}
    </span>
  )
}

export function SlaBadge({ status, days }: { status: SlaStatus; days?: number | null }) {
  const styles: Record<SlaStatus, string> = {
    BREACHED: 'text-rose-500 bg-rose-500/10 ring-rose-500/30',
    AT_RISK: 'text-orange-500 bg-orange-500/10 ring-orange-500/30',
    ON_TRACK: 'text-emerald-500 bg-emerald-500/10 ring-emerald-500/30',
    NONE: 'text-muted bg-panel-2 ring-line',
  }
  return (
    <span className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded-md px-2 py-0.5 text-[11px] font-semibold ring-1 ring-inset', styles[status])}>
      {slaLabel[status]}
      {days != null && status !== 'NONE' && (
        <span className="font-normal opacity-80">· {days < 0 ? `${-days}d over` : `${days}d left`}</span>
      )}
    </span>
  )
}

export function ScanStatusBadge({ status }: { status: ScanStatus | null }) {
  if (!status) return <span className="text-xs text-faint">Not scanned</span>
  const map: Record<ScanStatus, string> = {
    QUEUED: 'text-sky-500 bg-sky-500/10',
    RUNNING: 'text-brand-400 bg-brand-500/10',
    COMPLETED: 'text-emerald-500 bg-emerald-500/10',
    FAILED: 'text-rose-500 bg-rose-500/10',
  }
  return (
    <span className={cn('inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[11px] font-semibold', map[status])}>
      {(status === 'RUNNING' || status === 'QUEUED') && <Loader2 className="h-3 w-3 animate-spin" />}
      {status.charAt(0) + status.slice(1).toLowerCase()}
    </span>
  )
}

export function Chip({ active, onClick, children, color }: { active: boolean; onClick: () => void; children: ReactNode; color?: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        'inline-flex h-8 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-medium transition',
        active ? 'border-brand-500/60 bg-brand-500/12 text-fg' : 'border-line bg-panel text-muted hover:text-fg hover:bg-panel-2',
      )}
    >
      {color && <span className="h-2 w-2 rounded-full" style={{ background: color }} />}
      {children}
    </button>
  )
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn('h-5 w-5 animate-spin text-brand-500', className)} />
}

export function PageLoader() {
  return <div className="flex h-64 items-center justify-center"><Spinner className="h-7 w-7" /></div>
}

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  return (
    <div className="card flex flex-col items-center gap-3 px-6 py-10 text-center">
      <AlertTriangle className="h-8 w-8 text-orange-500" />
      <p className="text-sm text-muted">{error instanceof Error ? error.message : 'Something went wrong'}</p>
      {retry && <Button size="sm" onClick={retry}>Try again</Button>}
    </div>
  )
}

export function EmptyState({ icon, title, text, action }: { icon: ReactNode; title: string; text: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-3 px-6 py-14 text-center">
      <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-brand-500/10 text-brand-400">{icon}</div>
      <div>
        <p className="font-semibold text-fg">{title}</p>
        <p className="mx-auto mt-1 max-w-sm text-sm text-muted">{text}</p>
      </div>
      {action}
    </div>
  )
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="font-display text-[22px] font-bold tracking-tight text-fg">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export function Modal({ open, onClose, title, subtitle, children, footer, wide }:
  { open: boolean; onClose: () => void; title: string; subtitle?: string; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])
  if (!open) return null
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label={title}>
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={onClose} />
      <div className={cn('card fade-up relative max-h-[90vh] w-full overflow-y-auto', wide ? 'max-w-2xl' : 'max-w-lg')}>
        <div className="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
          <div>
            <h2 className="text-base font-semibold">{title}</h2>
            {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
          </div>
          <button onClick={onClose} className="rounded-lg p-1 text-muted hover:bg-panel-2 hover:text-fg" aria-label="Close"><X className="h-4 w-4" /></button>
        </div>
        <div className="px-6 py-5">{children}</div>
        {footer && <div className="flex justify-end gap-2 border-t border-line px-6 py-4">{footer}</div>}
      </div>
    </div>,
    document.body,
  )
}

export function Drawer({ open, onClose, children, title }: { open: boolean; onClose: () => void; children: ReactNode; title: ReactNode }) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])
  if (!open) return null
  return createPortal(
    <div className="fixed inset-0 z-50" role="dialog" aria-modal="true">
      <div className="absolute inset-0 bg-black/50 backdrop-blur-[2px]" onClick={onClose} />
      <aside className="absolute right-0 top-0 flex h-full w-full max-w-xl flex-col border-l border-line bg-panel shadow-2xl" style={{ animation: 'fade-up .25s ease-out' }}>
        <div className="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
          <div className="min-w-0 flex-1">{title}</div>
          <button onClick={onClose} className="rounded-lg p-1 text-muted hover:bg-panel-2 hover:text-fg" aria-label="Close"><X className="h-4 w-4" /></button>
        </div>
        <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
      </aside>
    </div>,
    document.body,
  )
}

/* ── Toasts ─────────────────────────────────────────────────────────────── */
interface Toast { id: number; kind: 'success' | 'error'; text: string }
const ToastContext = createContext<(kind: Toast['kind'], text: string) => void>(() => {})

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])
  const push = useCallback((kind: Toast['kind'], text: string) => {
    const id = Date.now() + Math.random()
    setToasts((t) => [...t, { id, kind, text }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4500)
  }, [])
  return (
    <ToastContext.Provider value={push}>
      {children}
      {createPortal(
        <div className="pointer-events-none fixed bottom-5 right-5 z-[60] flex w-80 flex-col gap-2" aria-live="polite">
          {toasts.map((t) => (
            <div key={t.id} className="card fade-up pointer-events-auto flex items-start gap-3 px-4 py-3 text-sm">
              {t.kind === 'success'
                ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                : <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />}
              <span className="text-fg">{t.text}</span>
            </div>
          ))}
        </div>,
        document.body,
      )}
    </ToastContext.Provider>
  )
}

export const useToast = () => useContext(ToastContext)

export function SeverityBar({ counts }: { counts: { critical: number; high: number; medium: number; low: number } }) {
  const t = counts.critical + counts.high + counts.medium + counts.low
  if (t === 0) return <div className="h-1.5 w-full rounded-full bg-emerald-500/30" title="No open findings" />
  const seg = (n: number, c: string) => n > 0 && <div style={{ width: `${(n / t) * 100}%`, background: c }} />
  return (
    <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-panel-2" title={`${counts.critical} critical · ${counts.high} high · ${counts.medium} medium · ${counts.low} low`}>
      {seg(counts.critical, severityColor.CRITICAL)}
      {seg(counts.high, severityColor.HIGH)}
      {seg(counts.medium, severityColor.MEDIUM)}
      {seg(counts.low, severityColor.LOW)}
    </div>
  )
}
