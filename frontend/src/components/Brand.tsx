import { cn } from '../lib/format'

/**
 * Sfera mark: a heavy ring (the sphere) cut by a brutalist "S" built from two thick,
 * butt-capped 3/4 arcs. Geometry only, so it stays crisp from 16px favicons to hero size.
 */
export function SferaMark({ size = 32, className, mono = false }: { size?: number; className?: string; mono?: boolean }) {
  const id = `sm-${size}-${mono ? 'm' : 'c'}`
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" className={className} role="img" aria-label="Sfera Security">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor={mono ? 'currentColor' : '#84cc16'} />
          <stop offset="1" stopColor={mono ? 'currentColor' : '#7c5cff'} />
        </linearGradient>
      </defs>
      <circle cx="32" cy="32" r="28" fill="none" stroke={`url(#${id})`} strokeWidth="6" />
      <path d="M44 22 A12 10 0 1 0 32 32" fill="none" stroke={`url(#${id})`} strokeWidth="8" strokeLinecap="butt" />
      <path d="M32 32 A12 10 0 1 1 20 42" fill="none" stroke={`url(#${id})`} strokeWidth="8" strokeLinecap="butt" />
      <rect x="45" y="9" width="7" height="7" fill={mono ? 'currentColor' : '#84cc16'} />
    </svg>
  )
}

export function Wordmark({ className, compact = false }: { className?: string; compact?: boolean }) {
  return (
    <div className={cn('flex items-center gap-2.5', className)}>
      <SferaMark size={compact ? 28 : 34} />
      <div className="leading-none">
        <div className="font-display text-[15px] font-black tracking-[0.18em] text-fg">SFERA</div>
        {!compact && <div className="mt-1 text-[9.5px] font-semibold tracking-[0.32em] text-faint">SECURITY</div>}
      </div>
    </div>
  )
}

/**
 * The hero emblem of the login page: independent rings rotating at different speeds and
 * directions around a heavy SFERA wordmark. Pure SVG + CSS, respects prefers-reduced-motion.
 */
export function OrbitalEmblem({ className }: { className?: string }) {
  const ticks = Array.from({ length: 120 }, (_, i) => i)
  return (
    <div className={cn('relative aspect-square w-full', className)}>
      <svg viewBox="0 0 600 600" className="absolute inset-0 h-full w-full overflow-visible" aria-hidden>
        <defs>
          <linearGradient id="orb-lime" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#84cc16" />
            <stop offset="1" stopColor="#7c5cff" />
          </linearGradient>
          <linearGradient id="orb-violet" x1="1" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#7c5cff" stopOpacity="0.9" />
            <stop offset="1" stopColor="#22d3ee" stopOpacity="0.2" />
          </linearGradient>
          <radialGradient id="orb-core" cx="0.5" cy="0.5" r="0.5">
            <stop offset="0" stopColor="#7c5cff" stopOpacity="0.35" />
            <stop offset="0.6" stopColor="#7c5cff" stopOpacity="0.06" />
            <stop offset="1" stopColor="#7c5cff" stopOpacity="0" />
          </radialGradient>
          <path id="orb-text" d="M300,300 m-182,0 a182,182 0 1,1 364,0 a182,182 0 1,1 -364,0" />
        </defs>

        <circle cx="300" cy="300" r="230" fill="url(#orb-core)" />

        {/* 1 · outer tick dial, slow clockwise */}
        <g className="orbit orbit-cw-90">
          {ticks.map((i) => (
            <line key={i} x1="300" y1={i % 10 === 0 ? 14 : 22} x2="300" y2="30"
              stroke={i % 10 === 0 ? '#84cc16' : 'currentColor'} strokeOpacity={i % 10 === 0 ? 1 : 0.28}
              strokeWidth={i % 10 === 0 ? 3 : 1.2} transform={`rotate(${i * 3} 300 300)`} />
          ))}
        </g>

        {/* 2 · thin orbit with satellites, counter-clockwise */}
        <g className="orbit orbit-ccw-40">
          <circle cx="300" cy="300" r="252" fill="none" stroke="currentColor" strokeOpacity="0.16" />
          <circle cx="300" cy="48" r="7" fill="#84cc16" />
          <rect x="543" y="293" width="12" height="12" fill="#7c5cff" />
          <circle cx="122" cy="478" r="4" fill="#22d3ee" />
        </g>

        {/* 3 · heavy segmented arc ring, clockwise */}
        <g className="orbit orbit-cw-24">
          <circle cx="300" cy="300" r="218" fill="none" stroke="url(#orb-lime)" strokeWidth="14"
            strokeDasharray="210 70 60 70 120 54" strokeLinecap="butt" />
        </g>

        {/* 4 · dashed scanner ring, counter-clockwise */}
        <g className="orbit orbit-ccw-60">
          <circle cx="300" cy="300" r="198" fill="none" stroke="url(#orb-violet)" strokeWidth="2" strokeDasharray="3 9" />
        </g>

        {/* 5 · rotating type ring */}
        <g className="orbit orbit-cw-50">
          <text className="font-display" fontSize="13" fontWeight="700" fill="currentColor" fillOpacity="0.55">
            {/* textLength = ring circumference (2π·182), so the phrase closes the circle exactly once */}
            <textPath href="#orb-text" textLength="1140" lengthAdjust="spacing">SCAN · DETECT · PRIORITIZE · REMEDIATE · SFERA SECURITY ·</textPath>
          </text>
        </g>

        {/* 6 · inner sweep: radar beam */}
        <g className="orbit orbit-cw-8">
          <path d="M300 300 L300 142 A158 158 0 0 1 420 197 Z" fill="url(#orb-lime)" fillOpacity="0.14" />
          <line x1="300" y1="300" x2="300" y2="142" stroke="#84cc16" strokeOpacity="0.7" strokeWidth="1.5" />
        </g>

        <circle cx="300" cy="300" r="158" fill="none" stroke="currentColor" strokeOpacity="0.14" />
        <circle cx="300" cy="300" r="118" fill="var(--bg)" fillOpacity="0.85" stroke="currentColor" strokeOpacity="0.2" />
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <SferaMark size={58} />
        <div className="mt-3 font-display text-[clamp(28px,4.6vw,46px)] font-black leading-none tracking-[0.12em]">SFERA</div>
        <div className="mt-2 text-[10px] font-semibold tracking-[0.45em] text-faint">SECURITY</div>
      </div>
    </div>
  )
}
