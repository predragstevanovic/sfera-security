import { cn } from '../lib/format'

/**
 * Sfera mark: a slate sphere crossed by two orbits, each with a green inner edge.
 * Pure vector, so the same mark serves 16px favicons and the hero logo. Uses --mark
 * for the slate parts so it stays visible in dark mode.
 */
export function SferaMark({ size = 32, className }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" className={className} role="img" aria-label="Sfera Security">
      <g fill="none" transform="translate(50 50)">
        <circle r="41" stroke="var(--mark)" strokeWidth="7" />
        {[45, -45].map((a) => (
          <g key={a} transform={`rotate(${a})`}>
            <ellipse rx="40" ry="21" stroke="var(--mark)" strokeWidth="7" />
            <ellipse rx="36.2" ry="17.2" stroke="var(--color-acid)" strokeWidth="3.4" />
          </g>
        ))}
      </g>
    </svg>
  )
}

/**
 * Main logo: the vector mark plus the "Sfera Security" wordmark set in the display font
 * (Montserrat), so the name is live text and no raster logo has to change with it.
 */
export function Wordmark({ className, compact = false }: { className?: string; compact?: boolean }) {
  return (
    <div className={cn('flex items-center gap-2.5', className)}>
      <SferaMark size={compact ? 28 : 34} />
      <span className={cn('whitespace-nowrap font-display leading-none tracking-tight text-[var(--mark)]', compact ? 'text-[17px]' : 'text-[20px]')}>
        <span className="font-bold">Sfera</span> <span className="font-semibold text-[var(--color-acid)]">Security</span>
      </span>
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
            <stop offset="0" stopColor="#6cc24a" />
            <stop offset="1" stopColor="#3d4551" />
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
              stroke={i % 10 === 0 ? '#6cc24a' : 'currentColor'} strokeOpacity={i % 10 === 0 ? 1 : 0.28}
              strokeWidth={i % 10 === 0 ? 3 : 1.2} transform={`rotate(${i * 3} 300 300)`} />
          ))}
        </g>

        {/* 2 · thin orbit with satellites, counter-clockwise */}
        <g className="orbit orbit-ccw-40">
          <circle cx="300" cy="300" r="252" fill="none" stroke="currentColor" strokeOpacity="0.16" />
          <circle cx="300" cy="48" r="7" fill="#6cc24a" />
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
          <line x1="300" y1="300" x2="300" y2="142" stroke="#6cc24a" strokeOpacity="0.7" strokeWidth="1.5" />
        </g>

        <circle cx="300" cy="300" r="158" fill="none" stroke="currentColor" strokeOpacity="0.14" />
        <circle cx="300" cy="300" r="118" fill="var(--bg)" fillOpacity="0.85" stroke="currentColor" strokeOpacity="0.2" />
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <SferaMark size={78} />
        <div className="mt-2 font-display text-[clamp(32px,4.8vw,50px)] font-bold leading-none tracking-tight text-[var(--mark)]">Sfera</div>
        <div className="mt-1.5 font-display text-[clamp(11px,1.5vw,15px)] font-semibold uppercase leading-none tracking-[0.42em] pl-[0.42em] text-[var(--color-acid)]">Security</div>
      </div>
    </div>
  )
}
