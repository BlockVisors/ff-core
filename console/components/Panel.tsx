// Bento cell with a command header ("01 / TITLE") per spec §3.
export function Panel({
  index,
  title,
  aside,
  children,
  className = "",
  elevated = false,
}: {
  index?: string;
  title: string;
  aside?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  elevated?: boolean;
}) {
  return (
    <section className={`cell ${elevated ? "cell-elev" : ""} ${className}`} aria-label={title}>
      <header className="mb-3 flex items-baseline justify-between gap-3">
        <h2 className="cmd text-[11px] text-ink">
          {index ? <span className="text-ink-3">{index} / </span> : null}
          {title}
        </h2>
        {aside ? <div className="num text-[10px] text-ink-3">{aside}</div> : null}
      </header>
      {children}
    </section>
  );
}

export function Stat({ label, value, tone, sub }: { label: string; value: React.ReactNode; tone?: string; sub?: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="cmd text-[9px] text-ink-3">{label}</div>
      <div className="num mt-1 truncate text-lg font-semibold" style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      {sub ? <div className="num mt-0.5 text-[10px] text-ink-3">{sub}</div> : null}
    </div>
  );
}

export function Meter({ value, max, label, critical }: { value: number; max: number; label: string; critical?: boolean }) {
  const pct = Math.max(0, Math.min(100, max > 0 ? (value / max) * 100 : 100));
  const color = critical || pct >= 90 ? "var(--state-quarantine)" : pct >= 60 ? "var(--accent-amber)" : "var(--state-locally-final)";
  return (
    <div role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={max} aria-valuenow={value}>
      <div className="hair h-1.5 w-full bg-elevated">
        <div className="h-full" style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}
