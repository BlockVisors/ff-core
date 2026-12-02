"use client";
// Live proof-lag, staleness and circuit-breaker strip (A11, spec §5.2). Shown on every view.
import { dur, ppmPct } from "@/lib/format";
import { useSnapshot, useSource, useThrottled } from "@/lib/live";

export function StatusStrip() {
  const s = useSnapshot();
  const source = useSource();
  const st = s.settlement;
  const lag = st.open_window.age_ms;
  const lagHot = st.backlog > st.params.backlog_bound || lag > st.params.t_force_ms * 0.5;
  const breakerOpen = s.firewall.breaker === "OPEN";
  const announce = useThrottled(`Breaker ${s.firewall.breaker}. Proof lag ${dur(lag)}.`, 5000);
  const item = "flex items-baseline gap-2 whitespace-nowrap px-3 py-1.5";
  return (
    <div className="num flex flex-wrap items-stretch border-b border-line bg-surface text-[10.5px]" role="status">
      <span className="sr-only" aria-live="polite">
        {announce}
      </span>
      <div className={item} style={lagHot ? { color: "var(--state-quarantine)" } : undefined}>
        <span className="text-ink-3">PROOF LAG:</span> {dur(lag)} <span className="text-ink-3">/ A_MAX: {dur(st.params.a_max_ms)}</span>
      </div>
      <div className={`${item} border-l border-line`}>
        <span className="text-ink-3">QUARANTINE RATE:</span> {ppmPct(s.firewall.quarantine_fraction_ppm, 2)}
      </div>
      <div className={`${item} border-l border-line`}>
        <span className="text-ink-3">STALE READS:</span> {s.firewall.stale_read_ppm == null ? "—" : ppmPct(s.firewall.stale_read_ppm, 3)}
      </div>
      <div className={`${item} border-l border-line`} style={{ color: breakerOpen ? "var(--state-breaker-open)" : undefined }}>
        <span className="text-ink-3">BREAKER:</span> <strong>{s.firewall.breaker}</strong>
      </div>
      <div className={`${item} border-l border-line`}>
        <span className="text-ink-3">ECE:</span> {s.firewall.ece === null ? "— [NOT MEASURED]" : `${s.firewall.ece} [FIXED-POINT]`}
      </div>
      <div className={`${item} ml-auto border-l border-line`}>
        <span
          className="inline-block h-1.5 w-1.5"
          style={{ background: source === "live" ? "var(--state-locally-final)" : "var(--text-muted)" }}
          aria-hidden
        />
        <span className="text-ink-3">{source === "live" ? "LIVE · DEV SIM" : source === "fixture" ? "API OFFLINE · RECORDED FIXTURE" : "CONNECTING"}</span>
      </div>
    </div>
  );
}
