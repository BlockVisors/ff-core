// ProofWindowMonitor (A11): open-window count vs N_max, age vs T_max, oldest withdrawal vs A_max,
// T_force countdown and backlog vs B. Values are the public window parameters.
import { dur, int } from "@/lib/format";
import type { Snapshot } from "@/lib/types";
import { Meter, Panel } from "./Panel";

export function ProofWindowMonitor({ s, index = "02" }: { s: Snapshot["settlement"]; index?: string }) {
  const p = s.params;
  const backlogCritical = s.backlog > p.backlog_bound;
  const rows: { label: string; value: string; of: string; v: number; max: number; critical?: boolean }[] = [
    { label: "Transitions vs N_max", value: int(s.open_window.transitions), of: int(p.n_max), v: s.open_window.transitions, max: p.n_max },
    { label: "Window age vs T_max", value: dur(s.open_window.age_ms), of: dur(p.t_max_ms), v: s.open_window.age_ms, max: p.t_max_ms },
    {
      label: "Oldest withdrawal vs A_max",
      value: s.oldest_withdrawal_age_ms === null ? "none queued" : dur(s.oldest_withdrawal_age_ms),
      of: dur(p.a_max_ms),
      v: s.oldest_withdrawal_age_ms ?? 0,
      max: p.a_max_ms,
    },
    { label: "Backlog vs B", value: int(s.backlog), of: int(p.backlog_bound), v: s.backlog, max: p.backlog_bound, critical: backlogCritical },
  ];
  return (
    <Panel index={index} title="Proof window monitor" aside="commitment-only · A9 pending">
      <div className="grid gap-3">
        {rows.map((r) => (
          <div key={r.label}>
            <div className="mb-1 flex items-baseline justify-between gap-2 text-[11px]">
              <span className="text-ink-2">{r.label}</span>
              <span className="num" style={r.critical ? { color: "var(--state-quarantine)" } : undefined}>
                {r.value} <span className="text-ink-3">/ {r.of}</span>
              </span>
            </div>
            <Meter value={r.v} max={r.max} label={r.label} critical={r.critical} />
          </div>
        ))}
        <div className="hair mt-1 grid grid-cols-3 gap-px bg-line text-[11px]">
          <div className="bg-elevated p-2">
            <div className="cmd text-[9px] text-ink-3">T_force</div>
            <div className="num mt-0.5">{dur(p.t_force_ms)}</div>
            <div className="num text-[10px] text-ink-3">{s.forced_queue_depth === 0 ? "no forced requests" : "countdown running"}</div>
          </div>
          <div className="bg-elevated p-2">
            <div className="cmd text-[9px] text-ink-3">Forced queue</div>
            <div className="num mt-0.5">{int(s.forced_queue_depth)}</div>
          </div>
          <div className="bg-elevated p-2">
            <div className="cmd text-[9px] text-ink-3">Exit mode</div>
            <div className="num mt-0.5" style={{ color: s.exit_mode ? "var(--state-quarantine)" : "var(--state-locally-final)" }}>
              {s.exit_mode ? "ACTIVE" : "INACTIVE"}
            </div>
          </div>
        </div>
      </div>
    </Panel>
  );
}
