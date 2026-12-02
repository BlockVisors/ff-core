"use client";
// A.3 Real-time telemetry & firewall view.
import { Chip } from "@/components/FinalityBadge";
import { FirewallTelemetryPanel } from "@/components/FirewallTelemetryPanel";
import { Panel } from "@/components/Panel";
import { int } from "@/lib/format";
import { useSnapshot } from "@/lib/live";

function Flow({ forward, fallback, delay, quarantine }: { forward: number; fallback: number; delay: number; quarantine: number }) {
  const total = Math.max(1, forward + fallback + delay + quarantine);
  const w = (x: number) => 2 + Math.round((x / total) * 26);
  const lanes = [
    { y: 34, label: "FORWARD", n: forward + fallback, to: "EXECUTION", color: "var(--state-forward)" },
    { y: 92, label: "DELAY", n: delay, to: "DWELL · RE-INSPECT", color: "var(--state-dwell)" },
    { y: 150, label: "QUARANTINE", n: quarantine, to: "DISPOSITION", color: "var(--state-quarantine)" },
  ];
  return (
    <svg viewBox="0 0 640 184" className="w-full" role="img" aria-label="Ingress flow by disposition">
      <rect x="8" y="62" width="110" height="60" fill="var(--bg-elevated)" stroke="var(--border-line)" />
      <text x="63" y="88" textAnchor="middle" className="cmd" fontSize="11" fill="var(--text-primary)">INGRESS</text>
      <text x="63" y="106" textAnchor="middle" className="num" fontSize="10" fill="var(--text-muted)">{int(total)}</text>
      {lanes.map((l) => (
        <g key={l.label}>
          <path d={`M118 92 C 170 92, 170 ${l.y}, 222 ${l.y}`} stroke={l.color} strokeWidth={w(l.n)} fill="none" opacity="0.85" />
          <rect x="222" y={l.y - 18} width="150" height="36" fill="var(--bg-elevated)" stroke={l.color} />
          <text x="234" y={l.y - 2} className="cmd" fontSize="10.5" fill={l.color}>{l.label}</text>
          <text x="234" y={l.y + 12} className="num" fontSize="10" fill="var(--text-secondary)">{int(l.n)}</text>
          <path d={`M372 ${l.y} L 448 ${l.y}`} stroke={l.color} strokeWidth={w(l.n)} opacity="0.6" />
          <rect x="448" y={l.y - 14} width="184" height="28" fill="var(--bg-surface)" stroke="var(--border-line)" />
          <text x="458" y={l.y + 4} className="cmd" fontSize="10" fill="var(--text-primary)">{l.to}</text>
        </g>
      ))}
    </svg>
  );
}

export default function Firewall() {
  const s = useSnapshot();
  const f = s.firewall;
  return (
    <div className="grid gap-3">
      <div className="bento grid-cols-1 xl:grid-cols-2">
        <FirewallTelemetryPanel f={f} />
        <Panel index="02" title="Flow" aside="ingress → disposition">
          <Flow forward={f.forward} fallback={f.fallback} delay={f.delay} quarantine={f.quarantine} />
          <div className="num mt-1 text-[10px] text-ink-3">
            Forward includes {int(f.fallback)} requests with no fresh verdict (deterministic fallback). With the breaker open, CONFIRMED keys go through
            the pre-filter rules.
          </div>
        </Panel>
      </div>
      <div className="bento">
        <Panel index="03" title="Quarantine inspector" aside="last 15 · pseudonymous key classes">
          <div className="overflow-x-auto">
            <table className="num w-full text-left text-[11px]">
              <thead className="cmd text-[9.5px] text-ink-3">
                <tr className="border-b border-line">
                  <th className="py-1.5 pr-3 font-semibold">Time (sim ms)</th>
                  <th className="pr-3 font-semibold">Key class</th>
                  <th className="pr-3 font-semibold">Disposition</th>
                  <th className="pr-3 font-semibold">Score</th>
                  <th className="pr-3 font-semibold">Hysteresis</th>
                  <th className="pr-3 font-semibold">Model</th>
                  <th className="font-semibold">Breaker</th>
                </tr>
              </thead>
              <tbody>
                {f.recent_quarantine.map((q, i) => (
                  <tr key={`${q.time_ns}-${i}`} className="border-b border-line last:border-b-0">
                    <td className="py-1.5 pr-3">{int(Math.floor(q.time_ns / 1e6))}</td>
                    <td className="pr-3">{q.key_class}</td>
                    <td className="pr-3">
                      <Chip tone="quarantine">{q.disposition}</Chip>
                    </td>
                    <td className="pr-3">{q.score}</td>
                    <td className="pr-3">{q.hysteresis}</td>
                    <td className="pr-3">v{q.model_version}</td>
                    <td style={{ color: q.breaker_open ? "var(--state-breaker-open)" : undefined }}>{q.breaker_open ? "OPEN" : "CLOSED"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </div>
  );
}
