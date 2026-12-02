// FirewallTelemetryPanel (A11): quarantine rate, stale-read rate, classifier RTT vs D, breaker
// state, hysteresis counts, ECE drift. The breaker ceiling and thresholds are [TS] and are not
// shown; only the breaker state is.
import { int, ppmPct } from "@/lib/format";
import type { Snapshot } from "@/lib/types";
import { Panel, Stat } from "./Panel";

export function FirewallTelemetryPanel({ f, index = "01" }: { f: Snapshot["firewall"]; index?: string }) {
  const open = f.breaker === "OPEN";
  return (
    <Panel index={index} title="Firewall telemetry" aside={`model_version ${f.model_version}`}>
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
        <Stat label="Inspected" value={int(f.inspected)} />
        <Stat label="Quarantine rate" value={ppmPct(f.quarantine_fraction_ppm, 2)} tone="var(--state-quarantine)" sub={`${int(f.quarantine)} held`} />
        <Stat label="Breaker" value={f.breaker} tone={open ? "var(--state-breaker-open)" : "var(--state-locally-final)"} sub={`${int(f.breaker_trips)} trips`} />
        <Stat label="Delay (watch)" value={int(f.delay)} tone="var(--state-dwell)" />
        <Stat
          label="Stale / torn reads"
          value={f.stale_read_ppm == null ? "—" : `${ppmPct(f.stale_read_ppm, 3)} / ${ppmPct(f.torn_read_ppm ?? 0, 3)}`}
          sub={f.verdict_reads == null ? "not exported" : `of ${int(f.verdict_reads)} reads · 1-thread dev sim`}
        />
        <Stat label="Classifier RTT vs D" value={f.classifier_rtt === null ? "—" : `${f.classifier_rtt} µs`} sub="no sidecar in dev sim" />
        <Stat label="ECE drift" value={f.ece === null ? "—" : String(f.ece)} sub="fixed-point" />
        <Stat label="Forward" value={int(f.forward)} tone="var(--state-forward)" />
        <Stat label="Fallback (no verdict)" value={int(f.fallback)} />
      </div>
    </Panel>
  );
}
