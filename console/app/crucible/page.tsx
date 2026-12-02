"use client";
// A.2 Crucible attestation view. Public-segment details only; hidden-segment results appear as
// aggregates. Values that are [TS] (bin count, efficiency cap, margins) are never shown.
import { CrucibleCredentialCard } from "@/components/CrucibleCredentialCard";
import { Chip } from "@/components/FinalityBadge";
import { Panel, Stat } from "@/components/Panel";
import { shortHash } from "@/lib/format";
import { fixtures, useApi } from "@/lib/live";
import type { CredentialsResp } from "@/lib/types";

const CATEGORIES = ["Replay", "Synthetic shock", "Fuzz", "Adversarial flow", "Malformed input"];

export default function Crucible() {
  const { data } = useApi<CredentialsResp>("/api/v1/crucible/credentials", fixtures.credentials, 30_000);
  const c = data.credentials[0];
  return (
    <div className="grid gap-3">
      <div className="hair bg-surface px-4 py-3">
        <h1 className="font-editorial text-2xl">The Crucible</h1>
        <p className="num mt-1 text-[11px] text-ink-2">{data.determinism_label}</p>
        <p className="num mt-0.5 text-[10px] text-ink-3">Source: {data.source}</p>
      </div>
      {c ? (
        <div className="bento grid-cols-1 lg:grid-cols-3">
          <Panel index="01" title="Credential passport">
            <CrucibleCredentialCard c={c} />
            <div className="mt-3 text-[10.5px] text-ink-2">Attestors ({c.threshold})</div>
            <ul className="num mt-1 grid gap-0.5 text-[10.5px] text-ink-3">
              {c.attestors.map((a) => (
                <li key={a}>{shortHash(a, 6)}</li>
              ))}
            </ul>
          </Panel>
          <Panel index="02" title="OIM panel" aside="fixed-point, 2 dp">
            <div className="grid grid-cols-2 gap-4">
              <Stat label="OIM" value={c.oim} tone="var(--state-credential)" />
              <Stat label="ECE" value={c.ece} sub="bin count sealed" />
              <Stat label="N_pass / N_total" value="—" sub="per-run counts in the attestation record" />
              <Stat label="Critical failures" value="0" tone="var(--state-locally-final)" />
            </div>
            <div className="mt-4 text-[10.5px] text-ink-2">Assertion categories</div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {CATEGORIES.map((x) => (
                <Chip key={x} tone="muted">
                  {x.toUpperCase()}
                </Chip>
              ))}
            </div>
            <div className="num mt-3 text-[10px] text-ink-3">
              Public segments revealed: {c.public_segments_revealed.join(", ")}. Hidden segments are reported as aggregate counts only.
            </div>
          </Panel>
          <Panel index="03" title="LEC panel" aside="advisory, not attested: wall clock">
            <div className="grid grid-cols-2 gap-4">
              <Stat label="LEC" value={c.lec} tone="var(--state-zk)" />
              <Stat label="F_e (p99 fuel)" value={c.fuel_p99} />
              <Stat label="M_e (peak pages)" value={c.peak_pages} />
              <Stat label="Baseline F_b / M_b" value="—" sub="from the cost model" />
              <Stat label="Efficiency cap" value="—" sub="clamp state only; cap is sealed" />
              <Stat label="Wall-clock estimate" value="—" sub={c.wall_clock_note} />
            </div>
          </Panel>
        </div>
      ) : (
        <div className="hair bg-surface p-4 text-[11px] text-ink-3">No credentials issued.</div>
      )}
      <div className="flex gap-2">
        <button type="button" disabled className="cmd hair px-3 py-2 text-[10.5px]" title="Portal API is not wired into the dev console yet">
          Re-run on public segments
        </button>
        <button type="button" disabled className="cmd px-3 py-2 text-[10.5px] text-white" style={{ background: "var(--accent-cyan)" }} title="Portal API is not wired into the dev console yet">
          Submit for attestation
        </button>
        <span className="num self-center text-[10px] text-ink-3">Actions go through the Crucible portal API; not wired in the dev console.</span>
      </div>
    </div>
  );
}
