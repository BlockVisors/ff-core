"use client";
// Component gallery (dev only): every mandatory A11 component with recorded or synthetic data,
// for design review against spec v1.1. The consent panel appears only here while Family 3 is in
// shadow mode.
import { CrucibleCredentialCard } from "@/components/CrucibleCredentialCard";
import { FinalityBadge } from "@/components/FinalityBadge";
import { FirewallTelemetryPanel } from "@/components/FirewallTelemetryPanel";
import { Panel } from "@/components/Panel";
import { ProofWindowMonitor } from "@/components/ProofWindowMonitor";
import { TerminalConsentPanel } from "@/components/TerminalConsentPanel";
import { fixtures } from "@/lib/live";

export default function Gallery() {
  const s = fixtures.snapshot;
  return (
    <div className="grid gap-3">
      <div className="hair bg-surface px-4 py-3">
        <h1 className="font-editorial text-2xl">Component gallery</h1>
        <p className="num mt-1 text-[10.5px] text-ink-3">Dev only · recorded fixture data · consent panel uses synthetic values</p>
      </div>
      <div className="bento grid-cols-1 lg:grid-cols-2">
        <Panel index="01" title="FinalityBadge">
          <div className="flex flex-wrap items-center gap-2">
            <FinalityBadge state="SPECULATIVE" internal />
            <FinalityBadge state="LOCALLY_FINAL" />
            <FinalityBadge state="GLOBALLY_FINAL" />
          </div>
          <p className="mt-2 text-[10.5px] text-ink-3">SPECULATIVE renders only in internal node views.</p>
        </Panel>
        <Panel index="02" title="CrucibleCredentialCard">
          {fixtures.credentials.credentials[0] ? <CrucibleCredentialCard c={fixtures.credentials.credentials[0]} /> : null}
        </Panel>
        <FirewallTelemetryPanel f={s.firewall} index="03" />
        <ProofWindowMonitor s={s.settlement} index="04" />
        <Panel index="05" title="TerminalConsentPanel">
          <TerminalConsentPanel
            c={{
              disclosureHash: "0x5f1c…synthetic",
              physicalPresenceConfirmed: true,
              deviceKeyId: "dk_synthetic_01",
              clamped: true,
              sMin: "S_min",
              sMax: "S_max",
              revocation: "idle",
              deltaB: "Δ_b",
            }}
          />
        </Panel>
      </div>
    </div>
  );
}
