// TerminalConsentPanel (spec §5.3). Non-collapsible wherever arousal metrics appear. Family 3 is
// in shadow mode, so production views do not render it; the component gallery shows it with
// synthetic data for design review. Raw waveforms are never part of its props.
export interface ConsentState {
  disclosureHash: string;
  physicalPresenceConfirmed: boolean;
  deviceKeyId: string;
  clamped: boolean;
  sMin: string;
  sMax: string;
  revocation: "idle" | "propagating" | "purged";
  deltaB: string;
}

export function TerminalConsentPanel({ c, onRevoke }: { c: ConsentState; onRevoke?: () => void }) {
  return (
    <section className="hair bg-elevated p-4" aria-label="Terminal enrollment, consent and instant revocation">
      <h3 className="cmd mb-3 text-[11px]">Terminal enrollment · consent · instant revocation</h3>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[11px]">
        <dt className="text-ink-2">Opt-in disclosure hash</dt>
        <dd className="num truncate">{c.disclosureHash}</dd>
        <dt className="text-ink-2">Physical presence</dt>
        <dd className="num">{c.physicalPresenceConfirmed ? "CONFIRMED" : "NOT CONFIRMED"}</dd>
        <dt className="text-ink-2">device_key_id</dt>
        <dd className="num truncate">{c.deviceKeyId}</dd>
        <dt className="text-ink-2">Independent limiter</dt>
        <dd className="num" style={{ color: c.clamped ? "var(--state-arousal)" : undefined }}>
          {c.clamped ? `CLAMPED [${c.sMin}, ${c.sMax}]` : `WITHIN [${c.sMin}, ${c.sMax}]`}
        </dd>
      </dl>
      <p className="mt-3 text-[10.5px] text-ink-3">Bounded physiological arousal index only. No raw PPG/EDA waveforms are rendered or transmitted.</p>
      <button
        type="button"
        onClick={onRevoke}
        className="cmd mt-3 w-full px-3 py-2 text-[11px] text-white"
        style={{ background: "var(--accent-terracotta)" }}
      >
        Revoke &amp; purge baseline
      </button>
      <div className="num mt-1.5 text-[10px] text-ink-3">
        Propagation: {c.revocation.toUpperCase()} · within reporting interval Δ_b = {c.deltaB}
      </div>
    </section>
  );
}
