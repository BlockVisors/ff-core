"use client";
// A.4 Settlement & economics hub.
import { Chip, FinalityBadge } from "@/components/FinalityBadge";
import { Panel } from "@/components/Panel";
import { ProofWindowMonitor } from "@/components/ProofWindowMonitor";
import { dur, int, shortHash } from "@/lib/format";
import { useSnapshot } from "@/lib/live";
import type { WindowRow } from "@/lib/types";

function windowChip(w: WindowRow) {
  if (w.state === "GLOBALLY_FINAL") return <FinalityBadge state="GLOBALLY_FINAL" />;
  if (w.state === "SUBMITTED") return <Chip tone="zk">SUBMITTED</Chip>;
  return <Chip tone="muted">{w.state}</Chip>;
}

export default function Settlement() {
  const s = useSnapshot();
  const st = s.settlement;
  return (
    <div className="grid gap-3">
      <div className="hair bg-surface px-4 py-3">
        <h1 className="font-editorial text-2xl">Settlement</h1>
        <p className="mt-1 text-[11px] text-ink-2">
          Order flow and balances are private from the public ledger and external observers; neighborhood nodes execute the transitions.
          Withdrawals stay locked until GLOBALLY FINAL.
        </p>
      </div>
      <div className="bento grid-cols-1 xl:grid-cols-[1fr_360px]">
        <Panel index="01" title="Settlement queue" aside={`${st.windows.length} recent windows`}>
          <div className="overflow-x-auto">
            <table className="num w-full text-left text-[11px]">
              <thead className="cmd text-[9.5px] text-ink-3">
                <tr className="border-b border-line">
                  <th className="py-1.5 pr-3 font-semibold">Window</th>
                  <th className="pr-3 font-semibold">State</th>
                  <th className="pr-3 font-semibold">Transitions</th>
                  <th className="pr-3 font-semibold">Batches</th>
                  <th className="pr-3 font-semibold">Age at close</th>
                  <th className="pr-3 font-semibold">Close</th>
                  <th className="pr-3 font-semibold">Cert</th>
                  <th className="pr-3 font-semibold">PI hash</th>
                  <th className="font-semibold">L1 tx</th>
                </tr>
              </thead>
              <tbody>
                <tr className="border-b border-line text-ink-2">
                  <td className="py-1.5 pr-3">open</td>
                  <td className="pr-3">
                    <Chip tone="muted">ACCUMULATING</Chip>
                  </td>
                  <td className="pr-3">{int(st.open_window.transitions)}</td>
                  <td className="pr-3">—</td>
                  <td className="pr-3">{dur(st.open_window.age_ms)}</td>
                  <td className="pr-3" colSpan={4}>
                    —
                  </td>
                </tr>
                {st.windows.map((w) => (
                  <tr key={w.window_id} className="border-b border-line last:border-b-0">
                    <td className="py-1.5 pr-3">{w.window_id}</td>
                    <td className="pr-3">{windowChip(w)}</td>
                    <td className="pr-3">{int(w.transitions)}</td>
                    <td className="pr-3">
                      {int(w.batches[0])}–{int(w.batches[1])}
                    </td>
                    <td className="pr-3">{dur(w.age_ms)}</td>
                    <td className="pr-3">{w.close_reason}</td>
                    <td className="pr-3">{w.cert}</td>
                    <td className="pr-3" title={w.pi_hash}>
                      {shortHash(w.pi_hash)}
                    </td>
                    <td title={w.l1_tx ?? ""}>{shortHash(w.l1_tx)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="num mt-2 text-[10px] text-ink-3">
            Proof: {st.proof_mode}. Proof size and verification gas are shown once measured on the chosen proof system. L1 here is the private local
            chain.
          </div>
        </Panel>
        <ProofWindowMonitor s={st} />
      </div>
      <div className="bento grid-cols-1 xl:grid-cols-[1fr_360px]">
        <Panel index="03" title="Recent receipts" aside={`${int(s.receipts.recent_globally_final)} global · ${int(s.receipts.recent_locally_final)} local (last 5,000)`}>
          <table className="num w-full text-left text-[11px]">
            <thead className="cmd text-[9.5px] text-ink-3">
              <tr className="border-b border-line">
                <th className="py-1.5 pr-3 font-semibold">Receipt</th>
                <th className="pr-3 font-semibold">Account</th>
                <th className="pr-3 font-semibold">Batch</th>
                <th className="pr-3 font-semibold">Status</th>
                <th className="pr-3 font-semibold">Finality</th>
                <th className="pr-3 font-semibold">Withdrawal</th>
                <th className="font-semibold">L1 tx</th>
              </tr>
            </thead>
            <tbody>
              {s.receipts.recent.map((r) => (
                <tr key={r.receipt_id + r.batch_seq} className="border-b border-line last:border-b-0">
                  <td className="py-1.5 pr-3">{r.receipt_id}</td>
                  <td className="pr-3">{r.account}</td>
                  <td className="pr-3">{int(r.batch_seq)}</td>
                  <td className="pr-3">{r.status}</td>
                  <td className="pr-3">
                    <FinalityBadge state={r.finality} />
                  </td>
                  <td className="pr-3" style={{ color: r.finality === "GLOBALLY_FINAL" ? "var(--state-globally-final)" : "var(--text-muted)" }}>
                    {r.finality === "GLOBALLY_FINAL" ? "UNLOCKED" : "LOCKED"}
                  </td>
                  <td>{r.l1_tx ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
        <Panel index="04" title="Economics" aside="gated (OD-6)">
          <p className="text-[11px] text-ink-2">
            OIM/LEC and the bounded D5 multiplier appear here as a simulator labeled &ldquo;illustrative, not live rewards&rdquo; once securities counsel
            clears it. Until then nothing is computed or shown.
          </p>
        </Panel>
      </div>
    </div>
  );
}
