"use client";
// A.1 Deployment console. Every change is a proposal → 2-of-3 approval → signed config record →
// activation at a stated batch. Nothing here edits live configuration directly.
import * as Select from "@radix-ui/react-select";
import * as Switch from "@radix-ui/react-switch";
import { useState } from "react";
import { Chip } from "@/components/FinalityBadge";
import { Panel, Stat } from "@/components/Panel";
import { useActor } from "@/components/Shell";
import { walletSign } from "@/lib/auth";
import { dur, int, ppmPct, proposalLabel, shortHash } from "@/lib/format";
import { fixtures, post, useApi, useSnapshot } from "@/lib/live";
import type { AuditResp, CredentialsResp, Proposal, ProposalsResp, Tenant, TenantsResp } from "@/lib/types";

const PROFILES = ["Conservative", "Standard", "Strict"] as const;
const DISPOSITIONS = [
  ["Drop", "Drop"],
  ["DelayReinspect", "Delay & re-inspect"],
  ["ShadowExecute", "Shadow execute"],
] as const;

function Picker({ value, items, onChange, label, disabled }: { value: string; items: readonly (readonly [string, string])[]; onChange: (v: string) => void; label: string; disabled?: boolean }) {
  return (
    <Select.Root value={value} onValueChange={onChange} disabled={disabled}>
      <Select.Trigger aria-label={label} className="num hair flex w-full items-center justify-between bg-elevated px-2 py-1 text-[11px] disabled:opacity-50">
        <Select.Value />
        <Select.Icon className="text-ink-3">▾</Select.Icon>
      </Select.Trigger>
      <Select.Portal>
        <Select.Content position="popper" sideOffset={2} className="hair hud z-50 bg-elevated">
          <Select.Viewport>
            {items.map(([v, l]) => (
              <Select.Item key={v} value={v} className="num cursor-pointer px-2 py-1 text-[11px] outline-none data-[highlighted]:bg-surface">
                <Select.ItemText>{l}</Select.ItemText>
              </Select.Item>
            ))}
          </Select.Viewport>
        </Select.Content>
      </Select.Portal>
    </Select.Root>
  );
}

function statusTone(s: Proposal["status"]) {
  return s === "Active" ? "local" : s === "Approved" ? "zk" : s === "Pending" ? "muted" : "quarantine";
}

export default function Deployment() {
  const snap = useSnapshot();
  const { actor, me } = useActor();
  const { data: t, reload: reloadT } = useApi<TenantsResp>("/api/v1/tenants", fixtures.tenants);
  const { data: p, reload: reloadP } = useApi<ProposalsResp>("/api/v1/proposals", fixtures.proposals);
  const { data: a, reload: reloadA } = useApi<AuditResp>("/api/v1/audit?limit=12", fixtures.audit);
  const { data: cr } = useApi<CredentialsResp>("/api/v1/crucible/credentials", fixtures.credentials, 30_000);
  const [lead, setLead] = useState(100_000);
  const [msg, setMsg] = useState<string | null>(null);
  const n = snap.neighborhood;

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try {
      await fn();
      setMsg(ok);
    } catch (e) {
      setMsg(`Refused: ${(e as Error).message}`);
    }
    reloadT();
    reloadP();
    reloadA();
  };
  const propose = (kind: Record<string, unknown>) =>
    act(() => post("/api/v1/proposals", { kind, activate_in_batches: lead }), "Proposal created. It needs 2 of 3 approvals before its activation batch.");
  const approve = (x: Proposal) =>
    act(async () => {
      if (me?.ops_key_index == null || !x.digest) throw new Error("no ops key or digest");
      const signature = await walletSign(me.ops_key_index, x.digest);
      return post(`/api/v1/proposals/${x.id}/approve`, { signature });
    }, `Approved #${x.id}: signed in your wallet with ops key ${me?.ops_key_index ?? "?"}.`);

  const credFor = (hash: string) => cr.credentials.find((c) => c.module_hash === hash);

  return (
    <div className="grid gap-3">
      <div className="bento grid-cols-2 md:grid-cols-6">
        <div className="cell">
          <Stat label="Tenants" value={t.tenants.length} sub="logical tenants, one neighborhood" />
        </div>
        <div className="cell">
          <Stat label="Replicas healthy" value={`${n.replicas_healthy}/${n.n}`} tone={n.replicas_healthy < n.n ? "var(--accent-amber)" : "var(--state-locally-final)"} sub={`f = ${n.f}`} />
        </div>
        <div className="cell">
          <Stat label="View / epoch" value={int(n.epoch)} sub={`${int(n.state_transfers)} state transfers`} />
        </div>
        <div className="cell">
          <Stat label="Committed batch" value={int(n.committed_batch)} sub={`mempool ${int(n.mempool)}`} />
        </div>
        <div className="cell">
          <Stat
            label="Local commit latency"
            value={n.commit_latency_us ? `p99 ${int(n.commit_latency_us.p99)} µs` : "—"}
            sub={n.commit_latency_us ? `p50 ${int(n.commit_latency_us.p50)} µs · simulated network, not hardware` : "not measured on reference hardware"}
          />
        </div>
        <div className="cell">
          <Stat
            label="Proof window"
            value={dur(snap.settlement.open_window.age_ms)}
            sub={`${int(snap.settlement.open_window.transitions)} transitions open`}
          />
        </div>
      </div>

      {msg ? (
        <div className="num hair bg-elevated px-3 py-2 text-[11px]" role="status">
          {msg}
        </div>
      ) : null}

      <div className="grid items-start gap-3 xl:grid-cols-[1fr_380px]">
        <div className="grid content-start gap-3">
          {t.tenants.map((tn: Tenant) => (
            <div key={tn.id} className="bento content-start grid-cols-1 lg:grid-cols-3">
              <Panel index={`T${tn.id}`} title={tn.name} aside={`markets ${tn.markets.join(", ")}`} className="lg:col-span-3">
                <div className="flex flex-wrap gap-2 text-[11px]">
                  {tn.keys.map((k) => (
                    <span key={k.id} className="num hair bg-elevated px-2 py-1">
                      key {k.id} · {k.label} · {k.scopes.join("+")}
                      {k.revoked ? " · revoked" : ""}
                    </span>
                  ))}
                </div>
              </Panel>
              <Panel title="Family 1 · packet quarantine" aside={`breaker ${snap.firewall.breaker} · model ${snap.firewall.model_version}`}>
                <div className="grid gap-2.5 text-[11px]">
                  <label className="flex items-center justify-between">
                    <span className="text-ink-2">Enabled</span>
                    <Switch.Root
                      checked={tn.family1.enabled}
                      onCheckedChange={(on) => propose({ type: "family1_enable", tenant: tn.id, on })}
                      className="hair relative h-4 w-8 bg-elevated data-[state=checked]:bg-[var(--state-locally-final)]"
                      aria-label="Packet quarantine enabled"
                    >
                      <Switch.Thumb className="block h-3 w-3 translate-x-0.5 bg-[var(--text-primary)] transition-transform data-[state=checked]:translate-x-4" />
                    </Switch.Root>
                  </label>
                  <div>
                    <div className="mb-1 text-ink-2">Threshold profile</div>
                    <Picker
                      label="Threshold profile"
                      value={tn.family1.profile}
                      items={PROFILES.map((x) => [x, x] as const)}
                      onChange={(profile) => propose({ type: "family1_profile", tenant: tn.id, profile })}
                    />
                    <div className="mt-1 text-[10px] text-ink-3">Each profile is a pre-approved sealed bundle. Values are not shown.</div>
                  </div>
                  <div>
                    <div className="mb-1 text-ink-2">Quarantine disposition</div>
                    <Picker
                      label="Quarantine disposition"
                      value={tn.family1.disposition}
                      items={DISPOSITIONS}
                      onChange={(disposition) => propose({ type: "family1_disposition", tenant: tn.id, disposition })}
                    />
                  </div>
                </div>
              </Panel>
              <Panel title="Family 2 · execution core" aside="always on">
                <div className="grid grid-cols-2 gap-3">
                  <Stat label="Neighborhood" value={`n=${n.n}, f=${n.f}`} />
                  <Stat label="Replica health" value={`${n.replicas_healthy}/${n.n}`} />
                  <Stat label="τ_v skip rate" value={n.tau_v_skip_ppm == null ? "—" : ppmPct(n.tau_v_skip_ppm, 2)} sub="of committed requests" />
                  <Stat label="Dropped msgs" value={int(n.messages_dropped)} sub="sim network loss" />
                </div>
              </Panel>
              <Panel title="Family 6 · admitted modules">
                {Object.keys(tn.modules).length === 0 ? (
                  <div className="text-[11px] text-ink-3">No modules admitted for this tenant.</div>
                ) : (
                  Object.entries(tn.modules).map(([market, [hash, account]]) => {
                    const c = credFor(hash);
                    return (
                      <div key={market} className="grid gap-1.5 text-[11px]">
                        <div className="flex items-center justify-between">
                          <span className="num">market {market} · vault {account}</span>
                          <Chip tone={c ? "credential" : "quarantine"}>{c ? "CREDENTIAL ISSUED" : "NO CREDENTIAL"}</Chip>
                        </div>
                        <div className="num text-ink-2">{shortHash(hash, 6)}</div>
                        <div className="num text-[10px] text-ink-3">
                          attested fuel p99 {c?.fuel_p99 ?? "—"} · peak pages {c?.peak_pages ?? "—"} · state ACTIVE · violations —
                        </div>
                        <button
                          type="button"
                          className="cmd hair mt-1 px-2 py-1 text-[10px] text-ink-2 hover:text-ink"
                          onClick={() => propose({ type: "module_remove", tenant: tn.id, market: Number(market) })}
                        >
                          Propose removal
                        </button>
                      </div>
                    );
                  })
                )}
              </Panel>
            </div>
          ))}
        </div>

        <div className="grid content-start gap-3">
          <div className="bento">
            <Panel
              index="P"
              title="Config proposals"
              aside={`${p.threshold} of 3 ops keys · batch ${int(p.committed_batch)}`}
            >
              <label className="num mb-3 flex items-center justify-between gap-2 text-[10.5px] text-ink-2">
                Activate new proposals in
                <input
                  type="number"
                  min={p.min_lead_batches}
                  value={lead}
                  onChange={(e) => setLead(Math.max(p.min_lead_batches, Number(e.target.value) || 0))}
                  className="num hair w-28 bg-elevated px-2 py-0.5 text-right text-[11px]"
                />
                batches
              </label>
              <ul className="grid gap-2">
                {p.proposals.slice(0, 8).map((x) => {
                  const canApprove = me?.role === "Approver" && x.status === "Pending" && x.proposer !== actor && !x.approvals.some((y) => y.approver === actor);
                  return (
                    <li key={x.id} className="hair bg-elevated p-2 text-[11px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="num text-ink-3">#{x.id}</span>
                        <Chip tone={statusTone(x.status)}>{x.status.toUpperCase()}</Chip>
                      </div>
                      <div className="mt-1">{proposalLabel(x.kind)}</div>
                      <div className="num mt-1 text-[10px] text-ink-3">
                        by {x.proposer} · approvals {x.approvals.length}/{p.threshold} · activates at batch {int(x.activate_at_batch)}
                      </div>
                      {x.status === "Pending" ? (
                        <div className="mt-2 flex gap-2">
                          <button
                            type="button"
                            disabled={!canApprove}
                            onClick={() => approve(x)}
                            className="cmd px-2 py-1 text-[10px] text-white"
                            style={{ background: "var(--accent-cyan)" }}
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            disabled={me?.role !== "Approver" && me?.role !== "Admin"}
                            onClick={() => act(() => post(`/api/v1/proposals/${x.id}/reject`, {}), `Rejected #${x.id}.`)}
                            className="cmd hair px-2 py-1 text-[10px]"
                          >
                            Reject
                          </button>
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            </Panel>
          </div>
          <div className="bento">
            <Panel index="L" title="Audit log" aside={a.verified ? "chain verified" : "CHAIN BROKEN"}>
              <div className="num mb-2 text-[10px] text-ink-3">
                head {shortHash(a.head, 6)} · {int(a.length)} entries
              </div>
              <ol className="grid gap-1 text-[10.5px]">
                {a.entries.slice(0, 10).map((e) => (
                  <li key={e.seq} className="num flex gap-2 border-b border-line pb-1 last:border-b-0">
                    <span className="w-8 shrink-0 text-ink-3">{e.seq}</span>
                    <span className="w-28 shrink-0 truncate">{e.action}</span>
                    <span className="truncate text-ink-2" title={e.detail}>
                      {e.actor}
                    </span>
                  </li>
                ))}
              </ol>
            </Panel>
          </div>
          <div className="bento">
            <Panel index="N" title="Node health">
              <ul className="grid gap-1 text-[11px]">
                {Array.from({ length: n.n }, (_, i) => {
                  const down = n.partitioned.includes(i);
                  return (
                    <li key={i} className="num flex justify-between">
                      <span>replica {i}</span>
                      <span style={{ color: down ? "var(--accent-amber)" : "var(--state-locally-final)" }}>{down ? "PARTITIONED" : "HEALTHY"}</span>
                    </li>
                  );
                })}
              </ul>
              <div className="mt-2 text-[10px] text-ink-3">Node logs are redacted of [TS] values server-side.</div>
            </Panel>
          </div>
        </div>
      </div>
    </div>
  );
}
