// CrucibleCredentialCard (A11, App. A.2): credential passport. No grading tiers; the status is
// exactly "CREDENTIAL ISSUED". Hidden-segment results appear only as aggregates.
import { shortHash } from "@/lib/format";
import type { Credential } from "@/lib/types";
import { Chip } from "./FinalityBadge";

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-line py-1.5 text-[11px] last:border-b-0">
      <span className="text-ink-2">{k}</span>
      <span className="num truncate text-right">{v}</span>
    </div>
  );
}

export function CrucibleCredentialCard({ c }: { c: Credential }) {
  const exp = new Date(Number(c.expiry) * 1000).toISOString().slice(0, 10);
  return (
    <div className="hair bg-elevated p-4">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="cmd text-[11px]">Credential passport</div>
        <Chip tone="credential">{c.status}</Chip>
      </div>
      <Row k="module_hash" v={<span title={c.module_hash}>{shortHash(c.module_hash, 6)}</span>} />
      <Row k="cost_model_id" v={<span title={c.cost_model_id}>{shortHash(c.cost_model_id, 6)}</span>} />
      <Row k="host_interface_id" v={<span title={c.host_interface_id}>{shortHash(c.host_interface_id, 6)}</span>} />
      <Row k="corpus" v={`v${c.corpus_version} · ${shortHash(c.corpus_root)}`} />
      <Row k="attestor signatures" v={`${c.signatures} (threshold ${c.threshold})`} />
      <Row k="expiry" v={exp} />
      <Row k="payload digest" v={<span title={c.payload_digest}>{shortHash(c.payload_digest, 6)}</span>} />
    </div>
  );
}
