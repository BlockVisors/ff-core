// Pure formatting helpers (unit-tested with node --test).

/** Shorten a 0x hash for display: 0x1234…abcd. */
export function shortHash(h: string | null | undefined, keep = 4): string {
  if (!h) return "—";
  const s = h.startsWith("0x") ? h.slice(2) : h;
  if (s.length <= keep * 2) return `0x${s}`;
  return `0x${s.slice(0, keep)}…${s.slice(-keep)}`;
}

/** Thousands separators with a thin space so tabular numbers stay aligned. */
export function int(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  return Math.trunc(n).toLocaleString("en-US");
}

/** Parts per million as a percentage with fixed decimals (no float drift in the display). */
export function ppmPct(ppm: number, decimals = 3): string {
  const scale = 10 ** decimals;
  const v = Math.round((ppm * scale) / 10_000);
  const whole = Math.trunc(v / scale);
  const frac = String(Math.abs(v % scale)).padStart(decimals, "0");
  return `${whole}.${frac}%`;
}

/** Milliseconds as s with 2 decimals below a minute, else m:ss. */
export function dur(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—";
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)}s`;
  const m = Math.floor(ms / 60_000);
  const s = Math.floor((ms % 60_000) / 1000);
  if (m < 60) return `${m}m ${String(s).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

/** Ratio level for meters: ok below 0.6, warn below 0.9, critical otherwise. */
export function level(value: number, ceiling: number): "ok" | "warn" | "critical" {
  if (ceiling <= 0) return "critical";
  const r = value / ceiling;
  return r < 0.6 ? "ok" : r < 0.9 ? "warn" : "critical";
}

/** Human label for a proposal kind object such as {"Family1Profile": {...}}. */
export function proposalLabel(kind: Record<string, Record<string, unknown>>): string {
  const [name, body] = Object.entries(kind)[0] ?? ["Unknown", {}];
  const b = body ?? {};
  switch (name) {
    case "Family1Enable":
      return `Packet quarantine ${b.on ? "ON" : "OFF"} · tenant ${b.tenant}`;
    case "Family1Profile":
      return `Threshold profile → ${b.profile} · tenant ${b.tenant}`;
    case "Family1Disposition":
      return `Quarantine disposition → ${b.disposition} · tenant ${b.tenant}`;
    case "ModuleUpgrade":
      return `Module upgrade ${shortHash(String(b.module_hash))} · market ${b.market}`;
    case "ModuleRemove":
      return `Module remove · market ${b.market}`;
    case "WithdrawScope":
      return `Withdrawal scope ${b.enable ? "ON" : "OFF"} · key ${b.key_id}`;
    case "ProvisionAccount":
      return `New account ${b.account} with invite key ${shortHash(String(b.invite_key))} · tenant ${b.tenant}`;
    default:
      return name;
  }
}
