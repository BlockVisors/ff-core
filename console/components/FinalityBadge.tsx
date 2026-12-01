// Three-tier finality badge (A11, spec §5.1). SPECULATIVE renders only with `internal` set:
// it is a replica-internal state and must never appear on client execution feeds.
import type { FinalityState } from "@/lib/types";

const LABEL: Record<FinalityState, string> = {
  SPECULATIVE: "SPECULATIVE",
  LOCALLY_FINAL: "LOCALLY FINAL (2f+1)",
  GLOBALLY_FINAL: "GLOBALLY FINAL",
};

export function FinalityBadge({ state, internal = false, compact = false }: { state: FinalityState; internal?: boolean; compact?: boolean }) {
  if (state === "SPECULATIVE" && !internal) return null;
  const style =
    state === "SPECULATIVE"
      ? { border: "1px dashed var(--state-speculative)", color: "var(--state-speculative)" }
      : state === "LOCALLY_FINAL"
        ? { border: "1px solid var(--state-locally-final)", color: "var(--state-locally-final)", background: "var(--state-locally-final-bg)" }
        : { border: "1px solid var(--state-globally-final)", color: "var(--state-globally-final)", background: "var(--state-globally-final-bg)" };
  return (
    <span className="num inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-semibold" style={style} data-finality={state}>
      {compact ? (state === "LOCALLY_FINAL" ? "LOCAL" : state === "GLOBALLY_FINAL" ? "GLOBAL" : "SPEC") : LABEL[state]}
    </span>
  );
}

/** Generic state chip in one of the semantic colors. */
export function Chip({ tone, children }: { tone: "local" | "global" | "quarantine" | "zk" | "muted" | "credential"; children: React.ReactNode }) {
  const map = {
    local: ["var(--state-locally-final)", "var(--state-locally-final-bg)"],
    global: ["var(--state-globally-final)", "var(--state-globally-final-bg)"],
    credential: ["var(--state-credential)", "var(--state-credential-bg)"],
    quarantine: ["var(--state-quarantine)", "var(--state-quarantine-bg)"],
    zk: ["var(--state-zk)", "var(--state-zk-bg)"],
    muted: ["var(--text-muted)", "transparent"],
  } as const;
  const [c, bg] = map[tone];
  return (
    <span className="num inline-block whitespace-nowrap px-1.5 py-0.5 text-[10px] font-semibold" style={{ color: c, background: bg, border: `1px solid ${c}` }}>
      {children}
    </span>
  );
}
