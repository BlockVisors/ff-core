// Shapes served by the dev console API (`ff-console-api`). The server redacts [TS] names before
// sending, so none of these types carry thresholds, margins or breaker ceilings.

export type FinalityState = "SPECULATIVE" | "LOCALLY_FINAL" | "GLOBALLY_FINAL";

export interface QuarantineEvent {
  time_ns: number;
  key_class: string;
  disposition: string;
  score: string;
  hysteresis: string;
  model_version: number;
  breaker_open: boolean;
}

export interface WindowRow {
  window_id: number;
  state: "ACCUMULATING" | "FOLDING" | "COMPRESSING" | "SUBMITTED" | "GLOBALLY_FINAL";
  transitions: number;
  batches: [number, number];
  age_ms: number;
  close_reason: string;
  pi_hash: string;
  exit_root: string;
  cert: string;
  l1_tx: string | null;
}

export interface ReceiptRow {
  receipt_id: string;
  account: number;
  batch_seq: number;
  status: string;
  fills: number;
  finality: Exclude<FinalityState, "SPECULATIVE">;
  qc_hash: string;
  l1_tx: string | null;
}

export interface Snapshot {
  as_of_ms: number;
  environment: string;
  neighborhood: {
    n: number;
    f: number;
    replicas_healthy: number;
    partitioned: number[];
    epoch: number;
    committed_batch: number;
    mempool: number;
    state_transfers: number;
    messages_dropped: number;
    commit_latency_label: string;
    /** Bucketed (upper edge, at most 12.5% high); simulated network in dev. */
    commit_latency_us?: { p50: number; p99: number; max: number } | null;
    /** Committed requests the sequencer skipped at τ_v, parts per million. */
    tau_v_skip_ppm?: number | null;
  };
  firewall: {
    inspected: number;
    forward: number;
    fallback: number;
    delay: number;
    quarantine: number;
    quarantine_fraction_ppm: number;
    breaker: "OPEN" | "CLOSED";
    breaker_trips: number;
    model_version: number;
    verdict_reads?: number;
    stale_read_ppm?: number | null;
    torn_read_ppm?: number | null;
    classifier_rtt: number | null;
    ece: number | null;
    recent_quarantine: QuarantineEvent[];
  };
  settlement: {
    params: { n_max: number; t_max_ms: number; a_max_ms: number; t_force_ms: number; backlog_bound: number };
    open_window: { transitions: number; age_ms: number };
    backlog: number;
    oldest_withdrawal_age_ms: number | null;
    forced_queue_depth: number;
    exit_mode: boolean;
    proof_mode: string;
    windows: WindowRow[];
  };
  receipts: { recent_locally_final: number; recent_globally_final: number; recent: ReceiptRow[] };
  violations: Record<string, number>;
}

export interface ApiKey {
  id: number;
  tenant: number;
  label: string;
  scopes: string[];
  revoked: boolean;
}

export interface Tenant {
  id: number;
  name: string;
  markets: number[];
  family1: { enabled: boolean; profile: "Conservative" | "Standard" | "Strict"; disposition: "Drop" | "DelayReinspect" | "ShadowExecute" };
  modules: Record<string, [string, number]>;
  keys: ApiKey[];
}

export interface User {
  id: string;
  tenant: number | null;
  role: "Viewer" | "Operator" | "Approver" | "Admin";
  hardware_key: string | null;
  ops_key_index: number | null;
}

export interface TenantsResp {
  tenancy: string;
  committed_batch: number;
  family3: { mode: string; visible: boolean; reason: string };
  tenants: Tenant[];
  users: User[];
}

export interface Proposal {
  id: number;
  kind: Record<string, Record<string, unknown>>;
  proposer: string;
  activate_at_batch: number;
  status: "Pending" | "Approved" | "Active" | "Rejected" | "Expired";
  approvals: { ops_key_index: number; approver: string }[];
  /** What an approver's wallet signs (ed25519). */
  digest?: string;
}

export interface ProposalsResp {
  threshold: number;
  min_lead_batches: number;
  committed_batch: number;
  proposals: Proposal[];
}

export interface AuditEntry {
  seq: number;
  time_ns: number;
  actor: string;
  action: string;
  detail: string;
  hash: string;
}

export interface AuditResp {
  length: number;
  head: string;
  verified: boolean;
  entries: AuditEntry[];
}

export interface Credential {
  status: string;
  module_hash: string;
  cost_model_id: string;
  host_interface_id: string;
  corpus_version: number;
  corpus_root: string;
  attestors: string[];
  signatures: number;
  threshold: string;
  submission_time: string;
  expiry: string;
  oim: string;
  lec: string;
  ece: string;
  fuel_p99: string;
  peak_pages: number;
  payload_digest: string;
  public_segments_revealed: number[];
  wall_clock_note: string;
}

export interface CredentialsResp {
  determinism_label: string;
  source: string;
  credentials: Credential[];
}
