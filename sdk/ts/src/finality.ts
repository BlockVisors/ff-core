/** Three-tier finality (A11). SPECULATIVE is internal to replicas and never reaches clients. */

export type Finality = "LOCALLY_FINAL" | "GLOBALLY_FINAL";

export interface Receipt {
  receiptId: string;
  account: number;
  batchSeq: number;
  finality: Finality;
  qcHash: string;
  /** Present once the L1 verifier accepted the window covering this batch. */
  l1Tx?: string | null;
}

/** Fills may be shown and traded against once LOCALLY_FINAL (2f+1 quorum commit). */
export function tradable(r: Receipt): boolean {
  return r.finality === "LOCALLY_FINAL" || r.finality === "GLOBALLY_FINAL";
}

/** Withdrawals and cross-domain transfers stay locked until GLOBALLY_FINAL. */
export function withdrawalUnlocked(r: Receipt): boolean {
  return r.finality === "GLOBALLY_FINAL" && !!r.l1Tx;
}
