/**
 * Window public inputs and the 2f+1 replica certificate checked on L1 (`ff_settle::pi`,
 * `SettlementVerifier.computePiHash`).
 */
import { be, compare, type Bytes } from "./bytes.ts";
import { eip191, keccak, recover, type Address } from "./eth.ts";

export interface PublicInputs {
  chainId: bigint;
  verifier: Address;
  windowId: bigint;
  firstBatchSeq: bigint;
  lastBatchSeq: bigint;
  sigmaPrev: Bytes;
  sigmaNext: Bytes;
  batchChainCommitment: Bytes;
  depositChainHead: Bytes;
  withdrawalChainHead: Bytes;
  exitRoot: Bytes;
  domainTotals: bigint[];
  forcedCovered: Bytes;
  forcedProcessed: bigint;
}

export function piHash(p: PublicInputs): Bytes {
  const totals = keccak(...p.domainTotals.map((t) => be(t, 32)));
  return keccak(
    new TextEncoder().encode("ff-window-pi/v1"),
    be(p.chainId, 32),
    p.verifier,
    be(p.windowId, 8),
    be(p.firstBatchSeq, 8),
    be(p.lastBatchSeq, 8),
    p.sigmaPrev,
    p.sigmaNext,
    p.batchChainCommitment,
    p.depositChainHead,
    p.withdrawalChainHead,
    p.exitRoot,
    totals,
    p.forcedCovered,
    be(p.forcedProcessed, 8),
  );
}

/** Number of distinct member signers, or an error string. Needs at least 2f+1. */
export function verifyCert(p: PublicInputs, sigs: Bytes[], members: Address[], f: number): number {
  const d = eip191(piHash(p));
  const seen: Address[] = [];
  sigs.forEach((s, i) => {
    const a = recover(d, s);
    if (!a) throw new Error(`bad signature ${i}`);
    if (!members.some((m) => compare(m, a) === 0)) throw new Error("signer is not a member");
    if (seen.some((m) => compare(m, a) === 0)) throw new Error("duplicate signer");
    seen.push(a);
  });
  if (seen.length < 2 * f + 1) throw new Error(`quorum not met: ${seen.length} < ${2 * f + 1}`);
  return seen.length;
}

