/**
 * Exit Mode claims (matches `ff_settle::exit_tree` and `ExitMerkle.sol`): leaf =
 * keccak(0x00 ‖ account ‖ token ‖ domain(4) ‖ available(32) ‖ locked(32)); node = keccak(0x01 ‖
 * min ‖ max) (sorted pair); nullifier = keccak("ff-exit-nullifier/v1" ‖ account ‖ token ‖
 * domain(4) ‖ exitEpoch(8)). The contract recomputes the nullifier on-chain.
 */
import { be, compare, concat, type Bytes } from "./bytes.ts";
import { keccak, type Address } from "./eth.ts";

export interface ExitEntry {
  account: Address;
  token: Address;
  domain: number;
  available: bigint;
  locked: bigint;
}

export function exitLeaf(e: ExitEntry): Bytes {
  return keccak(Uint8Array.of(0), e.account, e.token, be(e.domain, 4), be(e.available, 32), be(e.locked, 32));
}

export function exitNode(a: Bytes, b: Bytes): Bytes {
  return compare(a, b) < 0 ? keccak(Uint8Array.of(1), a, b) : keccak(Uint8Array.of(1), b, a);
}

export function verifyExitProof(root: Bytes, leaf: Bytes, proof: Bytes[]): boolean {
  return compare(proof.reduce((h, s) => exitNode(h, s), leaf), root) === 0;
}

export function exitNullifier(account: Address, token: Address, domain: number, exitEpoch: bigint): Bytes {
  return keccak(new TextEncoder().encode("ff-exit-nullifier/v1"), account, token, be(domain, 4), be(exitEpoch, 8));
}

function cmpEntry(a: ExitEntry, b: ExitEntry): number {
  return (
    compare(a.account, b.account) ||
    compare(a.token, b.token) ||
    a.domain - b.domain ||
    (a.available < b.available ? -1 : a.available > b.available ? 1 : 0) ||
    (a.locked < b.locked ? -1 : a.locked > b.locked ? 1 : 0)
  );
}

/** The client's cached copy of an accepted exit tree. */
export class ExitTree {
  readonly entries: ExitEntry[];
  private readonly levels: Bytes[][];

  constructor(entries: ExitEntry[]) {
    this.entries = [...entries].sort(cmpEntry);
    this.levels = [this.entries.map(exitLeaf)];
    while (this.levels.at(-1)!.length > 1) {
      const prev = this.levels.at(-1)!;
      const next: Bytes[] = [];
      for (let i = 0; i < prev.length; i += 2) next.push(i + 1 < prev.length ? exitNode(prev[i]!, prev[i + 1]!) : prev[i]!);
      this.levels.push(next);
    }
  }

  root(): Bytes {
    return this.levels.at(-1)?.[0] ?? new Uint8Array(32);
  }

  proof(index: number): Bytes[] {
    const out: Bytes[] = [];
    let i = index;
    for (const level of this.levels.slice(0, -1)) {
      const sib = i ^ 1;
      if (sib < level.length) out.push(level[sib]!);
      i >>= 1;
    }
    return out;
  }

  find(account: Address, token: Address, domain: number): number {
    return this.entries.findIndex(
      (e) => compare(e.account, account) === 0 && compare(e.token, token) === 0 && e.domain === domain,
    );
  }
}

export interface ExitClaim {
  entry: ExitEntry;
  proof: Bytes[];
  exitRoot: Bytes;
  exitEpoch: bigint;
  nullifier: Bytes;
}

/** Assemble and locally check a claim for `SettlementVerifier.exitWithdraw`. */
export function buildClaim(tree: ExitTree, account: Address, token: Address, domain: number, exitEpoch: bigint): ExitClaim {
  const i = tree.find(account, token, domain);
  if (i < 0) throw new Error("not in exit tree");
  const entry = tree.entries[i]!;
  const proof = tree.proof(i);
  const exitRoot = tree.root();
  if (!verifyExitProof(exitRoot, exitLeaf(entry), proof)) throw new Error("proof mismatch");
  return { entry, proof, exitRoot, exitEpoch, nullifier: exitNullifier(account, token, domain, exitEpoch) };
}
