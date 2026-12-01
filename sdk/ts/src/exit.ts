/**
 * Exit Mode claims (matches `ff_settle::exit_tree` and `ExitMerkle.sol`): leaf =
 * keccak(0x00 ‖ account ‖ token ‖ domain(4) ‖ available(32) ‖ locked(32)); node = keccak(0x01 ‖
 * min ‖ max) (sorted pair); nullifier = keccak("ff-exit-nullifier/v1" ‖ account ‖ token ‖
 * domain(4) ‖ exitEpoch(8)). The contract recomputes the nullifier on-chain.
 */
import { be, compare, concat, fromHex, type Bytes } from "./bytes.ts";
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

/** One account's exit path as served by a node (`GET /api/v1/exit/path`, DA mode 1). */
export interface ExitPath {
  windowId: bigint;
  lastBatchSeq: bigint;
  piHash: Bytes;
  l1Tx: Bytes;
  exitRoot: Bytes;
  entry: ExitEntry;
  leaf: Bytes;
  proof: Bytes[];
}

/** Parse the node's JSON. Throws on malformed input; does not verify (see `verifyExitPath`). */
export function parseExitPath(json: any): ExitPath {
  const h = (x: unknown, len: number, what: string): Bytes => {
    if (typeof x !== "string") throw new Error(`${what}: expected hex string`);
    const b = fromHex(x);
    if (b.length !== len) throw new Error(`${what}: expected ${len} bytes`);
    return b;
  };
  if (json?.finality !== "GLOBALLY_FINAL") throw new Error("path is not from a GLOBALLY_FINAL window");
  const e = json.entry ?? {};
  return {
    windowId: BigInt(json.window_id),
    lastBatchSeq: BigInt(json.last_batch_seq),
    piHash: h(json.pi_hash, 32, "pi_hash"),
    l1Tx: h(json.l1_tx, 32, "l1_tx"),
    exitRoot: h(json.exit_root, 32, "exit_root"),
    entry: {
      account: h(e.account, 20, "entry.account"),
      token: h(e.token, 20, "entry.token"),
      domain: Number(e.domain),
      available: BigInt(e.available),
      locked: BigInt(e.locked),
    },
    leaf: h(json.leaf, 32, "leaf"),
    proof: (json.proof as unknown[]).map((x, i) => h(x, 32, `proof[${i}]`)),
  };
}

/**
 * Check a served path locally: the leaf is this entry's leaf and the proof reaches the exit
 * root. The caller must still check that `exitRoot` is the root accepted on L1 for `windowId`
 * (the contract does this at claim time) before relying on it.
 */
export function verifyExitPath(p: ExitPath): boolean {
  return compare(exitLeaf(p.entry), p.leaf) === 0 && verifyExitProof(p.exitRoot, p.leaf, p.proof);
}

/** Turn a verified, cached path into an Exit Mode claim for `SettlementVerifier.exitWithdraw`. */
export function claimFromPath(p: ExitPath, exitEpoch: bigint): ExitClaim {
  if (!verifyExitPath(p)) throw new Error("proof mismatch");
  const { account, token, domain } = p.entry;
  return {
    entry: p.entry,
    proof: p.proof,
    exitRoot: p.exitRoot,
    exitEpoch,
    nullifier: exitNullifier(account, token, domain, exitEpoch),
  };
}
