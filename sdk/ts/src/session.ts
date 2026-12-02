/**
 * Exit-path account sessions (H-2), matching `ff_auth::account`. The node issues a challenge;
 * the client recomputes its digest from the fields and only then lets the wallet sign, so a
 * node cannot get a signature over anything else.
 */
import { be, concat, fromHex, type Bytes } from "./bytes.ts";
import { keccak, type Address } from "./eth.ts";

const DOMAIN = new TextEncoder().encode("ff-account-session/v1");

export function accountChallengeDigest(
  chainId: bigint,
  origin: string,
  account: Address,
  nonce: Bytes,
  expiresS: bigint,
): Bytes {
  const o = new TextEncoder().encode(origin);
  return keccak(concat(DOMAIN, be(chainId, 8), be(o.length, 4), o, account, nonce, be(expiresS, 8)));
}

export interface AccountChallenge {
  account: string;
  nonce: string;
  expires_s: number;
  chain_id: number;
  origin: string;
  digest: string;
}

/**
 * Check a node's challenge before signing: right account, the chain and origin the client
 * expects, not expired, and a digest the client computes itself. Returns the digest to sign
 * (EIP-191 personal_sign over these 32 bytes).
 */
export function checkAccountChallenge(
  c: AccountChallenge,
  expect: { account: Address; chainId: bigint; origin: string; nowS: bigint },
): Bytes {
  const account = fromHex(c.account);
  if (account.length !== 20 || !account.every((b, i) => b === expect.account[i])) throw new Error("challenge is for another account");
  if (BigInt(c.chain_id) !== expect.chainId) throw new Error("challenge is for another chain");
  if (c.origin !== expect.origin) throw new Error("challenge is for another origin");
  if (BigInt(c.expires_s) < expect.nowS) throw new Error("challenge expired");
  const nonce = fromHex(c.nonce);
  if (nonce.length !== 32) throw new Error("bad nonce");
  const d = accountChallengeDigest(expect.chainId, expect.origin, account, nonce, BigInt(c.expires_s));
  const served = fromHex(c.digest);
  if (served.length !== 32 || !served.every((b, i) => b === d[i])) throw new Error("node served a digest that does not match its challenge");
  return d;
}
