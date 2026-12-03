/**
 * Exit-path account sessions (H-2), matching `ff_auth::account`. The node issues a challenge;
 * the client rebuilds the EIP-712 typed data from the fields, checks the node's digest against
 * its own, and only then lets the wallet sign. The wallet shows the action, origin, account
 * and expiry in words (A-6), and a node cannot get a signature over anything else.
 */
import { be, concat, fromHex, toHex, type Bytes } from "./bytes.ts";
import { keccak, recover, type Address } from "./eth.ts";

export const SESSION_DOMAIN = { name: "Future Flash", version: "1" } as const;
export const SESSION_ACTION = "Open an exit-path session";

const enc = (s: string) => new TextEncoder().encode(s);
const DOMAIN_TYPE = enc("EIP712Domain(string name,string version,uint256 chainId)");
const SESSION_TYPE = enc("AccountSession(string action,string origin,address account,bytes32 nonce,uint64 expires)");
const word = (x: bigint) => be(x, 32);
const addrWord = (a: Address) => concat(new Uint8Array(12), a);

export function sessionDomainSeparator(chainId: bigint): Bytes {
  return keccak(keccak(DOMAIN_TYPE), keccak(enc(SESSION_DOMAIN.name)), keccak(enc(SESSION_DOMAIN.version)), word(chainId));
}

export function sessionStructHash(origin: string, account: Address, nonce: Bytes, expiresS: bigint): Bytes {
  return keccak(keccak(SESSION_TYPE), keccak(enc(SESSION_ACTION)), keccak(enc(origin)), addrWord(account), nonce, word(expiresS));
}

/** EIP-712 digest: keccak(0x19 0x01 ‖ domainSeparator ‖ hashStruct). */
export function accountChallengeDigest(
  chainId: bigint,
  origin: string,
  account: Address,
  nonce: Bytes,
  expiresS: bigint,
): Bytes {
  return keccak(new Uint8Array([0x19, 0x01]), sessionDomainSeparator(chainId), sessionStructHash(origin, account, nonce, expiresS));
}

/** The JSON a wallet takes for `eth_signTypedData_v4`. */
export interface AccountSessionTypedData {
  types: {
    EIP712Domain: { name: string; type: string }[];
    AccountSession: { name: string; type: string }[];
  };
  primaryType: "AccountSession";
  domain: { name: string; version: string; chainId: string };
  message: { action: string; origin: string; account: string; nonce: string; expires: string };
}

export function accountSessionTypedData(
  chainId: bigint,
  origin: string,
  account: Address,
  nonce: Bytes,
  expiresS: bigint,
): AccountSessionTypedData {
  return {
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
      ],
      AccountSession: [
        { name: "action", type: "string" },
        { name: "origin", type: "string" },
        { name: "account", type: "address" },
        { name: "nonce", type: "bytes32" },
        { name: "expires", type: "uint64" },
      ],
    },
    primaryType: "AccountSession",
    domain: { ...SESSION_DOMAIN, chainId: chainId.toString() },
    message: { action: SESSION_ACTION, origin, account: toHex(account), nonce: toHex(nonce), expires: expiresS.toString() },
  };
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
 * expects, not expired, and a digest the client computes itself. Returns the typed data for
 * the wallet and the digest its signature must cover.
 */
export function checkAccountChallenge(
  c: AccountChallenge,
  expect: { account: Address; chainId: bigint; origin: string; nowS: bigint },
): { typedData: AccountSessionTypedData; digest: Bytes } {
  const account = fromHex(c.account);
  if (account.length !== 20 || !account.every((b, i) => b === expect.account[i])) throw new Error("challenge is for another account");
  if (BigInt(c.chain_id) !== expect.chainId) throw new Error("challenge is for another chain");
  if (c.origin !== expect.origin) throw new Error("challenge is for another origin");
  if (BigInt(c.expires_s) < expect.nowS) throw new Error("challenge expired");
  const nonce = fromHex(c.nonce);
  if (nonce.length !== 32) throw new Error("bad nonce");
  const exp = BigInt(c.expires_s);
  const d = accountChallengeDigest(expect.chainId, expect.origin, account, nonce, exp);
  const served = fromHex(c.digest);
  if (served.length !== 32 || !served.every((b, i) => b === d[i])) throw new Error("node served a digest that does not match its challenge");
  return { typedData: accountSessionTypedData(expect.chainId, expect.origin, account, nonce, exp), digest: d };
}

/**
 * Check a wallet's typed-data signature (r‖s‖v, v as 27/28 or 0/1) recovers to `account`, and
 * return it with v as 27/28.
 */
export function checkSessionSignature(digest: Bytes, sig: Bytes, account: Address): Bytes {
  if (sig.length !== 65) throw new Error("signature must be 65 bytes");
  const s = sig.slice();
  if (s[64]! < 2) s[64] = s[64]! + 27;
  const a = recover(digest, s);
  if (!a || !a.every((b, i) => b === account[i])) throw new Error("wallet signature does not recover to the account");
  return s;
}
