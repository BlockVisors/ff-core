/**
 * Order requests, encoded and signed exactly as ingress verifies them (`ff-wire`, format 2):
 * format(1) ‖ trader_handle(4) ‖ nonce(8) ‖ market_id(4) ‖ side(1) ‖ order_type(1) ‖ kind(1) ‖
 * price_ticks(8) ‖ qty(8) ‖ client_ref(8) ‖ expires_at_ns(8), all big-endian;
 * digest = sha256("ff-request/v2" ‖ enc).
 *
 * A request is valid only in batches with `batch_time_ns <= expires_at_ns`, and the sequencer
 * rejects an expiry more than MAX_TTL_NS past the batch time. Retrying the same signed bytes is
 * safe: the gateway answers DUPLICATE_COMMITTED with the original receipt until expiry.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha2";
import { be, concat, type Bytes } from "./bytes.ts";

export const REQUEST_FORMAT = 2;
export const ENCODED_LEN = 52;
/** Longest accepted validity window past the batch time (60 s). */
export const MAX_TTL_NS = 60_000_000_000n;
const DOMAIN = new TextEncoder().encode("ff-request/v2");

export const Side = { Buy: 0, Sell: 1 } as const;
export const OrderType = { Limit: 0, Ioc: 1, PostOnly: 2 } as const;
/**
 * `Withdraw` moves `qty` of asset `priceTicks` from the trader's available balance to its
 * settlement address on L1; it is paid out when the covering proof window is accepted.
 */
export const Kind = { New: 0, Cancel: 1, Replace: 2, Withdraw: 3 } as const;

export interface Request {
  traderHandle: number;
  /** Must equal the account's next nonce in the book. */
  nonce: bigint;
  marketId: number;
  side: number;
  orderType: number;
  kind: number;
  priceTicks: bigint;
  qty: bigint;
  clientRef: bigint;
  /** Signed expiry (unix ns). Not valid in any batch whose time is later. */
  expiresAtNs: bigint;
}

export interface SignedRequest {
  request: Request;
  pubkey: Bytes;
  signature: Bytes;
}

export function encodeRequest(r: Request): Bytes {
  return concat(
    Uint8Array.of(REQUEST_FORMAT),
    be(r.traderHandle, 4),
    be(r.nonce, 8),
    be(r.marketId, 4),
    Uint8Array.of(r.side, r.orderType, r.kind),
    be(r.priceTicks, 8),
    be(r.qty, 8),
    be(r.clientRef, 8),
    be(r.expiresAtNs, 8),
  );
}

export function requestDigest(r: Request): Bytes {
  return sha256(concat(DOMAIN, encodeRequest(r)));
}

/** Sign with a 32-byte ed25519 secret. For HSM/KMS keys, sign `requestDigest` there instead. */
export function signRequest(r: Request, secret: Bytes): SignedRequest {
  return {
    request: r,
    pubkey: ed25519.getPublicKey(secret),
    signature: ed25519.sign(requestDigest(r), secret),
  };
}

export function verifyRequest(s: SignedRequest): boolean {
  try {
    return ed25519.verify(s.signature, requestDigest(s.request), s.pubkey);
  } catch {
    return false;
  }
}

/** A withdrawal request: `amount` of book asset `asset` to the trader's settlement address. */
export function withdrawalRequest(p: {
  traderHandle: number;
  nonce: bigint;
  asset: number;
  amount: bigint;
  clientRef?: bigint;
  expiresAtNs: bigint;
}): Request {
  return {
    traderHandle: p.traderHandle,
    nonce: p.nonce,
    marketId: 0,
    side: Side.Buy,
    orderType: OrderType.Limit,
    kind: Kind.Withdraw,
    priceTicks: BigInt(p.asset),
    qty: p.amount,
    clientRef: p.clientRef ?? 0n,
    expiresAtNs: p.expiresAtNs,
  };
}
