/** keccak / EIP-191 / secp256k1 recovery, matching `ff_settle::eth` and the contracts. */
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { concat, type Bytes } from "./bytes.ts";

export type Address = Bytes; // 20 bytes

export function keccak(...parts: Bytes[]): Bytes {
  return keccak_256(concat(...parts));
}

export function eip191(msg32: Bytes): Bytes {
  return keccak(new TextEncoder().encode("\x19Ethereum Signed Message:\n32"), msg32);
}

export function addressOfPublicKey(uncompressed65: Bytes): Address {
  return keccak(uncompressed65.slice(1)).slice(12);
}

/** Recover the signer of a 65-byte r‖s‖v (v = 27/28) signature. High-s signatures are refused. */
export function recover(prehash: Bytes, sig65: Bytes): Address | null {
  if (sig65.length !== 65) return null;
  const v = sig65[64]! - 27;
  if (v !== 0 && v !== 1) return null;
  try {
    const s = secp256k1.Signature.fromCompact(sig65.slice(0, 64)).addRecoveryBit(v);
    if (s.hasHighS()) return null;
    return addressOfPublicKey(s.recoverPublicKey(prehash).toRawBytes(false));
  } catch {
    return null;
  }
}
