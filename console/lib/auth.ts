"use client";
// Console sign-in (P5-6): OIDC with the organisation's identity provider, then a passkey. The
// API issues a bearer session only after both. Approvals are signed in the approver's wallet;
// the API never holds an approver key.
//
// Dev: the API's synthetic identity provider stands in for SSO, a software passkey stands in
// for the hardware key, and a software wallet holds the synthetic ops keys. Pilot: the browser's
// own WebAuthn (navigator.credentials) and the approver's hardware wallet.
import { ed25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha2";

export const DEV_MODE = process.env.NEXT_PUBLIC_FF_AUTH_MODE !== "pilot";

/**
 * The session travels in an HttpOnly cookie the API sets after the passkey step, so page
 * scripts never see it. Requests that change state add this header, which a cross-site page
 * cannot send; the API refuses cookie-only writes without it.
 */
export function authHeaders(): Record<string, string> {
  return { "x-ff-csrf": "1" };
}

const te = new TextEncoder();
const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const buf = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;
const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const unhex = (h: string) => Uint8Array.from((h.replace(/^0x/, "").match(/../g) ?? []).map((x) => parseInt(x, 16)));
const tohex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

async function call<T>(path: string, body?: unknown, token?: string, method = "POST"): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (token) headers.authorization = `Bearer ${token}`;
  const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const j = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
  if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
  return j as T;
}

export interface Finish {
  token: string;
  user: string;
  challenge: string;
  rp_id: string;
  registered: boolean;
  credential_ids: string[];
}

// ------------------------------------------------------------------ passkeys

// ff:synthetic-begin: dev software passkey, same derivation as ff_auth::dev::dev_passkey.
function devPasskeySecret(user: string): Uint8Array {
  return sha256(te.encode(`ff-dev-passkey/${user}`));
}
// ff:synthetic-end

const SPKI_P256 = unhex("3059301306072a8648ce3d020106082a8648ce3d030107034200");

function devRegister(user: string, rpId: string, challenge: Uint8Array) {
  const sk = devPasskeySecret(user);
  const pub = p256.getPublicKey(sk, false);
  const credId = sha256(p256.getPublicKey(sk, true)).slice(0, 16);
  const cd = te.encode(JSON.stringify({ type: "webauthn.create", challenge: b64u(challenge), origin: location.origin }));
  const ad = new Uint8Array([...sha256(te.encode(rpId)), 0x45, 0, 0, 0, 0, ...new Uint8Array(16), 0, credId.length, ...credId]);
  return { client_data_json: b64u(cd), authenticator_data: b64u(ad), credential_id: b64u(credId), public_key: b64u(new Uint8Array([...SPKI_P256, ...pub])) };
}

function devAssert(user: string, rpId: string, challenge: Uint8Array, credentialId: string) {
  const sk = devPasskeySecret(user);
  const cd = te.encode(JSON.stringify({ type: "webauthn.get", challenge: b64u(challenge), origin: location.origin }));
  const ad = new Uint8Array([...sha256(te.encode(rpId)), 0x05, 0, 0, 0, 0]);
  const sig = p256.sign(sha256(new Uint8Array([...ad, ...sha256(cd)])), sk, { lowS: true });
  return { credential_id: credentialId, client_data_json: b64u(cd), authenticator_data: b64u(ad), signature: b64u(sig.toDERRawBytes()) };
}

async function browserRegister(user: string, rpId: string, challenge: Uint8Array) {
  const c = (await navigator.credentials.create({
    publicKey: {
      challenge: buf(challenge),
      rp: { id: rpId, name: "Future Flash console" },
      user: { id: buf(te.encode(user)), name: user, displayName: user },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
      attestation: "none",
    },
  })) as PublicKeyCredential;
  const r = c.response as AuthenticatorAttestationResponse;
  const spki = r.getPublicKey();
  if (!spki || r.getPublicKeyAlgorithm() !== -7) throw new Error("this passkey does not use ES256");
  return {
    client_data_json: b64u(new Uint8Array(r.clientDataJSON)),
    authenticator_data: b64u(new Uint8Array(r.getAuthenticatorData())),
    credential_id: b64u(new Uint8Array(c.rawId)),
    public_key: b64u(new Uint8Array(spki)),
  };
}

async function browserAssert(rpId: string, challenge: Uint8Array, ids: string[]) {
  const c = (await navigator.credentials.get({
    publicKey: { challenge: buf(challenge), rpId, userVerification: "required", allowCredentials: ids.map((id) => ({ type: "public-key" as const, id: buf(unb64u(id)) })) },
  })) as PublicKeyCredential;
  const r = c.response as AuthenticatorAssertionResponse;
  return {
    credential_id: b64u(new Uint8Array(c.rawId)),
    client_data_json: b64u(new Uint8Array(r.clientDataJSON)),
    authenticator_data: b64u(new Uint8Array(r.authenticatorData)),
    signature: b64u(new Uint8Array(r.signature)),
  };
}

/** Second factor after OIDC: register a passkey on first sign-in, assert it afterwards. */
async function passkeyStep(f: Finish, enrollmentCode?: string): Promise<void> {
  const ch = unb64u(f.challenge);
  if (f.registered) {
    const body = DEV_MODE ? devAssert(f.user, f.rp_id, ch, f.credential_ids[0]!) : await browserAssert(f.rp_id, ch, f.credential_ids);
    await call("/api/v1/auth/passkey/assert", body, f.token);
  } else {
    const body = DEV_MODE ? devRegister(f.user, f.rp_id, ch) : await browserRegister(f.user, f.rp_id, ch);
    await call("/api/v1/auth/passkey/register", { ...body, enrollment_code: enrollmentCode }, f.token);
  }
  // The response set the session cookie.
}

/**
 * Step 1 of sign-in: the API opens an attempt (bound to this browser by an HttpOnly cookie) and
 * returns the identity provider's authorization URL; the browser goes there. Pilot: Google
 * Workspace. Dev: the API's synthetic provider, told which dev account signs in.
 */
export async function startSignIn(devUser?: string): Promise<void> {
  const s = await call<{ authorize_url: string }>("/api/v1/auth/oidc/start");
  const url = DEV_MODE && devUser ? `${s.authorize_url}&user=${encodeURIComponent(devUser)}` : s.authorize_url;
  location.assign(url);
}

/**
 * Step 2, on the callback page: hand the provider's code and state to the API, which exchanges
 * the code itself. Returns what the passkey step needs.
 */
export async function finishSignIn(code: string, state: string): Promise<Finish> {
  return call<Finish>("/api/v1/auth/oidc/finish", { code, state });
}

/** Step 3: the passkey. A first sign-in registers one (pilot: with an enrollment code). */
export async function completePasskey(f: Finish, enrollmentCode?: string): Promise<void> {
  await passkeyStep(f, enrollmentCode);
}

export async function signOut(): Promise<void> {
  await fetch("/api/v1/auth/logout", { method: "POST", headers: authHeaders() }).catch(() => {});
}

// ------------------------------------------------------------------ approver wallet

// ff:synthetic-begin: dev software wallet holding the synthetic ops keys (ff_console_api::dev_ops_key).
function devOpsSecret(i: number): Uint8Array {
  return new Uint8Array(32).fill(0x70 + i);
}
// ff:synthetic-end

/**
 * Sign a proposal digest in the approver's wallet. Dev: the software wallet. Pilot: the
 * hardware wallet integration (not part of this build) replaces this function.
 */
export async function walletSign(opsKeyIndex: number, digestHex: string): Promise<string> {
  if (!DEV_MODE) throw new Error("connect the approver hardware wallet");
  return tohex(ed25519.sign(unhex(digestHex), devOpsSecret(opsKeyIndex)));
}
