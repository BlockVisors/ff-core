/**
 * Typed client for the console API (`ff-console-api`). Control-plane calls need a console
 * session token (OIDC sign-in plus a passkey, done by the console app); exit paths need an
 * account session opened with the account's settlement key (`exitSession`).
 */
import { toHex, type Bytes } from "./bytes.ts";
import type { Address } from "./eth.ts";
import { parseExitPath, verifyExitPath, type ExitPath } from "./exit.ts";
import { checkAccountChallenge, checkSessionSignature, type AccountChallenge, type AccountSessionTypedData } from "./session.ts";

/**
 * Wallet hook: sign EIP-712 typed data (`eth_signTypedData_v4` with `typedData`), returning
 * r‖s‖v (65 bytes). `digest` is the hash the signature must cover; a software signer can sign
 * it directly.
 */
export type TypedDataSign = (typedData: AccountSessionTypedData, digest: Bytes) => Promise<Bytes>;

export interface ApiError {
  error: string;
}

export class ConsoleApi {
  private readonly base: string;
  /** Console session token (bearer), set after sign-in. */
  token?: string;
  constructor(base = "http://127.0.0.1:7341", token?: string) {
    this.base = base;
    this.token = token;
  }

  private async req<T>(method: string, path: string, body?: unknown, token = this.token): Promise<T> {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["content-type"] = "application/json";
    if (token) headers.authorization = `Bearer ${token}`;
    const res = await fetch(this.base + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const json = (await res.json()) as T | ApiError;
    if (!res.ok) throw new Error((json as ApiError).error ?? `HTTP ${res.status}`);
    return json as T;
  }

  snapshot<T = unknown>() {
    return this.req<T>("GET", "/api/v1/snapshot");
  }
  tenants<T = unknown>() {
    return this.req<T>("GET", "/api/v1/tenants");
  }
  proposals<T = unknown>() {
    return this.req<T>("GET", "/api/v1/proposals");
  }
  audit<T = unknown>(limit = 100) {
    return this.req<T>("GET", `/api/v1/audit?limit=${limit}`);
  }
  credentials<T = unknown>() {
    return this.req<T>("GET", "/api/v1/crucible/credentials");
  }
  /** The proposer is the signed-in user. */
  propose(kind: Record<string, unknown>, activateInBatches: number) {
    return this.req<{ id: number; activate_at_batch: number }>("POST", "/api/v1/proposals", {
      kind,
      activate_in_batches: activateInBatches,
    });
  }
  /** `signature`: ed25519 over the proposal's `digest`, made in the approver's wallet. */
  approve(id: number, signature: Bytes) {
    return this.req<{ id: number; status: string }>("POST", `/api/v1/proposals/${id}/approve`, {
      signature: toHex(signature).slice(2),
    });
  }
  /** Latest GLOBALLY_FINAL window the node serves exit paths from. */
  exitLatest<T = unknown>() {
    return this.req<T>("GET", "/api/v1/exit/latest");
  }
  /**
   * Open an exit-path session for `account`: fetch a challenge, check it (account, chain,
   * origin, expiry and a locally computed digest), have the wallet sign the typed data, and return
   * the session token.
   */
  async exitSession(account: Address, sign: TypedDataSign, expect: { chainId: bigint; origin: string }): Promise<string> {
    const c = await this.req<AccountChallenge>("GET", `/api/v1/exit/challenge?account=${toHex(account)}`, undefined, "");
    const { typedData, digest } = checkAccountChallenge(c, { account, ...expect, nowS: BigInt(Math.floor(Date.now() / 1000)) });
    const sig = checkSessionSignature(digest, await sign(typedData, digest), account);
    const r = await this.req<{ token: string }>(
      "POST",
      "/api/v1/exit/session",
      { account: c.account, nonce: c.nonce, expires_s: c.expires_s, signature: toHex(sig) },
      "",
    );
    return r.token;
  }

  /**
   * DA mode 1: fetch, parse and locally verify this account's exit path (needs the account's
   * session from `exitSession`). Cache the result: it is what the client claims with if the
   * operators stop serving.
   */
  async exitPath(account: Address, token: Address, session: string, domain = 1, windowId?: bigint): Promise<ExitPath> {
    const q = new URLSearchParams({ account: toHex(account), token: toHex(token), domain: String(domain) });
    if (windowId !== undefined) q.set("window_id", windowId.toString());
    const p = parseExitPath(await this.req<unknown>("GET", `/api/v1/exit/path?${q}`, undefined, session));
    if (!verifyExitPath(p)) throw new Error("node served an exit path that does not verify");
    return p;
  }
  reject(id: number) {
    return this.req<{ id: number; status: string }>("POST", `/api/v1/proposals/${id}/reject`, {});
  }
}
