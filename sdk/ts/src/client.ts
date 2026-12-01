/** Typed client for the dev console API (`ff-console-api`, 127.0.0.1 only). */
import { toHex } from "./bytes.ts";
import type { Address } from "./eth.ts";
import { parseExitPath, verifyExitPath, type ExitPath } from "./exit.ts";

export interface ApiError {
  error: string;
}

export class ConsoleApi {
  private readonly base: string;
  constructor(base = "http://127.0.0.1:7341") {
    this.base = base;
  }

  private async req<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await fetch(this.base + path, {
      method,
      headers: body === undefined ? {} : { "content-type": "application/json" },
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
  propose(actor: string, kind: Record<string, unknown>, activateInBatches: number) {
    return this.req<{ id: number; activate_at_batch: number }>("POST", "/api/v1/proposals", {
      actor,
      kind,
      activate_in_batches: activateInBatches,
    });
  }
  approve(actor: string, id: number) {
    return this.req<{ id: number; status: string }>("POST", `/api/v1/proposals/${id}/approve`, { actor });
  }
  /** Latest GLOBALLY_FINAL window the node serves exit paths from. */
  exitLatest<T = unknown>() {
    return this.req<T>("GET", "/api/v1/exit/latest");
  }
  /**
   * DA mode 1: fetch, parse and locally verify this account's exit path. Cache the result: it
   * is what the client claims with if the operators stop serving.
   */
  async exitPath(account: Address, token: Address, domain = 1, windowId?: bigint): Promise<ExitPath> {
    const q = new URLSearchParams({ account: toHex(account), token: toHex(token), domain: String(domain) });
    if (windowId !== undefined) q.set("window_id", windowId.toString());
    const p = parseExitPath(await this.req<unknown>("GET", `/api/v1/exit/path?${q}`));
    if (!verifyExitPath(p)) throw new Error("node served an exit path that does not verify");
    return p;
  }
  reject(actor: string, id: number) {
    return this.req<{ id: number; status: string }>("POST", `/api/v1/proposals/${id}/reject`, { actor });
  }
}
