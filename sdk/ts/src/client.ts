/** Typed client for the dev console API (`ff-console-api`, 127.0.0.1 only). */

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
  reject(actor: string, id: number) {
    return this.req<{ id: number; status: string }>("POST", `/api/v1/proposals/${id}/reject`, { actor });
  }
}
