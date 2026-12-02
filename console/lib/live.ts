"use client";
// Live data: the snapshot arrives over SSE (server batches every 500 ms) and is committed to
// React state at most once per animation frame. Control-plane reads are polled. When the dev API
// is not running, every hook falls back to recorded fixtures and the shell says so.

import { useCallback, useEffect, useRef, useState } from "react";
import auditFx from "./fixtures/audit.json";
import credentialsFx from "./fixtures/credentials.json";
import proposalsFx from "./fixtures/proposals.json";
import snapshotFx from "./fixtures/snapshot.json";
import tenantsFx from "./fixtures/tenants.json";
import type { AuditResp, CredentialsResp, ProposalsResp, Snapshot, TenantsResp } from "./types";
import { authHeaders } from "./auth";

export const fixtures = {
  snapshot: snapshotFx as unknown as Snapshot,
  tenants: tenantsFx as unknown as TenantsResp,
  proposals: proposalsFx as unknown as ProposalsResp,
  audit: auditFx as unknown as AuditResp,
  credentials: credentialsFx as unknown as CredentialsResp,
};

type Source = "live" | "fixture" | "connecting";

const listeners = new Set<(s: Source) => void>();
let source: Source = "connecting";
function setSource(s: Source) {
  if (s === source) return;
  source = s;
  listeners.forEach((l) => l(s));
}

export function useSource(): Source {
  const [s, set] = useState<Source>(source);
  useEffect(() => {
    listeners.add(set);
    return () => void listeners.delete(set);
  }, []);
  return s;
}

export function useSnapshot(): Snapshot {
  const [snap, setSnap] = useState<Snapshot>(fixtures.snapshot);
  const latest = useRef<Snapshot | null>(null);
  const frame = useRef<number | null>(null);

  useEffect(() => {
    let es: EventSource | null = null;
    let fallback: ReturnType<typeof setTimeout> | null = setTimeout(() => setSource("fixture"), 3000);
    try {
      es = new EventSource("/api/v1/stream");
      es.addEventListener("snapshot", (ev) => {
        const data = JSON.parse((ev as MessageEvent<string>).data) as Snapshot;
        if (!data.neighborhood) return; // API still starting
        if (fallback) {
          clearTimeout(fallback);
          fallback = null;
        }
        setSource("live");
        latest.current = data;
        if (frame.current === null) {
          frame.current = requestAnimationFrame(() => {
            frame.current = null;
            if (latest.current) setSnap(latest.current);
          });
        }
      });
      es.onerror = () => setSource("fixture");
    } catch {
      setSource("fixture");
    }
    return () => {
      es?.close();
      if (fallback) clearTimeout(fallback);
      if (frame.current !== null) cancelAnimationFrame(frame.current);
    };
  }, []);
  return snap;
}

export function useApi<T>(path: string, fixture: T, refreshMs = 2000): { data: T; reload: () => void } {
  const [data, setData] = useState<T>(fixture);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let live = true;
    const load = async () => {
      try {
        const r = await fetch(path, { cache: "no-store", headers: authHeaders() });
        if (!r.ok) throw new Error(String(r.status));
        const j = (await r.json()) as T;
        if (live) setData(j);
      } catch {
        // keep fixture / last good value
      }
    };
    void load();
    const t = setInterval(load, refreshMs);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, [path, refreshMs, tick]);
  return { data, reload };
}

export async function post<T>(path: string, body: unknown): Promise<T> {
  const r = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json", ...authHeaders() },
    body: JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
  if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
  return j as T;
}

/** Throttled text for ARIA live regions: changes at most every `ms`. */
export function useThrottled<T>(value: T, ms = 5000): T {
  const [v, setV] = useState(value);
  const last = useRef(0);
  useEffect(() => {
    const now = Date.now();
    if (now - last.current >= ms) {
      last.current = now;
      setV(value);
      return;
    }
    const t = setTimeout(() => {
      last.current = Date.now();
      setV(value);
    }, ms - (now - last.current));
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}
