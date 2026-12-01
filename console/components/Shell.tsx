"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { createContext, useContext, useEffect, useState } from "react";
import { fixtures, useApi } from "@/lib/live";
import type { TenantsResp } from "@/lib/types";
import { FutureFlashMark } from "./Mark";
import { StatusStrip } from "./StatusStrip";

const NAV = [
  { href: "/deployment", label: "Deployment", n: "A.1" },
  { href: "/crucible", label: "Crucible", n: "A.2" },
  { href: "/firewall", label: "Telemetry & firewall", n: "A.3" },
  { href: "/settlement", label: "Settlement", n: "A.4" },
];

const ActorCtx = createContext<{ actor: string; setActor: (a: string) => void }>({ actor: "operator-a", setActor: () => {} });
export const useActor = () => useContext(ActorCtx);

function ThemeToggle() {
  const [theme, setTheme] = useState<"light" | "dark">("light");
  useEffect(() => {
    const t = (localStorage.getItem("ff-theme") as "light" | "dark" | null) ?? "light";
    setTheme(t);
    document.documentElement.dataset.theme = t;
  }, []);
  const flip = () => {
    const t = theme === "light" ? "dark" : "light";
    setTheme(t);
    document.documentElement.dataset.theme = t;
    localStorage.setItem("ff-theme", t);
  };
  return (
    <button type="button" onClick={flip} className="cmd hair px-2.5 py-1 text-[10px] text-ink-2 hover:text-ink" aria-label="Toggle color theme">
      {theme === "light" ? "Espresso" : "Parchment"}
    </button>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const [actor, setActorState] = useState("operator-a");
  const { data: t } = useApi<TenantsResp>("/api/v1/tenants", fixtures.tenants, 10_000);
  useEffect(() => {
    const a = localStorage.getItem("ff-actor");
    if (a) setActorState(a);
  }, []);
  const setActor = (a: string) => {
    setActorState(a);
    localStorage.setItem("ff-actor", a);
  };
  return (
    <ActorCtx.Provider value={{ actor, setActor }}>
      <div className="flex min-h-screen flex-col">
        <header className="flex items-center gap-4 border-b border-line bg-canvas px-4 py-2.5">
          <Link href="/deployment" className="flex items-center gap-2.5" aria-label="Future Flash operator console">
            <FutureFlashMark size={26} />
            <span className="font-editorial text-[19px]">Future Flash</span>
            <span className="cmd text-[10px] text-ink-3">Operator console</span>
          </Link>
          <nav className="ml-4 flex items-stretch" aria-label="Views">
            {NAV.map((n) => {
              const active = path?.startsWith(n.href);
              return (
                <Link
                  key={n.href}
                  href={n.href}
                  className={`cmd border-b-2 px-3 py-1.5 text-[10.5px] ${active ? "text-ink" : "border-transparent text-ink-3 hover:text-ink"}`}
                  style={active ? { borderColor: "var(--accent-cyan)" } : undefined}
                  aria-current={active ? "page" : undefined}
                >
                  <span className="num mr-1.5 text-ink-3">{n.n}</span>
                  {n.label}
                </Link>
              );
            })}
          </nav>
          <div className="ml-auto flex items-center gap-2">
            <label className="cmd flex items-center gap-2 text-[10px] text-ink-3">
              Acting as
              <select
                value={actor}
                onChange={(e) => setActor(e.target.value)}
                className="num hair bg-elevated px-2 py-1 text-[11px] text-ink"
                aria-label="Dev identity"
              >
                {t.users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.id} · {u.role}
                  </option>
                ))}
              </select>
            </label>
            <ThemeToggle />
          </div>
        </header>
        <StatusStrip />
        <main className="flex-1 p-3">{children}</main>
        <footer className="num border-t border-line px-4 py-2 text-[10px] text-ink-3">
          Internal build · confidential · private local environment (chain id 31337). Dev identity selector stands in for SSO/OIDC + hardware keys.
        </footer>
      </div>
    </ActorCtx.Provider>
  );
}
