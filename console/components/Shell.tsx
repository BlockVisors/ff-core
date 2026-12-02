"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { createContext, useContext, useEffect, useState } from "react";
import { DEV_MODE, authHeaders, devSignIn, sessionToken, signOut } from "@/lib/auth";
import type { User } from "@/lib/types";
import { FutureFlashMark } from "./Mark";
import { StatusStrip } from "./StatusStrip";

const NAV = [
  { href: "/deployment", label: "Deployment", n: "A.1" },
  { href: "/crucible", label: "Crucible", n: "A.2" },
  { href: "/firewall", label: "Telemetry & firewall", n: "A.3" },
  { href: "/settlement", label: "Settlement", n: "A.4" },
];

/** The signed-in console user (from the API session, never chosen in the UI). */
const ActorCtx = createContext<{ actor: string; me: User | null }>({ actor: "", me: null });
export const useActor = () => useContext(ActorCtx);

// ff:synthetic-begin: dev identity provider accounts (the seeded control-plane users).
const DEV_USERS = ["ops-admin", "operator-a", "operator-b", "approver-1", "approver-2", "approver-3", "viewer"];
// ff:synthetic-end

function SignIn({ onDone }: { onDone: () => void }) {
  const [user, setUser] = useState("operator-a");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const go = async () => {
    setBusy(true);
    setErr(null);
    try {
      await devSignIn(user);
      onDone();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="mx-auto mt-16 w-full max-w-md">
      <div className="bento">
        <div className="cell grid gap-3 p-4">
          <h1 className="font-editorial text-[22px]">Sign in</h1>
          <p className="text-[12px] text-ink-2">
            Single sign-on with your organisation, then your passkey. Control-plane actions are recorded under the identity you sign in with.
          </p>
          {DEV_MODE ? (
            <>
              <label className="cmd grid gap-1 text-[10px] text-ink-3">
                Dev identity provider account
                <select value={user} onChange={(e) => setUser(e.target.value)} className="num hair bg-elevated px-2 py-1 text-[12px] text-ink" aria-label="Dev identity provider account">
                  {DEV_USERS.map((u) => (
                    <option key={u} value={u}>
                      {u}
                    </option>
                  ))}
                </select>
              </label>
              <button type="button" onClick={go} disabled={busy} className="cmd px-3 py-1.5 text-[11px] text-white disabled:opacity-50" style={{ background: "var(--accent-cyan)" }}>
                {busy ? "Signing in…" : "Sign in with dev SSO and software passkey"}
              </button>
              <p className="num text-[10px] text-ink-3">Dev build: a synthetic identity provider and a software passkey stand in for SSO and the hardware key.</p>
            </>
          ) : (
            <p className="text-[12px]">Pilot sign-in goes through the organisation&apos;s identity provider. Its configuration is not part of this build.</p>
          )}
          {err ? (
            <p role="alert" className="num text-[11px]" style={{ color: "var(--state-quarantine)" }}>
              Sign-in refused: {err}
            </p>
          ) : null}
        </div>
      </div>
    </div>
  );
}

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
  const [me, setMe] = useState<User | null>(null);
  const [checked, setChecked] = useState(false);
  const [gen, setGen] = useState(0);
  useEffect(() => {
    let live = true;
    (async () => {
      if (!sessionToken()) {
        if (live) { setMe(null); setChecked(true); }
        return;
      }
      try {
        const r = await fetch("/api/v1/auth/me", { cache: "no-store", headers: authHeaders() });
        const j = r.ok ? ((await r.json()) as { user: User | null }) : { user: null };
        if (live) setMe(j.user);
      } catch {
        if (live) setMe(null);
      }
      if (live) setChecked(true);
    })();
    return () => { live = false; };
  }, [gen]);
  const out = async () => {
    await signOut();
    setGen((g) => g + 1);
  };
  return (
    <ActorCtx.Provider value={{ actor: me?.id ?? "", me }}>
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
            {me ? (
              <span className="cmd flex items-center gap-2 text-[10px] text-ink-3">
                Signed in as
                <span className="num text-[11px] text-ink" data-testid="signed-in-user">
                  {me.id} · {me.role}
                </span>
                <button type="button" onClick={out} className="cmd hair px-2 py-1 text-[10px] text-ink-2 hover:text-ink">
                  Sign out
                </button>
              </span>
            ) : null}
            <ThemeToggle />
          </div>
        </header>
        <StatusStrip />
        <main className="flex-1 p-3">{!checked ? null : me ? children : <SignIn onDone={() => setGen((g) => g + 1)} />}</main>
        <footer className="num border-t border-line px-4 py-2 text-[10px] text-ink-3">
          Internal build · confidential · private local environment (chain id 31337). Sign-in: SSO (OIDC) plus passkey; approvals signed in the approver's wallet.
        </footer>
      </div>
    </ActorCtx.Provider>
  );
}
