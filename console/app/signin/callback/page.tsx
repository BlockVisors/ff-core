"use client";
// Where the identity provider sends the browser back (A-2). Hands the code and state to the API,
// which exchanges the code itself, then runs the passkey step. A first pilot sign-in asks for
// the enrollment code an admin issued.
import { Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { completePasskey, DEV_MODE, finishSignIn, type Finish } from "@/lib/auth";

function Callback() {
  const q = useSearchParams();
  const ran = useRef(false);
  const [pending, setPending] = useState<Finish | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const done = () => location.replace("/deployment");
  const passkey = async (f: Finish, enrollment?: string) => {
    setBusy(true);
    setErr(null);
    try {
      await completePasskey(f, enrollment);
      done();
    } catch (e) {
      setErr((e as Error).message);
      setBusy(false);
    }
  };

  useEffect(() => {
    if (ran.current) return;
    ran.current = true;
    const providerError = q.get("error");
    const c = q.get("code");
    const s = q.get("state");
    if (providerError || !c || !s) {
      setErr(providerError ? `the identity provider answered ${providerError}` : "the sign-in link is incomplete");
      return;
    }
    // Drop the code from the address bar and history.
    history.replaceState(null, "", "/signin/callback");
    (async () => {
      try {
        const f = await finishSignIn(c, s);
        if (!f.registered && !DEV_MODE) setPending(f);
        else await passkey(f);
      } catch (e) {
        setErr((e as Error).message);
      }
    })();
  }, []);

  return (
    <div className="mx-auto mt-16 w-full max-w-md">
      <div className="bento">
        <div className="cell grid gap-3 p-4">
          <h1 className="font-editorial text-[22px]">Signing in</h1>
          {pending ? (
            <>
              <p className="text-[12px] text-ink-2">
                First sign-in as <span className="num">{pending.user}</span>. Enter the enrollment code an admin gave you, then register your passkey.
              </p>
              <label className="cmd grid gap-1 text-[10px] text-ink-3">
                Enrollment code
                <input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="off" className="num hair bg-elevated px-2 py-1 text-[12px] text-ink" aria-label="Enrollment code" />
              </label>
              <button type="button" onClick={() => passkey(pending, code.trim())} disabled={busy || !code.trim()} className="cmd px-3 py-1.5 text-[11px] text-white disabled:opacity-50" style={{ background: "var(--accent-cyan)" }}>
                {busy ? "Registering…" : "Register passkey"}
              </button>
            </>
          ) : err ? null : (
            <p className="text-[12px] text-ink-2">Checking your sign-in, then your passkey…</p>
          )}
          {err ? (
            <>
              <p role="alert" className="num text-[11px]" style={{ color: "var(--state-quarantine)" }}>
                Sign-in refused: {err}
              </p>
              <a href="/deployment" className="cmd text-[11px] text-ink-2 underline">
                Start again
              </a>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}

export default function SignInCallback() {
  return (
    <Suspense fallback={null}>
      <Callback />
    </Suspense>
  );
}
