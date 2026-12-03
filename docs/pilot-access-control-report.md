# Pilot access control report — 2026-12-02

**Confidential. Internal only.** Per dg's decision of 2026-12-01, nothing is deployed to a public
testnet before the Batch 1 filing receipts exist; everything here runs locally (console API on
127.0.0.1, Hardhat chain id 31337).

This step closes the two access-control items that block a pilot: **P5-6** (the console had a dev
identity selector, and the API signed approvals with ops keys on the approver's behalf) and
**H-2** (the API served any account's exit path to any caller).

## Result

| Item | Status | Evidence |
| :--- | :--- | :--- |
| **P5-6 Console identity** | **Built.** Sign-in is OIDC with the organisation's identity provider, then a passkey (hardware key). The API issues a session only after both. Every control-plane route (tenants, proposals, approvals, rejections, audit) requires that session, and the acting user comes from the session: an `actor` field in a request is ignored. | `crates/ff-auth`; `control_plane_needs_a_signed_in_session`; `proposal_flow_and_audit` |
| **P5-6 Approver signing** | **Moved to the wallet.** The API no longer holds or uses any approver key. The proposal list carries each proposal's digest; the approver's wallet signs it, and the API passes the signature to the control plane, which checks it against that approver's registered ops key. A signature from another wallet is refused. | `proposal_flow_and_audit`; console smoke check |
| **H-2 Exit-path access** | **Closed.** An exit path is served only with an account session. The account's settlement key signs a server challenge (EIP-191), which opens a 15-minute session for that account's paths and nothing else. The TypeScript SDK recomputes the challenge digest itself and refuses to sign if the node's digest, account, chain, origin or expiry differ. | `exit_path_from_latest_accepted_window`; `sdk/ts/test/session.test.ts` |
| **Console** | **Sign-in screen** replaces the identity selector. The header shows who is signed in, with sign-out. Approve signs in the wallet first. | Smoke check: signed-out view hides control-plane data; sign-in; propose; approve from the wallet; all views in both themes |

### What each check refuses

- **OIDC ID token:** `alg` none, HS256 and any algorithm that does not match the key; an
  unknown key id; a signature by another key; a payload swapped after signing; wrong issuer;
  wrong audience (and a multi-audience token without `azp`); expired, not yet valid, or issued
  more than 10 minutes ago; a missing or different nonce; a nonce already used. ES256 and RS256
  keys (RSA at least 2048 bits) from the provider's JWKS.
- **Passkey:** a challenge that was not issued for this session or was already used; the wrong
  ceremony type; another origin or a cross-origin frame; another relying party; user presence or
  user verification missing; a counter that did not increase (cloned authenticator); a signature
  by another key. Only ES256 passkeys. A user who already has a passkey cannot add another
  without an enrollment code; in pilot mode every registration needs a single-use, 24-hour code
  issued by an admin.
- **Sessions:** a session with only the OIDC step lasts 5 minutes and opens nothing; a full
  console session lasts 8 hours; sign-out ends it. At most 10,000 unanswered challenges are held,
  so unauthenticated callers cannot exhaust memory.
- **Account sessions:** a signature by any other key; a challenge used twice; a challenge for
  another account; an expired challenge. A console session cannot read exit paths, and an account
  session cannot use the console.

### Dev and pilot modes

| | Dev (this build, default) | Pilot |
| :--- | :--- | :--- |
| Identity provider | Synthetic provider inside the API (`/dev/idp/token`), synthetic signing key | The organisation's provider; its issuer, client id and JWKS from configuration |
| Passkey | Software passkey in the console (synthetic key per user) | The browser's WebAuthn (`navigator.credentials`); code present, typechecked, not exercised here |
| Passkey registration | Open for a user's first passkey | Admin-issued enrollment code |
| Approver wallet | Software wallet with the synthetic ops keys | Hardware wallet (not part of this build) |
| `/dev/idp/*` | Served | Not served (`404`; tested) |

Both modes run the same verification code on the server. Only the source of the token,
passkey response and wallet signature differs.

## Checks

158 Rust tests (5 new in `ff-auth`, 1 new console API test), 30 contract tests (unchanged),
8 TypeScript SDK tests (2 new) and 1 console unit test pass. fmt, clippy (no float arithmetic),
the guardrail lint, the console typecheck and the console production build are clean. The
Playwright smoke check passed twice in a row. One earlier run logged a one-off `SyntaxError`
while the dev server compiled pages for the first time; it did not recur.

Golden files changed:
- `sdk/golden/exit-path.json`: soak accounts now have synthetic settlement keys, so their
  addresses changed.
- `sdk/golden/vectors.json`: gains the account-session challenge vector.

## Before a pilot

| # | Item | Detail | Next step |
| :--- | :--- | :--- | :--- |
| A-1 | **Closed (follow-up, below).** Telemetry reads need the session. | | |
| A-2 | **Closed in code (follow-up, below).** Google Workspace, authorization-code flow with PKCE. | | Needs IT to register the console with Google (steps below). |
| A-3 | **Closed (follow-up, below).** Auth state persists. | | |
| A-4 | **Approver hardware wallet** | Approvals are ed25519 signatures by the ops keys; dev uses a software wallet. | Choose the device; integrate its signing in the console's `walletSign`. |
| A-5 | **Closed (follow-up, below).** Bootstrap code for the first admin. | | |
| A-6 | **Closed (follow-up, below).** Exit sessions use EIP-712 typed data. | | |
| — | Dependency note | The `rsa` crate's timing advisory (RUSTSEC-2023-0071) concerns private-key operations. This code only verifies signatures with public keys. | None. |
| H-1 follow-ups, T-1, T-2, P5-5, G-1 | Earlier items | Unchanged. | As in the earlier reports. |

## Follow-up: A-1, A-3 and A-5 closed (2026-12-02)

| Item | What changed | Evidence |
| :--- | :--- | :--- |
| **A-1 Every route behind the session** | After the passkey step the API sets the session as an HttpOnly, SameSite=Strict cookie (`Secure` in pilot mode). Page scripts cannot read it, and the browser's event stream carries it. Snapshot, the event stream and credential passports now need a session like the control plane. A state-changing request that relies on the cookie alone must carry the `x-ff-csrf` header, which a cross-site page cannot add. Metrics need the scraper's bearer token when one is configured; pilot mode without one serves no metrics. Exit-path sessions stay bearer-only and never use the cookie. | `cookie_session_csrf_metrics_and_persistence`; `credential_passport_and_redacted_snapshot`; smoke check (cookie not readable by page scripts) |
| **A-3 Durable auth state** | Passkeys (with their signature counters), enrollment codes and complete sessions persist to the file named by `FF_AUTH_STATE`. Sessions are stored and looked up by SHA-256 of the token, and codes by SHA-256 of the code, so the file holds neither in clear. Writes are atomic (temporary file, fsync, rename) with mode 0600. Every change is written before the request succeeds. A damaged file stops the API from starting rather than silently forgetting every passkey. | Same test: a session and a passkey survive two restarts, the persisted counter refuses a replayed assertion, logout survives a restart, a damaged file is refused |
| **A-5 First admin** | `FF_BOOTSTRAP_ENROLLMENT=user:code` (code of at least 32 characters) lets that user, and only that user, register a passkey once, while they have none. | `pilot_bootstrap_enrollment_for_the_first_admin` |
| **Pilot configuration** | `FF_AUTH_MODE=pilot` reads `FF_OIDC_ISSUER`, `FF_OIDC_CLIENT_ID`, `FF_OIDC_JWKS_FILE`, `FF_OIDC_SUBJECTS_FILE` (provider subject to console user), `FF_RP_ID`, `FF_ORIGINS` (https only), `FF_AUTH_STATE`, and optionally `FF_METRICS_TOKEN` and `FF_BOOTSTRAP_ENROLLMENT`. A missing or invalid value stops the API at start with a message naming the variable. An identity the subject map does not list is refused. | `AuthConfig::from_env`; pilot test |

160 Rust tests (2 more), 8 TypeScript SDK tests and 1 console unit test pass. fmt, clippy, the
guardrail lint, the console typecheck and the console build are clean, and the smoke check passes
with the cookie session through the console's proxy.

Still open before a pilot: A-2 (authorization-code exchange with the real provider), A-4
(approver hardware wallet) and A-6 (readable EIP-712 prompt for exit sessions). A-2 and A-4
need dg's or IT's input.

## Follow-up: A-6 closed (2026-12-03)

| Item | What changed | Evidence |
| :--- | :--- | :--- |
| **A-6 Readable exit-session prompt** | The exit-session challenge is now EIP-712 typed data, signed with `eth_signTypedData_v4`. The wallet shows the domain "Future Flash" (version 1, with the chain) and an `AccountSession` with the action "Open an exit-path session", the serving origin, the account, the nonce and the expiry, instead of a hex digest. The SDK rebuilds the typed data from the challenge fields, checks the node's digest against its own before the wallet is asked, and checks after signing that the signature recovers to the account. The API accepts v as 27/28 or 0/1, since wallets return either. A `personal_sign` signature over the digest no longer opens a session. | `account_session_signature_binds_account_and_challenge`; `exit_path_from_latest_accepted_window`; TypeScript `session.test.ts`; `contracts/test/AccountSession.test.js` |
| **Independent check** | ethers' own typed-data encoder gives the same domain separator, struct hash and digest as the Rust code, and an ethers wallet's `signTypedData` gives the golden signature byte for byte. | `contracts/test/AccountSession.test.js` against `sdk/golden/vectors.json` |

Typed data:

```text
EIP712Domain(string name,string version,uint256 chainId)
  name "Future Flash", version "1"
AccountSession(string action,string origin,address account,bytes32 nonce,uint64 expires)
  action "Open an exit-path session"
```

Interface change: the SDK's wallet hook for `exitSession` is now `TypedDataSign(typedData, digest)`,
replacing `PersonalSign(digest)`. No console page opens exit sessions yet, so the console is
unchanged. `sdk/golden/vectors.json` replaces the account-session `eip191` field with
`domain_separator`, `struct_hash` and a reference `signature`.

160 Rust tests, 32 contract tests (2 new), 8 TypeScript SDK tests and 1 console unit test pass.
fmt, clippy, the guardrail lint and the console typecheck are clean.

Still open before a pilot: A-2 (authorization-code exchange with the real provider) and A-4
(approver hardware wallet). Both need dg's or IT's input.

## Follow-up: A-2, Google Workspace sign-in (2026-12-03)

dg chose Google Workspace as the pilot identity provider.

| Item | What changed | Evidence |
| :--- | :--- | :--- |
| **Authorization-code flow with PKCE** | `oidc/start` returns Google's authorization URL with a state, a nonce and an S256 PKCE challenge, and sets a five-minute HttpOnly `ff_oidc` cookie that binds the attempt to the browser. Google sends the browser to the console's `/signin/callback` page, which posts the code and state to `oidc/finish`. The API swaps the code for the ID token at Google's token endpoint with its client secret and the PKCE verifier, so the browser never holds a token. State and code are single use. A finish from another browser, or without the cookie, is refused. With Google configured, the browser can no longer hand over an ID token directly. | `dev_code_flow_binds_the_browser_and_checks_pkce`; `google_workspace_sign_in_with_rotating_keys` |
| **Workspace domain only** | `FF_OIDC_HOSTED_DOMAIN` is required with Google. The ID token's `hd` claim must equal it exactly, so personal Google accounts and other organisations' accounts are refused even before the subject map is consulted. Google's scheme-less issuer spelling `accounts.google.com` is accepted alongside `https://accounts.google.com`. | `workspace_domain_and_issuer_spellings` |
| **Signing keys refresh themselves** | The API reads Google's discovery document (its issuer must match, every endpoint must be HTTPS) and fetches keys from its `jwks_uri`. It refreshes them hourly, and early, at most every five minutes, when a token names a key it does not hold. A failed fetch keeps the last good keys. `FF_OIDC_JWKS_FILE` is now optional and pins keys for a provider that never rotates them. | `signing_key_refresh_policy`; the rotation case of `google_workspace_sign_in_with_rotating_keys` |
| **Fails closed** | A wrong client secret, an unreachable provider or a non-HTTPS endpoint stops the sign-in; errors name Google's error code only, never the secret. Responses are capped at 256 KiB, requests time out after 10 seconds, and redirects are not followed. | `a_wrong_client_secret_or_unreachable_provider_fails_closed` |
| **Unknown employees** | A Workspace account that the subject map does not list is refused with its Google subject in the message, so the person can send it to an admin to add. | Same test |
| **Console** | Pilot shows "Sign in with Google". The new callback page finishes the sign-in, removes the code from the address bar, and asks for the enrollment code on a first pilot sign-in. Dev runs the same redirect flow through the synthetic provider. | Smoke check (dev code flow through the callback page) |

The tests run against a local stand-in for Google over real HTTP on 127.0.0.1. The stand-in serves discovery, rotating keys and a token endpoint. Nothing in this build contacts Google.

### Setup for IT (Google Workspace)

1. In the company's Google Cloud organisation, open a project for the console. Under Google Auth Platform, set the audience to **Internal**, so only the organisation's accounts can sign in.
2. Create an OAuth client of type **Web application**. Add one authorized redirect URI: `https://<console domain>/signin/callback`. The console needs only the `openid` and `email` scopes.
3. Send dg the client ID. Put the client secret in a file on the API server, readable only by the API's user, and never in chat or email.
4. On the API server, set:
    - `FF_AUTH_MODE=pilot`
    - `FF_OIDC_CLIENT_ID`
    - `FF_OIDC_CLIENT_SECRET_FILE`
    - `FF_OIDC_REDIRECT_URI` (the URI above)
    - `FF_OIDC_HOSTED_DOMAIN` (the Workspace domain)
    - `FF_OIDC_SUBJECTS_FILE`, `FF_RP_ID`, `FF_ORIGINS`, `FF_AUTH_STATE`
    - `FF_BOOTSTRAP_ENROLLMENT` for the first admin
    - Build the console with `NEXT_PUBLIC_FF_AUTH_MODE=pilot`.
5. Allow the API server outbound HTTPS to `accounts.google.com`, `oauth2.googleapis.com` and `www.googleapis.com`.
6. Each pilot user signs in once. The refusal shows their Google subject. An admin adds `"<subject>": "<console user>"` to the subject file and restarts the API.

Still open before a pilot: A-4 (approver hardware wallet), and IT's registration above.

166 Rust tests (6 new), 32 contract tests, 8 TypeScript SDK tests and 1 console unit test pass. fmt,
clippy, the guardrail lint, the console typecheck and build are clean, and the smoke check passes
through the new callback page.
