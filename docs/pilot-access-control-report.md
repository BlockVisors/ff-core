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
| A-1 | **Telemetry reads are still open on loopback** | Snapshot, the event stream, metrics and credential passports need no session. The browser's EventSource cannot send a bearer header. | Move the console session to an HttpOnly, SameSite=Strict cookie and require it on every route; give the metrics scraper its own token. |
| A-2 | **OIDC authorization-code flow** | The API verifies an ID token the console hands it. The pilot should run the authorization-code flow with PKCE and exchange the code from the API's back channel. | Needs the pilot identity provider's endpoints and client credentials (dg / IT). |
| A-3 | **Nothing is persisted** | Sessions, passkeys and enrollment codes live in memory; a restart signs everyone out and forgets the passkeys. | Durable credential store before the pilot. |
| A-4 | **Approver hardware wallet** | Approvals are ed25519 signatures by the ops keys; dev uses a software wallet. | Choose the device; integrate its signing in the console's `walletSign`. |
| A-5 | **First admin in pilot mode** | Every registration needs a code from an admin, so the first admin needs a bootstrap code from configuration. | Add with A-3. |
| A-6 | **Readable wallet prompt for exit sessions** | The wallet signs a 32-byte digest with `personal_sign`, which most wallets show as hex. The SDK checks the digest, but the user cannot read it. | Switch to EIP-712 typed data. |
| — | Dependency note | The `rsa` crate's timing advisory (RUSTSEC-2023-0071) concerns private-key operations. This code only verifies signatures with public keys. | None. |
| H-1 follow-ups, T-1, T-2, P5-5, G-1 | Earlier items | Unchanged. | As in the earlier reports. |
