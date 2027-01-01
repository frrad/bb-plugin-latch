# AGENTS.md — bb-plugin-latch

## Architecture & Non-Negotiable Constraints

### Why approval MUST open in the system browser (do NOT inline in `app.tsx`)
Do **not** suggest or implement running WebAuthn / KeePass unlock inline inside BB's native UI (`app.tsx`, a modal, an iframe, or BB's sidebar browser):

- The BB macOS desktop app (`/Applications/bb.app`, Electron) does **not** have macOS `keychain-access-groups` or `associated-domains` code-signing entitlements, and does **not** call Electron's `app.configureWebAuthn(...)` or `systemPreferences.promptTouchID(...)`.
- Both the main BB window and the BB sidebar browser run inside that Electron binary, where:
  - `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()` returns `false`.
  - `navigator.credentials.create(...)` hangs silently with no UI dialog until timeout.
- WebAuthn PRF (Mac Touch ID / Android fingerprint) requires handing off to the user's **system browser** (Safari / Chrome) at `/api/v1/plugins/latch/http/approve`.
- `app.tsx` should stay a minimal composer banner linking out to the system browser (plus Deny).

### Security & Multi-Device Model
- **100% client-side decryption:** The BB server never sees the KeePass master password and never decrypts `.kdbx`. Agents run on the same host as the BB server, so keeping decryption client-side prevents a compromised/misbehaving agent from dumping the entire vault.
- **Per-device public-key wrapping (no Apple/Google passkey sync dependency):** Supports Mac + Android without cloud passkey sync. Each device enrolls its own RSA-OAEP-256 keypair with the private key wrapped by that device's local WebAuthn PRF.
- **24-hour master-password expiry:** Unlocking with the master password (e.g. on laptop) verifies each trusted device's master-password HMAC and refreshes 24h encrypted envelopes for all trusted devices. Biometric unlocks cannot extend the 24h TTL.
- **`exec`-only delivery:** Agents receive `{ grantId, title, username, url }` only — never the password. Passwords are injected exclusively via `bb latch exec --grant <id> -- <command...>` and scrubbed from stdout/stderr. Grants live in memory only and are cleared when the thread is archived or deleted.

## Development & Verification

```bash
npm run build:browser   # Rebuild browser-bundle.generated.ts from browser/approve.ts
bb plugin build         # Compile server/app/host bundles into dist/
npm run typecheck       # tsc --noEmit
npm test                # Run node --test test/*.test.mjs
```
