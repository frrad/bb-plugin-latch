# bb-plugin-latch

Session-scoped KeePass (`.kdbx`) credential approval for [BB](https://getbb.app).

## How it works

1. An agent requests a credential (`bb latch get "<query>"`) or proposes a new entry (`bb latch create --title ... --username ...`).
2. An approval banner appears in the thread with an **Approve in Browser** link.
3. Your browser fetches the encrypted `.kdbx` file from the BB server and decrypts it **client-side** (`kdbxweb` + Argon2d/Argon2id WASM). The BB server never sees your KeePass master password.
4. Unlock with **Touch ID / Android Fingerprint (WebAuthn PRF)** — your wrapped master password automatically expires after **24 hours**, requiring master-password re-entry.
   - Multi-device (e.g. Mac + Android without cloud passkey sync): open `/api/v1/plugins/latch/http/enroll` on your phone to create a fingerprint-locked keypair, verify its 8-character code on your laptop, and click **Trust**. Every 24h when you type your master password on your laptop, it verifies each device's HMAC (rejecting rogue/tampered keys) and refreshes 24h encrypted envelopes for all trusted devices.
5. Search auto-filters to the agent's query; pick one entry (or review/regenerate the new password and save it back to `.kdbx` with a SHA-256 conflict check).
6. The agent receives `{ grantId, title, username, url, tags }` in cleartext and uses the password **only** via `bb latch exec --grant <id> -- <command...>`, which injects `LATCH_PASSWORD` / `LATCH_USERNAME` into the subprocess and scrubs the password from stdout/stderr.
7. Grants stay in memory only, are scoped to the requesting thread, and are cleared when the thread is archived or deleted.

## Setup

1. Install the plugin in BB (Marketplace or `bb plugin install git:https://github.com/frrad/bb-plugin-latch.git`).
2. Configure the local path to your `.kdbx` file on the BB server in **Settings → Plugins → Latch** (or `bb plugin config latch set kdbxPath /path/to/vault.kdbx`).
