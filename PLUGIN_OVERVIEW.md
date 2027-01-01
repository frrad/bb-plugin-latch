# Latch

Session-scoped KeePass (`.kdbx`) credential approvals for BB threads.

- **Client-side decryption**: Your browser decrypts `.kdbx` locally (`kdbxweb` + Argon2d/Argon2id WASM); the BB server never holds your master password.
- **Mac Touch ID + Android Fingerprint with 24h expiry**: Per-device WebAuthn PRF key wrapping with master-password-authenticated (Argon2id HMAC) device trust and 64-bit verification codes — no cloud passkey sync required.
- **Exec-only secret injection**: Agents receive cleartext username/URL + an opaque `grantId`, and run commands via `bb latch exec --grant <id> -- <cmd>` with stdout/stderr scrubbing.
- **Create & generate**: Agents can propose a new entry with password constraints; you generate, review, and save it to `.kdbx` (with SHA-256 conflict detection) in one step.
