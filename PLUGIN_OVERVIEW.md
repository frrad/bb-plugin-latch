# Latch

Session-scoped KeePass (`.kdbx`) credential approvals for BB threads.

- **Client-side decryption**: Your browser decrypts `.kdbx` locally; the BB server never holds your master password.
- **Touch ID / Face ID with 24h expiry**: Uses WebAuthn PRF in Safari/Chrome and requires master-password re-entry every 24 hours.
- **Exec-only secret injection**: Agents receive cleartext username/URL + an opaque `grantId`, and run commands via `bb latch exec --grant <id> -- <cmd>` with stdout/stderr scrubbing.
- **Create & generate**: Agents can propose a new entry with password constraints; you generate, review, and save it to `.kdbx` (with conflict detection) in one step.
