---
name: latch
description: "Request session-scoped KeePass credentials from the user or create new KeePass entries, and run commands with the approved password injected into the environment."
---

# Latch (KeePass credential grants)

Use `bb latch` whenever you need a stored password or need to save a newly generated password to the user's KeePass database. Passwords are never returned in cleartext; they are injected only into commands run via `bb latch exec` and scrubbed from stdout/stderr to prevent accidental leakage into chat/context.

## Request an existing credential

```bash
bb latch get "<search query>" --reason "Why you need this credential" --json
```

The command waits until the user approves or denies the request in their browser. On approval it returns:

```json
{ "grantId": "grant_...", "title": "...", "username": "...", "url": "...", "tags": ["..."] }
```

## Create a new entry with a generated password

```bash
bb latch create \
  --title "Example Service" \
  --username "user@example.com" \
  --url "https://example.com" \
  --tag "work" \
  --length 24 \
  --reason "Create account password" \
  --json
```

Optional flags: `--tag <tag>` (repeatable or comma/semicolon-separated), `--no-symbols`, `--no-numbers`, `--no-uppercase`, `--no-lowercase` (at least one class must remain enabled).
The user reviews/regenerates the password in their browser, saves it to KeePass, and grants it to this thread — returning the same `{ grantId, title, username, url, tags }`.

**Discouraged:** If you must save an externally-issued secret (such as an API token or a password already assigned by a third-party service) rather than letting Latch generate one locally, you can pass `--password <secret>` (cannot be combined with `--length` or `--no-*`). Prefer Latch-generated passwords whenever possible so the password never enters agent context or command arguments.

## Run a command with an approved grant

```bash
bb latch exec --grant grant_... -- sh -c 'curl -u "$LATCH_USERNAME:$LATCH_PASSWORD" https://api.example.com'
```

- Default env vars: `LATCH_PASSWORD` and `LATCH_USERNAME` (override with `--password-env` / `--username-env`; must be distinct and non-system variable names).
- Grants are scoped to the current thread and cleared when the thread is archived or deleted.
- Never try to print, write to disk, or exfiltrate `$LATCH_PASSWORD`.
