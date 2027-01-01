import { createHash, randomBytes } from "node:crypto";
import type { ChildProcess } from "node:child_process";
import {
  access,
  open,
  readFile,
  realpath,
  rename,
  unlink,
} from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { dirname, join } from "node:path";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { z } from "zod";
import { APPROVE_CLIENT_JS } from "./browser-bundle.generated.js";
import {
  createConstraintsSchema,
  deviceRecordSchema,
  hostContract,
  registerDeviceInputSchema,
  rpcContract,
  sessionEnvelopeSchema,
  tagsSchema,
  type CreateSpec,
  type DeviceRecord,
  type PendingRequest,
  type SessionEnvelope,
} from "./contract.js";
import { execCommand, terminateProcessTree } from "./exec.js";

export { rpcContract };
export type { PendingRequest };

const REQUESTS_CHANGED = "requests-changed";
const REQUEST_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes
const MASTER_PASSWORD_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const MAX_KDBX_BYTES = 50 * 1024 * 1024; // 50 MiB
const KV_DEVICES = "devices_v1";
const KV_ENVELOPES = "envelopes_v1";

// KDBX signature 1 (0x9AA2D903 LE) + signature 2 (KDBX 3/4: 0xB54BFB67, KDBX 2: 0xB54BFB65)
const KDBX_SIG1 = Buffer.from([0x03, 0xd9, 0xa2, 0x9a]);
const KDBX_SIG2_V34 = Buffer.from([0x67, 0xfb, 0x4b, 0xb5]);
const KDBX_SIG2_V2 = Buffer.from([0x65, 0xfb, 0x4b, 0xb5]);

const BLOCKED_ENV_NAMES = new Set([
  "PATH",
  "HOME",
  "USER",
  "SHELL",
  "IFS",
  "ENV",
  "BASH_ENV",
  "PROMPT_COMMAND",
  "NODE_OPTIONS",
  "PYTHONPATH",
  "RUBYOPT",
  "PERL5OPT",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
]);

interface GrantMetadata {
  grantId: string;
  title: string;
  username: string;
  url: string;
  tags: string[];
}

interface GrantInternal extends GrantMetadata {
  threadId: string;
  password: string;
  createdAt: number;
}

interface PendingRequestInternal {
  public: PendingRequest;
  suppliedPassword: string | null;
  resolve: (grant: GrantMetadata) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

const approveBodySchema = z.object({
  requestId: z.string().min(1),
  title: z.string().max(300),
  username: z.string().max(500),
  url: z.string().max(2000).default(""),
  tags: tagsSchema,
  password: z.string(),
  updatedKdbxBase64: z.string().optional(),
  expectedKdbxSha256: z.string().optional(),
});

const denyBodySchema = z.object({
  requestId: z.string().min(1),
});

const trustDeviceBodySchema = z.object({
  deviceId: z.string().min(1).max(128),
  mac: z.string().min(1).max(256),
  envelope: sessionEnvelopeSchema.optional(),
});

const deleteDeviceBodySchema = z.object({
  deviceId: z.string().min(1).max(128),
});

const envelopesBodySchema = z.object({
  envelopes: z.array(sessionEnvelopeSchema).max(32),
});

function newId(prefix: string): string {
  return `${prefix}_${randomBytes(12).toString("base64url")}`;
}

function sha256Hex(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function hasValidKdbxMagic(buf: Buffer): boolean {
  if (buf.length < 32) return false;
  if (!buf.subarray(0, 4).equals(KDBX_SIG1)) return false;
  const sig2 = buf.subarray(4, 8);
  return sig2.equals(KDBX_SIG2_V34) || sig2.equals(KDBX_SIG2_V2);
}

function isAllowedSecretEnvName(name: string): boolean {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return false;
  const upper = name.toUpperCase();
  if (BLOCKED_ENV_NAMES.has(upper)) return false;
  if (
    upper.startsWith("LD_") ||
    upper.startsWith("DYLD_") ||
    upper.startsWith("BB_")
  ) {
    return false;
  }
  return true;
}

function parseStrictInt(raw: string): number | null {
  if (!/^\d+$/.test(raw)) return null;
  const n = Number.parseInt(raw, 10);
  return Number.isSafeInteger(n) ? n : null;
}

function normalizeTags(raw: Iterable<string>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

function createMutex() {
  let tail: Promise<void> = Promise.resolve();
  return async function withLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = tail;
    let release!: () => void;
    tail = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  };
}

function buildApproveHtml(pluginId: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Latch — KeePass Approval</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #0f1115; --card: #171a21; --border: #2a2f3a;
    --fg: #e8ecf1; --muted: #9aa4b2; --accent: #3b82f6; --accent-hover: #2563eb;
    --danger: #ef4444; --ok: #22c55e; --warn: #f59e0b;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #f6f7f9; --card: #ffffff; --border: #e2e6ec;
      --fg: #111827; --muted: #6b7280; --accent: #2563eb; --accent-hover: #1d4ed8;
      --danger: #dc2626; --ok: #16a34a; --warn: #d97706;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 24px 16px; background: var(--bg); color: var(--fg);
    font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    display: flex; justify-content: center;
  }
  #app { width: 100%; max-width: 520px; }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    padding: 20px; display: flex; flex-direction: column; gap: 14px;
  }
  h1 { margin: 0; font-size: 20px; font-weight: 600; }
  .req-box {
    border: 1px solid var(--border); border-radius: 8px; padding: 12px;
    display: flex; flex-direction: column; gap: 4px;
  }
  .req-kind { font-size: 11px; font-weight: 700; letter-spacing: 0.06em; color: var(--muted); }
  .req-summary { font-weight: 600; word-break: break-word; }
  .stack { display: flex; flex-direction: column; gap: 10px; }
  .row { display: flex; gap: 8px; align-items: center; }
  .row-between { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .label { display: flex; flex-direction: column; gap: 4px; font-size: 13px; font-weight: 500; }
  .input {
    width: 100%; padding: 10px 12px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--bg); color: var(--fg);
    font: inherit;
  }
  .pw-wrap { position: relative; display: flex; align-items: center; width: 100%; flex: 1; min-width: 0; }
  .pw-wrap .input { padding-right: 40px; }
  .pw-toggle {
    position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
    border: none; background: transparent; color: var(--muted);
    padding: 6px; border-radius: 6px; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center;
  }
  .pw-toggle:hover { color: var(--fg); }
  .pw-toggle:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .code-box {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 20px; font-weight: 700; letter-spacing: 0.08em; text-align: center;
    padding: 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--bg);
    word-break: break-all;
  }
  .btn {
    border: 1px solid var(--border); background: transparent; color: var(--fg);
    border-radius: 8px; padding: 9px 14px; font: inherit; font-weight: 500;
    cursor: pointer; white-space: nowrap; text-decoration: none; text-align: center;
  }
  .btn:disabled { opacity: 0.55; cursor: default; }
  .btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  .btn.primary:hover:not(:disabled) { background: var(--accent-hover); }
  .btn.big { padding: 13px 16px; font-size: 16px; font-weight: 600; width: 100%; }
  .btn.small-btn { padding: 6px 11px; font-size: 13px; }
  .btn.danger { border-color: var(--danger); color: var(--danger); }
  .btn.link { border: none; padding: 0; color: var(--muted); text-decoration: underline; font-size: 12px; }
  .banner {
    display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
    border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
  }
  .warn-banner {
    border: 1px solid var(--warn); border-radius: 8px; padding: 10px 12px; font-size: 13px;
    display: flex; flex-direction: column; gap: 8px;
  }
  .entry-card {
    border: 1px solid var(--border); border-radius: 10px; padding: 14px;
    display: flex; flex-direction: column; gap: 8px;
  }
  .entry-row {
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
    border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
  }
  .entry-info { min-width: 0; flex: 1; }
  .entry-title { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tag-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px; }
  .tag-pill {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    border: 1px solid var(--border); background: var(--bg);
    color: var(--muted); font-size: 12px; line-height: 1.4;
  }
  .muted { color: var(--muted); }
  .small { font-size: 13px; }
  .err { color: var(--danger); margin: 0; font-size: 13px; }
  .ok { color: var(--ok); }
  .diag-box {
    border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
    background: var(--bg);
  }
  .diag-box summary { cursor: pointer; font-size: 12px; font-weight: 600; color: var(--muted); }
  .diag-body { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; }
  .diag-pre {
    margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px; line-height: 1.45; color: var(--muted);
    white-space: pre-wrap; word-break: break-word; overflow-x: auto;
  }
  hr { border: none; border-top: 1px solid var(--border); margin: 2px 0; }
  .footer { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
</style>
</head>
<body>
  <div id="app"><div class="card"><h1>Latch</h1><p class="muted">Loading…</p></div></div>
  <script src="/api/v1/plugins/${encodeURIComponent(pluginId)}/http/approve.js"></script>
</body>
</html>`;
}

export default async function plugin(bb: BbPluginApi) {
  const settings = bb.settings.define({
    kdbxPath: {
      type: "string",
      label: "KeePass database (.kdbx) path",
      default: "",
    },
  });

  const hostClient = bb.hosts.experimental_client({
    contract: hostContract,
  });

  const pendingRequests = new Map<string, PendingRequestInternal>();
  const approvingIds = new Set<string>();
  const grants = new Map<string, GrantInternal>();
  const localChildren = new Set<ChildProcess>();

  const withKvLock = createMutex();
  const withKdbxLock = createMutex();
  const approveHtml = buildApproveHtml(bb.pluginId);

  function requireOwner(c: Parameters<Parameters<typeof bb.http.route>[2]>[0]): Response | null {
    const caller = bb.http.experimental_caller(c);
    if (caller.kind !== "owner") {
      return c.text("Forbidden: owner session required.", 403);
    }
    return null;
  }

  // ── Persistent encrypted device records & 24h envelopes (kv) ──────────

  async function readDevices(): Promise<DeviceRecord[]> {
    const raw = (await bb.storage.kv.get<unknown>(KV_DEVICES)) ?? [];
    const parsed = z.array(deviceRecordSchema).safeParse(raw);
    return parsed.success ? parsed.data : [];
  }

  async function writeDevices(devices: DeviceRecord[]): Promise<void> {
    await bb.storage.kv.set(KV_DEVICES, devices);
  }

  async function readLiveEnvelopes(): Promise<SessionEnvelope[]> {
    const raw = (await bb.storage.kv.get<unknown>(KV_ENVELOPES)) ?? [];
    const parsed = z.array(sessionEnvelopeSchema).safeParse(raw);
    if (!parsed.success) return [];
    const now = Date.now();
    const live = parsed.data.filter((env) => env.expiresAt > now);
    if (live.length !== parsed.data.length) {
      await bb.storage.kv.set(KV_ENVELOPES, live);
    }
    return live;
  }

  async function writeEnvelopes(envelopes: SessionEnvelope[]): Promise<void> {
    const now = Date.now();
    const maxExpiresAt = now + MASTER_PASSWORD_TTL_MS + 60_000;
    await bb.storage.kv.set(
      KV_ENVELOPES,
      envelopes
        .filter((env) => env.expiresAt > now)
        .map((env) => ({
          ...env,
          expiresAt: Math.min(env.expiresAt, maxExpiresAt),
        })),
    );
  }

  function publishRequestsChanged(threadId: string) {
    bb.realtime.publish(REQUESTS_CHANGED, { threadId });
  }

  function clearThread(threadId: string) {
    for (const [id, grant] of grants) {
      if (grant.threadId === threadId) grants.delete(id);
    }
    let changed = false;
    for (const [id, req] of pendingRequests) {
      if (req.public.threadId === threadId) {
        clearTimeout(req.timer);
        pendingRequests.delete(id);
        req.reject(new Error("Thread was closed or archived."));
        changed = true;
      }
    }
    if (changed) publishRequestsChanged(threadId);
  }

  bb.events.on("thread.deleted", ({ thread }) => clearThread(thread.id));
  bb.events.on("thread.archived", ({ thread }) => clearThread(thread.id));

  async function resolveKdbxPath(): Promise<string> {
    const { kdbxPath } = await settings.get();
    const trimmed = kdbxPath.trim();
    if (!trimmed) {
      throw new Error(
        `KeePass database path is not configured. Set it in Settings → Plugins → Latch (or \`bb plugin config ${bb.pluginId} set kdbxPath /path/to/vault.kdbx\`).`,
      );
    }
    return trimmed;
  }

  async function checkKdbxAccess(path: string, mode: number): Promise<boolean> {
    if (!path) return false;
    try {
      await access(path, mode);
      return true;
    } catch {
      return false;
    }
  }

  function createPendingRequest(params: {
    kind: "read" | "create";
    threadId: string;
    query?: string;
    reason?: string;
    createSpec?: CreateSpec;
    suppliedPassword?: string | null;
    signal?: AbortSignal;
  }): Promise<GrantMetadata> {
    const id = newId("req");
    const pub: PendingRequest = {
      id,
      kind: params.kind,
      threadId: params.threadId,
      query: params.query ?? null,
      reason: params.reason ?? null,
      createSpec: params.createSpec ?? null,
      createdAt: Date.now(),
    };

    return new Promise<GrantMetadata>((resolve, reject) => {
      const cleanup = () => {
        clearTimeout(timer);
        params.signal?.removeEventListener("abort", onAbort);
        if (pendingRequests.delete(id)) {
          publishRequestsChanged(params.threadId);
        }
      };

      const onAbort = () => {
        cleanup();
        reject(new Error("Request aborted."));
      };

      const timer = setTimeout(() => {
        cleanup();
        reject(new Error("Timed out waiting for user approval."));
      }, REQUEST_TIMEOUT_MS);
      timer.unref();

      if (params.signal?.aborted) {
        clearTimeout(timer);
        reject(new Error("Request aborted."));
        return;
      }
      params.signal?.addEventListener("abort", onAbort, { once: true });

      pendingRequests.set(id, {
        public: pub,
        suppliedPassword: params.suppliedPassword ?? null,
        resolve: (grant) => {
          cleanup();
          resolve(grant);
        },
        reject: (err) => {
          cleanup();
          reject(err);
        },
        timer,
      });
      publishRequestsChanged(params.threadId);
    });
  }

  // ── RPC for native BB UI (app.tsx) ────────────────────────────────────

  bb.rpc.register(rpcContract, {
    pending_list: async ({ threadId }) => {
      const requests: PendingRequest[] = [];
      for (const req of pendingRequests.values()) {
        if (req.public.threadId === threadId) requests.push(req.public);
      }
      requests.sort((a, b) => a.createdAt - b.createdAt);
      return { requests };
    },
    pending_deny: async ({ requestId }) => {
      const req = pendingRequests.get(requestId);
      if (!req) return { denied: false };
      req.reject(new Error("User denied credential request."));
      return { denied: true };
    },
  });

  // ── HTTP routes for browser Touch ID / Fingerprint approval & enroll ──

  const serveHtml = (c: Parameters<Parameters<typeof bb.http.route>[2]>[0]) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    return new Response(approveHtml, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy":
          "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      },
    });
  };

  bb.http.route("GET", "/approve", serveHtml);
  bb.http.route("GET", "/enroll", serveHtml);

  bb.http.route("GET", "/approve.js", (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    return new Response(APPROVE_CLIENT_JS, {
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  });

  bb.http.route("GET", "/devices", async (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    return withKvLock(async () => {
      const [devices, envelopes] = await Promise.all([
        readDevices(),
        readLiveEnvelopes(),
      ]);
      return c.json({ devices, envelopes }, 200, { "Cache-Control": "no-store" });
    });
  });

  bb.http.route("POST", "/devices/register", async (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    const parsed = registerDeviceInputSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.text(
        `Invalid device record: ${parsed.error.issues[0]?.message}`,
        400,
      );
    }
    return withKvLock(async () => {
      const devices = await readDevices();
      if (devices.length >= 32) {
        return c.text("Maximum enrolled devices reached (32).", 400);
      }
      const record: DeviceRecord = {
        deviceId: newId("dev"),
        label: parsed.data.label,
        credentialId: parsed.data.credentialId,
        prfSalt: parsed.data.prfSalt,
        publicKeyJwk: parsed.data.publicKeyJwk,
        wrappedPrivateKey: parsed.data.wrappedPrivateKey,
        mac: null,
        createdAt: Date.now(),
      };
      devices.push(record);
      await writeDevices(devices);
      return c.json({ ok: true, device: record });
    });
  });

  bb.http.route("POST", "/devices/trust", async (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    const parsed = trustDeviceBodySchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.text(
        `Invalid trust payload: ${parsed.error.issues[0]?.message}`,
        400,
      );
    }
    return withKvLock(async () => {
      const devices = await readDevices();
      const target = devices.find((d) => d.deviceId === parsed.data.deviceId);
      if (!target) return c.text("Device not found.", 404);
      target.mac = parsed.data.mac;
      await writeDevices(devices);

      if (parsed.data.envelope) {
        if (parsed.data.envelope.deviceId !== parsed.data.deviceId) {
          return c.text("Envelope deviceId mismatch.", 400);
        }
        const envs = await readLiveEnvelopes();
        const next = envs.filter((e) => e.deviceId !== parsed.data.deviceId);
        next.push(parsed.data.envelope);
        await writeEnvelopes(next);
      }
      return c.json({ ok: true });
    });
  });

  bb.http.route("POST", "/devices/delete", async (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    const parsed = deleteDeviceBodySchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) return c.text("Invalid payload.", 400);
    return withKvLock(async () => {
      const devices = await readDevices();
      await writeDevices(
        devices.filter((d) => d.deviceId !== parsed.data.deviceId),
      );
      const envs = await readLiveEnvelopes();
      await writeEnvelopes(
        envs.filter((e) => e.deviceId !== parsed.data.deviceId),
      );
      return c.json({ ok: true });
    });
  });

  bb.http.route("POST", "/envelopes", async (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    const parsed = envelopesBodySchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.text(
        `Invalid envelopes payload: ${parsed.error.issues[0]?.message}`,
        400,
      );
    }
    return withKvLock(async () => {
      const devices = await readDevices();
      const knownIds = new Set(devices.map((d) => d.deviceId));
      const envs = await readLiveEnvelopes();
      const byId = new Map(
        envs.filter((e) => knownIds.has(e.deviceId)).map((e) => [e.deviceId, e]),
      );
      let updated = 0;
      for (const env of parsed.data.envelopes) {
        if (!knownIds.has(env.deviceId)) continue;
        byId.set(env.deviceId, env);
        updated++;
      }
      await writeEnvelopes([...byId.values()]);
      return c.json({ ok: true, count: updated });
    });
  });

  bb.http.route("GET", "/request", async (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    const id = c.req.query("id") ?? "";
    const pending = pendingRequests.get(id);
    if (!pending) {
      return c.text("Request not found or already resolved.", 404);
    }
    let kdbxPath: string;
    try {
      kdbxPath = await resolveKdbxPath();
    } catch (err) {
      return c.text(err instanceof Error ? err.message : String(err), 500);
    }
    try {
      const [buf, devices, envelopes] = await Promise.all([
        readFile(kdbxPath),
        readDevices(),
        readLiveEnvelopes(),
      ]);
      return c.json(
        {
          request: pending.public,
          suppliedPassword: pending.suppliedPassword,
          kdbxBase64: buf.toString("base64"),
          kdbxSha256: sha256Hex(buf),
          devices,
          envelopes,
        },
        200,
        { "Cache-Control": "no-store" },
      );
    } catch (err) {
      return c.text(
        `Failed to read KeePass database at ${kdbxPath}: ${err instanceof Error ? err.message : String(err)}`,
        500,
      );
    }
  });

  bb.http.route("POST", "/approve", async (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    const parsed = approveBodySchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.text(
        `Invalid payload: ${parsed.error.issues[0]?.message ?? "bad input"}`,
        400,
      );
    }
    const body = parsed.data;
    const pending = pendingRequests.get(body.requestId);
    if (!pending) {
      return c.text("Request not found or already resolved.", 404);
    }
    if (approvingIds.has(body.requestId)) {
      return c.text("Approval already in progress.", 409);
    }
    approvingIds.add(body.requestId);

    try {
      if (pending.public.kind === "create") {
        if (!body.updatedKdbxBase64 || !body.expectedKdbxSha256) {
          return c.text(
            "Missing updated KeePass database for create request.",
            400,
          );
        }
        const nextBuf = Buffer.from(body.updatedKdbxBase64, "base64");
        if (nextBuf.length > MAX_KDBX_BYTES) {
          return c.text("Updated KeePass database exceeds 50 MiB limit.", 413);
        }
        if (!hasValidKdbxMagic(nextBuf)) {
          return c.text(
            "Updated KeePass database payload failed KDBX header validation.",
            400,
          );
        }

        const writeErr = await withKdbxLock(async () => {
          const configuredPath = await resolveKdbxPath();
          const targetPath = await realpath(configuredPath);
          const currentBuf = await readFile(targetPath);
          const currentSha = sha256Hex(currentBuf);
          if (currentSha !== body.expectedKdbxSha256) {
            return {
              status: 409 as const,
              message:
                "KeePass database changed on disk while you were editing. Reload this page and try again.",
            };
          }
          const tmpPath = join(
            dirname(targetPath),
            `.latch-tmp-${randomBytes(8).toString("hex")}.kdbx`,
          );
          try {
            const fh = await open(tmpPath, "wx", 0o600);
            try {
              await fh.writeFile(nextBuf);
              await fh.sync();
            } finally {
              await fh.close();
            }
            await rename(tmpPath, targetPath);
            return null;
          } catch (err) {
            await unlink(tmpPath).catch(() => {});
            throw err;
          }
        });

        if (writeErr) {
          return c.text(writeErr.message, writeErr.status);
        }
      }

      if (!pendingRequests.has(body.requestId)) {
        return c.text("Request expired or was cancelled.", 404);
      }

      const grantId = newId("grant");
      const tags = normalizeTags(body.tags);
      const grant: GrantInternal = {
        grantId,
        threadId: pending.public.threadId,
        title: body.title,
        username: body.username,
        url: body.url,
        tags,
        password: body.password,
        createdAt: Date.now(),
      };
      grants.set(grantId, grant);

      pending.resolve({
        grantId: grant.grantId,
        title: grant.title,
        username: grant.username,
        url: grant.url,
        tags: grant.tags,
      });

      return c.json({ ok: true, grantId });
    } catch (err) {
      return c.text(
        `Approval failed: ${err instanceof Error ? err.message : String(err)}`,
        500,
      );
    } finally {
      approvingIds.delete(body.requestId);
    }
  });

  bb.http.route("POST", "/deny", async (c) => {
    const denied = requireOwner(c);
    if (denied) return denied;
    const parsed = denyBodySchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) return c.text("Invalid payload.", 400);
    const pending = pendingRequests.get(parsed.data.requestId);
    if (!pending) return c.text("Request not found.", 404);
    pending.reject(new Error("User denied credential request."));
    return c.json({ ok: true });
  });

  // ── CLI (`bb latch`) ──────────────────────────────────────────────────

  const usage = [
    "Usage:",
    "  bb latch get <query> [--reason <text>] [--json]",
    "  bb latch create --title <title> --username <user> [--url <url>] [--tag <tag>]... [--length <n>] [--no-symbols] [--no-numbers] [--no-uppercase] [--no-lowercase] [--password <secret>] [--reason <text>] [--json]",
    "  bb latch exec --grant <grant-id> [--password-env <NAME>] [--username-env <NAME>] [--timeout <sec>] -- <command...>",
  ].join("\n");

  /**
   * Resolves the host for a thread. Returns `null` ONLY for genuinely hostless
   * threads (no `environmentId`). Throws if SDK lookup fails so we never fail
   * open to running a remote thread's command on the BB server.
   */
  async function resolveThreadHostId(threadId: string): Promise<string | null> {
    const thread = await bb.sdk.threads.get({ threadId });
    if (!thread) {
      throw new Error(`Thread ${threadId} not found.`);
    }
    if (!thread.environmentId) return null;
    const env = await bb.sdk.environments.get({
      environmentId: thread.environmentId,
    });
    if (!env || !env.hostId) {
      throw new Error(
        `Unable to resolve host for environment ${thread.environmentId}.`,
      );
    }
    return env.hostId;
  }

  bb.cli.register({
    name: "latch",
    summary: "Session-scoped KeePass credential approval and exec",
    commands: [
      {
        name: "get",
        summary:
          "Request a KeePass credential for this thread (returns grantId + cleartext username)",
        usage: "bb latch get <query> [--reason <text>] [--json]",
      },
      {
        name: "create",
        summary:
          "Propose a new KeePass entry with a locally generated password (or --password for externally-issued secrets; returns grantId)",
        usage:
          "bb latch create --title <title> --username <user> [--url <url>] [--tag <tag>]... [--length <n>] [--no-symbols] [--no-numbers] [--no-uppercase] [--no-lowercase] [--password <secret>] [--reason <text>] [--json]",
      },
      {
        name: "exec",
        summary:
          "Run a command with an approved grant injected into its environment (password scrubbed from output)",
        usage:
          "bb latch exec --grant <grant-id> [--password-env <NAME>] [--username-env <NAME>] [--timeout <sec>] -- <command...>",
      },
    ],
    async run(argv, ctx) {
      const [sub, ...rest] = argv;
      if (!sub || sub === "help" || sub === "--help" || sub === "-h") {
        return { exitCode: 0, stdout: usage };
      }

      if (sub === "get") {
        const threadId = ctx.threadId;
        if (!threadId) {
          return {
            exitCode: 1,
            stderr: "bb latch get must be run inside a BB thread.",
          };
        }
        let reason: string | undefined;
        let json = false;
        const queryParts: string[] = [];
        for (let i = 0; i < rest.length; i++) {
          const arg = rest[i];
          if (arg === "--json") json = true;
          else if (arg === "--reason") {
            if (i + 1 >= rest.length) {
              return { exitCode: 1, stderr: `Missing value for --reason.\n${usage}` };
            }
            reason = rest[++i];
          } else if (arg === "--help" || arg === "-h") {
            return { exitCode: 0, stdout: usage };
          } else if (arg.startsWith("-")) {
            return { exitCode: 1, stderr: `Unknown option: ${arg}\n${usage}` };
          } else {
            queryParts.push(arg);
          }
        }
        const query = queryParts.join(" ").trim();
        if (!query) {
          return { exitCode: 1, stderr: `Missing <query>.\n${usage}` };
        }
        let kdbxPath: string;
        try {
          kdbxPath = await resolveKdbxPath();
        } catch (err) {
          return {
            exitCode: 1,
            stderr: err instanceof Error ? err.message : String(err),
          };
        }
        if (!(await checkKdbxAccess(kdbxPath, fsConstants.R_OK))) {
          return {
            exitCode: 1,
            stderr: `KeePass database not readable at ${kdbxPath}`,
          };
        }
        try {
          const grant = await createPendingRequest({
            kind: "read",
            threadId,
            query,
            reason,
            signal: ctx.signal,
          });
          return {
            exitCode: 0,
            stdout: json
              ? JSON.stringify(grant)
              : `Approved: ${grant.title}\nGrant ID: ${grant.grantId}\nUsername: ${grant.username}${grant.url ? `\nURL: ${grant.url}` : ""}${grant.tags.length ? `\nTags: ${grant.tags.join(", ")}` : ""}\nUse with: bb latch exec --grant ${grant.grantId} -- <command>`,
          };
        } catch (err) {
          return {
            exitCode: 1,
            stderr: err instanceof Error ? err.message : String(err),
          };
        }
      }

      if (sub === "create") {
        const threadId = ctx.threadId;
        if (!threadId) {
          return {
            exitCode: 1,
            stderr: "bb latch create must be run inside a BB thread.",
          };
        }
        let title = "";
        let username = "";
        let url = "";
        const rawTags: string[] = [];
        let suppliedPassword: string | null = null;
        let hasGenerationFlag = false;
        let reason: string | undefined;
        let length = 24;
        let uppercase = true;
        let lowercase = true;
        let numbers = true;
        let symbols = true;
        let json = false;

        for (let i = 0; i < rest.length; i++) {
          const arg = rest[i];
          if (arg === "--json") json = true;
          else if (
            arg === "--title" ||
            arg === "--username" ||
            arg === "--url" ||
            arg === "--tag" ||
            arg === "--password" ||
            arg === "--reason" ||
            arg === "--length"
          ) {
            if (i + 1 >= rest.length) {
              return { exitCode: 1, stderr: `Missing value for ${arg}.\n${usage}` };
            }
            const val = rest[++i];
            if (arg === "--title") title = val;
            else if (arg === "--username") username = val;
            else if (arg === "--url") url = val;
            else if (arg === "--tag") rawTags.push(...val.split(/[;,:]/));
            else if (arg === "--password") suppliedPassword = val;
            else if (arg === "--reason") reason = val;
            else if (arg === "--length") {
              hasGenerationFlag = true;
              const parsedLen = parseStrictInt(val);
              if (parsedLen === null) {
                return { exitCode: 1, stderr: `Invalid --length: ${val}` };
              }
              length = parsedLen;
            }
          } else if (arg === "--no-symbols") {
            hasGenerationFlag = true;
            symbols = false;
          } else if (arg === "--no-numbers") {
            hasGenerationFlag = true;
            numbers = false;
          } else if (arg === "--no-uppercase") {
            hasGenerationFlag = true;
            uppercase = false;
          } else if (arg === "--no-lowercase") {
            hasGenerationFlag = true;
            lowercase = false;
          } else if (arg === "--help" || arg === "-h") {
            return { exitCode: 0, stdout: usage };
          } else {
            return { exitCode: 1, stderr: `Unknown option: ${arg}\n${usage}` };
          }
        }

        if (!title.trim()) {
          return { exitCode: 1, stderr: `Missing --title.\n${usage}` };
        }
        if (suppliedPassword !== null) {
          if (suppliedPassword.length === 0) {
            return { exitCode: 1, stderr: "--password must not be empty." };
          }
          if (suppliedPassword.length > 4096) {
            return {
              exitCode: 1,
              stderr: "--password exceeds maximum length of 4096 characters.",
            };
          }
          if (hasGenerationFlag) {
            return {
              exitCode: 1,
              stderr:
                "Cannot combine --password with password-generation flags (--length, --no-*).",
            };
          }
        }
        const parsedTags = tagsSchema.safeParse(normalizeTags(rawTags));
        if (!parsedTags.success) {
          return {
            exitCode: 1,
            stderr: `Invalid --tag: ${parsedTags.error.issues[0]?.message}`,
          };
        }
        const constraints = createConstraintsSchema.safeParse({
          length,
          uppercase,
          lowercase,
          numbers,
          symbols,
        });
        if (!constraints.success) {
          return {
            exitCode: 1,
            stderr: `Invalid password constraints: ${constraints.error.issues[0]?.message}`,
          };
        }
        let kdbxPath: string;
        try {
          kdbxPath = await resolveKdbxPath();
        } catch (err) {
          return {
            exitCode: 1,
            stderr: err instanceof Error ? err.message : String(err),
          };
        }
        if (!(await checkKdbxAccess(kdbxPath, fsConstants.R_OK | fsConstants.W_OK))) {
          return {
            exitCode: 1,
            stderr: `KeePass database not readable/writable at ${kdbxPath}`,
          };
        }

        try {
          const grant = await createPendingRequest({
            kind: "create",
            threadId,
            reason,
            createSpec: {
              title: title.trim(),
              username,
              url,
              tags: parsedTags.data,
              hasSuppliedPassword: suppliedPassword !== null,
              constraints: constraints.data,
            },
            suppliedPassword,
            signal: ctx.signal,
          });
          return {
            exitCode: 0,
            stdout: json
              ? JSON.stringify(grant)
              : `Saved & Approved: ${grant.title}\nGrant ID: ${grant.grantId}\nUsername: ${grant.username}${grant.url ? `\nURL: ${grant.url}` : ""}${grant.tags.length ? `\nTags: ${grant.tags.join(", ")}` : ""}\nUse with: bb latch exec --grant ${grant.grantId} -- <command>`,
          };
        } catch (err) {
          return {
            exitCode: 1,
            stderr: err instanceof Error ? err.message : String(err),
          };
        }
      }

      if (sub === "exec") {
        const dashIdx = rest.indexOf("--");
        const flagArgs = dashIdx === -1 ? rest : rest.slice(0, dashIdx);
        const cmdArgs = dashIdx === -1 ? [] : rest.slice(dashIdx + 1);

        let grantId = "";
        let passwordEnv = "LATCH_PASSWORD";
        let usernameEnv = "LATCH_USERNAME";
        let timeoutSec = 120;

        for (let i = 0; i < flagArgs.length; i++) {
          const arg = flagArgs[i];
          if (
            arg === "--grant" ||
            arg === "--password-env" ||
            arg === "--username-env" ||
            arg === "--timeout"
          ) {
            if (i + 1 >= flagArgs.length) {
              return { exitCode: 1, stderr: `Missing value for ${arg}.\n${usage}` };
            }
            const val = flagArgs[++i];
            if (arg === "--grant") grantId = val;
            else if (arg === "--password-env") passwordEnv = val;
            else if (arg === "--username-env") usernameEnv = val;
            else if (arg === "--timeout") {
              const parsed = parseStrictInt(val);
              if (parsed === null) {
                return { exitCode: 1, stderr: `Invalid --timeout: ${val}` };
              }
              timeoutSec = parsed;
            }
          } else if (arg === "--help" || arg === "-h") {
            return { exitCode: 0, stdout: usage };
          } else {
            return {
              exitCode: 1,
              stderr: `Unknown option before --: ${arg}\n${usage}`,
            };
          }
        }

        if (!grantId) {
          return { exitCode: 1, stderr: `Missing --grant <grant-id>.\n${usage}` };
        }
        if (cmdArgs.length === 0) {
          return { exitCode: 1, stderr: `Missing command after --.\n${usage}` };
        }
        if (passwordEnv === usernameEnv) {
          return {
            exitCode: 1,
            stderr: "--password-env and --username-env must be different.",
          };
        }
        if (
          !isAllowedSecretEnvName(passwordEnv) ||
          !isAllowedSecretEnvName(usernameEnv)
        ) {
          return {
            exitCode: 1,
            stderr: "Invalid or disallowed environment variable name.",
          };
        }
        if (timeoutSec < 1 || timeoutSec > 600) {
          return {
            exitCode: 1,
            stderr: "--timeout must be between 1 and 600 seconds.",
          };
        }

        const grant = grants.get(grantId);
        if (!grant) {
          return { exitCode: 1, stderr: `Unknown or expired grant: ${grantId}` };
        }
        if (!ctx.threadId || grant.threadId !== ctx.threadId) {
          return {
            exitCode: 1,
            stderr: `Grant ${grantId} does not belong to this thread.`,
          };
        }

        const [command, ...args] = cmdArgs;
        const env: Record<string, string> = {
          [passwordEnv]: grant.password,
          [usernameEnv]: grant.username,
        };
        const secrets: string[] = [];
        if (grant.password) {
          secrets.push(grant.password);
          if (grant.username) {
            // Scrub HTTP Basic Auth `base64(user:pass)` (e.g. `curl -v -u`)
            const basicPair = `${grant.username}:${grant.password}`;
            secrets.push(Buffer.from(basicPair, "utf8").toString("base64"));
            secrets.push(basicPair);
          }
        }
        const timeoutMs = timeoutSec * 1000;

        let hostId: string | null;
        try {
          hostId = await resolveThreadHostId(ctx.threadId);
        } catch (err) {
          return {
            exitCode: 1,
            stderr: `Failed to resolve thread host: ${err instanceof Error ? err.message : String(err)}`,
          };
        }

        try {
          const result = hostId
            ? await hostClient.call(
                "exec",
                { command, args, cwd: ctx.cwd, env, secrets, timeoutMs },
                { hostId, signal: ctx.signal, timeoutMs: timeoutMs + 5_000 },
              )
            : await execCommand({
                command,
                args,
                cwd: ctx.cwd,
                env,
                secrets,
                timeoutMs,
                signal: ctx.signal,
                activeChildren: localChildren,
              });

          const truncatedNote = result.truncated
            ? "\n[output truncated at 1 MiB]"
            : "";
          return {
            exitCode: result.exitCode,
            stdout: result.stdout,
            stderr: result.stderr + truncatedNote,
          };
        } catch (err) {
          return {
            exitCode: 1,
            stderr: `Failed to execute command: ${err instanceof Error ? err.message : String(err)}`,
          };
        }
      }

      return { exitCode: 1, stderr: `Unknown subcommand: ${sub}\n${usage}` };
    },
  });

  bb.onDispose(() => {
    for (const req of pendingRequests.values()) {
      clearTimeout(req.timer);
      req.reject(new Error("Latch plugin reloaded or stopped."));
    }
    pendingRequests.clear();
    grants.clear();
    for (const child of localChildren) {
      terminateProcessTree(child, "SIGTERM");
    }
    localChildren.clear();
  });
}
