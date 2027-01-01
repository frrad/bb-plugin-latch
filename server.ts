import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { access, readFile, rename, writeFile } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { dirname, join } from "node:path";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { z } from "zod";
import { APPROVE_CLIENT_JS } from "./browser-bundle.generated.js";
import {
  createConstraintsSchema,
  deviceRecordSchema,
  hostContract,
  rpcContract,
  sessionEnvelopeSchema,
  type CreateSpec,
  type DeviceRecord,
  type PendingRequest,
  type SessionEnvelope,
} from "./contract.js";
import { scrubSecrets } from "./scrub.js";

export { rpcContract };
export type { PendingRequest };

const REQUESTS_CHANGED = "requests-changed";
const REQUEST_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes
const MAX_LOCAL_STREAM_BYTES = 1024 * 1024;
const KV_DEVICES = "devices_v1";
const KV_ENVELOPES = "envelopes_v1";

interface GrantMetadata {
  grantId: string;
  title: string;
  username: string;
  url: string;
}

interface GrantInternal extends GrantMetadata {
  threadId: string;
  password: string;
  createdAt: number;
}

interface PendingRequestInternal {
  public: PendingRequest;
  resolve: (grant: GrantMetadata) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

const approveBodySchema = z.object({
  requestId: z.string().min(1),
  title: z.string().max(300),
  username: z.string().max(500),
  url: z.string().max(2000).default(""),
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
  return `${prefix}_${randomBytes(9).toString("base64url")}`;
}

function sha256Hex(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function isValidEnvName(name: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(name);
}

async function execLocal(args: {
  command: string;
  args: string[];
  cwd?: string;
  env: Record<string, string>;
  secrets: string[];
  timeoutMs: number;
  signal?: AbortSignal;
}): Promise<{ exitCode: number; stdout: string; stderr: string; truncated: boolean }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(args.command, args.args, {
      cwd: args.cwd,
      env: { ...process.env, ...args.env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let truncated = false;
    let settled = false;

    const killChild = () => {
      if (child.killed || child.exitCode !== null) return;
      child.kill("SIGTERM");
      const force = setTimeout(() => {
        if (child.exitCode === null) child.kill("SIGKILL");
      }, 2000);
      force.unref();
    };
    const timer = setTimeout(killChild, args.timeoutMs);
    timer.unref();

    const onAbort = () => killChild();
    if (args.signal?.aborted) killChild();
    else args.signal?.addEventListener("abort", onAbort, { once: true });

    const cleanup = () => {
      clearTimeout(timer);
      args.signal?.removeEventListener("abort", onAbort);
    };

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdoutBytes >= MAX_LOCAL_STREAM_BYTES) {
        truncated = true;
        return;
      }
      const rem = MAX_LOCAL_STREAM_BYTES - stdoutBytes;
      stdoutChunks.push(chunk.length > rem ? chunk.subarray(0, rem) : chunk);
      stdoutBytes += Math.min(chunk.length, rem);
      if (chunk.length > rem) truncated = true;
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (stderrBytes >= MAX_LOCAL_STREAM_BYTES) {
        truncated = true;
        return;
      }
      const rem = MAX_LOCAL_STREAM_BYTES - stderrBytes;
      stderrChunks.push(chunk.length > rem ? chunk.subarray(0, rem) : chunk);
      stderrBytes += Math.min(chunk.length, rem);
      if (chunk.length > rem) truncated = true;
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    });
    child.on("close", (code, sig) => {
      if (settled) return;
      settled = true;
      cleanup();
      const rawOut = Buffer.concat(stdoutChunks).toString("utf8");
      const rawErr = Buffer.concat(stderrChunks).toString("utf8");
      const suffix = sig !== null ? `\n[terminated by signal ${sig}]` : "";
      resolve({
        exitCode: code ?? 128,
        stdout: scrubSecrets(rawOut, args.secrets),
        stderr: scrubSecrets(rawErr + suffix, args.secrets),
        truncated,
      });
    });
  });
}

const APPROVE_HTML = `<!doctype html>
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
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .code-box {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 28px; font-weight: 700; letter-spacing: 0.12em; text-align: center;
    padding: 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--bg);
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
  .muted { color: var(--muted); }
  .small { font-size: 13px; }
  .err { color: var(--danger); margin: 0; font-size: 13px; }
  .ok { color: var(--ok); }
  hr { border: none; border-top: 1px solid var(--border); margin: 2px 0; }
  .footer { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
</style>
</head>
<body>
  <div id="app"><div class="card"><h1>Latch</h1><p class="muted">Loading…</p></div></div>
  <script src="/api/v1/plugins/latch/http/approve.js"></script>
</body>
</html>`;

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
  const grants = new Map<string, GrantInternal>();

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
    await bb.storage.kv.set(
      KV_ENVELOPES,
      envelopes.filter((env) => env.expiresAt > now),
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
        "KeePass database path is not configured. Set it in Settings → Plugins → Latch (or `bb plugin config latch set kdbxPath /path/to/vault.kdbx`).",
      );
    }
    return trimmed;
  }

  async function checkKdbxExists(path: string): Promise<boolean> {
    if (!path) return false;
    try {
      await access(path, fsConstants.R_OK);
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
      const { kdbxPath } = await settings.get();
      const requests: PendingRequest[] = [];
      for (const req of pendingRequests.values()) {
        if (req.public.threadId === threadId) requests.push(req.public);
      }
      requests.sort((a, b) => a.createdAt - b.createdAt);
      return { requests, kdbxConfigured: kdbxPath.trim().length > 0 };
    },
    pending_deny: async ({ requestId }) => {
      const req = pendingRequests.get(requestId);
      if (!req) return { denied: false };
      req.reject(new Error("User denied credential request."));
      return { denied: true };
    },
    status: async () => {
      const { kdbxPath } = await settings.get();
      const trimmed = kdbxPath.trim();
      return {
        kdbxPath: trimmed,
        kdbxExists: await checkKdbxExists(trimmed),
      };
    },
  });

  // ── HTTP routes for browser Touch ID / Fingerprint approval & enroll ──

  const serveHtml = () =>
    new Response(APPROVE_HTML, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy":
          "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'",
      },
    });

  bb.http.route("GET", "/approve", serveHtml);
  bb.http.route("GET", "/enroll", serveHtml);

  bb.http.route("GET", "/approve.js", () => {
    return new Response(APPROVE_CLIENT_JS, {
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  });

  bb.http.route("GET", "/devices", async (c) => {
    const [devices, envelopes] = await Promise.all([
      readDevices(),
      readLiveEnvelopes(),
    ]);
    return c.json({ devices, envelopes }, 200, { "Cache-Control": "no-store" });
  });

  bb.http.route("POST", "/devices/register", async (c) => {
    const parsed = deviceRecordSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.text(`Invalid device record: ${parsed.error.issues[0]?.message}`, 400);
    }
    const devices = await readDevices();
    const filtered = devices.filter((d) => d.deviceId !== parsed.data.deviceId);
    if (filtered.length >= 32) {
      return c.text("Maximum enrolled devices reached (32).", 400);
    }
    filtered.push(parsed.data);
    await writeDevices(filtered);
    return c.json({ ok: true, deviceId: parsed.data.deviceId });
  });

  bb.http.route("POST", "/devices/trust", async (c) => {
    const parsed = trustDeviceBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.text(`Invalid trust payload: ${parsed.error.issues[0]?.message}`, 400);
    }
    const devices = await readDevices();
    const target = devices.find((d) => d.deviceId === parsed.data.deviceId);
    if (!target) return c.text("Device not found.", 404);
    target.mac = parsed.data.mac;
    await writeDevices(devices);

    if (parsed.data.envelope) {
      const envs = await readLiveEnvelopes();
      const next = envs.filter((e) => e.deviceId !== parsed.data.deviceId);
      next.push(parsed.data.envelope);
      await writeEnvelopes(next);
    }
    return c.json({ ok: true });
  });

  bb.http.route("POST", "/devices/delete", async (c) => {
    const parsed = deleteDeviceBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.text("Invalid payload.", 400);
    const devices = await readDevices();
    await writeDevices(devices.filter((d) => d.deviceId !== parsed.data.deviceId));
    const envs = await readLiveEnvelopes();
    await writeEnvelopes(envs.filter((e) => e.deviceId !== parsed.data.deviceId));
    return c.json({ ok: true });
  });

  bb.http.route("POST", "/envelopes", async (c) => {
    const parsed = envelopesBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.text(`Invalid envelopes payload: ${parsed.error.issues[0]?.message}`, 400);
    }
    const envs = await readLiveEnvelopes();
    const byId = new Map(envs.map((e) => [e.deviceId, e]));
    for (const env of parsed.data.envelopes) {
      byId.set(env.deviceId, env);
    }
    await writeEnvelopes([...byId.values()]);
    return c.json({ ok: true, count: parsed.data.envelopes.length });
  });

  bb.http.route("GET", "/request", async (c) => {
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
    const parsed = approveBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.text(`Invalid payload: ${parsed.error.issues[0]?.message ?? "bad input"}`, 400);
    }
    const body = parsed.data;
    const pending = pendingRequests.get(body.requestId);
    if (!pending) {
      return c.text("Request not found or already resolved.", 404);
    }

    if (pending.public.kind === "create") {
      if (!body.updatedKdbxBase64 || !body.expectedKdbxSha256) {
        return c.text("Missing updated KeePass database for create request.", 400);
      }
      const kdbxPath = await resolveKdbxPath();
      const currentBuf = await readFile(kdbxPath);
      const currentSha = sha256Hex(currentBuf);
      if (currentSha !== body.expectedKdbxSha256) {
        return c.text(
          "KeePass database changed on disk while you were editing. Reload this page and try again.",
          409,
        );
      }
      const nextBuf = Buffer.from(body.updatedKdbxBase64, "base64");
      if (nextBuf.length < 32) {
        return c.text("Updated KeePass database payload is invalid.", 400);
      }
      const tmpPath = join(
        dirname(kdbxPath),
        `.latch-tmp-${randomBytes(8).toString("hex")}.kdbx`,
      );
      await writeFile(tmpPath, nextBuf, { mode: 0o600 });
      await rename(tmpPath, kdbxPath);
    }

    const grantId = newId("grant");
    const grant: GrantInternal = {
      grantId,
      threadId: pending.public.threadId,
      title: body.title,
      username: body.username,
      url: body.url,
      password: body.password,
      createdAt: Date.now(),
    };
    grants.set(grantId, grant);

    pending.resolve({
      grantId: grant.grantId,
      title: grant.title,
      username: grant.username,
      url: grant.url,
    });

    return c.json({ ok: true, grantId });
  });

  bb.http.route("POST", "/deny", async (c) => {
    const parsed = denyBodySchema.safeParse(await c.req.json().catch(() => null));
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
    "  bb latch create --title <title> --username <user> [--url <url>] [--length <n>] [--no-symbols] [--no-numbers] [--no-uppercase] [--no-lowercase] [--reason <text>] [--json]",
    "  bb latch exec --grant <grant-id> [--password-env <NAME>] [--username-env <NAME>] [--timeout <sec>] -- <command...>",
  ].join("\n");

  async function resolveThreadHostId(threadId: string | undefined): Promise<string | null> {
    if (!threadId) return null;
    try {
      const thread = await bb.sdk.threads.get({ threadId });
      if (!thread?.environmentId) return null;
      const env = await bb.sdk.environments.get({ environmentId: thread.environmentId });
      return env?.hostId ?? null;
    } catch {
      return null;
    }
  }

  bb.cli.register({
    name: "latch",
    summary: "Session-scoped KeePass credential approval and exec",
    commands: [
      {
        name: "get",
        summary: "Request a KeePass credential for this thread (returns grantId + cleartext username)",
        usage: "bb latch get <query> [--reason <text>] [--json]",
      },
      {
        name: "create",
        summary: "Propose a new KeePass entry with a locally generated password (returns grantId)",
        usage: "bb latch create --title <title> --username <user> [--url <url>] [--length <n>] [--no-symbols] [--no-numbers] [--no-uppercase] [--no-lowercase] [--reason <text>] [--json]",
      },
      {
        name: "exec",
        summary: "Run a command with an approved grant injected into its environment (password scrubbed from output)",
        usage: "bb latch exec --grant <grant-id> [--password-env <NAME>] [--username-env <NAME>] [--timeout <sec>] -- <command...>",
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
          return { exitCode: 1, stderr: "bb latch get must be run inside a BB thread." };
        }
        let reason: string | undefined;
        let json = false;
        const queryParts: string[] = [];
        for (let i = 0; i < rest.length; i++) {
          const arg = rest[i];
          if (arg === "--json") json = true;
          else if (arg === "--reason" && i + 1 < rest.length) reason = rest[++i];
          else if (arg === "--help" || arg === "-h") return { exitCode: 0, stdout: usage };
          else if (arg.startsWith("-")) {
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
          return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) };
        }
        if (!(await checkKdbxExists(kdbxPath))) {
          return { exitCode: 1, stderr: `KeePass database not readable at ${kdbxPath}` };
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
              : `Approved: ${grant.title}\nGrant ID: ${grant.grantId}\nUsername: ${grant.username}${grant.url ? `\nURL: ${grant.url}` : ""}\nUse with: bb latch exec --grant ${grant.grantId} -- <command>`,
          };
        } catch (err) {
          return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) };
        }
      }

      if (sub === "create") {
        const threadId = ctx.threadId;
        if (!threadId) {
          return { exitCode: 1, stderr: "bb latch create must be run inside a BB thread." };
        }
        let title = "";
        let username = "";
        let url = "";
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
          else if (arg === "--title" && i + 1 < rest.length) title = rest[++i];
          else if (arg === "--username" && i + 1 < rest.length) username = rest[++i];
          else if (arg === "--url" && i + 1 < rest.length) url = rest[++i];
          else if (arg === "--reason" && i + 1 < rest.length) reason = rest[++i];
          else if (arg === "--length" && i + 1 < rest.length) {
            length = Number.parseInt(rest[++i], 10);
          } else if (arg === "--no-symbols") symbols = false;
          else if (arg === "--no-numbers") numbers = false;
          else if (arg === "--no-uppercase") uppercase = false;
          else if (arg === "--no-lowercase") lowercase = false;
          else if (arg === "--help" || arg === "-h") return { exitCode: 0, stdout: usage };
          else return { exitCode: 1, stderr: `Unknown option: ${arg}\n${usage}` };
        }

        if (!title.trim()) {
          return { exitCode: 1, stderr: `Missing --title.\n${usage}` };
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
          return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) };
        }
        if (!(await checkKdbxExists(kdbxPath))) {
          return { exitCode: 1, stderr: `KeePass database not readable at ${kdbxPath}` };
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
              constraints: constraints.data,
            },
            signal: ctx.signal,
          });
          return {
            exitCode: 0,
            stdout: json
              ? JSON.stringify(grant)
              : `Saved & Approved: ${grant.title}\nGrant ID: ${grant.grantId}\nUsername: ${grant.username}${grant.url ? `\nURL: ${grant.url}` : ""}\nUse with: bb latch exec --grant ${grant.grantId} -- <command>`,
          };
        } catch (err) {
          return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) };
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
          if (arg === "--grant" && i + 1 < flagArgs.length) grantId = flagArgs[++i];
          else if (arg === "--password-env" && i + 1 < flagArgs.length) passwordEnv = flagArgs[++i];
          else if (arg === "--username-env" && i + 1 < flagArgs.length) usernameEnv = flagArgs[++i];
          else if (arg === "--timeout" && i + 1 < flagArgs.length) {
            timeoutSec = Number.parseInt(flagArgs[++i], 10);
          } else if (arg === "--help" || arg === "-h") {
            return { exitCode: 0, stdout: usage };
          } else {
            return { exitCode: 1, stderr: `Unknown option before --: ${arg}\n${usage}` };
          }
        }

        if (!grantId) {
          return { exitCode: 1, stderr: `Missing --grant <grant-id>.\n${usage}` };
        }
        if (cmdArgs.length === 0) {
          return { exitCode: 1, stderr: `Missing command after --.\n${usage}` };
        }
        if (!isValidEnvName(passwordEnv) || !isValidEnvName(usernameEnv)) {
          return { exitCode: 1, stderr: "Invalid environment variable name." };
        }
        if (!Number.isFinite(timeoutSec) || timeoutSec < 1 || timeoutSec > 600) {
          return { exitCode: 1, stderr: "--timeout must be between 1 and 600 seconds." };
        }

        const grant = grants.get(grantId);
        if (!grant) {
          return { exitCode: 1, stderr: `Unknown or expired grant: ${grantId}` };
        }
        if (!ctx.threadId || grant.threadId !== ctx.threadId) {
          return { exitCode: 1, stderr: `Grant ${grantId} does not belong to this thread.` };
        }

        const [command, ...args] = cmdArgs;
        const env: Record<string, string> = {
          [passwordEnv]: grant.password,
          [usernameEnv]: grant.username,
        };
        const secrets = grant.password ? [grant.password] : [];
        const timeoutMs = timeoutSec * 1000;

        const hostId = await resolveThreadHostId(ctx.threadId);
        try {
          const result = hostId
            ? await hostClient.call(
                "exec",
                { command, args, cwd: ctx.cwd, env, secrets, timeoutMs },
                { hostId, signal: ctx.signal },
              )
            : await execLocal({
                command,
                args,
                cwd: ctx.cwd,
                env,
                secrets,
                timeoutMs,
                signal: ctx.signal,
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
  });
}
