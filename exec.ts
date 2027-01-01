import { spawn, type ChildProcess } from "node:child_process";
import { scrubSecrets } from "./scrub.ts";

const MAX_OUTPUT_BYTES = 1024 * 1024; // 1 MiB returned per stream
const MAX_CAPTURE_BYTES = 4 * 1024 * 1024; // scrub before slicing to 1 MiB

const SAFE_BASE_ENV_KEYS = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TERM",
  "TMPDIR",
  "TZ",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
];

function buildSafeBaseEnv(): Record<string, string> {
  const base: Record<string, string> = {};
  for (const key of SAFE_BASE_ENV_KEYS) {
    const val = process.env[key];
    if (val !== undefined) base[key] = val;
  }
  return base;
}

export function terminateProcessTree(child: ChildProcess, signal: NodeJS.Signals): void {
  if (child.exitCode !== null) return;
  if (process.platform !== "win32" && typeof child.pid === "number") {
    try {
      process.kill(-child.pid, signal);
      return;
    } catch {
      // Fall back to direct child signal if process group already exited
    }
  }
  try {
    child.kill(signal);
  } catch {
    // Already exited
  }
}

export interface ExecCommandArgs {
  command: string;
  args: string[];
  cwd?: string;
  env: Record<string, string>;
  secrets: string[];
  timeoutMs: number;
  signal?: AbortSignal;
  activeChildren?: Set<ChildProcess>;
}

export async function execCommand(
  args: ExecCommandArgs,
): Promise<{ exitCode: number; stdout: string; stderr: string; truncated: boolean }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(args.command, args.args, {
      cwd: args.cwd,
      env: { ...buildSafeBaseEnv(), ...args.env },
      stdio: ["ignore", "pipe", "pipe"],
      detached: process.platform !== "win32",
    });

    args.activeChildren?.add(child);

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let truncated = false;
    let settled = false;
    let forceTimer: ReturnType<typeof setTimeout> | null = null;

    const killChild = () => {
      if (child.exitCode !== null) return;
      terminateProcessTree(child, "SIGTERM");
      if (forceTimer === null) {
        forceTimer = setTimeout(() => {
          terminateProcessTree(child, "SIGKILL");
        }, 2000);
        forceTimer.unref();
      }
    };

    const timer = setTimeout(killChild, args.timeoutMs);
    timer.unref();

    const onAbort = () => killChild();
    if (args.signal?.aborted) killChild();
    else args.signal?.addEventListener("abort", onAbort, { once: true });

    const cleanup = () => {
      clearTimeout(timer);
      if (forceTimer !== null) {
        clearTimeout(forceTimer);
        forceTimer = null;
      }
      args.signal?.removeEventListener("abort", onAbort);
      args.activeChildren?.delete(child);
    };

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdoutBytes >= MAX_CAPTURE_BYTES) {
        truncated = true;
        return;
      }
      const rem = MAX_CAPTURE_BYTES - stdoutBytes;
      if (chunk.length > rem) {
        stdoutChunks.push(chunk.subarray(0, rem));
        stdoutBytes += rem;
        truncated = true;
      } else {
        stdoutChunks.push(chunk);
        stdoutBytes += chunk.length;
      }
    });

    child.stderr.on("data", (chunk: Buffer) => {
      if (stderrBytes >= MAX_CAPTURE_BYTES) {
        truncated = true;
        return;
      }
      const rem = MAX_CAPTURE_BYTES - stderrBytes;
      if (chunk.length > rem) {
        stderrChunks.push(chunk.subarray(0, rem));
        stderrBytes += rem;
        truncated = true;
      } else {
        stderrChunks.push(chunk);
        stderrBytes += chunk.length;
      }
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
      // Scrub BEFORE truncating to MAX_OUTPUT_BYTES so secrets straddling 1 MiB are redacted.
      const scrubbedOut = scrubSecrets(
        Buffer.concat(stdoutChunks).toString("utf8"),
        args.secrets,
      );
      const suffix = sig !== null ? `\n[terminated by signal ${sig}]` : "";
      const scrubbedErr = scrubSecrets(
        Buffer.concat(stderrChunks).toString("utf8") + suffix,
        args.secrets,
      );

      let out = scrubbedOut;
      if (Buffer.byteLength(out, "utf8") > MAX_OUTPUT_BYTES) {
        out = Buffer.from(out, "utf8").subarray(0, MAX_OUTPUT_BYTES).toString("utf8");
        truncated = true;
      }
      let err = scrubbedErr;
      if (Buffer.byteLength(err, "utf8") > MAX_OUTPUT_BYTES) {
        err = Buffer.from(err, "utf8").subarray(0, MAX_OUTPUT_BYTES).toString("utf8");
        truncated = true;
      }

      resolve({
        exitCode: code ?? 128,
        stdout: out,
        stderr: err,
        truncated,
      });
    });
  });
}
