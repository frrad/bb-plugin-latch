import { spawn } from "node:child_process";
import { experimental_defineHostEntry } from "@get-bb/plugin-sdk/host";
import { hostContract } from "./contract.js";
import { scrubSecrets } from "./scrub.js";

const MAX_STREAM_BYTES = 1024 * 1024; // 1 MiB per stream

export default experimental_defineHostEntry({
  contract: hostContract,
  handlers: {
    exec: async ({ command, args, cwd, env, secrets, timeoutMs }, context) => {
      return await new Promise((resolve, reject) => {
        const child = spawn(command, args, {
          cwd,
          env: { ...process.env, ...env },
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
          const forceTimer = setTimeout(() => {
            if (child.exitCode === null) child.kill("SIGKILL");
          }, 2000);
          forceTimer.unref();
        };

        const timer = setTimeout(() => {
          killChild();
        }, timeoutMs);
        timer.unref();

        const onAbort = () => killChild();
        if (context.signal.aborted) {
          killChild();
        } else {
          context.signal.addEventListener("abort", onAbort, { once: true });
        }

        const cleanup = () => {
          clearTimeout(timer);
          context.signal.removeEventListener("abort", onAbort);
        };

        child.stdout.on("data", (chunk: Buffer) => {
          if (stdoutBytes >= MAX_STREAM_BYTES) {
            truncated = true;
            return;
          }
          const remaining = MAX_STREAM_BYTES - stdoutBytes;
          if (chunk.length > remaining) {
            stdoutChunks.push(chunk.subarray(0, remaining));
            stdoutBytes += remaining;
            truncated = true;
          } else {
            stdoutChunks.push(chunk);
            stdoutBytes += chunk.length;
          }
        });

        child.stderr.on("data", (chunk: Buffer) => {
          if (stderrBytes >= MAX_STREAM_BYTES) {
            truncated = true;
            return;
          }
          const remaining = MAX_STREAM_BYTES - stderrBytes;
          if (chunk.length > remaining) {
            stderrChunks.push(chunk.subarray(0, remaining));
            stderrBytes += remaining;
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

        child.on("close", (code, signal) => {
          if (settled) return;
          settled = true;
          cleanup();
          const rawStdout = Buffer.concat(stdoutChunks).toString("utf8");
          const rawStderr = Buffer.concat(stderrChunks).toString("utf8");
          const suffix =
            signal !== null ? `\n[terminated by signal ${signal}]` : "";
          resolve({
            exitCode: code ?? 128,
            stdout: scrubSecrets(rawStdout, secrets),
            stderr: scrubSecrets(rawStderr + suffix, secrets),
            truncated,
          });
        });
      });
    },
  },
});
