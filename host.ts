import type { ChildProcess } from "node:child_process";
import { experimental_defineHostEntry } from "@get-bb/plugin-sdk/host";
import { hostContract } from "./contract.js";
import { execCommand, terminateProcessTree } from "./exec.js";

const activeChildren = new Set<ChildProcess>();

function killAllActiveChildren() {
  for (const child of activeChildren) {
    terminateProcessTree(child, "SIGTERM");
  }
}

export default experimental_defineHostEntry({
  contract: hostContract,
  handlers: {
    exec: async ({ command, args, cwd, env, secrets, timeoutMs }, context) => {
      const combined = AbortSignal.any([
        context.signal,
        context.lifecycle.signal,
      ]);
      return execCommand({
        command,
        args,
        cwd,
        env,
        secrets,
        timeoutMs,
        signal: combined,
        activeChildren,
      });
    },
  },
  dispose: async () => {
    killAllActiveChildren();
  },
});
