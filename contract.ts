import { defineRpcContract } from "@get-bb/plugin-sdk";
import { z } from "zod";

export const createConstraintsSchema = z.object({
  length: z.number().int().min(8).max(128).default(24),
  uppercase: z.boolean().default(true),
  lowercase: z.boolean().default(true),
  numbers: z.boolean().default(true),
  symbols: z.boolean().default(true),
});
export type CreateConstraints = z.infer<typeof createConstraintsSchema>;

export const createSpecSchema = z.object({
  title: z.string().min(1).max(200),
  username: z.string().max(300),
  url: z.string().max(2000).default(""),
  constraints: createConstraintsSchema,
});
export type CreateSpec = z.infer<typeof createSpecSchema>;

export const pendingRequestSchema = z.object({
  id: z.string(),
  kind: z.enum(["read", "create"]),
  threadId: z.string(),
  query: z.string().nullable(),
  reason: z.string().nullable(),
  createSpec: createSpecSchema.nullable(),
  createdAt: z.number(),
});
export type PendingRequest = z.infer<typeof pendingRequestSchema>;

export const rpcContract = defineRpcContract({
  pending_list: {
    input: z.object({ threadId: z.string().min(1) }),
    output: z.object({
      requests: z.array(pendingRequestSchema),
      kdbxConfigured: z.boolean(),
    }),
  },
  pending_deny: {
    input: z.object({ requestId: z.string().min(1) }),
    output: z.object({ denied: z.boolean() }),
  },
  status: {
    input: z.null(),
    output: z.object({
      kdbxPath: z.string(),
      kdbxExists: z.boolean(),
    }),
  },
});

export const hostContract = defineRpcContract({
  exec: {
    input: z
      .object({
        command: z.string().min(1),
        args: z.array(z.string()),
        cwd: z.string().optional(),
        env: z.record(z.string(), z.string()),
        secrets: z.array(z.string()),
        timeoutMs: z.number().int().min(1000).max(600_000).default(120_000),
      })
      .strict(),
    output: z
      .object({
        exitCode: z.number().int(),
        stdout: z.string(),
        stderr: z.string(),
        truncated: z.boolean(),
      })
      .strict(),
  },
});
