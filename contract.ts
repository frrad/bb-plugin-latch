import { defineRpcContract } from "@get-bb/plugin-sdk";
import { z } from "zod";

export const createConstraintsSchema = z
  .object({
    length: z.number().int().min(8).max(128).default(24),
    uppercase: z.boolean().default(true),
    lowercase: z.boolean().default(true),
    numbers: z.boolean().default(true),
    symbols: z.boolean().default(true),
  })
  .refine(
    (c) => c.uppercase || c.lowercase || c.numbers || c.symbols,
    "At least one character class must be enabled",
  );
export type CreateConstraints = z.infer<typeof createConstraintsSchema>;

export const MAX_TAG_LENGTH = 128;
export const MAX_TAG_COUNT = 64;

export const tagsSchema = z
  .array(z.string().trim().min(1).max(MAX_TAG_LENGTH))
  .max(MAX_TAG_COUNT)
  .default([]);

export const createSpecSchema = z.object({
  title: z.string().min(1).max(200),
  username: z.string().max(300),
  url: z.string().max(2000).default(""),
  tags: tagsSchema,
  hasSuppliedPassword: z.boolean().default(false),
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

export const wrappedKeySchema = z.object({
  iv: z.string().min(1).max(64),
  ciphertext: z.string().min(1).max(16_384),
});

/** Validates an RSA-OAEP-256 public JWK with at least a 2048-bit modulus. */
export const rsaPublicKeyJwkSchema = z
  .object({
    kty: z.literal("RSA"),
    alg: z.literal("RSA-OAEP-256").optional(),
    n: z.string().min(342).max(2048), // >= 2048-bit RSA modulus in base64url
    e: z.string().min(2).max(32),
  })
  .passthrough();

export const deviceRecordSchema = z.object({
  deviceId: z.string().min(1).max(128),
  label: z.string().trim().min(1).max(120),
  credentialId: z.string().min(1).max(1024),
  prfSalt: z.string().min(1).max(256),
  publicKeyJwk: rsaPublicKeyJwkSchema,
  wrappedPrivateKey: wrappedKeySchema,
  mac: z.string().min(1).max(256).nullable(),
  createdAt: z.number(),
});
export type DeviceRecord = z.infer<typeof deviceRecordSchema>;

export const registerDeviceInputSchema = z.object({
  label: z.string().trim().min(1).max(120),
  credentialId: z.string().min(1).max(1024),
  prfSalt: z.string().min(1).max(256),
  publicKeyJwk: rsaPublicKeyJwkSchema,
  wrappedPrivateKey: wrappedKeySchema,
});

export const sessionEnvelopeSchema = z.object({
  deviceId: z.string().min(1).max(128),
  wrappedAesKey: z.string().min(1).max(2048),
  iv: z.string().min(1).max(64),
  ciphertext: z.string().min(1).max(8192),
  expiresAt: z.number(),
});
export type SessionEnvelope = z.infer<typeof sessionEnvelopeSchema>;

export const rpcContract = defineRpcContract({
  pending_list: {
    input: z.object({ threadId: z.string().min(1) }),
    output: z.object({
      requests: z.array(pendingRequestSchema),
    }),
  },
  pending_deny: {
    input: z.object({ requestId: z.string().min(1) }),
    output: z.object({ denied: z.boolean() }),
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
