/**
 * Shared WebCrypto + Argon2id helpers for multi-device Latch key wrapping and
 * master-password-authenticated device trust (HMAC-SHA256).
 *
 * Works identically in browsers (WebCrypto) and Node 22+ (globalThis.crypto.subtle).
 */
import { argon2id } from "hash-wasm";
import type { DeviceRecord, SessionEnvelope } from "./contract.js";

export const MASTER_PASSWORD_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(str: string): Uint8Array<ArrayBuffer> {
  const padded =
    str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Deterministic canonical string binding a device's server-assigned ID, label,
 * and RSA public key parameters.
 */
export function canonicalDevicePayload(
  deviceId: string,
  label: string,
  publicKeyJwk: Record<string, unknown>,
): string {
  return JSON.stringify({
    deviceId,
    label,
    kty: publicKeyJwk.kty,
    n: publicKeyJwk.n,
    e: publicKeyJwk.e,
    alg: publicKeyJwk.alg ?? "RSA-OAEP-256",
  });
}

/**
 * 64-bit visual verification code (e.g. "A7F2-9C1B-4E8D-03FA") derived via
 * Argon2id so offline second-preimage grinding is infeasible.
 */
export async function deviceVerificationCode(
  deviceId: string,
  label: string,
  publicKeyJwk: Record<string, unknown>,
): Promise<string> {
  const payload = canonicalDevicePayload(deviceId, label, publicKeyJwk);
  const digest = await argon2id({
    password: new TextEncoder().encode(payload),
    salt: new TextEncoder().encode("bb-plugin-latch-verify-v2"),
    parallelism: 1,
    iterations: 2,
    memorySize: 16_384, // 16 MiB
    hashLength: 8, // 64 bits
    outputType: "binary",
  });
  const hex = Array.from(digest)
    .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
    .join("");
  return `${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}`;
}

/**
 * Derives the HMAC-SHA256 device-trust key from masterPassword + vaultRootUuid
 * using Argon2id (never fast SHA-256, and never falls back to a public salt).
 */
async function deriveDeviceAuthKey(
  masterPassword: string,
  vaultRootUuid: string,
): Promise<CryptoKey> {
  if (!vaultRootUuid || vaultRootUuid.length < 8) {
    throw new Error("Missing KeePass vault root UUID.");
  }
  const rawKey = await argon2id({
    password: new TextEncoder().encode(masterPassword),
    salt: new TextEncoder().encode(`bb-plugin-latch-mac-v2:${vaultRootUuid}`),
    parallelism: 1,
    iterations: 2,
    memorySize: 16_384, // 16 MiB
    hashLength: 32,
    outputType: "binary",
  });
  const keyBytes = new Uint8Array(new ArrayBuffer(rawKey.byteLength));
  keyBytes.set(rawKey);
  try {
    return await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"],
    );
  } finally {
    keyBytes.fill(0);
    rawKey.fill(0);
  }
}

export async function signDeviceMac(
  masterPassword: string,
  vaultRootUuid: string,
  deviceId: string,
  label: string,
  publicKeyJwk: Record<string, unknown>,
): Promise<string> {
  const key = await deriveDeviceAuthKey(masterPassword, vaultRootUuid);
  const data = new TextEncoder().encode(
    canonicalDevicePayload(deviceId, label, publicKeyJwk),
  );
  const sig = await crypto.subtle.sign("HMAC", key, data);
  return toBase64Url(new Uint8Array(sig));
}

export async function verifyDeviceMac(
  masterPassword: string,
  vaultRootUuid: string,
  device: Pick<DeviceRecord, "deviceId" | "label" | "publicKeyJwk" | "mac">,
): Promise<boolean> {
  if (!device.mac) return false;
  try {
    const key = await deriveDeviceAuthKey(masterPassword, vaultRootUuid);
    const data = new TextEncoder().encode(
      canonicalDevicePayload(device.deviceId, device.label, device.publicKeyJwk),
    );
    return await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64Url(device.mac),
      data,
    );
  } catch {
    return false;
  }
}

export async function deriveAesKeyFromPrf(
  prfOutput: ArrayBuffer,
): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey(
    "raw",
    prfOutput,
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new TextEncoder().encode("bb-plugin-latch-device-key-wrap-v1"),
      info: new TextEncoder().encode("aes-256-gcm"),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function generateDeviceKeyPair(): Promise<{
  publicKeyJwk: Record<string, unknown>;
  privateKeyPkcs8: ArrayBuffer;
}> {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );
  const publicKeyJwk = (await crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  )) as Record<string, unknown>;
  const privateKeyPkcs8 = await crypto.subtle.exportKey(
    "pkcs8",
    pair.privateKey,
  );
  return { publicKeyJwk, privateKeyPkcs8 };
}

export async function wrapPrivateKeyWithPrf(
  privateKeyPkcs8: ArrayBuffer,
  prfOutput: ArrayBuffer,
): Promise<{ iv: string; ciphertext: string }> {
  const aesKey = await deriveAesKeyFromPrf(prfOutput);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    privateKeyPkcs8,
  );
  return {
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ct)),
  };
}

export async function unwrapPrivateKeyWithPrf(
  wrapped: { iv: string; ciphertext: string },
  prfOutput: ArrayBuffer,
): Promise<CryptoKey> {
  const aesKey = await deriveAesKeyFromPrf(prfOutput);
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64Url(wrapped.iv) },
    aesKey,
    fromBase64Url(wrapped.ciphertext),
  );
  try {
    return await crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"],
    );
  } finally {
    new Uint8Array(pkcs8).fill(0);
  }
}

/**
 * Encrypt { masterPassword, expiresAt } to a device's RSA-OAEP public key
 * using hybrid AES-256-GCM + RSA-OAEP-256.
 */
export async function encryptEnvelopeForDevice(
  deviceId: string,
  publicKeyJwk: Record<string, unknown>,
  masterPassword: string,
  expiresAt: number,
): Promise<SessionEnvelope> {
  if (
    publicKeyJwk.kty !== "RSA" ||
    typeof publicKeyJwk.n !== "string" ||
    publicKeyJwk.n.length < 342
  ) {
    throw new Error("Invalid RSA-2048+ public key.");
  }
  const pubKey = await crypto.subtle.importKey(
    "jwk",
    publicKeyJwk as JsonWebKey,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  const rawAes = crypto.getRandomValues(new Uint8Array(32));
  const plaintext = new TextEncoder().encode(
    JSON.stringify({ masterPassword, expiresAt }),
  );
  try {
    const aesKey = await crypto.subtle.importKey(
      "raw",
      rawAes,
      { name: "AES-GCM" },
      false,
      ["encrypt"],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      aesKey,
      plaintext,
    );
    const wrappedAesKey = await crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      pubKey,
      rawAes,
    );
    return {
      deviceId,
      wrappedAesKey: toBase64Url(new Uint8Array(wrappedAesKey)),
      iv: toBase64Url(iv),
      ciphertext: toBase64Url(new Uint8Array(ct)),
      expiresAt,
    };
  } finally {
    rawAes.fill(0);
    plaintext.fill(0);
  }
}

export async function decryptEnvelopeWithPrivateKey(
  envelope: SessionEnvelope,
  privateKey: CryptoKey,
): Promise<{ masterPassword: string; expiresAt: number }> {
  const rawAes = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    fromBase64Url(envelope.wrappedAesKey),
  );
  let ptBuf: ArrayBuffer | null = null;
  try {
    const aesKey = await crypto.subtle.importKey(
      "raw",
      rawAes,
      { name: "AES-GCM" },
      false,
      ["decrypt"],
    );
    ptBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64Url(envelope.iv) },
      aesKey,
      fromBase64Url(envelope.ciphertext),
    );
    const payload = JSON.parse(new TextDecoder().decode(ptBuf)) as {
      masterPassword: string;
      expiresAt: number;
    };
    if (
      typeof payload.masterPassword !== "string" ||
      typeof payload.expiresAt !== "number" ||
      payload.expiresAt <= Date.now()
    ) {
      throw new Error("24h session expired. Unlock once on your laptop to renew.");
    }
    return payload;
  } finally {
    new Uint8Array(rawAes).fill(0);
    if (ptBuf) new Uint8Array(ptBuf).fill(0);
  }
}
