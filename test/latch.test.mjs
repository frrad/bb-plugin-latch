import assert from "node:assert/strict";
import { test } from "node:test";
import { argon2d, argon2id } from "hash-wasm";
import * as kdbxweb from "kdbxweb";
import {
  decryptEnvelopeWithPrivateKey,
  deviceVerificationCode,
  encryptEnvelopeForDevice,
  generateDeviceKeyPair,
  signDeviceMac,
  unwrapPrivateKeyWithPrf,
  verifyDeviceMac,
  wrapPrivateKeyWithPrf,
} from "../crypto.ts";
import { scrubSecrets } from "../scrub.ts";

kdbxweb.CryptoEngine.setArgon2Impl(
  async (password, salt, memory, iterations, length, parallelism, type) => {
    const fn = type === 2 ? argon2id : argon2d;
    const out = await fn({
      password: new Uint8Array(password),
      salt: new Uint8Array(salt),
      parallelism,
      iterations,
      memorySize: memory,
      hashLength: length,
      outputType: "binary",
    });
    const copy = new Uint8Array(out.byteLength);
    copy.set(out);
    return copy.buffer;
  },
);

test("scrubSecrets redacts raw, URL-encoded, and base64-encoded passwords", () => {
  const secret = "p@ss/w0rd!#99";
  const b64 = Buffer.from(secret, "utf8").toString("base64");
  const urlEnc = encodeURIComponent(secret);
  const input = `raw=${secret} url=${urlEnc} b64=${b64} safe=hello`;
  const out = scrubSecrets(input, [secret]);
  assert.equal(out, "raw=[REDACTED] url=[REDACTED] b64=[REDACTED] safe=hello");
  assert.ok(!out.includes(secret));
  assert.ok(!out.includes(b64));
  assert.ok(!out.includes(urlEnc));
});

test("KDBX4 Argon2id create, save, reload, and entry read round-trip", async () => {
  const creds = new kdbxweb.Credentials(
    kdbxweb.ProtectedValue.fromString("master-test-pass"),
  );
  const db = kdbxweb.Kdbx.create(creds, "Test Vault");
  db.setKdf(kdbxweb.Consts.KdfId.Argon2id);
  const entry = db.createEntry(db.getDefaultGroup());
  entry.fields.set("Title", "GitHub");
  entry.fields.set("UserName", "alice");
  entry.fields.set("URL", "https://github.com");
  entry.fields.set("Password", kdbxweb.ProtectedValue.fromString("s3cr3t-gh"));

  const saved = await db.save();
  const reloaded = await kdbxweb.Kdbx.load(saved, creds);
  const loadedEntry = reloaded.getDefaultGroup().entries[0];
  assert.equal(loadedEntry.fields.get("Title"), "GitHub");
  assert.equal(loadedEntry.fields.get("UserName"), "alice");
  assert.equal(loadedEntry.fields.get("URL"), "https://github.com");
  assert.equal(loadedEntry.fields.get("Password").getText(), "s3cr3t-gh");
});

test("multi-device PRF key wrapping, HMAC trust, rogue key rejection, and 24h envelope expiry", async () => {
  const masterPassword = "correct-horse-battery-staple";
  const vaultRootUuid = "vault-root-uuid-123";
  const deviceId = "dev_android_1";

  // 1. Phone generates keypair and wraps private key with its hardware PRF output
  const { publicKeyJwk, privateKeyPkcs8 } = await generateDeviceKeyPair();
  const phonePrfOutput = crypto.getRandomValues(new Uint8Array(32)).buffer;
  const wrappedPriv = await wrapPrivateKeyWithPrf(privateKeyPkcs8, phonePrfOutput);

  const code = await deviceVerificationCode(deviceId, publicKeyJwk);
  assert.match(code, /^[0-9A-F]{4}-[0-9A-F]{4}$/);

  // 2. Laptop signs phone's public key with master-password HMAC
  const mac = await signDeviceMac(masterPassword, vaultRootUuid, deviceId, publicKeyJwk);
  assert.equal(
    await verifyDeviceMac(masterPassword, vaultRootUuid, { deviceId, publicKeyJwk, mac }),
    true,
  );

  // 3. Attacker swaps phone's public key on the server -> MAC MUST fail!
  const attackerPair = await generateDeviceKeyPair();
  assert.equal(
    await verifyDeviceMac(masterPassword, vaultRootUuid, {
      deviceId,
      publicKeyJwk: attackerPair.publicKeyJwk,
      mac,
    }),
    false,
  );
  // Attacker injects a rogue device with forged MAC -> MUST fail!
  assert.equal(
    await verifyDeviceMac(masterPassword, vaultRootUuid, {
      deviceId: "dev_attacker",
      publicKeyJwk: attackerPair.publicKeyJwk,
      mac: "ZmFrZV9tYWM",
    }),
    false,
  );
  // Wrong master password -> MUST fail!
  assert.equal(
    await verifyDeviceMac("wrong-password", vaultRootUuid, { deviceId, publicKeyJwk, mac }),
    false,
  );

  // 4. Laptop encrypts 24h envelope to verified phone public key; phone unwraps & decrypts
  const validEnvelope = await encryptEnvelopeForDevice(
    deviceId,
    publicKeyJwk,
    masterPassword,
    Date.now() + 60_000,
  );
  const unwrappedPriv = await unwrapPrivateKeyWithPrf(wrappedPriv, phonePrfOutput);
  const decrypted = await decryptEnvelopeWithPrivateKey(validEnvelope, unwrappedPriv);
  assert.equal(decrypted.masterPassword, masterPassword);

  // 5. Expired envelope MUST be rejected even if server didn't purge it
  const expiredEnvelope = await encryptEnvelopeForDevice(
    deviceId,
    publicKeyJwk,
    masterPassword,
    Date.now() - 1000,
  );
  await assert.rejects(
    () => decryptEnvelopeWithPrivateKey(expiredEnvelope, unwrappedPriv),
    /24h session expired/i,
  );
});
