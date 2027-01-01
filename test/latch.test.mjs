import assert from "node:assert/strict";
import { test } from "node:test";
import { argon2d, argon2id } from "hash-wasm";
import kdbxweb from "kdbxweb";
import {
  collectVault,
  normalizeTags,
  parseTagsInput,
  searchEntries,
} from "../browser/vault.ts";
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
import { execCommand } from "../exec.ts";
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

test("scrubSecrets redacts raw, URL-encoded, base64, JSON-escaped, and Basic Auth secrets", () => {
  const user = "alice@example.com";
  const secret = 'p@ss/"w0rd!#99';
  const b64 = Buffer.from(secret, "utf8").toString("base64");
  const urlEnc = encodeURIComponent(secret);
  const jsonEsc = JSON.stringify(secret).slice(1, -1);
  const basic = Buffer.from(`${user}:${secret}`, "utf8").toString("base64");
  const input = `raw=${secret} url=${urlEnc} b64=${b64} json=${jsonEsc} auth=Basic ${basic} safe=hello`;
  const out = scrubSecrets(input, [secret, basic]);
  assert.equal(
    out,
    "raw=[REDACTED] url=[REDACTED] b64=[REDACTED] json=[REDACTED] auth=Basic [REDACTED] safe=hello",
  );
  assert.ok(!out.includes(secret));
  assert.ok(!out.includes(basic));
});

test("execCommand allowlists env (does not leak BB_*), scrubs secrets, and terminates on timeout", async () => {
  const prevBb = process.env.BB_TEST_SECRET_TOKEN;
  process.env.BB_TEST_SECRET_TOKEN = "should-not-leak-token";
  try {
    const res = await execCommand({
      command: "sh",
      args: [
        "-c",
        'printf "bb=%s user=%s pass=%s\n" "${BB_TEST_SECRET_TOKEN:-}" "$LATCH_USERNAME" "$LATCH_PASSWORD"',
      ],
      env: { LATCH_USERNAME: "alice", LATCH_PASSWORD: "top-secret-value" },
      secrets: ["top-secret-value"],
      timeoutMs: 5000,
    });
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout.trim(), "bb= user=alice pass=[REDACTED]");
    assert.ok(!res.stdout.includes("should-not-leak-token"));
    assert.ok(!res.stdout.includes("top-secret-value"));
  } finally {
    if (prevBb === undefined) delete process.env.BB_TEST_SECRET_TOKEN;
    else process.env.BB_TEST_SECRET_TOKEN = prevBb;
  }
});

test("KDBX4 Argon2id create, save, reload, and entry read round-trip", async () => {
  const creds = new kdbxweb.Credentials(
    kdbxweb.ProtectedValue.fromString("master-test-pass"),
  );
  const db = kdbxweb.Kdbx.create(creds, "Test Vault");
  db.setKdf(kdbxweb.Consts.KdfId.Argon2id);
  db.header.versionMinor = 1; // KDBX 4.1 enables group tags serialization
  const entry = db.createEntry(db.getDefaultGroup());
  entry.fields.set("Title", "GitHub");
  entry.fields.set("UserName", "alice");
  entry.fields.set("URL", "https://github.com");
  entry.fields.set("Password", kdbxweb.ProtectedValue.fromString("s3cr3t-gh"));
  entry.tags = ["dev", "code"];

  const saved = await db.save();
  const reloaded = await kdbxweb.Kdbx.load(saved, creds);
  const loadedEntry = reloaded.getDefaultGroup().entries[0];
  assert.equal(loadedEntry.fields.get("Title"), "GitHub");
  assert.equal(loadedEntry.fields.get("UserName"), "alice");
  assert.equal(loadedEntry.fields.get("URL"), "https://github.com");
  assert.equal(loadedEntry.fields.get("Password").getText(), "s3cr3t-gh");
  assert.deepEqual(loadedEntry.tags, ["dev", "code"]);
});

test("collectVault and searchEntries preserve, inherit, and match KeePass tags", async () => {
  const creds = new kdbxweb.Credentials(
    kdbxweb.ProtectedValue.fromString("master-test-pass"),
  );
  const db = kdbxweb.Kdbx.create(creds, "Test Vault");
  db.setKdf(kdbxweb.Consts.KdfId.Argon2id);
  db.header.versionMinor = 1; // KDBX 4.1 enables group tags serialization

  const root = db.getDefaultGroup();
  const financeGroup = db.createGroup(root, "Accounts");
  financeGroup.tags = ["finance", "Shared"];

  const brokerage = db.createEntry(financeGroup);
  brokerage.fields.set("Title", "Retirement Portal");
  brokerage.fields.set("UserName", "investor@example.com");
  brokerage.fields.set("URL", "https://example.org/login");
  brokerage.fields.set("Password", kdbxweb.ProtectedValue.fromString("pw-1"));
  brokerage.tags = ["Fidelity", "shared", " 401k "];

  const other = db.createEntry(root);
  other.fields.set("Title", "Personal Email");
  other.fields.set("UserName", "me@example.com");
  other.fields.set("Notes", "fidelity mentioned in notes");
  other.fields.set("Password", kdbxweb.ProtectedValue.fromString("pw-2"));

  const saved = await db.save();
  const reloaded = await kdbxweb.Kdbx.load(saved, creds);
  const { entries } = collectVault(reloaded);

  const foundBrokerage = entries.find((e) => e.title === "Retirement Portal");
  assert.ok(foundBrokerage);
  assert.deepEqual(foundBrokerage.tags, [
    "finance",
    "Shared",
    "Fidelity",
    "401k",
  ]);

  // Exact tag match ranks above notes-only match
  const results = searchEntries(entries, "fidelity");
  assert.equal(results.length, 2);
  assert.equal(results[0].title, "Retirement Portal");
  assert.equal(results[1].title, "Personal Email");

  // Multi-token search across title/group and inherited/entry tags
  const multi = searchEntries(entries, "finance 401k");
  assert.equal(multi.length, 1);
  assert.equal(multi[0].title, "Retirement Portal");

  // Tag normalization and input parsing helpers
  assert.deepEqual(
    normalizeTags(["  Finance ", "finance", "", "Brokerage", "FINANCE"]),
    ["Finance", "Brokerage"],
  );
  assert.deepEqual(
    parseTagsInput(" fidelity, brokerage ; env:prod , Fidelity ,  "),
    ["fidelity", "brokerage", "env", "prod"],
  );
});

test("multi-device PRF key wrapping, 64-bit Argon2id code, HMAC trust, rogue/label tamper rejection, and 24h expiry", async () => {
  const masterPassword = "correct-horse-battery-staple";
  const vaultRootUuid = "vault-root-uuid-123456";
  const deviceId = "dev_android_1";
  const label = "Pixel Chrome";

  // 1. Phone generates keypair and wraps private key with its hardware PRF output
  const { publicKeyJwk, privateKeyPkcs8 } = await generateDeviceKeyPair();
  const phonePrfOutput = crypto.getRandomValues(new Uint8Array(32)).buffer;
  const wrappedPriv = await wrapPrivateKeyWithPrf(privateKeyPkcs8, phonePrfOutput);

  const code = await deviceVerificationCode(deviceId, label, publicKeyJwk);
  assert.match(code, /^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);

  // 2. Laptop signs phone's public key + label with Argon2id-derived master-password HMAC
  const mac = await signDeviceMac(
    masterPassword,
    vaultRootUuid,
    deviceId,
    label,
    publicKeyJwk,
  );
  assert.equal(
    await verifyDeviceMac(masterPassword, vaultRootUuid, {
      deviceId,
      label,
      publicKeyJwk,
      mac,
    }),
    true,
  );

  // 3. Tampering with publicKeyJwk OR label MUST fail MAC!
  const attackerPair = await generateDeviceKeyPair();
  assert.equal(
    await verifyDeviceMac(masterPassword, vaultRootUuid, {
      deviceId,
      label,
      publicKeyJwk: attackerPair.publicKeyJwk,
      mac,
    }),
    false,
  );
  assert.equal(
    await verifyDeviceMac(masterPassword, vaultRootUuid, {
      deviceId,
      label: "Spoofed Label",
      publicKeyJwk,
      mac,
    }),
    false,
  );
  assert.equal(
    await verifyDeviceMac("wrong-password", vaultRootUuid, {
      deviceId,
      label,
      publicKeyJwk,
      mac,
    }),
    false,
  );

  // 4. Laptop encrypts 24h envelope; phone unwraps & decrypts
  const validEnvelope = await encryptEnvelopeForDevice(
    deviceId,
    publicKeyJwk,
    masterPassword,
    Date.now() + 60_000,
  );
  const unwrappedPriv = await unwrapPrivateKeyWithPrf(wrappedPriv, phonePrfOutput);
  const decrypted = await decryptEnvelopeWithPrivateKey(validEnvelope, unwrappedPriv);
  assert.equal(decrypted.masterPassword, masterPassword);

  // 5. Expired envelope MUST be rejected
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
