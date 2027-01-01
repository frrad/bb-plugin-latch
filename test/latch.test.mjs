import assert from "node:assert/strict";
import { test } from "node:test";
import { argon2d, argon2id } from "hash-wasm";
import * as kdbxweb from "kdbxweb";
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
