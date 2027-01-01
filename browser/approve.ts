import { argon2d, argon2id } from "hash-wasm";
import * as kdbxweb from "kdbxweb";
import type {
  CreateConstraints,
  DeviceRecord,
  PendingRequest,
  SessionEnvelope,
} from "../contract.js";
import {
  MASTER_PASSWORD_TTL_MS,
  decryptEnvelopeWithPrivateKey,
  deviceVerificationCode,
  encryptEnvelopeForDevice,
  fromBase64Url,
  generateDeviceKeyPair,
  signDeviceMac,
  toBase64Url,
  unwrapPrivateKeyWithPrf,
  verifyDeviceMac,
  wrapPrivateKeyWithPrf,
} from "../crypto.js";
import {
  buildAndroidChromeIntentUrl,
  isAndroidNonChrome,
} from "../lib/android-intent.js";
import {
  MAX_TAG_COUNT,
  MAX_TAG_LENGTH,
  collectVault,
  normalizeTags,
  parseTagsInput,
  searchEntries,
  type VaultEntry,
} from "./vault.js";

const DEVICE_ID_STORAGE_KEY = "latch_device_id_v1";
const API_BASE = location.pathname.replace(/\/(approve|enroll)$/, "");

kdbxweb.CryptoEngine.setArgon2Impl(
  async (
    password,
    salt,
    memory,
    iterations,
    length,
    parallelism,
    type,
  ): Promise<ArrayBuffer> => {
    const fn = type === 2 ? argon2id : argon2d;
    const result = await fn({
      password: new Uint8Array(password),
      salt: new Uint8Array(salt),
      parallelism,
      iterations,
      memorySize: memory,
      hashLength: length,
      outputType: "binary",
    });
    const copy = new Uint8Array(result.byteLength);
    copy.set(result);
    return copy.buffer;
  },
);

interface RequestPayload {
  request: PendingRequest;
  suppliedPassword?: string | null;
  kdbxBase64: string;
  kdbxSha256: string;
  devices: DeviceRecord[];
  envelopes: SessionEnvelope[];
}

function fromBase64(b64: string): ArrayBuffer {
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  const chunks: string[] = [];
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + step)));
  }
  return btoa(chunks.join(""));
}

function getLocalDeviceId(): string | null {
  try {
    return localStorage.getItem(DEVICE_ID_STORAGE_KEY);
  } catch {
    return null;
  }
}

function setLocalDeviceId(id: string): void {
  localStorage.setItem(DEVICE_ID_STORAGE_KEY, id);
}

function hasWebAuthn(): boolean {
  return Boolean(window.isSecureContext && window.PublicKeyCredential);
}

function defaultDeviceLabel(): string {
  const ua = navigator.userAgent;
  const os = /Android/i.test(ua)
    ? "Android"
    : /iPhone|iPad/i.test(ua)
      ? "iOS"
      : /Macintosh|Mac OS/i.test(ua)
        ? "Mac"
        : /Linux/i.test(ua)
          ? "Linux"
          : "Device";
  const browser = /Edg\//i.test(ua)
    ? "Edge"
    : /Chrome\//i.test(ua)
      ? "Chrome"
      : /Firefox\//i.test(ua)
        ? "Firefox"
        : /Safari\//i.test(ua)
          ? "Safari"
          : "Browser";
  return `${os} ${browser}`;
}

async function postJson(path: string, body: unknown): Promise<Response> {
  return fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

// ── WebAuthn PRF helpers ───────────────────────────────────────────────

type PublicKeyCredentialWithCaps = typeof PublicKeyCredential & {
  getClientCapabilities?: () => Promise<Record<string, boolean>>;
};

class WebAuthnDiagnosticError extends Error {
  diagnostics: string;
  constructor(message: string, diagnostics: string) {
    super(message);
    this.name = "WebAuthnDiagnosticError";
    this.diagnostics = diagnostics;
  }
}

function sanitizeForDiagnostics(value: unknown): unknown {
  if (value instanceof ArrayBuffer) {
    return `<ArrayBuffer ${value.byteLength}B>`;
  }
  if (ArrayBuffer.isView(value)) {
    return `<${value.constructor.name} ${value.byteLength}B>`;
  }
  if (Array.isArray(value)) {
    return value.map(sanitizeForDiagnostics);
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = sanitizeForDiagnostics(v);
    }
    return out;
  }
  return value;
}

async function collectWebAuthnDiagnostics(context: {
  stage: "create" | "get";
  credential?: PublicKeyCredential | null;
  extensionResults?: unknown;
  error?: unknown;
}): Promise<string> {
  const pkc =
    typeof PublicKeyCredential !== "undefined"
      ? (PublicKeyCredential as PublicKeyCredentialWithCaps)
      : null;

  let platformAuthenticatorAvailable: boolean | string = "unavailable";
  if (
    pkc &&
    typeof pkc.isUserVerifyingPlatformAuthenticatorAvailable === "function"
  ) {
    try {
      platformAuthenticatorAvailable =
        await pkc.isUserVerifyingPlatformAuthenticatorAvailable();
    } catch (e) {
      platformAuthenticatorAvailable = `error: ${e instanceof Error ? e.message : String(e)}`;
    }
  }

  let clientCapabilities: Record<string, boolean> | string = "unsupported";
  if (pkc && typeof pkc.getClientCapabilities === "function") {
    try {
      clientCapabilities = await pkc.getClientCapabilities();
    } catch (e) {
      clientCapabilities = `error: ${e instanceof Error ? e.message : String(e)}`;
    }
  }

  const cred = context.credential;
  const response = cred?.response as
    | (AuthenticatorResponse & { getTransports?: () => string[] })
    | undefined;
  let transports: string[] | undefined;
  if (response && typeof response.getTransports === "function") {
    try {
      transports = response.getTransports();
    } catch {
      transports = undefined;
    }
  }

  const diag: Record<string, unknown> = {
    stage: context.stage,
    userAgent: navigator.userAgent,
    isSecureContext: window.isSecureContext,
    rpId: location.hostname,
    platformAuthenticatorAvailable,
    clientCapabilities,
  };

  if (cred) {
    diag.authenticatorAttachment = cred.authenticatorAttachment ?? null;
    if (transports) diag.transports = transports;
  }

  if (context.extensionResults !== undefined) {
    diag.clientExtensionResults = sanitizeForDiagnostics(
      context.extensionResults,
    );
  }

  if (context.error !== undefined) {
    diag.error =
      context.error instanceof Error
        ? { name: context.error.name, message: context.error.message }
        : String(context.error);
  }

  return JSON.stringify(diag, null, 2);
}

async function createPasskeyAndPrf(): Promise<{
  credentialId: string;
  prfSalt: Uint8Array<ArrayBuffer>;
  prfOutput: ArrayBuffer | null;
}> {
  const prfSalt = new Uint8Array(new ArrayBuffer(32));
  crypto.getRandomValues(prfSalt);

  const created = (await navigator.credentials.create({
    publicKey: {
      rp: { name: "Latch (BB)", id: location.hostname },
      user: {
        id: crypto.getRandomValues(new Uint8Array(16)),
        name: `latch-${Date.now()}`,
        displayName: `Latch (${defaultDeviceLabel()})`,
      },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
      extensions: {
        prf: { eval: { first: prfSalt } },
      } as AuthenticationExtensionsClientInputs,
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!created) throw new Error("Passkey registration cancelled.");
  const credentialId = toBase64Url(new Uint8Array(created.rawId));
  const ext = created.getClientExtensionResults() as {
    prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
  };
  if (ext?.prf?.results?.first) {
    return { credentialId, prfSalt, prfOutput: ext.prf.results.first };
  }
  if (ext?.prf?.enabled) {
    return { credentialId, prfSalt, prfOutput: null };
  }
  const diagnostics = await collectWebAuthnDiagnostics({
    stage: "create",
    credential: created,
    extensionResults: ext,
  });
  throw new WebAuthnDiagnosticError(
    "This browser/authenticator does not support the WebAuthn PRF extension.",
    diagnostics,
  );
}

async function evalPasskeyPrf(
  credentialId: string,
  prfSalt: Uint8Array<ArrayBuffer>,
): Promise<ArrayBuffer> {
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: location.hostname,
      allowCredentials: [{ type: "public-key", id: fromBase64Url(credentialId) }],
      userVerification: "required",
      extensions: {
        prf: { eval: { first: prfSalt } },
      } as AuthenticationExtensionsClientInputs,
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;
  if (!assertion) throw new Error("Biometric prompt cancelled.");
  const ext = assertion.getClientExtensionResults() as {
    prf?: { results?: { first?: ArrayBuffer } };
  };
  const prfFirst = ext?.prf?.results?.first;
  if (!prfFirst) {
    const diagnostics = await collectWebAuthnDiagnostics({
      stage: "get",
      credential: assertion,
      extensionResults: ext,
    });
    throw new WebAuthnDiagnosticError(
      "Authenticator did not return a PRF key.",
      diagnostics,
    );
  }
  return prfFirst;
}

async function unlockMasterPasswordWithDevice(
  device: DeviceRecord,
  envelope: SessionEnvelope,
): Promise<string> {
  if (envelope.expiresAt <= Date.now()) {
    throw new Error("24h session expired. Unlock once on your laptop to renew.");
  }
  const prfOutput = await evalPasskeyPrf(
    device.credentialId,
    fromBase64Url(device.prfSalt),
  );
  try {
    const privateKey = await unwrapPrivateKeyWithPrf(
      device.wrappedPrivateKey,
      prfOutput,
    );
    const { masterPassword } = await decryptEnvelopeWithPrivateKey(
      envelope,
      privateKey,
    );
    return masterPassword;
  } finally {
    new Uint8Array(prfOutput).fill(0);
  }
}

async function finishDeviceRegistration(params: {
  label: string;
  credentialId: string;
  prfSalt: Uint8Array<ArrayBuffer>;
  prfOutput: ArrayBuffer;
  masterPassword?: string;
  vaultRootUuid?: string;
}): Promise<{ device: DeviceRecord; code: string }> {
  const { publicKeyJwk, privateKeyPkcs8 } = await generateDeviceKeyPair();
  let wrappedPrivateKey: { iv: string; ciphertext: string };
  try {
    wrappedPrivateKey = await wrapPrivateKeyWithPrf(
      privateKeyPkcs8,
      params.prfOutput,
    );
  } finally {
    new Uint8Array(privateKeyPkcs8).fill(0);
    new Uint8Array(params.prfOutput).fill(0);
  }

  const regRes = await postJson("/devices/register", {
    label: params.label,
    credentialId: params.credentialId,
    prfSalt: toBase64Url(params.prfSalt),
    publicKeyJwk,
    wrappedPrivateKey,
  });
  if (!regRes.ok) throw new Error(await regRes.text());
  const { device } = (await regRes.json()) as { device: DeviceRecord };
  setLocalDeviceId(device.deviceId);

  if (params.masterPassword && params.vaultRootUuid) {
    const mac = await signDeviceMac(
      params.masterPassword,
      params.vaultRootUuid,
      device.deviceId,
      device.label,
      device.publicKeyJwk,
    );
    const envelope = await encryptEnvelopeForDevice(
      device.deviceId,
      device.publicKeyJwk,
      params.masterPassword,
      Date.now() + MASTER_PASSWORD_TTL_MS,
    );
    const trustRes = await postJson("/devices/trust", {
      deviceId: device.deviceId,
      mac,
      envelope,
    });
    if (!trustRes.ok) throw new Error(await trustRes.text());
    device.mac = mac;
  }

  const code = await deviceVerificationCode(
    device.deviceId,
    device.label,
    device.publicKeyJwk,
  );
  return { device, code };
}

// ── Password generation ────────────────────────────────────────────────

function randomInt(max: number): number {
  const limit = Math.floor(0x1_0000_0000 / max) * max;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

function generatePassword(c: CreateConstraints): string {
  const sets: string[] = [];
  if (c.lowercase) sets.push("abcdefghijklmnopqrstuvwxyz");
  if (c.uppercase) sets.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
  if (c.numbers) sets.push("0123456789");
  if (c.symbols) sets.push("!@#$%^&*()-_=+[]{};:,.?");
  if (sets.length === 0) {
    throw new Error("At least one character class must be enabled.");
  }

  const all = sets.join("");
  const chars: string[] = [];
  for (const set of sets) chars.push(set[randomInt(set.length)]);
  while (chars.length < c.length) chars.push(all[randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join("");
}

function formatRemaining(expiresAt: number): string {
  const ms = Math.max(0, expiresAt - Date.now());
  const hours = Math.floor(ms / 3_600_000);
  const mins = Math.floor((ms % 3_600_000) / 60_000);
  if (hours >= 1) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

// ── DOM helper ─────────────────────────────────────────────────────────

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string>,
  ...children: (Node | string | null | undefined)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
  }
  for (const child of children) {
    if (child == null) continue;
    node.append(
      typeof child === "string" ? document.createTextNode(child) : child,
    );
  }
  return node;
}

function createPasswordField(
  input: HTMLInputElement,
): HTMLElement {
  const eyeSvg =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/></svg>';
  const eyeOffSvg =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/></svg>';

  const toggleBtn = el("button", {
    class: "pw-toggle",
    type: "button",
    "aria-label": "Show password",
    "aria-pressed": "false",
    title: "Show password",
  });
  toggleBtn.innerHTML = eyeSvg;

  toggleBtn.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggleBtn.innerHTML = show ? eyeOffSvg : eyeSvg;
    const label = show ? "Hide password" : "Show password";
    toggleBtn.setAttribute("aria-label", label);
    toggleBtn.setAttribute("aria-pressed", String(show));
    toggleBtn.setAttribute("title", label);
  });

  return el("div", { class: "pw-wrap" }, input, toggleBtn);
}

function createDiagnosticsBox(diagnostics: string): HTMLElement {
  const copyBtn = el(
    "button",
    { class: "btn small-btn", type: "button" },
    "Copy diagnostics",
  );
  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(diagnostics);
      copyBtn.textContent = "Copied";
    } catch {
      copyBtn.textContent = "Copy failed";
    }
    setTimeout(() => {
      copyBtn.textContent = "Copy diagnostics";
    }, 1500);
  });

  return el(
    "details",
    { class: "diag-box", open: "" },
    el("summary", {}, "WebAuthn diagnostics"),
    el(
      "div",
      { class: "diag-body" },
      el("pre", { class: "diag-pre" }, diagnostics),
      el("div", { class: "row" }, copyBtn),
    ),
  );
}

function renderOpenInChromeBanner(): HTMLElement | null {
  if (!isAndroidNonChrome(navigator.userAgent)) return null;
  return el(
    "div",
    { class: "banner" },
    el(
      "span",
      { class: "muted small" },
      "Chrome is recommended on Android for fingerprint/PRF support.",
    ),
    el(
      "a",
      {
        class: "btn primary small-btn",
        href: buildAndroidChromeIntentUrl(location.href),
      },
      "Open in Chrome",
    ),
  );
}

// ── Dedicated /enroll page (for Android phone — zero master password) ──

async function renderEnrollPage(root: HTMLElement) {
  if (!hasWebAuthn()) {
    const diagnostics = await collectWebAuthnDiagnostics({
      stage: "create",
      error: new Error("WebAuthn unavailable"),
    });
    root.replaceChildren(
      el(
        "div",
        { class: "card" },
        el("h1", {}, "Enroll this device"),
        el("p", { class: "err" }, "WebAuthn requires HTTPS and a supported browser."),
        createDiagnosticsBox(diagnostics),
      ),
    );
    return;
  }

  const statusEl = el("p", { class: "err" });
  const diagSlot = el("div", { hidden: "" });
  const labelInput = el("input", {
    class: "input",
    value: defaultDeviceLabel(),
    placeholder: "Device name (e.g. Pixel Chrome)",
  });
  const enrollBtn = el(
    "button",
    { class: "btn primary big", type: "button" },
    "Enroll Fingerprint / Touch ID",
  );

  let pendingSecondTap: {
    credentialId: string;
    prfSalt: Uint8Array<ArrayBuffer>;
  } | null = null;

  enrollBtn.addEventListener("click", async () => {
    enrollBtn.disabled = true;
    statusEl.className = "muted";
    statusEl.textContent = "Waiting for biometric prompt…";
    diagSlot.replaceChildren();
    diagSlot.hidden = true;
    const stage: "create" | "get" = pendingSecondTap ? "get" : "create";
    try {
      const label = labelInput.value.trim() || defaultDeviceLabel();
      let credentialId: string;
      let prfSalt: Uint8Array<ArrayBuffer>;
      let prfOutput: ArrayBuffer;

      if (pendingSecondTap) {
        credentialId = pendingSecondTap.credentialId;
        prfSalt = pendingSecondTap.prfSalt;
        prfOutput = await evalPasskeyPrf(credentialId, prfSalt);
      } else {
        const res = await createPasskeyAndPrf();
        if (!res.prfOutput) {
          pendingSecondTap = {
            credentialId: res.credentialId,
            prfSalt: res.prfSalt,
          };
          enrollBtn.disabled = false;
          enrollBtn.textContent = "Tap once more to finish enrollment";
          statusEl.textContent =
            "Passkey created — tap your fingerprint once more to wrap the device key.";
          return;
        }
        credentialId = res.credentialId;
        prfSalt = res.prfSalt;
        prfOutput = res.prfOutput;
      }

      statusEl.textContent = "Generating device keypair & verification code…";
      const { code } = await finishDeviceRegistration({
        label,
        credentialId,
        prfSalt,
        prfOutput,
      });

      root.replaceChildren(
        el(
          "div",
          { class: "card" },
          el("h1", {}, "Device enrolled (pending trust)"),
          el(
            "p",
            { class: "muted" },
            "Next time you unlock Latch with your master password on your laptop, verify this code matches and click Trust:",
          ),
          el("div", { class: "code-box" }, code),
          el(
            "p",
            { class: "muted small" },
            "You will never need to type your KeePass master password on this device.",
          ),
        ),
      );
    } catch (err) {
      enrollBtn.disabled = false;
      statusEl.className = "err";
      statusEl.textContent = err instanceof Error ? err.message : String(err);
      const diagnostics =
        err instanceof WebAuthnDiagnosticError
          ? err.diagnostics
          : await collectWebAuthnDiagnostics({ stage, error: err });
      diagSlot.replaceChildren(createDiagnosticsBox(diagnostics));
      diagSlot.hidden = false;
    }
  });

  root.replaceChildren(
    el(
      "div",
      { class: "card" },
      el("h1", {}, "Enroll this device"),
      renderOpenInChromeBanner(),
      el(
        "p",
        { class: "muted small" },
        "Create a hardware-bound keypair locked to your fingerprint/Touch ID. Then approve its verification code from your laptop.",
      ),
      el("label", { class: "label" }, "Device label", labelInput),
      enrollBtn,
      statusEl,
      diagSlot,
    ),
  );
}

// ── Main approval page (/approve?id=...) ───────────────────────────────

async function main() {
  const root = document.getElementById("app")!;

  if (location.pathname.endsWith("/enroll")) {
    await renderEnrollPage(root);
    return;
  }

  const params = new URLSearchParams(location.search);
  const requestId = params.get("id");

  if (!requestId) {
    root.replaceChildren(
      el(
        "div",
        { class: "card" },
        el("h1", {}, "Latch"),
        el("p", { class: "muted" }, "Missing request id."),
        el("a", { class: "btn", href: `${API_BASE}/enroll` }, "Enroll this device"),
      ),
    );
    return;
  }

  let payload: RequestPayload;
  try {
    const res = await fetch(
      `${API_BASE}/request?id=${encodeURIComponent(requestId)}`,
    );
    if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
    payload = (await res.json()) as RequestPayload;
  } catch (err) {
    root.replaceChildren(
      el(
        "div",
        { class: "card" },
        el("h1", {}, "Latch"),
        el(
          "p",
          { class: "err" },
          err instanceof Error ? err.message : String(err),
        ),
      ),
    );
    return;
  }

  const kdbxBytes = fromBase64(payload.kdbxBase64);
  let db: kdbxweb.Kdbx | null = null;
  let unlockedPassword: string | null = null;
  let vaultRootUuid: string | null = null;
  let unlockedViaBiometric = false;
  let tamperedDevices: DeviceRecord[] = [];
  let renewedCount = 0;

  async function decryptVault(masterPassword: string): Promise<kdbxweb.Kdbx> {
    const credentials = new kdbxweb.Credentials(
      kdbxweb.ProtectedValue.fromString(masterPassword),
    );
    return kdbxweb.Kdbx.load(kdbxBytes.slice(0), credentials);
  }

  function requireVaultRootUuid(vault: kdbxweb.Kdbx): string {
    const id = vault.groups[0]?.uuid.id;
    if (!id) throw new Error("KeePass vault is missing a root group UUID.");
    return id;
  }

  /**
   * After unlocking with the master password (e.g. on laptop), verify every
   * trusted device's Argon2id-keyed HMAC and automatically refresh 24h
   * envelopes for all verified devices (Mac + Android).
   */
  async function verifyAndRenewDevices(
    masterPassword: string,
    rootUuid: string,
  ): Promise<void> {
    tamperedDevices = [];
    renewedCount = 0;
    const expiresAt = Date.now() + MASTER_PASSWORD_TTL_MS;
    const freshEnvelopes: SessionEnvelope[] = [];

    for (const dev of payload.devices) {
      if (dev.mac === null) continue;
      const valid = await verifyDeviceMac(masterPassword, rootUuid, dev);
      if (!valid) {
        tamperedDevices.push(dev);
        continue;
      }
      const env = await encryptEnvelopeForDevice(
        dev.deviceId,
        dev.publicKeyJwk,
        masterPassword,
        expiresAt,
      );
      freshEnvelopes.push(env);
    }

    if (freshEnvelopes.length > 0) {
      const res = await postJson("/envelopes", { envelopes: freshEnvelopes });
      if (res.ok) renewedCount = freshEnvelopes.length;
    }
  }

  async function handleDeny() {
    await postJson("/deny", { requestId });
    db = null;
    unlockedPassword = null;
    payload.suppliedPassword = null;
    renderDone("Denied", "The request was denied. You can close this tab.");
  }

  function renderDone(title: string, message: string) {
    root.replaceChildren(
      el(
        "div",
        { class: "card" },
        el("h1", {}, title),
        el("p", { class: "muted" }, message),
      ),
    );
  }

  function renderRequestHeader(): HTMLElement {
    const req = payload.request;
    const summary =
      req.kind === "read"
        ? `Search: "${req.query ?? ""}"`
        : `Create entry: "${req.createSpec?.title ?? ""}" (${req.createSpec?.username ?? ""})`;
    return el(
      "div",
      { class: "req-box" },
      el(
        "div",
        { class: "req-kind" },
        req.kind === "read" ? "CREDENTIAL REQUEST" : "CREATE CREDENTIAL",
      ),
      el("div", { class: "req-summary" }, summary),
      req.kind === "create" && req.createSpec?.hasSuppliedPassword
        ? el(
            "div",
            { class: "muted small" },
            "Agent supplied a password (review or regenerate after unlocking)",
          )
        : null,
      req.reason ? el("div", { class: "muted" }, `Reason: ${req.reason}`) : null,
    );
  }

  function renderUnlock(errorMsg?: string) {
    const localDeviceId = getLocalDeviceId();
    const myDevice = localDeviceId
      ? payload.devices.find((d) => d.deviceId === localDeviceId) ?? null
      : null;
    const myEnvelope = myDevice
      ? payload.envelopes.find(
          (e) => e.deviceId === myDevice.deviceId && e.expiresAt > Date.now(),
        ) ?? null
      : null;
    const canBiometric = Boolean(
      myDevice && myDevice.mac !== null && myEnvelope && hasWebAuthn(),
    );

    const statusEl = el("p", { class: "err" }, errorMsg ?? "");
    const card = el(
      "div",
      { class: "card" },
      el("h1", {}, "Latch"),
      renderRequestHeader(),
      !canBiometric ? renderOpenInChromeBanner() : null,
    );

    let triggerAutoBiometric: (() => void) | null = null;

    if (canBiometric && myDevice && myEnvelope) {
      const bioBtn = el(
        "button",
        { class: "btn primary big", type: "button" },
        `Unlock with Biometrics (${myDevice.label})`,
      );
      let bioInFlight = false;
      const runBiometricUnlock = async (auto: boolean) => {
        if (bioInFlight) return;
        bioInFlight = true;
        bioBtn.disabled = true;
        statusEl.className = "muted";
        statusEl.textContent = "Waiting for biometric prompt…";
        try {
          const pw = await unlockMasterPasswordWithDevice(myDevice, myEnvelope);
          statusEl.textContent = "Decrypting vault…";
          db = await decryptVault(pw);
          unlockedPassword = pw;
          vaultRootUuid = requireVaultRootUuid(db);
          unlockedViaBiometric = true;
          renderUnlocked();
        } catch (err) {
          bioInFlight = false;
          bioBtn.disabled = false;
          const errName =
            err && typeof err === "object" && "name" in err
              ? String((err as { name: unknown }).name)
              : "";
          if (
            auto &&
            (errName === "NotAllowedError" || errName === "AbortError")
          ) {
            statusEl.className = "muted";
            statusEl.textContent = "";
          } else {
            statusEl.className = "err";
            statusEl.textContent =
              err instanceof Error ? err.message : String(err);
          }
        }
      };

      bioBtn.addEventListener("click", () => {
        void runBiometricUnlock(false);
      });

      if (!errorMsg) {
        triggerAutoBiometric = () => {
          const start = () => {
            if (db) return;
            void runBiometricUnlock(true);
          };
          if (document.visibilityState === "visible") {
            start();
          } else {
            const onVis = () => {
              if (document.visibilityState === "visible") {
                document.removeEventListener("visibilitychange", onVis);
                start();
              }
            };
            document.addEventListener("visibilitychange", onVis);
          }
        };
      }

      card.append(
        bioBtn,
        el(
          "div",
          { class: "muted small" },
          `24h session expires in ${formatRemaining(myEnvelope.expiresAt)}`,
        ),
        el("hr"),
      );
    } else if (myDevice && myDevice.mac === null) {
      const codeHolder = el(
        "p",
        { class: "muted small" },
        "Computing verification code…",
      );
      void deviceVerificationCode(
        myDevice.deviceId,
        myDevice.label,
        myDevice.publicKeyJwk,
      ).then((code) => {
        codeHolder.textContent = `This device (${myDevice.label}) is pending approval on your laptop. Code: ${code}`;
      });
      const refreshBtn = el(
        "button",
        { class: "btn small-btn", type: "button" },
        "Refresh",
      );
      refreshBtn.addEventListener("click", () => location.reload());
      card.append(el("div", { class: "banner" }, codeHolder, refreshBtn));
    } else if (myDevice && !myEnvelope) {
      const refreshBtn = el(
        "button",
        { class: "btn small-btn", type: "button" },
        "Refresh",
      );
      refreshBtn.addEventListener("click", () => location.reload());
      card.append(
        el(
          "div",
          { class: "banner" },
          el(
            "span",
            { class: "muted small" },
            `24h session expired for ${myDevice.label}. Unlock once on your laptop to renew.`,
          ),
          refreshBtn,
        ),
      );
    }

    const pwInput = el("input", {
      type: "password",
      placeholder: "KeePass master password",
      autocomplete: "current-password",
      class: "input",
    });
    const pwField = createPasswordField(pwInput);
    const unlockBtn = el(
      "button",
      {
        class: canBiometric ? "btn" : "btn primary big",
        type: "submit",
      },
      "Unlock with master password",
    );

    const form = el("form", { class: "stack" }, pwField, unlockBtn);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = pwInput.value;
      if (!pw) return;
      unlockBtn.disabled = true;
      statusEl.className = "muted";
      statusEl.textContent = "Decrypting vault…";
      try {
        db = await decryptVault(pw);
        unlockedPassword = pw;
        vaultRootUuid = requireVaultRootUuid(db);
        unlockedViaBiometric = false;
        await verifyAndRenewDevices(pw, vaultRootUuid);
        renderUnlocked();
      } catch (err) {
        unlockBtn.disabled = false;
        statusEl.className = "err";
        statusEl.textContent =
          err instanceof Error
            ? `Failed to decrypt: ${err.message}`
            : "Failed to decrypt vault.";
      }
    });

    const denyBtn = el(
      "button",
      { class: "btn danger", type: "button" },
      "Deny request",
    );
    denyBtn.addEventListener("click", () => void handleDeny());

    const enrollLink =
      !myDevice && hasWebAuthn()
        ? el(
            "a",
            { class: "btn link", href: `${API_BASE}/enroll` },
            "Enroll this device",
          )
        : el("span");

    card.append(
      form,
      statusEl,
      el("div", { class: "footer" }, enrollLink, denyBtn),
    );
    root.replaceChildren(card);
    if (triggerAutoBiometric) {
      triggerAutoBiometric();
    } else if (!canBiometric) {
      pwInput.focus();
    }
  }

  function renderDeviceBanners(): HTMLElement | null {
    // Device trust & enrollment require a fresh master-password unlock (never biometric)
    // so biometric unlocks cannot extend the 24h master-password TTL.
    if (unlockedViaBiometric) return null;

    const container = el("div", { class: "stack" });
    let hasContent = false;

    if (tamperedDevices.length > 0) {
      hasContent = true;
      const names = tamperedDevices.map((d) => d.label).join(", ");
      const warn = el(
        "div",
        { class: "warn-banner" },
        el(
          "div",
          {},
          `Security warning: refused to encrypt to ${tamperedDevices.length} device(s) with invalid MAC (${names}).`,
        ),
      );
      for (const bad of tamperedDevices) {
        const rmBtn = el(
          "button",
          { class: "btn danger small-btn", type: "button" },
          `Remove "${bad.label}"`,
        );
        rmBtn.addEventListener("click", async () => {
          rmBtn.disabled = true;
          const res = await postJson("/devices/delete", {
            deviceId: bad.deviceId,
          });
          if (!res.ok) {
            rmBtn.disabled = false;
            return;
          }
          payload.devices = payload.devices.filter(
            (d) => d.deviceId !== bad.deviceId,
          );
          tamperedDevices = tamperedDevices.filter(
            (d) => d.deviceId !== bad.deviceId,
          );
          rmBtn.remove();
          if (tamperedDevices.length === 0) warn.remove();
        });
        warn.append(rmBtn);
      }
      container.append(warn);
    }

    if (renewedCount > 0) {
      hasContent = true;
      container.append(
        el(
          "div",
          { class: "ok small" },
          `Renewed 24h biometric unlock for ${renewedCount} trusted device(s).`,
        ),
      );
    }

    const pendingDevices = payload.devices.filter((d) => d.mac === null);
    if (pendingDevices.length > 0 && unlockedPassword && vaultRootUuid) {
      hasContent = true;
      for (const pending of pendingDevices) {
        const row = el("div", { class: "banner" });
        const info = el(
          "span",
          { class: "small" },
          `Pending device: ${pending.label} (computing code…)`,
        );
        void deviceVerificationCode(
          pending.deviceId,
          pending.label,
          pending.publicKeyJwk,
        ).then((code) => {
          info.textContent = `Pending device: ${pending.label} — Code: ${code}`;
        });
        const trustBtn = el(
          "button",
          { class: "btn primary small-btn", type: "button" },
          "Trust",
        );
        const rejectBtn = el(
          "button",
          { class: "btn danger small-btn", type: "button" },
          "Reject",
        );

        trustBtn.addEventListener("click", async () => {
          if (!unlockedPassword || !vaultRootUuid) return;
          trustBtn.disabled = true;
          rejectBtn.disabled = true;
          try {
            const mac = await signDeviceMac(
              unlockedPassword,
              vaultRootUuid,
              pending.deviceId,
              pending.label,
              pending.publicKeyJwk,
            );
            const envelope = await encryptEnvelopeForDevice(
              pending.deviceId,
              pending.publicKeyJwk,
              unlockedPassword,
              Date.now() + MASTER_PASSWORD_TTL_MS,
            );
            const res = await postJson("/devices/trust", {
              deviceId: pending.deviceId,
              mac,
              envelope,
            });
            if (!res.ok) throw new Error(await res.text());
            pending.mac = mac;
            row.replaceChildren(
              el(
                "span",
                { class: "ok small" },
                `Trusted "${pending.label}" for 24h.`,
              ),
            );
          } catch (err) {
            trustBtn.disabled = false;
            rejectBtn.disabled = false;
            info.textContent =
              err instanceof Error ? err.message : String(err);
            info.className = "err small";
          }
        });

        rejectBtn.addEventListener("click", async () => {
          rejectBtn.disabled = true;
          const res = await postJson("/devices/delete", {
            deviceId: pending.deviceId,
          });
          if (!res.ok) {
            rejectBtn.disabled = false;
            return;
          }
          payload.devices = payload.devices.filter(
            (d) => d.deviceId !== pending.deviceId,
          );
          row.remove();
        });

        row.append(info, el("div", { class: "row" }, trustBtn, rejectBtn));
        container.append(row);
      }
    }

    const localDeviceId = getLocalDeviceId();
    const currentEnrolled =
      localDeviceId !== null &&
      payload.devices.some((d) => d.deviceId === localDeviceId);
    if (
      !currentEnrolled &&
      hasWebAuthn() &&
      unlockedPassword &&
      vaultRootUuid
    ) {
      hasContent = true;
      const banner = el("div", { class: "banner" });
      const bannerDiagSlot = el("div", { style: "width: 100%", hidden: "" });
      const msg = el(
        "span",
        { class: "small" },
        "Enroll this browser for 24h Touch ID / biometric unlock.",
      );
      const btn = el(
        "button",
        { class: "btn small-btn", type: "button" },
        "Enable Biometrics (24h)",
      );
      let pendingSecondTap: {
        credentialId: string;
        prfSalt: Uint8Array<ArrayBuffer>;
      } | null = null;

      btn.addEventListener("click", async () => {
        if (!unlockedPassword || !vaultRootUuid) return;
        btn.disabled = true;
        bannerDiagSlot.replaceChildren();
        bannerDiagSlot.hidden = true;
        const stage: "create" | "get" = pendingSecondTap ? "get" : "create";
        try {
          let credentialId: string;
          let prfSalt: Uint8Array<ArrayBuffer>;
          let prfOutput: ArrayBuffer;
          if (pendingSecondTap) {
            credentialId = pendingSecondTap.credentialId;
            prfSalt = pendingSecondTap.prfSalt;
            prfOutput = await evalPasskeyPrf(credentialId, prfSalt);
          } else {
            const res = await createPasskeyAndPrf();
            if (!res.prfOutput) {
              pendingSecondTap = {
                credentialId: res.credentialId,
                prfSalt: res.prfSalt,
              };
              msg.textContent = "Passkey created — tap once more to finish.";
              btn.textContent = "Tap to finish";
              btn.disabled = false;
              return;
            }
            credentialId = res.credentialId;
            prfSalt = res.prfSalt;
            prfOutput = res.prfOutput;
          }
          const { device } = await finishDeviceRegistration({
            label: defaultDeviceLabel(),
            credentialId,
            prfSalt,
            prfOutput,
            masterPassword: unlockedPassword,
            vaultRootUuid,
          });
          payload.devices.push(device);
          banner.replaceChildren(
            el(
              "span",
              { class: "ok small" },
              `Enabled biometrics for ${device.label} (24h).`,
            ),
          );
        } catch (err) {
          btn.disabled = false;
          msg.textContent = err instanceof Error ? err.message : String(err);
          msg.className = "err small";
          const diagnostics =
            err instanceof WebAuthnDiagnosticError
              ? err.diagnostics
              : await collectWebAuthnDiagnostics({ stage, error: err });
          bannerDiagSlot.replaceChildren(createDiagnosticsBox(diagnostics));
          bannerDiagSlot.hidden = false;
        }
      });

      banner.append(msg, btn, bannerDiagSlot);
      container.append(banner);
    }

    return hasContent ? container : null;
  }

  function renderUnlocked() {
    if (!db) return;
    if (payload.request.kind === "read") {
      renderReadPicker(db);
    } else {
      renderCreateForm(db);
    }
  }

  function renderReadPicker(vault: kdbxweb.Kdbx) {
    const { entries } = collectVault(vault);
    const initialQuery = payload.request.query ?? "";
    const statusEl = el("p", { class: "err" });

    async function approveEntry(entry: VaultEntry, button: HTMLButtonElement) {
      button.disabled = true;
      statusEl.className = "muted";
      statusEl.textContent = "Sending credential…";
      try {
        const safeTags = entry.tags
          .slice(0, MAX_TAG_COUNT)
          .map((t) => t.slice(0, MAX_TAG_LENGTH));
        const res = await postJson("/approve", {
          requestId,
          title: entry.title,
          username: entry.username,
          url: entry.url,
          tags: safeTags,
          password: entry.getPassword(),
        });
        if (!res.ok) throw new Error(await res.text());
        db = null;
        unlockedPassword = null;
        renderDone(
          "Approved",
          `Granted "${entry.title}" to this thread. You can close this tab.`,
        );
        try {
          window.close();
        } catch {}
      } catch (err) {
        button.disabled = false;
        statusEl.className = "err";
        statusEl.textContent =
          err instanceof Error ? err.message : String(err);
      }
    }

    const searchInput = el("input", {
      type: "search",
      value: initialQuery,
      placeholder: "Filter entries…",
      class: "input",
    });
    const listBox = el("div", { class: "stack" });

    function renderTagPills(tags: string[]): HTMLElement | null {
      if (tags.length === 0) return null;
      return el(
        "div",
        { class: "tag-list" },
        ...tags.map((tag) => el("span", { class: "tag-pill" }, tag)),
      );
    }

    function updateList() {
      const matches = searchEntries(entries, searchInput.value);
      listBox.replaceChildren();
      if (matches.length === 0) {
        listBox.append(el("p", { class: "muted" }, "No matching entries."));
        return;
      }
      if (matches.length === 1) {
        const only = matches[0];
        const bigBtn = el(
          "button",
          { class: "btn primary big", type: "button" },
          `Approve & Send "${only.title || "(untitled)"}"`,
        );
        bigBtn.addEventListener("click", () => void approveEntry(only, bigBtn));
        listBox.append(
          el(
            "div",
            { class: "entry-card single" },
            el("div", { class: "entry-title" }, only.title || "(untitled)"),
            only.username
              ? el("div", { class: "muted small" }, `Username: ${only.username}`)
              : null,
            only.url
              ? el("div", { class: "muted small" }, `URL: ${only.url}`)
              : null,
            el("div", { class: "muted small" }, `Group: ${only.groupPath}`),
            renderTagPills(only.tags),
            bigBtn,
          ),
        );
        return;
      }
      for (const entry of matches.slice(0, 30)) {
        const btn = el(
          "button",
          { class: "btn primary small-btn", type: "button" },
          "Approve",
        );
        btn.addEventListener("click", () => void approveEntry(entry, btn));
        listBox.append(
          el(
            "div",
            { class: "entry-row" },
            el(
              "div",
              { class: "entry-info" },
              el("div", { class: "entry-title" }, entry.title || "(untitled)"),
              el(
                "div",
                { class: "muted small" },
                [entry.username, entry.url].filter(Boolean).join(" · ") ||
                  entry.groupPath,
              ),
              renderTagPills(entry.tags),
            ),
            btn,
          ),
        );
      }
    }

    searchInput.addEventListener("input", updateList);
    updateList();

    const denyBtn = el(
      "button",
      { class: "btn danger", type: "button" },
      "Deny",
    );
    denyBtn.addEventListener("click", () => void handleDeny());

    root.replaceChildren(
      el(
        "div",
        { class: "card" },
        el("h1", {}, "Select credential"),
        renderRequestHeader(),
        renderDeviceBanners(),
        searchInput,
        listBox,
        statusEl,
        el("div", { class: "footer" }, el("span"), denyBtn),
      ),
    );
  }

  function renderCreateForm(vault: kdbxweb.Kdbx) {
    const spec = payload.request.createSpec!;
    const { groups } = collectVault(vault);
    const statusEl = el("p", { class: "err" });

    const titleInput = el("input", {
      class: "input",
      value: spec.title,
      placeholder: "Title",
    });
    const userInput = el("input", {
      class: "input",
      value: spec.username,
      placeholder: "Username",
    });
    const urlInput = el("input", {
      class: "input",
      value: spec.url,
      placeholder: "URL",
    });
    const tagsInput = el("input", {
      class: "input",
      value: spec.tags.join(", "),
      placeholder: "Tags (comma-separated, optional)",
    });
    const hasSupplied =
      typeof payload.suppliedPassword === "string" &&
      payload.suppliedPassword.length > 0;
    const pwInput = el("input", {
      class: "input mono",
      type: "password",
      value: hasSupplied
        ? payload.suppliedPassword!
        : generatePassword(spec.constraints),
    });
    const pwField = createPasswordField(pwInput);
    const pwLabelText = el(
      "span",
      {},
      hasSupplied ? "Password (supplied by agent)" : "Generated password",
    );
    const suppliedWarn = hasSupplied
      ? el(
          "div",
          { class: "warn-banner" },
          "This password was supplied by the agent rather than generated in your browser. Review it or click Regenerate to replace it.",
        )
      : null;

    const regenBtn = el(
      "button",
      { class: "btn small-btn", type: "button" },
      "Regenerate",
    );
    regenBtn.addEventListener("click", () => {
      pwInput.value = generatePassword(spec.constraints);
      payload.suppliedPassword = null;
      pwLabelText.textContent = "Generated password";
      suppliedWarn?.remove();
    });

    const groupSelect = el("select", { class: "input" });
    for (const g of groups) {
      groupSelect.append(el("option", { value: g.uuid }, g.path));
    }

    const saveBtn = el(
      "button",
      { class: "btn primary big", type: "submit" },
      "Save to KeePass & Approve",
    );
    const form = el(
      "form",
      { class: "stack" },
      el("label", { class: "label" }, "Title", titleInput),
      el("label", { class: "label" }, "Username", userInput),
      el("label", { class: "label" }, "URL", urlInput),
      el("label", { class: "label" }, "Tags", tagsInput),
      el("label", { class: "label" }, "Group", groupSelect),
      suppliedWarn,
      el(
        "div",
        { class: "label" },
        pwLabelText,
        el("div", { class: "row" }, pwField, regenBtn),
      ),
      saveBtn,
    );

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const title = titleInput.value.trim();
      const username = userInput.value;
      const url = urlInput.value.trim();
      const tags = parseTagsInput(tagsInput.value);
      const password = pwInput.value;
      if (!title || !password) {
        statusEl.textContent = "Title and password are required.";
        return;
      }
      if (tags.length > MAX_TAG_COUNT) {
        statusEl.textContent = `Too many tags (maximum ${MAX_TAG_COUNT}).`;
        return;
      }
      if (tags.some((t) => t.length > MAX_TAG_LENGTH)) {
        statusEl.textContent = `Each tag must be at most ${MAX_TAG_LENGTH} characters.`;
        return;
      }
      saveBtn.disabled = true;
      statusEl.className = "muted";
      statusEl.textContent = "Encrypting and saving to KeePass…";
      const selectedGroup = groups.find((g) => g.uuid === groupSelect.value);
      const target = selectedGroup?.group ?? vault.getDefaultGroup();
      const effectiveTags = normalizeTags([
        ...(selectedGroup?.tags ?? []),
        ...tags,
      ])
        .slice(0, MAX_TAG_COUNT)
        .map((t) => t.slice(0, MAX_TAG_LENGTH));
      const entry = vault.createEntry(target);
      try {
        entry.fields.set("Title", title);
        entry.fields.set("UserName", username);
        entry.fields.set("URL", url);
        entry.tags = tags;
        entry.fields.set("Password", kdbxweb.ProtectedValue.fromString(password));
        const savedBuf = await vault.save();

        const res = await postJson("/approve", {
          requestId,
          title,
          username,
          url,
          tags: effectiveTags,
          password,
          updatedKdbxBase64: toBase64(savedBuf),
          expectedKdbxSha256: payload.kdbxSha256,
        });
        if (!res.ok) throw new Error(await res.text());
        db = null;
        unlockedPassword = null;
        payload.suppliedPassword = null;
        renderDone(
          "Saved & Approved",
          `Saved "${title}" to KeePass and granted to this thread. You can close this tab.`,
        );
        try {
          window.close();
        } catch {}
      } catch (err) {
        // Roll back the in-memory entry so retrying never appends duplicates.
        const idx = target.entries.indexOf(entry);
        if (idx !== -1) target.entries.splice(idx, 1);
        saveBtn.disabled = false;
        statusEl.className = "err";
        statusEl.textContent =
          err instanceof Error ? err.message : String(err);
      }
    });

    const denyBtn = el(
      "button",
      { class: "btn danger", type: "button" },
      "Deny",
    );
    denyBtn.addEventListener("click", () => void handleDeny());

    root.replaceChildren(
      el(
        "div",
        { class: "card" },
        el("h1", {}, "Create KeePass entry"),
        renderRequestHeader(),
        renderDeviceBanners(),
        form,
        statusEl,
        el("div", { class: "footer" }, el("span"), denyBtn),
      ),
    );
  }

  renderUnlock();
}

void main();
