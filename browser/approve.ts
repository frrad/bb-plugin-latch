import { argon2d, argon2id } from "hash-wasm";
import * as kdbxweb from "kdbxweb";
import type { CreateConstraints, PendingRequest } from "../contract.js";

const MASTER_PASSWORD_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const STORAGE_KEY = "latch_webauthn_v1";
const API_BASE = "/api/v1/plugins/latch/http";

// Wire KDBX4 Argon2d / Argon2id using hash-wasm (inlined WASM, no external files).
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

interface StoredWebAuthnState {
  credentialId: string; // base64url — kept across 24h expiry so we reuse the same passkey
  wrapped?: {
    prfSalt: string; // base64url
    iv: string; // base64url
    ciphertext: string; // base64url
    expiresAt: number;
  };
}

interface RequestPayload {
  request: PendingRequest;
  kdbxBase64: string;
  kdbxSha256: string;
}

interface VaultEntry {
  uuid: string;
  title: string;
  username: string;
  url: string;
  notes: string;
  groupPath: string;
  getPassword: () => string;
}

interface VaultGroup {
  uuid: string;
  path: string;
  group: kdbxweb.KdbxGroup;
}

// ── Base64 / Base64URL helpers ─────────────────────────────────────────

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str: string): Uint8Array<ArrayBuffer> {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") +
    "===".slice((str.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function fromBase64(b64: string): ArrayBuffer {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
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

// ── WebAuthn PRF + 24h wrapped master password ─────────────────────────

function loadStoredState(): StoredWebAuthnState | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredWebAuthnState;
    if (!parsed || typeof parsed.credentialId !== "string") return null;
    if (parsed.wrapped && parsed.wrapped.expiresAt <= Date.now()) {
      // Expired: purge wrapped ciphertext, keep credentialId so we reuse the passkey.
      const pruned: StoredWebAuthnState = { credentialId: parsed.credentialId };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(pruned));
      return pruned;
    }
    return parsed;
  } catch {
    return null;
  }
}

function saveStoredState(state: StoredWebAuthnState | null): void {
  if (state === null) {
    localStorage.removeItem(STORAGE_KEY);
  } else {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  }
}

async function deriveAesKeyFromPrf(prfOutput: ArrayBuffer): Promise<CryptoKey> {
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
      salt: new TextEncoder().encode("bb-plugin-latch-kdbx-wrap-v1"),
      info: new TextEncoder().encode("aes-256-gcm"),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapMasterPassword(
  credentialId: string,
  prfSalt: Uint8Array,
  prfOutput: ArrayBuffer,
  masterPassword: string,
): Promise<StoredWebAuthnState> {
  const key = await deriveAesKeyFromPrf(prfOutput);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const expiresAt = Date.now() + MASTER_PASSWORD_TTL_MS;
  const plaintext = new TextEncoder().encode(
    JSON.stringify({ masterPassword, expiresAt }),
  );
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  const state: StoredWebAuthnState = {
    credentialId,
    wrapped: {
      prfSalt: toBase64Url(prfSalt),
      iv: toBase64Url(iv),
      ciphertext: toBase64Url(new Uint8Array(ct)),
      expiresAt,
    },
  };
  saveStoredState(state);
  return state;
}

async function unwrapWithTouchId(state: StoredWebAuthnState): Promise<string> {
  if (!state.wrapped || state.wrapped.expiresAt <= Date.now()) {
    throw new Error("Touch ID unlock expired (24h). Please enter your master password.");
  }
  const prfSalt = fromBase64Url(state.wrapped.prfSalt);
  const credId = fromBase64Url(state.credentialId);
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: location.hostname,
      allowCredentials: [{ type: "public-key", id: credId }],
      userVerification: "required",
      extensions: {
        prf: { eval: { first: prfSalt } },
      } as AuthenticationExtensionsClientInputs,
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;
  if (!assertion) throw new Error("Touch ID cancelled.");
  const ext = assertion.getClientExtensionResults() as {
    prf?: { results?: { first?: ArrayBuffer } };
  };
  const prfFirst = ext?.prf?.results?.first;
  if (!prfFirst) {
    throw new Error("This authenticator did not return a PRF key. Enter master password.");
  }
  const key = await deriveAesKeyFromPrf(prfFirst);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64Url(state.wrapped.iv) },
    key,
    fromBase64Url(state.wrapped.ciphertext),
  );
  const payload = JSON.parse(new TextDecoder().decode(ptBuf)) as {
    masterPassword: string;
    expiresAt: number;
  };
  if (typeof payload.expiresAt !== "number" || payload.expiresAt <= Date.now()) {
    saveStoredState({ credentialId: state.credentialId });
    throw new Error("Touch ID unlock expired (24h). Please enter your master password.");
  }
  return payload.masterPassword;
}

async function enrollOrRenewTouchId(
  existingCredentialId: string | null,
  masterPassword: string,
): Promise<{ done: boolean; needsSecondTap?: { credentialId: string; prfSalt: Uint8Array } }> {
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));

  if (existingCredentialId) {
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId: location.hostname,
        allowCredentials: [
          { type: "public-key", id: fromBase64Url(existingCredentialId) },
        ],
        userVerification: "required",
        extensions: {
          prf: { eval: { first: prfSalt } },
        } as AuthenticationExtensionsClientInputs,
        timeout: 60_000,
      },
    })) as PublicKeyCredential | null;
    if (!assertion) throw new Error("Touch ID cancelled.");
    const ext = assertion.getClientExtensionResults() as {
      prf?: { results?: { first?: ArrayBuffer } };
    };
    const prfFirst = ext?.prf?.results?.first;
    if (!prfFirst) {
      throw new Error("Passkey does not support PRF on this device.");
    }
    await wrapMasterPassword(existingCredentialId, prfSalt, prfFirst, masterPassword);
    return { done: true };
  }

  const created = (await navigator.credentials.create({
    publicKey: {
      rp: { name: "Latch (BB)", id: location.hostname },
      user: {
        id: crypto.getRandomValues(new Uint8Array(16)),
        name: "latch-vault",
        displayName: "Latch KeePass Vault",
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
    await wrapMasterPassword(credentialId, prfSalt, ext.prf.results.first, masterPassword);
    return { done: true };
  }
  if (ext?.prf?.enabled) {
    saveStoredState({ credentialId });
    return { done: false, needsSecondTap: { credentialId, prfSalt } };
  }
  throw new Error(
    "This browser/authenticator does not support the WebAuthn PRF extension. Use master password instead.",
  );
}

// ── KeePass parsing, search, and password generation ───────────────────

function fieldText(val: kdbxweb.KdbxEntryField | undefined): string {
  if (val === undefined) return "";
  if (val instanceof kdbxweb.ProtectedValue) return val.getText();
  return String(val);
}

function collectVault(db: kdbxweb.Kdbx): {
  entries: VaultEntry[];
  groups: VaultGroup[];
} {
  const recycleBinUuid = db.meta.recycleBinUuid?.id ?? null;
  const entries: VaultEntry[] = [];
  const groups: VaultGroup[] = [];

  function walk(group: kdbxweb.KdbxGroup, prefix: string) {
    if (recycleBinUuid && group.uuid.id === recycleBinUuid) return;
    const name = group.name || "Root";
    const path = prefix ? `${prefix} / ${name}` : name;
    groups.push({ uuid: group.uuid.id, path, group });
    for (const entry of group.entries) {
      entries.push({
        uuid: entry.uuid.id,
        title: fieldText(entry.fields.get("Title")),
        username: fieldText(entry.fields.get("UserName")),
        url: fieldText(entry.fields.get("URL")),
        notes: fieldText(entry.fields.get("Notes")),
        groupPath: path,
        getPassword: () => fieldText(entry.fields.get("Password")),
      });
    }
    for (const child of group.groups) {
      walk(child, path);
    }
  }

  for (const root of db.groups) {
    walk(root, "");
  }
  return { entries, groups };
}

function searchEntries(entries: VaultEntry[], query: string): VaultEntry[] {
  const q = query.trim().toLowerCase();
  if (!q) return entries.slice(0, 50);
  const tokens = q.split(/\s+/).filter(Boolean);
  const scored: { entry: VaultEntry; score: number }[] = [];
  for (const entry of entries) {
    const title = entry.title.toLowerCase();
    const url = entry.url.toLowerCase();
    const user = entry.username.toLowerCase();
    const notes = entry.notes.toLowerCase();
    const haystack = `${title} ${url} ${user} ${notes} ${entry.groupPath.toLowerCase()}`;
    if (!tokens.every((t) => haystack.includes(t))) continue;
    let score = 0;
    if (title === q) score += 100;
    else if (title.includes(q)) score += 50;
    if (url.includes(q)) score += 40;
    if (user.includes(q)) score += 20;
    scored.push({ entry, score });
  }
  scored.sort((a, b) => b.score - a.score || a.entry.title.localeCompare(b.entry.title));
  return scored.map((s) => s.entry);
}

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
  if (sets.length === 0) sets.push("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");

  const all = sets.join("");
  const chars: string[] = [];
  for (const set of sets) {
    chars.push(set[randomInt(set.length)]);
  }
  while (chars.length < c.length) {
    chars.push(all[randomInt(all.length)]);
  }
  // Fisher-Yates shuffle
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

// ── DOM helpers & UI ───────────────────────────────────────────────────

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
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

async function postJson(path: string, body: unknown): Promise<Response> {
  return fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

async function main() {
  const root = document.getElementById("app")!;
  const params = new URLSearchParams(location.search);
  const requestId = params.get("id");

  if (!requestId) {
    root.replaceChildren(
      el("div", { class: "card" },
        el("h1", {}, "Latch"),
        el("p", { class: "muted" }, "Missing request id."),
      ),
    );
    return;
  }

  let payload: RequestPayload;
  try {
    const res = await fetch(`${API_BASE}/request?id=${encodeURIComponent(requestId)}`);
    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `HTTP ${res.status}`);
    }
    payload = (await res.json()) as RequestPayload;
  } catch (err) {
    root.replaceChildren(
      el("div", { class: "card" },
        el("h1", {}, "Latch"),
        el("p", { class: "err" }, err instanceof Error ? err.message : String(err)),
      ),
    );
    return;
  }

  const kdbxBytes = fromBase64(payload.kdbxBase64);
  let db: kdbxweb.Kdbx | null = null;
  let unlockedPassword: string | null = null;
  let unlockedViaTouchId = false;

  async function decryptVault(masterPassword: string): Promise<kdbxweb.Kdbx> {
    const credentials = new kdbxweb.Credentials(
      kdbxweb.ProtectedValue.fromString(masterPassword),
    );
    return kdbxweb.Kdbx.load(kdbxBytes.slice(0), credentials);
  }

  async function handleDeny() {
    await postJson("/deny", { requestId });
    db = null;
    unlockedPassword = null;
    renderDone("Denied", "The request was denied. You can close this tab.");
  }

  function renderDone(title: string, message: string) {
    root.replaceChildren(
      el("div", { class: "card" },
        el("h1", {}, title),
        el("p", { class: "muted" }, message),
      ),
    );
  }

  function renderRequestHeader(): HTMLElement {
    const req = payload.request;
    const summary = req.kind === "read"
      ? `Search: "${req.query ?? ""}"`
      : `Create entry: "${req.createSpec?.title ?? ""}" (${req.createSpec?.username ?? ""})`;
    return el("div", { class: "req-box" },
      el("div", { class: "req-kind" }, req.kind === "read" ? "CREDENTIAL REQUEST" : "CREATE CREDENTIAL"),
      el("div", { class: "req-summary" }, summary),
      req.reason ? el("div", { class: "muted" }, `Reason: ${req.reason}`) : null,
    );
  }

  function renderUnlock(errorMsg?: string) {
    const stored = loadStoredState();
    const canTouchId = Boolean(
      stored?.wrapped && stored.wrapped.expiresAt > Date.now() && window.PublicKeyCredential,
    );
    const expiredNote =
      stored && !stored.wrapped
        ? "Touch ID session expired (24h). Enter your master password to re-authenticate."
        : null;

    const statusEl = el("p", { class: "err" }, errorMsg ?? "");
    const card = el("div", { class: "card" },
      el("h1", {}, "Latch"),
      renderRequestHeader(),
    );

    if (canTouchId && stored?.wrapped) {
      const touchBtn = el("button", { class: "btn primary big", type: "button" }, "Unlock with Touch ID");
      touchBtn.addEventListener("click", async () => {
        touchBtn.disabled = true;
        statusEl.textContent = "Waiting for Touch ID…";
        statusEl.className = "muted";
        try {
          const pw = await unwrapWithTouchId(stored);
          statusEl.textContent = "Decrypting vault…";
          db = await decryptVault(pw);
          unlockedPassword = pw;
          unlockedViaTouchId = true;
          renderUnlocked();
        } catch (err) {
          touchBtn.disabled = false;
          statusEl.className = "err";
          statusEl.textContent = err instanceof Error ? err.message : String(err);
        }
      });

      const resetBtn = el("button", { class: "btn link", type: "button" }, "Forget Touch ID");
      resetBtn.addEventListener("click", () => {
        saveStoredState(null);
        renderUnlock();
      });

      card.append(
        touchBtn,
        el("div", { class: "row-between muted small" },
          el("span", {}, `Touch ID expires in ${formatRemaining(stored.wrapped.expiresAt)}`),
          resetBtn,
        ),
        el("hr"),
      );
    } else if (expiredNote) {
      card.append(el("p", { class: "muted small" }, expiredNote));
    }

    const pwInput = el("input", {
      type: "password",
      placeholder: "KeePass master password",
      autocomplete: "current-password",
      class: "input",
    });
    const unlockBtn = el("button", {
      class: canTouchId ? "btn" : "btn primary big",
      type: "submit",
    }, "Unlock with master password");

    const form = el("form", { class: "stack" }, pwInput, unlockBtn);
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
        unlockedViaTouchId = false;
        renderUnlocked();
      } catch (err) {
        unlockBtn.disabled = false;
        statusEl.className = "err";
        statusEl.textContent =
          err instanceof Error ? `Failed to decrypt: ${err.message}` : "Failed to decrypt vault.";
      }
    });

    const denyBtn = el("button", { class: "btn danger", type: "button" }, "Deny request");
    denyBtn.addEventListener("click", () => void handleDeny());

    card.append(form, statusEl, el("div", { class: "footer" }, denyBtn));
    root.replaceChildren(card);
    if (!canTouchId) pwInput.focus();
  }

  function renderTouchIdBanner(): HTMLElement | null {
    if (!window.PublicKeyCredential || !unlockedPassword || unlockedViaTouchId) return null;
    const stored = loadStoredState();
    const label = stored?.credentialId
      ? "Renew Touch ID for 24h"
      : "Enable Touch ID for 24h";
    const banner = el("div", { class: "banner" });
    const msg = el("span", { class: "small" }, "Skip typing your master password for the next 24h.");
    const btn = el("button", { class: "btn small-btn", type: "button" }, label);
    let pendingSecondTap: { credentialId: string; prfSalt: Uint8Array } | null = null;

    btn.addEventListener("click", async () => {
      if (!unlockedPassword) return;
      btn.disabled = true;
      try {
        if (pendingSecondTap) {
          await enrollOrRenewTouchId(pendingSecondTap.credentialId, unlockedPassword);
          banner.replaceChildren(el("span", { class: "ok small" }, "Touch ID enabled for 24h."));
          return;
        }
        const res = await enrollOrRenewTouchId(stored?.credentialId ?? null, unlockedPassword);
        if (res.done) {
          banner.replaceChildren(el("span", { class: "ok small" }, "Touch ID enabled for 24h."));
        } else if (res.needsSecondTap) {
          pendingSecondTap = res.needsSecondTap;
          msg.textContent = "Passkey created — tap once more to finish 24h setup.";
          btn.textContent = "Tap Touch ID to finish";
          btn.disabled = false;
        }
      } catch (err) {
        btn.disabled = false;
        msg.textContent = err instanceof Error ? err.message : String(err);
        msg.className = "err small";
      }
    });

    banner.append(msg, btn);
    return banner;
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
        const res = await postJson("/approve", {
          requestId,
          title: entry.title,
          username: entry.username,
          url: entry.url,
          password: entry.getPassword(),
        });
        if (!res.ok) throw new Error(await res.text());
        db = null;
        unlockedPassword = null;
        renderDone("Approved", `Granted "${entry.title}" to this thread. You can close this tab.`);
        try { window.close(); } catch {}
      } catch (err) {
        button.disabled = false;
        statusEl.className = "err";
        statusEl.textContent = err instanceof Error ? err.message : String(err);
      }
    }

    const searchInput = el("input", {
      type: "search",
      value: initialQuery,
      placeholder: "Filter entries…",
      class: "input",
    });
    const listBox = el("div", { class: "stack" });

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
          el("div", { class: "entry-card single" },
            el("div", { class: "entry-title" }, only.title || "(untitled)"),
            only.username ? el("div", { class: "muted small" }, `Username: ${only.username}`) : null,
            only.url ? el("div", { class: "muted small" }, `URL: ${only.url}`) : null,
            el("div", { class: "muted small" }, `Group: ${only.groupPath}`),
            bigBtn,
          ),
        );
        return;
      }
      for (const entry of matches.slice(0, 30)) {
        const btn = el("button", { class: "btn primary small-btn", type: "button" }, "Approve");
        btn.addEventListener("click", () => void approveEntry(entry, btn));
        listBox.append(
          el("div", { class: "entry-row" },
            el("div", { class: "entry-info" },
              el("div", { class: "entry-title" }, entry.title || "(untitled)"),
              el("div", { class: "muted small" }, [entry.username, entry.url].filter(Boolean).join(" · ") || entry.groupPath),
            ),
            btn,
          ),
        );
      }
    }

    searchInput.addEventListener("input", updateList);
    updateList();

    const denyBtn = el("button", { class: "btn danger", type: "button" }, "Deny");
    denyBtn.addEventListener("click", () => void handleDeny());

    root.replaceChildren(
      el("div", { class: "card" },
        el("h1", {}, "Select credential"),
        renderRequestHeader(),
        renderTouchIdBanner(),
        searchInput,
        listBox,
        statusEl,
        el("div", { class: "footer" }, denyBtn),
      ),
    );
  }

  function renderCreateForm(vault: kdbxweb.Kdbx) {
    const spec = payload.request.createSpec!;
    const { groups } = collectVault(vault);
    const statusEl = el("p", { class: "err" });

    const titleInput = el("input", { class: "input", value: spec.title, placeholder: "Title" });
    const userInput = el("input", { class: "input", value: spec.username, placeholder: "Username" });
    const urlInput = el("input", { class: "input", value: spec.url, placeholder: "URL" });
    const pwInput = el("input", {
      class: "input mono",
      type: "password",
      value: generatePassword(spec.constraints),
    });

    const toggleBtn = el("button", { class: "btn small-btn", type: "button" }, "Show");
    toggleBtn.addEventListener("click", () => {
      const show = pwInput.type === "password";
      pwInput.type = show ? "text" : "password";
      toggleBtn.textContent = show ? "Hide" : "Show";
    });

    const regenBtn = el("button", { class: "btn small-btn", type: "button" }, "Regenerate");
    regenBtn.addEventListener("click", () => {
      pwInput.value = generatePassword(spec.constraints);
    });

    const groupSelect = el("select", { class: "input" });
    for (const g of groups) {
      groupSelect.append(el("option", { value: g.uuid }, g.path));
    }

    const saveBtn = el("button", { class: "btn primary big", type: "submit" }, "Save to KeePass & Approve");
    const form = el("form", { class: "stack" },
      el("label", { class: "label" }, "Title", titleInput),
      el("label", { class: "label" }, "Username", userInput),
      el("label", { class: "label" }, "URL", urlInput),
      el("label", { class: "label" }, "Group", groupSelect),
      el("div", { class: "label" },
        el("span", {}, "Generated password"),
        el("div", { class: "row" }, pwInput, toggleBtn, regenBtn),
      ),
      saveBtn,
    );

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const title = titleInput.value.trim();
      const username = userInput.value;
      const url = urlInput.value.trim();
      const password = pwInput.value;
      if (!title || !password) {
        statusEl.textContent = "Title and password are required.";
        return;
      }
      saveBtn.disabled = true;
      statusEl.className = "muted";
      statusEl.textContent = "Encrypting and saving to KeePass…";
      try {
        const target = groups.find((g) => g.uuid === groupSelect.value)?.group ?? vault.getDefaultGroup();
        const entry = vault.createEntry(target);
        entry.fields.set("Title", title);
        entry.fields.set("UserName", username);
        entry.fields.set("URL", url);
        entry.fields.set("Password", kdbxweb.ProtectedValue.fromString(password));
        const savedBuf = await vault.save();

        const res = await postJson("/approve", {
          requestId,
          title,
          username,
          url,
          password,
          updatedKdbxBase64: toBase64(savedBuf),
          expectedKdbxSha256: payload.kdbxSha256,
        });
        if (!res.ok) throw new Error(await res.text());
        db = null;
        unlockedPassword = null;
        renderDone("Saved & Approved", `Saved "${title}" to KeePass and granted to this thread. You can close this tab.`);
        try { window.close(); } catch {}
      } catch (err) {
        saveBtn.disabled = false;
        statusEl.className = "err";
        statusEl.textContent = err instanceof Error ? err.message : String(err);
      }
    });

    const denyBtn = el("button", { class: "btn danger", type: "button" }, "Deny");
    denyBtn.addEventListener("click", () => void handleDeny());

    root.replaceChildren(
      el("div", { class: "card" },
        el("h1", {}, "Create KeePass entry"),
        renderRequestHeader(),
        renderTouchIdBanner(),
        form,
        statusEl,
        el("div", { class: "footer" }, denyBtn),
      ),
    );
  }

  renderUnlock();
}

void main();
