/**
 * Scrub secret values from command output before returning it to an agent.
 * Also scrubs URL-encoded and base64-encoded representations for non-trivial
 * secrets (e.g. HTTP Basic Auth headers or query parameters).
 */
export function scrubSecrets(text: string, secrets: readonly string[]): string {
  if (text.length === 0 || secrets.length === 0) return text;
  const variants = new Set<string>();
  for (const secret of secrets) {
    if (secret.length === 0) continue;
    variants.add(secret);
    if (secret.length >= 4) {
      const encoded = encodeURIComponent(secret);
      if (encoded !== secret) variants.add(encoded);
      const b64 = Buffer.from(secret, "utf8").toString("base64");
      if (b64.length >= 6) variants.add(b64);
    }
  }
  // Replace longest variants first so substrings don't break longer matches.
  const ordered = [...variants].sort((a, b) => b.length - a.length);
  let out = text;
  for (const needle of ordered) {
    if (out.includes(needle)) {
      out = out.split(needle).join("[REDACTED]");
    }
  }
  return out;
}
