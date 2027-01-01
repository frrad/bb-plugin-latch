import type * as kdbxweb from "kdbxweb";

// Keep in sync with tagsSchema in contract.ts (do not value-import contract.ts in browser bundle).
export const MAX_TAG_LENGTH = 128;
export const MAX_TAG_COUNT = 64;

export interface VaultEntry {
  uuid: string;
  title: string;
  username: string;
  url: string;
  notes: string;
  tags: string[];
  groupPath: string;
  getPassword: () => string;
}

export interface VaultGroup {
  uuid: string;
  path: string;
  tags: string[];
  group: kdbxweb.KdbxGroup;
}

function fieldText(val: kdbxweb.KdbxEntryField | null | undefined): string {
  if (val == null) return "";
  if (
    typeof val === "object" &&
    "getText" in val &&
    typeof val.getText === "function"
  ) {
    return val.getText();
  }
  return String(val);
}

/** Trim, drop empty values, and deduplicate tags case-insensitively while preserving order. */
export function normalizeTags(raw: Iterable<string>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

/** Parse a KeePass tag input string (comma, semicolon, or colon separated) into normalized tags. */
export function parseTagsInput(raw: string): string[] {
  return normalizeTags(raw.split(/[;,:]/));
}

export function collectVault(db: kdbxweb.Kdbx): {
  entries: VaultEntry[];
  groups: VaultGroup[];
} {
  const recycleBinUuid = db.meta.recycleBinUuid?.id ?? null;
  const entries: VaultEntry[] = [];
  const groups: VaultGroup[] = [];

  function walk(
    group: kdbxweb.KdbxGroup,
    prefix: string,
    inheritedTags: string[],
  ) {
    if (recycleBinUuid && group.uuid.id === recycleBinUuid) return;
    const name = group.name || "Root";
    const path = prefix ? `${prefix} / ${name}` : name;
    const groupTags = normalizeTags([
      ...inheritedTags,
      ...(group.tags ?? []),
    ]);
    groups.push({ uuid: group.uuid.id, path, tags: groupTags, group });
    for (const entry of group.entries) {
      entries.push({
        uuid: entry.uuid.id,
        title: fieldText(entry.fields.get("Title")),
        username: fieldText(entry.fields.get("UserName")),
        url: fieldText(entry.fields.get("URL")),
        notes: fieldText(entry.fields.get("Notes")),
        tags: normalizeTags([...groupTags, ...(entry.tags ?? [])]),
        groupPath: path,
        getPassword: () => fieldText(entry.fields.get("Password")),
      });
    }
    for (const child of group.groups) {
      walk(child, path, groupTags);
    }
  }

  for (const root of db.groups) {
    walk(root, "", []);
  }
  return { entries, groups };
}

export function searchEntries(
  entries: VaultEntry[],
  query: string,
): VaultEntry[] {
  const q = query.trim().toLowerCase();
  if (!q) return entries.slice(0, 50);
  const tokens = q.split(/\s+/).filter(Boolean);
  const scored: { entry: VaultEntry; score: number }[] = [];
  for (const entry of entries) {
    const title = entry.title.toLowerCase();
    const url = entry.url.toLowerCase();
    const user = entry.username.toLowerCase();
    const notes = entry.notes.toLowerCase();
    const tagsLower = entry.tags.map((t) => t.toLowerCase());
    const haystack = `${title} ${url} ${user} ${notes} ${tagsLower.join(" ")} ${entry.groupPath.toLowerCase()}`;
    if (!tokens.every((t) => haystack.includes(t))) continue;
    let score = 0;
    if (title === q) score += 100;
    else if (title.includes(q)) score += 50;
    if (tagsLower.some((t) => t === q)) score += 45;
    else if (tagsLower.some((t) => t.includes(q))) score += 30;
    if (url.includes(q)) score += 40;
    if (user.includes(q)) score += 20;
    scored.push({ entry, score });
  }
  scored.sort(
    (a, b) => b.score - a.score || a.entry.title.localeCompare(b.entry.title),
  );
  return scored.map((s) => s.entry);
}
