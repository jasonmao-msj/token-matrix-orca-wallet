// Declarative model-family registry with deterministic high-contrast fallback colors
// and label formatting for Token Matrix Orca Wallet Plugin.
//
// Adding a future platform (5th, 6th, ...) only requires appending one entry to
// MODEL_FAMILY_SPECS; unknown families automatically receive a stable, theme-safe
// color from FALLBACK_FAMILY_COLORS and a clean formatted label without throwing.

export interface ModelFamilySpec {
  /** Canonical lowercase family key (e.g. "claude", "gpt", "gemini", "grok"). */
  readonly key: string;
  /** Human-friendly display label. */
  readonly label: string;
  /** Cross-theme readable hex color (WCAG non-text contrast safe on dark & light themes). */
  readonly color: string;
  /** Optional CSS variable in src/panel.html for theme-adaptive contrast tuning. */
  readonly cssVar?: string;
  /** Exact lowercase aliases normalized to `key`. */
  readonly aliases?: readonly string[];
  /** Explicit token/prefix hints matched on word/separator boundaries. */
  readonly prefixes?: readonly string[];
}

export const MODEL_FAMILY_SPECS: readonly ModelFamilySpec[] = Object.freeze([
  Object.freeze({
    key: "claude",
    label: "Claude",
    color: "#10b981",
    cssVar: "--family-claude",
    aliases: Object.freeze(["anthropic"]),
    prefixes: Object.freeze(["claude", "anthropic"]),
  }),
  Object.freeze({
    key: "gpt",
    label: "GPT",
    color: "#3b82f6",
    cssVar: "--family-gpt",
    aliases: Object.freeze(["openai", "codex"]),
    prefixes: Object.freeze(["gpt", "openai", "codex", "chatgpt"]),
  }),
  Object.freeze({
    key: "gemini",
    label: "Gemini",
    color: "#f59e0b",
    cssVar: "--family-gemini",
    aliases: Object.freeze(["google", "google-gemini"]),
    prefixes: Object.freeze(["gemini"]),
  }),
  Object.freeze({
    key: "grok",
    label: "Grok",
    color: "#64748b",
    cssVar: "--family-grok",
    aliases: Object.freeze(["xai", "x-ai", "x.ai"]),
    prefixes: Object.freeze(["grok", "xai", "x-ai", "x.ai"]),
  }),
]);

// High-contrast jewel palette reserved exclusively for 5th/6th+ unknown future families.
// Disjoint from known family base colors; every swatch is >= 3.3:1 on both #111312 and #f7f8f8.
export const FALLBACK_FAMILY_COLORS: readonly string[] = Object.freeze([
  "#8b5cf6", // Violet 500
  "#0891b2", // Cyan 600
  "#ec4899", // Pink 500
  "#ea580c", // Orange 600
  "#0d9488", // Teal 600
  "#6366f1", // Indigo 500
  "#f43f5e", // Rose 500
  "#4d7c0f", // Lime 700
  "#a855f7", // Purple 500
  "#0284c7", // Sky 600
]);

const GENERIC_FAMILIES = new Set(["", "other", "unknown", "default", "misc"]);
const MODEL_FAMILY_SPEC_BY_KEY: Readonly<Record<string, ModelFamilySpec>> = Object.freeze(
  Object.fromEntries(MODEL_FAMILY_SPECS.map((spec) => [spec.key, spec])),
);
const MODEL_FAMILY_ALIAS_TO_KEY: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(
    MODEL_FAMILY_SPECS.flatMap((spec) => [
      [spec.key, spec.key],
      ...(spec.aliases ?? []).map((alias) => [alias.toLowerCase(), spec.key] as const),
    ]),
  ),
);

function matchesBoundaryPrefix(value: string, prefix: string): boolean {
  if (value === prefix) return true;
  if (!value.startsWith(prefix)) return false;
  const next = value.charAt(prefix.length);
  return next === "-" || next === "_" || next === "." || next === "/" || next === " " || (next >= "0" && next <= "9");
}

function matchKnownFamilyKey(rawLower: string): string | null {
  if (!rawLower) return null;
  if (Object.prototype.hasOwnProperty.call(MODEL_FAMILY_ALIAS_TO_KEY, rawLower)) {
    return MODEL_FAMILY_ALIAS_TO_KEY[rawLower]!;
  }
  for (const spec of MODEL_FAMILY_SPECS) {
    for (const prefix of spec.prefixes ?? [spec.key]) {
      if (matchesBoundaryPrefix(rawLower, prefix)) {
        return spec.key;
      }
    }
  }
  return null;
}

/** Deterministic 32-bit FNV-1a hash shared with src/panel.html. */
export function hashFamilyKey(key: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

/**
 * Normalizes a raw family key (and optional model ID hint) into a canonical lowercase key.
 * Known platforms & aliases map to their canonical key (e.g. "xai" / "grok-4.7" -> "grok");
 * unknown future platforms preserve their normalized lowercase identifier.
 */
export function normalizeModelFamily(family: string, modelId?: string): string {
  const rawFamily = typeof family === "string" ? family.trim().toLowerCase() : "";
  const knownFromFamily = matchKnownFamilyKey(rawFamily);
  if (knownFromFamily) {
    return knownFromFamily;
  }

  const rawModel = typeof modelId === "string" ? modelId.trim().toLowerCase() : "";
  if (GENERIC_FAMILIES.has(rawFamily)) {
    const knownFromModel = matchKnownFamilyKey(rawModel);
    if (knownFromModel) {
      return knownFromModel;
    }
  }

  return rawFamily;
}

export function getModelFamilySpec(family: string, modelId?: string): ModelFamilySpec | null {
  const canonical = normalizeModelFamily(family, modelId);
  if (!canonical) return null;
  return Object.prototype.hasOwnProperty.call(MODEL_FAMILY_SPEC_BY_KEY, canonical)
    ? MODEL_FAMILY_SPEC_BY_KEY[canonical]!
    : null;
}

function formatUnknownFamilySlug(raw: string): string {
  const trimmed = raw.trim().slice(0, 24);
  if (!trimmed) return "模型系列";
  // Preserve explicit mixed/upper casing provided by server/caller (e.g. "DeepSeek", "Qwen3").
  if (trimmed !== trimmed.toLowerCase()) {
    return trimmed;
  }
  const formatted = trimmed
    .split(/[-_\s/]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ")
    .slice(0, 24);
  return formatted || "模型系列";
}

export function defaultFamilyLabel(familyKey: string, modelId?: string): string {
  const spec = getModelFamilySpec(familyKey, modelId);
  if (spec) {
    return spec.label;
  }
  const trimmed = typeof familyKey === "string" ? familyKey.trim() : "";
  if (!trimmed) return "模型系列";
  if (GENERIC_FAMILIES.has(trimmed.toLowerCase())) {
    return "其他模型";
  }
  return formatUnknownFamilySlug(trimmed);
}

/**
 * Resolves a stable, high-contrast hex color for a model or family.
 * - Known families always return their declarative brand color regardless of list position.
 * - Unknown future families hash deterministically into FALLBACK_FAMILY_COLORS.
 * - Empty/generic families hash by modelId when present, or cycle safely by index.
 */
export function colorForModel(family: string, index = 0, modelId?: string): string {
  const spec = getModelFamilySpec(family, modelId);
  if (spec) {
    return spec.color;
  }

  const canonical = normalizeModelFamily(family, modelId);
  if (canonical && !GENERIC_FAMILIES.has(canonical)) {
    return FALLBACK_FAMILY_COLORS[hashFamilyKey(canonical) % FALLBACK_FAMILY_COLORS.length]!;
  }

  const normalizedModel = typeof modelId === "string" ? modelId.trim().toLowerCase() : "";
  if (normalizedModel) {
    return FALLBACK_FAMILY_COLORS[hashFamilyKey(normalizedModel) % FALLBACK_FAMILY_COLORS.length]!;
  }

  const safeIndex = Number.isFinite(index) ? Math.abs(Math.trunc(index)) : 0;
  return FALLBACK_FAMILY_COLORS[safeIndex % FALLBACK_FAMILY_COLORS.length]!;
}
