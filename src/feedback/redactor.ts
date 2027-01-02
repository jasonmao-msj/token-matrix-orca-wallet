import os from "node:os";

// Unified recursive JSON + string redactor for local blackbox diagnostics.
// Ensures credentials, proxy passwords, user prompts, and local home/username paths
// are stripped BEFORE previewing or uploading (preview bytes === transmitted bytes).

export const DEFAULT_MAX_STRING_LENGTH = 4_096;
export const DEFAULT_MAX_DEPTH = 10;
export const DEFAULT_MAX_ARRAY_LENGTH = 200;
export const DEFAULT_MAX_PAYLOAD_BYTES = 200 * 1024; // Well below server's 256 KiB cap

const REDACTED = "[REDACTED]";
const REDACTED_KEY = "[REDACTED_KEY]";
const REDACTED_TOKEN = "[REDACTED_TOKEN]";
const REDACTED_JWT = "[REDACTED_JWT]";

export interface RedactorOptions {
  homedir?: string;
  username?: string;
  maxStringLength?: number;
  maxDepth?: number;
  maxArrayLength?: number;
}

export interface Redactor {
  redactString(input: string): string;
  redactValue<T>(value: T): T;
}

// Keys whose values must ALWAYS be scrubbed recursively regardless of value shape.
const SENSITIVE_KEY_EXACT = new Set([
  "apikey",
  "apitoken",
  "authtoken",
  "accesstoken",
  "refreshtoken",
  "token",
  "password",
  "passwd",
  "passphrase",
  "secret",
  "clientsecret",
  "privatekey",
  "signingkey",
  "bearertoken",
  "experimentalbearertoken",
  "authorization",
  "cookie",
  "setcookie",
  "sessiontoken",
  "xapikey",
  "xgoogapikey",
  "anthropicauthtoken",
  "anthropicapikey",
  "openaiapikey",
  "geminiapikey",
  "xaiapikey",
  "grokapikey",
  "keyfingerprint",
  "prompt",
  "negativeprompt",
  "systemprompt",
  "userprompt",
  "inputtext",
  "rawprompt",
  "messages",
]);

// Explicitly safe structural keys that should never be misclassified as raw secrets.
const SAFE_METADATA_KEYS = new Set([
  "haskey",
  "hasapikey",
  "keyprefix4",
  "hasproxymanaged",
  "hasstaleproxy15721",
  "hastmmediamcp",
  "mcptooltimeout",
  "tokenversion",
  "tokentype",
  "errortype",
]);

const GENERIC_USERNAMES = new Set([
  "root",
  "admin",
  "user",
  "users",
  "home",
  "orca",
  "node",
  "app",
  "bin",
  "tmp",
  "var",
  "lib",
  "log",
  "logs",
  "etc",
  "opt",
  "usr",
  "dev",
  "mac",
  "win",
  "data",
  "cache",
  "local",
  "share",
  "public",
  "default",
  "guest",
  "runner",
  "system",
]);

const URL_CREDENTIALS_RE = /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^:@/\s"'<>]+):([^@/\s"'<>]+)@/g;
const BEARER_RE = /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const SK_KEY_RE = /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{8,}\b/g;
const TMO_TOKEN_RE = /\btmo_[A-Za-z0-9_-]{8,}\b/g;
const TMOA_TOKEN_RE = /\btm_oa_[A-Za-z0-9_-]{8,}\b/g;
const CAK_KEY_RE = /\bcak_[A-Za-z0-9_-]{8,}\b/g;
const GH_TOKEN_RE = /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{12,}\b/g;
const GOOGLE_KEY_RE = /\bAIza[0-9A-Za-z_-]{20,}\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;

// Key-value secret assignment inside log lines / TOML / JSON snippets.
const INLINE_KV_SECRET_RE =
  /((?:["']?(?:api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|experimental_bearer_token|password|passwd|secret|client[_-]?secret|x-api-key|x-goog-api-key|ANTHROPIC_AUTH_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|XAI_API_KEY|GROK_API_KEY)["']?\s*[:=]\s*))("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]]+)/gi;

// Generic OS home-path matchers (covers macOS / Linux / Windows forward, backslash & JSON-escaped).
const MAC_HOME_RE = /\/Users\/[^/\s"'`<>|]+/g;
const LINUX_HOME_RE = /\/home\/[^/\s"'`<>|]+/g;
const WIN_HOME_BS_RE = /[A-Za-z]:\\Users\\[^\\\s"'`<>|]+/gi;
const WIN_HOME_ESCAPED_RE = /[A-Za-z]:\\\\Users\\\\[^\\\s"'`<>|]+/gi;
const WIN_HOME_FS_RE = /[A-Za-z]:\/Users\/[^/\s"'`<>|]+/gi;

// Non-official email masking inside unstructured logs.
const EMAIL_RE = /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function isSensitiveKeyName(key: string): boolean {
  const norm = normalizeKey(key);
  if (!norm || SAFE_METADATA_KEYS.has(norm)) return false;
  if (SENSITIVE_KEY_EXACT.has(norm)) return true;
  if (
    norm.endsWith("apikey") ||
    norm.endsWith("authtoken") ||
    norm.endsWith("accesstoken") ||
    norm.endsWith("refreshtoken") ||
    norm.endsWith("bearertoken") ||
    norm.endsWith("password") ||
    norm.endsWith("passwd") ||
    norm.endsWith("clientsecret") ||
    norm.endsWith("privatekey")
  ) {
    return true;
  }
  return false;
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function safeDefaultHomedir(): string {
  try {
    return os.homedir() || "";
  } catch {
    return "";
  }
}

function safeDefaultUsername(): string {
  try {
    return os.userInfo().username || "";
  } catch {
    return "";
  }
}

function isSafePlaceholderValue(rawVal: string): boolean {
  const unquoted = rawVal.replace(/^["']|["']$/g, "").trim();
  return (
    unquoted === "" ||
    unquoted === "PROXY_MANAGED" ||
    unquoted === "[REDACTED]" ||
    unquoted === "[已隐藏]" ||
    unquoted === "null" ||
    unquoted === "true" ||
    unquoted === "false"
  );
}

export function byteLengthUtf8(input: string): number {
  return Buffer.byteLength(input, "utf8");
}

export function createRedactor(options: RedactorOptions = {}): Redactor {
  const homedirRaw = (options.homedir ?? safeDefaultHomedir()).trim().replace(/[\\/]+$/, "");
  const usernameRaw = (options.username ?? safeDefaultUsername()).trim();
  const maxStringLength = options.maxStringLength ?? DEFAULT_MAX_STRING_LENGTH;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxArrayLength = options.maxArrayLength ?? DEFAULT_MAX_ARRAY_LENGTH;

  // Build exact home-directory matchers for both slash styles and JSON-escaped backslashes.
  const homeMatchers: RegExp[] = [];
  if (homedirRaw.length >= 3) {
    const variants = new Set<string>([
      homedirRaw,
      homedirRaw.replace(/\\/g, "/"),
      homedirRaw.replace(/\//g, "\\"),
      homedirRaw.replace(/\//g, "\\").replace(/\\/g, "\\\\"),
    ]);
    for (const v of variants) {
      if (v.length >= 3) {
        homeMatchers.push(new RegExp(escapeRegExp(v), "gi"));
      }
    }
  }

  let usernameMatcher: RegExp | null = null;
  if (usernameRaw.length >= 3 && !GENERIC_USERNAMES.has(usernameRaw.toLowerCase())) {
    usernameMatcher = new RegExp(`(?<![A-Za-z0-9_-])${escapeRegExp(usernameRaw)}(?![A-Za-z0-9_-])`, "g");
  }

  const redactString = (input: string): string => {
    if (typeof input !== "string" || input.length === 0) return "";
    let out = input;

    // 1. Proxy / URL user:pass@ credentials
    out = out.replace(URL_CREDENTIALS_RE, `$1${REDACTED}@`);

    // 2. Bearer headers & known token/key prefixes
    out = out.replace(BEARER_RE, `$1 ${REDACTED}`);
    out = out.replace(SK_KEY_RE, REDACTED_KEY);
    out = out.replace(TMO_TOKEN_RE, REDACTED_TOKEN);
    out = out.replace(TMOA_TOKEN_RE, REDACTED_TOKEN);
    out = out.replace(CAK_KEY_RE, REDACTED_KEY);
    out = out.replace(GH_TOKEN_RE, REDACTED_TOKEN);
    out = out.replace(GOOGLE_KEY_RE, REDACTED_KEY);
    out = out.replace(JWT_RE, REDACTED_JWT);

    // 3. Inline key=value / key: value credential assignments
    out = out.replace(INLINE_KV_SECRET_RE, (full, prefix: string, rawVal: string) => {
      if (isSafePlaceholderValue(rawVal)) {
        return full;
      }
      const quote = rawVal.startsWith('"') ? '"' : rawVal.startsWith("'") ? "'" : "";
      return `${prefix}${quote}${REDACTED}${quote}`;
    });

    // 4. Local home directory & generic OS user home paths
    for (const re of homeMatchers) {
      out = out.replace(re, "~");
    }
    out = out.replace(MAC_HOME_RE, "~");
    out = out.replace(LINUX_HOME_RE, "~");
    out = out.replace(WIN_HOME_ESCAPED_RE, "~");
    out = out.replace(WIN_HOME_BS_RE, "~");
    out = out.replace(WIN_HOME_FS_RE, "~");

    // 5. Local username scrubbing
    if (usernameMatcher) {
      out = out.replace(usernameMatcher, "<user>");
    }

    // 6. Mask raw email addresses in log lines while preserving already-masked emails
    out = out.replace(EMAIL_RE, (match, local: string, domain: string) => {
      if (local.includes("*")) return match;
      const keep = local.slice(0, Math.min(2, local.length));
      return `${keep}***@${domain}`;
    });

    // 7. Hard length cap
    if (out.length > maxStringLength) {
      out = `${out.slice(0, Math.max(0, maxStringLength - 13))}…[truncated]`;
    }
    return out;
  };

  const redactInternal = (value: unknown, depth: number, seen: Set<unknown>): unknown => {
    if (value === null || value === undefined) return value;
    if (typeof value === "string") return redactString(value);
    if (typeof value === "number") return Number.isFinite(value) ? value : null;
    if (typeof value === "boolean") return value;
    if (depth >= maxDepth) return "[max_depth]";

    if (Array.isArray(value)) {
      if (seen.has(value)) return "[circular]";
      seen.add(value);
      const limit = Math.min(value.length, maxArrayLength);
      const arr: unknown[] = [];
      for (let i = 0; i < limit; i++) {
        arr.push(redactInternal(value[i], depth + 1, seen));
      }
      seen.delete(value);
      return arr;
    }

    if (typeof value === "object") {
      if (seen.has(value)) return "[circular]";
      seen.add(value);
      const src = value as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(src)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
        if (v === undefined) continue;
        if (isSensitiveKeyName(k)) {
          out[k] = REDACTED;
        } else {
          out[k] = redactInternal(v, depth + 1, seen);
        }
      }
      seen.delete(value);
      return out;
    }

    return String(value);
  };

  return {
    redactString,
    redactValue<T>(value: T): T {
      return redactInternal(value, 0, new Set()) as T;
    },
  };
}

export function redactString(input: string, options?: RedactorOptions): string {
  return createRedactor(options).redactString(input);
}

export function redactValue<T>(value: T, options?: RedactorOptions): T {
  return createRedactor(options).redactValue(value);
}

// Sanitizes a proxy URL string by stripping username/password while keeping protocol/host/port.
export function sanitizeProxyUrl(raw: string | undefined, redactor?: Redactor): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
      ? trimmed
      : `http://${trimmed}`;
    const parsed = new URL(candidate);
    const authMarker = parsed.username || parsed.password ? `${REDACTED}@` : "";
    const hostPart = parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
    const result = `${parsed.protocol}//${authMarker}${hostPart}`;
    return redactor ? redactor.redactString(result) : redactString(result);
  } catch {
    return redactor ? redactor.redactString(trimmed) : redactString(trimmed);
  }
}

// Enforces a hard UTF-8 byte budget on serialized feedback payloads by progressively
// trimming tail arrays before serialization so payloads never exceed server limits.
export function enforcePayloadByteBudget<T extends { localBlackbox?: Record<string, unknown> }>(
  payload: T,
  maxBytes = DEFAULT_MAX_PAYLOAD_BYTES,
): { payload: T; json: string; bytes: number } {
  const clone = JSON.parse(JSON.stringify(payload)) as T;
  let json = JSON.stringify(clone);
  let bytes = byteLengthUtf8(json);
  if (bytes <= maxBytes) {
    return { payload: clone, json, bytes };
  }

  const bb = clone.localBlackbox as Record<string, unknown> | undefined;
  if (bb) {
    const trimOrder: Array<[string, number]> = [
      ["setupLogTail", 40],
      ["orcaWalletLogsTail", 30],
      ["orcaDaemonErrorsTail", 20],
      ["tmMediaEvents", 12],
      ["setupLogTail", 10],
      ["orcaWalletLogsTail", 10],
      ["orcaDaemonErrorsTail", 8],
      ["setupLogTail", 0],
      ["orcaWalletLogsTail", 0],
      ["orcaDaemonErrorsTail", 0],
    ];
    for (const [field, keep] of trimOrder) {
      if (bytes <= maxBytes) break;
      const cur = bb[field];
      if (Array.isArray(cur) && cur.length > keep) {
        bb[field] = keep === 0 ? [] : cur.slice(-keep);
        json = JSON.stringify(clone);
        bytes = byteLengthUtf8(json);
      }
    }
  }

  return { payload: clone, json, bytes };
}
