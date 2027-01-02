import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { WalletSummary } from "../types";
import {
  parseOrcaCliVersion,
  resolveLocalOrcaCli,
  runOrcaCliJson,
  satisfiesOrcaEngineRange,
} from "../updater";
import { runNetworkProbes, type ProbeDeps } from "./probe";
import {
  createRedactor,
  enforcePayloadByteBudget,
  type Redactor,
} from "./redactor";
import type {
  CcSwitchSettingsHealth,
  ConfigHealthSummary,
  FeedbackCategory,
  FeedbackClientMeta,
  FeedbackCollectResult,
  FeedbackIncludeOptions,
  FeedbackPayload,
  LiveClientConfigHealth,
  LocalBlackbox,
  NetworkProbeResult,
  OrcaSessionOption,
  ProxyEnvSummary,
  SelectedSessionSnapshot,
  SelfDiagnosisItem,
  TmMediaBlackboxEvent,
} from "./types";

export const COLLECT_TOTAL_TIMEOUT_MS = 3_500;
export const CLI_PROBE_TIMEOUT_MS = 2_500;
const SETUP_LOG_MAX_LINES = 120;
const SETUP_LOG_MAX_BYTES = 16 * 1024;
const TM_MEDIA_MAX_EVENTS = 25;
const WALLET_LOGS_MAX_LINES = 80;
const DAEMON_ERRORS_MAX_LINES = 40;
const DAEMON_ERRORS_WINDOW_MS = 10 * 60 * 1000;
const CLOCK_SKEW_WARN_MS = 5 * 60 * 1000;
const MIN_ORCA_VERSION = "1.4.300";

const SHORT_REF_RE = /^[A-Z0-9]{4,12}$/;
const ERROR_WARN_FATAL_RE = /\b(ERROR|WARN|WARNING|FATAL|ERR)\b/i;

export interface CollectorDeps {
  homedir?: string;
  username?: string;
  platform?: string;
  arch?: string;
  osRelease?: string;
  env?: Record<string, string | undefined>;
  now?: () => number;
  pluginVersion?: string;
  runOrcaCliJson?: (
    args: readonly string[],
    options?: { timeoutMs?: number },
  ) => Promise<{ ok: boolean; stdout: string }>;
  execBinary?: (
    command: string,
    args: readonly string[],
    timeoutMs: number,
  ) => Promise<{ ok: boolean; stdout: string; stderr?: string }>;
  hasOrcaCli?: () => boolean;
  detectInstaller?: () => boolean;
  probeNetwork?: (
    deps: ProbeDeps,
  ) => Promise<{ proxyEnv: ProxyEnvSummary; networkProbes: NetworkProbeResult[] }>;
}

const MACOS_INSTALLER_BUNDLE_ID = "com.tokenmatrix.setup";

export function detectLocalInstallerApp(params?: {
  homedir?: string;
  platform?: string;
  env?: Record<string, string | undefined>;
}): { installed: boolean; executablePath: string | null } {
  const homedir = params?.homedir ?? os.homedir();
  const platform = params?.platform ?? os.platform();
  const env = params?.env ?? process.env;

  if (platform === "darwin") {
    const candidates = [
      "/Applications/Token Matrix.app",
      path.join(homedir, "Applications", "Token Matrix.app"),
    ];
    for (const appDir of candidates) {
      try {
        if (fs.existsSync(appDir) && fs.statSync(appDir).isDirectory()) {
          return { installed: true, executablePath: appDir };
        }
      } catch {
        continue;
      }
    }
    return { installed: false, executablePath: null };
  }

  if (platform === "win32") {
    const localAppData = env.LOCALAPPDATA || path.join(homedir, "AppData", "Local");
    const progFiles = env.ProgramFiles || "C:\\Program Files";
    const progFilesX86 = env["ProgramFiles(x86)"] || "C:\\Program Files (x86)";
    const candidates = [
      path.join(localAppData, "Token Matrix", "Token Matrix.exe"),
      path.join(localAppData, "Programs", "Token Matrix", "Token Matrix.exe"),
      path.join(progFiles, "Token Matrix", "Token Matrix.exe"),
      path.join(progFilesX86, "Token Matrix", "Token Matrix.exe"),
    ];
    for (const exe of candidates) {
      try {
        if (fs.existsSync(exe) && fs.statSync(exe).isFile()) {
          return { installed: true, executablePath: exe };
        }
      } catch {
        continue;
      }
    }
    return { installed: false, executablePath: null };
  }

  return { installed: false, executablePath: null };
}

export async function launchLocalInstallerApp(params: {
  apiOrigin: string;
  homedir?: string;
  platform?: string;
  env?: Record<string, string | undefined>;
  execBinary?: (
    command: string,
    args: readonly string[],
    timeoutMs: number,
  ) => Promise<{ ok: boolean; stdout: string; stderr?: string }>;
  spawnDetached?: (command: string, args: readonly string[]) => boolean;
}): Promise<{ ok: boolean; method: "native" | "deeplink" | "none"; fallbackUrl: string }> {
  const fallbackUrl = `${params.apiOrigin.replace(/\/+$/, "")}/#download`;
  const homedir = params.homedir ?? os.homedir();
  const platform = params.platform ?? os.platform();
  const env = params.env ?? process.env;
  const execBin = params.execBinary ?? defaultExecBinary;
  const spawnDetached =
    params.spawnDetached ??
    ((command: string, args: readonly string[]) => {
      try {
        const child = spawn(command, args, {
          detached: true,
          stdio: "ignore",
          windowsHide: true,
        });
        child.unref();
        return true;
      } catch {
        return false;
      }
    });

  const detected = detectLocalInstallerApp({ homedir, platform, env });

  if (platform === "darwin") {
    // 1) LaunchServices bundle ID lookup works even if the user moved the .app outside /Applications.
    const byBundle = await execBin("open", ["-b", MACOS_INSTALLER_BUNDLE_ID], 3_000);
    if (byBundle.ok) {
      return { ok: true, method: "native", fallbackUrl };
    }
    // 2) Direct path fallback if bundle registry is cold.
    if (detected.executablePath) {
      const byPath = await execBin("open", ["-a", detected.executablePath], 3_000);
      if (byPath.ok) {
        return { ok: true, method: "native", fallbackUrl };
      }
    }
    return { ok: false, method: "none", fallbackUrl };
  }

  if (platform === "win32") {
    // 1) Direct native executable launch (no browser middleman or protocol prompt).
    if (detected.executablePath && spawnDetached(detected.executablePath, [])) {
      return { ok: true, method: "native", fallbackUrl };
    }
    // 2) Check HKCU deep-link registration before trying tokenmatrix://open so Windows never pops an error dialog.
    const regCheck = await execBin(
      "reg",
      ["query", "HKCU\\Software\\Classes\\tokenmatrix"],
      2_000,
    );
    if (regCheck.ok) {
      const launched = await execBin("cmd", ["/c", "start", "", "tokenmatrix://open"], 3_000);
      if (launched.ok) {
        return { ok: true, method: "deeplink", fallbackUrl };
      }
    }
    return { ok: false, method: "none", fallbackUrl };
  }

  return { ok: false, method: "none", fallbackUrl };
}

function defaultExecBinary(
  command: string,
  args: readonly string[],
  timeoutMs: number,
): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    try {
      execFile(
        command,
        args,
        { timeout: timeoutMs, windowsHide: true, maxBuffer: 512 * 1024 },
        (err, stdout, stderr) => {
          resolve({
            ok: !err,
            stdout: typeof stdout === "string" ? stdout : "",
            stderr: typeof stderr === "string" ? stderr : "",
          });
        },
      );
    } catch {
      resolve({ ok: false, stdout: "", stderr: "" });
    }
  });
}

// Reads only the trailing `maxBytes` of a file to prevent slow reads or OOM on huge logs.
function readFileTailUtf8(filePath: string, maxBytes: number): string | null {
  let fd: number | null = null;
  try {
    if (!fs.existsSync(filePath)) return null;
    const st = fs.statSync(filePath);
    if (!st.isFile()) return null;
    const readLen = Math.min(st.size, maxBytes);
    if (readLen <= 0) return "";
    const startPos = Math.max(0, st.size - readLen);
    fd = fs.openSync(filePath, "r");
    const buf = new Uint8Array(readLen);
    const actual = fs.readSync(fd, buf, 0, readLen, startPos);
    let text = new TextDecoder("utf-8", { fatal: false }).decode(buf.subarray(0, actual));
    // If we started mid-file, drop the partial first line so parsing stays clean.
    if (startPos > 0) {
      const firstNl = text.indexOf("\n");
      if (firstNl >= 0) {
        text = text.slice(firstNl + 1);
      }
    }
    return text;
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

function readSmallFileUtf8(filePath: string, maxBytes = 256 * 1024): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size > maxBytes) return null;
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function resolveSetupAppDataDirs(
  homedir: string,
  platform: string,
  env: Record<string, string | undefined>,
): string[] {
  if (platform === "darwin") {
    return [path.join(homedir, "Library", "Application Support", "com.tokenmatrix.setup")];
  }
  if (platform === "win32") {
    const dirs: string[] = [];
    const localAppData = env.LOCALAPPDATA || path.join(homedir, "AppData", "Local");
    const roamingAppData = env.APPDATA || path.join(homedir, "AppData", "Roaming");
    dirs.push(path.join(localAppData, "com.tokenmatrix.setup"));
    if (roamingAppData.toLowerCase() !== localAppData.toLowerCase()) {
      dirs.push(path.join(roamingAppData, "com.tokenmatrix.setup"));
    }
    return dirs;
  }
  const xdgData = env.XDG_DATA_HOME || path.join(homedir, ".local", "share");
  return [path.join(xdgData, "com.tokenmatrix.setup")];
}

function resolveOrcaAppDataDirs(
  homedir: string,
  platform: string,
  env: Record<string, string | undefined>,
): string[] {
  if (platform === "darwin") {
    return [path.join(homedir, "Library", "Application Support", "orca")];
  }
  if (platform === "win32") {
    const dirs: string[] = [];
    const roamingAppData = env.APPDATA || path.join(homedir, "AppData", "Roaming");
    const localAppData = env.LOCALAPPDATA || path.join(homedir, "AppData", "Local");
    dirs.push(path.join(roamingAppData, "orca"));
    if (localAppData.toLowerCase() !== roamingAppData.toLowerCase()) {
      dirs.push(path.join(localAppData, "orca"));
    }
    return dirs;
  }
  const xdgConfig = env.XDG_CONFIG_HOME || path.join(homedir, ".config");
  return [path.join(xdgConfig, "orca")];
}

function readTmMediaBlackbox(homedir: string, redactor: Redactor): TmMediaBlackboxEvent[] {
  const filePath = path.join(homedir, ".token-matrix", "blackbox", "tm-media.ndjson");
  const raw = readFileTailUtf8(filePath, 64 * 1024);
  if (!raw) return [];

  const events: TmMediaBlackboxEvent[] = [];
  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        events.push(redactor.redactValue(parsed as TmMediaBlackboxEvent));
      }
    } catch {
      // Skip partial/corrupted NDJSON lines silently.
    }
  }
  return events.slice(-TM_MEDIA_MAX_EVENTS);
}

function readSetupLogTail(
  homedir: string,
  platform: string,
  env: Record<string, string | undefined>,
  redactor: Redactor,
): { setupLogTail: string[]; setupState: Record<string, unknown> | null } {
  const dirs = resolveSetupAppDataDirs(homedir, platform, env);
  let setupLogTail: string[] = [];
  let setupState: Record<string, unknown> | null = null;

  for (const dir of dirs) {
    if (setupLogTail.length === 0) {
      const logRaw = readFileTailUtf8(path.join(dir, "logs", "setup.log"), 32 * 1024);
      if (logRaw) {
        const rawLines = logRaw
          .split(/\r?\n/)
          .map((l) => l.trimEnd())
          .filter((l) => l.length > 0)
          .slice(-SETUP_LOG_MAX_LINES);
        const kept: string[] = [];
        let bytes = 0;
        for (let i = rawLines.length - 1; i >= 0; i--) {
          const clean = redactor.redactString(rawLines[i]!).slice(0, 600);
          const lineBytes = Buffer.byteLength(clean, "utf8") + 1;
          if (bytes + lineBytes > SETUP_LOG_MAX_BYTES) break;
          kept.push(clean);
          bytes += lineBytes;
        }
        setupLogTail = kept.reverse();
      }
    }

    if (!setupState) {
      const stateRaw = readSmallFileUtf8(path.join(dir, "setup-state.json"), 64 * 1024);
      if (stateRaw) {
        try {
          const parsed = JSON.parse(stateRaw);
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            setupState = redactor.redactValue(parsed as Record<string, unknown>);
          }
        } catch {
          setupState = { parseOk: false };
        }
      }
    }
  }

  return { setupLogTail, setupState };
}

function safeHostFromUrl(raw: unknown): string | null {
  if (typeof raw !== "string" || !raw.trim()) return null;
  try {
    const parsed = new URL(raw.trim());
    return parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
  } catch {
    return null;
  }
}

function safeKeyMeta(rawKey: unknown): {
  hasKey: boolean;
  keyPrefix4: string | null;
  hasProxyManaged: boolean;
} {
  if (typeof rawKey !== "string") {
    return { hasKey: false, keyPrefix4: null, hasProxyManaged: false };
  }
  const trimmed = rawKey.trim();
  if (!trimmed) {
    return { hasKey: false, keyPrefix4: null, hasProxyManaged: false };
  }
  if (trimmed === "PROXY_MANAGED") {
    return { hasKey: false, keyPrefix4: null, hasProxyManaged: true };
  }
  // Only expose a 4-character prefix (never enough to reconstruct or leak a credential).
  const prefix4 = trimmed.length >= 8 ? trimmed.slice(0, 4) : null;
  return { hasKey: true, keyPrefix4: prefix4, hasProxyManaged: false };
}

function emptyLiveClientHealth(): LiveClientConfigHealth {
  return {
    exists: false,
    parseOk: false,
    baseUrlHost: null,
    hasKey: false,
    keyPrefix4: null,
    hasProxyManaged: false,
    hasStaleProxy15721: false,
    hasTmMediaMcp: false,
    mcpToolTimeout: null,
  };
}

function inspectClaudeConfig(
  claudeDir: string,
  homedir: string,
): LiveClientConfigHealth {
  const settingsPath = path.join(claudeDir, "settings.json");
  const raw = readSmallFileUtf8(settingsPath);
  if (raw === null) return emptyLiveClientHealth();

  const hasProxyManagedRaw = raw.includes("PROXY_MANAGED");
  const hasStaleProxy15721 = raw.includes("127.0.0.1:15721") || raw.includes("localhost:15721");

  let parsed: Record<string, unknown>;
  try {
    const obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      return {
        ...emptyLiveClientHealth(),
        exists: true,
        parseOk: false,
        hasProxyManaged: hasProxyManagedRaw,
        hasStaleProxy15721,
      };
    }
    parsed = obj as Record<string, unknown>;
  } catch {
    return {
      ...emptyLiveClientHealth(),
      exists: true,
      parseOk: false,
      hasProxyManaged: hasProxyManagedRaw,
      hasStaleProxy15721,
    };
  }

  const envObj =
    parsed.env && typeof parsed.env === "object" && !Array.isArray(parsed.env)
      ? (parsed.env as Record<string, unknown>)
      : {};
  const baseUrlRaw = envObj.ANTHROPIC_BASE_URL ?? parsed.baseUrl;
  const keyRaw = envObj.ANTHROPIC_AUTH_TOKEN ?? envObj.ANTHROPIC_API_KEY;
  const keyMeta = safeKeyMeta(keyRaw);
  const timeoutRaw = envObj.MCP_TOOL_TIMEOUT;
  const mcpToolTimeout =
    typeof timeoutRaw === "number" || typeof timeoutRaw === "string" ? timeoutRaw : null;

  // Check tm-media MCP registration in settings.json or ~/.claude.json without reading secrets.
  let hasTmMediaMcp = false;
  const checkMcpObj = (obj: unknown): boolean => {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
    const servers = (obj as Record<string, unknown>).mcpServers;
    if (servers && typeof servers === "object" && !Array.isArray(servers)) {
      return Object.prototype.hasOwnProperty.call(servers, "tm-media");
    }
    return false;
  };
  if (checkMcpObj(parsed)) {
    hasTmMediaMcp = true;
  } else {
    const claudeJson = readSmallFileUtf8(path.join(homedir, ".claude.json"), 512 * 1024);
    if (claudeJson) {
      try {
        hasTmMediaMcp = checkMcpObj(JSON.parse(claudeJson));
      } catch {
        // ignore parse errors in secondary ~/.claude.json
      }
    }
  }

  return {
    exists: true,
    parseOk: true,
    baseUrlHost: safeHostFromUrl(baseUrlRaw),
    hasKey: keyMeta.hasKey,
    keyPrefix4: keyMeta.keyPrefix4,
    hasProxyManaged: hasProxyManagedRaw || keyMeta.hasProxyManaged,
    hasStaleProxy15721,
    hasTmMediaMcp,
    mcpToolTimeout,
  };
}

function inspectTomlLikeConfig(
  tomlPath: string,
  authJsonPath?: string,
): LiveClientConfigHealth {
  const raw = readSmallFileUtf8(tomlPath);
  const authRaw = authJsonPath ? readSmallFileUtf8(authJsonPath) : null;
  if (raw === null && authRaw === null) return emptyLiveClientHealth();

  const combined = `${raw ?? ""}\n${authRaw ?? ""}`;
  const hasProxyManagedRaw = combined.includes("PROXY_MANAGED");
  const hasStaleProxy15721 =
    combined.includes("127.0.0.1:15721") || combined.includes("localhost:15721");

  let parseOk = true;
  let baseUrlHost: string | null = null;
  let keyMeta = { hasKey: false, keyPrefix4: null as string | null, hasProxyManaged: false };
  let hasTmMediaMcp = false;
  let mcpToolTimeout: string | number | null = null;

  if (raw !== null) {
    // Lightweight syntax sanity check: unbalanced quotes on non-comment lines or empty broken header.
    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (trimmed.startsWith("[") && !trimmed.endsWith("]")) {
        parseOk = false;
      }
    }
    const baseUrlMatch = /^\s*base_url\s*=\s*["']([^"'\r\n]+)["']/m.exec(raw);
    if (baseUrlMatch) {
      baseUrlHost = safeHostFromUrl(baseUrlMatch[1]);
    }
    const bearerMatch =
      /^\s*(?:experimental_bearer_token|api_key|openai_api_key|grok_api_key)\s*=\s*["']([^"'\r\n]+)["']/im.exec(
        raw,
      );
    if (bearerMatch) {
      keyMeta = safeKeyMeta(bearerMatch[1]);
    }
    hasTmMediaMcp = /\[mcp_servers\.["']?tm-media["']?\]/i.test(raw);
    const timeoutMatch = /^\s*tool_timeout_sec\s*=\s*(\d+)/m.exec(raw);
    if (timeoutMatch) {
      mcpToolTimeout = Number(timeoutMatch[1]);
    }
  }

  if (authRaw !== null) {
    try {
      const parsedAuth = JSON.parse(authRaw) as Record<string, unknown>;
      const authKey = parsedAuth.OPENAI_API_KEY ?? parsedAuth.api_key ?? parsedAuth.apiKey;
      const meta = safeKeyMeta(authKey);
      if (meta.hasKey || meta.hasProxyManaged) {
        keyMeta = meta;
      }
    } catch {
      parseOk = false;
    }
  }

  return {
    exists: true,
    parseOk,
    baseUrlHost,
    hasKey: keyMeta.hasKey,
    keyPrefix4: keyMeta.keyPrefix4,
    hasProxyManaged: hasProxyManagedRaw || keyMeta.hasProxyManaged,
    hasStaleProxy15721,
    hasTmMediaMcp,
    mcpToolTimeout,
  };
}

function inspectAgyConfig(agyDir: string): LiveClientConfigHealth {
  const candidates = [
    path.join(agyDir, "config", "config.json"),
    path.join(agyDir, "settings.json"),
  ];
  const envPath = path.join(agyDir, ".env");

  let raw: string | null = null;
  for (const cand of candidates) {
    raw = readSmallFileUtf8(cand);
    if (raw !== null) break;
  }
  const envRaw = readSmallFileUtf8(envPath);
  if (raw === null && envRaw === null) return emptyLiveClientHealth();

  const combined = `${raw ?? ""}\n${envRaw ?? ""}`;
  const hasProxyManagedRaw = combined.includes("PROXY_MANAGED");
  const hasStaleProxy15721 =
    combined.includes("127.0.0.1:15721") || combined.includes("localhost:15721");

  let parseOk = true;
  let baseUrlHost: string | null = null;
  let keyMeta = { hasKey: false, keyPrefix4: null as string | null, hasProxyManaged: false };
  let hasTmMediaMcp = false;

  if (raw !== null) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      const urlVal =
        parsed.baseUrl ??
        parsed.base_url ??
        parsed.GOOGLE_GEMINI_BASE_URL ??
        (parsed.env && typeof parsed.env === "object"
          ? (parsed.env as Record<string, unknown>).GOOGLE_GEMINI_BASE_URL
          : undefined);
      baseUrlHost = safeHostFromUrl(urlVal);
      const keyVal =
        parsed.apiKey ??
        parsed.api_key ??
        parsed.GEMINI_API_KEY ??
        (parsed.env && typeof parsed.env === "object"
          ? (parsed.env as Record<string, unknown>).GEMINI_API_KEY
          : undefined);
      keyMeta = safeKeyMeta(keyVal);
      const servers = parsed.mcpServers;
      if (servers && typeof servers === "object" && !Array.isArray(servers)) {
        hasTmMediaMcp = Object.prototype.hasOwnProperty.call(servers, "tm-media");
      }
    } catch {
      parseOk = false;
    }
  }

  if (envRaw !== null) {
    if (!baseUrlHost) {
      const urlMatch = /^\s*GOOGLE_GEMINI_BASE_URL\s*=\s*["']?([^"'\r\n]+)["']?/m.exec(envRaw);
      if (urlMatch) baseUrlHost = safeHostFromUrl(urlMatch[1]);
    }
    if (!keyMeta.hasKey && !keyMeta.hasProxyManaged) {
      const keyMatch = /^\s*GEMINI_API_KEY\s*=\s*["']?([^"'\r\n]+)["']?/m.exec(envRaw);
      if (keyMatch) keyMeta = safeKeyMeta(keyMatch[1]);
    }
  }

  return {
    exists: true,
    parseOk,
    baseUrlHost,
    hasKey: keyMeta.hasKey,
    keyPrefix4: keyMeta.keyPrefix4,
    hasProxyManaged: hasProxyManagedRaw || keyMeta.hasProxyManaged,
    hasStaleProxy15721,
    hasTmMediaMcp,
    mcpToolTimeout: null,
  };
}

function inspectGrokConfig(grokDir: string): LiveClientConfigHealth {
  const tomlPath = path.join(grokDir, "config.toml");
  if (fs.existsSync(tomlPath)) {
    return inspectTomlLikeConfig(tomlPath);
  }
  const jsonPath = path.join(grokDir, "user-settings.json");
  const raw = readSmallFileUtf8(jsonPath);
  if (raw === null) return emptyLiveClientHealth();

  const hasProxyManagedRaw = raw.includes("PROXY_MANAGED");
  const hasStaleProxy15721 = raw.includes("127.0.0.1:15721") || raw.includes("localhost:15721");
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const keyMeta = safeKeyMeta(parsed.apiKey ?? parsed.api_key ?? parsed.GROK_API_KEY);
    return {
      exists: true,
      parseOk: true,
      baseUrlHost: safeHostFromUrl(parsed.baseURL ?? parsed.baseUrl ?? parsed.base_url),
      hasKey: keyMeta.hasKey,
      keyPrefix4: keyMeta.keyPrefix4,
      hasProxyManaged: hasProxyManagedRaw || keyMeta.hasProxyManaged,
      hasStaleProxy15721,
      hasTmMediaMcp: Boolean(
        parsed.mcpServers &&
          typeof parsed.mcpServers === "object" &&
          Object.prototype.hasOwnProperty.call(parsed.mcpServers, "tm-media"),
      ),
      mcpToolTimeout: null,
    };
  } catch {
    return {
      ...emptyLiveClientHealth(),
      exists: true,
      parseOk: false,
      hasProxyManaged: hasProxyManagedRaw,
      hasStaleProxy15721,
    };
  }
}

function resolveTmMediaBinaryPath(
  homedir: string,
  platform: string,
  env: Record<string, string | undefined>,
): string | null {
  const binName = platform === "win32" ? "tm-media.exe" : "tm-media";
  const candidates: string[] = [
    path.join(homedir, ".token-matrix", "bin", binName),
    path.join(homedir, ".local", "bin", binName),
  ];
  const pathEnv = env.PATH || env.Path || "";
  if (pathEnv) {
    for (const dir of pathEnv.split(platform === "win32" ? ";" : ":")) {
      const trimmed = dir.trim();
      if (trimmed) candidates.push(path.join(trimmed, binName));
    }
  }
  for (const cand of candidates) {
    try {
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        return cand;
      }
    } catch {
      continue;
    }
  }
  return null;
}

// Performs strictly read-only structural health checks on CC Switch settings.json & 4 client live configs.
// NEVER opens or reads `~/.cc-switch/cc-switch.db`.
function inspectConfigHealth(
  homedir: string,
  platform: string,
  env: Record<string, string | undefined>,
  redactor: Redactor,
  orcaCliFound: boolean,
  installerDetected: boolean,
): { configHealth: ConfigHealthSummary; tmMediaRealPath: string | null } {
  const ccSettingsPath = path.join(homedir, ".cc-switch", "settings.json");
  const ccRaw = readSmallFileUtf8(ccSettingsPath);

  let ccSettings: CcSwitchSettingsHealth = {
    exists: false,
    parseOk: false,
    hasCustomClaudeDir: false,
    hasCustomCodexDir: false,
    hasCustomAgyDir: false,
    hasCustomGrokDir: false,
    currentProviderClaude: null,
    currentProviderCodex: null,
    currentProviderAgy: null,
    currentProviderGrok: null,
  };

  let claudeDir = path.join(homedir, ".claude");
  let codexDir = path.join(homedir, ".codex");
  let agyDir = path.join(homedir, ".gemini");
  let grokDir = path.join(homedir, ".grok");

  if (ccRaw !== null) {
    try {
      const parsed = JSON.parse(ccRaw) as Record<string, unknown>;
      const strOrNull = (v: unknown): string | null =>
        typeof v === "string" && v.trim() ? redactor.redactString(v.trim()).slice(0, 64) : null;

      if (typeof parsed.claudeConfigDir === "string" && parsed.claudeConfigDir.trim()) {
        claudeDir = parsed.claudeConfigDir.trim();
      }
      if (typeof parsed.codexConfigDir === "string" && parsed.codexConfigDir.trim()) {
        codexDir = parsed.codexConfigDir.trim();
      }
      if (typeof parsed.agyConfigDir === "string" && parsed.agyConfigDir.trim()) {
        agyDir = parsed.agyConfigDir.trim();
      }
      if (typeof parsed.grokConfigDir === "string" && parsed.grokConfigDir.trim()) {
        grokDir = parsed.grokConfigDir.trim();
      }

      ccSettings = {
        exists: true,
        parseOk: true,
        hasCustomClaudeDir: Boolean(
          typeof parsed.claudeConfigDir === "string" && parsed.claudeConfigDir.trim(),
        ),
        hasCustomCodexDir: Boolean(
          typeof parsed.codexConfigDir === "string" && parsed.codexConfigDir.trim(),
        ),
        hasCustomAgyDir: Boolean(
          typeof parsed.agyConfigDir === "string" && parsed.agyConfigDir.trim(),
        ),
        hasCustomGrokDir: Boolean(
          typeof parsed.grokConfigDir === "string" && parsed.grokConfigDir.trim(),
        ),
        currentProviderClaude: strOrNull(parsed.currentProviderClaude),
        currentProviderCodex: strOrNull(parsed.currentProviderCodex),
        currentProviderAgy: strOrNull(parsed.currentProviderAgy),
        currentProviderGrok: strOrNull(parsed.currentProviderGrok),
      };
    } catch {
      ccSettings = { ...ccSettings, exists: true, parseOk: false };
    }
  }

  const tmMediaRealPath = resolveTmMediaBinaryPath(homedir, platform, env);

  return {
    tmMediaRealPath,
    configHealth: {
      ccSwitchSettings: ccSettings,
      claude: inspectClaudeConfig(claudeDir, homedir),
      codex: inspectTomlLikeConfig(path.join(codexDir, "config.toml"), path.join(codexDir, "auth.json")),
      agy: inspectAgyConfig(agyDir),
      grok: inspectGrokConfig(grokDir),
      tmMediaPath: tmMediaRealPath ? redactor.redactString(tmMediaRealPath) : null,
      orcaCliFound,
      installerDetected,
    },
  };
}

function parseJsonSafe(raw: string): Record<string, unknown> | null {
  if (!raw || !raw.trim()) return null;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    if (Array.isArray(parsed)) {
      return { items: parsed };
    }
    return null;
  } catch {
    return null;
  }
}

function extractWalletLogLines(stdout: string, redactor: Redactor): string[] {
  if (!stdout || !stdout.trim()) return [];
  const parsed = parseJsonSafe(stdout);
  if (parsed) {
    const result = parsed.result as Record<string, unknown> | unknown[] | undefined;
    const rawLines = Array.isArray(result)
      ? result
      : result && typeof result === "object" && Array.isArray((result as Record<string, unknown>).lines)
        ? ((result as Record<string, unknown>).lines as unknown[])
        : Array.isArray(parsed.lines)
          ? (parsed.lines as unknown[])
          : Array.isArray(parsed.logs)
            ? (parsed.logs as unknown[])
            : null;
    if (rawLines) {
      return rawLines
        .slice(-WALLET_LOGS_MAX_LINES)
        .map((entry) => {
          if (typeof entry === "string") return redactor.redactString(entry).slice(0, 400);
          if (entry && typeof entry === "object") {
            return redactor.redactString(JSON.stringify(entry)).slice(0, 400);
          }
          return "";
        })
        .filter(Boolean);
    }
    if (parsed.ok === false && parsed.error) {
      return [redactor.redactString(JSON.stringify(parsed.error)).slice(0, 300)];
    }
  }
  return stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(-WALLET_LOGS_MAX_LINES)
    .map((l) => redactor.redactString(l).slice(0, 400));
}

// Extracts only numeric summary metrics from `orca diagnostics memory --json` (never command args).
function summarizeOrcaMemory(raw: Record<string, unknown> | null): Record<string, unknown> | null {
  if (!raw) return null;
  if (raw.ok === false) {
    const err = raw.error && typeof raw.error === "object" ? (raw.error as Record<string, unknown>) : null;
    return { ok: false, errorCode: typeof err?.code === "string" ? err.code : "unavailable" };
  }
  const root =
    raw.result && typeof raw.result === "object" && !Array.isArray(raw.result)
      ? (raw.result as Record<string, unknown>)
      : raw;
  const summary: Record<string, unknown> = { ok: true };
  const numericKeys = [
    "totalRssBytes",
    "rssBytes",
    "rssMb",
    "rss",
    "heapUsed",
    "heapTotal",
    "external",
    "processCount",
    "terminalCount",
    "rendererCount",
    "workerCount",
  ];
  const collectNumbers = (obj: Record<string, unknown>, prefix = "") => {
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === "number" && Number.isFinite(v)) {
        if (numericKeys.includes(k) || prefix === "totals" || prefix === "summary") {
          summary[prefix ? `${prefix}.${k}` : k] = v;
        }
      } else if (Array.isArray(v)) {
        summary[`${prefix ? `${prefix}.` : ""}${k}Count`] = v.length;
      } else if (v && typeof v === "object" && !prefix && (k === "totals" || k === "summary" || k === "memory")) {
        collectNumbers(v as Record<string, unknown>, k);
      }
    }
  };
  collectNumbers(root);
  return summary;
}

function summarizeOrcaPluginList(
  raw: Record<string, unknown> | null,
  redactor: Redactor,
): Record<string, unknown> | null {
  if (!raw) return null;
  if (raw.ok === false) {
    const err = raw.error && typeof raw.error === "object" ? (raw.error as Record<string, unknown>) : null;
    return { ok: false, errorCode: typeof err?.code === "string" ? err.code : "unavailable" };
  }
  const resObj = raw.result as Record<string, unknown> | unknown[] | undefined;
  const arr = Array.isArray(raw.plugins)
    ? raw.plugins
    : Array.isArray(resObj)
      ? resObj
      : resObj && typeof resObj === "object" && Array.isArray((resObj as Record<string, unknown>).plugins)
        ? ((resObj as Record<string, unknown>).plugins as unknown[])
        : [];
  const plugins = arr.slice(0, 30).map((item) => {
    const p = item && typeof item === "object" ? (item as Record<string, unknown>) : {};
    const src = p.source && typeof p.source === "object" ? (p.source as Record<string, unknown>) : null;
    return {
      pluginKey: typeof p.pluginKey === "string" ? p.pluginKey : null,
      id: typeof p.id === "string" ? p.id : null,
      version: typeof p.version === "string" ? p.version : null,
      status: typeof p.status === "string" ? p.status : null,
      isDev: Boolean(p.isDev),
      sourceKind: typeof src?.kind === "string" ? src.kind : null,
    };
  });
  return redactor.redactValue({ ok: true, count: plugins.length, plugins });
}

function summarizeOrcaMcpList(
  raw: Record<string, unknown> | null,
  redactor: Redactor,
): Record<string, unknown> | null {
  if (!raw) return null;
  if (raw.ok === false) {
    const err = raw.error && typeof raw.error === "object" ? (raw.error as Record<string, unknown>) : null;
    return { ok: false, errorCode: typeof err?.code === "string" ? err.code : "unavailable" };
  }
  const resObj = raw.result as Record<string, unknown> | unknown[] | undefined;
  const arr = Array.isArray(raw.servers)
    ? raw.servers
    : Array.isArray(resObj)
      ? resObj
      : resObj && typeof resObj === "object" && Array.isArray((resObj as Record<string, unknown>).servers)
        ? ((resObj as Record<string, unknown>).servers as unknown[])
        : Array.isArray(raw.items)
          ? raw.items
          : [];
  const servers = arr.slice(0, 30).map((item) => {
    const s = item && typeof item === "object" ? (item as Record<string, unknown>) : {};
    return {
      name: typeof s.name === "string" ? s.name : typeof s.id === "string" ? s.id : null,
      status: typeof s.status === "string" ? s.status : null,
      enabled: typeof s.enabled === "boolean" ? s.enabled : undefined,
      command: typeof s.command === "string" ? redactor.redactString(s.command).slice(0, 120) : undefined,
    };
  });
  const hasTmMedia = servers.some(
    (s) => typeof s.name === "string" && s.name.toLowerCase().includes("tm-media"),
  );
  return redactor.redactValue({ ok: true, count: servers.length, hasTmMedia, servers });
}

function readOrcaDaemonErrorsAndCrashpad(
  homedir: string,
  platform: string,
  env: Record<string, string | undefined>,
  nowMs: number,
  redactor: Redactor,
): { daemonErrorsTail: string[]; crashpadLatestMtime: string | null } {
  const dirs = resolveOrcaAppDataDirs(homedir, platform, env);
  let daemonErrorsTail: string[] = [];
  let latestCrashMs = 0;

  for (const dir of dirs) {
    if (daemonErrorsTail.length === 0) {
      const daemonPath = path.join(dir, "logs", "daemon.log");
      const raw = readFileTailUtf8(daemonPath, 64 * 1024);
      if (raw) {
        const cutoffMs = nowMs - DAEMON_ERRORS_WINDOW_MS;
        const lines = raw.split(/\r?\n/);
        const matched: string[] = [];
        for (const line of lines) {
          if (!ERROR_WARN_FATAL_RE.test(line)) continue;
          // If line has an ISO timestamp, filter to the last 10 minutes.
          const tsMatch = /(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/.exec(
            line,
          );
          if (tsMatch) {
            const parsedTs = Date.parse(tsMatch[1]!);
            if (Number.isFinite(parsedTs) && parsedTs < cutoffMs) {
              continue;
            }
          }
          matched.push(redactor.redactString(line.trim()).slice(0, 400));
        }
        daemonErrorsTail = matched.slice(-DAEMON_ERRORS_MAX_LINES);
      }
    }

    for (const sub of ["completed", "pending", "reports"]) {
      const crashDir = path.join(dir, "Crashpad", sub);
      try {
        if (!fs.existsSync(crashDir)) continue;
        const entries = fs.readdirSync(crashDir).slice(0, 50);
        for (const name of entries) {
          try {
            const st = fs.statSync(path.join(crashDir, name));
            if (st.isFile() && st.mtimeMs > latestCrashMs) {
              latestCrashMs = st.mtimeMs;
            }
          } catch {
            // ignore individual stat error
          }
        }
      } catch {
        // ignore missing crashpad folder
      }
    }
  }

  return {
    daemonErrorsTail,
    crashpadLatestMtime: latestCrashMs > 0 ? new Date(latestCrashMs).toISOString() : null,
  };
}

export function extractShortRefs(events: readonly TmMediaBlackboxEvent[]): string[] {
  const seen = new Set<string>();
  const refs: string[] = [];
  for (let i = events.length - 1; i >= 0; i--) {
    const raw = events[i]?.short_ref;
    if (typeof raw !== "string") continue;
    const clean = raw.trim().replace(/^#/, "").toUpperCase();
    if (!SHORT_REF_RE.test(clean) || seen.has(clean)) continue;
    seen.add(clean);
    refs.push(clean);
    if (refs.length >= 10) break;
  }
  return refs;
}

function isWalletSubscriptionActive(wallet: WalletSummary | null | undefined): boolean {
  const sub = wallet?.subscription;
  if (!sub || !sub.active) return false;
  return (
    sub.status !== "expired" &&
    sub.status !== "revoking" &&
    sub.status !== "revoked" &&
    sub.status !== "suspended"
  );
}

function isWalletSubscriptionCapped(wallet: WalletSummary | null | undefined): boolean {
  const sub = wallet?.subscription;
  if (!sub || !isWalletSubscriptionActive(wallet)) return false;
  if (sub.status === "capped" || sub.status === "exhausted") return true;
  if (sub.remainingPct <= 0) return true;
  if (sub.primaryWindow && (sub.primaryWindow.capped || sub.primaryWindow.remainingPct <= 0)) {
    return true;
  }
  if (Array.isArray(sub.windows) && sub.windows.some((w) => w.capped || w.remainingPct <= 0)) {
    return true;
  }
  return false;
}

// Deterministic local self-diagnosis engine (0 AI cost, 100% explainable).
// Always uses unified "订阅" terminology.
export function diagnoseLocally(
  blackbox: LocalBlackbox,
  walletState: WalletSummary | null,
  clientMeta?: Partial<FeedbackClientMeta>,
  nowMs: number = Date.now(),
): {
  suggestedCategory: FeedbackCategory;
  extractedShortRefs: string[];
  recentMediaHint: FeedbackCollectResult["recentMediaHint"];
  selfDiagnosis: SelfDiagnosisItem[];
} {
  const items: SelfDiagnosisItem[] = [];
  const extractedShortRefs = extractShortRefs(blackbox.tmMediaEvents);

  // Recent failed media event (within 15 minutes)
  const fifteenMinAgo = nowMs - 15 * 60 * 1000;
  let recentFailedMedia: TmMediaBlackboxEvent | null = null;
  for (let i = blackbox.tmMediaEvents.length - 1; i >= 0; i--) {
    const ev = blackbox.tmMediaEvents[i]!;
    if (ev.ok === false) {
      const tsMs = ev.ts ? Date.parse(ev.ts) : NaN;
      if (!Number.isFinite(tsMs) || tsMs >= fifteenMinAgo) {
        recentFailedMedia = ev;
        break;
      }
    }
  }
  const latestWithRef =
    recentFailedMedia ??
    [...blackbox.tmMediaEvents].reverse().find((e) => typeof e.short_ref === "string" && e.short_ref.trim()) ??
    null;

  const recentMediaHint =
    latestWithRef && typeof latestWithRef.short_ref === "string" && latestWithRef.short_ref.trim()
      ? {
          shortRef: latestWithRef.short_ref.trim().replace(/^#/, "").toUpperCase(),
          ...(latestWithRef.model ? { model: latestWithRef.model } : {}),
          ...(latestWithRef.http_status !== undefined ? { httpStatus: latestWithRef.http_status } : {}),
          ...(latestWithRef.error_code ? { errorCode: latestWithRef.error_code } : {}),
        }
      : null;

  // 1. Account balance & subscription self-diagnosis (when signed in)
  let hitBillingIssue = false;
  if (walletState && walletState.authStatus === "signed_in") {
    const sub = walletState.subscription;
    const subActive = isWalletSubscriptionActive(walletState);
    const subCapped = isWalletSubscriptionCapped(walletState);
    const walletBalance = Number(walletState.balanceYuan || 0);

    if (subActive && subCapped && !sub!.fallbackToPayg) {
      hitBillingIssue = true;
      items.push({
        code: "subscription_capped_no_fallback",
        severity: "error",
        title: "当前订阅额度已触顶且未开启超额使用",
        detail: "当前订阅窗口已用尽，请求会被限额拦截。可等待窗口自动重置，或前往官网开启超额使用兜底。",
        actionLabel: "开启超额使用",
        actionUrl: "/console/subscription",
      });
    } else if (subActive && subCapped && sub!.fallbackToPayg && walletBalance <= 0) {
      hitBillingIssue = true;
      items.push({
        code: "subscription_capped_wallet_empty",
        severity: "error",
        title: "订阅额度已触顶且模型钱包余额为 ¥0.00",
        detail: "已开启超额使用但模型钱包余额不足，充值后可继续无缝调用。",
        actionLabel: "去充值",
        actionUrl: "/console/wallet",
      });
    } else if (!subActive && walletBalance <= 0) {
      hitBillingIssue = true;
      items.push({
        code: "balance_zero",
        severity: "error",
        title: "模型钱包余额不足（¥0.00）",
        detail: "当前模型钱包可用余额为 ¥0.00，充值后即可恢复模型对话与多模态调用。",
        actionLabel: "去充值",
        actionUrl: "/console/wallet",
      });
    } else if (
      subActive &&
      walletBalance <= 0 &&
      (recentFailedMedia?.error_class === "balance" || recentFailedMedia?.http_status === 402)
    ) {
      hitBillingIssue = true;
      items.push({
        code: "media_requires_wallet_balance",
        severity: "warn",
        title: "多模态生成需消耗模型钱包余额",
        detail: "图片与视频生成仅扣除模型钱包余额（当前 ¥0.00），不扣除对话订阅额度，充值钱包后即可生成。",
        actionLabel: "去充值",
        actionUrl: "/console/wallet",
      });
    }
  }

  const installerAction = (): Pick<SelfDiagnosisItem, "actionLabel" | "actionType" | "actionUrl"> =>
    blackbox.configHealth?.installerDetected
      ? {
          actionLabel: "打开安装助手",
          actionType: "open_installer",
          actionUrl: "/#download",
        }
      : {
          actionLabel: "下载安装助手",
          actionType: "url",
          actionUrl: "/#download",
        };

  // 2. Network / Fake-IP / local proxy / TLS / clock skew diagnosis
  // Separate core site hosts (`www.token-matrix.com` / `token-matrix.com`) from `media.token-matrix.com`
  // so a media-only hiccup never falsely blames transparent proxy blocking on the main site.
  const probes = blackbox.networkProbes ?? [];
  const coreProbes = probes.filter((p) => p.host !== "media.token-matrix.com");
  const mediaProbe = probes.find((p) => p.host === "media.token-matrix.com") ?? null;
  const effectiveCoreProbes = coreProbes.length > 0 ? coreProbes : probes;

  const coreFakeIpWithFail = effectiveCoreProbes.find(
    (p) => p.ipClass === "fake_ip" && (!p.tlsOk || !p.httpsOk),
  );
  const coreProxyRefused =
    Boolean(blackbox.proxyEnv?.hasLocalProxy) &&
    effectiveCoreProbes.some(
      (p) =>
        !p.httpsOk &&
        ((p.httpsError ?? "").includes("ECONNREFUSED") ||
          (p.tlsError ?? "").includes("ECONNREFUSED") ||
          (p.httpsError ?? "").includes("ECONNRESET")),
    );
  const allCoreHttpsFailed =
    effectiveCoreProbes.length > 0 && effectiveCoreProbes.every((p) => !p.httpsOk);
  const coreTlsErrorProbe = effectiveCoreProbes.find(
    (p) => !p.tlsOk && p.tlsError && p.tlsError !== "probe_total_timeout",
  );
  const mediaOnlyFailed =
    coreProbes.length > 0 &&
    coreProbes.some((p) => p.httpsOk) &&
    mediaProbe !== null &&
    (!mediaProbe.httpsOk || !mediaProbe.tlsOk);
  const highClockSkew = probes.find(
    (p) => typeof p.clockSkewMs === "number" && Math.abs(p.clockSkewMs) > CLOCK_SKEW_WARN_MS,
  );

  let hitNetworkIssue = false;
  if (coreFakeIpWithFail) {
    hitNetworkIssue = true;
    items.push({
      code: "network_fake_ip_tls",
      severity: "error",
      title: "检测到透明代理（Fake-IP）或 TLS 证书异常",
      detail: `域名 ${coreFakeIpWithFail.host} 解析到 Fake-IP（198.18.x.x）且安全连接失败（${coreFakeIpWithFail.tlsError || coreFakeIpWithFail.httpsError || "连接异常"}），建议在代理软件中将 token-matrix.com 设为直连后重试。`,
    });
  } else if (coreProxyRefused) {
    hitNetworkIssue = true;
    items.push({
      code: "network_local_proxy_refused",
      severity: "error",
      title: `本地代理拒绝连接（${blackbox.proxyEnv?.localProxyTarget || "127.0.0.1"}）`,
      detail: "检测到代理环境变量指向本机端口但连接被拒绝，请确认代理客户端已启动或关闭失效代理环境变量。",
    });
  } else if (allCoreHttpsFailed) {
    hitNetworkIssue = true;
    items.push({
      code: "network_offline",
      severity: "error",
      title: "当前无法连通 Token Matrix 主站",
      detail: coreTlsErrorProbe
        ? `核心域名连接失败（${coreTlsErrorProbe.tlsError}），建议检查网络或代理设置。`
        : "核心域名暂时不可达，请检查网络连接。",
    });
  } else if (mediaOnlyFailed) {
    items.push({
      code: "media_host_unreachable",
      severity: "warn",
      title: "多模态服务连接受限",
      detail: "主站连接正常，不影响日常模型对话；多模态媒体域名（media.token-matrix.com）暂不可达，如正在使用生图/视频功能请检查代理规则或稍后重试。",
    });
  }

  if (highClockSkew && typeof highClockSkew.clockSkewMs === "number") {
    const mins = Math.round(Math.abs(highClockSkew.clockSkewMs) / 60_000);
    items.push({
      code: "clock_skew_high",
      severity: "warn",
      title: `本机系统时间偏差约 ${mins} 分钟`,
      detail: "系统时间误差过大会导致 HTTPS 证书或授权登录校验失败，建议在系统设置中开启自动同步时间。",
    });
  }

  // 3. CC Switch / Live client config health (`PROXY_MANAGED`, `127.0.0.1:15721`, broken JSON/TOML)
  let hitSetupIssue = false;
  if (blackbox.configHealth) {
    const clientEntries: Array<[string, LiveClientConfigHealth]> = [
      ["Claude Code", blackbox.configHealth.claude],
      ["Codex CLI", blackbox.configHealth.codex],
      ["Antigravity", blackbox.configHealth.agy],
      ["Grok", blackbox.configHealth.grok],
    ];
    const proxyManagedClients = clientEntries
      .filter(([, c]) => c.hasProxyManaged || c.hasStaleProxy15721)
      .map(([name]) => name);
    if (proxyManagedClients.length > 0) {
      hitSetupIssue = true;
      items.push({
        code: "stale_proxy_managed",
        severity: "error",
        title: "检测到 CC Switch 本地代理占位符残留",
        detail: `${proxyManagedClients.join("、")} 的配置中残留 PROXY_MANAGED 或 127.0.0.1:15721，会导致请求无法直连网关，请重新打开安装助手一键修复。`,
        ...installerAction(),
      });
    }

    const brokenClients = clientEntries
      .filter(([, c]) => c.exists && !c.parseOk)
      .map(([name]) => name);
    if (brokenClients.length > 0) {
      hitSetupIssue = true;
      items.push({
        code: "config_parse_error",
        severity: "warn",
        title: "检测到客户端配置文件格式异常",
        detail: `${brokenClients.join("、")} 的配置文件解析失败，建议运行安装助手自动修复配置。`,
        ...installerAction(),
      });
    }
  }

  // 4. tm-media MCP & Orca version / duplicate plugin conflict
  let hitMcpOrOrcaIssue = false;
  const selfCheck = blackbox.tmMediaSelfCheck;
  const tmMediaMissing =
    blackbox.configHealth !== null &&
    !blackbox.configHealth.tmMediaPath &&
    (!selfCheck || selfCheck.ok !== true);
  if (tmMediaMissing) {
    hitMcpOrOrcaIssue = true;
    items.push({
      code: "tm_media_missing",
      severity: "warn",
      title: "未检测到多模态组件 tm-media",
      detail: "本机未找到 tm-media 组件，不影响普通对话；如需生图/生视频，请打开安装助手补装。",
      ...installerAction(),
    });
  } else if (selfCheck && selfCheck.hasApiKey === false) {
    hitMcpOrOrcaIssue = true;
    items.push({
      code: "tm_media_no_key",
      severity: "warn",
      title: "多模态组件未同步 API Key",
      detail: "不影响普通对话；如需使用生图/视频功能，请在安装助手同步配置后重启 Orca。",
      ...installerAction(),
    });
  }

  if (blackbox.configHealth?.claude.exists && blackbox.configHealth.claude.hasTmMediaMcp) {
    const rawTimeout = blackbox.configHealth.claude.mcpToolTimeout;
    const timeoutMs = rawTimeout !== null ? Number(rawTimeout) : NaN;
    if (!Number.isFinite(timeoutMs) || timeoutMs < 180_000) {
      items.push({
        code: "claude_mcp_timeout_low",
        severity: "info",
        title: "Claude Code 生成视频超时建议优化",
        detail: "当前未配置较长的 MCP 工具超时，普通操作不受影响；生成较长视频时建议通过安装助手自动优化超时配置。",
        ...installerAction(),
      });
    }
  }

  const orcaVer = clientMeta?.orcaVersion ?? null;
  if (orcaVer && !satisfiesOrcaEngineRange(orcaVer, MIN_ORCA_VERSION)) {
    hitMcpOrOrcaIssue = true;
    items.push({
      code: "orca_version_old",
      severity: "info",
      title: `可更新至新版 Orca（当前 v${orcaVer}）`,
      detail: `建议升级至 Orca v${MIN_ORCA_VERSION} 及以上版本以获得更好的插件与多模态体验。`,
      ...installerAction(),
    });
  }

  const plugins = Array.isArray(blackbox.orcaPluginList?.plugins)
    ? (blackbox.orcaPluginList.plugins as Array<{ pluginKey?: string | null; isDev?: boolean }>)
    : [];
  const hasLocalWallet = plugins.some((p) => p.pluginKey === "local.wallet" && !p.isDev);
  const hasGitWallet = plugins.some((p) => p.pluginKey === "jasonmao-msj.wallet" && !p.isDev);
  if (hasLocalWallet && hasGitWallet) {
    hitMcpOrOrcaIssue = true;
    items.push({
      code: "wallet_plugin_duplicate",
      severity: "warn",
      title: "检测到同时安装两份钱包插件",
      detail: "本机同时存在 local.wallet 与 jasonmao-msj.wallet，可能引起状态栏重复或刷新异常，建议在 Orca 插件设置中卸载其中一份。",
    });
  }

  // 5. Smart category suggestion
  let suggestedCategory: FeedbackCategory = "chat";
  if (recentFailedMedia) {
    suggestedCategory = "media";
  } else if (hitNetworkIssue) {
    suggestedCategory = "network";
  } else if (hitBillingIssue) {
    suggestedCategory = "billing";
  } else if (hitSetupIssue) {
    suggestedCategory = "setup";
  } else if (
    hitMcpOrOrcaIssue ||
    blackbox.orcaDaemonErrorsTail.some((l) => /tm-media|mcp/i.test(l))
  ) {
    suggestedCategory = "mcp";
  }

  return {
    suggestedCategory,
    extractedShortRefs,
    recentMediaHint,
    selfDiagnosis: items,
  };
}

export const MAX_SESSION_OPTIONS = 50;
const MAX_SESSION_READ_ENTRIES = 8;
const MAX_SESSION_ENTRY_TEXT_CHARS = 600;

function formatOrcaAgentLabel(rawAgent: string): string {
  const norm = rawAgent.trim().toLowerCase();
  if (norm === "claude") return "Claude";
  if (norm === "codex") return "Codex";
  if (norm === "omp") return "Orca";
  if (norm === "grok") return "Grok";
  if (norm === "antigravity" || norm === "agy") return "Antigravity";
  if (norm === "gemini") return "Gemini";
  return rawAgent.trim() || "其他";
}

export function summarizeOrcaAgentSessions(
  raw: Record<string, unknown> | null,
  redactor: Redactor,
): OrcaSessionOption[] {
  if (!raw) return [];
  const res = (raw.result && typeof raw.result === "object"
    ? raw.result
    : raw) as Record<string, unknown>;
  const list = Array.isArray(res.agents) ? res.agents : [];
  const out: OrcaSessionOption[] = [];
  const seen = new Set<string>();
  for (const item of list) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const id = typeof obj.orcaSessionId === "string" ? obj.orcaSessionId.trim() : "";
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const agent = typeof obj.agent === "string" ? obj.agent.trim().toLowerCase() : "other";
    const rawTitle = typeof obj.title === "string" ? obj.title.trim() : "";
    const title = rawTitle
      ? redactor.redactString(rawTitle).replace(/\s+/g, " ").slice(0, 64)
      : "未命名会话";
    const state = typeof obj.state === "string" && obj.state.trim() ? obj.state.trim() : null;
    const updatedAtMs =
      typeof obj.updatedAt === "number" && Number.isFinite(obj.updatedAt) ? obj.updatedAt : null;
    out.push({
      orcaSessionId: id,
      agent,
      agentLabel: formatOrcaAgentLabel(agent),
      title,
      state,
      updatedAtMs,
    });
  }
  out.sort((a, b) => (b.updatedAtMs ?? 0) - (a.updatedAtMs ?? 0));
  return out.slice(0, MAX_SESSION_OPTIONS);
}

export async function readSelectedOrcaSessionSnapshot(params: {
  sessionOption: OrcaSessionOption;
  runCli?: (
    args: readonly string[],
    options?: { timeoutMs?: number },
  ) => Promise<{ ok: boolean; stdout: string }>;
  redactor: Redactor;
}): Promise<SelectedSessionSnapshot | null> {
  const runCli = params.runCli ?? runOrcaCliJson;
  const sid = params.sessionOption.orcaSessionId.trim();
  if (!sid || !/^[A-Za-z0-9:._-]{4,128}$/.test(sid)) return null;
  const out = await withHardCap(
    runCli(["agent", "read", sid, "--limit", String(MAX_SESSION_READ_ENTRIES), "--json"], {
      timeoutMs: 2_000,
    }),
    2_200,
    { ok: false, stdout: "" },
  );
  const parsed = out.ok ? parseJsonSafe(out.stdout) : null;
  const res =
    parsed && parsed.result && typeof parsed.result === "object"
      ? (parsed.result as Record<string, unknown>)
      : parsed;
  const rawEntries = res && Array.isArray(res.entries) ? res.entries : [];
  const entries: SelectedSessionSnapshot["entries"] = [];
  for (const rawEntry of rawEntries.slice(-MAX_SESSION_READ_ENTRIES)) {
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) continue;
    const e = rawEntry as Record<string, unknown>;
    const kind = typeof e.kind === "string" && e.kind.trim() ? e.kind.trim().slice(0, 24) : "entry";
    const entry: SelectedSessionSnapshot["entries"][number] = { kind };
    if (typeof e.role === "string" && e.role.trim()) {
      entry.role = e.role.trim().slice(0, 24);
    }
    if (typeof e.name === "string" && e.name.trim()) {
      entry.name = params.redactor.redactString(e.name.trim()).slice(0, 80);
    }
    if (typeof e.state === "string" && e.state.trim()) {
      entry.state = e.state.trim().slice(0, 24);
    }
    const rawText =
      typeof e.text === "string"
        ? e.text
        : typeof e.error === "string"
          ? e.error
          : "";
    if (rawText.trim()) {
      entry.text = params.redactor
        .redactString(rawText.trim())
        .slice(0, MAX_SESSION_ENTRY_TEXT_CHARS);
    }
    entries.push(entry);
  }
  return {
    orcaSessionId: sid,
    agent: params.sessionOption.agent,
    title: params.redactor.redactString(params.sessionOption.title).slice(0, 64),
    state:
      (res && typeof res.state === "string" && res.state.trim()) ||
      params.sessionOption.state,
    updatedAtMs: params.sessionOption.updatedAtMs,
    entries,
  };
}

// Applies the user's 3 transparent privacy toggles identically for preview, offline export, and submit.
export function applyIncludeOptionsToBlackbox(
  full: LocalBlackbox,
  options: FeedbackIncludeOptions,
): LocalBlackbox {
  return {
    collectedAt: full.collectedAt,
    tmMediaEvents: options.includeMediaNetwork ? full.tmMediaEvents : [],
    tmMediaSelfCheck: options.includeMediaNetwork ? full.tmMediaSelfCheck : null,
    setupLogTail: options.includeEnvConfig ? full.setupLogTail : [],
    setupState: options.includeEnvConfig ? full.setupState : null,
    configHealth: options.includeEnvConfig ? full.configHealth : null,
    proxyEnv: options.includeMediaNetwork ? full.proxyEnv : null,
    networkProbes: options.includeMediaNetwork ? full.networkProbes : [],
    orcaStatus: options.includeEnvConfig ? full.orcaStatus : null,
    orcaMcpList: options.includeEnvConfig ? full.orcaMcpList : null,
    orcaPluginList: options.includeEnvConfig ? full.orcaPluginList : null,
    orcaWalletLogsTail: options.includeOrcaLogs ? full.orcaWalletLogsTail : [],
    orcaDaemonErrorsTail: options.includeOrcaLogs ? full.orcaDaemonErrorsTail : [],
    orcaMemorySummary: options.includeOrcaLogs ? full.orcaMemorySummary : null,
    crashpadLatestMtime: options.includeOrcaLogs ? full.crashpadLatestMtime : null,
    ...(full.selectedSession ? { selectedSession: full.selectedSession } : {}),
  };
}

export function buildFinalFeedbackPayload(params: {
  category: FeedbackCategory;
  description: string;
  clientMeta: FeedbackClientMeta;
  extractedShortRefs: string[];
  fullBlackbox: LocalBlackbox;
  selfDiagnosis: SelfDiagnosisItem[];
  includeOptions: FeedbackIncludeOptions;
  redactor?: Redactor;
}): { payload: FeedbackPayload; json: string; bytes: number } {
  const redactor = params.redactor ?? createRedactor();
  const filteredBlackbox = applyIncludeOptionsToBlackbox(params.fullBlackbox, params.includeOptions);
  const shortRefs = params.includeOptions.includeMediaNetwork ? params.extractedShortRefs.slice(0, 10) : [];
  const rawPayload: FeedbackPayload = {
    category: params.category,
    description: redactor.redactString((params.description || "").trim()).slice(0, 1000),
    clientMeta: redactor.redactValue(params.clientMeta),
    shortRefs,
    localBlackbox: redactor.redactValue(filteredBlackbox),
    selfDiagnosis: redactor.redactValue(params.selfDiagnosis),
  };
  return enforcePayloadByteBudget(rawPayload as unknown as Record<string, unknown>) as unknown as {
    payload: FeedbackPayload;
    json: string;
    bytes: number;
  };
}

function withHardCap<T>(promise: Promise<T>, timeoutMs: number, fallback: T): Promise<T> {
  return new Promise<T>((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve(fallback);
    }, timeoutMs);
    promise.then(
      (val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(val);
      },
      () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(fallback);
      },
    );
  });
}

export async function collectLocalBlackbox(params: {
  walletState: WalletSummary | null;
  signedIn: boolean;
  apiOrigin: string;
  includeOptions?: Partial<FeedbackIncludeOptions>;
  deps?: CollectorDeps;
}): Promise<FeedbackCollectResult> {
  const deps = params.deps ?? {};
  const now = deps.now ?? (() => Date.now());
  const startedAt = now();
  const homedir = deps.homedir ?? os.homedir();
  const platform = deps.platform ?? os.platform();
  const arch = deps.arch ?? os.arch();
  const osRelease = deps.osRelease ?? os.release();
  const env = deps.env ?? process.env;
  const pluginVersion = deps.pluginVersion ?? params.walletState?.pluginVersion ?? "1.5.0";
  const redactor = createRedactor({ homedir, username: deps.username });
  const runCli = deps.runOrcaCliJson ?? runOrcaCliJson;
  const execBin = deps.execBinary ?? defaultExecBinary;
  const runProbe = deps.probeNetwork ?? runNetworkProbes;
  const orcaCliFound =
    deps.hasOrcaCli !== undefined ? deps.hasOrcaCli() : Boolean(resolveLocalOrcaCli({ platform, env, homedir }));
  const installerDetected =
    deps.detectInstaller !== undefined
      ? deps.detectInstaller()
      : detectLocalInstallerApp({ homedir, platform, env }).installed;

  // Fast local file reads (bounded tails, strictly read-only, zero cc-switch.db or session DB).
  const tmMediaEvents = readTmMediaBlackbox(homedir, redactor);
  const { setupLogTail, setupState } = readSetupLogTail(homedir, platform, env, redactor);
  const { configHealth, tmMediaRealPath } = inspectConfigHealth(
    homedir,
    platform,
    env,
    redactor,
    orcaCliFound,
    installerDetected,
  );
  const { daemonErrorsTail, crashpadLatestMtime } = readOrcaDaemonErrorsAndCrashpad(
    homedir,
    platform,
    env,
    startedAt,
    redactor,
  );

  // Concurrent CLI & active network probes bounded by COLLECT_TOTAL_TIMEOUT_MS (<= 3.5s).
  const emptyCli = { ok: false, stdout: "" };
  const tmMediaCmd = tmMediaRealPath ?? (platform === "win32" ? "tm-media.exe" : "tm-media");

  const asyncTasks = Promise.all([
    withHardCap(
      runProbe({ env, now, redactor }),
      Math.min(2_500, COLLECT_TOTAL_TIMEOUT_MS - 200),
      { proxyEnv: null as unknown as ProxyEnvSummary, networkProbes: [] },
    ),
    withHardCap(execBin(tmMediaCmd, ["--self-check"], CLI_PROBE_TIMEOUT_MS), CLI_PROBE_TIMEOUT_MS, emptyCli),
    withHardCap(runCli(["--version"], { timeoutMs: CLI_PROBE_TIMEOUT_MS }), CLI_PROBE_TIMEOUT_MS, emptyCli),
    withHardCap(runCli(["status", "--json"], { timeoutMs: CLI_PROBE_TIMEOUT_MS }), CLI_PROBE_TIMEOUT_MS, emptyCli),
    withHardCap(runCli(["mcp", "list", "--json"], { timeoutMs: CLI_PROBE_TIMEOUT_MS }), CLI_PROBE_TIMEOUT_MS, emptyCli),
    withHardCap(runCli(["plugin", "list", "--json"], { timeoutMs: CLI_PROBE_TIMEOUT_MS }), CLI_PROBE_TIMEOUT_MS, emptyCli),
    withHardCap(
      runCli(["plugin", "logs", "local.wallet", "--json"], { timeoutMs: CLI_PROBE_TIMEOUT_MS }),
      CLI_PROBE_TIMEOUT_MS,
      emptyCli,
    ),
    withHardCap(
      runCli(["diagnostics", "memory", "--json"], { timeoutMs: CLI_PROBE_TIMEOUT_MS }),
      CLI_PROBE_TIMEOUT_MS,
      emptyCli,
    ),
    withHardCap(
      runCli(["agent", "list", "--json"], { timeoutMs: CLI_PROBE_TIMEOUT_MS }),
      CLI_PROBE_TIMEOUT_MS,
      emptyCli,
    ),
  ]);

  const [
    probeOut,
    tmMediaCheckOut,
    orcaVerOut,
    orcaStatusOut,
    orcaMcpOut,
    orcaPluginsOut,
    orcaWalletLogsOut,
    orcaMemOut,
    orcaAgentsOut,
  ] = await withHardCap(asyncTasks, COLLECT_TOTAL_TIMEOUT_MS, [
    { proxyEnv: null as unknown as ProxyEnvSummary, networkProbes: [] },
    emptyCli,
    emptyCli,
    emptyCli,
    emptyCli,
    emptyCli,
    emptyCli,
    emptyCli,
    emptyCli,
  ]);

  const orcaVersion = orcaVerOut.ok ? parseOrcaCliVersion(orcaVerOut.stdout) : null;
  const tmMediaSelfCheckParsed = parseJsonSafe(tmMediaCheckOut.stdout);
  const tmMediaSelfCheck = tmMediaSelfCheckParsed
    ? redactor.redactValue(tmMediaSelfCheckParsed)
    : tmMediaCheckOut.ok
      ? { ok: true }
      : null;

  const orcaStatusRaw = parseJsonSafe(orcaStatusOut.stdout);
  const orcaStatus = orcaStatusRaw ? redactor.redactValue(orcaStatusRaw) : null;
  const orcaMcpList = summarizeOrcaMcpList(parseJsonSafe(orcaMcpOut.stdout), redactor);
  const orcaPluginList = summarizeOrcaPluginList(parseJsonSafe(orcaPluginsOut.stdout), redactor);
  const orcaWalletLogsTail = extractWalletLogLines(orcaWalletLogsOut.stdout, redactor);
  const orcaMemorySummary = summarizeOrcaMemory(parseJsonSafe(orcaMemOut.stdout));
  const recentSessions = summarizeOrcaAgentSessions(parseJsonSafe(orcaAgentsOut.stdout), redactor);

  const collectedAt = new Date(startedAt).toISOString();
  const clientMeta: FeedbackClientMeta = {
    source: "orca_plugin",
    pluginVersion,
    orcaVersion,
    os: platform,
    arch,
    osRelease,
  };

  const fullBlackbox: LocalBlackbox = redactor.redactValue({
    collectedAt,
    tmMediaEvents,
    tmMediaSelfCheck,
    setupLogTail,
    setupState,
    configHealth,
    proxyEnv: probeOut.proxyEnv ?? null,
    networkProbes: probeOut.networkProbes ?? [],
    orcaStatus,
    orcaMcpList,
    orcaPluginList,
    orcaWalletLogsTail,
    orcaDaemonErrorsTail: daemonErrorsTail,
    orcaMemorySummary,
    crashpadLatestMtime,
  });

  const diag = diagnoseLocally(fullBlackbox, params.walletState, clientMeta, now());
  const fullBudgeted = buildFinalFeedbackPayload({
    category: diag.suggestedCategory,
    description: "",
    clientMeta,
    extractedShortRefs: diag.extractedShortRefs,
    fullBlackbox,
    selfDiagnosis: diag.selfDiagnosis,
    includeOptions: {
      includeEnvConfig: true,
      includeMediaNetwork: true,
      includeOrcaLogs: true,
    },
    redactor,
  });
  const includeOptions: FeedbackIncludeOptions = {
    includeEnvConfig: params.includeOptions?.includeEnvConfig !== false,
    includeMediaNetwork: params.includeOptions?.includeMediaNetwork !== false,
    includeOrcaLogs: params.includeOptions?.includeOrcaLogs !== false,
  };

  const preview = buildFinalFeedbackPayload({
    category: diag.suggestedCategory,
    description: "",
    clientMeta: fullBudgeted.payload.clientMeta,
    extractedShortRefs: diag.extractedShortRefs,
    fullBlackbox: fullBudgeted.payload.localBlackbox,
    selfDiagnosis: diag.selfDiagnosis,
    includeOptions,
    redactor,
  });

  return {
    ok: true,
    draftId: `fbd_${crypto.randomBytes(8).toString("hex")}`,
    collectedAt,
    elapsedMs: Math.max(0, now() - startedAt),
    signedIn: params.signedIn,
    apiOrigin: params.apiOrigin,
    suggestedCategory: diag.suggestedCategory,
    extractedShortRefs: diag.extractedShortRefs,
    recentMediaHint: diag.recentMediaHint,
    recentSessions,
    selfDiagnosis: diag.selfDiagnosis,
    clientMeta: fullBudgeted.payload.clientMeta,
    fullBlackbox: fullBudgeted.payload.localBlackbox,
    previewBytes: preview.bytes,
  };
}
