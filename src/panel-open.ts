import path from "node:path";
import { fileURLToPath } from "node:url";
import { pathsPointToSameLocation, runOrcaCliJson } from "./updater";

const WALLET_PANEL_ID = "wallet";
const CLI_OPEN_TIMEOUT_MS = 8_000;
const PLUGIN_KEY_WALLET_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*\.wallet$/;

export interface ListedOrcaPlugin {
  pluginKey?: string;
  id?: string;
  status?: string;
  isDev?: boolean;
  panels?: Array<string | { id?: string }>;
  source?: {
    kind?: string;
    reference?: string;
    path?: string;
  };
}

export interface OpenWalletPanelResult {
  ok: boolean;
  pluginKey?: string;
  code?: string;
  message?: string;
}

export interface OpenWalletPanelOptions {
  selfPluginRoot?: string | null;
  runCli?: (
    args: readonly string[],
    options?: { timeoutMs?: number },
  ) => Promise<{ ok: boolean; stdout: string }>;
}

let cachedSelfPluginKey: string | null = null;
let inflightOpenPromise: Promise<OpenWalletPanelResult> | null = null;

export function resetPanelOpenCacheForTest(): void {
  cachedSelfPluginKey = null;
  inflightOpenPromise = null;
}

export function inferSelfPluginRoot(moduleUrl?: string): string | null {
  try {
    const raw = moduleUrl ?? import.meta.url;
    if (!raw || !raw.startsWith("file:")) return null;
    return path.resolve(path.dirname(fileURLToPath(raw)), "..");
  } catch {
    return null;
  }
}

export function inferFastPluginKey(selfPluginRoot: string | null): string | null {
  if (!selfPluginRoot) return null;
  const parentName = path.basename(path.dirname(selfPluginRoot)).toLowerCase();
  if (parentName !== "plugins") return null;
  const dirName = path.basename(selfPluginRoot);
  return PLUGIN_KEY_WALLET_RE.test(dirName) ? dirName : null;
}

function hasWalletPanel(plugin: ListedOrcaPlugin): boolean {
  if (Array.isArray(plugin.panels)) {
    for (const p of plugin.panels) {
      if (p === WALLET_PANEL_ID) return true;
      if (p && typeof p === "object" && p.id === WALLET_PANEL_ID) return true;
    }
  }
  return typeof plugin.pluginKey === "string" && plugin.pluginKey.endsWith(".wallet");
}

export function selectSelfWalletPluginKey(
  plugins: readonly ListedOrcaPlugin[],
  options?: { selfPluginRoot?: string | null },
): string | null {
  const candidates = plugins.filter(
    (p): p is ListedOrcaPlugin & { pluginKey: string } =>
      typeof p.pluginKey === "string" && p.pluginKey.trim().length > 0 && hasWalletPanel(p),
  );
  if (candidates.length === 0) return null;

  const selfRoot = options?.selfPluginRoot ?? null;
  if (selfRoot) {
    // 1. Exact source path match (dev load or local-path running directly from source dir).
    const bySource = candidates.find((p) => {
      const ref = (p.source?.reference ?? p.source?.path ?? "").trim();
      return ref.length > 0 && pathsPointToSameLocation(ref, selfRoot);
    });
    if (bySource) return bySource.pluginKey;

    // 2. Installed copy under .../plugins/<pluginKey>.
    if (path.basename(path.dirname(selfRoot)).toLowerCase() === "plugins") {
      const dirName = path.basename(selfRoot);
      const byInstalledDir = candidates.find((p) => p.pluginKey === dirName);
      if (byInstalledDir) return byInstalledDir.pluginKey;
    }
  }

  // 3. Running plugin (our own worker is running while handling the click).
  const running = candidates.filter((p) => p.status === "running");
  if (running.length === 1) return running[0]!.pluginKey;
  if (running.length > 1) {
    return (
      running.find((p) => p.pluginKey === "local.wallet")?.pluginKey ??
      running.find((p) => !p.isDev)?.pluginKey ??
      running[0]!.pluginKey
    );
  }

  // 4. Fallback to any enabled (non-disabled, non-pending) wallet plugin.
  const active = candidates.filter((p) => p.status !== "disabled" && p.status !== "pending");
  const pool = active.length > 0 ? active : candidates;
  return (
    pool.find((p) => p.pluginKey === "local.wallet")?.pluginKey ??
    pool.find((p) => !p.isDev)?.pluginKey ??
    pool[0]!.pluginKey
  );
}

function extractPluginsArray(raw: unknown): ListedOrcaPlugin[] {
  if (Array.isArray(raw)) return raw as ListedOrcaPlugin[];
  if (raw && typeof raw === "object") {
    const obj = raw as { result?: { plugins?: unknown } | unknown[]; plugins?: unknown };
    if (Array.isArray(obj.plugins)) return obj.plugins as ListedOrcaPlugin[];
    if (Array.isArray(obj.result)) return obj.result as ListedOrcaPlugin[];
    if (obj.result && typeof obj.result === "object" && Array.isArray(obj.result.plugins)) {
      return obj.result.plugins as ListedOrcaPlugin[];
    }
  }
  return [];
}

function isStalePluginKeyError(code: string): boolean {
  const c = code.toLowerCase();
  return (
    c === "plugin_not_found" ||
    c === "not_found" ||
    c === "unknown_plugin" ||
    c === "panel_unavailable" ||
    c === "invalid_params" ||
    c === "invalid_argument"
  );
}

async function resolvePluginKeyViaCli(
  runCli: NonNullable<OpenWalletPanelOptions["runCli"]>,
  selfPluginRoot: string | null,
): Promise<string | null> {
  const res = await runCli(["plugin", "list", "--json"], { timeoutMs: CLI_OPEN_TIMEOUT_MS });
  if (!res.ok || !res.stdout) return null;
  try {
    return selectSelfWalletPluginKey(extractPluginsArray(JSON.parse(res.stdout) as unknown), {
      selfPluginRoot,
    });
  } catch {
    return null;
  }
}

async function invokeCliOpen(
  runCli: NonNullable<OpenWalletPanelOptions["runCli"]>,
  pluginKey: string,
): Promise<OpenWalletPanelResult> {
  const res = await runCli(
    ["plugin", "open", pluginKey, "--panel", WALLET_PANEL_ID, "--json"],
    { timeoutMs: CLI_OPEN_TIMEOUT_MS },
  );

  let parsedOk: boolean | null = null;
  let code = res.ok ? "" : "cli_failed";
  let message = "";
  if (res.stdout) {
    try {
      const parsed = JSON.parse(res.stdout) as {
        ok?: boolean;
        error?: { code?: string; message?: string };
      };
      if (typeof parsed.ok === "boolean") parsedOk = parsed.ok;
      if (typeof parsed.error?.code === "string") code = parsed.error.code;
      if (typeof parsed.error?.message === "string") message = parsed.error.message;
    } catch {
      // ignore non-JSON stdout
    }
  }

  if (parsedOk === true || (res.ok && parsedOk !== false)) {
    return { ok: true, pluginKey };
  }
  return { ok: false, pluginKey, code: code || "cli_failed", message };
}

async function openWalletPanelInternal(
  options: OpenWalletPanelOptions = {},
): Promise<OpenWalletPanelResult> {
  const selfPluginRoot =
    options.selfPluginRoot !== undefined ? options.selfPluginRoot : inferSelfPluginRoot();
  const runCli = options.runCli ?? runOrcaCliJson;

  let usedSpeculativeKey = false;
  let pluginKey = cachedSelfPluginKey;
  if (pluginKey) {
    usedSpeculativeKey = true;
  } else {
    const fastKey = inferFastPluginKey(selfPluginRoot);
    if (fastKey) {
      pluginKey = fastKey;
      usedSpeculativeKey = true;
    } else {
      pluginKey = await resolvePluginKeyViaCli(runCli, selfPluginRoot);
    }
  }

  if (!pluginKey) {
    return { ok: false, code: "plugin_key_unresolved", message: "could not determine wallet pluginKey" };
  }

  const first = await invokeCliOpen(runCli, pluginKey);
  if (first.ok) {
    cachedSelfPluginKey = pluginKey;
    return first;
  }
  if (first.code === "no_workspace") {
    cachedSelfPluginKey = pluginKey;
    return first;
  }

  if (usedSpeculativeKey && first.code && isStalePluginKeyError(first.code)) {
    cachedSelfPluginKey = null;
    const freshKey = await resolvePluginKeyViaCli(runCli, selfPluginRoot);
    if (freshKey && freshKey !== pluginKey) {
      const retry = await invokeCliOpen(runCli, freshKey);
      if (retry.ok || retry.code === "no_workspace") {
        cachedSelfPluginKey = freshKey;
      }
      return retry;
    }
  }

  return first;
}

export function openWalletPanel(options?: OpenWalletPanelOptions): Promise<OpenWalletPanelResult> {
  if (inflightOpenPromise) {
    return inflightOpenPromise;
  }
  const promise = openWalletPanelInternal(options).finally(() => {
    if (inflightOpenPromise === promise) {
      inflightOpenPromise = null;
    }
  });
  inflightOpenPromise = promise;
  return promise;
}
