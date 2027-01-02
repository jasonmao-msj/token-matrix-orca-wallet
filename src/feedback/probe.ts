import dns from "node:dns";
import tls, { type TLSSocket } from "node:tls";
import { createRedactor, sanitizeProxyUrl, type Redactor } from "./redactor";
import type { NetworkProbeResult, ProbeIpClass, ProxyEnvSummary } from "./types";

export const CORE_PROBE_HOSTS = [
  "www.token-matrix.com",
  "token-matrix.com",
  "media.token-matrix.com",
] as const;

export const PROBE_TOTAL_TIMEOUT_MS = 2_500;
const DNS_TIMEOUT_MS = 1_400;
const TLS_TIMEOUT_MS = 1_800;
const HTTPS_TIMEOUT_MS = 2_000;

export interface TlsProbeOutput {
  ok: boolean;
  issuer: string | null;
  subject: string | null;
  ms: number;
  error: string | null;
}

export interface HttpProbeOutput {
  ok: boolean;
  status: number | null;
  ms: number;
  error: string | null;
  clockSkewMs: number | null;
}

export interface ProbeDeps {
  env?: Record<string, string | undefined>;
  now?: () => number;
  hosts?: readonly string[];
  redactor?: Redactor;
  dnsLookup?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
  tlsProbe?: (hostname: string, timeoutMs: number) => Promise<TlsProbeOutput>;
  httpProbe?: (hostname: string, timeoutMs: number) => Promise<HttpProbeOutput>;
}

function parseIpv4(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

export function classifyIpAddress(rawIp: string): ProbeIpClass {
  const ip = (rawIp || "").trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!ip) return "unresolved";

  // IPv4-mapped IPv6 e.g. ::ffff:198.18.0.1
  const mappedV4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
  const v4 = parseIpv4(mappedV4 ? mappedV4[1]! : ip);
  if (v4) {
    const [a, b] = v4;
    // RFC 2544 benchmark range 198.18.0.0/15 — widely used as Fake-IP by transparent TUN proxies.
    if (a === 198 && (b === 18 || b === 19)) return "fake_ip";
    if (a === 127) return "loopback";
    if (
      a === 0 ||
      a === 10 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    ) {
      return "private";
    }
    return "public";
  }

  if (ip === "::1" || ip === "::") return "loopback";
  if (ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80:")) return "private";
  if (ip.includes(":")) return "public";
  return "unresolved";
}

export function classifyIpList(ips: readonly string[]): ProbeIpClass {
  if (ips.length === 0) return "unresolved";
  const classes = ips.map(classifyIpAddress);
  if (classes.includes("fake_ip")) return "fake_ip";
  if (classes.includes("loopback")) return "loopback";
  if (classes.includes("private")) return "private";
  if (classes.includes("public")) return "public";
  return "unresolved";
}

function readWhitelistedEnvKey(
  env: Record<string, string | undefined>,
  upperKey: string,
  lowerKey?: string,
): string | undefined {
  const upper = env[upperKey];
  if (typeof upper === "string" && upper.trim()) return upper.trim();
  if (lowerKey) {
    const lower = env[lowerKey];
    if (typeof lower === "string" && lower.trim()) return lower.trim();
  }
  return undefined;
}

function extractLocalProxyTarget(sanitizedProxyUrl: string | null): string | null {
  if (!sanitizedProxyUrl) return null;
  try {
    const parsed = new URL(sanitizedProxyUrl);
    const host = parsed.hostname.toLowerCase();
    if (host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]") {
      return parsed.port ? `${host}:${parsed.port}` : host;
    }
  } catch {
    // ignore malformed proxy URL
  }
  return null;
}

// Reads ONLY the 6 allowlisted proxy/TLS environment variables; never enumerates process.env.
export function collectProxyEnv(
  env: Record<string, string | undefined> = process.env,
  redactor: Redactor = createRedactor(),
): ProxyEnvSummary {
  const httpProxy = sanitizeProxyUrl(readWhitelistedEnvKey(env, "HTTP_PROXY", "http_proxy"), redactor);
  const httpsProxy = sanitizeProxyUrl(readWhitelistedEnvKey(env, "HTTPS_PROXY", "https_proxy"), redactor);
  const allProxy = sanitizeProxyUrl(readWhitelistedEnvKey(env, "ALL_PROXY", "all_proxy"), redactor);
  const rawNoProxy = readWhitelistedEnvKey(env, "NO_PROXY", "no_proxy");
  const noProxy = rawNoProxy ? redactor.redactString(rawNoProxy.slice(0, 512)) : null;
  const rawRejectUnauth = readWhitelistedEnvKey(env, "NODE_TLS_REJECT_UNAUTHORIZED");
  const nodeTlsRejectUnauthorized = rawRejectUnauth ? rawRejectUnauth.slice(0, 16) : null;
  const rawSslCert = readWhitelistedEnvKey(env, "SSL_CERT_FILE");
  const sslCertFile = rawSslCert ? redactor.redactString(rawSslCert.slice(0, 512)) : null;

  const localProxyTarget =
    extractLocalProxyTarget(httpsProxy) ??
    extractLocalProxyTarget(allProxy) ??
    extractLocalProxyTarget(httpProxy);

  return {
    httpProxy,
    httpsProxy,
    allProxy,
    noProxy,
    nodeTlsRejectUnauthorized,
    sslCertFile,
    hasLocalProxy: Boolean(localProxyTarget),
    localProxyTarget,
  };
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error(`timeout:${label}:${timeoutMs}ms`));
    }, timeoutMs);

    promise.then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

function formatErrorCode(err: unknown, redactor: Redactor): string {
  if (err && typeof err === "object") {
    const code = "code" in err && typeof err.code === "string" ? err.code : "";
    const msg = "message" in err && typeof err.message === "string" ? err.message : "";
    if (code && msg && !msg.includes(code)) {
      return redactor.redactString(`${code}: ${msg}`).slice(0, 180);
    }
    if (code) return redactor.redactString(code).slice(0, 120);
    if (msg) return redactor.redactString(msg).slice(0, 180);
  }
  return redactor.redactString(String(err || "unknown_error")).slice(0, 180);
}

function defaultTlsProbe(
  hostname: string,
  timeoutMs: number,
  now: () => number,
  redactor: Redactor,
): Promise<TlsProbeOutput> {
  const startedAt = now();
  return new Promise<TlsProbeOutput>((resolve) => {
    let settled = false;
    let socket: TLSSocket | null = null;

    const finish = (result: TlsProbeOutput) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        // ignore socket cleanup error
      }
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({
        ok: false,
        issuer: null,
        subject: null,
        ms: Math.max(0, now() - startedAt),
        error: "ETIMEDOUT",
      });
    }, timeoutMs);

    try {
      socket = tls.connect({
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: true,
        timeout: timeoutMs,
      });

      socket.once("secureConnect", () => {
        const ms = Math.max(0, now() - startedAt);
        try {
          const cert = socket?.getPeerCertificate(false);
          const issuer = cert?.issuer?.CN || cert?.issuer?.O || null;
          const subject = cert?.subject?.CN || cert?.subject?.O || null;
          finish({
            ok: Boolean(socket?.authorized),
            issuer: issuer ? redactor.redactString(String(issuer)).slice(0, 120) : null,
            subject: subject ? redactor.redactString(String(subject)).slice(0, 120) : null,
            ms,
            error: socket?.authorized
              ? null
              : formatErrorCode(socket?.authorizationError ?? "tls_unauthorized", redactor),
          });
        } catch (err) {
          finish({
            ok: false,
            issuer: null,
            subject: null,
            ms,
            error: formatErrorCode(err, redactor),
          });
        }
      });

      socket.once("timeout", () => {
        finish({
          ok: false,
          issuer: null,
          subject: null,
          ms: Math.max(0, now() - startedAt),
          error: "ETIMEDOUT",
        });
      });

      socket.once("error", (err: Error & { code?: string }) => {
        finish({
          ok: false,
          issuer: null,
          subject: null,
          ms: Math.max(0, now() - startedAt),
          error: formatErrorCode(err, redactor),
        });
      });
    } catch (err) {
      finish({
        ok: false,
        issuer: null,
        subject: null,
        ms: Math.max(0, now() - startedAt),
        error: formatErrorCode(err, redactor),
      });
    }
  });
}

async function defaultHttpProbe(
  hostname: string,
  timeoutMs: number,
  now: () => number,
  redactor: Redactor,
): Promise<HttpProbeOutput> {
  const startedAt = now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`https://${hostname}/`, {
      method: "GET",
      redirect: "manual",
      headers: {
        accept: "*/*",
        "cache-control": "no-store",
      },
      signal: controller.signal,
    });
    const finishedAt = now();
    const ms = Math.max(0, finishedAt - startedAt);
    const dateHeader = res.headers.get("date");
    let clockSkewMs: number | null = null;
    if (dateHeader) {
      const serverMs = Date.parse(dateHeader);
      if (Number.isFinite(serverMs)) {
        clockSkewMs = Math.round(finishedAt - serverMs);
      }
    }
    if (res.body) {
      await res.body.cancel().catch(() => {});
    }
    // Any valid HTTP response (including 2xx/3xx/401/403/404) proves TCP + TLS + HTTPS reachability.
    return {
      ok: res.status > 0 && res.status < 500,
      status: res.status,
      ms,
      error: res.status >= 500 ? `HTTP_${res.status}` : null,
      clockSkewMs,
    };
  } catch (err) {
    const ms = Math.max(0, now() - startedAt);
    const cause =
      err && typeof err === "object" && "cause" in err && err.cause ? err.cause : err;
    const isAbort =
      err && typeof err === "object" && "name" in err && err.name === "AbortError";
    return {
      ok: false,
      status: null,
      ms,
      error: isAbort ? "ETIMEDOUT" : formatErrorCode(cause, redactor),
      clockSkewMs: null,
    };
  } finally {
    clearTimeout(timer);
  }
}

async function probeSingleHost(host: string, deps: ProbeDeps): Promise<NetworkProbeResult> {
  const now = deps.now ?? (() => Date.now());
  const redactor = deps.redactor ?? createRedactor();
  const lookup = deps.dnsLookup ?? ((h: string) => dns.promises.lookup(h, { all: true }));
  const runTls =
    deps.tlsProbe ?? ((h: string, ms: number) => defaultTlsProbe(h, ms, now, redactor));
  const runHttp =
    deps.httpProbe ?? ((h: string, ms: number) => defaultHttpProbe(h, ms, now, redactor));

  const dnsStarted = now();
  const [dnsSettled, tlsSettled, httpSettled] = await Promise.allSettled([
    withTimeout(lookup(host), DNS_TIMEOUT_MS, "dns"),
    runTls(host, TLS_TIMEOUT_MS),
    runHttp(host, HTTPS_TIMEOUT_MS),
  ]);

  let dnsIps: string[] = [];
  let dnsMs: number | null = null;
  let dnsError: string | null = null;
  if (dnsSettled.status === "fulfilled") {
    dnsMs = Math.max(0, now() - dnsStarted);
    dnsIps = Array.isArray(dnsSettled.value)
      ? Array.from(
          new Set(
            dnsSettled.value
              .map((rec) => (rec && typeof rec.address === "string" ? rec.address.trim() : ""))
              .filter(Boolean),
          ),
        ).slice(0, 8)
      : [];
  } else {
    dnsMs = Math.max(0, now() - dnsStarted);
    dnsError = formatErrorCode(dnsSettled.reason, redactor);
  }

  const ipClass = classifyIpList(dnsIps);

  const tlsOut: TlsProbeOutput =
    tlsSettled.status === "fulfilled"
      ? tlsSettled.value
      : {
          ok: false,
          issuer: null,
          subject: null,
          ms: TLS_TIMEOUT_MS,
          error: formatErrorCode(tlsSettled.reason, redactor),
        };

  const httpOut: HttpProbeOutput =
    httpSettled.status === "fulfilled"
      ? httpSettled.value
      : {
          ok: false,
          status: null,
          ms: HTTPS_TIMEOUT_MS,
          error: formatErrorCode(httpSettled.reason, redactor),
          clockSkewMs: null,
        };

  return {
    host,
    dnsIps,
    ipClass,
    dnsMs,
    dnsError,
    tlsOk: tlsOut.ok,
    tlsIssuer: tlsOut.issuer,
    tlsSubject: tlsOut.subject,
    tlsMs: tlsOut.ms,
    tlsError: tlsOut.error,
    httpsOk: httpOut.ok,
    httpsStatus: httpOut.status,
    httpsMs: httpOut.ms,
    httpsError: httpOut.error,
    clockSkewMs: httpOut.clockSkewMs,
  };
}

export async function runNetworkProbes(
  deps: ProbeDeps = {},
  totalTimeoutMs = PROBE_TOTAL_TIMEOUT_MS,
): Promise<{ proxyEnv: ProxyEnvSummary; networkProbes: NetworkProbeResult[] }> {
  const redactor = deps.redactor ?? createRedactor();
  const proxyEnv = collectProxyEnv(deps.env ?? process.env, redactor);
  const hosts = deps.hosts && deps.hosts.length > 0 ? deps.hosts : CORE_PROBE_HOSTS;

  const probeAll = Promise.all(hosts.map((host) => probeSingleHost(host, { ...deps, redactor })));

  let timer: ReturnType<typeof setTimeout> | null = null;
  const timeoutFallback = new Promise<NetworkProbeResult[]>((resolve) => {
    timer = setTimeout(() => {
      resolve(
        hosts.map((host) => ({
          host,
          dnsIps: [],
          ipClass: "unresolved",
          dnsMs: null,
          dnsError: "probe_total_timeout",
          tlsOk: false,
          tlsIssuer: null,
          tlsSubject: null,
          tlsMs: null,
          tlsError: "probe_total_timeout",
          httpsOk: false,
          httpsStatus: null,
          httpsMs: null,
          httpsError: "probe_total_timeout",
          clockSkewMs: null,
        })),
      );
    }, totalTimeoutMs);
  });

  try {
    const networkProbes = await Promise.race([probeAll, timeoutFallback]);
    return { proxyEnv, networkProbes };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
