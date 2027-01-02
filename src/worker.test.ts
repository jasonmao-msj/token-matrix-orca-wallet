import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http, { type IncomingMessage, type Server, type ServerResponse } from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import { mockHost, mountWorker } from "orca/testing";
import { readInstallerHandoff } from "./handoff";
import * as feedbackCollectorMod from "./feedback/collector";
import * as feedbackProbeMod from "./feedback/probe";
import * as feedbackRedactorMod from "./feedback/redactor";
import * as feedbackSubmitMod from "./feedback/submit";
import type {
  FeedbackCollectResult,
  FeedbackSubmitResult,
  GetRecentTicketsResult,
  RemoveAttachmentResult,
  StageAttachmentResult,
} from "./feedback/types";
import type {
  ApplyUpdateResult,
  CompleteCodeResult,
  ServerOverviewModel,
  ServerSubscriptionOverview,
  ServerSubscriptionSummary,
  StartAuthResult,
  UpdateNotice,
  WalletSummary,
} from "./types";
import * as panelOpenMod from "./panel-open";
import * as updaterMod from "./updater";
import * as workerMod from "./worker";

function readRequestHeaders(req: IncomingMessage): Record<string, string | undefined> {
  if ("headers" in req && req.headers && typeof req.headers === "object") {
    return req.headers as Record<string, string | undefined>;
  }
  return {};
}

function getServerPort(server: Server): number {
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("expected TCP AddressInfo from mock server");
  }
  return addr.port;
}

interface MockResponseOverride {
  status: number;
  retryAfter?: string;
}

function startMockMatrixServer() {
  let activeToken = "tmo_mock_active_token_1234567890abcdef";
  let accountNickname = "RealUser";
  let accountEmail = "re***@example.com";
  let balanceYuan = 186.4;
  let summaryTodayYuan = 12.85;
  let overviewTodayYuan = 12.85;
  let summaryLevelOverride: "normal" | "low" | "critical" | null | undefined = undefined;
  let overviewLevelOverride: "normal" | "low" | "critical" | null | undefined = undefined;
  let summarySubscriptionOverride: ServerSubscriptionSummary | null | undefined = undefined;
  let overviewSubscriptionOverride: ServerSubscriptionOverview | null | undefined = undefined;
  let overviewModelsOverride: ServerOverviewModel[] | undefined = undefined;
  let updateDownloadUrl: string | undefined = undefined;
  let updateNoticeOverride: UpdateNotice | null | undefined = undefined;
  let customRouteHandler:
    | ((req: IncomingMessage, res: ServerResponse, reqUrl: URL) => boolean)
    | null = null;
  let pollSec = 300;
  let revokedCount = 0;
  let summaryCalls = 0;
  let summary304Count = 0;
  let overviewCalls = 0;
  let overview304Count = 0;
  let lastSummaryIfNoneMatch: string | null = null;
  let lastOverviewIfNoneMatch: string | null = null;
  let lastSummaryPluginVersion: string | null = null;
  let lastOverviewPluginVersion: string | null = null;
  let lastIssuedCode = "";
  let lastChallenge = "";
  let forceUnauthorized = false;
  let nextSummaryOverrides: MockResponseOverride[] = [];
  let nextOverviewOverrides: MockResponseOverride[] = [];

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const method = (req.method || "GET").toUpperCase();
    const chunks: string[] = [];
    req.on("data", (c) => chunks.push(typeof c === "string" ? c : new TextDecoder().decode(c)));
    req.on("end", () => {
      const bodyRaw = chunks.join("");

      if (customRouteHandler && customRouteHandler(req, res, reqUrl)) {
        return;
      }

      if (method === "POST" && reqUrl.pathname === "/api/plugin/oauth/token") {
        const parsed = JSON.parse(bodyRaw) as {
          code?: string;
          codeVerifier?: string;
          clientId?: string;
        };
        const computed = crypto
          .createHash("sha256")
          .update(parsed.codeVerifier || "")
          .digest("base64url");
        if (
          parsed.clientId !== "orca-wallet" ||
          parsed.code !== lastIssuedCode ||
          computed !== lastChallenge
        ) {
          res.writeHead(400, { "content-type": "application/json" });
          res.end(JSON.stringify({ message: "PKCE 或授权码校验失败" }));
          return;
        }
        forceUnauthorized = false;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            accessToken: activeToken,
            tokenType: "Bearer",
            scope: "wallet:read",
            expiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
          }),
        );
        return;
      }

      if (method === "POST" && reqUrl.pathname === "/api/plugin/oauth/revoke") {
        revokedCount += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ revoked: true }));
        return;
      }

      const reqHeaders = readRequestHeaders(req);
      const authHeader = reqHeaders.authorization;
      if (forceUnauthorized || authHeader !== `Bearer ${activeToken}`) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ message: "插件授权已失效" }));
        return;
      }

      if (method === "GET" && reqUrl.pathname === "/api/plugin/wallet/summary") {
        summaryCalls += 1;
        const inm = reqHeaders?.["if-none-match"] ?? null;
        lastSummaryIfNoneMatch = inm;
        lastSummaryPluginVersion = reqHeaders?.["x-plugin-version"] ?? null;
        const override = nextSummaryOverrides.shift();
        if (override) {
          const headers: Record<string, string> = { "content-type": "application/json" };
          if (override.retryAfter !== undefined) {
            headers["retry-after"] = override.retryAfter;
          }
          res.writeHead(override.status, headers);
          res.end(JSON.stringify({ message: `injected ${override.status}` }));
          return;
        }
        const subEtagSuffix =
          summarySubscriptionOverride === undefined
            ? ""
            : `-sub-${crypto.createHash("sha256").update(JSON.stringify(summarySubscriptionOverride)).digest("hex").slice(0, 8)}`;
        const etag = `W/"summary-${balanceYuan}${subEtagSuffix}"`;
        if (inm === etag && reqUrl.searchParams.get("refresh") !== "1") {
          summary304Count += 1;
          res.writeHead(304, { etag });
          res.end();
          return;
        }
        const computedSummaryLevel =
          summaryLevelOverride !== undefined
            ? summaryLevelOverride
            : balanceYuan < 1
              ? "critical"
              : balanceYuan < 10
                ? "low"
                : "normal";
        res.writeHead(200, { "content-type": "application/json", etag });
        res.end(
          JSON.stringify({
            balanceE4: Math.round(balanceYuan * 10_000),
            balanceYuan,
            todayE4: Math.round(summaryTodayYuan * 10_000),
            todayYuan: summaryTodayYuan,
            ...(computedSummaryLevel ? { level: computedSummaryLevel } : {}),
            ...(summarySubscriptionOverride !== undefined
              ? { subscription: summarySubscriptionOverride }
              : {}),
            statusPrefix: "可用",
            pollSec,
            updatedAt: new Date().toISOString(),
          }),
        );
        return;
      }

      if (method === "GET" && reqUrl.pathname === "/api/plugin/wallet/overview") {
        overviewCalls += 1;
        const inm = reqHeaders?.["if-none-match"] ?? null;
        lastOverviewIfNoneMatch = inm;
        lastOverviewPluginVersion = reqHeaders?.["x-plugin-version"] ?? null;
        const override = nextOverviewOverrides.shift();
        if (override) {
          const headers: Record<string, string> = { "content-type": "application/json" };
          if (override.retryAfter !== undefined) {
            headers["retry-after"] = override.retryAfter;
          }
          res.writeHead(override.status, headers);
          res.end(JSON.stringify({ message: `injected ${override.status}` }));
          return;
        }
        const ovSubEtagSuffix =
          overviewSubscriptionOverride === undefined
            ? ""
            : `-sub-${crypto.createHash("sha256").update(JSON.stringify(overviewSubscriptionOverride)).digest("hex").slice(0, 8)}`;
        const etag = `W/"overview-${balanceYuan}${ovSubEtagSuffix}"`;
        if (inm === etag && reqUrl.searchParams.get("refresh") !== "1") {
          overview304Count += 1;
          res.writeHead(304, { etag });
          res.end();
          return;
        }
        const origin = `http://127.0.0.1:${getServerPort(server)}`;
        const computedOverviewLevel =
          overviewLevelOverride !== undefined
            ? overviewLevelOverride
            : balanceYuan < 1
              ? "critical"
              : balanceYuan < 10
                ? "low"
                : "normal";
        res.writeHead(200, { "content-type": "application/json", etag });
        res.end(
          JSON.stringify({
            account: { nickname: accountNickname, maskedEmail: accountEmail },
            timezone: reqUrl.searchParams.get("timezone") || "Asia/Shanghai",
            balanceE4: Math.round(balanceYuan * 10_000),
            balanceYuan,
            todayE4: Math.round(overviewTodayYuan * 10_000),
            todayYuan: overviewTodayYuan,
            monthE4: 1_423_000,
            monthYuan: 142.3,
            dailyAvgE4: 128_500,
            dailyAvgYuan: 12.85,
            estDays: Math.floor(balanceYuan / 12.85),
            ...(computedOverviewLevel ? { level: computedOverviewLevel } : {}),
            ...(overviewSubscriptionOverride !== undefined
              ? { subscription: overviewSubscriptionOverride }
              : {}),
            models:
              overviewModelsOverride ?? [
                { id: "claude-opus-4-6", name: "Claude Opus 4.6", family: "claude", spentE4: 582_000, spentYuan: 58.2, sharePct: 65 },
                { id: "gpt-5.4-codex", name: "GPT-5.4 Codex", family: "gpt", spentE4: 314_000, spentYuan: 31.4, sharePct: 35 },
              ],
            config: {
              version: "cfg-test",
              labels: {
                statusPrefix: "可用",
                balanceTitle: "可用余额",
                rechargeCta: "去充值",
                todayLabel: "今日已用",
                monthLabel: "本月已用",
                modelsTitle: "本月模型分布",
                modelsMoreLabel: "用量明细",
              },
              links: {
                walletUrl: `${origin}/console/wallet`,
                usageUrl: `${origin}/console/usage?tab=detail`,
              },
              models: { enabled: true },
              invite: {
                enabled: true,
                title: "好友充值 返平台红包",
                desc: "邀请好友充值，平台扩容所获算力以平台红包的形式返还。",
                perks: ["好友每笔充值即时返", "消费叠加助你升等级"],
                copyLinkLabel: "复制邀请链接",
                inviteUrl: `${origin}/?ref=TMREAL`,
              },
              policy: {
                summaryPollSec: pollSec,
                overviewCacheSec: 300,
                lowBalanceYuan: 10,
                criticalBalanceYuan: 1,
              },
              update:
                updateNoticeOverride !== undefined
                  ? updateNoticeOverride
                  : {
                      version: "1.6.0",
                      summary: "新增性能优化",
                      ...(updateDownloadUrl ? { downloadUrl: updateDownloadUrl } : {}),
                    },
            },
            updatedAt: new Date().toISOString(),
          }),
        );
        return;
      }

      res.writeHead(404);
      res.end("Not Found");
    });
  });

  return {
    token: activeToken,
    async listen(): Promise<string> {
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
      return `http://127.0.0.1:${getServerPort(server)}`;
    },
    issueCode(challenge: string): string {
      lastChallenge = challenge;
      lastIssuedCode = `tm_oa_${crypto.randomBytes(16).toString("base64url")}`;
      return lastIssuedCode;
    },
    setActiveToken(token: string) {
      activeToken = token;
    },
    setAccount(nickname: string, maskedEmail: string) {
      accountNickname = nickname;
      accountEmail = maskedEmail;
    },
    setBalance(v: number) {
      balanceYuan = v;
    },
    setSummaryTodayYuan(v: number) {
      summaryTodayYuan = v;
    },
    setOverviewTodayYuan(v: number) {
      overviewTodayYuan = v;
    },
    setSummaryLevelOverride(level: "normal" | "low" | "critical" | null | undefined) {
      summaryLevelOverride = level;
    },
    setOverviewLevelOverride(level: "normal" | "low" | "critical" | null | undefined) {
      overviewLevelOverride = level;
    },
    setSummarySubscription(sub: ServerSubscriptionSummary | null | undefined) {
      summarySubscriptionOverride = sub;
    },
    setOverviewSubscription(sub: ServerSubscriptionOverview | null | undefined) {
      overviewSubscriptionOverride = sub;
    },
    setOverviewModels(models: ServerOverviewModel[] | undefined) {
      overviewModelsOverride = models;
    },
    setUpdateDownloadUrl(url: string | undefined) {
      updateDownloadUrl = url;
    },
    setUpdateNotice(notice: UpdateNotice | null | undefined) {
      updateNoticeOverride = notice;
    },
    setCustomRouteHandler(
      handler: ((req: IncomingMessage, res: ServerResponse, reqUrl: URL) => boolean) | null,
    ) {
      customRouteHandler = handler;
    },
    setPollSec(v: number) {
      pollSec = v;
    },
    setUnauthorized(v: boolean) {
      forceUnauthorized = v;
    },
    queueSummaryOverrides(...items: MockResponseOverride[]) {
      nextSummaryOverrides.push(...items);
    },
    queueOverviewOverrides(...items: MockResponseOverride[]) {
      nextOverviewOverrides.push(...items);
    },
    getStats() {
      return {
        revokedCount,
        summaryCalls,
        summary304Count,
        overviewCalls,
        overview304Count,
        lastSummaryIfNoneMatch,
        lastOverviewIfNoneMatch,
        lastSummaryPluginVersion,
        lastOverviewPluginVersion,
      };
    },
    close() {
      server.close();
    },
  };
}

interface ScheduledTimerEntry {
  id: number;
  fn: () => void;
  delayMs: number;
  cancelled: boolean;
}

function createFakeScheduler(initialNowMs = 1_760_000_000_000, initialRng = 0.5) {
  let nowMs = initialNowMs;
  let rngFn: () => number = () => initialRng;
  let nextId = 1;
  const activeTimers = new Map<number, ScheduledTimerEntry>();
  const scheduledDelays: number[] = [];

  const overrides: workerMod.WorkerRuntimeOverrides = {
    now: () => nowMs,
    rng: () => rngFn(),
    setPollTimeout: (fn, delayMs) => {
      const id = nextId++;
      scheduledDelays.push(delayMs);
      activeTimers.set(id, { id, fn, delayMs, cancelled: false });
      return id;
    },
    clearPollTimeout: (handle) => {
      const entry = activeTimers.get(handle as number);
      if (entry) {
        entry.cancelled = true;
        activeTimers.delete(entry.id);
      }
    },
  };

  return {
    overrides,
    get nowMs() {
      return nowMs;
    },
    advance(ms: number) {
      nowMs += ms;
    },
    setRng(fn: () => number) {
      rngFn = fn;
    },
    scheduledDelays,
    activeTimerCount() {
      return activeTimers.size;
    },
    lastDelay(): number | undefined {
      return scheduledDelays[scheduledDelays.length - 1];
    },
    fireActiveTimer(options: { advanceNow?: boolean } = {}): number {
      const entries = [...activeTimers.values()];
      assert.equal(entries.length, 1, `expected exactly 1 active poll timer, got ${entries.length}`);
      const timer = entries[0]!;
      activeTimers.delete(timer.id);
      if (options.advanceNow !== false) {
        nowMs += timer.delayMs;
      }
      timer.fn();
      return timer.delayMs;
    },
  };
}

async function waitFor(predicate: () => boolean, label: string, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for: ${label}`);
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 5));
  }
}

test("pure formatters, semver comparison, domain allowlist, and balance thresholds", () => {
  assert.equal(workerMod.formatStatusBalance(186.4), "¥186");
  assert.equal(workerMod.formatStatusBalance(9.99), "¥9.99");
  assert.equal(workerMod.formatStatusBalance(0.42), "¥0.42");
  assert.equal(workerMod.formatAccountLabel("Alice", "alice@example.com"), "Alice（al***@example.com）");

  assert.equal(workerMod.isNewerSemver("1.1.0", "1.0.0"), true);
  assert.equal(workerMod.isNewerSemver("1.0.0", "1.0.0"), false);
  assert.equal(workerMod.isNewerSemver("0.9.9", "1.0.0"), false);

  assert.equal(workerMod.isAllowedExternalUrl("https://www.token-matrix.com/console/wallet"), true);
  assert.equal(workerMod.isAllowedExternalUrl("https://evil.example.com/phish"), false);
  assert.equal(workerMod.isAllowedExternalUrl("javascript:alert(1)"), false);

  const policy = { summaryPollSec: 300, overviewCacheSec: 300, lowBalanceYuan: 10, criticalBalanceYuan: 1 };
  assert.equal(workerMod.resolveBalanceLevel(186.4, policy), "normal");
  assert.equal(workerMod.resolveBalanceLevel(6.8, policy), "low");
  assert.equal(workerMod.resolveBalanceLevel(0.42, policy), "critical");
});

test("normalizeRemoteConfig deep-merges partial server config and blocks phishing URLs", () => {
  const normalized = workerMod.normalizeRemoteConfig(
    {
      links: {
        walletUrl: "https://evil.example.com/steal",
        usageUrl: "https://www.token-matrix.com/console/usage?tab=detail",
      },
      invite: {
        inviteUrl: "javascript:alert(1)",
      },
      policy: { lowBalanceYuan: 20 },
    },
    "https://www.token-matrix.com",
  );
  assert.equal(normalized.links.walletUrl, "https://www.token-matrix.com/console/wallet");
  assert.equal(normalized.links.usageUrl, "https://www.token-matrix.com/console/usage?tab=detail");
  assert.equal(normalized.invite.inviteUrl, "https://www.token-matrix.com/console/wallet?p=invite");
  assert.equal(normalized.policy.lowBalanceYuan, 20);
  assert.equal(normalized.policy.summaryPollSec, 300);
  assert.ok(Array.isArray(normalized.invite.perks) && normalized.invite.perks.length > 0);
});

test("zero-login installer handoff retains valid file until keychain cleanup runs, deletes invalid immediately", () => {
  const tmpFile = path.join(os.tmpdir(), `tm-handoff-${crypto.randomBytes(6).toString("hex")}.json`);
  fs.writeFileSync(
    tmpFile,
    JSON.stringify({
      accessToken: "tmo_handoff_valid_token_1234567890",
      apiOrigin: "https://www.token-matrix.com",
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    }),
    { encoding: "utf8", mode: 0o600 },
  );

  const pending = readInstallerHandoff(tmpFile);
  assert.equal(pending?.payload.accessToken, "tmo_handoff_valid_token_1234567890");
  assert.equal(fs.existsSync(tmpFile), true, "valid handoff file stays until secrets.set succeeds");
  pending?.cleanup();
  assert.equal(fs.existsSync(tmpFile), false, "cleanup deletes handoff file after secret stored");
  assert.equal(readInstallerHandoff(tmpFile), null);
});

test("real HTTP OAuth PKCE loopback, 304 caching, low-balance tones, 401 expiry, and signOut", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler();
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);
  const worker = await mountWorker(workerMod, {
    host: mockHost({ settings: { apiOrigin: origin } }),
  });

  try {
    // Initially signed out -> status bar shows 未登录
    const initial = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(initial.authStatus, "signed_out");
    assert.equal(initial.pluginVersion, "1.5.0");

    // Start Scheme A browser OAuth -> clean authorize URL with PKCE challenge & loopback redirect_uri
    const started = (await worker.request("wallet:startBrowserAuth")) as unknown as StartAuthResult;
    assert.equal(started.ok, true);
    const authUrl = new URL(started.authorizeUrl!);
    assert.equal(authUrl.pathname, "/auth/plugin-authorize");
    const challenge = authUrl.searchParams.get("code_challenge")!;
    const state = authUrl.searchParams.get("state")!;
    const redirectUri = authUrl.searchParams.get("redirect_uri")!;
    assert.ok(challenge && state && redirectUri.endsWith("/oauth-callback"));

    // Issue one-time code from mock server and POST to plugin's loopback /oauth-callback
    const code = mock.issueCode(challenge);
    const cbPost = await fetch(redirectUri, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ state, code, delivery: "auto" }),
    });
    assert.equal(cbPost.status, 303);
    assert.equal(cbPost.headers.get("location"), "/oauth-callback");

    const signedIn = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(signedIn.authStatus, "signed_in");
    assert.equal(signedIn.account.nickname, "RealUser");
    assert.equal(signedIn.balanceYuan, 186.4);
    assert.equal(signedIn.models.length, 2);
    assert.equal(signedIn.updateVisible, true, "remote v1.6.0 > v1.5.0 should surface update notice");
    assert.equal(mock.getStats().lastOverviewPluginVersion, "1.5.0");

    // Concurrent wallet:refresh calls settle with refreshing === false and update low-balance tone
    mock.setBalance(6.8);
    const [low, low2] = (await Promise.all([
      worker.request("wallet:refresh"),
      worker.request("wallet:refresh"),
    ])) as unknown as [WalletSummary, WalletSummary];
    assert.equal(low.level, "low");
    assert.equal(low.refreshing, false);
    assert.equal(low2.refreshing, false);
    const sbCalls = worker.host.callsOf("statusBar.update") as Array<{
      id?: string;
      text?: string;
      tone?: string;
    }>;
    const latestBal = [...sbCalls].reverse().find((c) => c.id === "tm-balance");
    assert.equal(latestBal?.text, "⠶ ¥6.80");
    assert.equal(latestBal?.tone, "warning");
    assert.equal(
      sbCalls.some((c) => c.id === "tm-refresh"),
      false,
      "removed tm-refresh status bar item must never receive statusBar.update",
    );

    // Advance past 5s manual refresh cooldown so 401 expiry hits server
    scheduler.advance(5_100);
    mock.setUnauthorized(true);
    const expired = (await worker.request("wallet:refresh")) as unknown as WalletSummary;
    assert.equal(expired.authStatus, "signed_out");

    // Manual code paste fallback flow + signOut command revokes token
    const started2 = (await worker.request("wallet:startBrowserAuth")) as unknown as StartAuthResult;
    const challenge2 = new URL(started2.authorizeUrl!).searchParams.get("code_challenge")!;
    const manualCode = mock.issueCode(challenge2);
    const badManual = (await worker.request("wallet:completeManualCode", {
      code: "tm_oa_wrong",
    })) as unknown as CompleteCodeResult;
    assert.equal(badManual.ok, false);

    const okManual = (await worker.request("wallet:completeManualCode", {
      code: manualCode,
    })) as unknown as CompleteCodeResult;
    assert.equal(okManual.ok, true);

    await worker.command("wallet.signOut");
    const afterOut = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(afterOut.authStatus, "signed_out");
    assert.ok(mock.getStats().revokedCount >= 1);
    assert.deepEqual(worker.refusals, []);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("poll delay jitter spread across 20 samples, Retry-After parsing, and sleep-wake drift math", () => {
  const samples: number[] = [];
  for (let i = 0; i < 20; i++) {
    const delay = workerMod.computePollDelayMs(300, { rng: () => i / 19 });
    assert.ok(delay >= 255_000 && delay <= 345_000, `delay ${delay} out of ±15% range`);
    samples.push(delay);
  }
  assert.ok(new Set(samples).size > 1, "20 poll delay samples must exhibit jitter spread");
  assert.equal(samples[0], 255_000);
  assert.equal(samples[19], 345_000);

  // Startup jitter range [1500, 15000]
  const startupSamples = Array.from({ length: 20 }, (_, i) =>
    workerMod.computeStartupJitterMs(() => i / 19),
  );
  assert.equal(startupSamples[0], 1_500);
  assert.equal(startupSamples[19], 15_000);
  assert.ok(new Set(startupSamples).size > 1);

  // Retry-After delta-seconds and HTTP-date parsing with [5s, 1800s] clamping
  const baseNow = 1_760_000_000_000;
  assert.equal(workerMod.parseRetryAfterMs("45", baseNow), 45_000);
  assert.equal(workerMod.parseRetryAfterMs("1", baseNow), 5_000);
  assert.equal(workerMod.parseRetryAfterMs("0", baseNow), 5_000);
  assert.equal(workerMod.parseRetryAfterMs("9999", baseNow), 1_800_000);
  assert.equal(workerMod.parseRetryAfterMs(new Date(baseNow + 90_000).toUTCString(), baseNow), 90_000);
  assert.equal(workerMod.parseRetryAfterMs(new Date(baseNow - 10_000).toUTCString(), baseNow), 5_000);
  assert.equal(workerMod.parseRetryAfterMs("not-a-date", baseNow), null);
  assert.equal(workerMod.parseRetryAfterMs(null, baseNow), null);

  // Sleep-wake drift threshold (> 60s) and recovery defer range [3s, 30s]
  assert.equal(workerMod.isSleepWakeDrift(100_000, 160_000), false);
  assert.equal(workerMod.isSleepWakeDrift(100_000, 160_001), true);
  assert.equal(workerMod.computeSleepWakeDeferMs(() => 0), 3_000);
  assert.equal(workerMod.computeSleepWakeDeferMs(() => 1), 30_000);
});

test("cold startup renders cached state without calling /overview, jitters /summary, while fresh handoff fetches /summary immediately", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();

  // Case 1: Cached token on cold startup -> 0ms cached render, no /overview, jittered /summary
  const scheduler1 = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler1.overrides);
  const worker1 = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
      storage: {
        "wallet.cache.v1": {
          account: { nickname: "CachedUser", maskedEmail: "ca***@example.com" },
          balanceYuan: 88.5,
          todayYuan: 4.2,
          monthYuan: 40.0,
          dailyAvgYuan: 4.0,
          estDays: 22,
          models: [],
          config: null,
          handoffApiOrigin: null,
          summaryEtag: null,
          overviewEtag: null,
          masked: false,
          ignoredUpdateVersion: null,
          snoozedUntilMs: 0,
          lastOverviewAtMs: 0,
          lastAlertLevel: "normal",
        },
      },
    }),
  });

  try {
    // Immediate 0ms status bar render from local cache, zero remote calls on activate
    const sbCalls = worker1.host.callsOf("statusBar.update") as Array<{ id?: string; text?: string }>;
    const initialBal = sbCalls.find((c) => c.id === "tm-balance");
    assert.equal(initialBal?.text, "⠶ ¥88");
    assert.equal(mock.getStats().overviewCalls, 0, "cold startup must never call /overview");
    assert.equal(mock.getStats().summaryCalls, 0, "cold startup must defer initial /summary with jitter");
    assert.equal(scheduler1.scheduledDelays.length, 1);
    const startupDelay = scheduler1.scheduledDelays[0]!;
    assert.ok(
      startupDelay >= 1_500 && startupDelay <= 15_000,
      `startup jitter ${startupDelay}ms should be within [1500, 15000]`,
    );

    // Firing initial jittered timer calls only /summary (still 0 /overview)
    scheduler1.fireActiveTimer();
    await waitFor(() => scheduler1.scheduledDelays.length >= 2, "post-startup summary poll scheduled");
    assert.equal(mock.getStats().summaryCalls, 1);
    assert.equal(mock.getStats().overviewCalls, 0);

    // Opening sidebar panel via wallet:ready lazily triggers /overview
    await worker1.request("wallet:ready");
    await waitFor(() => mock.getStats().overviewCalls === 1, "wallet:ready fetches /overview");
    assert.deepEqual(worker1.refusals, []);
  } finally {
    await worker1.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
  }

  // Case 2: Fresh installer handoff bypasses startup jitter and fetches /summary immediately (still no /overview)
  const tmpFile = path.join(os.tmpdir(), `tm-handoff-live-${crypto.randomBytes(6).toString("hex")}.json`);
  const prevEnv = process.env.TOKEN_MATRIX_WALLET_HANDOFF_PATH;
  fs.writeFileSync(
    tmpFile,
    JSON.stringify({
      accessToken: mock.token,
      apiOrigin: origin,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    }),
    { encoding: "utf8", mode: 0o600 },
  );
  process.env.TOKEN_MATRIX_WALLET_HANDOFF_PATH = tmpFile;

  const scheduler2 = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler2.overrides);
  const worker2 = await mountWorker(workerMod, {
    host: mockHost({ settings: { apiOrigin: origin } }),
  });

  try {
    await waitFor(
      () => mock.getStats().summaryCalls === 2 && scheduler2.scheduledDelays.length >= 1,
      "fresh handoff immediately fetches /summary and schedules follow-up poll",
    );
    assert.equal(fs.existsSync(tmpFile), false, "handoff file deleted after secrets.set");
    assert.equal(mock.getStats().overviewCalls, 1, "fresh handoff must not call /overview while panel closed");
    const state = (await worker2.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(state.authStatus, "signed_in");
    assert.equal(state.balanceYuan, 186.4);
    assert.deepEqual(worker2.refusals, []);
  } finally {
    await worker2.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    if (prevEnv === undefined) {
      delete process.env.TOKEN_MATRIX_WALLET_HANDOFF_PATH;
    } else {
      process.env.TOKEN_MATRIX_WALLET_HANDOFF_PATH = prevEnv;
    }
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    mock.close();
  }
});

test("HTTP 429 honors Retry-After (delta & HTTP-date) and HTTP 503 doubles backoff up to 1800s cap, resetting on 200/304", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    // 1) HTTP 429 with delta-seconds Retry-After: 45 (+0..15% positive jitter with rng=0.5 -> +7.5% = 48375ms)
    mock.queueSummaryOverrides({ status: 429, retryAfter: "45" });
    let count = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > count, "429 delta Retry-After scheduled");
    assert.equal(scheduler.lastDelay(), Math.round(45_000 * (1 + 0.5 * 0.15)));

    // 2) HTTP 429 with HTTP-date Retry-After (1s-resolution RFC HTTP-date ~60s ahead)
    const fireNow = scheduler.nowMs + 48_375;
    const futureDate = new Date(fireNow + 60_000).toUTCString();
    const expectedDeltaMs = Date.parse(futureDate) - fireNow;
    mock.queueSummaryOverrides({ status: 429, retryAfter: futureDate });
    count = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > count, "429 HTTP-date Retry-After scheduled");
    assert.equal(scheduler.lastDelay(), Math.round(expectedDeltaMs * (1 + 0.5 * 0.15)));

    // Reset failures via 200 OK first so 503 sequence starts cleanly from failure=1
    count = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > count, "200 OK resets failure backoff");
    assert.equal(scheduler.lastDelay(), 300_000);

    // 3) HTTP 503 exponential backoff: 300*2^1=600s -> 300*2^2=1200s -> 1800s cap -> 1800s cap
    mock.queueSummaryOverrides(
      { status: 503 },
      { status: 503 },
      { status: 503 },
      { status: 503 },
    );
    const expectedBackoffs = [600_000, 1_200_000, 1_800_000, 1_800_000];
    for (const expected of expectedBackoffs) {
      count = scheduler.scheduledDelays.length;
      scheduler.fireActiveTimer();
      await waitFor(() => scheduler.scheduledDelays.length > count, `503 backoff ${expected}ms`);
      assert.equal(scheduler.lastDelay(), expected);
    }

    // 4) Subsequent 304 immediately resets consecutiveFailures back to base 300s
    count = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > count, "304 resets failure backoff");
    assert.equal(mock.getStats().summary304Count, 1);
    assert.equal(scheduler.lastDelay(), 300_000);
    assert.deepEqual(worker.refusals, []);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("consecutive 304s while panel hidden step interval 300s -> 600s -> 900s, resetting on panel open and balance change", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
      storage: {
        "wallet.cache.v1": {
          account: { nickname: "IdleUser", maskedEmail: "id***@example.com" },
          balanceYuan: 186.4,
          todayYuan: 12.85,
          monthYuan: 142.3,
          dailyAvgYuan: 12.85,
          estDays: 14,
          models: [],
          config: null,
          handoffApiOrigin: null,
          summaryEtag: 'W/"summary-186.4"',
          overviewEtag: 'W/"overview-186.4"',
          masked: false,
          ignoredUpdateVersion: null,
          snoozedUntilMs: 0,
          lastOverviewAtMs: 1_760_000_000_000,
          lastAlertLevel: "normal",
        },
      },
    }),
  });

  try {
    // 7 consecutive 304s while panel hidden:
    // #1 -> 300s, #2 -> 300s, #3 -> 600s, #4 -> 600s, #5 -> 600s, #6 -> 900s, #7 -> 900s (cap)
    const expectedDelays = [
      300_000,
      300_000,
      600_000,
      600_000,
      600_000,
      900_000,
      900_000,
    ];
    for (const expected of expectedDelays) {
      const count = scheduler.scheduledDelays.length;
      scheduler.fireActiveTimer();
      await waitFor(() => scheduler.scheduledDelays.length > count, `idle 304 step ${expected}ms`);
      assert.equal(scheduler.lastDelay(), expected);
    }
    assert.equal(mock.getStats().summary304Count, 7);

    // Opening panel immediately resets poll interval back to 300s
    const beforeOpen = scheduler.scheduledDelays.length;
    await worker.request("wallet:panelOpened");
    await waitFor(() => scheduler.scheduledDelays.length > beforeOpen, "panel open resets poll interval");
    assert.equal(scheduler.lastDelay(), 300_000);

    // Hide panel again -> 3 consecutive 304s step up to 600s -> balance change (200) resets to 300s
    await worker.request("wallet:panelHidden");
    for (const expected of [300_000, 300_000, 600_000]) {
      const count = scheduler.scheduledDelays.length;
      scheduler.fireActiveTimer();
      await waitFor(() => scheduler.scheduledDelays.length > count, `re-hidden 304 ${expected}ms`);
      assert.equal(scheduler.lastDelay(), expected);
    }

    mock.setBalance(175.2);
    const beforeChange = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > beforeChange, "200 balance change resets poll");
    assert.equal(scheduler.lastDelay(), 300_000);
    assert.deepEqual(worker.refusals, []);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("sleep/wake drift > 60s defers poll by random 3s..30s before fetching", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    const initialDelay = scheduler.lastDelay()!;
    // Simulate machine sleeping 65s past scheduled wake time
    scheduler.advance(initialDelay + 65_000);
    const countBeforeWake = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer({ advanceNow: false });

    assert.equal(mock.getStats().summaryCalls, 0, "must defer fetch on >60s sleep-wake drift");
    assert.equal(scheduler.scheduledDelays.length, countBeforeWake + 1);
    const deferMs = scheduler.lastDelay()!;
    assert.ok(deferMs >= 3_000 && deferMs <= 30_000, `defer ${deferMs}ms must be in [3000, 30000]`);

    // Firing the deferred timer on time executes /summary normally
    const countBeforeDeferFire = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > countBeforeDeferFire, "deferred summary runs");
    assert.equal(mock.getStats().summaryCalls, 1);
    assert.deepEqual(worker.refusals, []);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("summaryEtag and overviewEtag persist across worker restart and send If-None-Match", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();

  const scheduler1 = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler1.overrides);
  const worker1 = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  let persistedStorage: Record<string, unknown>;
  try {
    // 1) Initial /summary populates summaryEtag in storage
    const c1 = scheduler1.scheduledDelays.length;
    scheduler1.fireActiveTimer();
    await waitFor(() => scheduler1.scheduledDelays.length > c1, "worker1 initial summary");
    assert.equal(mock.getStats().summaryCalls, 1);

    // 2) Opening panel populates overviewEtag in storage
    await worker1.request("wallet:panelOpened");
    await waitFor(() => {
      const st = worker1.host.data().storage["wallet.cache.v1"] as { overviewEtag?: string } | undefined;
      return Boolean(st?.overviewEtag);
    }, "worker1 overviewEtag persisted");

    persistedStorage = JSON.parse(JSON.stringify(worker1.host.data().storage)) as Record<string, unknown>;
    const savedCache = persistedStorage["wallet.cache.v1"] as {
      summaryEtag?: string;
      overviewEtag?: string;
    };
    assert.equal(savedCache.summaryEtag, 'W/"summary-186.4"');
    assert.equal(savedCache.overviewEtag, 'W/"overview-186.4"');
    assert.deepEqual(worker1.refusals, []);
  } finally {
    await worker1.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
  }

  // 3) Restart worker with persisted storage -> first /summary and /overview both send If-None-Match & hit 304
  const scheduler2 = createFakeScheduler(1_760_000_400_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler2.overrides);
  const worker2 = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
      storage: persistedStorage as Record<string, never>,
    }),
  });

  try {
    const c2 = scheduler2.scheduledDelays.length;
    scheduler2.fireActiveTimer();
    await waitFor(() => scheduler2.scheduledDelays.length > c2, "worker2 summary 304");
    assert.equal(mock.getStats().lastSummaryIfNoneMatch, 'W/"summary-186.4"');
    assert.equal(mock.getStats().summary304Count, 1);

    await worker2.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overview304Count === 1, "worker2 overview 304");
    assert.equal(mock.getStats().lastOverviewIfNoneMatch, 'W/"overview-186.4"');
    assert.deepEqual(worker2.refusals, []);
  } finally {
    await worker2.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("manual refresh debounces within 5s cooldown per scope and never updates removed tm-refresh item", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    // Panel refresh (overview scope) hits server cleanly without emitting tm-refresh IPC
    const r1 = (await worker.request("wallet:refresh")) as unknown as WalletSummary;
    assert.equal(r1.refreshing, false);
    assert.equal(r1.lastError, null);
    assert.equal(mock.getStats().overviewCalls, 1);

    // Repeated click within 5s returns current state cleanly without hitting ?refresh=1
    scheduler.advance(2_000);
    const r2 = (await worker.request("wallet:refresh")) as unknown as WalletSummary;
    assert.equal(r2.refreshing, false);
    assert.equal(r2.lastError, null);
    assert.equal(mock.getStats().overviewCalls, 1);

    // After 5s cooldown passes, next manual refresh hits server
    scheduler.advance(3_500);
    await worker.request("wallet:refresh");
    assert.equal(mock.getStats().overviewCalls, 2);

    // Hidden panel command refresh uses lightweight summary scope with independent 5s cooldown
    await worker.request("wallet:panelHidden");
    await worker.command("wallet.refresh");
    assert.equal(mock.getStats().summaryCalls, 1);
    assert.equal(mock.getStats().overviewCalls, 2);

    scheduler.advance(1_500);
    await worker.command("wallet.refresh");
    assert.equal(mock.getStats().summaryCalls, 1, "summary manual refresh debounced within 5s");

    scheduler.advance(4_000);
    await worker.command("wallet.refresh");
    assert.equal(mock.getStats().summaryCalls, 2, "summary manual refresh allowed after 5s");

    const sbCalls = worker.host.callsOf("statusBar.update") as Array<{ id?: string; text?: string }>;
    assert.equal(
      sbCalls.some((c) => c.id === "tm-refresh"),
      false,
      "statusBar.update must only target tm-balance",
    );
    assert.deepEqual(worker.refusals, []);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("handlePanelOpened respects 429 Retry-After backoff and rejects negative Retry-After values", async () => {
  assert.equal(workerMod.parseRetryAfterMs("-10"), null);

  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  mock.queueOverviewOverrides({ status: 429, retryAfter: "120" });
  const scheduler = createFakeScheduler(1_760_000_000_000, 0.0);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    const delaysBefore = scheduler.scheduledDelays.length;
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 1, "initial overview 429 call");
    await waitFor(
      () => scheduler.scheduledDelays.length > delaysBefore,
      "429 backoff poll scheduled",
    );
    const after429 = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.ok((after429.lastError ?? "").includes("频繁"), "expected 429 notice in state");

    // Toggling visibility repeatedly during the 120s Retry-After window must NOT hammer /overview.
    scheduler.advance(30_000);
    await worker.request("wallet:panelHidden");
    await worker.request("wallet:panelOpened");
    assert.equal(mock.getStats().overviewCalls, 1, "panelOpened must honor 429 Retry-After deadline");

    // Once past Retry-After deadline, panelOpened resumes normal fetch.
    scheduler.advance(100_000);
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 2, "overview resumes after Retry-After");
    assert.deepEqual(worker.refusals, []);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("handoff tolerates optional keyFingerprint and startup always inspects/cleans handoff even when signed in", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const tokenA = "tmo_account_a_token_1234567890abcdef";
  const tokenB = "tmo_account_b_token_fedcba0987654321";
  const tmpFile = path.join(os.tmpdir(), `tm-handoff-switch-${crypto.randomBytes(6).toString("hex")}.json`);
  const prevEnv = process.env.TOKEN_MATRIX_WALLET_HANDOFF_PATH;
  process.env.TOKEN_MATRIX_WALLET_HANDOFF_PATH = tmpFile;

  try {
    // 1) keyFingerprint field parsed & tolerated by readInstallerHandoff
    fs.writeFileSync(
      tmpFile,
      JSON.stringify({
        accessToken: tokenB,
        apiOrigin: origin,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        keyFingerprint: "sha256:abc12345",
      }),
      { encoding: "utf8", mode: 0o600 },
    );
    const parsedWithFp = readInstallerHandoff(tmpFile);
    assert.equal(parsedWithFp?.payload.accessToken, tokenB);
    assert.equal(parsedWithFp?.payload.keyFingerprint, "sha256:abc12345");

    // 2) Account switch while already signed in as Account A -> replaces secret, wipes cache (preserving masked), deletes file
    mock.setActiveToken(tokenB);
    mock.setAccount("AccountB", "bb***@example.com");
    mock.setBalance(42.5);
    const scheduler1 = createFakeScheduler(1_760_000_000_000, 0.5);
    workerMod.setWorkerRuntimeForTest(scheduler1.overrides);
    const worker1 = await mountWorker(workerMod, {
      host: mockHost({
        settings: { apiOrigin: origin },
        secrets: { "wallet.readToken": tokenA },
        storage: {
          "wallet.cache.v1": {
            account: { nickname: "AccountA", maskedEmail: "aa***@example.com" },
            balanceYuan: 999.9,
            todayYuan: 55.5,
            monthYuan: 888.8,
            dailyAvgYuan: 30.0,
            estDays: 33,
            level: "normal",
            models: [{ id: "old", name: "OldModel", family: "gpt", spentYuan: 100, sharePct: 100, color: "#3b82f6" }],
            config: null,
            handoffApiOrigin: origin,
            summaryEtag: 'W/"summary-999.9"',
            overviewEtag: 'W/"overview-999.9"',
            masked: true,
            ignoredUpdateVersion: "1.2.0",
            snoozedUntilMs: 9_999_999_999_999,
            lastOverviewAtMs: 1_760_000_000_000,
            lastAlertLevel: "normal",
          },
        },
      }),
    });

    try {
      assert.equal(fs.existsSync(tmpFile), false, "handoff file deleted immediately after account switch");
      assert.equal(worker1.host.data().secrets["wallet.readToken"], tokenB);
      await waitFor(() => mock.getStats().summaryCalls === 1, "account switch fetches /summary immediately");
      const switched = (await worker1.request("wallet:getState")) as unknown as WalletSummary;
      assert.equal(switched.balanceYuan, 42.5);
      assert.equal(switched.masked, true, "user privacy preference masked preserved");
      assert.equal(switched.account.nickname, "", "old AccountA identity wiped before new /overview");
      assert.equal(switched.models.length, 0, "old AccountA models wiped before new /overview");
      assert.equal(switched.monthYuan, 0, "old AccountA monthYuan wiped before new /overview");
      const persisted = worker1.host.data().storage["wallet.cache.v1"] as {
        overviewEtag?: string | null;
        lastOverviewAtMs?: number;
      };
      assert.equal(persisted.overviewEtag, null);
      assert.equal(persisted.lastOverviewAtMs, 0);
    } finally {
      await worker1.deactivate();
      workerMod.setWorkerRuntimeForTest(null);
    }

    // 3) Same token handoff while already signed in -> keeps existing cache, STILL deletes file immediately
    fs.writeFileSync(
      tmpFile,
      JSON.stringify({
        accessToken: tokenB,
        apiOrigin: origin,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      }),
      { encoding: "utf8", mode: 0o600 },
    );
    const scheduler2 = createFakeScheduler(1_760_000_000_000, 0.5);
    workerMod.setWorkerRuntimeForTest(scheduler2.overrides);
    const worker2 = await mountWorker(workerMod, {
      host: mockHost({
        settings: { apiOrigin: origin },
        secrets: { "wallet.readToken": tokenB },
        storage: {
          "wallet.cache.v1": {
            account: { nickname: "AccountB", maskedEmail: "bb***@example.com" },
            balanceYuan: 42.5,
            todayYuan: 12.85,
            monthYuan: 142.3,
            dailyAvgYuan: 12.85,
            estDays: 3,
            level: "normal",
            models: [],
            config: null,
            handoffApiOrigin: origin,
            summaryEtag: 'W/"summary-42.5"',
            overviewEtag: 'W/"overview-42.5"',
            masked: false,
            ignoredUpdateVersion: null,
            snoozedUntilMs: 0,
            lastOverviewAtMs: 1_760_000_000_000,
            lastAlertLevel: "normal",
          },
        },
      }),
    });
    try {
      assert.equal(fs.existsSync(tmpFile), false, "same-token handoff still deleted from disk");
      const state = (await worker2.request("wallet:getState")) as unknown as WalletSummary;
      assert.equal(state.account.nickname, "AccountB");
      assert.equal(mock.getStats().summaryCalls, 1, "same-token handoff does not bypass startup jitter");
    } finally {
      await worker2.deactivate();
      workerMod.setWorkerRuntimeForTest(null);
    }

    // 4) Cross-origin handoff while already signed in -> does NOT overwrite secret, STILL deletes file immediately
    fs.writeFileSync(
      tmpFile,
      JSON.stringify({
        accessToken: tokenA,
        apiOrigin: "https://other.token-matrix.example",
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      }),
      { encoding: "utf8", mode: 0o600 },
    );
    const scheduler3 = createFakeScheduler(1_760_000_000_000, 0.5);
    workerMod.setWorkerRuntimeForTest(scheduler3.overrides);
    const worker3 = await mountWorker(workerMod, {
      host: mockHost({
        settings: { apiOrigin: origin },
        secrets: { "wallet.readToken": tokenB },
      }),
    });
    try {
      assert.equal(fs.existsSync(tmpFile), false, "cross-origin handoff deleted from disk");
      assert.equal(worker3.host.data().secrets["wallet.readToken"], tokenB, "cross-origin handoff must not overwrite token");
    } finally {
      await worker3.deactivate();
      workerMod.setWorkerRuntimeForTest(null);
    }
  } finally {
    if (prevEnv === undefined) {
      delete process.env.TOKEN_MATRIX_WALLET_HANDOFF_PATH;
    } else {
      process.env.TOKEN_MATRIX_WALLET_HANDOFF_PATH = prevEnv;
    }
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    mock.close();
  }
});

test("applyPluginUpdate cohort routing: legacy local.wallet fallback, dev mode guide, and git plugin verified upgrade", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();

  // Case 1: Legacy non-current/ local.wallet -> NEVER self-uninstall or overwrite; returns fallback
  const cliCalls1: string[][] = [];
  const scheduler1 = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest({
    ...scheduler1.overrides,
    runOrcaCliJson: async (args) => {
      cliCalls1.push([...args]);
      if (args[1] === "list") {
        return {
          ok: true,
          stdout: JSON.stringify({
            ok: true,
            result: {
              plugins: [
                {
                  pluginKey: "local.wallet",
                  version: "1.2.0",
                  isDev: false,
                  source: { kind: "local-path", reference: "/Users/demo/.legacy-wallet-folder" },
                },
              ],
            },
          }),
        };
      }
      return { ok: false, stdout: "" };
    },
  });

  const worker1 = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });
  try {
    await worker1.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 1, "overview loads remote update notice");

    const res = (await worker1.request("wallet:applyUpdate")) as unknown as ApplyUpdateResult;
    assert.equal(res.ok, false);
    assert.equal(res.status, "fallback");
    assert.equal(res.fallbackUrl, "https://www.token-matrix.com/#download");
    assert.equal(
      cliCalls1.some((c) => c[1] === "update" || c[1] === "uninstall"),
      false,
      "legacy local.wallet must never invoke update or uninstall",
    );
  } finally {
    await worker1.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
  }

  // Case 2: git-installed jasonmao-msj.wallet advances from 1.5.0 -> 1.6.0 -> returns ok:true, status:"updated"
  let listCount2 = 0;
  const scheduler2 = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest({
    ...scheduler2.overrides,
    runOrcaCliJson: async (args) => {
      if (args[1] === "list") {
        listCount2 += 1;
        return {
          ok: true,
          stdout: JSON.stringify({
            ok: true,
            result: {
              plugins: [
                {
                  pluginKey: "jasonmao-msj.wallet",
                  version: listCount2 === 1 ? "1.5.0" : "1.6.0",
                  isDev: false,
                  source: { kind: "git" },
                },
              ],
            },
          }),
        };
      }
      if (args[1] === "update" && args[2] === "jasonmao-msj.wallet") {
        return { ok: true, stdout: JSON.stringify({ ok: true }) };
      }
      return { ok: false, stdout: "" };
    },
  });

  const worker2 = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });
  try {
    await worker2.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 2, "overview loads update notice for git plugin");

    const res = (await worker2.request("wallet:applyUpdate")) as unknown as ApplyUpdateResult;
    assert.equal(res.ok, true);
    assert.equal(res.status, "updated");
    assert.equal(res.updated, true);
    assert.equal(res.targetVersion, "1.6.0");
    assert.equal(res.message, "已更新至 v1.6.0");
    assert.equal(listCount2, 2);
  } finally {
    await worker2.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
  }

  // Case 3: isDev plugin -> guides manual source update
  const scheduler3 = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest({
    ...scheduler3.overrides,
    runOrcaCliJson: async (args) => {
      if (args[1] === "list") {
        return {
          ok: true,
          stdout: JSON.stringify({
            ok: true,
            result: {
              plugins: [
                {
                  pluginKey: "dev.wallet",
                  id: "wallet",
                  version: "1.2.0",
                  isDev: true,
                  source: { kind: "local-path", reference: "/Users/dev/token-matrix-orca-wallet" },
                },
              ],
            },
          }),
        };
      }
      return { ok: false, stdout: "" };
    },
  });
  const worker3 = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });
  try {
    await worker3.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 3, "overview loads update notice for dev plugin");
    const res = (await worker3.request("wallet:applyUpdate")) as unknown as ApplyUpdateResult;
    assert.equal(res.ok, false);
    assert.equal(res.status, "fallback");
    assert.ok((res.message ?? "").includes("开发模式"));
  } finally {
    await worker3.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("/summary and /overview cross-invalidate each other's ETag on balance/today change (ABA safe)", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest({
    ...scheduler.overrides,
    getTimezone: () => "Asia/Shanghai",
  });

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    // 1) Populate both summaryEtag & overviewEtag at balance 186.4
    const c1 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c1, "initial summary");
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 1, "initial overview");
    await worker.request("wallet:panelHidden");

    const beforeChange = worker.host.data().storage["wallet.cache.v1"] as {
      summaryEtag: string | null;
      overviewEtag: string | null;
      lastOverviewAtMs: number;
    };
    assert.equal(beforeChange.summaryEtag, 'W/"summary-186.4"');
    assert.equal(beforeChange.overviewEtag, 'W/"overview-186.4"');
    assert.ok(beforeChange.lastOverviewAtMs > 0);

    // 2) Balance changes on /summary 200 -> clears overviewEtag & resets lastOverviewAtMs = 0
    mock.setBalance(150.0);
    const c2 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c2, "summary sees balance 150");
    const afterSummary = worker.host.data().storage["wallet.cache.v1"] as {
      overviewEtag: string | null;
      lastOverviewAtMs: number;
    };
    assert.equal(afterSummary.overviewEtag, null, "summary change must clear overviewEtag");
    assert.equal(afterSummary.lastOverviewAtMs, 0, "summary change must reset lastOverviewAtMs");

    // Even if balance returns to 186.4 (ABA), opening panel must immediately fetch /overview with NO stale ETag!
    mock.setBalance(186.4);
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 2, "panelOpened immediately refetches /overview");
    assert.equal(mock.getStats().lastOverviewIfNoneMatch, null, "overview must not send cleared stale ETag");

    // 3) Since /overview returned 186.4 (changed from cached 150.0), summaryEtag must be cleared!
    const afterOverview = worker.host.data().storage["wallet.cache.v1"] as {
      summaryEtag: string | null;
    };
    assert.equal(afterOverview.summaryEtag, null, "overview balance change must clear summaryEtag");

    // Next /summary poll must NOT send stale W/"summary-150"
    const c3 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c3, "next summary without stale ETag");
    assert.equal(mock.getStats().lastSummaryIfNoneMatch, null);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("fetchSummaryRemote 429 and 503 backoff blocks wallet:panelOpened from bypassing server backoff", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler(1_760_000_000_000, 0.0);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    // 1) /summary returns 429 Retry-After: 120 -> panelOpened must be gated for 120s
    mock.queueSummaryOverrides({ status: 429, retryAfter: "120" });
    const c1 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c1, "summary 429 schedules backoff");
    assert.equal(mock.getStats().summaryCalls, 1);

    scheduler.advance(30_000);
    await worker.request("wallet:panelOpened");
    assert.equal(mock.getStats().overviewCalls, 0, "panelOpened must honor summary 429 Retry-After backoff");

    // Past 120s deadline -> panelOpened resumes /overview
    scheduler.advance(95_000);
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 1, "overview resumes after summary 429 deadline");

    // 2) /summary returns 503 -> exponential backoff blocks subsequent panelOpened even when overview cache expires
    await worker.request("wallet:panelHidden");
    mock.queueSummaryOverrides({ status: 503 });
    const c2 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c2, "summary 503 schedules backoff");

    // Advance 60s (past overviewCacheSec? no, advance 310s so overview TTL expired, still inside 503 backoff 300*2*0.85=510s)
    scheduler.advance(310_000);
    await worker.request("wallet:panelOpened");
    assert.equal(mock.getStats().overviewCalls, 1, "panelOpened must honor summary 503 exponential backoff");
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("non-Asia/Shanghai timezone preserves overview todayYuan during /summary refresh and honors server data.level", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest({
    ...scheduler.overrides,
    getTimezone: () => "America/Los_Angeles",
  });

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    // /overview returns local-TZ todayYuan=2.35 and server-provided level="low" despite balance=50 (> local threshold 10)
    mock.setBalance(50.0);
    mock.setOverviewTodayYuan(2.35);
    mock.setOverviewLevelOverride("low");
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 1, "LA overview fetched");

    const afterOv = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(afterOv.balanceYuan, 50.0);
    assert.equal(afterOv.todayYuan, 2.35);
    assert.equal(afterOv.level, "low", "must prefer server-provided data.level over local thresholds");
    const sb1 = [...(worker.host.callsOf("statusBar.update") as Array<{ id?: string; tone?: string }>)].reverse().find(
      (c) => c.id === "tm-balance",
    );
    assert.equal(sb1?.tone, "warning");

    // Background /summary returns Beijing-day todayYuan=19.99, updated balance=48, server level="critical"
    mock.setBalance(48.0);
    mock.setSummaryTodayYuan(19.99);
    mock.setSummaryLevelOverride("critical");
    const c1 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c1, "LA summary fetched");

    const afterSum = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(afterSum.balanceYuan, 48.0, "balanceYuan updates from /summary");
    assert.equal(afterSum.todayYuan, 2.35, "non-Asia/Shanghai must NOT overwrite overview todayYuan with /summary Beijing todayYuan");
    assert.equal(afterSum.level, "critical", "must prefer server-provided data.level from /summary");
    const sb2 = [...(worker.host.callsOf("statusBar.update") as Array<{ id?: string; tone?: string }>)].reverse().find(
      (c) => c.id === "tm-balance",
    );
    assert.equal(sb2?.tone, "danger");

    // When server omits level (null/undefined), client falls back to local threshold calculation
    mock.setBalance(5.0);
    mock.setSummaryLevelOverride(null);
    const c2 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c2, "summary without level falls back locally");
    const afterFallback = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(afterFallback.level, "low", "omitted data.level falls back to local thresholds");
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

const MINIMAL_PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);

function createTestEd25519Keypair(): { keyId: string; publicKeySpkiB64: string; privateKeyPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return {
    keyId: "k1",
    publicKeySpkiB64: (publicKey as Uint8Array as { toString(enc: "base64"): string }).toString("base64"),
    privateKeyPem: String(privateKey),
  };
}

interface BuildTestBundleOptions {
  version?: string;
  minOrca?: string;
  manifestOverrides?: Record<string, unknown>;
  manifestUtf8Bom?: boolean;
  workerCodeOverride?: string;
  extraFiles?: Array<{ path: string; bytes: Uint8Array; rawBase64?: string; sizeOverride?: number; sha256Override?: string }>;
  iconBytes?: Uint8Array;
}

function buildSignedTestBundle(
  privateKeyPem: string,
  opts: BuildTestBundleOptions = {},
): {
  gzBytes: Uint8Array;
  sha256: string;
  size: number;
  signature: string;
  version: string;
  minOrca: string;
} {
  const version = opts.version ?? "1.3.0";
  const minOrca = opts.minOrca ?? "1.4.300";
  const manifestObj: Record<string, unknown> = {
    manifestVersion: 2,
    execution: "trusted-worker",
    id: "wallet",
    name: "Token Matrix 钱包",
    version,
    icon: "assets/icon.png",
    engines: { orca: `>=${minOrca}` },
    pluginApi: 1,
    main: "src/worker.ts",
    capabilities: [
      { kind: "storage:own" },
      { kind: "settings:own" },
      { kind: "secrets:own" },
      { kind: "notifications:show" },
    ],
    contributes: {
      panels: [{ id: "wallet", title: "Token Matrix 钱包", entry: "src/panel.html", ui: "html" }],
      commands: [{ id: "wallet.refresh", title: "Refresh" }],
    },
    ...(opts.manifestOverrides ?? {}),
  };

  let manifestBytes = Buffer.from(JSON.stringify(manifestObj, null, 2), "utf8");
  if (opts.manifestUtf8Bom) {
    manifestBytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), manifestBytes]);
  }
  const workerBytes = Buffer.from(
    opts.workerCodeOverride ?? `const PLUGIN_VERSION = "${version}";\nexport default async function activate() {}\n`,
    "utf8",
  );
  const panelBytes = Buffer.from("<!doctype html><html><body>ok</body></html>", "utf8");
  const iconBytes = opts.iconBytes ?? MINIMAL_PNG_BYTES;

  const baseFiles: Array<{
    path: string;
    bytes: Uint8Array;
    rawBase64?: string;
    sizeOverride?: number;
    sha256Override?: string;
  }> = [
    { path: "assets/icon.png", bytes: iconBytes },
    { path: "orca-plugin.json", bytes: manifestBytes },
    { path: "src/panel.html", bytes: panelBytes },
    { path: "src/worker.ts", bytes: workerBytes },
    ...(opts.extraFiles ?? []),
  ];

  const bundleObj = {
    schemaVersion: 1,
    pluginId: "wallet",
    version,
    minOrca,
    publishedAt: "2026-12-20T17:30:00.000Z",
    files: baseFiles.map((f) => ({
      path: f.path,
      size: f.sizeOverride ?? f.bytes.byteLength,
      sha256: f.sha256Override ?? updaterMod.sha256Hex(f.bytes),
      base64: f.rawBase64 ?? Buffer.from(f.bytes).toString("base64"),
    })),
  };

  const gzBytes = zlib.gzipSync(Buffer.from(JSON.stringify(bundleObj), "utf8"));
  const sha256 = updaterMod.sha256Hex(gzBytes);
  const size = gzBytes.byteLength;
  const payload = Buffer.from(updaterMod.buildBundleSigningPayload(version, sha256, size), "utf8");
  const privKey = crypto.createPrivateKey({ key: privateKeyPem, format: "pem", type: "pkcs8" });
  const signature = crypto.sign(null, payload, privKey).toString("base64");

  return { gzBytes, sha256, size, signature, version, minOrca };
}

test("strict stable SemVer, Orca prerelease-below-release engine range, URL allowlist, and SSRF IP guard", () => {
  // Strict stable SemVer rejects prereleases, v-prefixes, leading zeros, extra segments
  assert.equal(workerMod.isNewerSemver("1.3.0", "1.2.0"), true);
  assert.equal(workerMod.isNewerSemver("1.3.0-rc.1", "1.2.0"), false);
  assert.equal(workerMod.isNewerSemver("v1.3.0", "1.2.0"), false);
  assert.equal(workerMod.isNewerSemver("01.3.0", "1.2.0"), false);
  assert.equal(workerMod.isNewerSemver("1.3.0.1", "1.2.0"), false);

  // Orca prerelease-below-release semantics
  assert.equal(updaterMod.satisfiesOrcaEngineRange("1.4.300", "1.4.300"), true);
  assert.equal(updaterMod.satisfiesOrcaEngineRange("1.4.300", ">=1.4.300"), true);
  assert.equal(updaterMod.satisfiesOrcaEngineRange("1.4.300-beta.1", "1.4.300"), false);
  assert.equal(updaterMod.satisfiesOrcaEngineRange("1.4.301-alpha.1", "1.4.300"), true);
  assert.equal(updaterMod.satisfiesOrcaEngineRange("1.4.299", "1.4.300"), false);
  assert.equal(updaterMod.satisfiesOrcaEngineRange("1.4.300+20261220", "1.4.300"), true);
  assert.equal(updaterMod.satisfiesOrcaEngineRange("not-a-version", "1.4.300"), false);
  assert.equal(updaterMod.parseOrcaCliVersion("orca 1.4.300-beta.2\n"), "1.4.300-beta.2");

  // Bundle host allowlist
  assert.equal(
    updaterMod.isAllowedBundleUrl("https://www.token-matrix.com/api/downloads/orca-wallet/bundle/1.3.0"),
    true,
  );
  assert.equal(
    updaterMod.isAllowedBundleUrl("https://bucket-123.cos.ap-shanghai.myqcloud.com/orca-wallet/1.3.0/a.gz"),
    true,
  );
  assert.equal(
    updaterMod.isAllowedBundleUrl(
      "https://github.com/jasonmao-msj/token-matrix-orca-wallet/releases/download/v1.3.0/orca-wallet-1.3.0.bundle.json.gz",
    ),
    true,
  );
  assert.equal(
    updaterMod.isAllowedBundleUrl("https://objects.githubusercontent.com/github-production-release-asset/1"),
    true,
  );
  assert.equal(
    updaterMod.isAllowedBundleUrl("https://release-assets.githubusercontent.com/asset/1"),
    true,
  );
  assert.equal(
    updaterMod.isAllowedBundleUrl("https://github.com/attacker/other-repo/releases/download/v1.0.0/x.gz"),
    false,
  );
  assert.equal(updaterMod.isAllowedBundleUrl("http://www.token-matrix.com/bundle.gz"), false);
  assert.equal(updaterMod.isAllowedBundleUrl("https://evil.example.com/bundle.gz"), false);
  assert.equal(updaterMod.isAllowedBundleUrl("https://user:pass@www.token-matrix.com/bundle.gz"), false);

  // SSRF private/reserved IPv4 & IPv6 detection
  for (const blocked of [
    "127.0.0.1",
    "10.0.0.1",
    "172.16.5.1",
    "192.168.1.10",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "::1",
    "::",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::127.0.0.1",
  ]) {
    assert.equal(updaterMod.isPrivateOrReservedIp(blocked), true, `expected ${blocked} to be blocked`);
  }
  for (const allowed of ["1.1.1.1", "8.8.8.8", "124.156.10.20", "2606:4700:4700::1111"]) {
    assert.equal(updaterMod.isPrivateOrReservedIp(allowed), false, `expected ${allowed} to be public`);
  }
});

test("downloadVerifiedBundle enforces Ed25519 signing, pinned origin, manual redirects, SSRF DNS, wire cap, and gzip bomb cap", async () => {
  const keys = createTestEd25519Keypair();
  const validBundle = buildSignedTestBundle(keys.privateKeyPem, { version: "1.3.0" });

  let mode:
    | "ok_redirect"
    | "tamper_bytes"
    | "evil_redirect"
    | "redirect_loop"
    | "oversize_wire"
    | "gzip_bomb" = "ok_redirect";
  let lastAuthHeader: string | undefined = undefined;
  let lastCookieHeader: string | undefined = undefined;

  const bombPayload = zlib.gzipSync(Buffer.from("0".repeat(2 * 1024 * 1024 + 4096), "utf8"));
  const bombSha = updaterMod.sha256Hex(bombPayload);
  const bombSig = crypto
    .sign(
      null,
      Buffer.from(updaterMod.buildBundleSigningPayload("1.3.0", bombSha, bombPayload.byteLength), "utf8"),
      crypto.createPrivateKey({ key: keys.privateKeyPem, format: "pem", type: "pkcs8" }),
    )
    .toString("base64");

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const headers = readRequestHeaders(req);
    lastAuthHeader = headers.authorization;
    lastCookieHeader = headers.cookie;

    if (reqUrl.pathname === "/api/downloads/orca-wallet/bundle/1.3.0") {
      if (mode === "ok_redirect") {
        res.writeHead(302, { location: "/cos/orca-wallet-1.3.0.bundle.json.gz" });
        res.end();
        return;
      }
      if (mode === "evil_redirect") {
        res.writeHead(302, { location: "https://evil.example.com/bundle.gz" });
        res.end();
        return;
      }
      if (mode === "redirect_loop") {
        res.writeHead(302, { location: "/api/downloads/orca-wallet/bundle/1.3.0" });
        res.end();
        return;
      }
      if (mode === "tamper_bytes") {
        const tampered = Buffer.from(validBundle.gzBytes);
        tampered[tampered.byteLength - 1] = tampered[tampered.byteLength - 1]! ^ 0xff;
        res.writeHead(200, { "content-type": "application/gzip" });
        res.end(tampered);
        return;
      }
      if (mode === "oversize_wire") {
        res.writeHead(200, { "content-type": "application/gzip" });
        res.end(Buffer.from(new Uint8Array(updaterMod.MAX_BUNDLE_COMPRESSED_BYTES + 128)));
        return;
      }
      if (mode === "gzip_bomb") {
        res.writeHead(200, { "content-type": "application/gzip" });
        res.end(bombPayload);
        return;
      }
    }

    if (reqUrl.pathname === "/cos/orca-wallet-1.3.0.bundle.json.gz") {
      res.writeHead(200, { "content-type": "application/gzip" });
      res.end(validBundle.gzBytes);
      return;
    }

    res.writeHead(404);
    res.end("Not Found");
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const origin = `http://127.0.0.1:${getServerPort(server)}`;

  try {
    updaterMod.setUpdaterOverridesForTest({
      trustedSigningKeys: { [keys.keyId]: keys.publicKeySpkiB64 },
      updateOrigin: origin,
      allowLoopbackHttp: true,
    });

    // 1) Valid signed bundle through 302 redirect succeeds with zero auth/cookie headers
    mode = "ok_redirect";
    const verified = await updaterMod.downloadVerifiedBundle({
      expectedVersion: "1.3.0",
      expectedSha256: validBundle.sha256,
      expectedSize: validBundle.size,
      signatureKeyId: "k1",
      signature: validBundle.signature,
      apiOrigin: origin,
    });
    assert.equal(verified.version, "1.3.0");
    assert.equal(verified.files.length, 4);
    assert.equal(lastAuthHeader, undefined, "bundle download must send zero Authorization header");
    assert.equal(lastCookieHeader, undefined, "bundle download must send zero Cookie header");

    // 2) Pinned origin lock: mismatched apiOrigin immediately rejected
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: validBundle.sha256,
          expectedSize: validBundle.size,
          signatureKeyId: "k1",
          signature: validBundle.signature,
          apiOrigin: "https://rogue.example.com",
        }),
      /update_origin_mismatch/,
    );

    // 3) Signature tampering & unknown keyId rejected
    const badSig = Buffer.from(validBundle.signature, "base64");
    badSig[0] = badSig[0]! ^ 0xff;
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: validBundle.sha256,
          expectedSize: validBundle.size,
          signatureKeyId: "k1",
          signature: badSig.toString("base64"),
          apiOrigin: origin,
        }),
      /bundle_signature_invalid/,
    );
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: validBundle.sha256,
          expectedSize: validBundle.size,
          signatureKeyId: "k99",
          signature: validBundle.signature,
          apiOrigin: origin,
        }),
      /bundle_signature_invalid/,
    );

    // 4) Byte tampering rejected by sha256 check
    mode = "tamper_bytes";
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: validBundle.sha256,
          expectedSize: validBundle.size,
          signatureKeyId: "k1",
          signature: validBundle.signature,
          apiOrigin: origin,
        }),
      /bundle_sha256_mismatch/,
    );

    // 5) Manual redirect to disallowed host rejected
    mode = "evil_redirect";
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: validBundle.sha256,
          expectedSize: validBundle.size,
          signatureKeyId: "k1",
          signature: validBundle.signature,
          apiOrigin: origin,
        }),
      /bundle_url_not_allowed/,
    );

    // 6) > 3 redirect hops rejected
    mode = "redirect_loop";
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: validBundle.sha256,
          expectedSize: validBundle.size,
          signatureKeyId: "k1",
          signature: validBundle.signature,
          apiOrigin: origin,
        }),
      /bundle_too_many_redirects/,
    );

    // 7) Streaming wire size cap (> 512 KiB) rejected
    mode = "oversize_wire";
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: validBundle.sha256,
          signatureKeyId: "k1",
          signature: validBundle.signature,
          apiOrigin: origin,
        }),
      /bundle_wire_too_large/,
    );

    // 8) Streaming gunzip 2 MiB bomb cap rejected even with valid signature!
    mode = "gzip_bomb";
    assert.ok(bombPayload.byteLength < 10_000, "gzip bomb should be tiny on wire");
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: bombSha,
          expectedSize: bombPayload.byteLength,
          signatureKeyId: "k1",
          signature: bombSig,
          apiOrigin: origin,
        }),
      /bundle_uncompressed_too_large/,
    );

    // 9) DNS private-IP SSRF guard blocks allowlisted HTTPS host resolving to 169.254.169.254
    updaterMod.setUpdaterOverridesForTest({
      trustedSigningKeys: { [keys.keyId]: keys.publicKeySpkiB64 },
      updateOrigin: "https://www.token-matrix.com",
      allowLoopbackHttp: false,
      dnsLookup: async () => [{ address: "169.254.169.254", family: 4 }],
    });
    await assert.rejects(
      () =>
        updaterMod.downloadVerifiedBundle({
          expectedVersion: "1.3.0",
          expectedSha256: validBundle.sha256,
          expectedSize: validBundle.size,
          signatureKeyId: "k1",
          signature: validBundle.signature,
          apiOrigin: "https://www.token-matrix.com",
        }),
      /ssrf_blocked_dns/,
    );
  } finally {
    updaterMod.setUpdaterOverridesForTest(null);
    server.close();
  }
});

test("validateBundleJson rejects structural violations, case collisions, BOM, bad PNG, capability drift, and version lockstep mismatch", async () => {
  const keys = createTestEd25519Keypair();

  const unzipAndValidate = async (opts: BuildTestBundleOptions) => {
    const built = buildSignedTestBundle(keys.privateKeyPem, opts);
    const uncompressed = await updaterMod.gunzipWithLimit(built.gzBytes);
    return updaterMod.validateBundleJson(uncompressed, built.version, {
      sha256: built.sha256,
      compressedSize: built.size,
    });
  };

  // Path traversal & disallowed paths
  await assert.rejects(
    () => unzipAndValidate({ extraFiles: [{ path: "../escape.ts", bytes: Buffer.from("x", "utf8") }] }),
    /bundle_disallowed_path/,
  );
  await assert.rejects(
    () => unzipAndValidate({ extraFiles: [{ path: "src/.hidden.ts", bytes: Buffer.from("x", "utf8") }] }),
    /bundle_disallowed_path/,
  );
  await assert.rejects(
    () => unzipAndValidate({ extraFiles: [{ path: "src/CON.ts", bytes: Buffer.from("x", "utf8") }] }),
    /bundle_disallowed_path/,
  );
  await assert.rejects(
    () => unzipAndValidate({ extraFiles: [{ path: "src/__proto__.ts", bytes: Buffer.from("x", "utf8") }] }),
    /bundle_disallowed_path/,
  );

  // Case-insensitive collision
  await assert.rejects(
    () =>
      unzipAndValidate({
        extraFiles: [
          { path: "src/Helper.ts", bytes: Buffer.from("export const a = 1;", "utf8") },
          { path: "src/helper.ts", bytes: Buffer.from("export const a = 2;", "utf8") },
        ],
      }),
    /bundle_duplicate_path/,
  );

  // UTF-8 BOM on orca-plugin.json
  await assert.rejects(
    () => unzipAndValidate({ manifestUtf8Bom: true }),
    /bundle_manifest_utf8_bom/,
  );

  // Bad PNG magic bytes
  await assert.rejects(
    () => unzipAndValidate({ iconBytes: Buffer.from("not-a-png-file", "utf8") }),
    /bundle_invalid_png_magic/,
  );

  // Capability drift & forbidden contributes
  await assert.rejects(
    () =>
      unzipAndValidate({
        manifestOverrides: {
          capabilities: [{ kind: "storage:own" }, { kind: "shell:exec" }],
        },
      }),
    /bundle_manifest_disallowed_capability/,
  );
  await assert.rejects(
    () =>
      unzipAndValidate({
        manifestOverrides: {
          contributes: {
            panels: [{ id: "wallet", title: "W", entry: "src/panel.html", ui: "html" }],
            hooks: [{ event: "beforeSave" }],
          },
        },
      }),
    /bundle_manifest_forbidden_contributes/,
  );
  await assert.rejects(
    () =>
      unzipAndValidate({
        manifestOverrides: {
          contributes: {
            panels: [{ id: "wallet", title: "W", entry: "src/panel.html", ui: "html" }],
            commands: [{ id: "wallet.refresh", title: "R", replaces: "orca.refresh" }],
          },
        },
      }),
    /bundle_manifest_command_replaces_forbidden/,
  );

  // 3-way version lockstep mismatch in src/worker.ts
  await assert.rejects(
    () => unzipAndValidate({ workerCodeOverride: 'const PLUGIN_VERSION = "1.2.0";\n' }),
    /bundle_worker_version_lockstep_failed/,
  );

  // Non-canonical base64 padding bits
  await assert.rejects(
    () =>
      unzipAndValidate({
        extraFiles: [{ path: "src/pad.ts", bytes: Buffer.from("a", "utf8"), rawBase64: "YR==" }],
      }),
    /bundle_non_canonical_base64/,
  );
});

test("stageAndSwapPluginDir enforces .update.lock, symlink rejection, stale cleanup, Windows EPERM retry, and step-2 rollback", async () => {
  const keys = createTestEd25519Keypair();
  const builtV13 = buildSignedTestBundle(keys.privateKeyPem, { version: "1.3.0" });
  const verifiedV13 = updaterMod.validateBundleJson(
    await updaterMod.gunzipWithLimit(builtV13.gzBytes),
    "1.3.0",
    { sha256: builtV13.sha256, compressedSize: builtV13.size },
  );

  const tmpRoot = path.join(os.tmpdir(), `tm-swap-test-${crypto.randomBytes(6).toString("hex")}`);
  const baseDir = path.join(tmpRoot, "orca-wallet-plugin");
  const currentDir = path.join(baseDir, "current");
  fs.mkdirSync(currentDir, { recursive: true });
  fs.writeFileSync(path.join(currentDir, "marker.txt"), "v1.2.0-old", "utf8");

  let fakeNow = 1_760_000_000_000;
  try {
    // 1) Active fresh .update.lock blocks concurrent update
    const lockPath = path.join(baseDir, ".update.lock");
    fs.writeFileSync(
      lockPath,
      JSON.stringify({ pid: process.pid, owner: "installer", startedAtMs: fakeNow - 10_000 }),
      "utf8",
    );
    updaterMod.setUpdaterOverridesForTest({
      pluginBaseDir: baseDir,
      now: () => fakeNow,
      sleep: async () => {},
    });
    await assert.rejects(() => updaterMod.stageAndSwapPluginDir(verifiedV13), /update_lock_busy/);

    // 2) Stale .update.lock (> 120s) is reclaimed, stale .staging-* (> 5m) is swept, and EPERM retries succeed
    fs.writeFileSync(
      lockPath,
      JSON.stringify({ pid: process.pid, owner: "installer", startedAtMs: fakeNow - 180_000 }),
      "utf8",
    );
    const staleStaging = path.join(baseDir, ".staging-1.1.0-999-deadbeef");
    fs.mkdirSync(staleStaging, { recursive: true });
    const oldTime = new Date(fakeNow - 10 * 60 * 1000);
    fs.utimesSync(staleStaging, oldTime, oldTime);

    let renameAttempts = 0;
    updaterMod.setUpdaterOverridesForTest({
      pluginBaseDir: baseDir,
      now: () => fakeNow,
      sleep: async () => {},
      renameSync: (from, to) => {
        renameAttempts += 1;
        if (renameAttempts <= 2) {
          const err = new Error("busy") as Error & { code?: string };
          err.code = "EPERM";
          throw err;
        }
        fs.renameSync(from, to);
      },
    });

    await updaterMod.stageAndSwapPluginDir(verifiedV13);
    assert.equal(fs.existsSync(lockPath), false, ".update.lock cleaned up in finally");
    assert.equal(fs.existsSync(staleStaging), false, "stale .staging-* dir swept");
    assert.equal(fs.existsSync(path.join(currentDir, "marker.txt")), false, "old current replaced");
    assert.ok(
      fs.readFileSync(path.join(currentDir, "src", "worker.ts"), "utf8").includes('const PLUGIN_VERSION = "1.3.0";'),
    );

    // 3) Step-2 rename failure triggers mandatory rollback (.backup -> current) so existing version survives!
    fs.writeFileSync(path.join(currentDir, "keep-me.txt"), "v1.3.0-good", "utf8");
    let step = 0;
    updaterMod.setUpdaterOverridesForTest({
      pluginBaseDir: baseDir,
      now: () => fakeNow,
      sleep: async () => {},
      renameSync: (from, to) => {
        // Step 1 (current -> .backup) succeeds; Step 2 (.staging -> current) persistently fails with EBUSY;
        // Rollback (.backup -> current) succeeds!
        if (path.basename(from).startsWith(".staging-")) {
          step += 1;
          const err = new Error("locked") as Error & { code?: string };
          err.code = "EBUSY";
          throw err;
        }
        fs.renameSync(from, to);
      },
    });
    await assert.rejects(() => updaterMod.stageAndSwapPluginDir(verifiedV13), /locked/);
    assert.ok(step >= 1);
    assert.equal(
      fs.readFileSync(path.join(currentDir, "keep-me.txt"), "utf8"),
      "v1.3.0-good",
      "rollback must restore previous current/ directory intact",
    );
    assert.equal(fs.existsSync(lockPath), false, "lock released even after rollback");

    // 4) Symlink at current/ is rejected
    const symlinkTarget = path.join(tmpRoot, "real-elsewhere");
    fs.mkdirSync(symlinkTarget, { recursive: true });
    fs.rmSync(currentDir, { recursive: true, force: true });
    fs.symlinkSync(symlinkTarget, currentDir);
    updaterMod.setUpdaterOverridesForTest({
      pluginBaseDir: baseDir,
      now: () => fakeNow,
      sleep: async () => {},
    });
    await assert.rejects(() => updaterMod.stageAndSwapPluginDir(verifiedV13), /unsafe_symlink/);
  } finally {
    updaterMod.setUpdaterOverridesForTest(null);
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("resolveLocalOrcaCli skips GUI Orca.exe next to resources/app.asar and prefers execPath-relative CLI", () => {
  const tmpRoot = path.join(os.tmpdir(), `tm-cli-test-${crypto.randomBytes(6).toString("hex")}`);
  try {
    // Windows layout: <app>/Orca.exe (GUI alongside resources/app.asar) vs <app>/resources/bin/orca.exe (CLI)
    const winRoot = path.join(tmpRoot, "win-orca");
    fs.mkdirSync(path.join(winRoot, "resources", "bin"), { recursive: true });
    const guiExe = path.join(winRoot, "orca.exe");
    const cliExe = path.join(winRoot, "resources", "bin", "orca.exe");
    fs.writeFileSync(guiExe, "gui", "utf8");
    fs.writeFileSync(path.join(winRoot, "resources", "app.asar"), "asar", "utf8");
    fs.writeFileSync(cliExe, "cli", "utf8");

    assert.equal(updaterMod.isGuiOrcaBinary(guiExe), true);
    assert.equal(updaterMod.isGuiOrcaBinary(cliExe), false);

    const resolvedWin = updaterMod.resolveLocalOrcaCli({
      platform: "win32",
      cwd: tmpRoot,
      execPath: guiExe,
      env: { PATH: winRoot, LOCALAPPDATA: tmpRoot, ProgramFiles: tmpRoot },
      homedir: tmpRoot,
    });
    assert.equal(resolvedWin?.command, cliExe);
    assert.deepEqual(resolvedWin?.prefixArgs, []);

    // Windows .cmd wrapper resolution via ComSpec
    const winCmdDir = path.join(tmpRoot, "win-cmd");
    fs.mkdirSync(winCmdDir, { recursive: true });
    const cliCmd = path.join(winCmdDir, "orca.cmd");
    fs.writeFileSync(cliCmd, "@echo off\r\n", "utf8");
    const resolvedWinCmd = updaterMod.resolveLocalOrcaCli({
      platform: "win32",
      cwd: tmpRoot,
      execPath: path.join(tmpRoot, "node.exe"),
      env: {
        PATH: winCmdDir,
        LOCALAPPDATA: tmpRoot,
        ProgramFiles: tmpRoot,
        ComSpec: "C:\\Windows\\System32\\cmd.exe",
      },
      homedir: tmpRoot,
      includeSystemPaths: false,
    });
    assert.equal(resolvedWinCmd?.command, "C:\\Windows\\System32\\cmd.exe");
    assert.deepEqual(resolvedWinCmd?.prefixArgs, ["/d", "/s", "/c", cliCmd]);

    // macOS layout: Orca.app/Contents/MacOS/Orca (GUI) vs Orca.app/Contents/Resources/bin/orca (CLI)
    const macApp = path.join(tmpRoot, "Orca.app");
    const macGui = path.join(macApp, "Contents", "MacOS", "Orca");
    const macCli = path.join(macApp, "Contents", "Resources", "bin", "orca");
    fs.mkdirSync(path.dirname(macGui), { recursive: true });
    fs.mkdirSync(path.dirname(macCli), { recursive: true });
    fs.writeFileSync(macGui, "gui", "utf8");
    fs.writeFileSync(macCli, "#!/usr/bin/env bash\necho 1.4.314\n", "utf8");

    const macGuiLink = path.join(tmpRoot, "orca-gui-link");
    fs.symlinkSync(macGui, macGuiLink);
    assert.equal(updaterMod.isGuiOrcaBinary(macGui), true);
    assert.equal(updaterMod.isGuiOrcaBinary(macGuiLink), true);
    assert.equal(updaterMod.isGuiOrcaBinary(macCli), false);

    const resolvedMac = updaterMod.resolveLocalOrcaCli({
      platform: "darwin",
      cwd: tmpRoot,
      execPath: macGui,
      env: { PATH: path.dirname(macGui) },
      homedir: tmpRoot,
      includeSystemPaths: false,
    });
    assert.equal(resolvedMac?.command, macCli);
    assert.deepEqual(resolvedMac?.prefixArgs, []);

    // macOS homedir ~/Applications/Orca.app & PATH fallback
    const macHome = path.join(tmpRoot, "mac-home");
    const macUserCli = path.join(
      macHome,
      "Applications",
      "Orca.app",
      "Contents",
      "Resources",
      "bin",
      "orca",
    );
    fs.mkdirSync(path.dirname(macUserCli), { recursive: true });
    fs.writeFileSync(macUserCli, "#!/usr/bin/env bash\necho 1.4.314\n", "utf8");
    const resolvedMacHome = updaterMod.resolveLocalOrcaCli({
      platform: "darwin",
      cwd: macHome,
      execPath: path.join(macHome, "node"),
      env: { PATH: "" },
      homedir: macHome,
      includeSystemPaths: false,
    });
    assert.equal(resolvedMacHome?.command, macUserCli);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("isGnomeScreenReaderOrca detects /usr/bin/orca, Python shebangs, and GNOME markers while allowing native ELF and StablyAI CLIs", () => {
  const tmpRoot = path.join(os.tmpdir(), `tm-gnome-test-${crypto.randomBytes(6).toString("hex")}`);
  fs.mkdirSync(tmpRoot, { recursive: true });
  try {
    // Distro `/usr/bin/orca` fails closed unless unmistakably ELF
    assert.equal(updaterMod.isGnomeScreenReaderOrca("/usr/bin/orca"), true);

    const pyDirect = path.join(tmpRoot, "orca-py-direct");
    fs.writeFileSync(pyDirect, "#!/usr/bin/python3\nfrom orca import orca\norca.main()\n", "utf8");
    assert.equal(updaterMod.isGnomeScreenReaderOrca(pyDirect), true);

    const pyEnv = path.join(tmpRoot, "orca-py-env");
    fs.writeFileSync(pyEnv, "#!/usr/bin/env python3\nimport pyatspi\n", "utf8");
    assert.equal(updaterMod.isGnomeScreenReaderOrca(pyEnv), true);

    const shWrapperOrcaModule = path.join(tmpRoot, "orca-sh-module");
    fs.writeFileSync(shWrapperOrcaModule, "#!/bin/sh\nexec python3 -m orca.orca \"$@\"\n", "utf8");
    assert.equal(updaterMod.isGnomeScreenReaderOrca(shWrapperOrcaModule), true);

    const shWrapperScreenReader = path.join(tmpRoot, "orca-sh-sr");
    fs.writeFileSync(
      shWrapperScreenReader,
      "#!/bin/sh\n# GNOME Screen Reader launcher\nexec /usr/libexec/orca \"$@\"\n",
      "utf8",
    );
    assert.equal(updaterMod.isGnomeScreenReaderOrca(shWrapperScreenReader), true);

    const elfBinary = path.join(tmpRoot, "orca-elf");
    fs.writeFileSync(
      elfBinary,
      Buffer.concat([
        Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
        Buffer.from("stablyai-orca-cli screen reader binary"),
      ]),
    );
    assert.equal(updaterMod.isGnomeScreenReaderOrca(elfBinary), false);

    const bashCli = path.join(tmpRoot, "orca-ide-bash");
    fs.writeFileSync(
      bashCli,
      "#!/usr/bin/env bash\nset -euo pipefail\nELECTRON_RUN_AS_NODE=1 exec \"$ELECTRON\" \"$CLI\" \"$@\"\n",
      "utf8",
    );
    assert.equal(updaterMod.isGnomeScreenReaderOrca(bashCli), false);

    const nodeCli = path.join(tmpRoot, "orca-ide-node");
    fs.writeFileSync(nodeCli, "#!/usr/bin/env node\nconsole.log('1.4.314');\n", "utf8");
    assert.equal(updaterMod.isGnomeScreenReaderOrca(nodeCli), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("resolveLocalOrcaCli on Linux prioritizes orca-ide (resources/bin, ~/.local/bin, PATH), skips GNOME Screen Reader, and returns null when only GNOME exists", () => {
  const tmpRoot = path.join(os.tmpdir(), `tm-linux-cli-${crypto.randomBytes(6).toString("hex")}`);
  fs.mkdirSync(tmpRoot, { recursive: true });
  try {
    const home = path.join(tmpRoot, "home");
    const gnomeBinDir = path.join(tmpRoot, "usr-bin");
    const customPathDir = path.join(tmpRoot, "custom-bin");
    const appRoot = path.join(tmpRoot, "orca-unpacked", "squashfs-root");
    fs.mkdirSync(home, { recursive: true });
    fs.mkdirSync(gnomeBinDir, { recursive: true });
    fs.mkdirSync(customPathDir, { recursive: true });
    fs.mkdirSync(path.join(appRoot, "resources", "bin"), { recursive: true });
    fs.mkdirSync(path.join(appRoot, "bin"), { recursive: true });

    // 1) Candidate list contract: `orca-ide` precedes legacy `orca`, includes standard Linux paths,
    //    and NEVER hardcodes `/usr/bin/orca` or `/bin/orca` even when cwd/execPath walk near `/` or `/usr`.
    const cands = updaterMod.listLocalOrcaCliCandidates({
      platform: "linux",
      cwd: "/home/demo/project",
      execPath: "/usr/bin/node",
      env: { PATH: customPathDir },
      homedir: home,
    });
    assert.equal(cands.includes("/usr/bin/orca"), false, "Linux candidates must never hardcode /usr/bin/orca");
    assert.equal(cands.includes("/bin/orca"), false, "Linux runtime-relative walk must never probe /bin/orca");
    assert.ok(cands.includes(path.join(home, ".local", "bin", "orca-ide")));
    assert.ok(cands.includes("/usr/local/bin/orca-ide"));
    assert.ok(cands.includes("/usr/bin/orca-ide"));
    assert.ok(cands.includes("/opt/Orca/resources/bin/orca-ide"));
    const pathIdeIdx = cands.indexOf(path.join(customPathDir, "orca-ide"));
    const legacyLocalIdx = cands.indexOf(path.join(home, ".local", "bin", "orca"));
    assert.ok(pathIdeIdx >= 0 && legacyLocalIdx > pathIdeIdx, "all orca-ide candidates must precede legacy orca");

    // Seed GNOME Screen Reader at the front of PATH
    const gnomeOrca = path.join(gnomeBinDir, "orca");
    fs.writeFileSync(
      gnomeOrca,
      "#!/usr/bin/python3\n# Orca Screen Reader 46.1\nfrom orca import orca\nsys.exit(orca.main())\n",
      "utf8",
    );

    // Seed GUI Electron binary & AppRun alongside resources/app.asar, plus AppImage symlink
    const appGui = path.join(appRoot, "orca");
    const appRun = path.join(appRoot, "AppRun");
    const appImage = path.join(tmpRoot, "Orca.AppImage");
    const appImageLink = path.join(home, ".local", "bin", "orca");
    fs.mkdirSync(path.dirname(appImageLink), { recursive: true });
    fs.writeFileSync(path.join(appRoot, "resources", "app.asar"), "asar", "utf8");
    fs.writeFileSync(appGui, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]));
    fs.writeFileSync(appRun, "#!/bin/sh\nexec ./orca\n", "utf8");
    fs.writeFileSync(appImage, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]));
    fs.symlinkSync(appImage, appImageLink);

    assert.equal(updaterMod.isGuiOrcaBinary(appGui), true);
    assert.equal(updaterMod.isGuiOrcaBinary(appRun), true);
    assert.equal(updaterMod.isGuiOrcaBinary(appImageLink), true);

    // 2) Only GNOME Screen Reader + GUI binaries present -> must return null (never execute GNOME or GUI)
    const onlyGnome = updaterMod.resolveLocalOrcaCli({
      platform: "linux",
      cwd: home,
      execPath: appGui,
      env: { PATH: `${appRoot}:${gnomeBinDir}:${customPathDir}` },
      homedir: home,
      includeSystemPaths: false,
    });
    assert.equal(onlyGnome, null, "must return null when only GNOME Screen Reader and GUI binaries exist");

    // 3) Only GNOME Screen Reader earlier in PATH + real native legacy `orca` later in PATH -> skips GNOME, hits native `orca`
    const nativeLegacyOrca = path.join(customPathDir, "orca");
    fs.writeFileSync(
      nativeLegacyOrca,
      Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
    );
    const resolvedLegacy = updaterMod.resolveLocalOrcaCli({
      platform: "linux",
      cwd: home,
      execPath: "/usr/bin/node",
      env: { PATH: `${gnomeBinDir}:${customPathDir}` },
      homedir: home,
      includeSystemPaths: false,
    });
    assert.equal(resolvedLegacy?.command, nativeLegacyOrca);

    // 4) `orca-ide` later in PATH beats earlier GNOME `orca` and even native `orca` in PATH
    const pathOrcaIde = path.join(customPathDir, "orca-ide");
    fs.writeFileSync(pathOrcaIde, "#!/usr/bin/env bash\necho 1.4.314\n", "utf8");
    const resolvedPathIde = updaterMod.resolveLocalOrcaCli({
      platform: "linux",
      cwd: home,
      execPath: "/usr/bin/node",
      env: { PATH: `${gnomeBinDir}:${customPathDir}` },
      homedir: home,
      includeSystemPaths: false,
    });
    assert.equal(resolvedPathIde?.command, pathOrcaIde);

    // 5) `~/.local/bin/orca-ide` beats `PATH/orca-ide`
    const localBinIde = path.join(home, ".local", "bin", "orca-ide");
    fs.writeFileSync(localBinIde, "#!/usr/bin/env bash\necho 1.4.314\n", "utf8");
    const resolvedLocalBinIde = updaterMod.resolveLocalOrcaCli({
      platform: "linux",
      cwd: home,
      execPath: "/usr/bin/node",
      env: { PATH: `${gnomeBinDir}:${customPathDir}` },
      homedir: home,
      includeSystemPaths: false,
    });
    assert.equal(resolvedLocalBinIde?.command, localBinIde);

    // 6) Runtime-relative `bin/orca-ide` and `resources/bin/orca-ide` beat `~/.local/bin/orca-ide`
    const relBinIde = path.join(appRoot, "bin", "orca-ide");
    fs.writeFileSync(relBinIde, "#!/usr/bin/env bash\necho 1.4.314\n", "utf8");
    const resolvedRelBin = updaterMod.resolveLocalOrcaCli({
      platform: "linux",
      cwd: home,
      execPath: appGui,
      env: { PATH: `${gnomeBinDir}:${customPathDir}` },
      homedir: home,
      includeSystemPaths: false,
    });
    assert.equal(resolvedRelBin?.command, relBinIde);

    const relResourcesBinIde = path.join(appRoot, "resources", "bin", "orca-ide");
    fs.writeFileSync(relResourcesBinIde, "#!/usr/bin/env bash\necho 1.4.314\n", "utf8");
    assert.equal(updaterMod.isGuiOrcaBinary(relResourcesBinIde), false);
    const resolvedRelResources = updaterMod.resolveLocalOrcaCli({
      platform: "linux",
      cwd: home,
      execPath: appGui,
      env: { PATH: `${gnomeBinDir}:${customPathDir}` },
      homedir: home,
      includeSystemPaths: false,
    });
    assert.equal(resolvedRelResources?.command, relResourcesBinIde);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("end-to-end Cohort A COS self-update: reconsent gate, minOrca gate, signed swap, detached reload, and pendingUpdate completion", async () => {
  const keys = createTestEd25519Keypair();
  const signedV16 = buildSignedTestBundle(keys.privateKeyPem, { version: "1.6.0", minOrca: "1.5.0" });

  const mock = startMockMatrixServer();
  mock.setCustomRouteHandler((req, res, reqUrl) => {
    if (req.method === "GET" && reqUrl.pathname === "/api/downloads/orca-wallet/bundle/1.6.0") {
      res.writeHead(200, { "content-type": "application/gzip" });
      res.end(signedV16.gzBytes);
      return true;
    }
    return false;
  });
  const origin = await mock.listen();

  const tmpRoot = path.join(os.tmpdir(), `tm-e2e-upd-${crypto.randomBytes(6).toString("hex")}`);
  const baseDir = path.join(tmpRoot, "orca-wallet-plugin");
  const currentDir = path.join(baseDir, "current");
  fs.mkdirSync(currentDir, { recursive: true });
  fs.writeFileSync(path.join(currentDir, "old.txt"), "v1.3.0", "utf8");

  let hostOrcaVerStdout = "Orca 1.4.300\n";
  const spawnedKeys: string[] = [];
  const reloadCallbacks: Array<{ fn: () => void; delayMs: number }> = [];

  try {
    updaterMod.setUpdaterOverridesForTest({
      trustedSigningKeys: { [keys.keyId]: keys.publicKeySpkiB64 },
      updateOrigin: origin,
      allowLoopbackHttp: true,
      pluginBaseDir: baseDir,
      sleep: async () => {},
    });

    // 1) requiresReconsent blocks automatic download & returns status:"reconsent_required"
    mock.setUpdateNotice({
      version: "1.6.0",
      summary: "新增权限版本",
      bundleSha256: signedV16.sha256,
      bundleSize: signedV16.size,
      signatureKeyId: "k1",
      signature: signedV16.signature,
      minOrca: "1.5.0",
      requiresReconsent: true,
    });

    const scheduler1 = createFakeScheduler(1_760_000_000_000, 0.5);
    workerMod.setWorkerRuntimeForTest({
      ...scheduler1.overrides,
      runOrcaCliJson: async (args) => {
        if (args[0] === "--version") return { ok: true, stdout: hostOrcaVerStdout };
        if (args[1] === "list") {
          return {
            ok: true,
            stdout: JSON.stringify({
              ok: true,
              result: {
                plugins: [
                  {
                    pluginKey: "local.wallet",
                    version: "1.3.0",
                    isDev: false,
                    source: { kind: "local-path", reference: currentDir },
                  },
                ],
              },
            }),
          };
        }
        return { ok: false, stdout: "" };
      },
      spawnDetachedOrcaUpdate: (pluginKey) => {
        spawnedKeys.push(pluginKey);
        return true;
      },
      scheduleDetachedReload: (fn, delayMs) => {
        reloadCallbacks.push({ fn, delayMs });
      },
    });

    const worker1 = await mountWorker(workerMod, {
      host: mockHost({
        settings: { apiOrigin: origin },
        secrets: { "wallet.readToken": mock.token },
      }),
    });

    try {
      await worker1.request("wallet:panelOpened");
      await waitFor(() => mock.getStats().overviewCalls === 1, "overview fetched");

      // Lazy --version probe detects Orca 1.4.300 < minOrca 1.5.0 -> updateBlockedReason exposed
      await waitFor(() => {
        return true;
      }, "tick");
      const stBlocked = (await worker1.request("wallet:getState")) as unknown as WalletSummary;
      assert.ok(
        (stBlocked.updateBlockedReason ?? "").includes("1.5.0"),
        `expected updateBlockedReason mentioning 1.5.0, got: ${String(stBlocked.updateBlockedReason)}`,
      );

      const reconsentRes = (await worker1.request("wallet:applyUpdate")) as unknown as ApplyUpdateResult;
      assert.equal(reconsentRes.ok, false);
      assert.equal(reconsentRes.status, "reconsent_required");
      assert.equal(fs.existsSync(path.join(currentDir, "old.txt")), true, "current/ untouched on reconsent");

      // 2) Clear requiresReconsent -> minOrca 1.5.0 still blocks when host is 1.4.300
      mock.setUpdateNotice({
        version: "1.6.0",
        summary: "COS 一键更新",
        bundleSha256: signedV16.sha256,
        bundleSize: signedV16.size,
        signatureKeyId: "k1",
        signature: signedV16.signature,
        minOrca: "1.5.0",
        requiresReconsent: false,
      });
      scheduler1.advance(6_000);
      await worker1.request("wallet:refresh");
      const minOrcaRes = (await worker1.request("wallet:applyUpdate")) as unknown as ApplyUpdateResult;
      assert.equal(minOrcaRes.ok, false);
      assert.equal(minOrcaRes.status, "orca_upgrade_required");
      assert.equal(fs.existsSync(path.join(currentDir, "old.txt")), true, "current/ untouched on minOrca block");
    } finally {
      await worker1.deactivate();
      workerMod.setWorkerRuntimeForTest(null);
    }

    // 3) Compatible host (Orca 1.5.0) -> downloads signed bundle, swaps current/, persists pendingUpdate, schedules detached reload
    hostOrcaVerStdout = "Orca 1.5.0\n";
    const scheduler2 = createFakeScheduler(1_760_000_000_000, 0.5);
    workerMod.setWorkerRuntimeForTest({
      ...scheduler2.overrides,
      runOrcaCliJson: async (args) => {
        if (args[0] === "--version") return { ok: true, stdout: hostOrcaVerStdout };
        if (args[1] === "list") {
          return {
            ok: true,
            stdout: JSON.stringify({
              ok: true,
              result: {
                plugins: [
                  {
                    pluginKey: "local.wallet",
                    version: "1.3.0",
                    isDev: false,
                    source: { kind: "local-path", reference: currentDir },
                  },
                ],
              },
            }),
          };
        }
        return { ok: false, stdout: "" };
      },
      spawnDetachedOrcaUpdate: (pluginKey) => {
        spawnedKeys.push(pluginKey);
        return true;
      },
      scheduleDetachedReload: (fn, delayMs) => {
        reloadCallbacks.push({ fn, delayMs });
      },
    });

    const worker2 = await mountWorker(workerMod, {
      host: mockHost({
        settings: { apiOrigin: origin },
        secrets: { "wallet.readToken": mock.token },
      }),
    });

    try {
      await worker2.request("wallet:panelOpened");
      await waitFor(() => mock.getStats().overviewCalls >= 3, "overview fetched for compatible host");

      // Fire summary poll too so we assert X-Plugin-Version on /summary
      scheduler2.fireActiveTimer();
      await waitFor(() => mock.getStats().summaryCalls >= 1, "summary called");
      assert.equal(mock.getStats().lastSummaryPluginVersion, "1.5.0");

      const applyRes = (await worker2.request("wallet:applyUpdate")) as unknown as ApplyUpdateResult;
      assert.equal(applyRes.ok, true);
      assert.equal(applyRes.status, "applying");
      assert.equal(applyRes.targetVersion, "1.6.0");

      // Second click while applying returns status:"applying" calmly
      const dupRes = (await worker2.request("wallet:applyUpdate")) as unknown as ApplyUpdateResult;
      assert.equal(dupRes.ok, true);
      assert.equal(dupRes.status, "applying");

      // Verify current/ was atomically swapped to v1.6.0
      assert.equal(fs.existsSync(path.join(currentDir, "old.txt")), false);
      assert.ok(
        fs.readFileSync(path.join(currentDir, "src", "worker.ts"), "utf8").includes('const PLUGIN_VERSION = "1.6.0";'),
      );

      // Verify pendingUpdate persisted in orca.storage BEFORE reload
      const storedCache = worker2.host.data().storage["wallet.cache.v1"] as {
        pendingUpdate?: { fromVersion: string; targetVersion: string; startedAtMs: number } | null;
      };
      assert.equal(storedCache.pendingUpdate?.fromVersion, "1.5.0");
      assert.equal(storedCache.pendingUpdate?.targetVersion, "1.6.0");

      // Verify detached reload scheduled after 60ms with hardcoded "local.wallet"
      assert.equal(reloadCallbacks.length, 1);
      assert.equal(reloadCallbacks[0]!.delayMs, 60);
      reloadCallbacks[0]!.fn();
      assert.deepEqual(spawnedKeys, ["local.wallet"]);
    } finally {
      await worker2.deactivate();
      workerMod.setWorkerRuntimeForTest(null);
    }

    // 4) Next activate() with pendingUpdate targetVersion <= PLUGIN_VERSION (1.5.0) surfaces justUpdatedVersion once & clears storage
    const scheduler3 = createFakeScheduler(1_760_000_010_000, 0.5);
    workerMod.setWorkerRuntimeForTest(scheduler3.overrides);
    const worker3 = await mountWorker(workerMod, {
      host: mockHost({
        settings: { apiOrigin: origin },
        secrets: { "wallet.readToken": mock.token },
        storage: {
          "wallet.cache.v1": {
            account: { nickname: "UpdatedUser", maskedEmail: "up***@example.com" },
            balanceYuan: 100,
            todayYuan: 1,
            monthYuan: 10,
            dailyAvgYuan: 1,
            estDays: 100,
            level: "normal",
            models: [],
            config: null,
            handoffApiOrigin: null,
            summaryEtag: null,
            overviewEtag: null,
            masked: false,
            ignoredUpdateVersion: null,
            snoozedUntilMs: 0,
            lastOverviewAtMs: 0,
            lastAlertLevel: "normal",
            pendingUpdate: {
              fromVersion: "1.4.0",
              targetVersion: "1.5.0",
              startedAtMs: 1_760_000_005_000,
            },
          },
        },
      }),
    });

    try {
      const storedAfterActivate = worker3.host.data().storage["wallet.cache.v1"] as {
        pendingUpdate?: unknown;
      };
      assert.equal(storedAfterActivate.pendingUpdate, null, "pendingUpdate cleared on successful activation");

      const firstOpen = (await worker3.request("wallet:panelOpened")) as unknown as WalletSummary;
      assert.equal(firstOpen.justUpdatedVersion, "1.5.0", "remounted panel receives justUpdatedVersion once");

      const secondRead = (await worker3.request("wallet:getState")) as unknown as WalletSummary;
      assert.equal(secondRead.justUpdatedVersion, null, "justUpdatedVersion cleared after panel consumed it");
    } finally {
      await worker3.deactivate();
      workerMod.setWorkerRuntimeForTest(null);
    }
  } finally {
    updaterMod.setUpdaterOverridesForTest(null);
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    mock.close();
  }
});

test("in-place account switch keeps old session on cancel, revokes old token and resets cache on success, and supports wallet:signOut", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const tokenA = "tmo_account_a_initial_1234567890123456";
  const tokenB = "tmo_account_b_switched_123456789012345";
  mock.setActiveToken(tokenA);
  mock.setAccount("AccountA", "al***@example.test");
  mock.setBalance(12.0);
  mock.setUpdateNotice(null);

  const revokedTokens: string[] = [];
  let resolveFirstRevoke: ((tok: string) => void) | null = null;
  const firstRevokeDone = new Promise<string>((resolve) => {
    resolveFirstRevoke = resolve;
  });

  mock.setCustomRouteHandler((req, res, reqUrl) => {
    if ((req.method || "").toUpperCase() === "POST" && reqUrl.pathname === "/api/plugin/oauth/revoke") {
      const auth = String(readRequestHeaders(req).authorization || "");
      const token = auth.replace(/^Bearer\s+/i, "");
      revokedTokens.push(token);
      if (token === tokenA && resolveFirstRevoke) {
        resolveFirstRevoke(token);
        resolveFirstRevoke = null;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ revoked: true }));
      return true;
    }
    return false;
  });

  const scheduler = createFakeScheduler(1_760_000_000_000, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);
  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": tokenA },
    }),
  });

  try {
    const opened = (await worker.request("wallet:refresh")) as unknown as WalletSummary;
    assert.equal(opened.authStatus, "signed_in");
    assert.equal(opened.authFlow, "idle");
    assert.equal(opened.account.nickname, "AccountA");

    // 1. Start in-place account switch, then cancel -> original session stays completely intact
    const started1 = (await worker.request("wallet:startBrowserAuth")) as unknown as StartAuthResult;
    assert.equal(started1.ok, true);
    const waiting1 = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(waiting1.authStatus, "signed_in", "must stay signed in while switching");
    assert.equal(waiting1.authFlow, "waiting");
    assert.equal(waiting1.account.nickname, "AccountA");
    assert.ok(waiting1.authUrl && waiting1.authUrl.includes("redirect_uri="));
    assert.ok(waiting1.authCodeUrl && !waiting1.authCodeUrl.includes("redirect_uri="));

    const cancelled = (await worker.request("wallet:cancelBrowserAuth")) as unknown as WalletSummary;
    assert.equal(cancelled.authStatus, "signed_in");
    assert.equal(cancelled.authFlow, "idle");
    assert.equal(cancelled.account.nickname, "AccountA");
    assert.equal(revokedTokens.length, 0, "cancelling switch must never revoke current token");

    // 2. Start switch again and complete OAuth loopback for AccountB
    const started2 = (await worker.request("wallet:startBrowserAuth")) as unknown as StartAuthResult;
    assert.equal(started2.ok, true);
    const authUrl = new URL(started2.authorizeUrl!);
    const redirectUri = authUrl.searchParams.get("redirect_uri")!;
    const state = authUrl.searchParams.get("state")!;
    const challenge = authUrl.searchParams.get("code_challenge")!;
    const issuedCode = mock.issueCode(challenge);

    mock.setActiveToken(tokenB);
    mock.setAccount("AccountB", "bo***@example.test");
    mock.setBalance(88.5);

    const cbRes = await fetch(redirectUri, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ state, code: issuedCode }),
      redirect: "manual",
    });
    assert.equal(cbRes.status, 303);

    const switched = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(switched.authStatus, "signed_in");
    assert.equal(switched.authFlow, "idle");
    assert.equal(switched.account.nickname, "AccountB");
    assert.equal(switched.balanceYuan, 88.5);
    assert.equal(switched.level, "normal");
    assert.equal(
      await firstRevokeDone,
      tokenA,
      "previous account token must be revoked after atomic account switch",
    );

    // 3. Panel wallet:signOut clears auth and revokes AccountB token
    const signedOut = (await worker.request("wallet:signOut")) as unknown as WalletSummary;
    assert.equal(signedOut.authStatus, "signed_out");
    assert.equal(signedOut.authFlow, "idle");
    assert.ok(
      revokedTokens.includes(tokenB),
      "wallet:signOut must revoke active token",
    );
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("openWalletPanel invokes public orca plugin open CLI with cached pluginKey, dev source match, stale-key retry, no_workspace, and single-flight dedup", async () => {
  const installedDir = path.join(os.tmpdir(), "orca-ud", "plugins", "local.wallet");
  const devDir = path.join(os.tmpdir(), "tm-dev-wallet-dir");
  const cliCalls: Array<readonly string[]> = [];
  let listedPlugins: panelOpenMod.ListedOrcaPlugin[] = [
    {
      pluginKey: "local.wallet",
      status: "running",
      isDev: false,
      panels: ["wallet"],
      source: { kind: "local-path", reference: path.join(os.tmpdir(), "tm-current") },
    },
    {
      pluginKey: "dev.wallet",
      status: "running",
      isDev: true,
      panels: ["wallet"],
      source: { kind: "dev", reference: devDir },
    },
  ];
  let openResponder: (pluginKey: string) => Promise<{ ok: boolean; stdout: string }> = async () => ({
    ok: true,
    stdout: JSON.stringify({ ok: true }),
  });

  const mockCli = async (args: readonly string[]) => {
    cliCalls.push(args);
    if (args[0] === "plugin" && args[1] === "list") {
      return {
        ok: true,
        stdout: JSON.stringify({ ok: true, result: { plugins: listedPlugins } }),
      };
    }
    if (args[0] === "plugin" && args[1] === "open") {
      return openResponder(args[2] ?? "");
    }
    return { ok: false, stdout: "" };
  };

  try {
    // 1) Fast path: .../plugins/local.wallet calls `orca plugin open` directly in 1 CLI call (0 list calls)
    panelOpenMod.resetPanelOpenCacheForTest();
    const fast = await panelOpenMod.openWalletPanel({
      selfPluginRoot: installedDir,
      runCli: mockCli,
    });
    assert.equal(fast.ok, true);
    assert.equal(fast.pluginKey, "local.wallet");
    assert.deepEqual(cliCalls, [["plugin", "open", "local.wallet", "--panel", "wallet", "--json"]]);

    // 2) no_workspace returns cleanly without triggering plugin list retry
    cliCalls.length = 0;
    openResponder = async () => ({
      ok: false,
      stdout: JSON.stringify({
        ok: false,
        error: { code: "no_workspace", message: "No workspace is open" },
      }),
    });
    const noWs = await panelOpenMod.openWalletPanel({
      selfPluginRoot: installedDir,
      runCli: mockCli,
    });
    assert.equal(noWs.ok, false);
    assert.equal(noWs.code, "no_workspace");
    assert.deepEqual(cliCalls, [["plugin", "open", "local.wallet", "--panel", "wallet", "--json"]]);

    // 3) Dev-loaded plugin resolves exact dev.wallet once via `plugin list`, then caches for subsequent clicks
    panelOpenMod.resetPanelOpenCacheForTest();
    cliCalls.length = 0;
    openResponder = async () => ({ ok: true, stdout: JSON.stringify({ ok: true }) });
    const dev1 = await panelOpenMod.openWalletPanel({
      selfPluginRoot: devDir,
      runCli: mockCli,
    });
    assert.equal(dev1.ok, true);
    assert.equal(dev1.pluginKey, "dev.wallet");
    assert.deepEqual(cliCalls, [
      ["plugin", "list", "--json"],
      ["plugin", "open", "dev.wallet", "--panel", "wallet", "--json"],
    ]);

    cliCalls.length = 0;
    const dev2 = await panelOpenMod.openWalletPanel({
      selfPluginRoot: devDir,
      runCli: mockCli,
    });
    assert.equal(dev2.ok, true);
    assert.equal(dev2.pluginKey, "dev.wallet");
    assert.deepEqual(cliCalls, [["plugin", "open", "dev.wallet", "--panel", "wallet", "--json"]]);

    // 4) Stale cached pluginKey refreshes via `plugin list` and retries `plugin open` once
    cliCalls.length = 0;
    listedPlugins = [
      {
        pluginKey: "jasonmao-msj.wallet",
        status: "running",
        isDev: false,
        panels: [{ id: "wallet" }],
        source: { kind: "git", reference: "https://github.com/jasonmao-msj/token-matrix-orca-wallet" },
      },
    ];
    openResponder = async (key) =>
      key === "dev.wallet"
        ? {
            ok: false,
            stdout: JSON.stringify({
              ok: false,
              error: { code: "plugin_not_found", message: "stale key" },
            }),
          }
        : { ok: true, stdout: JSON.stringify({ ok: true }) };

    const retry = await panelOpenMod.openWalletPanel({
      selfPluginRoot: path.join(os.tmpdir(), "other-dir"),
      runCli: mockCli,
    });
    assert.equal(retry.ok, true);
    assert.equal(retry.pluginKey, "jasonmao-msj.wallet");
    assert.deepEqual(cliCalls, [
      ["plugin", "open", "dev.wallet", "--panel", "wallet", "--json"],
      ["plugin", "list", "--json"],
      ["plugin", "open", "jasonmao-msj.wallet", "--panel", "wallet", "--json"],
    ]);

    // 5) Single-flight dedup: concurrent clicks share one CLI process
    cliCalls.length = 0;
    let releaseOpen!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseOpen = resolve;
    });
    openResponder = async () => {
      await gate;
      return { ok: true, stdout: JSON.stringify({ ok: true }) };
    };
    const p1 = panelOpenMod.openWalletPanel({ selfPluginRoot: installedDir, runCli: mockCli });
    const p2 = panelOpenMod.openWalletPanel({ selfPluginRoot: installedDir, runCli: mockCli });
    releaseOpen();
    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.equal(cliCalls.length, 1, "concurrent clicks must deduplicate into one CLI call");
  } finally {
    panelOpenMod.resetPanelOpenCacheForTest();
  }
});

test("wallet.openPanel command invokes openWalletPanel and handles no_workspace silently", async () => {
  const openCalls: number[] = [];
  let nextResult: panelOpenMod.OpenWalletPanelResult = {
    ok: true,
    pluginKey: "local.wallet",
  };
  workerMod.setWorkerRuntimeForTest({
    openWalletPanel: async () => {
      openCalls.push(openCalls.length + 1);
      return nextResult;
    },
  });

  const worker = await mountWorker(workerMod, {
    host: mockHost({}),
  });

  try {
    await worker.command("wallet.openPanel");
    assert.equal(openCalls.length, 1);

    nextResult = { ok: false, pluginKey: "local.wallet", code: "no_workspace", message: "none" };
    await worker.command("wallet.openPanel");
    assert.equal(openCalls.length, 2);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
  }
});

test("v1.3.0 status bar presentation covers all 5 display states: signed_out, payg-only, pure subscription ¥0, dual mode, capped/expired/masked", () => {
  const fixedNowMs = Date.parse("2026-12-28T15:45:00Z");
  const baseSummary = (overrides: Partial<WalletSummary> = {}): WalletSummary => ({
    pluginVersion: "1.3.0",
    apiOrigin: "https://www.token-matrix.com",
    authStatus: "signed_in",
    authFlow: "idle",
    authUrl: null,
    authCodeUrl: null,
    account: { nickname: "SubUser", maskedEmail: "su***@example.com" },
    balanceYuan: 0,
    todayYuan: 0,
    monthYuan: 0,
    dailyAvgYuan: 0,
    estDays: 0,
    level: "normal",
    subscription: null,
    models: [],
    config: workerMod.defaultRemoteConfig("https://www.token-matrix.com"),
    masked: false,
    refreshing: false,
    updatingPlugin: false,
    updateVisible: false,
    justUpdatedVersion: null,
    updateBlockedReason: null,
    lastError: null,
    ...overrides,
  });

  // 1) 未登录
  const signedOut = workerMod.formatStatusBarPresentation(
    baseSummary({ authStatus: "signed_out" }),
    fixedNowMs,
  );
  assert.equal(signedOut.text, "⠶ 未登录");
  assert.equal(signedOut.tone, "neutral");
  assert.equal(signedOut.tooltip, "Token Matrix 钱包");

  // 2) 隐私遮罩（即使有活跃订阅也隐藏百分比与余额）
  const activeSub = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 82,
      primaryWindow: {
        window: "5h",
        label: "5 小时",
        remainingPct: 76,
        resetAt: "2026-12-28T18:00:00Z",
      },
      fallbackToPayg: false,
    },
    "https://www.token-matrix.com",
    { nowMs: fixedNowMs },
  )!;
  const masked = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 50, subscription: activeSub, masked: true }),
    fixedNowMs,
  );
  assert.equal(masked.text, "⠶ ****");
  assert.equal(masked.tone, "neutral");
  assert.equal(masked.tooltip, "Token Matrix 钱包");

  // 3) 仅按量 / 旧服务端缺 subscription 字段
  const payg = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 128.5, level: "normal", subscription: null }),
    fixedNowMs,
  );
  assert.equal(payg.text, "⠶ ¥128");
  assert.equal(payg.tone, "neutral");
  assert.equal(payg.tooltip, "Token Matrix 钱包");

  const paygLow = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 6.8, level: "low", subscription: null }),
    fixedNowMs,
  );
  assert.equal(paygLow.text, "⠶ ¥6.80");
  assert.equal(paygLow.tone, "warning");

  // 4) 纯订阅（活跃订阅且模型钱包 ¥0）：优先取 primaryWindow.remainingPct，无 primaryWindow 时回退 remainingPct
  const pureSubWithPrimary = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 0, level: "normal", subscription: activeSub }),
    fixedNowMs,
  );
  assert.equal(pureSubWithPrimary.text, "⠶ 76%");
  assert.equal(pureSubWithPrimary.tone, "neutral");
  assert.ok(pureSubWithPrimary.tooltip.includes("Pro 订阅（正常）"));
  assert.ok(pureSubWithPrimary.tooltip.includes("主窗口（5 小时）：剩余 76%"));
  assert.ok(pureSubWithPrimary.tooltip.includes("2 小时 15 分后重置"));
  assert.ok(pureSubWithPrimary.tooltip.includes("模型钱包：¥0.00"));
  assert.ok(pureSubWithPrimary.tooltip.includes("超额使用：已关闭"));

  const subNoPrimary = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Lite 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 82,
      fallbackToPayg: false,
    },
    "https://www.token-matrix.com",
    { nowMs: fixedNowMs },
  )!;
  const pureSubFallbackPct = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 0, level: "normal", subscription: subNoPrimary }),
    fixedNowMs,
  );
  assert.equal(pureSubFallbackPct.text, "⠶ 82%");
  assert.equal(pureSubFallbackPct.tone, "neutral");

  // 5) 双持（活跃订阅 + 按量余额 > ¥0）：紧凑短格式 "⠶ 76% · ¥50" / "⠶ 82% · ¥9.50"
  const dualInt = workerMod.formatStatusBarPresentation(
    baseSummary({
      balanceYuan: 50,
      level: "normal",
      subscription: { ...activeSub, fallbackToPayg: true },
    }),
    fixedNowMs,
  );
  assert.equal(dualInt.text, "⠶ 76% · ¥50");
  assert.equal(dualInt.tone, "neutral");
  assert.ok(dualInt.tooltip.includes("模型钱包：¥50.00"));
  assert.ok(dualInt.tooltip.includes("超额使用：已开启"));

  const dualSmall = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 9.5, level: "normal", subscription: subNoPrimary }),
    fixedNowMs,
  );
  assert.equal(dualSmall.text, "⠶ 82% · ¥9.50");

  // 6) 订阅触顶 / 即将到期 / 已过期
  const cappedNoFallback = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "capped",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 45,
      primaryWindow: {
        window: "5h",
        label: "5 小时",
        remainingPct: 0,
        resetAt: "2026-12-28T18:00:00Z",
      },
      fallbackToPayg: false,
    },
    "https://www.token-matrix.com",
    { nowMs: fixedNowMs },
  )!;
  const cappedPure = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 0, level: "normal", subscription: cappedNoFallback }),
    fixedNowMs,
  );
  assert.equal(cappedPure.text, "⠶ 0%");
  assert.equal(cappedPure.tone, "danger");
  assert.ok(cappedPure.tooltip.includes("Pro 订阅（已触顶）"));
  assert.ok(cappedPure.tooltip.includes("开启超额使用"));

  const cappedDualFallback = workerMod.formatStatusBarPresentation(
    baseSummary({
      balanceYuan: 50,
      level: "normal",
      subscription: { ...cappedNoFallback, fallbackToPayg: true },
    }),
    fixedNowMs,
  );
  assert.equal(cappedDualFallback.text, "⠶ 0% · ¥50");
  assert.equal(cappedDualFallback.tone, "warning");
  assert.ok(cappedDualFallback.tooltip.includes("自动切换模型钱包超额兜底"));

  const expiringSub = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2026-12-30T00:00:00Z",
      remainingPct: 60,
      fallbackToPayg: false,
    },
    "https://www.token-matrix.com",
    { nowMs: fixedNowMs },
  )!;
  const expiringPres = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 0, level: "normal", subscription: expiringSub }),
    fixedNowMs,
  );
  assert.equal(expiringPres.tone, "warning");
  assert.ok(expiringPres.tooltip.includes("即将到期"));

  const expiredSub = workerMod.normalizeSubscription(
    {
      active: false,
      planName: "Pro 订阅",
      status: "expired",
      expiresAt: "2026-12-20T00:00:00Z",
      remainingPct: 0,
      fallbackToPayg: false,
    },
    "https://www.token-matrix.com",
    { nowMs: fixedNowMs },
  )!;
  const expiredPres = workerMod.formatStatusBarPresentation(
    baseSummary({ balanceYuan: 128.5, level: "normal", subscription: expiredSub }),
    fixedNowMs,
  );
  assert.equal(expiredPres.text, "⠶ ¥128");
  assert.equal(expiredPres.tone, "neutral");
  assert.ok(expiredPres.tooltip.includes("Pro 订阅（已到期）"));
  assert.ok(expiredPres.tooltip.includes("模型钱包：¥128.50"));
});

test("v1.3.0 normalizeSubscription enforces trusted manageUrl allowlist and preserves overview windows/familyCaps across /summary polls", () => {
  const origin = "https://www.token-matrix.com";
  const nowMs = Date.parse("2026-12-28T15:00:00Z");

  // Blocks phishing / javascript / protocol-relative / credentialed URLs -> safe default fallback
  for (const badUrl of [
    "https://evil.example.com/console/subscription",
    "javascript:alert(1)",
    "//evil.example.com/phish",
    "https://user:pass@www.token-matrix.com/console/subscription",
  ]) {
    const sub = workerMod.normalizeSubscription(
      { active: true, planName: "Pro 订阅", status: "active", remainingPct: 80, manageUrl: badUrl },
      origin,
      { nowMs },
    )!;
    assert.equal(sub.manageUrl, "https://www.token-matrix.com/console/subscription", `must reject ${badUrl}`);
  }

  // Allows official domain & safe relative path
  const subRel = workerMod.normalizeSubscription(
    { active: true, planName: "Pro 订阅", status: "active", remainingPct: 80, manageUrl: "/console/subscription?from=orca" },
    origin,
    { nowMs },
  )!;
  assert.equal(subRel.manageUrl, "https://www.token-matrix.com/console/subscription?from=orca");

  // Full overview payload with windows[] + familyCaps[]
  const overviewSub = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      daysLeft: 30,
      remainingPct: 82,
      primaryWindow: {
        window: "5h",
        label: "5 小时",
        remainingPct: 76,
        resetAt: "2026-12-28T18:00:00Z",
      },
      windows: [
        { window: "5h", label: "5 小时", remainingPct: 76, resetAt: "2026-12-28T18:00:00Z" },
        { window: "7d", label: "7 天", remainingPct: 82, resetAt: "2027-01-04T00:00:00Z" },
        { window: "period", label: "当前周期", remainingPct: 82, resetAt: "2027-01-27T00:00:00Z" },
      ],
      familyCaps: [
        { family: "claude", label: "Claude", remainingPct: 62, capPct: 40 },
        { family: "gemini", label: "Gemini", remainingPct: 90, capPct: 50 },
      ],
      fallbackToPayg: true,
      manageUrl: "https://www.token-matrix.com/console/subscription",
    },
    origin,
    { nowMs },
  )!;
  assert.equal(overviewSub.windows.length, 3);
  assert.equal(overviewSub.familyCaps.length, 2);

  // Subsequent lightweight /summary omits windows/familyCaps/manageUrl -> preserves details AND updates 5h & period pcts
  const merged = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 75,
      primaryWindow: {
        window: "5h",
        label: "5 小时",
        remainingPct: 54,
        resetAt: "2026-12-28T18:00:00Z",
      },
      fallbackToPayg: true,
    },
    origin,
    { previous: overviewSub, preserveDetailsFromPrevious: true, nowMs },
  )!;
  assert.equal(merged.windows.length, 3, "overview windows preserved across /summary poll");
  assert.equal(merged.windows.find((w) => w.window === "5h")?.remainingPct, 54);
  assert.equal(merged.windows.find((w) => w.window === "period")?.remainingPct, 75);
  assert.equal(merged.familyCaps.length, 2, "overview familyCaps preserved across /summary poll");
  assert.equal(merged.manageUrl, "https://www.token-matrix.com/console/subscription");
});

test("v1.3.0 worker HTTP E2E: pure subscription ¥0 suppresses low-balance alerts, updates dual mode & capped state, ABA-invalidates ETags, and handles legacy server omission", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const baseNow = Date.parse("2026-12-28T15:45:00Z");
  const scheduler = createFakeScheduler(baseNow, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  // Start as pure subscription user with ¥0 wallet and server level === "normal"
  mock.setBalance(0);
  mock.setSummaryLevelOverride("normal");
  mock.setOverviewLevelOverride("normal");
  mock.setSummarySubscription({
    active: true,
    planName: "Pro 订阅",
    status: "active",
    expiresAt: "2027-01-27T00:00:00Z",
    remainingPct: 82,
    primaryWindow: {
      window: "5h",
      label: "5 小时",
      remainingPct: 76,
      resetAt: "2026-12-28T18:00:00Z",
    },
    fallbackToPayg: false,
  });
  mock.setOverviewSubscription({
    active: true,
    planName: "Pro 订阅",
    status: "active",
    expiresAt: "2027-01-27T00:00:00Z",
    daysLeft: 30,
    remainingPct: 82,
    primaryWindow: {
      window: "5h",
      label: "5 小时",
      remainingPct: 76,
      resetAt: "2026-12-28T18:00:00Z",
    },
    windows: [
      { window: "5h", label: "5 小时", remainingPct: 76, resetAt: "2026-12-28T18:00:00Z" },
      { window: "7d", label: "7 天", remainingPct: 82, resetAt: "2027-01-04T00:00:00Z" },
    ],
    familyCaps: [{ family: "claude", label: "Claude", remainingPct: 68, capPct: 40 }],
    fallbackToPayg: false,
    manageUrl: `${origin}/console/subscription`,
  });

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    // 1) Initial /summary poll -> pure subscription ¥0 renders "⠶ 76%", neutral tone, ZERO low-balance notifications
    const c1 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c1, "pure sub initial summary");
    const sb1 = [...(worker.host.callsOf("statusBar.update") as Array<{ id?: string; text?: string; tone?: string; tooltip?: string }>)].reverse().find(
      (c) => c.id === "tm-balance",
    );
    assert.equal(sb1?.text, "⠶ 76%");
    assert.equal(sb1?.tone, "neutral");
    assert.ok((sb1?.tooltip ?? "").includes("Pro 订阅（正常）"));
    assert.equal(
      worker.host.callsOf("notifications.show").length,
      0,
      "active subscription with level=normal and ¥0 wallet must NEVER pop low-balance alert",
    );

    // 2) Open panel -> /overview populates windows[], familyCaps[], manageUrl
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 1, "pure sub overview loaded");
    const stOverview = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(stOverview.subscription?.windows.length, 2);
    assert.equal(stOverview.subscription?.familyCaps.length, 1);
    assert.equal(stOverview.subscription?.manageUrl, `${origin}/console/subscription`);
    assert.equal(worker.host.callsOf("notifications.show").length, 0);

    // 3) Next /summary drops primaryWindow pct (76 -> 64) while balance stays ¥0 -> preserves overview windows & invalidates overviewEtag
    await worker.request("wallet:panelHidden");
    mock.setSummarySubscription({
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 80,
      primaryWindow: {
        window: "5h",
        label: "5 小时",
        remainingPct: 64,
        resetAt: "2026-12-28T18:00:00Z",
      },
      fallbackToPayg: false,
    });
    const c2 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c2, "summary sub pct drop");
    const stAfterDrop = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(stAfterDrop.subscription?.windows.length, 2);
    assert.equal(stAfterDrop.subscription?.windows[0]?.remainingPct, 64);
    const persistedAfterDrop = worker.host.data().storage["wallet.cache.v1"] as {
      overviewEtag: string | null;
      lastOverviewAtMs: number;
    };
    assert.equal(persistedAfterDrop.overviewEtag, null, "subscription change must clear overviewEtag");
    assert.equal(persistedAfterDrop.lastOverviewAtMs, 0, "subscription change must reset lastOverviewAtMs");
    assert.equal(worker.host.callsOf("notifications.show").length, 0);

    // 4) Dual mode: user tops up ¥50 and enables fallbackToPayg -> "⠶ 64% · ¥50"
    mock.setBalance(50);
    mock.setSummarySubscription({
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 80,
      primaryWindow: {
        window: "5h",
        label: "5 小时",
        remainingPct: 64,
        resetAt: "2026-12-28T18:00:00Z",
      },
      fallbackToPayg: true,
    });
    const c3 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c3, "dual mode summary");
    const sbDual = [...(worker.host.callsOf("statusBar.update") as Array<{ id?: string; text?: string; tone?: string; tooltip?: string }>)].reverse().find(
      (c) => c.id === "tm-balance",
    );
    assert.equal(sbDual?.text, "⠶ 64% · ¥50");
    assert.equal(sbDual?.tone, "neutral");
    assert.ok((sbDual?.tooltip ?? "").includes("超额使用：已开启"));

    // 5) Subscription capped with ¥0 wallet & fallback off + level=critical -> danger tone & subscription-capped notification (never wallet "余额不足")
    mock.setBalance(0);
    mock.setSummaryLevelOverride("critical");
    mock.setSummarySubscription({
      active: true,
      planName: "Pro 订阅",
      status: "capped",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 0,
      primaryWindow: {
        window: "5h",
        label: "5 小时",
        remainingPct: 0,
        resetAt: "2026-12-28T18:00:00Z",
      },
      fallbackToPayg: false,
    });
    const c4 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c4, "capped summary");
    const sbCapped = [...(worker.host.callsOf("statusBar.update") as Array<{ id?: string; text?: string; tone?: string }>)].reverse().find(
      (c) => c.id === "tm-balance",
    );
    assert.equal(sbCapped?.text, "⠶ 0%");
    assert.equal(sbCapped?.tone, "danger");
    const notifs = worker.host.callsOf("notifications.show") as Array<{ title?: string; body?: string }>;
    assert.equal(notifs.length, 1);
    assert.ok((notifs[0]?.title ?? "").includes("订阅额度已触顶"));
    assert.equal((notifs[0]?.title ?? "").includes("余额不足"), false);

    // 6) Legacy server omits `subscription` field -> reverts cleanly to v1.2.2 payg-only view
    mock.setBalance(128.5);
    mock.setSummaryLevelOverride("normal");
    mock.setSummarySubscription(undefined);
    const c5 = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c5, "legacy server summary without subscription");
    const stLegacy = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(stLegacy.subscription, null);
    const sbLegacy = [...(worker.host.callsOf("statusBar.update") as Array<{ id?: string; text?: string; tone?: string; tooltip?: string }>)].reverse().find(
      (c) => c.id === "tm-balance",
    );
    assert.equal(sbLegacy?.text, "⠶ ¥128");
    assert.equal(sbLegacy?.tone, "neutral");
    assert.equal(sbLegacy?.tooltip, "Token Matrix 钱包");
    assert.deepEqual(worker.refusals, []);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("v1.3.1 static contract guardrails: zero permission drift, version lockstep 1.3.1, read-only panel UI, and zero forbidden terminology", () => {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const manifest = JSON.parse(fs.readFileSync(path.join(rootDir, "orca-plugin.json"), "utf8")) as {
    version: string;
    description: string;
    capabilities: Array<{ kind: string }>;
    contributes: { commands: Array<{ id: string }> };
  };
  const workerSrc = fs.readFileSync(path.join(rootDir, "src", "worker.ts"), "utf8");
  const panelHtml = fs.readFileSync(path.join(rootDir, "src", "panel.html"), "utf8");
  const readme = fs.readFileSync(path.join(rootDir, "README.md"), "utf8");

  // 1) Version 1.5.0 lockstep
  assert.equal(manifest.version, "1.5.0");
  assert.ok(workerSrc.includes('const PLUGIN_VERSION = "1.5.0";'));

  // 2) Zero permission/command expansion (enables Ed25519 silent in-place hot update from v1.2.x)
  assert.deepEqual(
    manifest.capabilities.map((c) => c.kind),
    ["storage:own", "settings:own", "secrets:own", "notifications:show"],
  );
  assert.deepEqual(
    manifest.contributes.commands.map((c) => c.id),
    ["wallet.openPanel", "wallet.refresh", "wallet.togglePrivacy", "wallet.signOut"],
  );

  // 3) Unified terminology: use "订阅", NEVER "套餐"
  for (const [name, content] of [
    ["orca-plugin.json", JSON.stringify(manifest)],
    ["src/worker.ts", workerSrc],
    ["src/panel.html", panelHtml],
    ["README.md", readme],
  ] as const) {
    assert.equal(content.includes("套餐"), false, `${name} must not contain forbidden term 套餐`);
  }

  // 4) Read-only panel subscription block markers & absence of write toggles
  assert.ok(panelHtml.includes('id="subscription-section"'));
  assert.ok(panelHtml.includes("当前订阅"));
  assert.ok(panelHtml.includes("管理订阅 ›"));
  assert.ok(panelHtml.includes("超额使用：已开启"));
  assert.ok(panelHtml.includes("超额使用：已关闭"));
  assert.ok(panelHtml.includes("可充值用于超额兜底"));
  assert.equal(panelHtml.includes('type="checkbox"'), false, "panel must remain 100% read-only without toggles");

  // 5) P1-6 & P2-2 panel security guardrails: strict origin check, control/backslash rejection, single-quote escape
  assert.ok(panelHtml.includes("UNSAFE_URL_CHARS_RE"));
  assert.ok(panelHtml.includes('parsed.origin === "https://www.token-matrix.com"'));
  assert.ok(panelHtml.includes('parsed.origin === "https://token-matrix.com"'));
  assert.ok(panelHtml.includes(".replaceAll(\"'\", \"&#39;\")"));
});

test("P1-4 regression: active non-capped subscription never fires wallet alerts (expiring / <=10% / dual), while capped+fallbackToPayg alerts wallet thresholds", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const baseNow = Date.parse("2026-12-28T15:45:00Z");
  const scheduler = createFakeScheduler(baseNow, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  // 1) Pure subscription with status="expiring", ¥0 wallet, level=null (resolves to "low") -> ZERO wallet alert!
  mock.setBalance(0);
  mock.setSummaryLevelOverride(null);
  mock.setSummarySubscription({
    active: true,
    planName: "Pro 订阅",
    status: "expiring",
    expiresAt: "2026-12-30T00:00:00Z",
    remainingPct: 50,
    fallbackToPayg: false,
  });

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    let c = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c, "expiring pure sub summary");
    assert.equal(
      worker.host.callsOf("notifications.show").length,
      0,
      "expiring active subscription with ¥0 wallet must never pop wallet low/critical alert",
    );

    // 2) Dual mode with balance=50, active subscription pct=8% (<=10%) and level="low" -> ZERO wallet alert!
    mock.setBalance(50);
    mock.setSummaryLevelOverride("low");
    mock.setSummarySubscription({
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 8,
      primaryWindow: {
        window: "5h",
        label: "5 小时",
        remainingPct: 8,
        resetAt: "2026-12-28T18:00:00Z",
      },
      fallbackToPayg: true,
    });
    c = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c, "dual mode <=10% summary");
    assert.equal(
      worker.host.callsOf("notifications.show").length,
      0,
      "active non-capped dual-mode subscription with <=10% pct must never pop wallet low alert",
    );

    // Reset lastAlertLevel cleanly via healthy normal state before testing capped + fallbackToPayg transitions
    mock.setSummaryLevelOverride("normal");
    mock.setSummarySubscription({
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 80,
      fallbackToPayg: true,
    });
    c = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c, "reset to normal");
    assert.equal(worker.host.callsOf("notifications.show").length, 0);

    // 3) Capped subscription with fallbackToPayg=true & low wallet ¥5 -> DOES pop wallet low alert
    mock.setBalance(5);
    mock.setSummaryLevelOverride(null); // resolveEffectiveLevel -> resolveBalanceLevel(5) = "low"
    mock.setSummarySubscription({
      active: true,
      planName: "Pro 订阅",
      status: "capped",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 0,
      fallbackToPayg: true,
    });
    c = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c, "capped fallback low wallet");
    let notifs = worker.host.callsOf("notifications.show") as Array<{ title?: string; body?: string }>;
    assert.equal(notifs.length, 1);
    assert.equal(notifs[0]?.title, "Token Matrix 余额偏低");

    // 4) Capped subscription with fallbackToPayg=true & empty wallet ¥0 -> DOES pop wallet critical alert
    mock.setBalance(0);
    mock.setSummaryLevelOverride(null); // resolveEffectiveLevel -> "critical"
    c = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(() => scheduler.scheduledDelays.length > c, "capped fallback empty wallet");
    notifs = worker.host.callsOf("notifications.show") as Array<{ title?: string; body?: string }>;
    assert.equal(notifs.length, 2);
    assert.equal(notifs[1]?.title, "Token Matrix 余额不足");
    assert.ok((notifs[1]?.body ?? "").includes("充值兜底"));
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("P1-5 regression: window reset clears stale capped/expired windows and recovers status bar from sticky red", async () => {
  const origin = "https://www.token-matrix.com";
  const tBeforeReset = Date.parse("2026-12-28T17:30:00Z");
  const tAfterReset = Date.parse("2026-12-28T18:05:00Z");

  // Case 1: prev.status="capped" -> /summary returns status="active" -> stale 7d capped window & familyCaps dropped
  const prevCapped = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "capped",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 60,
      primaryWindow: { window: "7d", label: "7 天", remainingPct: 0, resetAt: "2026-12-28T18:00:00Z", capped: true },
      windows: [
        { window: "5h", label: "5 小时", remainingPct: 100, resetAt: "2026-12-28T22:00:00Z" },
        { window: "7d", label: "7 天", remainingPct: 0, resetAt: "2026-12-28T18:00:00Z", capped: true },
      ],
      familyCaps: [{ family: "claude", label: "Claude", remainingPct: 0, capped: true, resetAt: "2026-12-28T18:00:00Z" }],
      fallbackToPayg: false,
    },
    origin,
    { nowMs: tBeforeReset },
  )!;
  assert.equal(workerMod.isSubscriptionCapped(prevCapped), true);

  const recoveredFromStatusChange = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 60,
      primaryWindow: { window: "5h", label: "5 小时", remainingPct: 100, resetAt: "2026-12-28T22:00:00Z" },
      fallbackToPayg: false,
    },
    origin,
    { previous: prevCapped, preserveDetailsFromPrevious: true, nowMs: tAfterReset },
  )!;
  assert.equal(recoveredFromStatusChange.windows.length, 0, "stale capped windows dropped on status transition");
  assert.equal(recoveredFromStatusChange.familyCaps.length, 0, "stale capped familyCaps dropped on status transition");
  assert.equal(workerMod.isSubscriptionCapped(recoveredFromStatusChange), false);

  // Case 2: prev.status="active" with residual capped/expired 7d window -> /summary returns status="active" -> dropped cleanly
  const prevActiveWithCapped7d = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 60,
      primaryWindow: { window: "5h", label: "5 小时", remainingPct: 80, resetAt: "2026-12-28T22:00:00Z" },
      windows: [
        { window: "5h", label: "5 小时", remainingPct: 80, resetAt: "2026-12-28T22:00:00Z" },
        { window: "7d", label: "7 天", remainingPct: 0, resetAt: "2026-12-28T18:00:00Z", capped: true },
      ],
      familyCaps: [{ family: "claude", label: "Claude", remainingPct: 50, resetAt: "2026-12-28T18:00:00Z" }],
      fallbackToPayg: false,
    },
    origin,
    { nowMs: tBeforeReset },
  )!;
  assert.equal(workerMod.isSubscriptionCapped(prevActiveWithCapped7d), true);

  const recoveredSameStatus = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 60,
      primaryWindow: { window: "5h", label: "5 小时", remainingPct: 90, resetAt: "2026-12-28T22:00:00Z" },
      fallbackToPayg: false,
    },
    origin,
    { previous: prevActiveWithCapped7d, preserveDetailsFromPrevious: true, nowMs: tAfterReset },
  )!;
  assert.equal(recoveredSameStatus.windows.length, 0, "stale non-primary capped/expired 7d window dropped");
  assert.equal(recoveredSameStatus.familyCaps.length, 0, "stale familyCaps dropped alongside expired windows");
  assert.equal(workerMod.isSubscriptionCapped(recoveredSameStatus), false);

  // Case 3: E2E status bar transition from sticky red -> neutral green after 7d reset via /summary
  const mock = startMockMatrixServer();
  const mockOrigin = await mock.listen();
  const tJustBeforeReset = Date.parse("2026-12-28T17:58:00Z");
  const scheduler = createFakeScheduler(tJustBeforeReset, 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  mock.setBalance(0);
  mock.setSummaryLevelOverride("normal");
  mock.setOverviewLevelOverride("normal");
  mock.setOverviewSubscription({
    active: true,
    planName: "Pro 订阅",
    status: "capped",
    expiresAt: "2027-01-27T00:00:00Z",
    remainingPct: 60,
    windows: [
      { window: "5h", label: "5 小时", remainingPct: 100, resetAt: "2026-12-28T22:00:00Z" },
      { window: "7d", label: "7 天", remainingPct: 0, resetAt: "2026-12-28T18:00:00Z", capped: true },
    ],
    fallbackToPayg: false,
  });

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: mockOrigin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 1, "capped overview loaded");
    const sbBefore = [...(worker.host.callsOf("statusBar.update") as Array<{ id?: string; text?: string; tone?: string }>)].reverse().find(
      (x) => x.id === "tm-balance",
    );
    assert.equal(sbBefore?.text, "⠶ 0%");
    assert.equal(sbBefore?.tone, "danger");

    // Normal 5m poll crosses 18:00Z reset -> lands at 18:03Z and returns active /summary
    await worker.request("wallet:panelHidden");
    mock.setSummarySubscription({
      active: true,
      planName: "Pro 订阅",
      status: "active",
      expiresAt: "2027-01-27T00:00:00Z",
      remainingPct: 60,
      primaryWindow: { window: "5h", label: "5 小时", remainingPct: 100, resetAt: "2026-12-28T22:00:00Z" },
      fallbackToPayg: false,
    });
    const c = scheduler.scheduledDelays.length;
    scheduler.fireActiveTimer();
    await waitFor(
      () => mock.getStats().summaryCalls === 1 && scheduler.scheduledDelays.length > c,
      "post-reset summary",
    );

    const sbAfter = [...(worker.host.callsOf("statusBar.update") as Array<{ id?: string; text?: string; tone?: string }>)].reverse().find(
      (x) => x.id === "tm-balance",
    );
    assert.equal(sbAfter?.text, "⠶ 100%");
    assert.equal(sbAfter?.tone, "neutral", "status bar must recover from red after 7d window resets");
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("P1-6 regression: URL allowlist rejects control chars, backslashes, non-standard ports, and returns canonical href", () => {
  const origin = "https://www.token-matrix.com";
  const nowMs = Date.parse("2026-12-28T15:00:00Z");

  for (const unsafe of [
    "https://www.token-matrix.com:8443/console/subscription",
    "https://token-matrix.com:9443/console/subscription",
    "https://www.token-matrix.com/console/subscription\r\nX-Test: 1",
    "https://www.token-matrix.com/console/subscription\u0000",
    "https://www.token-matrix.com/console/subscription\u007f",
    "https://www.token-matrix.com/\\evil.example.com",
    "/\\evil.example.com/phish",
    "/console/subscription\n",
  ]) {
    assert.equal(workerMod.isAllowedExternalUrl(unsafe, origin), false, `isAllowedExternalUrl must reject ${JSON.stringify(unsafe)}`);
    const sub = workerMod.normalizeSubscription(
      { active: true, planName: "Pro 订阅", status: "active", remainingPct: 80, manageUrl: unsafe },
      origin,
      { nowMs },
    )!;
    assert.equal(
      sub.manageUrl,
      "https://www.token-matrix.com/console/subscription",
      `manageUrl must fallback for ${JSON.stringify(unsafe)}`,
    );
  }

  // Canonicalized href returned for dot-segments on trusted origin
  const canonicalSub = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      remainingPct: 80,
      manageUrl: "https://www.token-matrix.com/console/../console/subscription?tab=plan",
    },
    origin,
    { nowMs },
  )!;
  assert.equal(canonicalSub.manageUrl, "https://www.token-matrix.com/console/subscription?tab=plan");
});

test("P2 regressions: /overview derives fallback primaryWindow from windows[] and buildSummary recomputes daysLeft dynamically", async () => {
  const origin = "https://www.token-matrix.com";
  const nowMs = Date.parse("2026-12-28T15:00:00Z");

  // 1) /overview omits primaryWindow -> picks bottleneck window, breaking ties by 5h < 1d < 7d < period
  const tieSub = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      remainingPct: 100,
      windows: [
        { window: "period", label: "当前周期", remainingPct: 100 },
        { window: "7d", label: "7 天", remainingPct: 100 },
        { window: "5h", label: "5 小时", remainingPct: 100 },
      ],
    },
    origin,
    { nowMs },
  )!;
  assert.equal(tieSub.primaryWindow?.window, "5h");

  const bottleneckSub = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      remainingPct: 85,
      windows: [
        { window: "5h", label: "5 小时", remainingPct: 80 },
        { window: "7d", label: "7 天", remainingPct: 40 },
      ],
    },
    origin,
    { nowMs },
  )!;
  assert.equal(bottleneckSub.primaryWindow?.window, "7d");
  assert.equal(bottleneckSub.primaryWindow?.remainingPct, 40);

  // 2) buildSummary() recomputes daysLeft dynamically from expiresAt & nowMs instead of freezing old cached daysLeft
  const mock = startMockMatrixServer();
  const mockOrigin = await mock.listen();
  const scheduler = createFakeScheduler(Date.parse("2026-12-28T15:00:00Z"), 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: mockOrigin },
      secrets: { "wallet.readToken": mock.token },
      storage: {
        "wallet.cache.v1": {
          account: { nickname: "DynUser", maskedEmail: "dy***@example.com" },
          balanceYuan: 0,
          todayYuan: 0,
          monthYuan: 0,
          dailyAvgYuan: 0,
          estDays: 0,
          level: "normal",
          subscription: {
            active: true,
            planName: "Pro 订阅",
            status: "active",
            expiresAt: "2027-01-27T00:00:00Z",
            daysLeft: 30,
            remainingPct: 82,
            primaryWindow: null,
            windows: [],
            familyCaps: [],
            fallbackToPayg: false,
            manageUrl: `${mockOrigin}/console/subscription`,
          },
          models: [],
          config: null,
          handoffApiOrigin: null,
          summaryEtag: null,
          overviewEtag: null,
          masked: false,
          ignoredUpdateVersion: null,
          snoozedUntilMs: 0,
          lastOverviewAtMs: 0,
          lastAlertLevel: "normal",
        },
      },
    }),
  });

  try {
    const initial = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(initial.subscription?.daysLeft, 30);

    // Advance clock 28 days without any server fetch -> daysLeft dynamically becomes 2 and badge becomes 即将到期
    scheduler.advance(28 * 86_400_000);
    const later = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(later.subscription?.daysLeft, 2, "buildSummary must dynamically recompute daysLeft from expiresAt");
    const pres = workerMod.formatStatusBarPresentation(later, scheduler.nowMs);
    assert.equal(pres.tone, "warning");
    assert.ok(pres.tooltip.includes("即将到期"));
    assert.ok(pres.tooltip.includes("剩 2 天"));
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("model-families registry: Grok (grok-4.7 / xai) & known families map declaratively and ignore list index", () => {
  const HEX_RE = /^#[0-9a-f]{6}$/i;
  const knownKeys = workerMod.MODEL_FAMILY_SPECS.map((s) => s.key);
  assert.deepEqual(knownKeys, ["claude", "gpt", "gemini", "grok"]);

  // Known specs use valid hex colors and remain strictly disjoint from the fallback palette
  const knownColors = new Set(workerMod.MODEL_FAMILY_SPECS.map((s) => s.color.toLowerCase()));
  assert.equal(knownColors.size, workerMod.MODEL_FAMILY_SPECS.length, "known family colors must be unique");
  for (const spec of workerMod.MODEL_FAMILY_SPECS) {
    assert.match(spec.color, HEX_RE, `${spec.key} color must be 6-digit hex`);
  }
  for (const fbColor of workerMod.FALLBACK_FAMILY_COLORS) {
    assert.match(fbColor, HEX_RE, `fallback color ${fbColor} must be 6-digit hex`);
    assert.equal(
      knownColors.has(fbColor.toLowerCase()),
      false,
      `fallback color ${fbColor} must not collide with known family colors`,
    );
  }

  // Grok exact, alias, and model-prefix resolution (including grok-4.7)
  const grokSpec = workerMod.getModelFamilySpec("grok");
  assert.ok(grokSpec, "grok must exist in declarative registry");
  assert.equal(grokSpec.label, "Grok");
  assert.equal(grokSpec.color, "#64748b");
  assert.equal(grokSpec.cssVar, "--family-grok");

  for (const [family, modelId] of [
    ["grok", "grok-4.7"],
    ["Grok", "grok-4.7"],
    ["xai", "grok-4.7"],
    ["x-ai", "grok-4.7"],
    ["x.ai", "grok-4.7"],
    ["grok-4.7", undefined],
    ["", "grok-4.7"],
    ["other", "grok-4.7"],
  ] as const) {
    assert.equal(workerMod.normalizeModelFamily(family, modelId), "grok");
    assert.equal(workerMod.defaultFamilyLabel(family, modelId), "Grok");
    for (const idx of [0, 1, 3, 7, 15]) {
      assert.equal(
        workerMod.colorForModel(family, idx, modelId),
        grokSpec.color,
        `grok color must stay stable regardless of list index=${idx}`,
      );
    }
  }

  // Existing families also stay index-independent (fixing legacy index <= 1 / <= 3 bug)
  assert.equal(workerMod.colorForModel("claude", 4), "#10b981");
  assert.equal(workerMod.colorForModel("anthropic", 9), "#10b981");
  assert.equal(workerMod.colorForModel("gpt", 6), "#3b82f6");
  assert.equal(workerMod.colorForModel("openai", 6), "#3b82f6");
  assert.equal(workerMod.colorForModel("codex", 2), "#3b82f6");
  assert.equal(workerMod.colorForModel("gemini", 8), "#f59e0b");
  assert.equal(workerMod.colorForModel("google", 8), "#f59e0b");
  assert.equal(workerMod.defaultFamilyLabel("anthropic"), "Claude");
  assert.equal(workerMod.defaultFamilyLabel("openai"), "GPT");
  assert.equal(workerMod.defaultFamilyLabel("google"), "Gemini");
});

test("model-families extensibility: 5th/6th+ unknown future platforms get deterministic vibrant colors & graceful labels", () => {
  const HEX_RE = /^#[0-9a-f]{6}$/i;
  const fallbackSet = new Set(workerMod.FALLBACK_FAMILY_COLORS);

  // Unknown 5th, 6th, 7th+ platforms receive deterministic colors from FALLBACK_FAMILY_COLORS (never neutral gray or error)
  const futurePlatforms = ["deepseek", "kimi", "qwen", "aurora-pro", "platform5", "platform6", "mistral"];
  const assignedColors = new Map<string, string>();
  for (const fam of futurePlatforms) {
    const c0 = workerMod.colorForModel(fam, 0, `${fam}-v1`);
    const c5 = workerMod.colorForModel(fam, 5, `${fam}-v2`);
    const cUpper = workerMod.colorForModel(fam.toUpperCase(), 2);
    assert.match(c0, HEX_RE);
    assert.equal(fallbackSet.has(c0), true, `${fam} must resolve from FALLBACK_FAMILY_COLORS`);
    assert.equal(c0, c5, `${fam} color must be hash-stable across list positions`);
    assert.equal(c0, cUpper, `${fam} color must be case-insensitive`);
    assignedColors.set(fam, c0);
  }
  assert.ok(new Set(assignedColors.values()).size >= 5, "distinct future platforms should spread across fallback palette");

  // Graceful label formatting for unknown future families
  assert.equal(workerMod.defaultFamilyLabel("deepseek"), "Deepseek");
  assert.equal(workerMod.defaultFamilyLabel("DeepSeek"), "DeepSeek");
  assert.equal(workerMod.defaultFamilyLabel("aurora-pro"), "Aurora Pro");
  assert.equal(workerMod.defaultFamilyLabel("platform_6"), "Platform 6");
  assert.equal(workerMod.defaultFamilyLabel("other"), "其他模型");
  assert.equal(workerMod.defaultFamilyLabel("unknown"), "其他模型");
  assert.equal(workerMod.defaultFamilyLabel(""), "模型系列");

  // Empty / generic family falls back to modelId hash, then safe cyclic index (including negative/NaN)
  const modelOnlyA = workerMod.colorForModel("", 0, "nebula-1.0");
  const modelOnlyB = workerMod.colorForModel("other", 4, "nebula-1.0");
  assert.equal(modelOnlyA, modelOnlyB, "generic family with same modelId must hash identically");
  assert.equal(fallbackSet.has(modelOnlyA), true);

  assert.equal(workerMod.colorForModel("", 0), workerMod.FALLBACK_FAMILY_COLORS[0]);
  assert.equal(workerMod.colorForModel("", 1), workerMod.FALLBACK_FAMILY_COLORS[1]);
  assert.equal(workerMod.colorForModel("", -3), workerMod.FALLBACK_FAMILY_COLORS[3]);
  assert.equal(workerMod.colorForModel("", Number.NaN), workerMod.FALLBACK_FAMILY_COLORS[0]);

  // Subscription familyCaps normalize grok/xai and future 5th/6th platforms with color & formatted label
  const sub = workerMod.normalizeSubscription(
    {
      active: true,
      planName: "Pro 订阅",
      status: "active",
      remainingPct: 80,
      familyCaps: [
        { family: "grok", remainingPct: 75, capPct: 30 },
        { family: "xai", remainingPct: 60, capPct: 25 },
        { family: "deepseek", remainingPct: 90, capPct: 20 },
        { family: "aurora-pro", remainingPct: 88, capPct: 15 },
      ],
    },
    "https://www.token-matrix.com",
  )!;
  assert.equal(sub.familyCaps.length, 4);
  assert.equal(sub.familyCaps[0]?.family, "grok");
  assert.equal(sub.familyCaps[0]?.label, "Grok");
  assert.equal(sub.familyCaps[0]?.color, "#64748b");
  assert.equal(sub.familyCaps[1]?.family, "grok");
  assert.equal(sub.familyCaps[1]?.label, "Grok");
  assert.equal(sub.familyCaps[1]?.color, "#64748b");
  assert.equal(sub.familyCaps[2]?.family, "deepseek");
  assert.equal(sub.familyCaps[2]?.label, "Deepseek");
  assert.equal(sub.familyCaps[2]?.color, workerMod.colorForModel("deepseek"));
  assert.equal(sub.familyCaps[3]?.family, "aurora-pro");
  assert.equal(sub.familyCaps[3]?.label, "Aurora Pro");
  assert.equal(sub.familyCaps[3]?.color, workerMod.colorForModel("aurora-pro"));
});

test("worker HTTP E2E: /overview renders Grok (grok-4.7) and future 5th/6th platforms with stable declarative colors", async () => {
  const mock = startMockMatrixServer();
  const origin = await mock.listen();
  const scheduler = createFakeScheduler(Date.parse("2026-12-28T15:00:00Z"), 0.5);
  workerMod.setWorkerRuntimeForTest(scheduler.overrides);

  mock.setOverviewModels([
    { id: "gpt-5.4-codex", name: "GPT-5.4 Codex", family: "gpt", spentE4: 320_000, spentYuan: 32.0, sharePct: 32 },
    { id: "claude-opus-4-6", name: "Claude Opus 4.6", family: "claude", spentE4: 260_000, spentYuan: 26.0, sharePct: 26 },
    { id: "gemini-2.5-pro", name: "Gemini 2.5 Pro", family: "gemini", spentE4: 140_000, spentYuan: 14.0, sharePct: 14 },
    { id: "grok-4.7", name: "Grok 4.7", family: "grok", spentE4: 120_000, spentYuan: 12.0, sharePct: 12 },
    { id: "grok-4.7-fast", name: "Grok 4.7 Fast", family: "", spentE4: 60_000, spentYuan: 6.0, sharePct: 6 },
    { id: "deepseek-v3.2", name: "DeepSeek V3.2", family: "deepseek", spentE4: 60_000, spentYuan: 6.0, sharePct: 6 },
    { id: "kimi-k2", name: "Kimi K2", family: "kimi", spentE4: 40_000, spentYuan: 4.0, sharePct: 4 },
  ]);
  mock.setOverviewSubscription({
    active: true,
    planName: "Pro 订阅",
    status: "active",
    remainingPct: 84,
    familyCaps: [
      { family: "grok", remainingPct: 70, capPct: 30 },
      { family: "deepseek", remainingPct: 92, capPct: 20 },
    ],
    fallbackToPayg: true,
    manageUrl: `${origin}/console/subscription`,
  });

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: origin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    await worker.request("wallet:panelOpened");
    await waitFor(() => mock.getStats().overviewCalls === 1, "multi-family overview loaded");
    const state = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(state.models.length, 7);

    const byId = new Map(state.models.map((m) => [m.id, m]));
    assert.equal(byId.get("gpt-5.4-codex")?.color, "#3b82f6");
    assert.equal(byId.get("claude-opus-4-6")?.color, "#10b981");
    assert.equal(byId.get("gemini-2.5-pro")?.color, "#f59e0b");
    assert.equal(byId.get("grok-4.7")?.color, "#64748b");
    assert.equal(byId.get("grok-4.7-fast")?.color, "#64748b", "missing family falls back to grok-4.7 modelId prefix");
    assert.equal(byId.get("deepseek-v3.2")?.color, workerMod.colorForModel("deepseek"));
    assert.equal(byId.get("kimi-k2")?.color, workerMod.colorForModel("kimi"));
    assert.notEqual(byId.get("deepseek-v3.2")?.color, byId.get("kimi-k2")?.color);

    assert.equal(state.subscription?.familyCaps[0]?.family, "grok");
    assert.equal(state.subscription?.familyCaps[0]?.label, "Grok");
    assert.equal(state.subscription?.familyCaps[0]?.color, "#64748b");
    assert.equal(state.subscription?.familyCaps[1]?.family, "deepseek");
    assert.equal(state.subscription?.familyCaps[1]?.color, byId.get("deepseek-v3.2")?.color);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("panel.html family theme CSS vars, palette parity with model-families.ts, and XSS-safe color resolution", () => {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const panelHtml = fs.readFileSync(path.join(rootDir, "src", "panel.html"), "utf8");

  // 1) Theme CSS variables exist in both dark (:root) and light (html.light) blocks
  const rootBlock = /:root\s*\{([\s\S]*?)\}/.exec(panelHtml)?.[1] ?? "";
  const lightBlock = /html\.light\s*\{([\s\S]*?)\}/.exec(panelHtml)?.[1] ?? "";
  for (const spec of workerMod.MODEL_FAMILY_SPECS) {
    assert.ok(spec.cssVar, `known family ${spec.key} must declare cssVar`);
    assert.ok(rootBlock.includes(`${spec.cssVar}:`), `:root must define ${spec.cssVar}`);
    assert.ok(lightBlock.includes(`${spec.cssVar}:`), `html.light must define ${spec.cssVar}`);
  }
  // Grok uses high-contrast silver-slate on dark and deep obsidian charcoal on light
  assert.ok(rootBlock.includes("--family-grok: #cbd5e1;"));
  assert.ok(lightBlock.includes("--family-grok: #1e293b;"));

  // 2) Extract inline panel family helpers and verify runtime parity with worker model-families.ts
  const scriptContent = /<script\b[^>]*>([\s\S]*?)<\/script>/i.exec(panelHtml)?.[1] ?? "";
  const startIdx = scriptContent.indexOf("const MODEL_FAMILY_SPECS =");
  const endIdx = scriptContent.indexOf("function renderSubscription(");
  assert.ok(startIdx >= 0 && endIdx > startIdx, "expected declarative family helpers in src/panel.html");
  const snippet = scriptContent.slice(startIdx, endIdx);

  const factory = new Function(
    `${snippet}\nreturn { MODEL_FAMILY_SPECS, FALLBACK_FAMILY_COLORS, normalizeModelFamily, formatFamilyLabel, resolveFamilyColorCss, familyDotColor };`,
  ) as () => {
    MODEL_FAMILY_SPECS: ReadonlyArray<{ key: string; label: string; color: string; cssVar?: string }>;
    FALLBACK_FAMILY_COLORS: readonly string[];
    normalizeModelFamily: (family: string, modelId?: string) => string;
    formatFamilyLabel: (family: string, modelId?: string) => string;
    resolveFamilyColorCss: (family: string, explicitColor?: string, index?: number, modelId?: string) => string;
    familyDotColor: (family: string, explicitColor?: string, index?: number, modelId?: string) => string;
  };
  const panelHelpers = factory();

  assert.deepEqual(
    panelHelpers.MODEL_FAMILY_SPECS.map((s) => ({ key: s.key, label: s.label, color: s.color, cssVar: s.cssVar })),
    workerMod.MODEL_FAMILY_SPECS.map((s) => ({ key: s.key, label: s.label, color: s.color, cssVar: s.cssVar })),
  );
  assert.deepEqual([...panelHelpers.FALLBACK_FAMILY_COLORS], [...workerMod.FALLBACK_FAMILY_COLORS]);

  // Known families resolve to theme-aware CSS variables with hex fallback
  assert.equal(panelHelpers.resolveFamilyColorCss("grok", "#64748b", 0, "grok-4.7"), "var(--family-grok, #64748b)");
  assert.equal(panelHelpers.resolveFamilyColorCss("xai", undefined, 3), "var(--family-grok, #64748b)");
  assert.equal(panelHelpers.resolveFamilyColorCss("", undefined, 2, "grok-4.7"), "var(--family-grok, #64748b)");
  assert.equal(panelHelpers.resolveFamilyColorCss("claude", "#10b981", 4), "var(--family-claude, #10b981)");
  assert.equal(panelHelpers.resolveFamilyColorCss("gpt", "#3b82f6", 5), "var(--family-gpt, #3b82f6)");
  assert.equal(panelHelpers.resolveFamilyColorCss("gemini", "#f59e0b", 6), "var(--family-gemini, #f59e0b)");

  // Future unknown 5th/6th platforms match worker hashes 1:1
  for (const fam of ["deepseek", "kimi", "qwen", "aurora-pro", "platform5", "platform6"]) {
    assert.equal(
      panelHelpers.familyDotColor(fam, undefined, 0),
      workerMod.colorForModel(fam, 0),
      `panel & worker colors must match for future family ${fam}`,
    );
    assert.equal(
      panelHelpers.formatFamilyLabel(fam),
      workerMod.defaultFamilyLabel(fam),
      `panel & worker labels must match for future family ${fam}`,
    );
  }

  // Reject unsafe CSS injection in explicitColor and fall back to safe deterministic hex
  const sanitized = panelHelpers.resolveFamilyColorCss("deepseek", "red;background:url(https://evil.example)", 0);
  assert.equal(sanitized, workerMod.colorForModel("deepseek", 0));
});

// ============================================================================
// v1.5.0 One-Click Feedback, Redaction, Probes, Local Self-Diagnosis,
// Chunked Attachments, Worker RPC E2E, and Silent Self-Update Compatibility
// ============================================================================

test("feedback redactor adversarial: strips all secrets, proxy creds, prompts, emails, and local paths to zero leakage", () => {
  const redactor = feedbackRedactorMod.createRedactor({
    homedir: "/Users/alice_dev",
    username: "alice_dev",
    maxStringLength: 1024,
  });

  const hostileInput = {
    skKey: "error with sk-proj-SecretKey1234567890abcd in header",
    tmoToken: "Authorization: Bearer tmo_liveSecretToken1234567890",
    tmoaToken: "code tm_oa_OneTimeAuthCode987654321",
    cakKey: "internal cak_ConsumerAccessKey123456789",
    jwtLine: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    proxyCreds: "HTTPS_PROXY=http://alice_dev:SuperSecretPass99@127.0.0.1:7890",
    tomlBearer: 'experimental_bearer_token = "sk-live-secret9999999999"',
    proxyManagedPreserved: 'ANTHROPIC_AUTH_TOKEN="PROXY_MANAGED"',
    macPath: "/Users/alice_dev/Desktop/private-photo.heic",
    winPath: "C:\\Users\\bob_win\\AppData\\Local\\secret.png",
    escapedWinPath: "C:\\\\Users\\\\bob_win\\\\Documents\\\\test.png",
    rawEmail: "contact alice.real@example.com for invoice",
    nested: {
      apiKey: "should-be-completely-redacted",
      api_key: "also-redacted",
      token: "nested-token-redacted",
      password: "nested-password",
      experimental_bearer_token: "sk-nested-1234567890",
      prompt: "A secret user prompt about confidential roadmap",
      negative_prompt: "nsfw secret prompt",
      hasKey: true,
      keyPrefix4: "sk-p",
      hasProxyManaged: true,
    },
  };

  const clean = redactor.redactValue(hostileInput);
  const serialized = JSON.stringify(clean);

  // Zero leakage assertions
  for (const forbidden of [
    "SecretKey1234567890",
    "tmo_liveSecretToken",
    "tm_oa_OneTimeAuthCode",
    "cak_ConsumerAccessKey",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "SuperSecretPass99",
    "sk-live-secret9999999999",
    "/Users/alice_dev",
    "alice_dev",
    "bob_win",
    "alice.real@example.com",
    "should-be-completely-redacted",
    "also-redacted",
    "nested-token-redacted",
    "nested-password",
    "confidential roadmap",
    "nsfw secret prompt",
  ]) {
    assert.equal(serialized.includes(forbidden), false, `redacted output must NOT contain: ${forbidden}`);
  }

  // Structural metadata & safe diagnostic markers preserved
  assert.equal(clean.macPath, "~/Desktop/private-photo.heic");
  assert.ok(clean.winPath.startsWith("~\\AppData\\Local\\secret.png"));
  assert.ok(clean.proxyManagedPreserved.includes("PROXY_MANAGED"));
  assert.equal(clean.nested.hasKey, true);
  assert.equal(clean.nested.keyPrefix4, "sk-p");
  assert.equal(clean.nested.hasProxyManaged, true);
  assert.equal(clean.nested.apiKey, "[REDACTED]");
  assert.equal(clean.nested.prompt, "[REDACTED]");
  assert.ok(clean.proxyCreds.includes("http://[REDACTED]@127.0.0.1:7890"));
});

test("feedback probe: reads only 6 allowlisted proxy envs, classifies Fake-IP 198.18.0.0/15, and records TLS/clock skew gracefully", async () => {
  const proxySummary = feedbackProbeMod.collectProxyEnv({
    HTTPS_PROXY: "http://user1:topsecret99@127.0.0.1:7890",
    NO_PROXY: "localhost,127.0.0.1",
    SSL_CERT_FILE: "/Users/alice/certs/corp.pem",
    SECRET_UNRELATED_ENV: "sk-must-never-be-read-1234567890",
    AWS_SECRET_ACCESS_KEY: "super-secret-aws-key",
  });

  const proxyJson = JSON.stringify(proxySummary);
  assert.equal(proxySummary.httpsProxy, "http://[REDACTED]@127.0.0.1:7890");
  assert.equal(proxySummary.hasLocalProxy, true);
  assert.equal(proxySummary.localProxyTarget, "127.0.0.1:7890");
  assert.equal(proxySummary.sslCertFile, "~/certs/corp.pem");
  assert.equal(proxyJson.includes("topsecret99"), false);
  assert.equal(proxyJson.includes("sk-must-never-be-read"), false);
  assert.equal(proxyJson.includes("super-secret-aws-key"), false);

  assert.equal(feedbackProbeMod.classifyIpAddress("198.18.0.1"), "fake_ip");
  assert.equal(feedbackProbeMod.classifyIpAddress("198.19.255.254"), "fake_ip");
  assert.equal(feedbackProbeMod.classifyIpAddress("::ffff:198.18.1.2"), "fake_ip");
  assert.equal(feedbackProbeMod.classifyIpAddress("127.0.0.1"), "loopback");
  assert.equal(feedbackProbeMod.classifyIpAddress("10.0.0.5"), "private");
  assert.equal(feedbackProbeMod.classifyIpAddress("104.21.10.2"), "public");

  const { networkProbes } = await feedbackProbeMod.runNetworkProbes({
    env: { HTTPS_PROXY: "http://127.0.0.1:7890" },
    dnsLookup: async (host) =>
      host === "www.token-matrix.com"
        ? [{ address: "198.18.0.12", family: 4 }]
        : [{ address: "104.21.10.2", family: 4 }],
    tlsProbe: async (host) =>
      host === "www.token-matrix.com"
        ? { ok: false, issuer: null, subject: null, ms: 42, error: "UNABLE_TO_VERIFY_LEAF_SIGNATURE" }
        : { ok: true, issuer: "WE1", subject: host, ms: 35, error: null },
    httpProbe: async (host) =>
      host === "www.token-matrix.com"
        ? { ok: false, status: null, ms: 55, error: "ECONNREFUSED", clockSkewMs: null }
        : { ok: true, status: 200, ms: 88, error: null, clockSkewMs: 420_000 },
  });

  assert.equal(networkProbes.length, 3);
  assert.equal(networkProbes[0]?.host, "www.token-matrix.com");
  assert.equal(networkProbes[0]?.ipClass, "fake_ip");
  assert.equal(networkProbes[0]?.tlsOk, false);
  assert.equal(networkProbes[1]?.httpsOk, true);
  assert.equal(networkProbes[1]?.clockSkewMs, 420_000);
});

test("feedback collector & diagnoseLocally: isolated tmpdir collection never reads cc-switch.db and hits all deterministic self-diagnosis rules", async () => {
  const tmpHome = path.join(os.tmpdir(), `tm-fb-col-${crypto.randomBytes(6).toString("hex")}`);
  const nowMs = Date.parse("2027-01-02T12:00:00Z");

  try {
    // 1. tm-media blackbox NDJSON (with a corrupted line & secret bait & recent #M8A2F9 failure)
    const bbDir = path.join(tmpHome, ".token-matrix", "blackbox");
    fs.mkdirSync(bbDir, { recursive: true });
    fs.writeFileSync(
      path.join(bbDir, "tm-media.ndjson"),
      [
        JSON.stringify({
          v: 1,
          ts: "2027-01-02T11:55:00Z",
          ver: "0.7.1",
          tool: "media_generate",
          model: "kling-v2",
          ok: false,
          http_status: 422,
          error_code: "EDGE_DOWNLOAD_TIMEOUT",
          short_ref: "M8A2F9",
          prompt: "SECRET_PROMPT_SHOULD_BE_STRIPPED",
        }),
        "{broken-json-line",
      ].join("\n"),
      "utf8",
    );

    // 2. setup.log & setup-state.json (macOS path under tmpHome)
    const setupDir = path.join(tmpHome, "Library", "Application Support", "com.tokenmatrix.setup");
    fs.mkdirSync(path.join(setupDir, "logs"), { recursive: true });
    fs.writeFileSync(
      path.join(setupDir, "logs", "setup.log"),
      `INFO startup at ${tmpHome}/bin with Bearer sk-setup-log-secret12345678\nWARN something`,
      "utf8",
    );
    fs.writeFileSync(
      path.join(setupDir, "setup-state.json"),
      JSON.stringify({ managedLifecycle: "configured", lastAppVersion: "0.6.6", keyFingerprint: "fp_secret" }),
      "utf8",
    );

    // 3. CC Switch settings.json + bait cc-switch.db (MUST NEVER BE READ)
    const ccDir = path.join(tmpHome, ".cc-switch");
    fs.mkdirSync(ccDir, { recursive: true });
    fs.writeFileSync(
      path.join(ccDir, "settings.json"),
      JSON.stringify({ currentProviderClaude: "token-matrix", currentProviderCodex: "token-matrix" }),
      "utf8",
    );
    fs.writeFileSync(
      path.join(ccDir, "cc-switch.db"),
      "SQLITE_BAIT sk-ccswitch-db-never-read-99999999",
      "utf8",
    );

    // 4. Live client configs (Claude with PROXY_MANAGED + 15721 + tm-media low timeout, Codex with secret)
    const claudeDir = path.join(tmpHome, ".claude");
    fs.mkdirSync(claudeDir, { recursive: true });
    fs.writeFileSync(
      path.join(claudeDir, "settings.json"),
      JSON.stringify({
        env: {
          ANTHROPIC_BASE_URL: "http://127.0.0.1:15721",
          ANTHROPIC_AUTH_TOKEN: "PROXY_MANAGED",
          MCP_TOOL_TIMEOUT: "60000",
        },
        mcpServers: { "tm-media": { command: "tm-media" } },
      }),
      "utf8",
    );

    const codexDir = path.join(tmpHome, ".codex");
    fs.mkdirSync(codexDir, { recursive: true });
    fs.writeFileSync(
      path.join(codexDir, "config.toml"),
      [
        'base_url = "https://token-matrix.com/v1"',
        'experimental_bearer_token = "sk-codex-live-secret-99999999"',
        "[mcp_servers.tm-media]",
        "tool_timeout_sec = 300",
      ].join("\n"),
      "utf8",
    );

    // 5. Orca daemon.log (old error filtered out, recent error kept & redacted, INFO skipped) & Crashpad
    const orcaDir = path.join(tmpHome, "Library", "Application Support", "orca");
    fs.mkdirSync(path.join(orcaDir, "logs"), { recursive: true });
    fs.mkdirSync(path.join(orcaDir, "Crashpad", "completed"), { recursive: true });
    fs.writeFileSync(
      path.join(orcaDir, "logs", "daemon.log"),
      [
        "2027-01-02T11:00:00Z ERROR old-line-outside-10m-window",
        "2027-01-02T11:58:00Z INFO routine-info-skipped",
        `2027-01-02T11:59:00Z ERROR tm-media stdio failed at ${tmpHome}/bin token=tmo_daemon_secret_123456`,
      ].join("\n"),
      "utf8",
    );
    fs.writeFileSync(path.join(orcaDir, "Crashpad", "completed", "crash1.dmp"), "minidump", "utf8");

    const walletState: WalletSummary = {
      pluginVersion: "1.5.0",
      apiOrigin: "https://www.token-matrix.com",
      authStatus: "signed_in",
      authFlow: "idle",
      authUrl: null,
      account: { nickname: "User", maskedEmail: "us***@example.com" },
      balanceYuan: 0,
      todayYuan: 0,
      monthYuan: 0,
      dailyAvgYuan: 0,
      estDays: 0,
      level: "critical",
      subscription: {
        active: true,
        planName: "Pro 订阅",
        status: "capped",
        expiresAt: "2027-01-20T00:00:00Z",
        daysLeft: 18,
        remainingPct: 0,
        primaryWindow: { window: "5h", label: "5 小时", remainingPct: 0, resetAt: null, capped: true },
        windows: [],
        familyCaps: [],
        fallbackToPayg: false,
        manageUrl: "https://www.token-matrix.com/console/subscription",
      },
      models: [],
      config: workerMod.defaultRemoteConfig("https://www.token-matrix.com"),
      masked: false,
      refreshing: false,
      updatingPlugin: false,
      updateVisible: false,
      lastError: null,
    };

    const collected = await feedbackCollectorMod.collectLocalBlackbox({
      walletState,
      signedIn: true,
      apiOrigin: "https://www.token-matrix.com",
      deps: {
        homedir: tmpHome,
        username: "tester_isolated",
        platform: "darwin",
        arch: "arm64",
        osRelease: "24.3.0",
        env: { HTTPS_PROXY: "http://u:pass123@127.0.0.1:7890" },
        now: () => nowMs,
        pluginVersion: "1.5.0",
        hasOrcaCli: () => true,
        execBinary: async () => ({ ok: false, stdout: "" }),
        runOrcaCliJson: async (args) => {
          if (args[0] === "--version") return { ok: true, stdout: "Orca 1.4.200\n" };
          if (args[0] === "status") return { ok: true, stdout: JSON.stringify({ ok: true, result: { app: { running: true } } }) };
          if (args[0] === "mcp") return { ok: true, stdout: JSON.stringify({ ok: true, result: { servers: [] } }) };
          if (args[0] === "plugin" && args[1] === "list") {
            return {
              ok: true,
              stdout: JSON.stringify({
                ok: true,
                result: {
                  plugins: [
                    { pluginKey: "local.wallet", version: "1.5.0", status: "running", isDev: false },
                    { pluginKey: "jasonmao-msj.wallet", version: "1.4.0", status: "running", isDev: false },
                  ],
                },
              }),
            };
          }
          if (args[0] === "plugin" && args[1] === "logs") {
            return { ok: true, stdout: JSON.stringify({ ok: true, result: { lines: ["wallet started", "err Bearer sk-wallet-log-99999999"] } }) };
          }
          if (args[0] === "diagnostics") {
            return { ok: true, stdout: JSON.stringify({ ok: true, result: { rssBytes: 123456, argv: ["--secret=sk-never-keep-12345678"] } }) };
          }
          return { ok: false, stdout: "" };
        },
        probeNetwork: async () => ({
          proxyEnv: feedbackProbeMod.collectProxyEnv({ HTTPS_PROXY: "http://u:pass123@127.0.0.1:7890" }),
          networkProbes: [
            {
              host: "www.token-matrix.com",
              dnsIps: ["198.18.0.5"],
              ipClass: "fake_ip",
              dnsMs: 10,
              dnsError: null,
              tlsOk: false,
              tlsIssuer: null,
              tlsSubject: null,
              tlsMs: 30,
              tlsError: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
              httpsOk: false,
              httpsStatus: null,
              httpsMs: 35,
              httpsError: "ECONNREFUSED",
              clockSkewMs: null,
            },
          ],
        }),
      },
    });

    const fullJson = JSON.stringify(collected);
    // Absolute secret/privacy leakage assertions
    for (const leaked of [
      "sk-ccswitch-db-never-read",
      "sk-codex-live-secret",
      "sk-setup-log-secret",
      "tmo_daemon_secret",
      "sk-wallet-log-99999999",
      "sk-never-keep-12345678",
      "SECRET_PROMPT_SHOULD_BE_STRIPPED",
      "pass123",
      tmpHome,
    ]) {
      assert.equal(fullJson.includes(leaked), false, `blackbox must NEVER contain: ${leaked}`);
    }

    assert.equal(collected.suggestedCategory, "media");
    assert.deepEqual(collected.extractedShortRefs, ["M8A2F9"]);
    assert.equal(collected.recentMediaHint?.shortRef, "M8A2F9");
    assert.equal(collected.fullBlackbox.configHealth?.claude.hasProxyManaged, true);
    assert.equal(collected.fullBlackbox.configHealth?.claude.hasStaleProxy15721, true);
    assert.equal(collected.fullBlackbox.configHealth?.codex.hasKey, true);
    assert.equal(collected.fullBlackbox.configHealth?.codex.keyPrefix4, "sk-c");
    assert.equal(collected.fullBlackbox.orcaDaemonErrorsTail.length, 1);
    assert.ok(collected.fullBlackbox.crashpadLatestMtime);
    assert.equal((collected.fullBlackbox.orcaMemorySummary as Record<string, unknown>)?.rssBytes, 123456);

    const diagCodes = new Set(collected.selfDiagnosis.map((d) => d.code));
    assert.ok(diagCodes.has("subscription_capped_no_fallback"));
    assert.ok(diagCodes.has("network_fake_ip_tls"));
    assert.ok(diagCodes.has("stale_proxy_managed"));
    assert.ok(diagCodes.has("tm_media_missing"));
    assert.ok(diagCodes.has("orca_version_old"));
    assert.ok(diagCodes.has("wallet_plugin_duplicate"));
    assert.ok(diagCodes.has("claude_mcp_timeout_low"));

    // Verify transparent toggle filtering keeps preview bytes === transmitted bytes
    const withoutOrcaLogs = feedbackCollectorMod.buildFinalFeedbackPayload({
      category: "media",
      description: "测试提交",
      clientMeta: collected.clientMeta,
      extractedShortRefs: collected.extractedShortRefs,
      fullBlackbox: collected.fullBlackbox,
      selfDiagnosis: collected.selfDiagnosis,
      includeOptions: { includeEnvConfig: true, includeMediaNetwork: true, includeOrcaLogs: false },
    });
    assert.deepEqual(withoutOrcaLogs.payload.localBlackbox.orcaDaemonErrorsTail, []);
    assert.deepEqual(withoutOrcaLogs.payload.localBlackbox.orcaWalletLogsTail, []);
    assert.equal(withoutOrcaLogs.payload.localBlackbox.crashpadLatestMtime, null);
    assert.equal(withoutOrcaLogs.payload.localBlackbox.orcaMemorySummary, null);
    assert.equal(Buffer.byteLength(withoutOrcaLogs.json, "utf8"), withoutOrcaLogs.bytes);

    // Also verify payg balance_zero diagnosis when no active subscription
    const zeroPaygDiag = feedbackCollectorMod.diagnoseLocally(
      collected.fullBlackbox,
      { ...walletState, subscription: null, balanceYuan: 0 },
      collected.clientMeta,
      nowMs,
    );
    assert.ok(zeroPaygDiag.selfDiagnosis.some((d) => d.code === "balance_zero"));

    // Core hosts healthy + media.token-matrix.com Fake-IP failure must warn as media_host_unreachable, NOT network_fake_ip_tls
    const mediaOnlyBlackbox = {
      ...collected.fullBlackbox,
      configHealth: collected.fullBlackbox.configHealth
        ? { ...collected.fullBlackbox.configHealth, installerDetected: true }
        : null,
      networkProbes: [
        {
          host: "www.token-matrix.com",
          dnsIps: ["1.2.3.4"],
          ipClass: "public" as const,
          dnsMs: 12,
          dnsError: null,
          tlsOk: true,
          tlsIssuer: "Cloudflare",
          tlsSubject: "token-matrix.com",
          tlsMs: 30,
          tlsError: null,
          httpsOk: true,
          httpsStatus: 200,
          httpsMs: 45,
          httpsError: null,
          clockSkewMs: 100,
        },
        {
          host: "media.token-matrix.com",
          dnsIps: ["198.18.0.5"],
          ipClass: "fake_ip" as const,
          dnsMs: 2,
          dnsError: null,
          tlsOk: false,
          tlsIssuer: null,
          tlsSubject: null,
          tlsMs: 10,
          tlsError: "ECONNRESET",
          httpsOk: false,
          httpsStatus: null,
          httpsMs: 12,
          httpsError: "ECONNRESET",
          clockSkewMs: null,
        },
      ],
    };
    const mediaOnlyDiag = feedbackCollectorMod.diagnoseLocally(
      mediaOnlyBlackbox,
      walletState,
      collected.clientMeta,
      nowMs,
    );
    assert.equal(mediaOnlyDiag.selfDiagnosis.some((d) => d.code === "network_fake_ip_tls"), false);
    const mediaWarn = mediaOnlyDiag.selfDiagnosis.find((d) => d.code === "media_host_unreachable");
    assert.ok(mediaWarn);
    assert.equal(mediaWarn.severity, "warn");
    const staleProxyItem = mediaOnlyDiag.selfDiagnosis.find((d) => d.code === "stale_proxy_managed");
    assert.equal(staleProxyItem?.actionLabel, "打开安装助手");
    assert.equal(staleProxyItem?.actionType, "open_installer");

    // Verify native installer launcher prefers bundle ID on macOS and falls back to /#download cleanly
    const calls: Array<{ cmd: string; args: readonly string[] }> = [];
    const okLaunch = await feedbackCollectorMod.launchLocalInstallerApp({
      apiOrigin: "https://www.token-matrix.com",
      platform: "darwin",
      homedir: tmpHome,
      execBinary: async (cmd, args) => {
        calls.push({ cmd, args });
        return { ok: true, stdout: "" };
      },
    });
    assert.equal(okLaunch.ok, true);
    assert.equal(okLaunch.method, "native");
    assert.deepEqual(calls[0], { cmd: "open", args: ["-b", "com.tokenmatrix.setup"] });

    const failLaunch = await feedbackCollectorMod.launchLocalInstallerApp({
      apiOrigin: "https://www.token-matrix.com",
      platform: "darwin",
      homedir: tmpHome,
      execBinary: async () => ({ ok: false, stdout: "" }),
    });
    assert.equal(failLaunch.ok, false);
    assert.equal(failLaunch.fallbackUrl, "https://www.token-matrix.com/#download");

    // Verify Orca session listing + on-demand selected session redaction
    const redactor = feedbackRedactorMod.createRedactor({ homedir: "/Users/alice", username: "alice" });
    const sessions = feedbackCollectorMod.summarizeOrcaAgentSessions(
      {
        result: {
          agents: [
            { orcaSessionId: "orca_session_id:s1", agent: "codex", title: "修复 /Users/alice/app 报错 sk-live-secret123456", state: "done", updatedAt: 1000 },
            { orcaSessionId: "orca_session_id:s2", agent: "omp", title: "生视频失败", state: "done", updatedAt: 2000 },
          ],
        },
      },
      redactor,
    );
    assert.equal(sessions.length, 2);
    assert.equal(sessions[0]?.orcaSessionId, "orca_session_id:s2");
    assert.equal(sessions[0]?.agentLabel, "Orca");
    assert.equal(sessions[1]?.agentLabel, "Codex");
    assert.equal(sessions[1]?.title.includes("sk-live-secret123456"), false);
    assert.equal(sessions[1]?.title.includes("/Users/alice"), false);

    const snap = await feedbackCollectorMod.readSelectedOrcaSessionSnapshot({
      sessionOption: sessions[1]!,
      redactor,
      runCli: async () => ({
        ok: true,
        stdout: JSON.stringify({
          result: {
            state: "done",
            entries: [
              { kind: "tool", name: "media_generate", state: "error" },
              { kind: "message", role: "assistant", text: "任务 #M8A2F9 失败，sk-proj-LeakedSecret999 在 /Users/alice/demo" },
            ],
          },
        }),
      }),
    });
    assert.ok(snap);
    assert.equal(snap.entries.length, 2);
    assert.equal(snap.entries[1]?.text?.includes("sk-proj-LeakedSecret999"), false);
    assert.equal(snap.entries[1]?.text?.includes("/Users/alice"), false);
    assert.ok(snap.entries[1]?.text?.includes("#M8A2F9"));
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("feedback AttachmentStagingStore: magic bytes, <= 450 KiB cap, max 3 images, and 5-minute TTL eviction", () => {
  let fakeNow = 1_760_000_000_000;
  const store = new feedbackSubmitMod.AttachmentStagingStore(() => fakeNow);

  const validPng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
  const validWebp = Buffer.from("52494646100000005745425056503820", "hex");
  const validJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
  const badMagic = Buffer.from("NOT_AN_IMAGE_PAYLOAD", "utf8");

  // Reject invalid magic bytes
  const badRes = store.stage({ draftId: "d1", name: "evil.png", base64: badMagic.toString("base64") });
  assert.equal(badRes.ok, false);

  // Reject > 450 KiB single image
  const oversized = Buffer.concat([validPng, new Uint8Array(451 * 1024).fill(0x41)]);
  const bigRes = store.stage({ draftId: "d1", name: "huge.png", base64: oversized.toString("base64") });
  assert.equal(bigRes.ok, false);

  // Accept up to 3 valid images (WebP / PNG / JPEG), each chunk well below 1 MiB IPC cap
  const r1 = store.stage({ draftId: "d1", name: "../shot 1.webp", base64: validWebp.toString("base64") });
  const r2 = store.stage({ draftId: "d1", name: "shot2.png", base64: validPng.toString("base64") });
  const r3 = store.stage({ draftId: "d1", name: "shot3.jpg", base64: validJpeg.toString("base64") });
  assert.equal(r1.ok, true);
  assert.equal(r1.attachment?.mimeType, "image/webp");
  assert.equal(r1.attachment?.name, "shot_1.webp");
  assert.equal(r2.ok, true);
  assert.equal(r3.ok, true);
  assert.equal(r3.totalCount, 3);

  // 4th image rejected
  const r4 = store.stage({ draftId: "d1", name: "shot4.png", base64: validPng.toString("base64") });
  assert.equal(r4.ok, false);
  assert.equal(r4.totalCount, 3);

  // Remove one -> count drops to 2
  const rem = store.remove("d1", r2.attachment!.id);
  assert.equal(rem.ok, true);
  assert.equal(rem.totalCount, 2);

  // Advance clock > 5 minutes -> auto-evicted
  fakeNow += feedbackSubmitMod.ATTACHMENT_TTL_MS + 1_000;
  assert.equal(store.getAttachments("d1").length, 0);
});

test("worker feedback RPC E2E: JSON & multipart upload, on-demand recent tickets, offline fallback, and zero /summary poll contamination", async () => {
  const mock = startMockMatrixServer();
  const capturedFeedbackRequests: Array<{
    method: string;
    contentType: string;
    pluginVersion: string;
    auth: string;
    rawBody: Uint8Array;
  }> = [];
  let failNextPost = false;

  mock.setCustomRouteHandler((req, res, reqUrl) => {
    if (reqUrl.pathname !== "/api/plugin/feedback") return false;
    const headers = readRequestHeaders(req);
    const method = (req.method || "GET").toUpperCase();
    // Note: startMockMatrixServer already consumed body before calling customRouteHandler? No, let's check:
    // In startMockMatrixServer, customRouteHandler runs inside req.on("end") with string body.
    // For binary multipart fidelity, we assert via feedbackHttpDeps or direct HTTP route below.
    if (method === "GET") {
      capturedFeedbackRequests.push({
        method,
        contentType: String(headers["content-type"] || ""),
        pluginVersion: String(headers["x-tm-plugin-version"] || ""),
        auth: String(headers.authorization || ""),
        rawBody: Buffer.from(""),
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          tickets: [
            {
              ticketRef: "FB-9K2M1Q",
              category: "media",
              status: "resolved",
              createdAt: "2027-01-02T11:30:01Z",
              publicReply: "已核查上游超时并自动退还预占额度。",
              repliedAt: "2027-01-02T11:35:00Z",
              shortRefs: ["M8A2F9"],
            },
          ],
        }),
      );
      return true;
    }
    return false;
  });

  // Dedicated binary-accurate feedback HTTP capture server so multipart bytes are verified raw.
  let feedbackPosts: Array<{
    contentType: string;
    pluginVersion: string;
    auth: string;
    bodyBuf: Uint8Array;
  }> = [];
  const fbOrigin = await mock.listen();

  const customFetch: typeof fetch = async (input, init) => {
    const urlStr = String(input);
    if (urlStr.endsWith("/api/plugin/feedback") && (init?.method || "GET").toUpperCase() === "POST") {
      const h = (init?.headers || {}) as Record<string, string>;
      const rawBody = init?.body;
      const bodyBuf =
        typeof rawBody === "string"
          ? Buffer.from(rawBody, "utf8")
          : rawBody instanceof Uint8Array
            ? Buffer.from(rawBody)
            : Buffer.from("");
      feedbackPosts.push({
        contentType: h["content-type"] || "",
        pluginVersion: h["x-tm-plugin-version"] || "",
        auth: h.authorization || "",
        bodyBuf,
      });
      if (failNextPost) {
        return new Response(JSON.stringify({ message: "upstream unavailable" }), {
          status: 503,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({
          ok: true,
          ticketRef: feedbackPosts.length === 1 ? "FB-1A2B3C" : "FB-9K2M1Q",
          status: "open",
          createdAt: "2027-01-02T11:30:01Z",
          selfDiagnosis: [],
          attachedShortRefs: ["M8A2F9"],
        }),
        { status: 201, headers: { "content-type": "application/json" } },
      );
    }
    return fetch(input, init);
  };

  const stubCollectorDeps: feedbackCollectorMod.CollectorDeps = {
    homedir: path.join(os.tmpdir(), "nonexistent-tm-fb-home"),
    platform: "darwin",
    arch: "arm64",
    osRelease: "24.3.0",
    env: {},
    hasOrcaCli: () => true,
    execBinary: async () => ({ ok: true, stdout: JSON.stringify({ ok: true, hasApiKey: true }) }),
    runOrcaCliJson: async (args) =>
      args[0] === "--version" ? { ok: true, stdout: "Orca 1.4.320\n" } : { ok: true, stdout: "{}" },
    probeNetwork: async () => ({
      proxyEnv: feedbackProbeMod.collectProxyEnv({}),
      networkProbes: [
        {
          host: "www.token-matrix.com",
          dnsIps: ["104.21.1.1"],
          ipClass: "public",
          dnsMs: 12,
          dnsError: null,
          tlsOk: true,
          tlsIssuer: "WE1",
          tlsSubject: "www.token-matrix.com",
          tlsMs: 25,
          tlsError: null,
          httpsOk: true,
          httpsStatus: 200,
          httpsMs: 60,
          httpsError: null,
          clockSkewMs: 120,
        },
      ],
    }),
  };

  const scheduler = createFakeScheduler(Date.parse("2027-01-02T11:30:00Z"), 0.5);
  workerMod.setWorkerRuntimeForTest({
    ...scheduler.overrides,
    feedbackCollectorDeps: stubCollectorDeps,
    feedbackHttpDeps: { fetchFn: customFetch },
  });

  const worker = await mountWorker(workerMod, {
    host: mockHost({
      settings: { apiOrigin: fbOrigin },
      secrets: { "wallet.readToken": mock.token },
    }),
  });

  try {
    // 1) Normal /summary poll fires ZERO feedback requests
    scheduler.fireActiveTimer();
    await waitFor(() => mock.getStats().summaryCalls === 1, "summary polled once");
    assert.equal(feedbackPosts.length, 0);
    assert.equal(capturedFeedbackRequests.length, 0, "/summary poll must NEVER call GET /api/plugin/feedback");

    // 2) On-demand feedback:collect + JSON-only submit (no attachments)
    const collected1 = (await worker.request("feedback:collect", {
      includeEnvConfig: true,
      includeMediaNetwork: true,
      includeOrcaLogs: true,
    })) as unknown as FeedbackCollectResult;
    assert.equal(collected1.ok, true);
    assert.ok(collected1.draftId.startsWith("fbd_"));
    assert.ok(collected1.previewBytes < 200 * 1024);

    const submitJsonRes = (await worker.request("feedback:submit", {
      draftId: collected1.draftId,
      category: "chat",
      description: "对话报错 503，附带 sk-should-be-stripped-1234567890",
      includeEnvConfig: true,
      includeMediaNetwork: true,
      includeOrcaLogs: false,
    })) as unknown as FeedbackSubmitResult;
    assert.equal(submitJsonRes.ok, true);
    assert.equal(submitJsonRes.ticketRef, "FB-1A2B3C");
    assert.equal(feedbackPosts.length, 1);
    assert.ok(feedbackPosts[0]!.contentType.startsWith("application/json"));
    assert.equal(feedbackPosts[0]!.pluginVersion, "1.5.0");
    assert.equal(feedbackPosts[0]!.auth, `Bearer ${mock.token}`);
    const sentJsonText = new TextDecoder("utf-8").decode(feedbackPosts[0]!.bodyBuf);
    assert.equal(sentJsonText.includes("sk-should-be-stripped"), false);

    // 3) Chunked attachment staging + multipart/form-data submit
    const collected2 = (await worker.request("feedback:collect")) as unknown as FeedbackCollectResult;
    const validWebp = Buffer.from("52494646100000005745425056503820", "hex");
    const stageRes = (await worker.request("feedback:stageAttachment", {
      draftId: collected2.draftId,
      name: "error.webp",
      base64: validWebp.toString("base64"),
    })) as unknown as StageAttachmentResult;
    assert.equal(stageRes.ok, true);
    assert.equal(stageRes.totalCount, 1);

    const submitMpRes = (await worker.request("feedback:submit", {
      draftId: collected2.draftId,
      category: "media",
      description: "生视频失败",
      includeEnvConfig: true,
      includeMediaNetwork: true,
      includeOrcaLogs: true,
    })) as unknown as FeedbackSubmitResult;
    assert.equal(submitMpRes.ok, true);
    assert.equal(submitMpRes.ticketRef, "FB-9K2M1Q");
    assert.equal(feedbackPosts.length, 2);
    assert.ok(feedbackPosts[1]!.contentType.startsWith("multipart/form-data; boundary="));
    const mpText = new TextDecoder("latin1").decode(feedbackPosts[1]!.bodyBuf);
    assert.ok(mpText.includes('name="payload"'));
    assert.ok(mpText.includes('name="attachments"; filename="error.webp"'));
    assert.ok(mpText.includes("Content-Type: image/webp"));

    // 4) On-demand GET /api/plugin/feedback fetches & merges staff publicReply into local storage
    const histRes = (await worker.request("feedback:getRecentTickets", {
      refresh: true,
    })) as unknown as GetRecentTicketsResult;
    assert.equal(histRes.ok, true);
    assert.equal(histRes.remoteSynced, true);
    assert.equal(capturedFeedbackRequests.length, 1);
    assert.equal(capturedFeedbackRequests[0]!.pluginVersion, "1.5.0");
    const repliedTicket = histRes.tickets.find((t) => t.ticketRef === "FB-9K2M1Q");
    assert.equal(repliedTicket?.publicReply, "已核查上游超时并自动退还预占额度。");

    // 5) Server failure triggers offlineFallbackReady with full redacted payload
    failNextPost = true;
    const collected3 = (await worker.request("feedback:collect")) as unknown as FeedbackCollectResult;
    const failedRes = (await worker.request("feedback:submit", {
      draftId: collected3.draftId,
      category: "network",
      description: "提交失败降级测试",
      includeEnvConfig: true,
      includeMediaNetwork: true,
      includeOrcaLogs: true,
    })) as unknown as FeedbackSubmitResult;
    assert.equal(failedRes.ok, false);
    assert.equal(failedRes.offlineFallbackReady, true);
    assert.ok(failedRes.finalPayload);

    // 6) Signed-out offline mode still allows collect + returns offlineFallbackReady on submit
    await worker.request("wallet:signOut");
    const signedOutCollect = (await worker.request("feedback:collect")) as unknown as FeedbackCollectResult;
    assert.equal(signedOutCollect.ok, true);
    assert.equal(signedOutCollect.signedIn, false);
    const signedOutSubmit = (await worker.request("feedback:submit", {
      draftId: signedOutCollect.draftId,
      category: "network",
      description: "无法登录",
      includeEnvConfig: true,
      includeMediaNetwork: true,
      includeOrcaLogs: true,
    })) as unknown as FeedbackSubmitResult;
    assert.equal(signedOutSubmit.ok, false);
    assert.equal(signedOutSubmit.unauthenticated, true);
    assert.equal(signedOutSubmit.offlineFallbackReady, true);
    assert.ok(signedOutSubmit.finalPayload);
  } finally {
    await worker.deactivate();
    workerMod.setWorkerRuntimeForTest(null);
    mock.close();
  }
});

test("v1.5.0 silent self-update compatibility guard: real v1.5.0 bundle passes validateBundleJson() and manifest capabilities/contributes match origin/main byte-for-byte", () => {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const manifestPath = path.join(rootDir, "orca-plugin.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as {
    version: string;
    engines: { orca: string };
    capabilities: unknown;
    contributes: unknown;
  };
  assert.equal(manifest.version, "1.5.0");

  // 1) Exact byte-level parity of `capabilities` and `contributes` against `origin/main` (zero re-approval risk)
  const expectedCapabilities = [
    { kind: "storage:own" },
    { kind: "settings:own" },
    { kind: "secrets:own" },
    { kind: "notifications:show" },
  ];
  assert.deepEqual(manifest.capabilities, expectedCapabilities);

  const contributes = manifest.contributes as Record<string, unknown>;
  assert.deepEqual(
    Object.keys(contributes).sort(),
    ["commands", "panels", "settings", "statusBarItems"],
    "contributes keys must NOT expand (no hooks / mcpServers / etc.)",
  );
  assert.deepEqual(
    (contributes.commands as Array<{ id: string }>).map((c) => c.id),
    ["wallet.openPanel", "wallet.refresh", "wallet.togglePrivacy", "wallet.signOut"],
  );

  // 2) Pack real workspace runtime files exactly as `scripts/pack-release.mjs` does and run `validateBundleJson()`
  const relPaths: string[] = ["orca-plugin.json"];
  if (fs.existsSync(path.join(rootDir, "tsconfig.json"))) {
    relPaths.push("tsconfig.json");
  }
  const walkRuntime = (subDir: string) => {
    const absDir = path.join(rootDir, subDir);
    if (!fs.existsSync(absDir)) return;
    for (const name of fs.readdirSync(absDir)) {
      if (name.startsWith(".")) continue;
      const rel = `${subDir}/${name}`;
      const abs = path.join(rootDir, rel);
      const st = fs.lstatSync(abs);
      if (st.isDirectory()) {
        walkRuntime(rel);
      } else if (st.isFile()) {
        if (subDir.startsWith("src") && /\.(?:test|spec)\.[cm]?[jt]s$/i.test(name)) continue;
        relPaths.push(rel);
      }
    }
  };
  walkRuntime("assets");
  walkRuntime("src");
  relPaths.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  assert.ok(relPaths.includes("src/feedback/redactor.ts"));
  assert.ok(relPaths.includes("src/feedback/probe.ts"));
  assert.ok(relPaths.includes("src/feedback/collector.ts"));
  assert.ok(relPaths.includes("src/feedback/submit.ts"));
  assert.ok(relPaths.length <= updaterMod.MAX_BUNDLE_FILES, `file count ${relPaths.length} <= 32`);

  const packedFiles = relPaths.map((relPath) => {
    const bytes = fs.readFileSync(path.join(rootDir, relPath));
    return {
      path: relPath,
      size: bytes.byteLength,
      sha256: updaterMod.sha256Hex(bytes),
      base64: bytes.toString("base64"),
    };
  });

  const bundlePayload = {
    schemaVersion: 1,
    pluginId: "wallet",
    version: "1.5.0",
    minOrca: manifest.engines.orca.replace(/^>=\s*/, ""),
    publishedAt: "2027-01-02T12:00:00Z",
    files: packedFiles,
  };
  const uncompressed = Buffer.from(JSON.stringify(bundlePayload), "utf8");
  const compressed = zlib.gzipSync(uncompressed, { level: 9 });

  assert.ok(
    compressed.byteLength < updaterMod.MAX_BUNDLE_COMPRESSED_BYTES,
    `compressed v1.5.0 bundle (${compressed.byteLength} B) must stay well under 512 KiB`,
  );

  // Must pass existing stock `validateBundleJson()` cleanly!
  const verified = updaterMod.validateBundleJson(uncompressed, "1.5.0", {
    sha256: updaterMod.sha256Hex(compressed),
    compressedSize: compressed.byteLength,
  });
  assert.equal(verified.version, "1.5.0");
  assert.equal(verified.files.length, packedFiles.length);

  // 3) Check zero forbidden term ("套餐") across all feedback modules too
  for (const rel of relPaths) {
    if (rel.endsWith(".ts") || rel.endsWith(".html") || rel.endsWith(".json")) {
      const content = fs.readFileSync(path.join(rootDir, rel), "utf8");
      assert.equal(content.includes("套餐"), false, `${rel} must not contain forbidden term 套餐`);
    }
  }

  // 4) Check panel.html minimal 3-block feedback drawer markers & exact payload parity
  const panelHtml = fs.readFileSync(path.join(rootDir, "src", "panel.html"), "utf8");
  for (const marker of [
    'id="btn-feedback" class="ico-btn"',
    'id="btn-wallet-feedback-foot"',
    'id="feedback-intro-bar"',
    'id="btn-fb-intro-go"',
    'id="btn-fb-intro-dismiss"',
    'id="btn-invite-collapse"',
    'id="invite-mini-bar"',
    'id="btn-invite-mini-copy"',
    'id="btn-auth-feedback"',
    'id="feedback-view"',
    'id="fb-diag-box"',
    'id="btn-fb-diag-toggle"',
    'id="fb-session-trigger"',
    'id="fb-session-menu"',
    'id="btn-fb-submit"',
    "打开安装助手自动修复",
    'id="fb-history-wrap"',
    "window.orca.files.saveAs",
    "feedback:collect",
    "feedback:stageAttachment",
    "feedback:removeAttachment",
    "feedback:submit",
    "feedback:openInstaller",
    "feedback:getRecentTickets",
  ]) {
    assert.ok(panelHtml.includes(marker), `panel.html must include ${marker}`);
  }
  for (const clutter of ["透明附带数据", "预览完整发送内容", "脱敏诊断包", "所见即所发", "<select"]) {
    assert.equal(panelHtml.includes(clutter), false, `panel.html must stay minimal without "${clutter}"`);
  }

  // Extract inline `clientRedactDesc` & `buildClientFeedbackPayload` from panel.html and assert
  // byte-for-byte identity with Worker's `buildFinalFeedbackPayload` across toggle combinations.
  const scriptContent = /<script\b[^>]*>([\s\S]*?)<\/script>/i.exec(panelHtml)?.[1] ?? "";
  const startIdx = scriptContent.indexOf("function clientRedactDesc(");
  const endIdx = scriptContent.indexOf("function refreshFeedbackPreview(");
  assert.ok(startIdx >= 0 && endIdx > startIdx, "expected preview builders in panel.html");
  const previewSnippet = scriptContent.slice(startIdx, endIdx);

  const runPanelPreview = new Function(
    "feedbackDraft",
    "feedbackCategory",
    "feedbackToggles",
    "descValue",
    `const $ = () => ({ value: descValue });\n${previewSnippet}\nreturn buildClientFeedbackPayload();`,
  ) as (
    draft: unknown,
    cat: string,
    toggles: { env: boolean; media: boolean; orca: boolean },
    desc: string,
  ) => unknown;

  const sampleBlackbox = {
    collectedAt: "2027-01-02T12:00:00.000Z",
    tmMediaEvents: [{ v: 1, short_ref: "M8A2F9", ok: false }],
    tmMediaSelfCheck: { ok: true, hasApiKey: true },
    setupLogTail: ["INFO line 1"],
    setupState: { managedLifecycle: "configured" },
    configHealth: null,
    proxyEnv: null,
    networkProbes: [],
    orcaStatus: { ok: true },
    orcaMcpList: { ok: true, count: 1 },
    orcaPluginList: { ok: true, count: 1 },
    orcaWalletLogsTail: ["wallet ok"],
    orcaDaemonErrorsTail: ["ERROR sample"],
    orcaMemorySummary: { ok: true, rssBytes: 100 },
    crashpadLatestMtime: "2027-01-02T11:50:00.000Z",
  };
  const sampleMeta = {
    source: "orca_plugin" as const,
    pluginVersion: "1.5.0",
    orcaVersion: "1.4.320",
    os: "darwin",
    arch: "arm64",
    osRelease: "24.3.0",
  };
  const sampleDraft = {
    clientMeta: sampleMeta,
    extractedShortRefs: ["M8A2F9"],
    fullBlackbox: sampleBlackbox,
    selfDiagnosis: [],
  };

  for (const toggles of [
    { env: true, media: true, orca: true },
    { env: true, media: true, orca: false },
    { env: false, media: true, orca: false },
    { env: true, media: false, orca: true },
  ]) {
    const desc = "报错含 sk-proj-Secret1234567890 和 /Users/alice/test.png";
    const clientPayload = runPanelPreview(sampleDraft, "media", toggles, desc);
    const workerBuilt = feedbackCollectorMod.buildFinalFeedbackPayload({
      category: "media",
      description: desc,
      clientMeta: sampleMeta,
      extractedShortRefs: ["M8A2F9"],
      fullBlackbox: sampleBlackbox,
      selfDiagnosis: [],
      includeOptions: {
        includeEnvConfig: toggles.env,
        includeMediaNetwork: toggles.media,
        includeOrcaLogs: toggles.orca,
      },
      redactor: feedbackRedactorMod.createRedactor({ homedir: "/Users/other", username: "other" }),
    });
    assert.equal(
      JSON.stringify(clientPayload),
      workerBuilt.json,
      `panel preview JSON must match worker transmitted JSON byte-for-byte for ${JSON.stringify(toggles)}`,
    );
  }
});

test("session selector progressive 3-tier disclosure (today / 7d / all), empty-tier skip, 50-item cap, and time formatting", () => {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const panelHtml = fs.readFileSync(path.join(rootDir, "src", "panel.html"), "utf8");
  const scriptContent = /<script\b[^>]*>([\s\S]*?)<\/script>/i.exec(panelHtml)?.[1] ?? "";
  const startIdx = scriptContent.indexOf("const FB_SESSION_MAX_ALL =");
  const endIdx = scriptContent.indexOf("function setSessionMenuOpen(");
  assert.ok(startIdx >= 0 && endIdx > startIdx, "expected session tier helpers in src/panel.html");
  const snippet = scriptContent.slice(startIdx, endIdx);

  type SessionOpt = { orcaSessionId: string; agent: string; agentLabel: string; title: string; updatedAtMs: number | null };
  type Plan = {
    tier: "today" | "7d" | "all";
    visible: SessionOpt[];
    emptyText: string;
    expandAction: { nextTier: "7d" | "all"; count: number; label: string } | null;
  };
  const helpers = new Function(
    `${snippet}\nreturn { FB_SESSION_MAX_ALL, getLocalDayStartMs, formatSessionTimeLabel, partitionSessionsByTier, getVisibleSessionsPlan };`,
  )() as {
    FB_SESSION_MAX_ALL: number;
    getLocalDayStartMs: (ms: number) => number;
    formatSessionTimeLabel: (updatedAtMs: number | null, nowMs?: number) => string;
    partitionSessionsByTier: (sessions: SessionOpt[], nowMs?: number) => {
      todayItems: SessionOpt[];
      within7dExtra: SessionOpt[];
      olderExtra: SessionOpt[];
    };
    getVisibleSessionsPlan: (sessions: SessionOpt[], tier: string, nowMs?: number) => Plan;
  };

  // Fixed local time: 2027-01-10 15:30:00 local time
  const nowMs = new Date(2027, 0, 10, 15, 30, 0).getTime();
  const makeSession = (id: string, updatedAtMs: number | null): SessionOpt => ({
    orcaSessionId: id,
    agent: "codex",
    agentLabel: "Codex",
    title: `会话 ${id}`,
    updatedAtMs,
  });

  // 1) Time formatting: 刚刚, 12 分钟前, 今天 HH:mm, 3 天前
  assert.equal(helpers.formatSessionTimeLabel(nowMs - 30_000, nowMs), "刚刚");
  assert.equal(helpers.formatSessionTimeLabel(nowMs - 12 * 60_000, nowMs), "12 分钟前");
  const earlierTodayMs = new Date(2027, 0, 10, 9, 5, 0).getTime();
  assert.equal(helpers.formatSessionTimeLabel(earlierTodayMs, nowMs), "今天 09:05");
  const threeDaysAgoMs = new Date(2027, 0, 7, 14, 0, 0).getTime();
  assert.equal(helpers.formatSessionTimeLabel(threeDaysAgoMs, nowMs), "3 天前");

  // 2) Full 3-tier progression: today (2) -> 7d (+2) -> all (+2)
  const mixed = [
    makeSession("t1", nowMs - 10 * 60_000),
    makeSession("t2", earlierTodayMs),
    makeSession("w1", new Date(2027, 0, 9, 18, 0, 0).getTime()),
    makeSession("w2", threeDaysAgoMs),
    makeSession("o1", new Date(2026, 11, 25, 10, 0, 0).getTime()),
    makeSession("o2", null),
  ];

  const pToday = helpers.getVisibleSessionsPlan(mixed, "today", nowMs);
  assert.equal(pToday.tier, "today");
  assert.deepEqual(pToday.visible.map((s) => s.orcaSessionId), ["t1", "t2"]);
  assert.equal(pToday.emptyText, "");
  assert.deepEqual(pToday.expandAction, {
    nextTier: "7d",
    count: 2,
    label: "… 展开近 7 天（还有 2 条）",
  });

  const p7d = helpers.getVisibleSessionsPlan(mixed, "7d", nowMs);
  assert.equal(p7d.tier, "7d");
  assert.deepEqual(p7d.visible.map((s) => s.orcaSessionId), ["t1", "t2", "w1", "w2"]);
  assert.equal(p7d.emptyText, "");
  assert.deepEqual(p7d.expandAction, {
    nextTier: "all",
    count: 2,
    label: "… 展开全部（还有 2 条）",
  });

  const pAll = helpers.getVisibleSessionsPlan(mixed, "all", nowMs);
  assert.equal(pAll.tier, "all");
  assert.deepEqual(pAll.visible.map((s) => s.orcaSessionId), ["t1", "t2", "w1", "w2", "o1", "o2"]);
  assert.equal(pAll.expandAction, null);

  // 3) Edge case A: today is empty, 7d has items, older has items
  const noToday = mixed.slice(2);
  const pNoToday = helpers.getVisibleSessionsPlan(noToday, "today", nowMs);
  assert.equal(pNoToday.visible.length, 0);
  assert.equal(pNoToday.emptyText, "今天暂无会话");
  assert.equal(pNoToday.expandAction?.nextTier, "7d");
  assert.equal(pNoToday.expandAction?.count, 2);

  // 4) Edge case B: today is empty AND 7d is empty, but older has items -> skips straight to "all"
  const onlyOlder = mixed.slice(4);
  const pOnlyOlder = helpers.getVisibleSessionsPlan(onlyOlder, "today", nowMs);
  assert.equal(pOnlyOlder.visible.length, 0);
  assert.equal(pOnlyOlder.emptyText, "今天暂无会话");
  assert.deepEqual(pOnlyOlder.expandAction, {
    nextTier: "all",
    count: 2,
    label: "… 展开全部（还有 2 条）",
  });

  // 5) Edge case C: only today items -> no expand button
  const onlyToday = mixed.slice(0, 2);
  const pOnlyToday = helpers.getVisibleSessionsPlan(onlyToday, "today", nowMs);
  assert.equal(pOnlyToday.visible.length, 2);
  assert.equal(pOnlyToday.expandAction, null);

  // 6) Edge case D: 50-item cap enforced in both backend summarizeOrcaAgentSessions and frontend "all"
  const sixtyRawAgents = Array.from({ length: 60 }, (_, idx) => ({
    orcaSessionId: `orca_session_id:s_${idx}`,
    agent: "codex",
    title: `对话 ${idx}`,
    state: "done",
    updatedAt: nowMs - (idx + 10) * 86_400_000,
  }));
  const summarized = feedbackCollectorMod.summarizeOrcaAgentSessions(
    { ok: true, result: { agents: sixtyRawAgents } },
    feedbackRedactorMod.createRedactor(),
  );
  assert.equal(summarized.length, 50);
  assert.equal(summarized[0]?.orcaSessionId, "orca_session_id:s_0");
  assert.equal(summarized[49]?.orcaSessionId, "orca_session_id:s_49");

  const sixtyFrontend = sixtyRawAgents.map((a) => makeSession(a.orcaSessionId, a.updatedAt));
  const pCappedAll = helpers.getVisibleSessionsPlan(sixtyFrontend, "all", nowMs);
  assert.equal(pCappedAll.visible.length, 50);
  assert.equal(pCappedAll.expandAction, null);
});

test("one-time feedback intro banner, icon-only top button, and collapsible invite card persistence", async () => {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const panelHtml = fs.readFileSync(path.join(rootDir, "src", "panel.html"), "utf8");

  // 1) Concise product copy, icon-only top feedback button, and collapsible invite mini bar
  assert.ok(panelHtml.includes('id="btn-feedback" class="ico-btn"'), "top feedback button must stay icon-only");
  assert.equal(panelHtml.includes("fb-top-pill"), false, "top feedback button must not use text pill");
  assert.ok(panelHtml.includes("遇到问题？新增一键自诊与反馈"));
  assert.ok(panelHtml.includes("自动检测配置与网络异常，关联当前会话直达排查。"));
  assert.ok(panelHtml.includes("去看看"));
  assert.ok(panelHtml.includes("不再提示"));
  assert.ok(panelHtml.includes("tm_wallet_feedback_intro_v2_dismissed"));
  assert.ok(panelHtml.includes("tm_wallet_referral_collapsed_v1"));
  assert.ok(panelHtml.includes("邀请好友充值，返平台红包"));
  assert.equal(panelHtml.includes("🎁"), false, "collapsed invite strip must use crisp 16x16 SVG icon, not emoji");
  assert.ok(panelHtml.includes('class="foot-strip-ico is-gift"'));
  assert.ok(panelHtml.includes('class="foot-strip-ico is-feedback"'));
  assert.ok(panelHtml.includes("问题反馈"));

  // 2) Extract real `createFeedbackIntroController` & `createReferralCollapseController` from panel.html
  const scriptContent = /<script\b[^>]*>([\s\S]*?)<\/script>/i.exec(panelHtml)?.[1] ?? "";
  const startIdx = scriptContent.indexOf("const FEEDBACK_INTRO_DISMISSED_KEY =");
  const endIdx = scriptContent.indexOf("function renderFeedbackIntroBanner(");
  assert.ok(startIdx >= 0 && endIdx > startIdx, "expected intro & referral controllers in src/panel.html");
  const snippet = scriptContent.slice(startIdx, endIdx);

  type IntroController = {
    isVisible: () => boolean;
    hydrate: () => Promise<boolean>;
    dismiss: () => void;
    go: (openFn: () => void) => void;
  };
  type ReferralController = {
    isCollapsed: () => boolean;
    hydrate: () => Promise<boolean>;
    setCollapsed: (next: boolean) => void;
    toggle: () => void;
  };
  const {
    FEEDBACK_INTRO_DISMISSED_KEY,
    REFERRAL_COLLAPSED_KEY,
    createFeedbackIntroController,
    createReferralCollapseController,
  } = new Function(
    `${snippet}\nreturn { FEEDBACK_INTRO_DISMISSED_KEY, REFERRAL_COLLAPSED_KEY, createFeedbackIntroController, createReferralCollapseController };`,
  )() as {
    FEEDBACK_INTRO_DISMISSED_KEY: string;
    REFERRAL_COLLAPSED_KEY: string;
    createFeedbackIntroController: (deps: {
      localStorage?: { getItem(k: string): string | null; setItem(k: string, v: string): void };
      orcaStorage?: { get(k: string): Promise<unknown>; set(k: string, v: unknown): Promise<void> };
      onChange?: (visible: boolean) => void;
    }) => IntroController;
    createReferralCollapseController: (deps: {
      localStorage?: { getItem(k: string): string | null; setItem(k: string, v: string): void };
      orcaStorage?: { get(k: string): Promise<unknown>; set(k: string, v: unknown): Promise<void> };
      onChange?: (collapsed: boolean) => void;
    }) => ReferralController;
  };
  assert.equal(FEEDBACK_INTRO_DISMISSED_KEY, "tm_wallet_feedback_intro_v2_dismissed");
  assert.equal(REFERRAL_COLLAPSED_KEY, "tm_wallet_referral_collapsed_v1");

  const makeMockStores = () => {
    const lsMap = new Map<string, string>();
    const orcaMap = new Map<string, unknown>();
    return {
      lsMap,
      orcaMap,
      localStorage: {
        getItem: (k: string) => lsMap.get(k) ?? null,
        setItem: (k: string, v: string) => {
          lsMap.set(k, v);
        },
      },
      orcaStorage: {
        get: async (k: string) => orcaMap.get(k),
        set: async (k: string, v: unknown) => {
          orcaMap.set(k, v);
        },
      },
    };
  };

  // Case A: First open after upgrade -> visible by default; clicking "不再提示" hides & persists to both stores
  const storesA = makeMockStores();
  const visibilityEventsA: boolean[] = [];
  const ctrlA1 = createFeedbackIntroController({
    localStorage: storesA.localStorage,
    orcaStorage: storesA.orcaStorage,
    onChange: (v) => visibilityEventsA.push(v),
  });
  assert.equal(ctrlA1.isVisible(), true, "first open must show intro banner by default");
  assert.equal(await ctrlA1.hydrate(), true);

  ctrlA1.dismiss();
  assert.equal(ctrlA1.isVisible(), false, "clicking 不再提示 must hide immediately");
  assert.equal(storesA.lsMap.get(FEEDBACK_INTRO_DISMISSED_KEY), "1");
  assert.equal(storesA.orcaMap.get(FEEDBACK_INTRO_DISMISSED_KEY), true);
  assert.equal(visibilityEventsA.at(-1), false);

  // Reload (both stores present) -> stays hidden
  const ctrlA2 = createFeedbackIntroController({
    localStorage: storesA.localStorage,
    orcaStorage: storesA.orcaStorage,
  });
  assert.equal(ctrlA2.isVisible(), false, "reloaded view must stay hidden via localStorage");
  assert.equal(await ctrlA2.hydrate(), false);

  // Reload after WebView localStorage wipe (only orca.storage persisted across Orca restart) -> hydrates to hidden
  const freshLs = new Map<string, string>();
  const ctrlA3 = createFeedbackIntroController({
    localStorage: {
      getItem: (k) => freshLs.get(k) ?? null,
      setItem: (k, v) => {
        freshLs.set(k, v);
      },
    },
    orcaStorage: storesA.orcaStorage,
  });
  assert.equal(await ctrlA3.hydrate(), false, "orca.storage persistence must suppress banner after restart");
  assert.equal(ctrlA3.isVisible(), false);
  assert.equal(freshLs.get(FEEDBACK_INTRO_DISMISSED_KEY), "1", "localStorage backfilled from orca.storage");

  // Case B: Clicking "去看看" enters feedback view AND marks dismissed in both stores
  const storesB = makeMockStores();
  let openedFeedback = 0;
  const ctrlB = createFeedbackIntroController({
    localStorage: storesB.localStorage,
    orcaStorage: storesB.orcaStorage,
  });
  assert.equal(ctrlB.isVisible(), true);
  ctrlB.go(() => {
    openedFeedback += 1;
  });
  assert.equal(openedFeedback, 1, "去看看 must open feedback view");
  assert.equal(ctrlB.isVisible(), false, "去看看 must immediately hide intro banner");
  assert.equal(storesB.lsMap.get(FEEDBACK_INTRO_DISMISSED_KEY), "1");
  assert.equal(storesB.orcaMap.get(FEEDBACK_INTRO_DISMISSED_KEY), true);

  // Subsequent load after "去看看" stays hidden
  const ctrlB2 = createFeedbackIntroController({
    localStorage: storesB.localStorage,
    orcaStorage: storesB.orcaStorage,
  });
  assert.equal(ctrlB2.isVisible(), false);
  assert.equal(await ctrlB2.hydrate(), false);

  // Case C: Invite card collapse/expand persistence across Orca restart
  const storesC = makeMockStores();
  const collapseEvents: boolean[] = [];
  const refCtrl1 = createReferralCollapseController({
    localStorage: storesC.localStorage,
    orcaStorage: storesC.orcaStorage,
    onChange: (c) => collapseEvents.push(c),
  });
  assert.equal(refCtrl1.isCollapsed(), false, "invite card starts expanded by default");
  assert.equal(await refCtrl1.hydrate(), false);

  refCtrl1.setCollapsed(true);
  assert.equal(refCtrl1.isCollapsed(), true);
  assert.equal(storesC.lsMap.get(REFERRAL_COLLAPSED_KEY), "1");
  assert.equal(storesC.orcaMap.get(REFERRAL_COLLAPSED_KEY), true);
  assert.equal(collapseEvents.at(-1), true);

  // Restart with wiped localStorage -> hydrates collapsed state from orca.storage
  const freshRefLs = new Map<string, string>();
  const refCtrl2 = createReferralCollapseController({
    localStorage: {
      getItem: (k) => freshRefLs.get(k) ?? null,
      setItem: (k, v) => {
        freshRefLs.set(k, v);
      },
    },
    orcaStorage: storesC.orcaStorage,
  });
  assert.equal(await refCtrl2.hydrate(), true, "collapsed invite preference persists across restart");
  assert.equal(refCtrl2.isCollapsed(), true);
  assert.equal(freshRefLs.get(REFERRAL_COLLAPSED_KEY), "1");

  // Re-expanding updates both stores and stays expanded on next reload
  refCtrl2.setCollapsed(false);
  assert.equal(refCtrl2.isCollapsed(), false);
  assert.equal(freshRefLs.get(REFERRAL_COLLAPSED_KEY), "0");
  assert.equal(storesC.orcaMap.get(REFERRAL_COLLAPSED_KEY), false);

  const refCtrl3 = createReferralCollapseController({
    localStorage: {
      getItem: (k) => freshRefLs.get(k) ?? null,
      setItem: (k, v) => {
        freshRefLs.set(k, v);
      },
    },
    orcaStorage: storesC.orcaStorage,
  });
  assert.equal(await refCtrl3.hydrate(), false);
  assert.equal(refCtrl3.isCollapsed(), false);
});
