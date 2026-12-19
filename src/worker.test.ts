import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { mockHost, mountWorker } from "orca/testing";
import { readInstallerHandoff } from "./handoff";
import type { CompleteCodeResult, StartAuthResult, WalletSummary } from "./types";
import * as workerMod from "./worker";

function startMockMatrixServer() {
  let activeToken = "tmo_mock_active_token_1234567890abcdef";
  let balanceYuan = 186.4;
  let revokedCount = 0;
  let overviewCalls = 0;
  let lastIssuedCode = "";
  let lastChallenge = "";
  let forceUnauthorized = false;

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const method = (req.method || "GET").toUpperCase();
    const chunks: string[] = [];
    req.on("data", (c) => chunks.push(typeof c === "string" ? c : new TextDecoder().decode(c)));
    req.on("end", () => {
      const bodyRaw = chunks.join("");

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

      const authHeader = (req as unknown as { headers?: Record<string, string> }).headers?.authorization;
      if (forceUnauthorized || authHeader !== `Bearer ${activeToken}`) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ message: "插件授权已失效" }));
        return;
      }

      if (method === "GET" && reqUrl.pathname === "/api/plugin/wallet/overview") {
        overviewCalls += 1;
        const etag = `W/"overview-${balanceYuan}"`;
        const inm = (req as unknown as { headers?: Record<string, string> }).headers?.["if-none-match"];
        if (inm === etag && reqUrl.searchParams.get("refresh") !== "1") {
          res.writeHead(304, { etag });
          res.end();
          return;
        }
        const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
        res.writeHead(200, { "content-type": "application/json", etag });
        res.end(
          JSON.stringify({
            account: { nickname: "RealUser", maskedEmail: "re***@example.com" },
            timezone: reqUrl.searchParams.get("timezone") || "Asia/Shanghai",
            balanceE4: Math.round(balanceYuan * 10_000),
            balanceYuan,
            todayE4: 128_500,
            todayYuan: 12.85,
            monthE4: 1_423_000,
            monthYuan: 142.3,
            dailyAvgE4: 128_500,
            dailyAvgYuan: 12.85,
            estDays: Math.floor(balanceYuan / 12.85),
            level: balanceYuan < 1 ? "critical" : balanceYuan < 10 ? "low" : "normal",
            models: [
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
                summaryPollSec: 300,
                overviewCacheSec: 300,
                lowBalanceYuan: 10,
                criticalBalanceYuan: 1,
              },
              update: {
                version: "1.1.0",
                summary: "新增性能优化",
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
    async listen(): Promise<string> {
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
      const addr = server.address() as { port: number };
      return `http://127.0.0.1:${addr.port}`;
    },
    issueCode(challenge: string): string {
      lastChallenge = challenge;
      lastIssuedCode = `tm_oa_${crypto.randomBytes(16).toString("base64url")}`;
      return lastIssuedCode;
    },
    setBalance(v: number) {
      balanceYuan = v;
    },
    setUnauthorized(v: boolean) {
      forceUnauthorized = v;
    },
    getStats() {
      return { revokedCount, overviewCalls };
    },
    close() {
      server.close();
    },
  };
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
  const worker = await mountWorker(workerMod, {
    host: mockHost({ settings: { apiOrigin: origin } }),
  });

  try {
    // Initially signed out -> status bar shows 未登录, refresh hidden
    const initial = (await worker.request("wallet:getState")) as unknown as WalletSummary;
    assert.equal(initial.authStatus, "signed_out");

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
    assert.equal(signedIn.updateVisible, true, "remote v1.1.0 > v1.0.0 should surface update notice");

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
    assert.equal(latestBal?.text, "⠶ 可用 ¥6.80");
    assert.equal(latestBal?.tone, "warning");

    // 401 from server clears secrets and returns cleanly to signed_out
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
    mock.close();
  }
});
