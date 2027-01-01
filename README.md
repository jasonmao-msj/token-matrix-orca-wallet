# Token Matrix Orca 钱包插件

在 Orca 底部状态栏与右侧边栏查看 Token Matrix 的当前订阅进度、模型钱包余额、今日/本月已用金额与本月模型分布。纯只读，只展示金额与百分比，不展示 Token 数。

- 版本以 `orca-plugin.json` 为准；宿主要求见其中的 `engines.orca`。
- 运行模型为 `trusted-worker`，只申请 4 项权限：`storage:own`、`settings:own`、`secrets:own`、`notifications:show`。
- 登录使用浏览器 OAuth 2.0 + PKCE（S256），令牌仅有 `wallet:read` 只读权限，存放在 Orca 系统钥匙串（`orca.secrets`）。

## 安装方式

- **随 matrix-setup 安装（`local.wallet`）**：安装助手下载经 Ed25519 签名的 `orca-wallet-<ver>.bundle.json.gz`（离线时用内置包），校验后释放到 `~/.token-matrix/orca-wallet-plugin/current` 并注册为 `local.wallet`。安装助手写入一次性交接文件 `~/.token-matrix/orca-wallet-handoff.json`（可用 `TOKEN_MATRIX_WALLET_HANDOFF_PATH` 覆盖），插件首次启动读取凭据后立即删除该文件，无需再次登录。
- **从 GitHub 安装（`jasonmao-msj.wallet`）**：在 Orca 插件设置中安装 `jasonmao-msj/token-matrix-orca-wallet`，首次打开右侧边栏时在浏览器完成授权；侧栏支持手动粘贴授权码兜底。

## 功能

- **状态栏 `tm-balance`**：未登录显示 `⠶ 未登录`，隐私遮罩显示 `⠶ ****`；纯按量显示余额（如 `⠶ ¥186`），纯订阅显示剩余百分比（如 `⠶ 82%`），两者都有时显示 `⠶ 82% · ¥50`。余额偏低时按服务端 `level` 标黄或标红；悬停 tooltip 列出订阅与钱包明细。
- **右侧边栏面板**：当前订阅卡片（状态、到期时间、窗口进度与重置倒计时、模型系列上限、超额使用状态、管理订阅外链）、模型钱包、本月模型分布、邀请卡片；顶部账号行可切换账号或退出登录。
- **请求节流**：状态栏只拉轻量接口 `/api/plugin/wallet/summary`，侧栏展开时才拉 `/api/plugin/wallet/overview`；冷启动先渲染本地缓存再错峰请求，持久化 ETag 走 `304`，遵守 `429 Retry-After`，`5xx` 指数退避，空闲时逐级降频。
- **原地自更新（仅 `local.wallet`）**：从官网下载签名更新包，校验 Ed25519 签名、文件白名单、权限集与版本锁步后原子切换 `current/` 目录，再通过 `orca plugin update local.wallet --json` 重载（不带 `--approve`）。新版需要重新授权权限时引导用户到 Orca 插件设置确认。

## 命令与设置

- **命令**：`wallet.openPanel`（打开钱包面板）、`wallet.refresh`（刷新余额）、`wallet.togglePrivacy`（切换隐私遮罩）、`wallet.signOut`（退出登录并吊销令牌）。
- **设置**：`apiOrigin`，默认 `https://www.token-matrix.com`；只接受 `https://` 或本机 `http://127.0.0.1`、`http://localhost`，仅用于自建或联调环境。

## 开发与校验

```bash
orca plugin types .
npx --yes -p typescript tsc --noEmit
orca plugin validate . --json
orca plugin test . --json
```

- `orca plugin test` 运行 `src/worker.test.ts` 中的隔离测试。
- CI（`.github/workflows/ci.yml`）在 push 与 PR 时执行类型检查、`scripts/pack-release.mjs` 与 `src/panel.html` 内联脚本语法检查，以及 `orca-plugin.json` 与 `src/worker.ts` 的版本锁步校验。
- 发版：推送 `v*` 标签触发 `.github/workflows/release.yml`，由 `scripts/pack-release.mjs` 打包、签名并发布 GitHub Release。版本变更记录见 GitHub Release。
