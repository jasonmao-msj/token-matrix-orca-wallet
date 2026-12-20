# Token Matrix Orca 钱包插件

在 Orca 底部状态栏与右侧边栏查看 Token Matrix 可用余额、今日/本月已用金额与本月模型分布（纯金额视图，零 Token 指标）。

- **当前版本**：`1.1.1`（`manifestVersion: 2`，`pluginApi: 1`）
- **宿主版本要求**：`engines.orca >= 1.4.300`
- **运行模型**：`trusted-worker`（仅申请 4 项最小权限：`storage:own`、`settings:own`、`secrets:own`、`notifications:show`）

## 安装方式

- **离线内置安装（推荐，`local.wallet`）**：随 `matrix-setup` 安装助手内嵌精简 8 文件离线包，安装或升级 Orca 时自动释放至 `~/.token-matrix/orca-wallet-plugin/current` 并以 `local.wallet` 注册（自动卸载旧版或共存的 `jasonmao-msj.wallet` 去重），同时通过一次性交接文件实现首次启动零登录认领。
- **GitHub 独立安装（`jasonmao-msj.wallet`）**：在 Orca 插件设置中安装 `jasonmao-msj/token-matrix-orca-wallet`，首次打开右侧边栏后通过浏览器 OAuth 2.0 + PKCE 完成只读授权。

## 特性

- **状态栏常驻**：`tm-balance` 默认中性色展示 `⠶ 可用 ¥186`（大额向下取整，低于 ¥10 精确到分并标黄 `warning`，低于 ¥1 标红 `danger`，优先采纳服务端下发 `level`；开启隐私遮罩时显示 `⠶ 可用 ****` 并保持中性色；余额阈值跃迁时发送桌面通知）+ 紧邻 `tm-refresh`（`↻` 独立刷新按钮）。
- **右侧边栏面板**：完全对齐 Orca 扁平暗/亮主题，支持隐私遮罩、本月模型分布自适应滚动与服务端驱动邀请返红包卡片；非 `Asia/Shanghai` 时区在 `/summary` 轻量刷新时保留 `/overview` 返回的本地时区今日已用，避免跨时区跳变。
- **安全只读授权与账号切换交接（v1.1.1）**：
  - **浏览器 OAuth 2.0 + PKCE（S256）**：发起 `/auth/plugin-authorize`（仅申请 `wallet:read` 只读权限），本地监听 `127.0.0.1:<port>/oauth-callback`（`POST` 换取 `tmo_...` 令牌后 `303` 重定向至无参 `GET /oauth-callback`），凭据存入 `orca.secrets` 系统钥匙串；支持官网无参 `/oauth-callback` 3D 粒子授权码页并在侧栏手动粘贴兜底。
  - **一次性零登录交接与切号清理**：启动时始终检查并清理 `matrix-setup` 写入的一次性中转文件（默认 `~/.token-matrix/orca-wallet-handoff.json`，支持 `TOKEN_MATRIX_WALLET_HANDOFF_PATH` 覆盖与可选 `keyFingerprint` 字段）：有效凭据在确认写入 `orca.secrets` 后立即删除磁盘文件；同源切换账号会覆写钥匙串凭据、彻底清空旧账号缓存（仅保留隐私遮罩偏好）并立即拉取 `/summary`；同令牌、跨源、过期或非法文件也会立即删除，杜绝明文凭据残留磁盘。
- **高并发抗压四件套（v1.1.0 / v1.1.1）**：
  1. **冷启动零 `/overview` + 错峰抖动**：冷启动 0ms 渲染本地缓存，延迟 `1.5s–15s` 后拉取轻量 `/summary`（仅新认领安装交接凭据时立即拉取），常态轮询叠加 `±15%` 抖动，侧栏展开时按需拉取 `/overview`。
  2. **跨接口退避联动**：HTTP `429` 严格遵守 `Retry-After`（支持秒数与 HTTP-date、拒绝负值、`5s–1800s` 夹紧 + `0–15%` 正向抖动），`5xx`/网络异常按指数退避（上限 `1800s`，`200`/`304` 立即清零），且 `/summary` 与 `/overview` 退避窗口同步写入 `nextAllowedOverviewAtMs`，防止反复展开侧栏绕过退避。
  3. **空载降频与休眠唤醒保护**：侧栏收起连续 3 次 `304` 起自动阶梯降频（`300s → 600s → 900s` 上限，打开/刷新/余额变动立即恢复）；系统休眠唤醒时钟漂移超 `60s` 自动延迟 `3s–30s` 错峰请求。
  4. **持久化 ETag 与跨端点 ABA 防护**：`summaryEtag` / `overviewEtag` 独立持久化跨重启命中 `304`，任一端点观测到余额或今日金额变化时自动失效另一端 ETag（并在 `/summary` 变化时重置 `lastOverviewAtMs = 0`）避免 ABA 陈旧余额；手动刷新按 `summary`/`overview` 作用域分别执行 `5s` 防抖，状态栏转圈 IPC 降频至 `200ms`。
- **内置目录更新校验（v1.1.1）**：先通过 `orca plugin list --json` 定位当前 `*.wallet` 实例，执行 `orca plugin update <pluginKey> --json` 后二次调用 `orca plugin list --json` 校验实际版本号确实升级至目标版本；对安装包离线内置的本地目录版本（`local.wallet`），自动引导前往官网下载新版 Token Matrix 安装助手完成更新，彻底避免假更新循环。

## 命令与设置

- **命令**：`wallet.toggleSidebar`（展开/收起钱包侧栏）、`wallet.refresh`（刷新钱包余额）、`wallet.togglePrivacy`（切换余额隐私遮罩）、`wallet.signOut`（退出登录并吊销只读令牌）。
- **设置**：`apiOrigin`（默认 `https://www.token-matrix.com`，仅接受 `https://` 或本机 `http://127.0.0.1` / `http://localhost`）。

## 开发与校验

```bash
orca plugin types .
npx --yes -p typescript tsc --noEmit
orca plugin validate . --json
orca plugin test . --json
```

- `orca plugin test . --json` 运行 `src/worker.test.ts` 中的 17 项隔离自动化测试。
- GitHub Actions CI（`.github/workflows/ci.yml`）在每次 `push` / `pull_request` 执行 `tsc --noEmit`、`src/panel.html` 内联脚本 `node --check` 语法检查，以及 `orca-plugin.json` 与 `src/worker.ts`（`PLUGIN_VERSION`）版本号锁步校验。
