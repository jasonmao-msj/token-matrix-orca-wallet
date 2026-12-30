# Token Matrix Orca 钱包插件

在 Orca 底部状态栏与右侧边栏查看 Token Matrix 当前订阅进度、模型钱包余额、今日/本月已用金额与本月模型分布（纯只读金额与百分比视图，零 Token 指标）。

- **当前版本**：`1.3.1`（`manifestVersion: 2`，`pluginApi: 1`）
- **宿主版本要求**：`engines.orca >= 1.4.300`
- **运行模型**：`trusted-worker`（保持 4 项最小权限不变：`storage:own`、`settings:own`、`secrets:own`、`notifications:show`，OAuth 仅维持 `wallet:read` 只读权限，支持 v1.2.x 原地静默热更新）

## 安装方式

- **独立 COS 镜像与离线内置安装（推荐，`local.wallet`）**：由 `matrix-setup` 优先从 Token Matrix 国内 COS 镜像下载经 Ed25519 签名的 `orca-wallet-<ver>.bundle.json.gz`（离线时自动回退内置包），校验后原子释放至 `~/.token-matrix/orca-wallet-plugin/current` 并以 `local.wallet` 注册（自动卸载旧版或共存的 `jasonmao-msj.wallet` 去重），同时通过一次性交接文件实现首次启动零登录认领。
- **GitHub 独立安装（`jasonmao-msj.wallet`）**：在 Orca 插件设置中安装 `jasonmao-msj/token-matrix-orca-wallet`，首次打开右侧边栏后通过浏览器 OAuth 2.0 + PKCE 完成只读授权。

## 特性

- **状态栏常驻与双轨订阅视图（v1.3.0）**：`tm-balance` 支持 100% 向后兼容旧服务端：未登录显示 `⠶ 未登录`，隐私遮罩显示 `⠶ ****`，纯按量维持 `⠶ ¥186`（大额向下取整，低于 ¥10 精确到分并标黄 `warning`，低于 ¥1 标红 `danger`，优先采纳服务端下发 `level`）；存在活跃订阅时纯订阅（按量余额 ¥0）展示 `⠶ 82%`（优先取 `primaryWindow.remainingPct ?? remainingPct`），双持（按量余额 > ¥0）展示 `⠶ 82% · ¥50`，悬停 tooltip 列出订阅名称、主窗口剩余百分比与重置倒计时、模型钱包余额及超额使用状态；当活跃订阅正常且服务端 `level === "normal"` 时绝不因模型钱包 ¥0 弹出「余额不足」桌面通知。手动刷新保留在右侧边栏顶部按钮与命令面板 `wallet.refresh`。
- **右侧边栏面板**：完全对齐 Orca 扁平暗/亮主题，存在订阅时在模型钱包上方展示 100% 只读「当前订阅」卡片（订阅名称、正常/即将到期/已触顶徽章、到期时间与剩余天数、窗口进度条与重置倒计时、模型系列上限条、只读「超额使用：已开启/已关闭」标识及经信任域名校验的「管理订阅 ›」外链），下方保留「模型钱包」区（活跃订阅且余额 ¥0 时副文案为「可充值用于超额兜底」）；支持顶部账号行下拉「切换账号 / 退出登录」（无损原位切换条支持重开、复制链接、授权码兜底与取消保活，切号成功原子清缓存并静默吊销旧令牌）、隐私遮罩、本月模型分布自适应滚动与服务端驱动邀请返红包卡片；非 `Asia/Shanghai` 时区在 `/summary` 轻量刷新时保留 `/overview` 返回的本地时区今日已用，避免跨时区跳变。
- **安全只读授权与账号切换交接（v1.1.1）**：
  - **浏览器 OAuth 2.0 + PKCE（S256）**：发起 `/auth/plugin-authorize`（仅申请 `wallet:read` 只读权限），本地监听 `127.0.0.1:<port>/oauth-callback`（`POST` 换取 `tmo_...` 令牌后 `303` 重定向至无参 `GET /oauth-callback`），凭据存入 `orca.secrets` 系统钥匙串；支持官网无参 `/oauth-callback` 3D 粒子授权码页并在侧栏手动粘贴兜底。
  - **一次性零登录交接与切号清理**：启动时始终检查并清理 `matrix-setup` 写入的一次性中转文件（默认 `~/.token-matrix/orca-wallet-handoff.json`，支持 `TOKEN_MATRIX_WALLET_HANDOFF_PATH` 覆盖与可选 `keyFingerprint` 字段）：有效凭据在确认写入 `orca.secrets` 后立即删除磁盘文件；同源切换账号会覆写钥匙串凭据、彻底清空旧账号缓存（仅保留隐私遮罩偏好）并立即拉取 `/summary`；同令牌、跨源、过期或非法文件也会立即删除，杜绝明文凭据残留磁盘。
- **高并发抗压四件套（v1.1.0 / v1.1.1）**：
  1. **冷启动零 `/overview` + 错峰抖动**：冷启动 0ms 渲染本地缓存，延迟 `1.5s–15s` 后拉取轻量 `/summary`（仅新认领安装交接凭据时立即拉取），常态轮询叠加 `±15%` 抖动，侧栏展开时按需拉取 `/overview`。
  2. **跨接口退避联动**：HTTP `429` 严格遵守 `Retry-After`（支持秒数与 HTTP-date、拒绝负值、`5s–1800s` 夹紧 + `0–15%` 正向抖动），`5xx`/网络异常按指数退避（上限 `1800s`，`200`/`304` 立即清零），且 `/summary` 与 `/overview` 退避窗口同步写入 `nextAllowedOverviewAtMs`，防止反复展开侧栏绕过退避。
  3. **空载降频与休眠唤醒保护**：侧栏收起连续 3 次 `304` 起自动阶梯降频（`300s → 600s → 900s` 上限，打开/刷新/余额变动立即恢复）；系统休眠唤醒时钟漂移超 `60s` 自动延迟 `3s–30s` 错峰请求。
  4. **持久化 ETag 与跨端点 ABA 防护**：`summaryEtag` / `overviewEtag` 独立持久化跨重启命中 `304`，任一端点观测到余额或今日金额变化时自动失效另一端 ETag（并在 `/summary` 变化时重置 `lastOverviewAtMs = 0`）避免 ABA 陈旧余额；手动刷新按 `summary`/`overview` 作用域分别执行 `5s` 防抖。
- **COS 一键原地自更新与 Ed25519 签名校验（v1.2.0）**：
  - **独立安全更新通道**：对运行在 `~/.token-matrix/orca-wallet-plugin/current` 的 `local.wallet` 实例，点击「立即更新」后直接从硬编码官方源 `https://www.token-matrix.com/api/downloads/orca-wallet/bundle/<ver>`（支持已校验白名单镜像回退）下载签名更新包，全程禁用重定向凭据转发并启用手动重定向（最多 3 跳）+ DNS 私网 IP SSRF 防护 + 512 KiB 传输上限 + 2 MiB 流式解压上限。
  - **Ed25519 供应链锚点与结构白名单**：内置固定公钥 `k1` 校验规范载荷（`version`/`sha256`/`size`），校验 `schemaVersion: 1` 文件数组、路径白名单、大小写去重、无 BOM 清单、最小权限集及 3-way 版本锁步后，经跨进程 `.update.lock` 与两步原子重命名（含 Windows `EPERM/EACCES/EBUSY` 退避重试与失败自动回滚）切换 `current/` 目录，并通过分离式 `orca plugin update local.wallet --json` 无缝重载插件（绝不传入 `--approve`）。
  - **宿主兼容性与权限门禁**：按 `minOrca` 懒检测并缓存 `orca --version`（Linux 下优先定位 `orca-ide` 并精确过滤 GNOME Screen Reader `/usr/bin/orca`），不兼容时阻断下载并展示升级提示；若新版标记 `requiresReconsent`，引导用户至 Orca 插件设置或安装助手授权确认；对非 `current/` 的旧版内置目录绝不越权覆写或自卸载。
  - **发布打包与自动签名**：`scripts/pack-release.mjs` 与 `.github/workflows/release.yml` 在推送 `v*` 标签时自动完成类型检查、3-way 版本锁步、确定性 `.bundle.json.gz` 打包、Ed25519 签名与 `k1` 自检、原子草稿转正式 GitHub Release 及可选 HMAC Webhook 推送。

## 命令与设置

- **命令**：`wallet.openPanel`（展开右侧边栏并选中 Token Matrix 钱包面板）、`wallet.refresh`（刷新钱包余额）、`wallet.togglePrivacy`（切换余额隐私遮罩）、`wallet.signOut`（退出登录并吊销只读令牌）。
- **设置**：`apiOrigin`（默认 `https://www.token-matrix.com`，仅接受 `https://` 或本机 `http://127.0.0.1` / `http://localhost`）。

## 开发与校验

```bash
orca plugin types .
npx --yes -p typescript tsc --noEmit
orca plugin validate . --json
orca plugin test . --json
```

- `orca plugin test . --json` 运行 `src/worker.test.ts` 中的全部隔离自动化测试（覆盖 OAuth、抗压缓存、Ed25519 签名校验、SSRF/压缩炸弹/路径遍历/权限漂移防护、`minOrca` 门禁、跨进程锁与原子回滚、分离式重载等）。
- GitHub Actions CI（`.github/workflows/ci.yml`）在每次 `push` / `pull_request` 执行 `tsc --noEmit`、`scripts/pack-release.mjs` 与 `src/panel.html` 内联脚本 `node --check` 语法检查，以及 `orca-plugin.json` 与 `src/worker.ts`（`PLUGIN_VERSION`）版本号锁步校验。
