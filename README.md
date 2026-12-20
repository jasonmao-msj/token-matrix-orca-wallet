# Token Matrix Orca 钱包插件

在 Orca 底部状态栏与右侧边栏查看 Token Matrix 可用余额、今日/本月已用金额与本月模型分布（纯金额视图，零 Token 指标）。

## 特性

- **状态栏常驻**：静默中性色 `⠶ 可用 ¥186`（大额向下取整，低于 ¥10 精确到分并标黄，低于 ¥1 标红，优先采纳服务端下发 `level`）+ 紧邻 `↻` 独立刷新按钮。
- **右侧边栏面板**：完全对齐 Orca 扁平暗/亮主题，支持隐私遮罩、本月模型分布自适应滚动与服务端驱动邀请返红包卡片；非 `Asia/Shanghai` 时区在 `/summary` 轻量刷新时保留 `/overview` 的本地时区今日已用，避免跨时区跳变。
- **安全只读授权与账号切换交接（v1.1.1）**：采用浏览器 OAuth 2.0 + PKCE（S256）回跳与 `orca.secrets` 系统钥匙串加密存储，仅申请 `wallet:read` 只读权限，支持无参 `/oauth-callback` 3D 粒子授权码兜底。启动时始终检查并清理 `matrix-setup` 写入的一次性中转文件（`~/.token-matrix/orca-wallet-handoff.json`，兼容可选 `keyFingerprint` 字段）：同源切换账号会立即覆写钥匙串凭据并彻底清空旧账号缓存（仅保留隐私遮罩偏好），同令牌、跨源、过期或非法文件也会立即删除，杜绝明文凭据残留磁盘。
- **高并发抗压四件套（v1.1.0 / v1.1.1）**：
  1. **冷启动零 `/overview` + 错峰抖动**：冷启动仅渲染本地缓存并延迟 `1.5s–15s` 后拉取轻量 `/summary`，常态轮询叠加 `±15%` 抖动，侧栏展开时按需拉取 `/overview`。
  2. **跨接口退避联动**：HTTP `429` 严格遵守 `Retry-After`（`5s–1800s` 夹紧 + `0–15%` 正向抖动），`5xx`/网络异常按指数退避（上限 `1800s`，`200`/`304` 立即清零），且 `/summary` 与 `/overview` 退避窗口同步写入 `nextAllowedOverviewAtMs`，防止反复展开侧栏绕过退避。
  3. **空载降频与休眠唤醒保护**：侧栏收起连续 `304` 自动降频（`300s → 600s → 900s` 上限，打开/刷新/余额变动立即恢复）；系统休眠唤醒时钟漂移超 `60s` 自动延迟 `3s–30s` 错峰请求。
  4. **持久化 ETag 与跨端点 ABA 防护**：`summaryEtag` / `overviewEtag` 持久化跨重启命中 `304`，任一端点观测到余额或今日金额变化时自动失效另一端 ETag（并在 `/summary` 变化时重置 `lastOverviewAtMs = 0`）避免 ABA 陈旧余额；手动刷新按作用域 `5s` 防抖，状态栏转圈 IPC 降频至 `200ms`。
- **内置目录更新校验（v1.1.1）**：执行 `orca plugin update <pluginKey> --json` 后二次调用 `orca plugin list --json` 校验实际版本号确实升级至目标版本；对安装包离线内置的本地目录版本（`local.wallet`），自动引导前往官网下载新版 Token Matrix 安装助手完成更新，彻底避免假更新循环。

## 开发与校验

```bash
orca plugin types .
npx tsc --noEmit
orca plugin validate . --json
orca plugin test . --json
```
