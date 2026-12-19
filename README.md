# Token Matrix Orca 钱包插件

在 Orca 底部状态栏与右侧边栏查看 Token Matrix 可用余额、今日/本月已用金额与本月模型分布（纯金额视图，零 Token 指标）。

## 特性

- **状态栏常驻**：静默中性色 `⠶ 可用 ¥186`（大额向下取整，低于 ¥10 精确到分并标黄，低于 ¥1 标红）+ 紧邻 `↻` 独立刷新按钮。
- **右侧边栏面板**：完全对齐 Orca 扁平暗/亮主题，支持隐私遮罩、本月模型分布自适应滚动与服务端驱动邀请返红包卡片。
- **安全只读授权**：采用浏览器 OAuth 2.0 + PKCE（S256）回跳与 `orca.secrets` 系统钥匙串加密存储，仅申请 `wallet:read` 只读权限，支持无参 `/oauth-callback` 3D 粒子授权码兜底。
- **装机零登录衔接**：支持认领 `matrix-setup` 写入的一次性只读交接凭据（写入钥匙串后立即删除中转文件）。

## 开发与校验

```bash
orca plugin types .
npx tsc --noEmit
orca plugin validate . --json
orca plugin test . --json
```
