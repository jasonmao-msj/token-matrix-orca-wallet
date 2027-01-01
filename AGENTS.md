# 项目协作约定

- 使用中文沟通和编写文档；代码标识符使用英文。项目说明见 `README.md`。
- 技术栈：TypeScript 编写的 Orca 插件，运行模型为 `trusted-worker`（入口 `src/worker.ts`，面板 `src/panel.html`），无 npm 依赖。
- 校验：`npx --yes -p typescript tsc --noEmit`、`orca plugin validate . --json`、`orca plugin test . --json`（测试在 `src/worker.test.ts`）。
- 版本三处锁步：`orca-plugin.json` 的 `version`、`src/worker.ts` 的 `PLUGIN_VERSION`、发版标签（`scripts/pack-release.mjs` 会校验三者一致）。
- 权限保持最小：`orca-plugin.json` 的 `capabilities` 不得扩大；OAuth 只用 `wallet:read` 只读令牌。
- 发版：推送 `v*` 标签，由 `.github/workflows/release.yml` 打包、签名并发布 GitHub Release；不要手工上传制品。
- 所有改动经 PR 合入 `main`，不直接推 `main`。
