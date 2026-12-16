# Changelog

All notable changes to `mcp-workspace-bridge` will be documented in this file.

## [1.0.0] - 2026-12-16

### Added
- **内置 OAuth 2.1 授权与鉴权服务**：完整支持 RFC 9728（`/.well-known/oauth-protected-resource`）、RFC 8414（`/.well-known/oauth-authorization-server`）、OIDC Discovery（`/.well-known/openid-configuration`）、RFC 7591 动态客户端注册（DCR）、带 SSRF 防护的 CIMD、PKCE `S256`、`refresh_token` 轮换、静态 OAuth 客户端（`mcp-local-client`）及 Personal Access Token（`pat_...`），开箱兼容 ChatGPT 网页端与 Gemini 网页端。
- **全传输协议支持**：主端点 Streamable HTTP（`/mcp`，同时支持有状态 `Mcp-Session-Id`、防跨客户端会话劫持与无状态回退）、兼容 Legacy HTTP + SSE（`/sse` + `/messages`）以及本地 `--stdio` 模式。
- **四级权限模型与热更新**：`read_only` / `workspace`（默认日常工作目录读写）/ `workspace_exec`（支持 `unrestricted` 与测试构建 `allowlist` 策略）/ `full_access`（当前系统用户权限），支持自动回退倒计时（TTL）与 `min(服务端策略, 令牌权限上限)` 权限交集。
- **跨平台路径沙箱（macOS & Windows）**：基于 `fs.realpathSync.native` 阻断目录穿越、符号链接/Windows Junction 逃逸、Windows 保留设备名与 NTFS ADS，并在所有模式下（含 `full_access`）无条件保护服务自身配置与密钥目录。
- **12 个 MCP 工作区与作业工具**：覆盖目录浏览、行号分页读文件、跨平台内容正则/文件名搜索、自动保留 Windows CRLF / macOS LF 换行符的精确局部编辑与 diff 输出、文件移动/删除、命令执行与后台持久化作业管理。
- **长任务断线续查与进程树强杀**：命令超时或网络断开后在后台持续运行并将日志实时落盘，重连后可通过作业编号（`jobId`）按 `offset` 增量或 `tail_lines` 查看原任务进度；`cancel_job` 支持 Windows `taskkill /T /F` 与 macOS/Linux 独立进程组完整终止子进程树。
- **本机专用 `/admin` 控制面板与 `doctor` 体检**：默认严格限制回环访问并拦截反代头，支持一键切换权限与 TTL、管理多工作目录、添加 Gemini 自定义回调 URI、管理令牌、查看实时作业与审计日志。
- **开源预打包分发与一键安装器**：新增零依赖跨平台 `install.mjs` 与确定性打包脚本 `scripts/build-releases.mjs`，预生成 `releases/mcp-workspace-bridge-v1.0.0.zip`、`releases/mcp-workspace-bridge.mjs`、`releases/mcp-workspace-bridge-1.0.0.tgz` 与 `releases/SHA256SUMS.txt`，区分「Agent 一键安装」与「手动安装」。
