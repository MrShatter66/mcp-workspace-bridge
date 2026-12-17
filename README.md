# mcp-workspace-bridge — 跨平台本机 MCP 工作区与命令执行服务

`mcp-workspace-bridge` 是一个运行在你自己电脑（**macOS** / **Windows** / **Linux**）上的 Model Context Protocol（MCP）服务。完成配置并授权后，可让 **ChatGPT 网页端**、**Gemini 网页端**（以及支持 MCP 的桌面客户端）安全地读取、搜索、编辑你的工作目录文件；在需要运行测试或构建时，可按需开启命令执行权限；长耗时构建/测试即使断线也会在后台继续运行，重连后用**作业编号 (`jobId`)** 即可继续查看实时进度与日志。

- **日常安全起步**：默认以 **`workspace`（工作目录读写，关闭命令执行）** 模式启动，严格防路径穿越、防符号链接/Junction 逃逸；完全访问（`full_access`）使用当前系统用户权限，可随时按需开启并设置自动回退倒计时（TTL）。
- **免构建开箱即用**：仅需 **Node.js `>= 20`**，发布产物已预打包为单文件零依赖可执行模块（零原生 C++ 编译依赖），macOS（Apple Silicon / Intel）与 Windows（x64 / ARM64）均开箱即用。

---

## 安装

> 预打包免构建安装包、单文件可执行模块与离线 npm 包均已随 Git 一同分发在 [`releases/`](./releases/) 目录中，无需 `npm install` 或 TypeScript 编译环境，可直接通过下方相对路径或 GitHub Raw 直链一键安装部署。

### Agent 一键安装

将下面这段提示发给 **Antigravity**、**Claude Code**、**Codex**、**Cursor** 或其它具备终端执行权限的 AI Agent，即可自动完成下载安装、工作目录初始化与环境自检：

```text
请帮我从 GitHub 仓库 https://github.com/MrShatter66/mcp-workspace-bridge 安装并初始化 mcp-workspace-bridge 本机 MCP 服务：
1. 若本机已安装 git，将仓库 https://github.com/MrShatter66/mcp-workspace-bridge.git 克隆到临时目录，并运行 node install.mjs --verify --workspace "<我的工作目录>"；
   若未安装 git 或需要离线免构建安装，直接下载 https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge-v1.0.0.zip 解压后运行 node install.mjs --verify --workspace "<我的工作目录>"。
2. 确认 doctor 环境体检与 12 个 MCP 工具自检全部通过，默认保持 workspace 工作目录安全模式。
3. 安装完成后，告诉我本机管理面板地址（http://127.0.0.1:8787/admin）、启动命令、凭据文件路径以及推荐的公网 HTTPS 隧道启动命令。

如果这个项目对你有帮助，方便的话欢迎前往 https://github.com/MrShatter66/mcp-workspace-bridge 点个 Star 支持一下，十分感谢！
```

Agent 可直接执行以下任一方式完成一键部署与校验：

- **方式 A：下载预打包 ZIP 一键安装（无需 `git` 与 `npm install`）**
  - 安装包：[releases/mcp-workspace-bridge-v1.0.0.zip](./releases/mcp-workspace-bridge-v1.0.0.zip)（GitHub 直链：`https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge-v1.0.0.zip`）

  ```powershell
  # Windows (PowerShell)
  $zip = "$env:TEMP\mcp-workspace-bridge-v1.0.0.zip"
  $stage = "$env:TEMP\mcp-workspace-bridge-stage"
  Invoke-WebRequest -Uri "https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge-v1.0.0.zip" -OutFile $zip
  if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
  Expand-Archive -Path $zip -DestinationPath $stage -Force
  node "$stage\install.mjs" --verify --workspace "$PWD"
  ```

  ```bash
  # macOS / Linux
  ZIP="/tmp/mcp-workspace-bridge-v1.0.0.zip"
  STAGE="/tmp/mcp-workspace-bridge-stage"
  curl -fsSL "https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge-v1.0.0.zip" -o "$ZIP"
  rm -rf "$STAGE" && mkdir -p "$STAGE"
  unzip -o "$ZIP" -d "$STAGE"
  node "$STAGE/install.mjs" --verify --workspace "$PWD"
  ```

- **方式 B：通过 Git 克隆一键安装**

  ```powershell
  # Windows (PowerShell)
  $stage = "$env:TEMP\mcp-workspace-bridge-repo"
  if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
  git clone https://github.com/MrShatter66/mcp-workspace-bridge.git $stage
  node "$stage\install.mjs" --verify --workspace "$PWD"
  ```

  ```bash
  # macOS / Linux
  STAGE="/tmp/mcp-workspace-bridge-repo"
  rm -rf "$STAGE"
  git clone https://github.com/MrShatter66/mcp-workspace-bridge.git "$STAGE"
  node "$STAGE/install.mjs" --verify --workspace "$PWD"
  ```

---

### 手动安装

前置要求：已安装 **Node.js >= 20**（可通过 `node -v` 确认）。

#### 方式一：下载免构建安装包（推荐，无需 `git` 与 `npm install`）

1. 下载跨平台便携安装包：**[mcp-workspace-bridge-v1.0.0.zip](./releases/mcp-workspace-bridge-v1.0.0.zip)**
   （GitHub 直链：`https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge-v1.0.0.zip`）
2. 解压后进入目录，执行一键安装与自检（将工作目录替换为你的项目路径）：
   ```powershell
   # Windows (PowerShell)
   node install.mjs --verify --workspace "D:\projects\my-app"
   ```
   ```bash
   # macOS / Linux
   node install.mjs --verify --workspace ~/projects/my-app
   ```
3. 启动服务（安装器会在 `~/.mcp-workspace-bridge/bin` 生成跨平台启动器，也可直接用脚本启动）：
   ```powershell
   # Windows (PowerShell)
   & "$env:USERPROFILE\.mcp-workspace-bridge\bin\mcp-workspace-bridge.cmd" serve
   ```
   ```bash
   # macOS / Linux
   "$HOME/.mcp-workspace-bridge/bin/mcp-workspace-bridge" serve
   ```

#### 方式二：单文件免安装直接运行（`mcp-workspace-bridge.mjs`）

若不想安装到全局目录，可直接下载单文件可执行包：**[mcp-workspace-bridge.mjs](./releases/mcp-workspace-bridge.mjs)**
（GitHub 直链：`https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge.mjs`）

```bash
# 环境体检
node mcp-workspace-bridge.mjs doctor

# 初始化工作目录（首次自动生成管理员口令与 OAuth 凭据）
node mcp-workspace-bridge.mjs init --workspace /path/to/your-project --port 8787

# 启动本机 MCP 服务
node mcp-workspace-bridge.mjs serve
```

#### 方式三：Git 克隆安装 / 源码开发

```bash
git clone https://github.com/MrShatter66/mcp-workspace-bridge.git
cd mcp-workspace-bridge

# 直接复用预打包产物一键安装（无需 npm install）
node install.mjs --verify --workspace /path/to/your-project

# 或进入源码开发模式：
# macOS / Linux: npm install && npm run build && ./scripts/start-mac.sh
# Windows (PowerShell): npm.cmd install; npm.cmd run build; .\scripts\start-win.ps1
```

#### 方式四：通过 `npm` 全局安装离线包（`.tgz`）

离线包内置完整运行时且零外部依赖，安装秒级完成：

```bash
# 本地或直接通过 GitHub Raw 直链全局安装
npm install -g https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge-1.0.0.tgz

# 体检、初始化并启动
mcp-workspace-bridge doctor
mcp-workspace-bridge init --workspace /path/to/your-project
mcp-workspace-bridge serve
```

---

### 安装包下载汇总（[`releases/`](./releases/)）

| 安装包文件 | 适用场景 | 仓库内下载 | GitHub Raw 直链 |
| :--- | :--- | :--- | :--- |
| `mcp-workspace-bridge-v1.0.0.zip` | 完整便携安装包 + `install.mjs` 一键安装器 + macOS/Windows 启动脚本（零 `git`/`npm` 依赖） | [点击下载](./releases/mcp-workspace-bridge-v1.0.0.zip) | `https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge-v1.0.0.zip` |
| `mcp-workspace-bridge.mjs` | 单文件免安装 ESM 可执行包（直接 `node mcp-workspace-bridge.mjs` 运行） | [点击下载](./releases/mcp-workspace-bridge.mjs) | `https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge.mjs` |
| `mcp-workspace-bridge-1.0.0.tgz` | 零依赖离线 npm 包（`npm install -g` 注册全局 `mcp-workspace-bridge` 命令） | [点击下载](./releases/mcp-workspace-bridge-1.0.0.tgz) | `https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/mcp-workspace-bridge-1.0.0.tgz` |
| `SHA256SUMS.txt` | 以上全部安装包的 SHA-256 校验和 | [查看校验值](./releases/SHA256SUMS.txt) | `https://github.com/MrShatter66/mcp-workspace-bridge/raw/main/releases/SHA256SUMS.txt` |

---

## 核心特性

1. **内置 OAuth 2.1 授权服务（开箱兼容 ChatGPT 网页 & Gemini 网页）**
   - 完整实现 RFC 9728（`/.well-known/oauth-protected-resource`）、RFC 8414（`/.well-known/oauth-authorization-server`）、OIDC Discovery（`/.well-known/openid-configuration`）。
   - 同时支持 **动态客户端注册（DCR, RFC 7591）**、**CIMD（Client ID Metadata Document）**（内置 SSRF 防护）、**静态 OAuth Client ID/Secret**（方便 Gemini 网页配置），以及 **Personal Access Token（静态 Bearer Token）**。
   - 浏览器授权页强制验证本机 **Admin Passcode**，并支持为每个连接设置独立权限上限。
2. **全传输协议兼容**
   - 主端点 **Streamable HTTP**（`/mcp`，同时支持有状态 `Mcp-Session-Id`、跨客户端会话防劫持与无状态请求）。
   - 兼容端点 **Legacy HTTP + SSE**（`/sse` + `/messages`）以及本地 **`--stdio`** 模式。
3. **四级权限模型（日常默认工作目录权限，按需提权 + 自动回退）**
   - `read_only`：仅可读取、列出、搜索允许的工作目录文件。
   - `workspace`（**日常默认**）：可读取、搜索、创建、编辑、移动、删除工作目录内文件；**禁止命令执行**，严格限制在允许的工作目录内（防 `..` 穿越、防符号链接/Junction 逃逸、防 Windows 保留设备名与 NTFS ADS）。
   - `workspace_exec`：在 `workspace` 基础上按需开启命令执行（支持 `unrestricted` 或预设测试/构建命令的 `allowlist` 策略），支持设置自动回退倒计时（TTL，如 30 分钟后自动降回 `workspace`）。
   - `full_access`：**完全访问模式**，使用当前系统用户（macOS / Windows 当前登录账号）的权限读写磁盘文件与执行命令；仍内置自保护，始终禁止 AI 访问本服务自身的密钥与配置目录（`~/.mcp-workspace-bridge`）。
4. **长任务断线续查（按作业编号 `jobId`）**
   - `run_command` 默认同步等待最多 15 秒（可配置 `wait_ms`），超时后自动转入后台运行并返回 `jobId`（如 `job-20261216-163012-9f2a`）。
   - 子进程生命周期与 HTTP 连接完全解耦，输出实时落盘至 `~/.mcp-workspace-bridge/jobs/<jobId>/output.log`。
   - 即使网络断开、页面刷新、会话重建，甚至 `workspace_exec` 临时权限到期自动回退回 `workspace` 模式后，仍可用 `get_job`（增量 `offset` 或 `tail_lines`）或 `list_jobs` 查看原任务状态与日志，用 `cancel_job` 终止整个进程树（Windows `taskkill /T /F`，macOS 进程组 `SIGTERM/SIGKILL`）。
5. **本机专用控制面板（`http://127.0.0.1:8787/admin`）**
   - 默认严格限制仅本机回环（`127.0.0.1` / `localhost`）且无反向代理头访问，防止通过公网隧道暴露管理控制台。
   - 支持一键切换权限模式与 TTL、增删允许工作目录、添加 Gemini 自定义 OAuth 回调地址、生成/吊销令牌、查看实时后台作业与审计日志。

---

## 暴露公网 HTTPS（供 ChatGPT / Gemini 网页连接）

ChatGPT 与 Gemini 网页端从云端访问你的 MCP 服务，因此需要一条指向 `http://127.0.0.1:8787` 的公网 **HTTPS** 隧道（任选其一）：

### 方式 A：Cloudflare Tunnel（推荐，免费）
```bash
cloudflared tunnel --url http://127.0.0.1:8787
```
拿到生成的 `https://xxxx.trycloudflare.com`（或你绑定的自有域名）后，同步告知服务公网地址（热更新，无需重启）：
```bash
mcp-workspace-bridge policy set --public-url https://xxxx.trycloudflare.com
```

### 方式 B：Tailscale Funnel
```bash
tailscale funnel 8787
mcp-workspace-bridge policy set --public-url https://<your-machine>.<tailnet>.ts.net
```

### 方式 C：ngrok
```bash
ngrok http 8787
mcp-workspace-bridge policy set --public-url https://xxxx.ngrok-free.app
```

> 安全说明：即使服务通过上述 HTTPS 隧道暴露给外网，`/admin` 管理面板会自动拒绝任何携带代理头或非 `127.0.0.1/localhost` Host 的请求，仅能在本机访问；`/mcp` 与 `/sse` 接口必须携带有效 OAuth/Bearer 令牌；`/oauth/authorize` 必须输入你本机的 Admin Passcode 才能完成授权。

---

## 连接 ChatGPT 网页端

1. 打开 ChatGPT 网页端，进入 **Settings -> Apps & Connectors（应用与连接器）**（如个人账号需在 Advanced 中开启 **Developer Mode**）。
2. 点击 **Create / Add Custom MCP Server（添加自定义 MCP）**：
   - **Name**：例如 `My Local Workspace`
   - **MCP Server URL**：`https://<你的公网域名>/mcp`
   - **Authentication**：选择 **OAuth**（ChatGPT 会自动通过 `/.well-known/oauth-protected-resource` 与 `/oauth/register` 完成动态注册，也可填入内置 `mcp-local-client` 静态凭据）
3. 保存并点击连接，浏览器会跳转至你本机服务的 `/oauth/authorize` 授权页面：
   - 建议将权限上限保持默认的 **`跟随本机控制台策略 (follow_server)`**
   - 输入本机 **Admin Passcode**（保存在 `~/.mcp-workspace-bridge/bootstrap-credentials.txt`）并点击 **确认授权**
4. 回到 ChatGPT 即可让它读取、搜索或编辑工作目录里的代码。

---

## 连接 Gemini 网页端

1. 打开 Gemini 网页端，进入 **Connected Services / Extensions -> Add Custom MCP Server**。
2. 填写连接配置：
   - **Server URL**：`https://<你的公网域名>/mcp`
   - **Authentication**：选择 **OAuth 2.0**
   - **Client ID**：`mcp-local-client`（`init` 时自动创建）
   - **Client Secret**：`init` 输出的 `OAuth Static Client Secret`（可在 `/admin` 重置）
3. 若 Gemini 页面显示了特定的回调地址（默认已内置 `https://vertexaisearch.cloud.google.com/oauth-redirect`；若显示了自定义 `https://oauth-redirect.googleusercontent.com/...`），只需在本机执行一条命令或在 `/admin` 页面一键添加：
   ```bash
   mcp-workspace-bridge oauth-client add-redirect "https://oauth-redirect.googleusercontent.com/..."
   ```
4. 点击授权，输入本机 **Admin Passcode** 确认后即可使用。

---

## 日常使用与按需提权工作流

### 1. 日常开发（默认 `workspace` 模式）
- AI 可调用：`get_status`、`list_directory`、`read_file`、`search_files`、`write_file`、`edit_file`、`move_path`、`delete_path`、`get_job`、`list_jobs`。
- `run_command` 处于关闭状态，且严格禁止访问工作目录以外路径。

### 2. 需要跑测试或构建时（临时开启 `workspace_exec`）
在本机控制台 `http://127.0.0.1:8787/admin` 一键切换，或在终端执行（**热生效，无需重启服务**）：
```bash
# 开启工作目录内命令执行，30 分钟后自动回退到日常 workspace 模式
mcp-workspace-bridge policy set --mode workspace_exec --ttl 30

# 如只想放行常见测试/构建命令（npm test / pytest / cargo test / go test 等），可启用白名单模式：
mcp-workspace-bridge policy set --exec-policy allowlist
```

### 3. 长任务断线后按作业编号续查
当 ChatGPT / Gemini 运行耗时测试或构建时，`run_command` 会返回类似 `job-20261216-163012-9f2a` 的作业编号：
- 若网页超时或断线，重连后只需告诉 AI：
  > 「帮我查看作业 `job-20261216-163012-9f2a` 的当前进度和最新日志」
- AI 会调用 `get_job(job_id="job-20261216-163012-9f2a")` 获取实时状态、退出码与增量/尾部日志；如果断线前没来得及记下编号，可让 AI 调用 `list_jobs` 查找最近作业。
- 也可在本机终端随时查看或终止：
  ```bash
  mcp-workspace-bridge jobs list
  mcp-workspace-bridge jobs show job-20261216-163012-9f2a
  mcp-workspace-bridge jobs cancel job-20261216-163012-9f2a
  ```

### 4. 完全访问模式（`full_access`）
当确需 AI 使用当前系统用户的权限排查工作区之外的系统配置或日志时，可临时开启并设置自动回退：
```bash
mcp-workspace-bridge policy set --mode full_access --ttl 15
```
完成后随时手动降回日常模式：
```bash
mcp-workspace-bridge policy set --mode workspace
```

---

## MCP 工具列表（12 个工具）

| 工具名 | 说明 | 最低权限 |
| :--- | :--- | :--- |
| `get_status` | 查看操作系统、工作目录、当前权限模式与运行中作业数 | `read_only` |
| `list_directory` | 列出目录内容（支持递归、深度限制与 Glob 过滤） | `read_only` |
| `read_file` | 按行号范围读取文本文件（自动检测二进制文件） | `read_only` |
| `search_files` | 跨平台文件名与文本/正则内容搜索（带上下文行） | `read_only` |
| `write_file` | 新建、覆盖或追加文本文件（保留换行符） | `workspace` |
| `edit_file` | 精确局部替换（自动兼容并保留 Windows CRLF / macOS LF，输出 diff） | `workspace` |
| `move_path` | 移动或重命名文件/目录 | `workspace` |
| `delete_path` | 删除文件或目录（禁止删除工作区根目录） | `workspace` |
| `run_command` | 执行命令/测试/构建（同步等待 + 后台持久 `jobId`） | `workspace_exec` |
| `get_job` | 按 `job_id` 查询作业进度、退出码与增量/尾部日志 | `read_only` |
| `list_jobs` | 列出当前与历史作业记录 | `read_only` |
| `cancel_job` | 终止运行中的作业及其完整子进程树 | `workspace_exec` |

---

## 本地开发、测试、重新打包与卸载

```bash
# 运行全部自动化测试套件（权限沙箱 / 文件工具 / 后台作业 / OAuth 2.1 / 多传输协议 / 一键安装器）
npm test

# 重新编译并构建 releases/ 下全部 3 种发布包并更新 SHA256SUMS.txt
npm run build:releases

# 卸载已安装的运行时与 CLI 启动器（默认保留配置与授权数据；加 --purge-data 一并清除）
node install.mjs --uninstall
```

## 支持与致谢

如果这个项目对你的日常开发有帮助，方便的话欢迎前往 GitHub 仓库 [MrShatter66/mcp-workspace-bridge](https://github.com/MrShatter66/mcp-workspace-bridge) 右上角点个 **Star** 支持一下，十分感谢！

## License

[MIT](./LICENSE)
