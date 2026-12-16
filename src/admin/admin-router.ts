import crypto from 'node:crypto';
import os from 'node:os';
import express, { NextFunction, Request, Response, Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { AuthStore, DEFAULT_STATIC_CLIENT_ID } from '../auth/auth-store.js';
import { ConfigManager, isValidPermissionMode } from '../config/config-manager.js';
import { AuditLogger } from '../security/audit-logger.js';
import { timingSafeEqualString } from '../security/crypto-utils.js';
import { isValidTokenModeGrant } from '../security/permission-engine.js';
import { JobManager } from '../tools/job-manager.js';
import { AuthContext } from '../types.js';

interface AdminSession {
  id: string;
  csrfToken: string;
  expiresAt: number;
}

const LOOPBACK_IPS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const PROXY_HEADERS = [
  'x-forwarded-for',
  'forwarded',
  'cf-connecting-ip',
  'x-real-ip',
  'true-client-ip',
];

function extractHostWithoutPort(hostHeader?: string): string {
  if (!hostHeader) return '';
  const trimmed = hostHeader.trim().toLowerCase();
  if (trimmed.startsWith('[')) {
    const endIdx = trimmed.indexOf(']');
    return endIdx > 0 ? trimmed.slice(0, endIdx + 1) : trimmed;
  }
  const colonIdx = trimmed.indexOf(':');
  return colonIdx > 0 ? trimmed.slice(0, colonIdx) : trimmed;
}

function parseCookies(cookieHeader?: string): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    result[key] = decodeURIComponent(val);
  }
  return result;
}

function renderAdminHtml(): string {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MCP Workspace Bridge - 本机权限与作业控制台</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px; }
    .container { max-width: 1080px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }
    h1 { margin: 0; font-size: 24px; color: #f8fafc; }
    .subtitle { color: #94a3b8; font-size: 13px; margin-top: 4px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 18px; margin-bottom: 18px; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 14px; padding: 20px; }
    .card h2 { margin: 0 0 14px; font-size: 16px; color: #f1f5f9; border-bottom: 1px solid #1f2937; padding-bottom: 10px; }
    .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 12px; }
    label { font-size: 13px; color: #94a3b8; display: block; margin-bottom: 4px; }
    input, select { background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 9px 11px; font-size: 13px; width: 100%; }
    button { background: #2563eb; color: #fff; border: none; border-radius: 8px; padding: 9px 14px; font-size: 13px; font-weight: 600; cursor: pointer; }
    button:hover { background: #1d4ed8; }
    button.secondary { background: #334155; }
    button.secondary:hover { background: #475569; }
    button.danger { background: #dc2626; }
    button.danger:hover { background: #b91c1c; }
    button.mode-btn { flex: 1; min-width: 130px; text-align: left; padding: 12px; border: 1px solid #334155; background: #0f172a; }
    button.mode-btn.active { border-color: #3b82f6; background: #1e3a8a; }
    button.mode-btn.warn.active { border-color: #f59e0b; background: #78350f; }
    button.mode-btn.danger-mode.active { border-color: #ef4444; background: #7f1d1d; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; background: #1e293b; color: #93c5fd; }
    .badge.running { background: #1d4ed8; color: #dbeafe; }
    .badge.completed { background: #166534; color: #dcfce7; }
    .badge.failed, .badge.cancelled, .badge.timed_out { background: #991b1b; color: #fee2e2; }
    .list { list-style: none; padding: 0; margin: 0; }
    .list li { padding: 10px 0; border-bottom: 1px solid #1f2937; font-size: 13px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
    .list li:last-child { border-bottom: none; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-all; }
    pre { background: #020617; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; overflow: auto; max-height: 280px; font-size: 12px; color: #cbd5e1; white-space: pre-wrap; }
    .notice { background: #172554; border: 1px solid #1d4ed8; border-radius: 10px; padding: 12px; font-size: 13px; margin-bottom: 16px; word-break: break-all; }
    .err { background: #450a0a; border: 1px solid #dc2626; color: #fecaca; border-radius: 10px; padding: 12px; font-size: 13px; margin-bottom: 16px; }
    .hidden { display: none; }
    .login-box { max-width: 420px; margin: 10vh auto; }
  </style>
</head>
<body>
  <div class="container">
    <div id="loginView" class="card login-box">
      <h2>本机管理控制台登录 (Local Admin)</h2>
      <p class="subtitle">仅允许从本机 127.0.0.1 / localhost 访问。请输入初始化时生成的 Admin Passcode。</p>
      <div id="loginErr" class="err hidden"></div>
      <div style="margin: 14px 0;">
        <label for="passcodeInput">Admin Passcode</label>
        <input id="passcodeInput" type="password" placeholder="输入管理员口令" />
      </div>
      <button id="loginBtn" style="width: 100%;">登录控制台</button>
    </div>

    <div id="appView" class="hidden">
      <header>
        <div>
          <h1>MCP Workspace Bridge 控制台</h1>
          <div class="subtitle" id="sysInfo"></div>
        </div>
        <div class="row" style="margin:0;">
          <button class="secondary" id="refreshBtn">刷新状态</button>
          <button class="secondary" id="logoutBtn">退出登录</button>
        </div>
      </header>

      <div id="flashNotice" class="notice hidden"></div>
      <div id="flashErr" class="err hidden"></div>

      <div class="card" style="margin-bottom: 18px;">
        <h2>1. 权限模式控制 (Permission Mode)</h2>
        <div class="row" style="margin-bottom: 14px;">
          <button class="mode-btn" data-mode="read_only"><strong>read_only</strong><br/><span class="subtitle">仅只读工作目录</span></button>
          <button class="mode-btn" data-mode="workspace"><strong>workspace (日常推荐)</strong><br/><span class="subtitle">工作目录读取/搜索/编辑</span></button>
          <button class="mode-btn warn" data-mode="workspace_exec"><strong>workspace_exec</strong><br/><span class="subtitle">工作目录 + 命令执行/测试</span></button>
          <button class="mode-btn danger-mode" data-mode="full_access"><strong>full_access (完全访问)</strong><br/><span class="subtitle">当前系统用户全部权限</span></button>
        </div>
        <div class="row">
          <div style="min-width: 180px;">
            <label for="ttlSelect">自动降权倒计时 (TTL)</label>
            <select id="ttlSelect">
              <option value="0">不自动超时 (持续生效)</option>
              <option value="15">15 分钟后自动回退至 workspace</option>
              <option value="30" selected>30 分钟后自动回退至 workspace</option>
              <option value="60">60 分钟后自动回退至 workspace</option>
            </select>
          </div>
          <div style="min-width: 220px;">
            <label for="cmdPolicySelect">命令执行策略 (workspace_exec)</label>
            <select id="cmdPolicySelect">
              <option value="unrestricted">unrestricted (允许工作目录内任意命令)</option>
              <option value="allowlist">allowlist (仅允许预设测试/构建命令)</option>
            </select>
          </div>
          <div style="align-self: flex-end;">
            <button id="savePolicyExtrasBtn" class="secondary">保存命令策略</button>
          </div>
        </div>
        <div class="subtitle" id="modeMeta"></div>
      </div>

      <div class="grid">
        <div class="card">
          <h2>2. 工作目录与公网 HTTPS 地址</h2>
          <div style="margin-bottom: 10px;">
            <label for="workspaceRootInput">主工作目录 (workspaceRoot)</label>
            <input id="workspaceRootInput" />
          </div>
          <div style="margin-bottom: 10px;">
            <label for="publicUrlInput">公网 HTTPS 地址 (如 Cloudflare Tunnel / ngrok 域名，留空自动推断)</label>
            <input id="publicUrlInput" placeholder="https://your-mcp.example.com" />
          </div>
          <button id="saveWorkspaceBtn">保存目录与域名设置</button>
          <div style="margin-top: 14px;">
            <label>已允许工作目录列表 (allowedWorkspaces)</label>
            <ul class="list" id="workspaceList"></ul>
            <div class="row" style="margin-top: 8px;">
              <input id="addWsInput" placeholder="添加额外允许的目录路径" style="flex:1;" />
              <button id="addWsBtn" class="secondary">添加目录</button>
            </div>
          </div>
        </div>

        <div class="card">
          <h2>3. OAuth 回调与访问令牌 (ChatGPT / Gemini)</h2>
          <div class="subtitle" style="margin-bottom: 10px;">
            内置静态 OAuth Client ID: <span class="mono" id="staticClientId"></span>
            <button id="rotateSecretBtn" class="secondary" style="margin-left: 8px; padding: 4px 8px;">重置 Client Secret</button>
          </div>
          <label>已允许 OAuth Redirect URIs (可一键添加 Gemini 自定义回调)</label>
          <ul class="list" id="redirectUriList"></ul>
          <div class="row" style="margin-top: 8px;">
            <input id="addRedirectInput" placeholder="https://oauth-redirect.googleusercontent.com/..." style="flex:1;" />
            <button id="addRedirectBtn" class="secondary">添加回调</button>
          </div>
          <hr style="border: 0; border-top: 1px solid #1f2937; margin: 14px 0;" />
          <label>新建个人访问令牌 (Static Bearer Token)</label>
          <div class="row">
            <input id="patNameInput" placeholder="令牌名称 (如 local-cli)" style="flex:1;" />
            <select id="patModeSelect" style="width: 150px;">
              <option value="follow_server">跟随本机策略</option>
              <option value="workspace">仅 workspace</option>
              <option value="read_only">仅 read_only</option>
            </select>
            <button id="createPatBtn">生成令牌</button>
          </div>
          <ul class="list" id="patList"></ul>
        </div>
      </div>

      <div class="card" style="margin-bottom: 18px;">
        <h2>4. 后台作业监控 (Background Jobs)</h2>
        <ul class="list" id="jobList"></ul>
        <div id="jobLogContainer" class="hidden" style="margin-top: 12px;">
          <div class="row" style="justify-content: space-between;">
            <strong id="jobLogTitle"></strong>
            <button class="secondary" id="closeLogBtn" style="padding: 4px 10px;">关闭日志</button>
          </div>
          <pre id="jobLogPre"></pre>
        </div>
      </div>

      <div class="card">
        <h2>5. 最近审计日志 (Recent Audit Trail)</h2>
        <ul class="list" id="auditList"></ul>
      </div>
    </div>
  </div>

  <script>
    let csrfToken = '';
    let currentState = null;

    function showNotice(msg) {
      const el = document.getElementById('flashNotice');
      el.textContent = msg;
      el.classList.remove('hidden');
      document.getElementById('flashErr').classList.add('hidden');
    }
    function showError(msg) {
      const el = document.getElementById('flashErr');
      el.textContent = msg;
      el.classList.remove('hidden');
    }

    async function api(method, url, body) {
      const headers = {};
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
      const res = await fetch(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        credentials: 'same-origin',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || ('HTTP ' + res.status));
      }
      return data;
    }

    function renderState(s) {
      currentState = s;
      csrfToken = s.csrfToken;
      document.getElementById('loginView').classList.add('hidden');
      document.getElementById('appView').classList.remove('hidden');
      document.getElementById('sysInfo').textContent =
        'OS: ' + s.system.platform + ' (' + s.system.arch + ') | User: ' + s.system.user +
        ' | MCP Endpoint: ' + s.endpoints.mcp;

      document.querySelectorAll('.mode-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.mode === s.config.activeMode);
      });
      document.getElementById('cmdPolicySelect').value = s.config.commandPolicy;
      document.getElementById('modeMeta').textContent =
        '当前生效模式: ' + s.config.activeMode +
        (s.config.modeExpiresAt ? ' | 自动回退时间: ' + new Date(s.config.modeExpiresAt).toLocaleString() : ' | 持续生效');

      document.getElementById('workspaceRootInput').value = s.config.workspaceRoot;
      document.getElementById('publicUrlInput').value = s.config.publicBaseUrl || '';

      const wsList = document.getElementById('workspaceList');
      wsList.innerHTML = '';
      s.config.allowedWorkspaces.forEach(ws => {
        const li = document.createElement('li');
        const span = document.createElement('span');
        span.className = 'mono';
        span.textContent = ws + (ws === s.config.workspaceRoot ? ' (主目录)' : '');
        li.appendChild(span);
        if (ws !== s.config.workspaceRoot) {
          const btn = document.createElement('button');
          btn.className = 'secondary';
          btn.textContent = '移除';
          btn.onclick = async () => {
            await api('POST', '/admin/api/policy', { removeWorkspace: ws });
            await loadState();
          };
          li.appendChild(btn);
        }
        wsList.appendChild(li);
      });

      const staticClient = s.clients.find(c => !c.isDynamic) || s.clients[0];
      document.getElementById('staticClientId').textContent = staticClient ? staticClient.clientId : 'N/A';
      const uriList = document.getElementById('redirectUriList');
      uriList.innerHTML = '';
      (staticClient ? staticClient.redirectUris : []).forEach(uri => {
        const li = document.createElement('li');
        const span = document.createElement('span');
        span.className = 'mono';
        span.textContent = uri;
        li.appendChild(span);
        uriList.appendChild(li);
      });

      const patList = document.getElementById('patList');
      patList.innerHTML = '';
      s.pats.forEach(p => {
        const li = document.createElement('li');
        const span = document.createElement('span');
        span.innerHTML = '<strong>' + p.name + '</strong> <span class="mono">(' + p.tokenPrefix + '...)</span> <span class="badge">' + p.maxMode + '</span>';
        const btn = document.createElement('button');
        btn.className = 'danger';
        btn.textContent = '吊销';
        btn.onclick = async () => {
          await api('DELETE', '/admin/api/tokens/' + encodeURIComponent(p.id));
          await loadState();
        };
        li.appendChild(span);
        li.appendChild(btn);
        patList.appendChild(li);
      });

      const jobList = document.getElementById('jobList');
      jobList.innerHTML = '';
      if (!s.jobs.length) {
        jobList.innerHTML = '<li class="subtitle">暂无后台作业记录</li>';
      } else {
        s.jobs.forEach(j => {
          const li = document.createElement('li');
          const info = document.createElement('div');
          info.innerHTML = '<span class="mono"><strong>' + j.jobId + '</strong></span> <span class="badge ' + j.status + '">' + j.status + '</span> ' +
            '<div class="mono" style="color:#94a3b8;margin-top:4px;">' + j.command + '</div>';
          const btns = document.createElement('div');
          btns.className = 'row';
          btns.style.margin = '0';
          const viewBtn = document.createElement('button');
          viewBtn.className = 'secondary';
          viewBtn.textContent = '查看日志';
          viewBtn.onclick = async () => {
            const detail = await api('GET', '/admin/api/jobs/' + encodeURIComponent(j.jobId));
            document.getElementById('jobLogTitle').textContent = j.jobId + ' (' + detail.status + ')';
            document.getElementById('jobLogPre').textContent = detail.output || '(暂无输出)';
            document.getElementById('jobLogContainer').classList.remove('hidden');
          };
          btns.appendChild(viewBtn);
          if (j.status === 'running') {
            const cancelBtn = document.createElement('button');
            cancelBtn.className = 'danger';
            cancelBtn.textContent = '终止';
            cancelBtn.onclick = async () => {
              await api('POST', '/admin/api/jobs/' + encodeURIComponent(j.jobId) + '/cancel', {});
              await loadState();
            };
            btns.appendChild(cancelBtn);
          }
          li.appendChild(info);
          li.appendChild(btns);
          jobList.appendChild(li);
        });
      }

      const auditList = document.getElementById('auditList');
      auditList.innerHTML = '';
      s.audit.slice(0, 25).forEach(a => {
        const li = document.createElement('li');
        li.innerHTML = '<div><span class="badge">' + a.action + '</span> <span class="mono">' + (a.target || '') + '</span></div>' +
          '<div class="subtitle">' + (a.allowed ? 'ALLOWED' : 'DENIED') + ' | ' + a.effectiveMode + ' | ' + new Date(a.timestamp).toLocaleTimeString() + '</div>';
        auditList.appendChild(li);
      });
    }

    async function loadState() {
      try {
        const data = await api('GET', '/admin/api/state');
        renderState(data);
      } catch {
        document.getElementById('loginView').classList.remove('hidden');
        document.getElementById('appView').classList.add('hidden');
      }
    }

    document.getElementById('loginBtn').onclick = async () => {
      const passcode = document.getElementById('passcodeInput').value;
      const errEl = document.getElementById('loginErr');
      errEl.classList.add('hidden');
      try {
        await api('POST', '/admin/api/login', { passcode });
        document.getElementById('passcodeInput').value = '';
        await loadState();
      } catch (e) {
        errEl.textContent = e.message;
        errEl.classList.remove('hidden');
      }
    };

    document.getElementById('logoutBtn').onclick = async () => {
      await api('POST', '/admin/api/logout', {});
      location.reload();
    };
    document.getElementById('refreshBtn').onclick = loadState;
    document.getElementById('closeLogBtn').onclick = () => {
      document.getElementById('jobLogContainer').classList.add('hidden');
    };

    document.querySelectorAll('.mode-btn').forEach(btn => {
      btn.onclick = async () => {
        const mode = btn.dataset.mode;
        if (mode === 'full_access' && !confirm('开启完全访问 (full_access) 后，AI 将使用当前系统用户的权限读写任意目录并执行命令。确定开启吗？')) {
          return;
        }
        const ttl = Number(document.getElementById('ttlSelect').value || 0);
        try {
          await api('POST', '/admin/api/policy', {
            activeMode: mode,
            ttlMinutes: (mode === 'workspace_exec' || mode === 'full_access') ? ttl : 0,
          });
          showNotice('权限模式已切换为: ' + mode);
          await loadState();
        } catch (e) { showError(e.message); }
      };
    });

    document.getElementById('savePolicyExtrasBtn').onclick = async () => {
      try {
        await api('POST', '/admin/api/policy', {
          commandPolicy: document.getElementById('cmdPolicySelect').value,
        });
        showNotice('命令策略已保存');
        await loadState();
      } catch (e) { showError(e.message); }
    };

    document.getElementById('saveWorkspaceBtn').onclick = async () => {
      try {
        await api('POST', '/admin/api/policy', {
          workspaceRoot: document.getElementById('workspaceRootInput').value.trim(),
          publicBaseUrl: document.getElementById('publicUrlInput').value.trim(),
        });
        showNotice('工作目录与公网地址已更新');
        await loadState();
      } catch (e) { showError(e.message); }
    };

    document.getElementById('addWsBtn').onclick = async () => {
      const val = document.getElementById('addWsInput').value.trim();
      if (!val) return;
      try {
        await api('POST', '/admin/api/policy', { addWorkspace: val });
        document.getElementById('addWsInput').value = '';
        showNotice('已添加允许工作目录: ' + val);
        await loadState();
      } catch (e) { showError(e.message); }
    };

    document.getElementById('addRedirectBtn').onclick = async () => {
      const uri = document.getElementById('addRedirectInput').value.trim();
      if (!uri) return;
      try {
        await api('POST', '/admin/api/oauth-client/redirect', { uri });
        document.getElementById('addRedirectInput').value = '';
        showNotice('已添加 OAuth Redirect URI: ' + uri);
        await loadState();
      } catch (e) { showError(e.message); }
    };

    document.getElementById('rotateSecretBtn').onclick = async () => {
      if (!confirm('重置后原 Client Secret 将失效，确定重置吗？')) return;
      try {
        const res = await api('POST', '/admin/api/oauth-client/rotate-secret', {});
        showNotice('新的 OAuth Client Secret (仅显示一次): ' + res.clientSecret);
      } catch (e) { showError(e.message); }
    };

    document.getElementById('createPatBtn').onclick = async () => {
      const name = document.getElementById('patNameInput').value.trim() || 'manual-token';
      const maxMode = document.getElementById('patModeSelect').value;
      try {
        const res = await api('POST', '/admin/api/tokens', { name, maxMode });
        document.getElementById('patNameInput').value = '';
        showNotice('新建 Personal Access Token (仅显示一次，请妥善保存): ' + res.token);
        await loadState();
      } catch (e) { showError(e.message); }
    };

    loadState();
  </script>
</body>
</html>`;
}

export function createAdminRouter(deps: {
  configManager: ConfigManager;
  authStore: AuthStore;
  jobManager: JobManager;
  auditLogger: AuditLogger;
}): Router {
  const { configManager, authStore, jobManager, auditLogger } = deps;
  const router = Router();
  const sessions = new Map<string, AdminSession>();

  const loginRateLimiter = rateLimit({
    windowMs: 60_000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false,
    validate: { xForwardedForHeader: false },
    message: { error: 'Too many login attempts. Please wait one minute.' },
  });

  // Strict Loopback-Only Guard (blocks public tunnel / reverse-proxy access to /admin by default)
  router.use((req: Request, res: Response, next: NextFunction) => {
    const config = configManager.getConfig();
    if (config.allowRemoteAdmin) {
      next();
      return;
    }

    const remoteAddr = req.socket.remoteAddress || '';
    const isLoopbackSocket = LOOPBACK_IPS.has(remoteAddr);
    const hostName = extractHostWithoutPort(req.headers.host);
    const isLoopbackHost =
      hostName === '127.0.0.1' || hostName === 'localhost' || hostName === '[::1]' || hostName === '::1';
    const hasProxyHeaders = PROXY_HEADERS.some((h) => req.headers[h] !== undefined);

    if (!isLoopbackSocket || !isLoopbackHost || hasProxyHeaders) {
      res.status(403).json({
        error: 'forbidden',
        message:
          `The /admin console is restricted to local loopback access only (http://127.0.0.1:${config.port}/admin). ` +
          `Access through public tunnels or reverse proxies is blocked by default for security.`,
      });
      return;
    }

    next();
  });

  router.use(express.json({ limit: '128kb' }));

  const getActiveSession = (req: Request): AdminSession | undefined => {
    const cookies = parseCookies(req.headers.cookie);
    const sid = cookies.mcp_admin_sid;
    if (!sid) return undefined;
    const sess = sessions.get(sid);
    if (!sess) return undefined;
    if (Date.now() > sess.expiresAt) {
      sessions.delete(sid);
      return undefined;
    }
    return sess;
  };

  const requireAdminSession = (req: Request, res: Response, next: NextFunction): void => {
    const sess = getActiveSession(req);
    if (!sess) {
      res.status(401).json({ error: 'Unauthorized: please sign in at /admin.' });
      return;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const providedCsrf = req.headers['x-csrf-token'];
      if (typeof providedCsrf !== 'string' || !timingSafeEqualString(providedCsrf, sess.csrfToken)) {
        res.status(403).json({ error: 'Invalid or missing X-CSRF-Token.' });
        return;
      }
    }
    next();
  };

  router.get('/', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    res.type('html').send(renderAdminHtml());
  });

  router.post('/api/login', loginRateLimiter, (req: Request, res: Response) => {
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    if (!authStore.verifyAdminPasscode(passcode)) {
      res.status(401).json({ error: '管理员口令不正确 (Invalid Admin Passcode).' });
      return;
    }
    const sid = crypto.randomBytes(24).toString('base64url');
    const csrfToken = crypto.randomBytes(24).toString('base64url');
    sessions.set(sid, {
      id: sid,
      csrfToken,
      expiresAt: Date.now() + 12 * 3600_000,
    });
    res.setHeader(
      'Set-Cookie',
      `mcp_admin_sid=${encodeURIComponent(sid)}; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=43200`,
    );
    res.json({ ok: true, csrfToken });
  });

  router.post('/api/logout', (req: Request, res: Response) => {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies.mcp_admin_sid) {
      sessions.delete(cookies.mcp_admin_sid);
    }
    res.setHeader('Set-Cookie', 'mcp_admin_sid=; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=0');
    res.json({ ok: true });
  });

  router.get('/api/state', requireAdminSession, (req: Request, res: Response) => {
    const sess = getActiveSession(req)!;
    const config = configManager.getConfig();
    const base = config.publicBaseUrl || `http://${config.host}:${config.port}`;
    res.json({
      csrfToken: sess.csrfToken,
      system: {
        platform: process.platform,
        arch: process.arch,
        user: os.userInfo().username,
      },
      endpoints: {
        mcp: `${base}/mcp`,
        sse: `${base}/sse`,
        protectedResourceMetadata: `${base}/.well-known/oauth-protected-resource`,
        authServerMetadata: `${base}/.well-known/oauth-authorization-server`,
      },
      config,
      clients: authStore.listClients(),
      pats: authStore.listPats(),
      oauthSessions: authStore.listOAuthSessions(),
      jobs: jobManager.listJobs({ limit: 30 }),
      audit: auditLogger.readRecent(50),
    });
  });

  router.post('/api/policy', requireAdminSession, (req: Request, res: Response) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      if (typeof body.activeMode === 'string') {
        if (!isValidPermissionMode(body.activeMode)) {
          res.status(400).json({ error: `Invalid activeMode: ${body.activeMode}` });
          return;
        }
        const ttl = typeof body.ttlMinutes === 'number' && body.ttlMinutes > 0 ? body.ttlMinutes : undefined;
        configManager.setMode(body.activeMode, ttl);
        auditLogger.log({
          actor: 'local-admin',
          clientId: 'admin-ui',
          action: 'policy.mode',
          target: body.activeMode,
          allowed: true,
          effectiveMode: body.activeMode,
          detail: ttl ? `ttl=${ttl}m` : 'persistent',
        });
      }

      if (body.commandPolicy === 'unrestricted' || body.commandPolicy === 'allowlist') {
        configManager.updateConfig({ commandPolicy: body.commandPolicy });
      }
      if (typeof body.workspaceRoot === 'string' && body.workspaceRoot.trim()) {
        configManager.updateConfig({ workspaceRoot: body.workspaceRoot.trim() });
      }
      if (typeof body.publicBaseUrl === 'string') {
        configManager.updateConfig({ publicBaseUrl: body.publicBaseUrl.trim() || undefined });
      }
      if (typeof body.addWorkspace === 'string' && body.addWorkspace.trim()) {
        configManager.addAllowedWorkspace(body.addWorkspace.trim());
      }
      if (typeof body.removeWorkspace === 'string' && body.removeWorkspace.trim()) {
        configManager.removeAllowedWorkspace(body.removeWorkspace.trim());
      }

      res.json({ ok: true, config: configManager.getConfig() });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.post('/api/oauth-client/redirect', requireAdminSession, (req: Request, res: Response) => {
    try {
      const clientId =
        typeof req.body?.clientId === 'string' && req.body.clientId
          ? req.body.clientId
          : DEFAULT_STATIC_CLIENT_ID;
      const uri = typeof req.body?.uri === 'string' ? req.body.uri.trim() : '';
      const client = authStore.addRedirectUri(clientId, uri);
      res.json({ ok: true, redirectUris: client.redirectUris });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.post('/api/oauth-client/rotate-secret', requireAdminSession, (req: Request, res: Response) => {
    try {
      const clientId =
        typeof req.body?.clientId === 'string' && req.body.clientId
          ? req.body.clientId
          : DEFAULT_STATIC_CLIENT_ID;
      const clientSecret = authStore.rotateClientSecret(clientId);
      res.json({ ok: true, clientId, clientSecret });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.post('/api/tokens', requireAdminSession, (req: Request, res: Response) => {
    try {
      const name = typeof req.body?.name === 'string' ? req.body.name : 'pat';
      const maxModeRaw = typeof req.body?.maxMode === 'string' ? req.body.maxMode : 'follow_server';
      if (!isValidTokenModeGrant(maxModeRaw)) {
        res.status(400).json({ error: `Invalid maxMode: ${maxModeRaw}` });
        return;
      }
      const { pat, rawToken } = authStore.createPat(name, maxModeRaw);
      res.status(201).json({ ok: true, id: pat.id, name: pat.name, maxMode: pat.maxMode, token: rawToken });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.delete('/api/tokens/:id', requireAdminSession, (req: Request, res: Response) => {
    const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const revoked = authStore.revokePat(id);
    res.json({ ok: revoked });
  });

  router.delete('/api/sessions/:tokenId', requireAdminSession, (req: Request, res: Response) => {
    const tokenId = Array.isArray(req.params.tokenId) ? req.params.tokenId[0] : req.params.tokenId;
    const revoked = authStore.revokeOAuthSessionById(tokenId);
    res.json({ ok: revoked });
  });

  router.get('/api/jobs/:jobId', requireAdminSession, async (req: Request, res: Response) => {
    try {
      const jobId = Array.isArray(req.params.jobId) ? req.params.jobId[0] : req.params.jobId;
      const detail = await jobManager.getJob({ job_id: jobId, tail_lines: 300 });
      res.json(detail);
    } catch (err: unknown) {
      res.status(404).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.post('/api/jobs/:jobId/cancel', requireAdminSession, async (req: Request, res: Response) => {
    try {
      const jobId = Array.isArray(req.params.jobId) ? req.params.jobId[0] : req.params.jobId;
      const adminAuth: AuthContext = {
        subject: 'local-admin',
        clientId: 'admin-ui',
        tokenId: 'admin-ui',
        authType: 'pat',
        maxMode: 'full_access',
        scopes: ['mcp:full'],
      };
      const result = await jobManager.cancelJob(jobId, 'full_access', adminAuth);
      res.json({ ok: true, job: result });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  return router;
}
