import express, { Request, Response, Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { ConfigManager } from '../config/config-manager.js';
import { AuditLogger } from '../security/audit-logger.js';
import {
  createSignedCsrfToken,
  escapeHtml,
  verifyPkceS256,
  verifySignedCsrfToken,
} from '../security/crypto-utils.js';
import { isValidTokenModeGrant } from '../security/permission-engine.js';
import { ServerConfig, TokenModeGrant } from '../types.js';
import { AuthStore, StoredOAuthClient, TokenEndpointAuthMethod } from './auth-store.js';
import { fetchCimdClientMetadata, isCimdClientId } from './cimd.js';

export function resolvePublicBaseUrl(req: Request, config: ServerConfig): string {
  if (config.publicBaseUrl) {
    return config.publicBaseUrl.replace(/\/+$/, '');
  }

  if (config.trustProxy) {
    const rawProto = (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim();
    const rawHost =
      (req.headers['x-forwarded-host'] as string | undefined)?.split(',')[0]?.trim() ||
      req.headers.host;
    if (rawHost && (rawProto === 'https' || rawProto === 'http')) {
      return `${rawProto}://${rawHost}`.replace(/\/+$/, '');
    }
  }

  const host = req.headers.host || `${config.host}:${config.port}`;
  const proto = req.protocol === 'https' ? 'https' : 'http';
  return `${proto}://${host}`.replace(/\/+$/, '');
}

interface ResolvedOAuthClient {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  isConfidential: boolean;
  storedClient?: StoredOAuthClient;
}

async function resolveOAuthClient(
  authStore: AuthStore,
  clientId: string,
): Promise<ResolvedOAuthClient | undefined> {
  const stored = authStore.getClient(clientId);
  if (stored) {
    return {
      clientId: stored.clientId,
      clientName: stored.clientName,
      redirectUris: stored.redirectUris,
      isConfidential: Boolean(stored.clientSecretHash),
      storedClient: stored,
    };
  }

  if (isCimdClientId(clientId)) {
    const cimd = await fetchCimdClientMetadata(clientId);
    return {
      clientId: cimd.clientId,
      clientName: cimd.clientName,
      redirectUris: cimd.redirectUris,
      isConfidential: false,
    };
  }

  return undefined;
}

function parseBasicClientAuth(req: Request): { clientId?: string; clientSecret?: string } {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Basic ')) {
    return {};
  }
  try {
    const decoded = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    if (idx === -1) return {};
    return {
      clientId: decodeURIComponent(decoded.slice(0, idx)),
      clientSecret: decodeURIComponent(decoded.slice(idx + 1)),
    };
  } catch {
    return {};
  }
}

function renderOAuthErrorPage(title: string, message: string, hint?: string): string {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} - MCP Workspace Bridge</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
    .card { max-width: 560px; width: 100%; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 28px; box-shadow: 0 20px 40px rgba(0,0,0,0.4); }
    h1 { margin: 0 0 12px; font-size: 20px; color: #f87171; }
    p { line-height: 1.6; color: #cbd5e1; }
    pre { background: #0f172a; border: 1px solid #334155; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 13px; color: #93c5fd; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
    ${hint ? `<pre>${escapeHtml(hint)}</pre>` : ''}
  </div>
</body>
</html>`;
}

function renderAuthorizePage(params: {
  clientName: string;
  clientId: string;
  redirectUri: string;
  state: string;
  scope: string;
  resource: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  csrfToken: string;
  workspaceRoot: string;
  activeMode: string;
  errorMessage?: string;
}): string {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>授权访问本机工作区 - MCP Workspace Bridge</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 20px; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
    .card { max-width: 560px; width: 100%; background: #111827; border: 1px solid #1f2937; border-radius: 16px; padding: 28px; box-shadow: 0 24px 48px rgba(0,0,0,0.5); }
    h1 { margin: 0 0 8px; font-size: 22px; color: #f8fafc; }
    .sub { color: #94a3b8; font-size: 14px; margin-bottom: 20px; line-height: 1.5; }
    .meta { background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; margin-bottom: 18px; font-size: 13px; }
    .meta div { margin-bottom: 6px; word-break: break-all; }
    .meta div:last-child { margin-bottom: 0; }
    .label { color: #94a3b8; font-weight: 600; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #1d4ed8; color: #dbeafe; font-size: 12px; font-weight: 600; }
    .err { background: rgba(239,68,68,0.15); border: 1px solid #ef4444; color: #fca5a5; padding: 10px 12px; border-radius: 8px; margin-bottom: 16px; font-size: 14px; }
    label.field { display: block; font-size: 14px; font-weight: 600; margin-bottom: 6px; color: #e2e8f0; }
    input[type="password"], select { width: 100%; padding: 11px 12px; border-radius: 10px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; font-size: 14px; margin-bottom: 16px; }
    .hint { font-size: 12px; color: #94a3b8; margin: -10px 0 18px; line-height: 1.5; }
    .actions { display: flex; gap: 12px; margin-top: 8px; }
    button { flex: 1; padding: 12px 16px; border: none; border-radius: 10px; font-size: 15px; font-weight: 600; cursor: pointer; }
    .approve { background: #2563eb; color: white; }
    .approve:hover { background: #1d4ed8; }
    .deny { background: #334155; color: #e2e8f0; }
    .deny:hover { background: #475569; }
  </style>
</head>
<body>
  <div class="card">
    <h1>授权 MCP 客户端连接</h1>
    <div class="sub">Authorize ChatGPT / Gemini Web to access your local MCP Workspace Bridge</div>
    ${params.errorMessage ? `<div class="err">${escapeHtml(params.errorMessage)}</div>` : ''}
    <div class="meta">
      <div><span class="label">客户端 (Client):</span> ${escapeHtml(params.clientName)} (${escapeHtml(params.clientId)})</div>
      <div><span class="label">回调地址 (Redirect URI):</span> ${escapeHtml(params.redirectUri)}</div>
      <div><span class="label">当前工作目录 (Workspace):</span> ${escapeHtml(params.workspaceRoot)}</div>
      <div><span class="label">本机当前模式 (Active Mode):</span> <span class="badge">${escapeHtml(params.activeMode)}</span></div>
    </div>
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
      <input type="hidden" name="client_id" value="${escapeHtml(params.clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}" />
      <input type="hidden" name="state" value="${escapeHtml(params.state)}" />
      <input type="hidden" name="scope" value="${escapeHtml(params.scope)}" />
      <input type="hidden" name="resource" value="${escapeHtml(params.resource)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(params.codeChallengeMethod)}" />

      <label class="field" for="max_mode">该连接的权限上限 (Token Permission Cap)</label>
      <select id="max_mode" name="max_mode">
        <option value="follow_server" selected>跟随本机控制台策略 (推荐：日常默认仅工作目录读写，按需临时开启命令执行)</option>
        <option value="workspace">仅限工作目录读写 (workspace：永不允许执行命令)</option>
        <option value="read_only">仅限工作目录只读 (read_only：不可编辑文件、不可执行命令)</option>
        <option value="workspace_exec">上限为工作目录读写 + 命令执行 (workspace_exec)</option>
      </select>
      <div class="hint">实际生效权限 = min(本机当前策略, 连接上限)。日常建议保持本机在 workspace 模式，需要跑测试或构建时再到本机控制台开启 workspace_exec。</div>

      <label class="field" for="passcode">本机管理员口令 (Admin Passcode)</label>
      <input id="passcode" name="passcode" type="password" required autocomplete="current-password" placeholder="输入 init 时生成的 Admin Passcode" />

      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny" formnovalidate>拒绝 (Deny)</button>
        <button class="approve" type="submit" name="decision" value="approve">确认授权 (Authorize)</button>
      </div>
    </form>
  </div>
</body>
</html>`;
}

export function createOAuthRouter(deps: {
  configManager: ConfigManager;
  authStore: AuthStore;
  auditLogger: AuditLogger;
}): Router {
  const { configManager, authStore, auditLogger } = deps;
  const router = Router();

  const authRateLimiter = rateLimit({
    windowMs: 60_000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    validate: { xForwardedForHeader: false },
    message: { error: 'too_many_requests', error_description: 'Too many authentication attempts. Try again in a minute.' },
  });

  const registerRateLimiter = rateLimit({
    windowMs: 15 * 60_000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    validate: { xForwardedForHeader: false },
    message: { error: 'too_many_requests', error_description: 'Too many dynamic client registrations.' },
  });

  // RFC 9728 Protected Resource Metadata (root + resource path variants)
  const serveProtectedResourceMetadata = (req: Request, res: Response) => {
    const config = configManager.getConfig();
    const baseUrl = resolvePublicBaseUrl(req, config);
    const isSse = req.path.endsWith('/sse');
    res.json({
      resource: `${baseUrl}${isSse ? '/sse' : '/mcp'}`,
      authorization_servers: [baseUrl],
      scopes_supported: ['mcp:read', 'mcp:write', 'mcp:exec', 'mcp:full', 'offline_access'],
      bearer_methods_supported: ['header'],
    });
  };

  router.get('/.well-known/oauth-protected-resource', serveProtectedResourceMetadata);
  router.get('/.well-known/oauth-protected-resource/mcp', serveProtectedResourceMetadata);
  router.get('/.well-known/oauth-protected-resource/sse', serveProtectedResourceMetadata);

  // RFC 8414 Authorization Server Metadata + OpenID Discovery fallback (Gemini Web)
  const serveAuthServerMetadata = (req: Request, res: Response) => {
    const config = configManager.getConfig();
    const baseUrl = resolvePublicBaseUrl(req, config);
    res.json({
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/oauth/authorize`,
      token_endpoint: `${baseUrl}/oauth/token`,
      registration_endpoint: `${baseUrl}/oauth/register`,
      revocation_endpoint: `${baseUrl}/oauth/revoke`,
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: ['mcp:read', 'mcp:write', 'mcp:exec', 'mcp:full', 'offline_access'],
      client_id_metadata_document_supported: true,
    });
  };

  router.get('/.well-known/oauth-authorization-server', serveAuthServerMetadata);
  router.get('/.well-known/openid-configuration', serveAuthServerMetadata);

  // RFC 7591 Dynamic Client Registration (ChatGPT Web)
  router.post('/oauth/register', registerRateLimiter, express.json({ limit: '64kb' }), (req: Request, res: Response) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const redirectUris = Array.isArray(body.redirect_uris)
        ? body.redirect_uris.filter((u): u is string => typeof u === 'string')
        : [];
      const clientName = typeof body.client_name === 'string' ? body.client_name : undefined;
      const requestedMethod = body.token_endpoint_auth_method;
      const authMethod: TokenEndpointAuthMethod =
        requestedMethod === 'client_secret_post' || requestedMethod === 'client_secret_basic'
          ? requestedMethod
          : 'none';

      const { client, clientSecret } = authStore.registerDynamicClient({
        clientName,
        redirectUris,
        tokenEndpointAuthMethod: authMethod,
      });

      const responsePayload: Record<string, unknown> = {
        client_id: client.clientId,
        client_name: client.clientName,
        redirect_uris: client.redirectUris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: client.tokenEndpointAuthMethod,
        client_id_issued_at: Math.floor(Date.now() / 1000),
      };
      if (clientSecret) {
        responsePayload.client_secret = clientSecret;
        responsePayload.client_secret_expires_at = 0;
      }

      auditLogger.log({
        actor: 'oauth-dcr',
        clientId: client.clientId,
        action: 'oauth.register',
        target: client.redirectUris.join(', '),
        allowed: true,
        effectiveMode: configManager.getConfig().activeMode,
      });

      res.status(201).json(responsePayload);
    } catch (err: unknown) {
      res.status(400).json({
        error: 'invalid_client_metadata',
        error_description: err instanceof Error ? err.message : String(err),
      });
    }
  });

  // OAuth 2.1 Authorization Endpoint (GET consent screen)
  router.get('/oauth/authorize', async (req: Request, res: Response) => {
    const q = req.query;
    const responseType = typeof q.response_type === 'string' ? q.response_type : '';
    const clientId = typeof q.client_id === 'string' ? q.client_id : '';
    const redirectUri = typeof q.redirect_uri === 'string' ? q.redirect_uri : '';
    const state = typeof q.state === 'string' ? q.state : '';
    const scope = typeof q.scope === 'string' ? q.scope : 'mcp:read mcp:write offline_access';
    const resource = typeof q.resource === 'string' ? q.resource : '';
    const codeChallenge = typeof q.code_challenge === 'string' ? q.code_challenge : '';
    const codeChallengeMethod = typeof q.code_challenge_method === 'string' ? q.code_challenge_method : '';

    if (responseType !== 'code') {
      res.status(400).send(renderOAuthErrorPage('Unsupported response_type', 'Only response_type=code is supported.'));
      return;
    }
    if (!clientId || !redirectUri) {
      res.status(400).send(renderOAuthErrorPage('Invalid OAuth Request', 'Missing required client_id or redirect_uri.'));
      return;
    }

    let client: ResolvedOAuthClient | undefined;
    try {
      client = await resolveOAuthClient(authStore, clientId);
    } catch (err: unknown) {
      res.status(400).send(
        renderOAuthErrorPage(
          'Client Verification Failed',
          err instanceof Error ? err.message : 'Unable to resolve OAuth client.',
        ),
      );
      return;
    }

    if (!client) {
      res.status(400).send(renderOAuthErrorPage('Unknown Client', `OAuth client_id "${clientId}" is not registered.`));
      return;
    }

    if (!client.redirectUris.includes(redirectUri)) {
      res.status(400).send(
        renderOAuthErrorPage(
          'Redirect URI Not Whitelisted',
          `The redirect_uri "${redirectUri}" is not allowed for client "${client.clientId}".`,
          `如需允许此回调地址（例如 Gemini 网页端自定义回调），请在本机终端执行：\nnode dist/cli.js oauth-client add-redirect "${redirectUri}"\n或在本地控制台 http://127.0.0.1:${configManager.getConfig().port}/admin 中一键添加。`,
        ),
      );
      return;
    }

    if (codeChallenge && codeChallengeMethod !== 'S256') {
      res.status(400).send(renderOAuthErrorPage('Invalid PKCE Method', 'Only code_challenge_method=S256 is supported.'));
      return;
    }
    if (!client.isConfidential && !codeChallenge) {
      res.status(400).send(
        renderOAuthErrorPage('PKCE Required', 'Public OAuth clients must provide PKCE code_challenge (S256).'),
      );
      return;
    }

    const config = configManager.getConfig();
    const csrfToken = createSignedCsrfToken(authStore.getHmacSecret(), 'oauth_authorize');

    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    res.status(200).send(
      renderAuthorizePage({
        clientName: client.clientName,
        clientId: client.clientId,
        redirectUri,
        state,
        scope,
        resource,
        codeChallenge,
        codeChallengeMethod,
        csrfToken,
        workspaceRoot: config.workspaceRoot,
        activeMode: config.activeMode,
      }),
    );
  });

  // OAuth 2.1 Authorization Endpoint (POST consent submission)
  router.post(
    '/oauth/authorize',
    authRateLimiter,
    express.urlencoded({ extended: false }),
    async (req: Request, res: Response) => {
      const body = (req.body || {}) as Record<string, string>;
      const csrfToken = body.csrf_token || '';
      const clientId = body.client_id || '';
      const redirectUri = body.redirect_uri || '';
      const state = body.state || '';
      const scope = body.scope || 'mcp:read mcp:write offline_access';
      const resource = body.resource || '';
      const codeChallenge = body.code_challenge || '';
      const codeChallengeMethod = body.code_challenge_method || '';
      const decision = body.decision || 'deny';
      const passcode = body.passcode || '';
      const requestedMaxMode = body.max_mode || 'follow_server';

      let client: ResolvedOAuthClient | undefined;
      try {
        client = await resolveOAuthClient(authStore, clientId);
      } catch (err: unknown) {
        res.status(400).send(
          renderOAuthErrorPage('Client Verification Failed', err instanceof Error ? err.message : String(err)),
        );
        return;
      }

      if (!client || !client.redirectUris.includes(redirectUri)) {
        res.status(400).send(renderOAuthErrorPage('Invalid Client or Redirect URI', 'Authorization request cannot be verified.'));
        return;
      }

      if (!verifySignedCsrfToken(authStore.getHmacSecret(), 'oauth_authorize', csrfToken)) {
        res.status(400).send(renderOAuthErrorPage('Expired Authorization Form', 'Please restart the authorization flow from ChatGPT or Gemini.'));
        return;
      }

      if (decision !== 'approve') {
        const redirectTarget = new URL(redirectUri);
        redirectTarget.searchParams.set('error', 'access_denied');
        if (state) redirectTarget.searchParams.set('state', state);
        auditLogger.log({
          actor: 'owner',
          clientId,
          action: 'oauth.authorize',
          target: redirectUri,
          allowed: false,
          effectiveMode: configManager.getConfig().activeMode,
          detail: 'User denied authorization',
        });
        res.redirect(302, redirectTarget.toString());
        return;
      }

      const config = configManager.getConfig();
      if (!authStore.verifyAdminPasscode(passcode)) {
        const nextCsrf = createSignedCsrfToken(authStore.getHmacSecret(), 'oauth_authorize');
        res.setHeader('Cache-Control', 'no-store');
        res.status(401).send(
          renderAuthorizePage({
            clientName: client.clientName,
            clientId: client.clientId,
            redirectUri,
            state,
            scope,
            resource,
            codeChallenge,
            codeChallengeMethod,
            csrfToken: nextCsrf,
            workspaceRoot: config.workspaceRoot,
            activeMode: config.activeMode,
            errorMessage: '管理员口令不正确，请重试 (Invalid Admin Passcode).',
          }),
        );
        return;
      }

      if (codeChallenge && codeChallengeMethod !== 'S256') {
        res.status(400).send(renderOAuthErrorPage('Invalid PKCE Method', 'Only S256 is supported.'));
        return;
      }
      if (!client.isConfidential && !codeChallenge) {
        res.status(400).send(renderOAuthErrorPage('PKCE Required', 'Public clients must supply PKCE S256.'));
        return;
      }

      const maxMode: TokenModeGrant = isValidTokenModeGrant(requestedMaxMode)
        ? requestedMaxMode
        : 'follow_server';

      const scopes = scope
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const code = authStore.createAuthCode({
        clientId,
        redirectUri,
        codeChallenge: codeChallenge || undefined,
        codeChallengeMethod: codeChallenge ? 'S256' : undefined,
        maxMode,
        scopes: scopes.length > 0 ? scopes : ['mcp:read', 'mcp:write'],
        resource: resource || undefined,
      });

      auditLogger.log({
        actor: 'owner',
        clientId,
        action: 'oauth.authorize',
        target: redirectUri,
        allowed: true,
        effectiveMode: config.activeMode,
        detail: `Granted maxMode=${maxMode}`,
      });

      const redirectTarget = new URL(redirectUri);
      redirectTarget.searchParams.set('code', code);
      if (state) redirectTarget.searchParams.set('state', state);
      res.redirect(302, redirectTarget.toString());
    },
  );

  // OAuth 2.1 Token Endpoint
  router.post(
    '/oauth/token',
    authRateLimiter,
    express.urlencoded({ extended: false }),
    express.json({ limit: '64kb' }),
    (req: Request, res: Response) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');

      const body = (req.body || {}) as Record<string, string | undefined>;
      const basic = parseBasicClientAuth(req);
      const grantType = body.grant_type;
      const clientId = basic.clientId || body.client_id;
      const clientSecret = basic.clientSecret || body.client_secret;

      if (grantType === 'authorization_code') {
        const code = body.code;
        const redirectUri = body.redirect_uri;
        const codeVerifier = body.code_verifier;

        if (!code) {
          res.status(400).json({ error: 'invalid_request', error_description: 'Missing authorization code.' });
          return;
        }

        const storedCode = authStore.consumeAuthCode(code);
        if (!storedCode) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'Authorization code is invalid, expired, or already used.' });
          return;
        }

        const effectiveClientId = clientId || storedCode.clientId;
        if (effectiveClientId !== storedCode.clientId) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'client_id mismatch.' });
          return;
        }
        if (redirectUri && redirectUri !== storedCode.redirectUri) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'redirect_uri mismatch.' });
          return;
        }

        const storedClient = authStore.getClient(storedCode.clientId);
        if (storedClient?.clientSecretHash) {
          if (!authStore.verifyClientSecret(storedClient, clientSecret)) {
            res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client_secret.' });
            return;
          }
        }

        if (storedCode.codeChallenge) {
          if (!codeVerifier || !verifyPkceS256(codeVerifier, storedCode.codeChallenge)) {
            res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE code_verifier verification failed.' });
            return;
          }
        } else if (!storedClient?.clientSecretHash) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE is required for public clients.' });
          return;
        }

        const pair = authStore.issueTokenPair({
          clientId: storedCode.clientId,
          maxMode: storedCode.maxMode,
          scopes: storedCode.scopes,
          resource: body.resource || storedCode.resource,
        });

        res.status(200).json({
          access_token: pair.accessToken,
          token_type: 'Bearer',
          expires_in: pair.expiresIn,
          refresh_token: pair.refreshToken,
          scope: storedCode.scopes.join(' '),
        });
        return;
      }

      if (grantType === 'refresh_token') {
        const refreshToken = body.refresh_token;
        if (!refreshToken) {
          res.status(400).json({ error: 'invalid_request', error_description: 'Missing refresh_token.' });
          return;
        }

        if (clientId) {
          const storedClient = authStore.getClient(clientId);
          if (storedClient?.clientSecretHash && !authStore.verifyClientSecret(storedClient, clientSecret)) {
            res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client_secret.' });
            return;
          }
        }

        const rotated = authStore.rotateRefreshToken(refreshToken, clientId);
        if (!rotated) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'Refresh token is invalid or expired.' });
          return;
        }

        res.status(200).json({
          access_token: rotated.accessToken,
          token_type: 'Bearer',
          expires_in: rotated.expiresIn,
          refresh_token: rotated.refreshToken,
          scope: rotated.scopes.join(' '),
        });
        return;
      }

      res.status(400).json({
        error: 'unsupported_grant_type',
        error_description: 'Supported grant_types: authorization_code, refresh_token.',
      });
    },
  );

  // RFC 7009 Token Revocation
  router.post(
    '/oauth/revoke',
    express.urlencoded({ extended: false }),
    express.json({ limit: '32kb' }),
    (req: Request, res: Response) => {
      const token = (req.body as Record<string, string | undefined>)?.token;
      if (token) {
        authStore.revokeToken(token);
      }
      res.status(200).json({ revoked: true });
    },
  );

  return router;
}
