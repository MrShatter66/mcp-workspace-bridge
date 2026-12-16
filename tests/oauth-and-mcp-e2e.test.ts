import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigManager } from '../src/config/config-manager.js';
import { HttpMcpServer } from '../src/server/http-server.js';

function createPkcePair(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
  return { verifier, challenge };
}

function parseToolJson(result: { content?: Array<{ type: string; text?: string }> }): Record<string, unknown> {
  const text = result.content?.[0]?.text || '{}';
  return JSON.parse(text) as Record<string, unknown>;
}

describe('End-to-End OAuth 2.1 + Streamable HTTP MCP + Reconnectable Job + Loopback Admin', () => {
  let tmpRoot: string;
  let dataDir: string;
  let workspaceDir: string;
  let server: HttpMcpServer;
  let baseUrl: string;
  let adminPasscode: string;

  beforeEach(async () => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-e2e-test-'));
    dataDir = path.join(tmpRoot, 'data');
    workspaceDir = path.join(tmpRoot, 'workspace');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.writeFileSync(
      path.join(workspaceDir, 'README.txt'),
      'Project Alpha\nStatus: draft\n',
      'utf8',
    );

    const configManager = new ConfigManager(dataDir, {
      workspaceRoot: workspaceDir,
      host: '127.0.0.1',
      port: 0,
    });
    server = new HttpMcpServer({ dataDir, configManager });
    adminPasscode = server.authStore.bootstrapCredentials!.adminPasscode;
    const started = await server.start({ host: '127.0.0.1', port: 0 });
    baseUrl = started.baseUrl;
  });

  afterEach(async () => {
    await server.jobManager.cancelAllRunning();
    await server.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('completes OAuth 2.1 discovery, DCR, PKCE authorize/token/refresh, MCP file ops, exec elevation & disconnect/reconnect job polling', async () => {
    // 1. Unauthenticated /mcp returns 401 + RFC 9728 WWW-Authenticate header
    const unauthRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    expect(unauthRes.status).toBe(401);
    const wwwAuth = unauthRes.headers.get('www-authenticate') || '';
    expect(wwwAuth).toContain('resource_metadata=');
    expect(wwwAuth).toContain('/.well-known/oauth-protected-resource');

    // 2. OAuth metadata discovery (ChatGPT RFC 9728 + RFC 8414 + Gemini OIDC fallback)
    const prmRes = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    expect(prmRes.status).toBe(200);
    const prm = (await prmRes.json()) as { resource: string; authorization_servers: string[] };
    expect(prm.resource).toBe(`${baseUrl}/mcp`);
    expect(prm.authorization_servers).toEqual([baseUrl]);

    const asRes = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    expect(asRes.status).toBe(200);
    const asMeta = (await asRes.json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
      client_id_metadata_document_supported: boolean;
    };
    expect(asMeta.client_id_metadata_document_supported).toBe(true);

    const oidcRes = await fetch(`${baseUrl}/.well-known/openid-configuration`);
    expect(oidcRes.status).toBe(200);

    // 3. RFC 7591 Dynamic Client Registration (ChatGPT flow)
    const redirectUri = 'https://chatgpt.com/connector_platform_oauth_redirect';
    const dcrRes = await fetch(asMeta.registration_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'ChatGPT E2E Test',
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    });
    expect(dcrRes.status).toBe(201);
    const dcrClient = (await dcrRes.json()) as { client_id: string };
    expect(dcrClient.client_id).toMatch(/^dcr_/);

    // 4. GET /oauth/authorize -> extract CSRF token
    const pkce = createPkcePair();
    const state = 'e2e-state-123';
    const authUrl = new URL(asMeta.authorization_endpoint);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', dcrClient.client_id);
    authUrl.searchParams.set('redirect_uri', redirectUri);
    authUrl.searchParams.set('code_challenge', pkce.challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('scope', 'mcp:read mcp:write offline_access');

    const consentGet = await fetch(authUrl.toString());
    expect(consentGet.status).toBe(200);
    const consentHtml = await consentGet.text();
    const csrfMatch = consentHtml.match(/name="csrf_token"\s+value="([^"]+)"/);
    expect(csrfMatch).toBeTruthy();
    const csrfToken = csrfMatch![1];

    // 5. POST /oauth/authorize with Admin Passcode -> 302 redirect with auth code
    const consentPost = await fetch(asMeta.authorization_endpoint, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf_token: csrfToken,
        client_id: dcrClient.client_id,
        redirect_uri: redirectUri,
        state,
        scope: 'mcp:read mcp:write offline_access',
        resource: `${baseUrl}/mcp`,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        max_mode: 'follow_server',
        passcode: adminPasscode,
        decision: 'approve',
      }),
    });
    expect(consentPost.status).toBe(302);
    const location = consentPost.headers.get('location')!;
    const redirected = new URL(location);
    expect(redirected.origin + redirected.pathname).toBe(redirectUri);
    expect(redirected.searchParams.get('state')).toBe(state);
    const code = redirected.searchParams.get('code')!;
    expect(code).toMatch(/^mcp_code_/);

    // 6. Exchange code for access_token & refresh_token (PKCE S256)
    const tokenRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: dcrClient.client_id,
        redirect_uri: redirectUri,
        code_verifier: pkce.verifier,
      }),
    });
    expect(tokenRes.status).toBe(200);
    const tokenData = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      token_type: string;
    };
    expect(tokenData.token_type).toBe('Bearer');
    expect(tokenData.access_token).toMatch(/^mcp_at_/);
    expect(tokenData.refresh_token).toMatch(/^mcp_rt_/);

    // 7. Test refresh_token rotation
    const refreshRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokenData.refresh_token,
        client_id: dcrClient.client_id,
      }),
    });
    expect(refreshRes.status).toBe(200);
    const refreshed = (await refreshRes.json()) as { access_token: string; refresh_token: string };
    expect(refreshed.access_token).not.toBe(tokenData.access_token);
    const accessToken = refreshed.access_token;

    // 8. Connect real MCP Client over StreamableHTTPClientTransport
    const createClient = async () => {
      const client = new Client({ name: 'e2e-web-client', version: '1.0.0' });
      const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
        requestInit: {
          headers: { Authorization: `Bearer ${accessToken}` },
        },
      });
      await client.connect(transport);
      return { client, transport };
    };

    const conn1 = await createClient();
    const listedTools = await conn1.client.listTools();
    expect(listedTools.tools.length).toBe(12);
    expect(listedTools.tools.map((t) => t.name)).toContain('run_command');
    expect(listedTools.tools.map((t) => t.name)).toContain('get_job');

    // Read, search, and edit workspace file in default 'workspace' mode
    const searchRes = await conn1.client.callTool({
      name: 'search_files',
      arguments: { query: 'Project Alpha' },
    });
    const searchJson = parseToolJson(searchRes as never);
    expect(searchJson.matchCount).toBe(1);

    const editRes = await conn1.client.callTool({
      name: 'edit_file',
      arguments: {
        path: 'README.txt',
        edits: [{ old_text: 'Status: draft', new_text: 'Status: ready' }],
      },
    });
    expect((editRes as { isError?: boolean }).isError).not.toBe(true);
    expect(fs.readFileSync(path.join(workspaceDir, 'README.txt'), 'utf8')).toContain('Status: ready');

    // 9. Verify run_command is denied in default 'workspace' mode
    const deniedExec = await conn1.client.callTool({
      name: 'run_command',
      arguments: { command: 'node -v' },
    });
    expect((deniedExec as { isError?: boolean }).isError).toBe(true);

    // 10. Enable 'workspace_exec', start a long task, DISCONNECT client 1, RECONNECT brand-new client 2, and poll by jobId!
    server.configManager.setMode('workspace_exec', 30);

    const buildScript = path.join(workspaceDir, 'slow-build.mjs');
    fs.writeFileSync(
      buildScript,
      [
        'console.log("BUILD_START");',
        'setTimeout(() => { console.log("BUILD_COMPLETE_OK"); process.exit(0); }, 1200);',
      ].join('\n'),
      'utf8',
    );

    const runRes = await conn1.client.callTool({
      name: 'run_command',
      arguments: {
        command: `node "${buildScript}"`,
        wait_ms: 200,
        label: 'e2e-build',
      },
    });
    const runJson = parseToolJson(runRes as never);
    expect(runJson.status).toBe('running');
    const jobId = String(runJson.jobId);
    expect(jobId).toMatch(/^job-/);

    // Simulate network disconnect / browser tab closed
    await conn1.transport.close();
    await conn1.client.close();

    // Reconnect with a completely fresh MCP client session
    const conn2 = await createClient();
    let finalJob: Record<string, unknown> = {};
    for (let i = 0; i < 20; i++) {
      const pollRes = await conn2.client.callTool({
        name: 'get_job',
        arguments: { job_id: jobId, wait_ms: 400 },
      });
      finalJob = parseToolJson(pollRes as never);
      if (finalJob.status !== 'running') break;
    }

    expect(finalJob.status).toBe('completed');
    expect(finalJob.exitCode).toBe(0);
    expect(String(finalJob.output)).toContain('BUILD_START');
    expect(String(finalJob.output)).toContain('BUILD_COMPLETE_OK');

    await conn2.transport.close();
    await conn2.client.close();
  });

  it('protects /admin so loopback direct access works while reverse-proxy / tunnel headers are blocked with 403', async () => {
    // Simulated tunneled request carrying X-Forwarded-For MUST get 403
    const proxiedRes = await fetch(`${baseUrl}/admin`, {
      headers: { 'X-Forwarded-For': '203.0.113.42' },
    });
    expect(proxiedRes.status).toBe(403);

    // Direct loopback GET /admin works
    const directRes = await fetch(`${baseUrl}/admin`);
    expect(directRes.status).toBe(200);

    // Direct loopback login with Admin Passcode works
    const loginRes = await fetch(`${baseUrl}/admin/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: adminPasscode }),
    });
    expect(loginRes.status).toBe(200);
    const loginJson = (await loginRes.json()) as { ok: boolean; csrfToken: string };
    expect(loginJson.ok).toBe(true);
    const cookie = loginRes.headers.get('set-cookie')?.split(';')[0] || '';
    expect(cookie).toContain('mcp_admin_sid=');

    // Switch mode via Admin API with session cookie + CSRF token
    const policyRes = await fetch(`${baseUrl}/admin/api/policy`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'X-CSRF-Token': loginJson.csrfToken,
      },
      body: JSON.stringify({ activeMode: 'workspace_exec', ttlMinutes: 15 }),
    });
    expect(policyRes.status).toBe(200);
    expect(server.configManager.getConfig().activeMode).toBe('workspace_exec');
  });
});
