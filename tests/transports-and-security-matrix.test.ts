import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DEFAULT_STATIC_CLIENT_ID } from '../src/auth/auth-store.js';
import { ConfigManager } from '../src/config/config-manager.js';
import { HttpMcpServer } from '../src/server/http-server.js';

function parseToolJson(result: { content?: Array<{ type: string; text?: string }> }): Record<string, unknown> {
  const text = result.content?.[0]?.text || '{}';
  return JSON.parse(text) as Record<string, unknown>;
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === 'EPERM';
  }
}

async function waitUntil(predicate: () => boolean, timeoutMs = 5000, intervalMs = 80): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  return predicate();
}

describe('Protocol, Security & Cross-Platform Matrix Tests', () => {
  let tmpRoot: string;
  let dataDir: string;
  let workspaceDir: string;
  let server: HttpMcpServer;
  let baseUrl: string;
  let adminPasscode: string;
  let staticClientSecret: string;
  let initialPat: string;

  beforeEach(async () => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-matrix-test-'));
    dataDir = path.join(tmpRoot, 'data');
    workspaceDir = path.join(tmpRoot, 'workspace');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'hello.txt'), 'initial content\n', 'utf8');

    const configManager = new ConfigManager(dataDir, {
      workspaceRoot: workspaceDir,
      host: '127.0.0.1',
      port: 0,
    });
    server = new HttpMcpServer({ dataDir, configManager });
    const creds = server.authStore.bootstrapCredentials!;
    adminPasscode = creds.adminPasscode;
    staticClientSecret = creds.staticClientSecret;
    initialPat = creds.initialPat;

    const started = await server.start({ host: '127.0.0.1', port: 0 });
    baseUrl = started.baseUrl;
  });

  afterEach(async () => {
    await server.jobManager.cancelAllRunning();
    await server.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('1. Gemini Web static confidential OAuth flow (Basic auth, no PKCE, custom redirect URI whitelisting)', async () => {
    const customGeminiRedirect = 'https://oauth-redirect.googleusercontent.com/r/tenant-xyz';

    // Un-whitelisted redirect URI returns 400 with actionable CLI guidance
    const unwhitelistedUrl = new URL(`${baseUrl}/oauth/authorize`);
    unwhitelistedUrl.searchParams.set('response_type', 'code');
    unwhitelistedUrl.searchParams.set('client_id', DEFAULT_STATIC_CLIENT_ID);
    unwhitelistedUrl.searchParams.set('redirect_uri', customGeminiRedirect);
    unwhitelistedUrl.searchParams.set('state', 'gemini-state-1');

    const rejected = await fetch(unwhitelistedUrl.toString());
    expect(rejected.status).toBe(400);
    const rejectedHtml = await rejected.text();
    expect(rejectedHtml).toContain('oauth-client add-redirect');

    // Whitelist custom Gemini callback URI
    server.authStore.addRedirectUri(DEFAULT_STATIC_CLIENT_ID, customGeminiRedirect);

    // GET consent screen succeeds without PKCE for confidential static client
    const consentGet = await fetch(unwhitelistedUrl.toString());
    expect(consentGet.status).toBe(200);
    const html = await consentGet.text();
    const csrfMatch = html.match(/name="csrf_token"\s+value="([^"]+)"/);
    expect(csrfMatch).toBeTruthy();

    // POST approval with Admin Passcode
    const consentPost = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf_token: csrfMatch![1],
        client_id: DEFAULT_STATIC_CLIENT_ID,
        redirect_uri: customGeminiRedirect,
        state: 'gemini-state-1',
        scope: 'mcp:read mcp:write',
        resource: `${baseUrl}/mcp`,
        code_challenge: '',
        code_challenge_method: '',
        max_mode: 'follow_server',
        passcode: adminPasscode,
        decision: 'approve',
      }),
    });
    expect(consentPost.status).toBe(302);
    const redirectUrl = new URL(consentPost.headers.get('location')!);
    const code = redirectUrl.searchParams.get('code')!;
    expect(code).toMatch(/^mcp_code_/);

    // Exchange authorization_code using HTTP Basic Auth (client_secret_basic)
    const basicHeader = Buffer.from(`${DEFAULT_STATIC_CLIENT_ID}:${staticClientSecret}`).toString('base64');
    const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${basicHeader}`,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: customGeminiRedirect,
      }),
    });
    expect(tokenRes.status).toBe(200);
    const tokenJson = (await tokenRes.json()) as { access_token: string };
    expect(tokenJson.access_token).toMatch(/^mcp_at_/);

    // Use issued token on /mcp
    const client = new Client({ name: 'gemini-web-sim', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${tokenJson.access_token}` } },
    });
    await client.connect(transport);
    const statusRes = await client.callTool({ name: 'get_status', arguments: {} });
    const statusJson = parseToolJson(statusRes as never);
    expect(statusJson.effectiveMode).toBe('workspace');
    await transport.close();
    await client.close();
  });

  it('2. Personal Access Token maxMode cap holds even when server activeMode is elevated to full_access', async () => {
    const { rawToken: roPat } = server.authStore.createPat('readonly-bot', 'read_only');
    server.configManager.setMode('full_access');

    const client = new Client({ name: 'ro-client', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${roPat}` } },
    });
    await client.connect(transport);

    const status = parseToolJson((await client.callTool({ name: 'get_status', arguments: {} })) as never);
    expect(status.serverActiveMode).toBe('full_access');
    expect(status.tokenMaxMode).toBe('read_only');
    expect(status.effectiveMode).toBe('read_only');

    // Read succeeds
    const readRes = await client.callTool({ name: 'read_file', arguments: { path: 'hello.txt' } });
    expect((readRes as { isError?: boolean }).isError).not.toBe(true);

    // All mutations & command execution are denied
    const writeRes = await client.callTool({
      name: 'write_file',
      arguments: { path: 'blocked.txt', content: 'nope' },
    });
    expect((writeRes as { isError?: boolean }).isError).toBe(true);

    const editRes = await client.callTool({
      name: 'edit_file',
      arguments: { path: 'hello.txt', edits: [{ old_text: 'initial', new_text: 'mutated' }] },
    });
    expect((editRes as { isError?: boolean }).isError).toBe(true);

    const deleteRes = await client.callTool({
      name: 'delete_path',
      arguments: { path: 'hello.txt' },
    });
    expect((deleteRes as { isError?: boolean }).isError).toBe(true);

    const execRes = await client.callTool({
      name: 'run_command',
      arguments: { command: 'node -v' },
    });
    expect((execRes as { isError?: boolean }).isError).toBe(true);

    await transport.close();
    await client.close();
  });

  it('3. Legacy HTTP+SSE transport (/sse + /messages) works end-to-end with Bearer auth', async () => {
    const client = new Client({ name: 'legacy-sse-client', version: '1.0.0' });
    const transport = new SSEClientTransport(new URL(`${baseUrl}/sse`), {
      requestInit: {
        headers: { Authorization: `Bearer ${initialPat}` },
      },
    });
    await client.connect(transport);

    const tools = await client.listTools();
    expect(tools.tools.length).toBe(12);

    const writeRes = await client.callTool({
      name: 'write_file',
      arguments: { path: 'from-sse.txt', content: 'SSE transport works\n' },
    });
    expect((writeRes as { isError?: boolean }).isError).not.toBe(true);

    const readRes = parseToolJson(
      (await client.callTool({ name: 'read_file', arguments: { path: 'from-sse.txt' } })) as never,
    );
    expect(String(readRes.text)).toContain('SSE transport works');
    expect('content' in readRes).toBe(false);

    await transport.close();
    await client.close();
  });

  it('4. Stateless POST /mcp works, expired session returns 404, and cross-client session hijack returns 403', async () => {
    const { rawToken: patB } = server.authStore.createPat('client-b', 'follow_server');

    // Stateless POST without Mcp-Session-Id
    const statelessRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${initialPat}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(statelessRes.status).toBe(200);
    const statelessBody = await statelessRes.text();
    expect(statelessBody).toContain('run_command');

    // Expired/unknown Mcp-Session-Id returns 404
    const expiredRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${initialPat}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'Mcp-Session-Id': 'non-existent-session-id',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping', params: {} }),
    });
    expect(expiredRes.status).toBe(404);

    // Initialize stateful session owned by initialPat (Client A)
    const initRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${initialPat}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'client-a', version: '1.0.0' },
        },
      }),
    });
    expect(initRes.status).toBe(200);
    const sidA = initRes.headers.get('mcp-session-id')!;
    expect(sidA).toBeTruthy();

    // Client B attempting to hijack Client A's session MUST get 403 Forbidden
    const hijackPost = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${patB}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'Mcp-Session-Id': sidA,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/list', params: {} }),
    });
    expect(hijackPost.status).toBe(403);

    const hijackDelete = await fetch(`${baseUrl}/mcp`, {
      method: 'DELETE',
      headers: {
        Authorization: `Bearer ${patB}`,
        'Mcp-Session-Id': sidA,
      },
    });
    expect(hijackDelete.status).toBe(403);
  });

  it('5. --stdio transport works end-to-end and hot-reloads live CLI policy changes without restart', async () => {
    const stdioDataDir = path.join(tmpRoot, 'stdio-data');
    const stdioWs = path.join(tmpRoot, 'stdio-ws');
    fs.mkdirSync(stdioWs, { recursive: true });
    const cliEntry = path.resolve('dist/cli.js');

    const inheritedEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined) inheritedEnv[k] = v;
    }

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [cliEntry, 'serve', '--stdio', '--workspace', stdioWs, '--data-dir', stdioDataDir],
      env: inheritedEnv,
    });
    const client = new Client({ name: 'stdio-e2e-client', version: '1.0.0' });
    await client.connect(transport);

    try {
      const statusBefore = parseToolJson(
        (await client.callTool({ name: 'get_status', arguments: {} })) as never,
      );
      expect(statusBefore.effectiveMode).toBe('workspace');

      const writeRes = await client.callTool({
        name: 'write_file',
        arguments: { path: 'stdio.txt', content: 'written via stdio\n' },
      });
      expect((writeRes as { isError?: boolean }).isError).not.toBe(true);

      // Command exec initially denied
      const deniedExec = await client.callTool({
        name: 'run_command',
        arguments: { command: 'node -e "console.log(123)"' },
      });
      expect((deniedExec as { isError?: boolean }).isError).toBe(true);

      // Hot-reload policy from an external CLI process while stdio server stays connected!
      execFileSync(process.execPath, [
        cliEntry,
        'policy',
        'set',
        '--mode',
        'workspace_exec',
        '--data-dir',
        stdioDataDir,
      ]);

      const execAfter = parseToolJson(
        (await client.callTool({
          name: 'run_command',
          arguments: { command: 'node -e "console.log(\'STDIO_EXEC_OK\')"', wait_ms: 10000 },
        })) as never,
      );
      expect(execAfter.status).toBe('completed');
      expect(String(execAfter.output)).toContain('STDIO_EXEC_OK');
    } finally {
      await transport.close();
      await client.close();
    }
  });

  it('6. Multi-workspace, Unicode/Chinese paths, full_access OS user access, and unconditional dataDir self-protection', async () => {
    const extraDir = path.join(tmpRoot, 'extra_中文目录');
    fs.mkdirSync(extraDir, { recursive: true });
    const chineseFile = path.join(extraDir, '测试说明.md');
    fs.writeFileSync(chineseFile, '# 中文测试\n初始内容\n', 'utf8');

    const client = new Client({ name: 'unicode-client', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${initialPat}` } },
    });
    await client.connect(transport);

    // Initially outside workspace -> denied
    const deniedBefore = await client.callTool({
      name: 'read_file',
      arguments: { path: chineseFile },
    });
    expect((deniedBefore as { isError?: boolean }).isError).toBe(true);

    // Add extraDir to allowedWorkspaces -> read & edit succeed
    server.configManager.addAllowedWorkspace(extraDir);
    const editOk = await client.callTool({
      name: 'edit_file',
      arguments: {
        path: chineseFile,
        edits: [{ old_text: '初始内容', new_text: '更新后的中文内容' }],
      },
    });
    expect((editOk as { isError?: boolean }).isError).not.toBe(true);
    expect(fs.readFileSync(chineseFile, 'utf8')).toContain('更新后的中文内容');

    // Remove extraDir -> denied again
    server.configManager.removeAllowedWorkspace(extraDir);
    const deniedAfterRemove = await client.callTool({
      name: 'read_file',
      arguments: { path: chineseFile },
    });
    expect((deniedAfterRemove as { isError?: boolean }).isError).toBe(true);

    // Elevate to full_access -> outside file readable, but internal dataDir secrets STILL blocked!
    server.configManager.setMode('full_access');
    const fullReadOk = parseToolJson(
      (await client.callTool({ name: 'read_file', arguments: { path: chineseFile } })) as never,
    );
    expect(String(fullReadOk.text)).toContain('更新后的中文内容');
    expect('content' in fullReadOk).toBe(false);

    const authStoreBlocked = await client.callTool({
      name: 'read_file',
      arguments: { path: path.join(dataDir, 'auth-store.json') },
    });
    expect((authStoreBlocked as { isError?: boolean }).isError).toBe(true);

    const bootstrapBlocked = await client.callTool({
      name: 'read_file',
      arguments: { path: path.join(dataDir, 'bootstrap-credentials.txt') },
    });
    expect((bootstrapBlocked as { isError?: boolean }).isError).toBe(true);

    await transport.close();
    await client.close();
  });

  it('7. cancel_job terminates nested grandchild processes (full process-tree kill)', async () => {
    server.configManager.setMode('workspace_exec');

    const pidFile = path.join(workspaceDir, 'grandchild.pid');
    const parentScript = path.join(workspaceDir, 'spawn-tree.mjs');
    fs.writeFileSync(
      parentScript,
      [
        'import { spawn } from "node:child_process";',
        'import fs from "node:fs";',
        `const pidFile = ${JSON.stringify(pidFile)};`,
        'const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });',
        'fs.writeFileSync(pidFile, String(child.pid), "utf8");',
        'console.log("SPAWNED_GRANDCHILD=" + child.pid);',
        'setInterval(() => {}, 1000);',
      ].join('\n'),
      'utf8',
    );

    const client = new Client({ name: 'tree-kill-client', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${initialPat}` } },
    });
    await client.connect(transport);

    const runJson = parseToolJson(
      (await client.callTool({
        name: 'run_command',
        arguments: { command: `node "${parentScript}"`, wait_ms: 300 },
      })) as never,
    );
    expect(runJson.status).toBe('running');
    const jobId = String(runJson.jobId);

    const pidWritten = await waitUntil(() => fs.existsSync(pidFile) && fs.readFileSync(pidFile, 'utf8').trim().length > 0, 5000);
    expect(pidWritten).toBe(true);
    const grandchildPid = Number.parseInt(fs.readFileSync(pidFile, 'utf8').trim(), 10);
    expect(Number.isFinite(grandchildPid)).toBe(true);
    expect(isProcessAlive(grandchildPid)).toBe(true);

    const cancelled = parseToolJson(
      (await client.callTool({ name: 'cancel_job', arguments: { job_id: jobId } })) as never,
    );
    expect(cancelled.status).toBe('cancelled');

    const grandchildDead = await waitUntil(() => !isProcessAlive(grandchildPid), 4000);
    expect(grandchildDead).toBe(true);

    await transport.close();
    await client.close();
  });

  it('8. ConfigManager and AuthStore tolerate UTF-8 BOM on disk hot-reload', () => {
    const current = server.configManager.getConfig();
    const bomConfigJson = '\uFEFF' + JSON.stringify({ ...current, activeMode: 'read_only' }, null, 2) + '\n';
    fs.writeFileSync(server.configManager.configPath, bomConfigJson, 'utf8');
    const futureTime = new Date(Date.now() + 2000);
    fs.utimesSync(server.configManager.configPath, futureTime, futureTime);

    expect(server.configManager.getConfig().activeMode).toBe('read_only');

    const rawAuth = fs.readFileSync(server.authStore.storePath, 'utf8').replace(/^\uFEFF/, '');
    fs.writeFileSync(server.authStore.storePath, '\uFEFF' + rawAuth, 'utf8');
    fs.utimesSync(server.authStore.storePath, futureTime, futureTime);

    expect(server.authStore.listPats().length).toBeGreaterThanOrEqual(1);
  });
});
