#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { AuthStore, DEFAULT_STATIC_CLIENT_ID } from './auth/auth-store.js';
import { ConfigManager, isValidPermissionMode, normalizeBaseUrl } from './config/config-manager.js';
import { expandHomePath, resolveDataDir } from './config/paths.js';
import { AuditLogger } from './security/audit-logger.js';
import { PathGuard } from './security/path-guard.js';
import { isValidTokenModeGrant } from './security/permission-engine.js';
import { HttpMcpServer } from './server/http-server.js';
import { startStdioMcpServer } from './server/stdio-server.js';
import { JobManager } from './tools/job-manager.js';
import { AuthContext, JobStatus } from './types.js';

interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseArgv(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx > 2) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        flags[key] = val;
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === '-h') {
      flags.help = true;
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags };
}

function strFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const val = flags[key];
  return typeof val === 'string' ? val : undefined;
}

function numFlag(flags: Record<string, string | boolean>, key: string): number | undefined {
  const val = strFlag(flags, key);
  if (val === undefined) return undefined;
  const parsed = Number(val);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Flag --${key} must be a valid number (got "${val}").`);
  }
  return parsed;
}

function printHelp(): void {
  console.log(`MCP Workspace Bridge - Cross-Platform Local MCP Service (macOS & Windows)

Usage:
  mcp-workspace-bridge <command> [options]

Commands:
  doctor      Run non-destructive environment & configuration health check (outputs JSON)
              Options: --data-dir <dir>

  init        Initialize config, workspace root, Admin Passcode, OAuth client & initial token
              Options: --workspace <dir> --port <8787> --host <127.0.0.1> --public-url <https://...> --data-dir <dir>

  serve       Start the MCP HTTP server (default command) or local stdio transport
              Options: --workspace <dir> --host <127.0.0.1> --port <8787> --public-url <https://...> --stdio --data-dir <dir>

  policy      Inspect or update active permission mode & workspace settings (live hot-reload!)
              policy show
              policy set --mode <read_only|workspace|workspace_exec|full_access> [--ttl <minutes>]
                         [--exec-policy <unrestricted|allowlist>] [--workspace <dir>]
                         [--add-workspace <dir>] [--remove-workspace <dir>] [--public-url <https://...>]

  oauth-client Manage static OAuth client credentials & redirect URIs (for Gemini Web / ChatGPT)
              oauth-client show
              oauth-client add-redirect <https://...> [--client-id <mcp-local-client>]
              oauth-client rotate-secret [--client-id <mcp-local-client>]

  passcode    Reset Admin Passcode
              passcode reset [--value <passcode>]

  token       Manage Personal Access Tokens (static Bearer auth)
              token create --name <label> [--max-mode <follow_server|read_only|workspace|workspace_exec|full_access>]
              token list
              token revoke <id>

  jobs        Inspect or cancel background command jobs locally
              jobs list [--status <running|completed|failed|cancelled|timed_out|interrupted>]
              jobs show <jobId> [--tail <lines>]
              jobs cancel <jobId>

  audit       Show recent security audit log entries
              audit [--limit <50>]
`);
}

function printBootstrapBanner(
  configManager: ConfigManager,
  authStore: AuthStore,
): void {
  const cfg = configManager.getConfig();
  const baseUrl = cfg.publicBaseUrl || `http://${cfg.host}:${cfg.port}`;
  console.log('');
  console.log('======================================================================');
  console.log(' MCP Workspace Bridge 已初始化 / Initialized');
  console.log('======================================================================');
  console.log(`Data Directory    : ${configManager.dataDir}`);
  console.log(`Workspace Root    : ${cfg.workspaceRoot}`);
  console.log(`Active Mode       : ${cfg.activeMode} (日常默认：工作目录读写，命令执行关闭)`);
  console.log(`Local Admin UI    : http://127.0.0.1:${cfg.port}/admin`);
  console.log(`MCP Endpoint      : ${baseUrl}/mcp`);
  console.log(`Legacy SSE        : ${baseUrl}/sse`);
  if (authStore.bootstrapCredentials) {
    const b = authStore.bootstrapCredentials;
    console.log('');
    console.log('--- 首次生成的安全凭据 (Initial Credentials, 请妥善保存) ---');
    console.log(`Admin Passcode             : ${b.adminPasscode}`);
    console.log(`OAuth Static Client ID     : ${b.staticClientId}`);
    console.log(`OAuth Static Client Secret : ${b.staticClientSecret}`);
    console.log(`Initial Bearer Token (PAT) : ${b.initialPat}`);
    console.log(`Credentials Backup File    : ${b.credentialsFilePath}`);
  } else {
    console.log('');
    console.log('提示：安全凭据已存在于 auth-store.json。如需重置请使用 passcode reset 或 oauth-client rotate-secret。');
  }
  console.log('======================================================================');
  console.log('');
}

function findExecutableOnPath(name: string): string | null {
  const pathEnv = process.env.PATH || process.env.Path || '';
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts =
    process.platform === 'win32'
      ? (process.env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean)
      : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, `${name}${ext}`);
      try {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return candidate;
        }
      } catch {
        // Ignore unreadable PATH entries
      }
    }
  }
  return null;
}

function runDoctor(dataDir: string): void {
  const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] || '0', 10);
  const nodeMajorSupported = Number.isFinite(nodeMajor) && nodeMajor >= 20;
  const configPath = path.join(dataDir, 'config.json');
  const authPath = path.join(dataDir, 'auth-store.json');
  const initialized = fs.existsSync(configPath) && fs.existsSync(authPath);

  let workspaceRoot: string | null = null;
  let activeMode: string | null = null;
  let localAdminUrl: string | null = null;
  let mcpEndpoint: string | null = null;

  if (initialized) {
    const cfg = new ConfigManager(dataDir).getConfig();
    workspaceRoot = cfg.workspaceRoot;
    activeMode = cfg.activeMode;
    localAdminUrl = `http://127.0.0.1:${cfg.port}/admin`;
    mcpEndpoint = `${cfg.publicBaseUrl || `http://${cfg.host}:${cfg.port}`}/mcp`;
  }

  const defaultShell =
    process.platform === 'win32'
      ? 'powershell.exe'
      : process.env.SHELL || (process.platform === 'darwin' ? '/bin/zsh' : '/bin/bash');

  const detectedTunnels = {
    cloudflared: findExecutableOnPath('cloudflared'),
    tailscale: findExecutableOnPath('tailscale'),
    ngrok: findExecutableOnPath('ngrok'),
  };

  const report = {
    ok: nodeMajorSupported,
    name: 'mcp-workspace-bridge',
    version: '1.0.0',
    nodeVersion: process.version,
    nodeMajorSupported,
    platform: process.platform,
    arch: process.arch,
    defaultShell,
    dataDir,
    initialized,
    workspaceRoot,
    activeMode,
    localAdminUrl,
    mcpEndpoint,
    detectedTunnels,
    toolCount: 12,
  };

  console.log(JSON.stringify(report, null, 2));
  if (!report.ok) {
    process.exitCode = 1;
  }
}

async function main(): Promise<void> {
  const parsed = parseArgv(process.argv.slice(2));
  if (parsed.flags.help) {
    printHelp();
    return;
  }

  const command = parsed.positionals[0] || 'serve';
  const sub = parsed.positionals[1];
  const dataDir = resolveDataDir(strFlag(parsed.flags, 'data-dir'));

  if (command === 'doctor') {
    runDoctor(dataDir);
    return;
  }

  if (command === 'init') {
    const workspace = strFlag(parsed.flags, 'workspace');
    const host = strFlag(parsed.flags, 'host');
    const port = numFlag(parsed.flags, 'port');
    const publicUrl = strFlag(parsed.flags, 'public-url');

    const configManager = new ConfigManager(dataDir, {
      workspaceRoot: workspace,
      host,
      port,
      publicBaseUrl: publicUrl,
    });
    const authStore = new AuthStore(dataDir);
    printBootstrapBanner(configManager, authStore);
    return;
  }

  if (command === 'serve') {
    const workspace = strFlag(parsed.flags, 'workspace');
    const host = strFlag(parsed.flags, 'host');
    const port = numFlag(parsed.flags, 'port');
    const publicUrl = strFlag(parsed.flags, 'public-url');
    const isStdio = Boolean(parsed.flags.stdio);

    const configManager = new ConfigManager(dataDir, {
      workspaceRoot: workspace,
      host,
      port,
      publicBaseUrl: publicUrl,
    });

    if (isStdio) {
      await startStdioMcpServer(dataDir);
      return;
    }

    const authStore = new AuthStore(dataDir);
    if (authStore.bootstrapCredentials) {
      printBootstrapBanner(configManager, authStore);
    }

    const server = new HttpMcpServer({ dataDir, configManager, authStore });
    const started = await server.start();
    const cfg = configManager.getConfig();
    const publicDisplay = cfg.publicBaseUrl || started.baseUrl;

    console.log(`MCP Workspace Bridge listening on ${started.baseUrl}`);
    console.log(`  Workspace Root : ${cfg.workspaceRoot}`);
    console.log(`  Active Mode    : ${cfg.activeMode}${cfg.modeExpiresAt ? ` (expires ${cfg.modeExpiresAt})` : ''}`);
    console.log(`  MCP Endpoint   : ${publicDisplay}/mcp  (Streamable HTTP)`);
    console.log(`  Legacy SSE     : ${publicDisplay}/sse`);
    console.log(`  OAuth Discovery: ${publicDisplay}/.well-known/oauth-protected-resource`);
    console.log(`  Local Admin UI : http://127.0.0.1:${started.port}/admin (loopback only)`);
    console.log('');
    console.log('提示：要让 ChatGPT 或 Gemini 网页连接本机，请用 Cloudflare Tunnel / Tailscale Funnel / ngrok 提供公网 HTTPS 转发。');

    const shutdown = async () => {
      console.log('\nShutting down MCP Workspace Bridge...');
      await server.close();
      process.exit(0);
    };
    process.once('SIGINT', () => void shutdown());
    process.once('SIGTERM', () => void shutdown());
    return;
  }

  if (command === 'policy') {
    const configManager = new ConfigManager(dataDir);
    if (!sub || sub === 'show') {
      const cfg = configManager.getConfig();
      console.log(JSON.stringify(cfg, null, 2));
      return;
    }
    if (sub === 'set') {
      const mode = strFlag(parsed.flags, 'mode');
      const ttl = numFlag(parsed.flags, 'ttl');
      const execPolicy = strFlag(parsed.flags, 'exec-policy');
      const workspace = strFlag(parsed.flags, 'workspace');
      const addWs = strFlag(parsed.flags, 'add-workspace');
      const removeWs = strFlag(parsed.flags, 'remove-workspace');
      const publicUrl = strFlag(parsed.flags, 'public-url');

      if (mode) {
        if (!isValidPermissionMode(mode)) {
          throw new Error(`Invalid --mode "${mode}". Expected: read_only | workspace | workspace_exec | full_access.`);
        }
        configManager.setMode(mode, ttl);
      }
      if (execPolicy) {
        if (execPolicy !== 'unrestricted' && execPolicy !== 'allowlist') {
          throw new Error(`Invalid --exec-policy "${execPolicy}". Expected: unrestricted | allowlist.`);
        }
        configManager.updateConfig({ commandPolicy: execPolicy });
      }
      if (workspace) {
        configManager.updateConfig({ workspaceRoot: path.resolve(expandHomePath(workspace)) });
      }
      if (publicUrl !== undefined) {
        configManager.updateConfig({ publicBaseUrl: normalizeBaseUrl(publicUrl) });
      }
      if (addWs) {
        configManager.addAllowedWorkspace(addWs);
      }
      if (removeWs) {
        configManager.removeAllowedWorkspace(removeWs);
      }

      console.log(JSON.stringify(configManager.getConfig(), null, 2));
      return;
    }
    throw new Error(`Unknown policy subcommand: "${sub}". Use "policy show" or "policy set".`);
  }

  if (command === 'oauth-client') {
    const authStore = new AuthStore(dataDir);
    const clientId = strFlag(parsed.flags, 'client-id') || DEFAULT_STATIC_CLIENT_ID;
    if (!sub || sub === 'show') {
      console.log(JSON.stringify(authStore.listClients(), null, 2));
      return;
    }
    if (sub === 'add-redirect') {
      const uri = parsed.positionals[2];
      if (!uri) throw new Error('Usage: oauth-client add-redirect <https://...>');
      const updated = authStore.addRedirectUri(clientId, uri);
      console.log(`Added redirect URI to ${updated.clientId}:`);
      console.log(JSON.stringify(updated.redirectUris, null, 2));
      return;
    }
    if (sub === 'rotate-secret') {
      const newSecret = authStore.rotateClientSecret(clientId);
      console.log(`Rotated client_secret for "${clientId}":`);
      console.log(newSecret);
      return;
    }
    throw new Error(`Unknown oauth-client subcommand: "${sub}".`);
  }

  if (command === 'passcode') {
    const authStore = new AuthStore(dataDir);
    if (sub === 'reset') {
      const custom = strFlag(parsed.flags, 'value');
      const next = authStore.resetAdminPasscode(custom);
      console.log(`New Admin Passcode: ${next}`);
      return;
    }
    throw new Error(`Unknown passcode subcommand: "${sub}". Use "passcode reset".`);
  }

  if (command === 'token') {
    const authStore = new AuthStore(dataDir);
    if (sub === 'list') {
      console.log(JSON.stringify({ pats: authStore.listPats(), oauthSessions: authStore.listOAuthSessions() }, null, 2));
      return;
    }
    if (sub === 'create') {
      const name = strFlag(parsed.flags, 'name') || 'cli-token';
      const maxModeRaw = strFlag(parsed.flags, 'max-mode') || 'follow_server';
      if (!isValidTokenModeGrant(maxModeRaw)) {
        throw new Error(`Invalid --max-mode "${maxModeRaw}".`);
      }
      const { pat, rawToken } = authStore.createPat(name, maxModeRaw);
      console.log(`Created PAT "${pat.name}" (id=${pat.id}, maxMode=${pat.maxMode}):`);
      console.log(rawToken);
      return;
    }
    if (sub === 'revoke') {
      const id = parsed.positionals[2];
      if (!id) throw new Error('Usage: token revoke <token-id>');
      const ok = authStore.revokePat(id) || authStore.revokeOAuthSessionById(id);
      console.log(ok ? `Revoked token/session "${id}".` : `Token/session "${id}" not found.`);
      return;
    }
    throw new Error(`Unknown token subcommand: "${sub}".`);
  }

  if (command === 'jobs') {
    const configManager = new ConfigManager(dataDir);
    const auditLogger = new AuditLogger(dataDir);
    const pathGuard = new PathGuard({ getConfig: () => configManager.getConfig(), dataDir });
    const jobManager = new JobManager({ dataDir, configManager, pathGuard, auditLogger });

    if (!sub || sub === 'list') {
      const status = strFlag(parsed.flags, 'status') as JobStatus | undefined;
      console.log(JSON.stringify(jobManager.listJobs({ status }), null, 2));
      return;
    }
    if (sub === 'show') {
      const jobId = parsed.positionals[2];
      if (!jobId) throw new Error('Usage: jobs show <jobId> [--tail <lines>]');
      const tail = numFlag(parsed.flags, 'tail') ?? 120;
      const detail = await jobManager.getJob({ job_id: jobId, tail_lines: tail });
      console.log(JSON.stringify(detail, null, 2));
      return;
    }
    if (sub === 'cancel') {
      const jobId = parsed.positionals[2];
      if (!jobId) throw new Error('Usage: jobs cancel <jobId>');
      const cliAuth: AuthContext = {
        subject: 'cli:owner',
        clientId: 'cli',
        tokenId: 'cli',
        authType: 'pat',
        maxMode: 'full_access',
        scopes: ['mcp:full'],
      };
      const res = await jobManager.cancelJob(jobId, 'full_access', cliAuth);
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    throw new Error(`Unknown jobs subcommand: "${sub}".`);
  }

  if (command === 'audit') {
    const auditLogger = new AuditLogger(dataDir);
    const limit = numFlag(parsed.flags, 'limit') ?? 50;
    console.log(JSON.stringify(auditLogger.readRecent(limit), null, 2));
    return;
  }

  throw new Error(`Unknown command: "${command}". Run with --help for usage.`);
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
