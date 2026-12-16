import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { authContextStorage } from '../auth/request-context.js';
import { ConfigManager } from '../config/config-manager.js';
import { AuditLogger } from '../security/audit-logger.js';
import { PathGuard } from '../security/path-guard.js';
import { FileToolsService } from '../tools/file-tools.js';
import { JobManager } from '../tools/job-manager.js';
import { registerWorkspaceTools } from '../tools/register-tools.js';
import { AuthContext } from '../types.js';

export async function startStdioMcpServer(dataDir: string): Promise<void> {
  const configManager = new ConfigManager(dataDir);
  const auditLogger = new AuditLogger(dataDir);
  const pathGuard = new PathGuard({
    getConfig: () => configManager.getConfig(),
    dataDir,
  });
  const fileTools = new FileToolsService({ configManager, pathGuard, auditLogger });
  const jobManager = new JobManager({ dataDir, configManager, pathGuard, auditLogger });

  const localOwnerAuth: AuthContext = {
    subject: 'stdio:local-owner',
    clientId: 'stdio',
    tokenId: 'stdio',
    authType: 'stdio',
    maxMode: 'follow_server',
    scopes: ['mcp:read', 'mcp:write', 'mcp:exec', 'mcp:full'],
  };

  // Bind localOwnerAuth to this dedicated stdio process via both enterWith and fallbackAuthContext
  // so stdin 'data' callbacks always inherit localOwnerAuth while honoring server.activeMode.
  authContextStorage.enterWith(localOwnerAuth);
  const server = new McpServer({
    name: 'mcp-workspace-bridge',
    version: '1.0.0',
  });
  registerWorkspaceTools(server, {
    configManager,
    fileTools,
    jobManager,
    auditLogger,
    fallbackAuthContext: localOwnerAuth,
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);
}
