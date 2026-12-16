import { randomUUID } from 'node:crypto';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import cors from 'cors';
import express, { Express, Response } from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import { createAdminRouter } from '../admin/admin-router.js';
import { AuthStore } from '../auth/auth-store.js';
import {
  AuthenticatedRequest,
  createBearerAuthMiddleware,
} from '../auth/bearer-middleware.js';
import { createOAuthRouter } from '../auth/oauth-router.js';
import { ConfigManager } from '../config/config-manager.js';
import { AuditLogger } from '../security/audit-logger.js';
import { PathGuard } from '../security/path-guard.js';
import { FileToolsService } from '../tools/file-tools.js';
import { JobManager } from '../tools/job-manager.js';
import { registerWorkspaceTools } from '../tools/register-tools.js';

interface ActiveStreamableSession {
  transport: StreamableHTTPServerTransport;
  server: McpServer;
  ownerClientId: string;
  lastSeenAt: number;
}

interface ActiveSseSession {
  transport: SSEServerTransport;
  server: McpServer;
  ownerClientId: string;
}

export interface HttpMcpServerOptions {
  dataDir: string;
  configManager?: ConfigManager;
  authStore?: AuthStore;
  auditLogger?: AuditLogger;
  pathGuard?: PathGuard;
  fileTools?: FileToolsService;
  jobManager?: JobManager;
}

export class HttpMcpServer {
  readonly dataDir: string;
  readonly configManager: ConfigManager;
  readonly authStore: AuthStore;
  readonly auditLogger: AuditLogger;
  readonly pathGuard: PathGuard;
  readonly fileTools: FileToolsService;
  readonly jobManager: JobManager;
  readonly app: Express;

  private httpServer?: http.Server;
  private readonly streamableSessions = new Map<string, ActiveStreamableSession>();
  private readonly sseSessions = new Map<string, ActiveSseSession>();
  private cleanupInterval?: NodeJS.Timeout;

  constructor(options: HttpMcpServerOptions) {
    this.dataDir = options.dataDir;
    this.configManager = options.configManager ?? new ConfigManager(options.dataDir);
    this.authStore = options.authStore ?? new AuthStore(options.dataDir);
    this.auditLogger = options.auditLogger ?? new AuditLogger(options.dataDir);
    this.pathGuard =
      options.pathGuard ??
      new PathGuard({
        getConfig: () => this.configManager.getConfig(),
        dataDir: options.dataDir,
      });
    this.fileTools =
      options.fileTools ??
      new FileToolsService({
        configManager: this.configManager,
        pathGuard: this.pathGuard,
        auditLogger: this.auditLogger,
      });
    this.jobManager =
      options.jobManager ??
      new JobManager({
        dataDir: options.dataDir,
        configManager: this.configManager,
        pathGuard: this.pathGuard,
        auditLogger: this.auditLogger,
      });

    this.app = this.buildExpressApp();

    // Evict idle Streamable HTTP sessions after 2 hours
    this.cleanupInterval = setInterval(() => {
      const cutoff = Date.now() - 2 * 3600_000;
      for (const [sid, session] of this.streamableSessions.entries()) {
        if (session.lastSeenAt < cutoff) {
          this.streamableSessions.delete(sid);
          void session.transport.close().catch(() => {});
          void session.server.close().catch(() => {});
        }
      }
    }, 5 * 60_000);
    this.cleanupInterval.unref();
  }

  createMcpServerInstance(): McpServer {
    const server = new McpServer({
      name: 'mcp-workspace-bridge',
      version: '1.0.0',
    });
    registerWorkspaceTools(server, {
      configManager: this.configManager,
      fileTools: this.fileTools,
      jobManager: this.jobManager,
      auditLogger: this.auditLogger,
    });
    return server;
  }

  private buildExpressApp(): Express {
    const app = express();
    app.disable('x-powered-by');

    app.use(
      cors({
        origin: true,
        methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
        allowedHeaders: [
          'Authorization',
          'Content-Type',
          'Accept',
          'Mcp-Session-Id',
          'Last-Event-Id',
          'Mcp-Protocol-Version',
        ],
        exposedHeaders: ['Mcp-Session-Id', 'WWW-Authenticate'],
      }),
    );

    app.get('/healthz', (_req, res) => {
      const config = this.configManager.getConfig();
      res.json({
        ok: true,
        name: 'mcp-workspace-bridge',
        version: '1.0.0',
        activeMode: config.activeMode,
        runningJobs: this.jobManager.getRunningCount(),
      });
    });

    // OAuth 2.1 Discovery & Authorization/Token/DCR endpoints
    app.use(
      createOAuthRouter({
        configManager: this.configManager,
        authStore: this.authStore,
        auditLogger: this.auditLogger,
      }),
    );

    // Loopback-only Local Admin Console
    app.use(
      '/admin',
      createAdminRouter({
        configManager: this.configManager,
        authStore: this.authStore,
        jobManager: this.jobManager,
        auditLogger: this.auditLogger,
      }),
    );

    const requireMcpAuth = createBearerAuthMiddleware({
      configManager: this.configManager,
      authStore: this.authStore,
    });

    // Streamable HTTP MCP Endpoint (/mcp)
    app.post('/mcp', requireMcpAuth, express.json({ limit: '10mb' }), async (req: AuthenticatedRequest, res: Response) => {
      const auth = req.authContext!;
      const sessionIdHeader = req.headers['mcp-session-id'];
      const sessionId = Array.isArray(sessionIdHeader) ? sessionIdHeader[0] : sessionIdHeader;

      try {
        if (sessionId) {
          const existing = this.streamableSessions.get(sessionId);
          if (!existing) {
            res.status(404).json({
              jsonrpc: '2.0',
              error: { code: -32001, message: 'Session not found or expired. Please re-initialize.' },
              id: null,
            });
            return;
          }
          if (existing.ownerClientId !== auth.clientId) {
            res.status(403).json({
              jsonrpc: '2.0',
              error: { code: -32003, message: 'Session belongs to a different authenticated client.' },
              id: null,
            });
            return;
          }
          existing.lastSeenAt = Date.now();
          await existing.transport.handleRequest(req, res, req.body);
          return;
        }

        // New stateful session on initialize
        if (isInitializeRequest(req.body)) {
          const mcpServer = this.createMcpServerInstance();
          let registeredSessionId: string | undefined;

          const transport = new StreamableHTTPServerTransport({
            sessionIdGenerator: () => randomUUID(),
            onsessioninitialized: (newSid) => {
              registeredSessionId = newSid;
              this.streamableSessions.set(newSid, {
                transport,
                server: mcpServer,
                ownerClientId: auth.clientId,
                lastSeenAt: Date.now(),
              });
            },
            onsessionclosed: (closedSid) => {
              this.streamableSessions.delete(closedSid);
            },
          });

          transport.onclose = () => {
            if (registeredSessionId) {
              this.streamableSessions.delete(registeredSessionId);
            }
          };

          await mcpServer.connect(transport);
          await transport.handleRequest(req, res, req.body);
          return;
        }

        // Stateless fallback for clients sending non-initialize POST without Mcp-Session-Id
        const statelessServer = this.createMcpServerInstance();
        const statelessTransport = new StreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
        });
        res.on('close', () => {
          void statelessTransport.close().catch(() => {});
          void statelessServer.close().catch(() => {});
        });
        await statelessServer.connect(statelessTransport);
        await statelessTransport.handleRequest(req, res, req.body);
      } catch (err: unknown) {
        if (!res.headersSent) {
          res.status(500).json({
            jsonrpc: '2.0',
            error: {
              code: -32603,
              message: err instanceof Error ? err.message : 'Internal server error',
            },
            id: null,
          });
        }
      }
    });

    const handleSessionGetOrDelete = async (req: AuthenticatedRequest, res: Response) => {
      const auth = req.authContext!;
      const sessionIdHeader = req.headers['mcp-session-id'];
      const sessionId = Array.isArray(sessionIdHeader) ? sessionIdHeader[0] : sessionIdHeader;

      if (!sessionId) {
        res.status(400).json({ error: 'Missing Mcp-Session-Id header.' });
        return;
      }

      const existing = this.streamableSessions.get(sessionId);
      if (!existing) {
        res.status(404).json({ error: 'Session not found or expired.' });
        return;
      }

      if (existing.ownerClientId !== auth.clientId) {
        res.status(403).json({ error: 'Session belongs to a different authenticated client.' });
        return;
      }

      existing.lastSeenAt = Date.now();
      await existing.transport.handleRequest(req, res);

      if (req.method === 'DELETE') {
        this.streamableSessions.delete(sessionId);
        await existing.server.close().catch(() => {});
      }
    };

    app.get('/mcp', requireMcpAuth, handleSessionGetOrDelete);
    app.delete('/mcp', requireMcpAuth, handleSessionGetOrDelete);

    // Legacy HTTP+SSE MCP Endpoints (/sse & /messages)
    app.get('/sse', requireMcpAuth, async (req: AuthenticatedRequest, res: Response) => {
      const auth = req.authContext!;
      const transport = new SSEServerTransport('/messages', res);
      const mcpServer = this.createMcpServerInstance();
      const sid = transport.sessionId;

      this.sseSessions.set(sid, {
        transport,
        server: mcpServer,
        ownerClientId: auth.clientId,
      });

      res.on('close', () => {
        this.sseSessions.delete(sid);
        void mcpServer.close().catch(() => {});
      });

      await mcpServer.connect(transport);
    });

    app.post('/messages', requireMcpAuth, express.json({ limit: '10mb' }), async (req: AuthenticatedRequest, res: Response) => {
      const auth = req.authContext!;
      const sessionId = typeof req.query.sessionId === 'string' ? req.query.sessionId : '';
      const session = this.sseSessions.get(sessionId);

      if (!session) {
        res.status(404).json({ error: 'SSE session not found.' });
        return;
      }
      if (session.ownerClientId !== auth.clientId) {
        res.status(403).json({ error: 'SSE session belongs to a different authenticated client.' });
        return;
      }

      await session.transport.handlePostMessage(req, res, req.body);
    });

    return app;
  }

  async start(override?: { host?: string; port?: number }): Promise<{ host: string; port: number; baseUrl: string }> {
    const config = this.configManager.getConfig();
    const host = override?.host ?? config.host;
    const port = override?.port ?? config.port;

    await new Promise<void>((resolve, reject) => {
      const srv = http.createServer(this.app);
      srv.once('error', reject);
      srv.listen(port, host, () => {
        this.httpServer = srv;
        resolve();
      });
    });

    const address = this.httpServer!.address() as AddressInfo;
    const actualPort = address.port;
    const baseUrl = `http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${actualPort}`;
    return { host, port: actualPort, baseUrl };
  }

  async close(): Promise<void> {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = undefined;
    }

    for (const [, session] of this.streamableSessions) {
      await session.transport.close().catch(() => {});
      await session.server.close().catch(() => {});
    }
    this.streamableSessions.clear();

    for (const [, session] of this.sseSessions) {
      await session.transport.close().catch(() => {});
      await session.server.close().catch(() => {});
    }
    this.sseSessions.clear();

    if (this.httpServer) {
      await new Promise<void>((resolve) => {
        this.httpServer!.close(() => resolve());
      });
      this.httpServer = undefined;
    }
  }
}
