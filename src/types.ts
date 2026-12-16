export type PermissionMode = 'read_only' | 'workspace' | 'workspace_exec' | 'full_access';

export type TokenModeGrant = 'follow_server' | PermissionMode;

export type CommandExecPolicy = 'unrestricted' | 'allowlist';

export interface ServerConfig {
  host: string;
  port: number;
  publicBaseUrl?: string;
  trustProxy: boolean;
  allowRemoteAdmin: boolean;
  workspaceRoot: string;
  allowedWorkspaces: string[];
  defaultMode: PermissionMode;
  activeMode: PermissionMode;
  modeExpiresAt?: string;
  commandPolicy: CommandExecPolicy;
  allowedCommandPatterns: string[];
  maxFileReadBytes: number;
  maxJobLogBytes: number;
  maxConcurrentJobs: number;
}

export interface AuthContext {
  subject: string;
  clientId: string;
  tokenId: string;
  authType: 'oauth' | 'pat' | 'stdio';
  maxMode: TokenModeGrant;
  scopes: string[];
}

export type JobStatus =
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'timed_out'
  | 'interrupted';

export interface JobRecord {
  jobId: string;
  label?: string;
  command: string;
  cwd: string;
  shell: string;
  status: JobStatus;
  pid?: number;
  startedAt: string;
  endedAt?: string;
  exitCode?: number | null;
  signal?: string | null;
  logBytes: number;
  truncated: boolean;
  createdBy: string;
  note?: string;
}

export interface AuditEntry {
  timestamp: string;
  actor: string;
  clientId: string;
  action: string;
  target?: string;
  allowed: boolean;
  effectiveMode: PermissionMode;
  detail?: string;
}

export class PermissionDeniedError extends Error {
  readonly code = 'PERMISSION_DENIED';
  constructor(message: string) {
    super(message);
    this.name = 'PermissionDeniedError';
  }
}

export const DEFAULT_ALLOWED_COMMAND_PATTERNS: string[] = [
  '^npm(\\s|$)',
  '^npx(\\s|$)',
  '^pnpm(\\s|$)',
  '^yarn(\\s|$)',
  '^node(\\s|$)',
  '^vitest(\\s|$)',
  '^jest(\\s|$)',
  '^tsc(\\s|$)',
  '^pytest(\\s|$)',
  '^python3?\\s+-m\\s+(pytest|unittest)(\\s|$)',
  '^cargo\\s+(test|build|check|clippy|fmt)(\\s|$)',
  '^go\\s+(test|build|vet)(\\s|$)',
  '^dotnet\\s+(test|build|restore)(\\s|$)',
  '^mvn\\s+(test|package|compile|verify)(\\s|$)',
  '^\\.?/?gradlew?\\s+(test|build|check)(\\s|$)',
  '^make\\s+(test|build|check|all)(\\s|$)',
  '^git\\s+(status|diff|log|branch)(\\s|$)',
];
