import {
  AuthContext,
  PermissionDeniedError,
  PermissionMode,
  ServerConfig,
  TokenModeGrant,
} from '../types.js';

const MODE_RANK: Record<PermissionMode, number> = {
  read_only: 1,
  workspace: 2,
  workspace_exec: 3,
  full_access: 4,
};

const RANK_TO_MODE: Record<number, PermissionMode> = {
  1: 'read_only',
  2: 'workspace',
  3: 'workspace_exec',
  4: 'full_access',
};

const VALID_TOKEN_GRANTS: ReadonlySet<string> = new Set([
  'follow_server',
  'read_only',
  'workspace',
  'workspace_exec',
  'full_access',
]);

export function isValidTokenModeGrant(value: string): value is TokenModeGrant {
  return VALID_TOKEN_GRANTS.has(value);
}

export function getModeRank(mode: PermissionMode): number {
  return MODE_RANK[mode];
}

export function computeEffectiveMode(
  serverConfig: ServerConfig,
  auth: AuthContext,
): PermissionMode {
  if (auth.maxMode === 'follow_server') {
    return serverConfig.activeMode;
  }
  const effectiveRank = Math.min(MODE_RANK[serverConfig.activeMode], MODE_RANK[auth.maxMode]);
  return RANK_TO_MODE[effectiveRank];
}

export function canReadFiles(mode: PermissionMode): boolean {
  return MODE_RANK[mode] >= MODE_RANK.read_only;
}

export function canWriteFiles(mode: PermissionMode): boolean {
  return MODE_RANK[mode] >= MODE_RANK.workspace;
}

export function canExecuteCommands(mode: PermissionMode): boolean {
  return MODE_RANK[mode] >= MODE_RANK.workspace_exec;
}

export function isFullAccess(mode: PermissionMode): boolean {
  return mode === 'full_access';
}

const SHELL_CHAIN_METACHARS = /[;|&`><\r\n]|\$\(/;

export function validateCommandAllowed(
  command: string,
  config: ServerConfig,
  effectiveMode: PermissionMode,
): void {
  if (!canExecuteCommands(effectiveMode)) {
    throw new PermissionDeniedError(
      `Command execution is disabled under current effective permission mode "${effectiveMode}" ` +
        `(server activeMode="${config.activeMode}"). ` +
        `To run tests or builds, enable "workspace_exec" or "full_access" via the local admin console ` +
        `(http://127.0.0.1:${config.port}/admin) or CLI ("node dist/cli.js policy set --mode workspace_exec --ttl 30").`,
    );
  }

  const trimmed = command.trim();
  if (!trimmed) {
    throw new Error('Command must not be empty.');
  }

  if (effectiveMode !== 'full_access' && config.commandPolicy === 'allowlist') {
    if (SHELL_CHAIN_METACHARS.test(trimmed)) {
      throw new PermissionDeniedError(
        `Command rejected by allowlist policy because it contains shell chaining or redirection operators (;, |, &, \`, $(, >, <). ` +
          `Switch commandPolicy to "unrestricted" in the local admin console if you need complex shell pipelines.`,
      );
    }

    const matched = config.allowedCommandPatterns.some((pattern) => {
      try {
        return new RegExp(pattern, 'i').test(trimmed);
      } catch {
        return trimmed.toLowerCase().startsWith(pattern.toLowerCase());
      }
    });

    if (!matched) {
      throw new PermissionDeniedError(
        `Command "${trimmed}" is not permitted by the current allowlist policy. ` +
          `Add a matching pattern or switch commandPolicy to "unrestricted" in the local admin console.`,
      );
    }
  }
}

export function describeModeCapabilities(mode: PermissionMode): {
  read: boolean;
  write: boolean;
  exec: boolean;
  fullAccess: boolean;
} {
  return {
    read: canReadFiles(mode),
    write: canWriteFiles(mode),
    exec: canExecuteCommands(mode),
    fullAccess: isFullAccess(mode),
  };
}
