import fs from 'node:fs';
import path from 'node:path';
import {
  CommandExecPolicy,
  DEFAULT_ALLOWED_COMMAND_PATTERNS,
  PermissionMode,
  ServerConfig,
} from '../types.js';
import { ensureSecureDir, expandHomePath, writeFileAtomicSecure } from './paths.js';

const VALID_MODES: ReadonlySet<string> = new Set([
  'read_only',
  'workspace',
  'workspace_exec',
  'full_access',
]);

export function isValidPermissionMode(value: string): value is PermissionMode {
  return VALID_MODES.has(value);
}

export function normalizeBaseUrl(url?: string): string | undefined {
  if (!url) return undefined;
  const trimmed = url.trim().replace(/\/+$/, '');
  if (!trimmed) return undefined;
  const parsed = new URL(trimmed);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid publicBaseUrl protocol: ${parsed.protocol}`);
  }
  return trimmed;
}

export interface ConfigInitOptions {
  workspaceRoot?: string;
  host?: string;
  port?: number;
  publicBaseUrl?: string;
}

export class ConfigManager {
  readonly dataDir: string;
  readonly configPath: string;
  private config: ServerConfig;
  private lastMtimeMs = 0;
  private listeners = new Set<(cfg: ServerConfig) => void>();

  constructor(dataDir: string, initOptions?: ConfigInitOptions) {
    this.dataDir = path.resolve(dataDir);
    this.configPath = path.join(this.dataDir, 'config.json');
    ensureSecureDir(this.dataDir);

    if (fs.existsSync(this.configPath)) {
      this.config = this.loadFromDisk();
      if (initOptions) {
        const patch: Partial<ServerConfig> = {};
        if (initOptions.workspaceRoot) {
          patch.workspaceRoot = path.resolve(expandHomePath(initOptions.workspaceRoot));
        }
        if (initOptions.host) patch.host = initOptions.host;
        if (initOptions.port !== undefined) patch.port = initOptions.port;
        if (initOptions.publicBaseUrl !== undefined) {
          patch.publicBaseUrl = normalizeBaseUrl(initOptions.publicBaseUrl);
        }
        if (Object.keys(patch).length > 0) {
          this.updateConfig(patch);
        }
      }
    } else {
      const workspaceRoot = path.resolve(
        expandHomePath(initOptions?.workspaceRoot || process.cwd()),
      );
      this.config = this.normalizeConfig({
        host: initOptions?.host || '127.0.0.1',
        port: initOptions?.port ?? 8787,
        publicBaseUrl: normalizeBaseUrl(initOptions?.publicBaseUrl),
        trustProxy: true,
        allowRemoteAdmin: false,
        workspaceRoot,
        allowedWorkspaces: [workspaceRoot],
        defaultMode: 'workspace',
        activeMode: 'workspace',
        commandPolicy: 'unrestricted',
        allowedCommandPatterns: [...DEFAULT_ALLOWED_COMMAND_PATTERNS],
        maxFileReadBytes: 2 * 1024 * 1024,
        maxJobLogBytes: 20 * 1024 * 1024,
        maxConcurrentJobs: 10,
      });
      this.saveToDisk();
    }
  }

  onChange(listener: (cfg: ServerConfig) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private normalizeConfig(raw: Partial<ServerConfig>): ServerConfig {
    const workspaceRoot = path.resolve(expandHomePath(raw.workspaceRoot || process.cwd()));
    const rawAllowed = Array.isArray(raw.allowedWorkspaces) ? raw.allowedWorkspaces : [];
    const normalizedSet = new Set<string>([workspaceRoot]);
    for (const item of rawAllowed) {
      if (typeof item === 'string' && item.trim()) {
        normalizedSet.add(path.resolve(expandHomePath(item.trim())));
      }
    }

    const defaultMode: PermissionMode =
      raw.defaultMode && isValidPermissionMode(raw.defaultMode) ? raw.defaultMode : 'workspace';
    const activeMode: PermissionMode =
      raw.activeMode && isValidPermissionMode(raw.activeMode) ? raw.activeMode : defaultMode;
    const commandPolicy: CommandExecPolicy =
      raw.commandPolicy === 'allowlist' ? 'allowlist' : 'unrestricted';

    return {
      host: raw.host || '127.0.0.1',
      port: typeof raw.port === 'number' && raw.port >= 0 ? raw.port : 8787,
      publicBaseUrl: normalizeBaseUrl(raw.publicBaseUrl),
      trustProxy: raw.trustProxy !== undefined ? Boolean(raw.trustProxy) : true,
      allowRemoteAdmin: Boolean(raw.allowRemoteAdmin),
      workspaceRoot,
      allowedWorkspaces: Array.from(normalizedSet),
      defaultMode,
      activeMode,
      modeExpiresAt: raw.modeExpiresAt || undefined,
      commandPolicy,
      allowedCommandPatterns:
        Array.isArray(raw.allowedCommandPatterns) && raw.allowedCommandPatterns.length > 0
          ? raw.allowedCommandPatterns.filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
          : [...DEFAULT_ALLOWED_COMMAND_PATTERNS],
      maxFileReadBytes:
        typeof raw.maxFileReadBytes === 'number' && raw.maxFileReadBytes > 0
          ? raw.maxFileReadBytes
          : 2 * 1024 * 1024,
      maxJobLogBytes:
        typeof raw.maxJobLogBytes === 'number' && raw.maxJobLogBytes > 0
          ? raw.maxJobLogBytes
          : 20 * 1024 * 1024,
      maxConcurrentJobs:
        typeof raw.maxConcurrentJobs === 'number' && raw.maxConcurrentJobs > 0
          ? raw.maxConcurrentJobs
          : 10,
    };
  }

  private loadFromDisk(): ServerConfig {
    const stat = fs.statSync(this.configPath);
    const text = fs.readFileSync(this.configPath, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(text) as Partial<ServerConfig>;
    this.lastMtimeMs = stat.mtimeMs;
    return this.normalizeConfig(parsed);
  }

  private saveToDisk(): void {
    writeFileAtomicSecure(this.configPath, JSON.stringify(this.config, null, 2) + '\n');
    try {
      this.lastMtimeMs = fs.statSync(this.configPath).mtimeMs;
    } catch {
      // Ignore
    }
  }

  private reloadIfChangedOnDisk(): void {
    try {
      const stat = fs.statSync(this.configPath);
      if (stat.mtimeMs > this.lastMtimeMs) {
        this.config = this.loadFromDisk();
      }
    } catch {
      // File temporarily absent or inaccessible; keep in-memory copy
    }
  }

  getConfig(): ServerConfig {
    this.reloadIfChangedOnDisk();

    if (this.config.modeExpiresAt) {
      const expiresMs = Date.parse(this.config.modeExpiresAt);
      if (!Number.isNaN(expiresMs) && Date.now() >= expiresMs) {
        this.config = this.normalizeConfig({
          ...this.config,
          activeMode: this.config.defaultMode,
          modeExpiresAt: undefined,
        });
        this.saveToDisk();
        this.emitChange();
      }
    }

    return {
      ...this.config,
      allowedWorkspaces: [...this.config.allowedWorkspaces],
      allowedCommandPatterns: [...this.config.allowedCommandPatterns],
    };
  }

  updateConfig(patch: Partial<ServerConfig>): ServerConfig {
    this.reloadIfChangedOnDisk();
    const merged: Partial<ServerConfig> = {
      ...this.config,
      ...patch,
    };
    if (patch.workspaceRoot && !patch.allowedWorkspaces) {
      const nextRoot = path.resolve(expandHomePath(patch.workspaceRoot));
      merged.allowedWorkspaces = [nextRoot, ...this.config.allowedWorkspaces];
    }
    this.config = this.normalizeConfig(merged);
    this.saveToDisk();
    this.emitChange();
    return this.getConfig();
  }

  setMode(mode: PermissionMode, ttlMinutes?: number): ServerConfig {
    if (!isValidPermissionMode(mode)) {
      throw new Error(`Invalid permission mode: ${mode}`);
    }
    let modeExpiresAt: string | undefined;
    if (ttlMinutes !== undefined && ttlMinutes > 0) {
      modeExpiresAt = new Date(Date.now() + ttlMinutes * 60_000).toISOString();
    } else {
      modeExpiresAt = undefined;
    }
    return this.updateConfig({
      activeMode: mode,
      modeExpiresAt,
    });
  }

  addAllowedWorkspace(dirPath: string): ServerConfig {
    const resolved = path.resolve(expandHomePath(dirPath));
    const current = this.getConfig();
    if (!current.allowedWorkspaces.includes(resolved)) {
      return this.updateConfig({
        allowedWorkspaces: [...current.allowedWorkspaces, resolved],
      });
    }
    return current;
  }

  removeAllowedWorkspace(dirPath: string): ServerConfig {
    const resolved = path.resolve(expandHomePath(dirPath));
    const current = this.getConfig();
    const sameRoot =
      process.platform === 'win32'
        ? resolved.toLowerCase() === current.workspaceRoot.toLowerCase()
        : resolved === current.workspaceRoot;
    if (sameRoot) {
      throw new Error('Cannot remove the primary workspaceRoot. Change workspaceRoot first.');
    }
    return this.updateConfig({
      allowedWorkspaces: current.allowedWorkspaces.filter((w) =>
        process.platform === 'win32'
          ? w.toLowerCase() !== resolved.toLowerCase()
          : w !== resolved,
      ),
    });
  }

  private emitChange(): void {
    const snapshot = this.getConfig();
    for (const listener of this.listeners) {
      try {
        listener(snapshot);
      } catch {
        // Ignore listener errors
      }
    }
  }
}
