import fs from 'node:fs';
import path from 'node:path';
import { expandHomePath } from '../config/paths.js';
import { PermissionDeniedError, PermissionMode, ServerConfig } from '../types.js';
import { canExecuteCommands, canWriteFiles, isFullAccess } from './permission-engine.js';

const WINDOWS_RESERVED_BASENAMES = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

export function checkWindowsPathHazards(rawPath: string): void {
  if (rawPath.includes('\0')) {
    throw new PermissionDeniedError('Path contains forbidden null byte.');
  }

  // Reject NTFS Alternate Data Streams: any colon after an optional leading drive letter (e.g., C:)
  const afterDrive = /^[A-Za-z]:/.test(rawPath) ? rawPath.slice(2) : rawPath;
  if (afterDrive.includes(':')) {
    throw new PermissionDeniedError(
      `Path "${rawPath}" contains a forbidden colon / alternate data stream specifier.`,
    );
  }

  // Check each path component for Windows reserved device names
  const segments = rawPath.split(/[\\/]+/).filter(Boolean);
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (i === 0 && /^[A-Za-z]:$/.test(seg)) {
      continue;
    }
    if (WINDOWS_RESERVED_BASENAMES.test(seg)) {
      throw new PermissionDeniedError(
        `Path "${rawPath}" contains a forbidden Windows reserved device name ("${seg}").`,
      );
    }
  }
}

export function isInsideDir(
  childCanonical: string,
  parentCanonical: string,
  caseInsensitive = process.platform === 'win32',
): boolean {
  const pathImpl = caseInsensitive ? path.win32 : path;
  const childCmp = caseInsensitive ? childCanonical.toLowerCase() : childCanonical;
  const parentCmp = caseInsensitive ? parentCanonical.toLowerCase() : parentCanonical;
  const rel = pathImpl.relative(parentCmp, childCmp);
  return rel === '' || (!rel.startsWith('..') && !pathImpl.isAbsolute(rel));
}

export function canonicalizePathWithRealAncestors(targetPath: string, baseDir: string): string {
  if (targetPath.includes('\0')) {
    throw new PermissionDeniedError('Path contains forbidden null byte.');
  }

  const expanded = expandHomePath(targetPath);
  const resolved = path.isAbsolute(expanded)
    ? path.resolve(expanded)
    : path.resolve(baseDir, expanded);

  if (process.platform === 'win32') {
    checkWindowsPathHazards(resolved);
  }

  const missingSegments: string[] = [];
  let cursor = resolved;

  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      break;
    }
    missingSegments.unshift(path.basename(cursor));
    cursor = parent;
  }

  let realExisting = cursor;
  if (fs.existsSync(cursor)) {
    realExisting = fs.realpathSync.native(cursor);
  }

  if (missingSegments.length === 0) {
    return realExisting;
  }
  return path.resolve(realExisting, ...missingSegments);
}

export interface PathGuardOptions {
  getConfig: () => ServerConfig;
  dataDir: string;
}

export class PathGuard {
  private readonly getConfig: () => ServerConfig;
  private readonly realDataDir: string;

  constructor(options: PathGuardOptions) {
    this.getConfig = options.getConfig;
    this.realDataDir = canonicalizePathWithRealAncestors(options.dataDir, process.cwd());
  }

  getCanonicalDataDir(): string {
    return this.realDataDir;
  }

  getCanonicalAllowedWorkspaces(config = this.getConfig()): string[] {
    return config.allowedWorkspaces.map((ws) =>
      canonicalizePathWithRealAncestors(ws, config.workspaceRoot),
    );
  }

  resolveAllowedPath(
    inputPath: string | undefined,
    effectiveMode: PermissionMode,
    purpose: 'read' | 'write' | 'exec_cwd',
  ): string {
    const config = this.getConfig();

    if (purpose === 'write' && !canWriteFiles(effectiveMode)) {
      throw new PermissionDeniedError(
        `Write operation denied under current effective permission mode "${effectiveMode}". ` +
          `Switch to "workspace" or higher to edit files.`,
      );
    }

    if (purpose === 'exec_cwd' && !canExecuteCommands(effectiveMode)) {
      throw new PermissionDeniedError(
        `Command execution denied under current effective permission mode "${effectiveMode}". ` +
          `Enable "workspace_exec" or "full_access" via http://127.0.0.1:${config.port}/admin or CLI.`,
      );
    }

    const rawTarget = inputPath && inputPath.trim().length > 0 ? inputPath.trim() : config.workspaceRoot;
    const canonicalTarget = canonicalizePathWithRealAncestors(rawTarget, config.workspaceRoot);

    // Unconditional self-protection: never expose MCP server config/auth/audit data directory
    if (isInsideDir(canonicalTarget, this.realDataDir)) {
      throw new PermissionDeniedError(
        'Access to the MCP server internal configuration/authentication data directory is forbidden.',
      );
    }

    if (isFullAccess(effectiveMode)) {
      return canonicalTarget;
    }

    const allowedRoots = this.getCanonicalAllowedWorkspaces(config);
    const allowed = allowedRoots.some((root) => isInsideDir(canonicalTarget, root));
    if (!allowed) {
      throw new PermissionDeniedError(
        `Path "${rawTarget}" resolves to "${canonicalTarget}", which is outside the allowed workspace directories ` +
          `(${allowedRoots.join(', ')}). Current mode is "${effectiveMode}". ` +
          `Add the folder to allowedWorkspaces or enable "full_access" via the local admin console if intentional.`,
      );
    }

    return canonicalTarget;
  }

  isSafeTraversalEntry(entryPath: string, effectiveMode: PermissionMode): boolean {
    try {
      const realEntry = fs.realpathSync.native(entryPath);
      if (isInsideDir(realEntry, this.realDataDir)) {
        return false;
      }
      if (isFullAccess(effectiveMode)) {
        return true;
      }
      const allowedRoots = this.getCanonicalAllowedWorkspaces();
      return allowedRoots.some((root) => isInsideDir(realEntry, root));
    } catch {
      return false;
    }
  }
}
