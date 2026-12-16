import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigManager } from '../src/config/config-manager.js';
import {
  checkWindowsPathHazards,
  isInsideDir,
  PathGuard,
} from '../src/security/path-guard.js';
import { PermissionDeniedError } from '../src/types.js';

describe('PathGuard & Cross-Platform Sandbox', () => {
  let tmpRoot: string;
  let dataDir: string;
  let workspaceDir: string;
  let outsideDir: string;
  let configManager: ConfigManager;
  let pathGuard: PathGuard;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-pg-test-'));
    dataDir = path.join(tmpRoot, 'data');
    workspaceDir = path.join(tmpRoot, 'workspace');
    outsideDir = path.join(tmpRoot, 'outside');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'hello.txt'), 'hello', 'utf8');
    fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'outside', 'utf8');
    fs.writeFileSync(path.join(dataDir, 'auth-store.json'), '{}', 'utf8');

    configManager = new ConfigManager(dataDir, { workspaceRoot: workspaceDir });
    pathGuard = new PathGuard({
      getConfig: () => configManager.getConfig(),
      dataDir,
    });
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('allows reading and writing inside workspaceRoot in workspace mode', () => {
    const resolvedRead = pathGuard.resolveAllowedPath('hello.txt', 'workspace', 'read');
    expect(resolvedRead).toBe(fs.realpathSync.native(path.join(workspaceDir, 'hello.txt')));

    const resolvedNew = pathGuard.resolveAllowedPath('nested/dir/new.txt', 'workspace', 'write');
    expect(resolvedNew.endsWith(path.join('nested', 'dir', 'new.txt'))).toBe(true);
  });

  it('blocks directory traversal and outside paths in workspace mode', () => {
    expect(() =>
      pathGuard.resolveAllowedPath('../outside/secret.txt', 'workspace', 'read'),
    ).toThrow(PermissionDeniedError);

    expect(() =>
      pathGuard.resolveAllowedPath(path.join(outsideDir, 'secret.txt'), 'workspace', 'read'),
    ).toThrow(PermissionDeniedError);
  });

  it('blocks write operations in read_only mode and exec_cwd in workspace mode', () => {
    expect(() => pathGuard.resolveAllowedPath('hello.txt', 'read_only', 'write')).toThrow(
      PermissionDeniedError,
    );
    expect(() => pathGuard.resolveAllowedPath('.', 'workspace', 'exec_cwd')).toThrow(
      PermissionDeniedError,
    );
    expect(pathGuard.resolveAllowedPath('.', 'workspace_exec', 'exec_cwd')).toBe(
      fs.realpathSync.native(workspaceDir),
    );
  });

  it('blocks symlink / junction escape outside workspace', () => {
    const linkPath = path.join(workspaceDir, 'escape-link');
    try {
      // On Windows, 'junction' works without elevated Administrator privileges
      fs.symlinkSync(outsideDir, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EPERM' || code === 'EACCES') {
        return;
      }
      throw err;
    }

    expect(() =>
      pathGuard.resolveAllowedPath(path.join('escape-link', 'secret.txt'), 'workspace', 'read'),
    ).toThrow(PermissionDeniedError);
    expect(pathGuard.isSafeTraversalEntry(linkPath, 'workspace')).toBe(false);
  });

  it('allows outside paths in full_access mode, but ALWAYS blocks internal dataDir', () => {
    const outsideResolved = pathGuard.resolveAllowedPath(
      path.join(outsideDir, 'secret.txt'),
      'full_access',
      'read',
    );
    expect(outsideResolved).toBe(fs.realpathSync.native(path.join(outsideDir, 'secret.txt')));

    expect(() =>
      pathGuard.resolveAllowedPath(path.join(dataDir, 'auth-store.json'), 'full_access', 'read'),
    ).toThrow(PermissionDeniedError);

    expect(() =>
      pathGuard.resolveAllowedPath(path.join(dataDir, 'config.json'), 'full_access', 'write'),
    ).toThrow(PermissionDeniedError);
  });

  it('rejects Windows reserved device names and NTFS Alternate Data Streams', () => {
    expect(() => checkWindowsPathHazards('C:\\work\\CON')).toThrow(PermissionDeniedError);
    expect(() => checkWindowsPathHazards('C:\\work\\nul.txt')).toThrow(PermissionDeniedError);
    expect(() => checkWindowsPathHazards('C:\\work\\COM1\\foo.txt')).toThrow(PermissionDeniedError);
    expect(() => checkWindowsPathHazards('C:\\work\\LPT9.log')).toThrow(PermissionDeniedError);
    expect(() => checkWindowsPathHazards('C:\\work\\file.txt:hiddenstream')).toThrow(
      PermissionDeniedError,
    );
    expect(() => checkWindowsPathHazards('C:\\work\\normal\\file.ts')).not.toThrow();
  });

  it('checks Windows drive-letter isolation and case-insensitivity properly', () => {
    expect(isInsideDir('G:\\Work\\Sub\\File.ts', 'g:\\work', true)).toBe(true);
    expect(isInsideDir('C:\\Windows\\System32', 'G:\\work', true)).toBe(false);
    expect(isInsideDir('G:\\work2\\file.ts', 'G:\\work', true)).toBe(false);
  });
});
