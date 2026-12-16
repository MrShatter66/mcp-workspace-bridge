import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigManager } from '../src/config/config-manager.js';
import {
  canExecuteCommands,
  canReadFiles,
  canWriteFiles,
  computeEffectiveMode,
  isFullAccess,
  validateCommandAllowed,
} from '../src/security/permission-engine.js';
import { AuthContext, PermissionDeniedError } from '../src/types.js';

describe('Permission Engine & TTL Auto-Revert', () => {
  let tmpDir: string;
  let configManager: ConfigManager;

  const makeAuth = (maxMode: AuthContext['maxMode']): AuthContext => ({
    subject: 'oauth:test',
    clientId: 'test-client',
    tokenId: 'tok-1',
    authType: 'oauth',
    maxMode,
    scopes: ['mcp:read', 'mcp:write'],
  });

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-perm-test-'));
    configManager = new ConfigManager(path.join(tmpDir, 'data'), { workspaceRoot: tmpDir });
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('defaults daily activeMode to workspace (read+write, no exec, no full_access)', () => {
    const cfg = configManager.getConfig();
    expect(cfg.activeMode).toBe('workspace');
    expect(canReadFiles(cfg.activeMode)).toBe(true);
    expect(canWriteFiles(cfg.activeMode)).toBe(true);
    expect(canExecuteCommands(cfg.activeMode)).toBe(false);
    expect(isFullAccess(cfg.activeMode)).toBe(false);
  });

  it('computes effective mode as min(server.activeMode, token.maxMode)', () => {
    configManager.setMode('full_access');
    const cfg = configManager.getConfig();

    expect(computeEffectiveMode(cfg, makeAuth('follow_server'))).toBe('full_access');
    expect(computeEffectiveMode(cfg, makeAuth('workspace_exec'))).toBe('workspace_exec');
    expect(computeEffectiveMode(cfg, makeAuth('workspace'))).toBe('workspace');
    expect(computeEffectiveMode(cfg, makeAuth('read_only'))).toBe('read_only');

    configManager.setMode('read_only');
    const roCfg = configManager.getConfig();
    expect(computeEffectiveMode(roCfg, makeAuth('full_access'))).toBe('read_only');
  });

  it('automatically reverts expired elevated mode back to defaultMode (workspace)', () => {
    const pastIso = new Date(Date.now() - 5000).toISOString();
    configManager.updateConfig({
      activeMode: 'full_access',
      modeExpiresAt: pastIso,
    });

    const cfg = configManager.getConfig();
    expect(cfg.activeMode).toBe('workspace');
    expect(cfg.modeExpiresAt).toBeUndefined();
  });

  it('enforces command execution permission and allowlist policy', () => {
    const cfgWorkspace = configManager.getConfig();
    expect(() => validateCommandAllowed('npm test', cfgWorkspace, 'workspace')).toThrow(
      PermissionDeniedError,
    );

    configManager.setMode('workspace_exec');
    configManager.updateConfig({ commandPolicy: 'allowlist' });
    const cfgAllowlist = configManager.getConfig();

    expect(() => validateCommandAllowed('npm test', cfgAllowlist, 'workspace_exec')).not.toThrow();
    expect(() =>
      validateCommandAllowed('pytest -q tests/', cfgAllowlist, 'workspace_exec'),
    ).not.toThrow();
    expect(() =>
      validateCommandAllowed('npm test && whoami', cfgAllowlist, 'workspace_exec'),
    ).toThrow(PermissionDeniedError);
    expect(() =>
      validateCommandAllowed('curl https://evil.example', cfgAllowlist, 'workspace_exec'),
    ).toThrow(PermissionDeniedError);

    // Unrestricted mode allows general commands inside workspace
    configManager.updateConfig({ commandPolicy: 'unrestricted' });
    const cfgUnrestricted = configManager.getConfig();
    expect(() =>
      validateCommandAllowed('node -v', cfgUnrestricted, 'workspace_exec'),
    ).not.toThrow();
  });
});
