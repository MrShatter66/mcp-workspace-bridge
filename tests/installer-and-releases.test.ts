import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve('.');
const RELEASES_DIR = path.join(REPO_ROOT, 'releases');

function sha256File(filePath: string): string {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

describe('One-Click Installer & Pre-Packaged Release Artifacts', () => {
  let tmpRoot: string;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-release-test-'));
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('verifies all release artifacts exist and match releases/SHA256SUMS.txt', () => {
    const sumsPath = path.join(RELEASES_DIR, 'SHA256SUMS.txt');
    expect(fs.existsSync(sumsPath)).toBe(true);

    const lines = fs
      .readFileSync(sumsPath, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    expect(lines.length).toBe(3);

    for (const line of lines) {
      const [expectedHash, filename] = line.split(/\s+/);
      const artifactPath = path.join(RELEASES_DIR, filename);
      expect(fs.existsSync(artifactPath)).toBe(true);
      expect(sha256File(artifactPath)).toBe(expectedHash);
    }
  });

  it('runs single-file releases/mcp-workspace-bridge.mjs completely standalone outside node_modules', async () => {
    const standaloneDir = path.join(tmpRoot, 'isolated-no-node-modules');
    const wsDir = path.join(standaloneDir, 'ws');
    const dataDir = path.join(standaloneDir, 'data');
    fs.mkdirSync(wsDir, { recursive: true });

    const copiedBundle = path.join(standaloneDir, 'mcp-workspace-bridge.mjs');
    fs.copyFileSync(path.join(RELEASES_DIR, 'mcp-workspace-bridge.mjs'), copiedBundle);

    // 1. doctor check before init
    const doctorRaw = execFileSync(
      process.execPath,
      [copiedBundle, 'doctor', '--data-dir', dataDir],
      { cwd: standaloneDir, encoding: 'utf8' },
    );
    const doctorBefore = JSON.parse(doctorRaw) as { ok: boolean; initialized: boolean; toolCount: number };
    expect(doctorBefore.ok).toBe(true);
    expect(doctorBefore.initialized).toBe(false);
    expect(doctorBefore.toolCount).toBe(12);

    // 2. init workspace
    execFileSync(
      process.execPath,
      [copiedBundle, 'init', '--workspace', wsDir, '--data-dir', dataDir],
      { cwd: standaloneDir, encoding: 'utf8' },
    );
    expect(fs.existsSync(path.join(dataDir, 'bootstrap-credentials.txt'))).toBe(true);

    // 3. Real stdio MCP client handshake against standalone bundle
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [copiedBundle, 'serve', '--stdio', '--data-dir', dataDir],
      cwd: standaloneDir,
    });
    const client = new Client({ name: 'standalone-bundle-test', version: '1.0.0' });
    await client.connect(transport);
    try {
      const listed = await client.listTools();
      expect(listed.tools.length).toBe(12);
    } finally {
      await transport.close();
      await client.close();
    }
  });

  it('runs install.mjs --verify --workspace end-to-end and supports safe --uninstall vs --purge-data', () => {
    const targetDir = path.join(tmpRoot, 'app');
    const binDir = path.join(tmpRoot, 'bin');
    const dataDir = path.join(tmpRoot, 'data');
    const wsDir = path.join(tmpRoot, 'workspace');
    fs.mkdirSync(wsDir, { recursive: true });

    const installOut = execFileSync(
      process.execPath,
      [
        path.join(REPO_ROOT, 'install.mjs'),
        '--target',
        targetDir,
        '--bin-dir',
        binDir,
        '--data-dir',
        dataDir,
        '--workspace',
        wsDir,
        '--verify',
      ],
      { encoding: 'utf8' },
    );

    const parsed = JSON.parse(installOut) as {
      ok: boolean;
      verified: boolean;
      initialized: boolean;
      mcpHandshake: { toolCount: number };
      doctor: { activeMode: string };
    };

    expect(parsed.ok).toBe(true);
    expect(parsed.verified).toBe(true);
    expect(parsed.initialized).toBe(true);
    expect(parsed.mcpHandshake.toolCount).toBe(12);
    expect(parsed.doctor.activeMode).toBe('workspace');

    expect(fs.existsSync(path.join(targetDir, 'mcp-workspace-bridge.mjs'))).toBe(true);
    expect(fs.existsSync(path.join(binDir, 'mcp-workspace-bridge'))).toBe(true);
    expect(fs.existsSync(path.join(binDir, 'mcp-workspace-bridge.cmd'))).toBe(true);
    expect(fs.existsSync(path.join(binDir, 'mcp-workspace-bridge.ps1'))).toBe(true);
    expect(fs.existsSync(path.join(dataDir, 'config.json'))).toBe(true);

    // Uninstall without --purge-data preserves user config/auth data
    const uninstallOut = execFileSync(
      process.execPath,
      [
        path.join(REPO_ROOT, 'install.mjs'),
        '--target',
        targetDir,
        '--bin-dir',
        binDir,
        '--data-dir',
        dataDir,
        '--uninstall',
      ],
      { encoding: 'utf8' },
    );
    const uninstallJson = JSON.parse(uninstallOut) as { ok: boolean; dataPreserved: boolean };
    expect(uninstallJson.ok).toBe(true);
    expect(uninstallJson.dataPreserved).toBe(true);
    expect(fs.existsSync(targetDir)).toBe(false);
    expect(fs.existsSync(path.join(dataDir, 'config.json'))).toBe(true);

    // Uninstall with --purge-data removes dataDir too
    execFileSync(
      process.execPath,
      [
        path.join(REPO_ROOT, 'install.mjs'),
        '--target',
        targetDir,
        '--bin-dir',
        binDir,
        '--data-dir',
        dataDir,
        '--uninstall',
        '--purge-data',
      ],
      { encoding: 'utf8' },
    );
    expect(fs.existsSync(dataDir)).toBe(false);
  });
});
