#!/usr/bin/env node
/**
 * Standalone zero-dependency one-click installer for `mcp-workspace-bridge`.
 *
 * Compatible with macOS, Windows, and Linux (Node.js >= 20).
 * Works directly from either an extracted release ZIP (`mcp-workspace-bridge-v1.0.0.zip`)
 * or a cloned Git repository without requiring `git` or `npm install`.
 */

import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function expandHome(inputPath) {
  if (!inputPath) return inputPath;
  if (inputPath === '~') return os.homedir();
  if (inputPath.startsWith('~/') || inputPath.startsWith('~\\')) {
    return path.join(os.homedir(), inputPath.slice(2));
  }
  return inputPath;
}

function parseArgs(argv) {
  const defaultDataDir = path.join(os.homedir(), '.mcp-workspace-bridge');
  const opts = {
    target: path.join(defaultDataDir, 'app'),
    binDir: path.join(defaultDataDir, 'bin'),
    dataDir: defaultDataDir,
    workspace: undefined,
    port: undefined,
    publicUrl: undefined,
    init: false,
    verify: false,
    uninstall: false,
    purgeData: false,
    help: false,
  };

  let targetExplicit = false;
  let binDirExplicit = false;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const nextVal = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${a}`);
      return argv[++i];
    };
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--verify') opts.verify = true;
    else if (a === '--init') opts.init = true;
    else if (a === '--uninstall') opts.uninstall = true;
    else if (a === '--purge-data') opts.purgeData = true;
    else if (a === '--target') {
      opts.target = path.resolve(expandHome(nextVal()));
      targetExplicit = true;
    } else if (a.startsWith('--target=')) {
      opts.target = path.resolve(expandHome(a.slice('--target='.length)));
      targetExplicit = true;
    } else if (a === '--bin-dir') {
      opts.binDir = path.resolve(expandHome(nextVal()));
      binDirExplicit = true;
    } else if (a.startsWith('--bin-dir=')) {
      opts.binDir = path.resolve(expandHome(a.slice('--bin-dir='.length)));
      binDirExplicit = true;
    } else if (a === '--data-dir') {
      opts.dataDir = path.resolve(expandHome(nextVal()));
    } else if (a.startsWith('--data-dir=')) {
      opts.dataDir = path.resolve(expandHome(a.slice('--data-dir='.length)));
    } else if (a === '--workspace') {
      opts.workspace = path.resolve(expandHome(nextVal()));
      opts.init = true;
    } else if (a.startsWith('--workspace=')) {
      opts.workspace = path.resolve(expandHome(a.slice('--workspace='.length)));
      opts.init = true;
    } else if (a === '--port') {
      opts.port = nextVal();
    } else if (a.startsWith('--port=')) {
      opts.port = a.slice('--port='.length);
    } else if (a === '--public-url') {
      opts.publicUrl = nextVal();
    } else if (a.startsWith('--public-url=')) {
      opts.publicUrl = a.slice('--public-url='.length);
    }
  }

  if (!targetExplicit) {
    opts.target = path.join(opts.dataDir, 'app');
  }
  if (!binDirExplicit) {
    opts.binDir = path.join(opts.dataDir, 'bin');
  }

  return opts;
}

function printHelp() {
  console.log(`MCP Workspace Bridge - Cross-Platform One-Click Installer (macOS / Windows / Linux)

Usage:
  node install.mjs [options]

Options:
  --workspace <dir>    Initialize workspace root automatically (daily default: workspace mode)
  --port <port>        Initial HTTP port (default: 8787)
  --public-url <url>   Optional public HTTPS URL (e.g. Cloudflare Tunnel / ngrok domain)
  --verify             Run doctor check & real MCP stdio JSON-RPC handshake test after install
  --target <dir>       Runtime install directory (default: ~/.mcp-workspace-bridge/app)
  --bin-dir <dir>      CLI launcher directory (default: ~/.mcp-workspace-bridge/bin)
  --data-dir <dir>     Config/auth/jobs data directory (default: ~/.mcp-workspace-bridge)
  --uninstall          Remove installed runtime and CLI launchers (preserves user config/auth)
  --purge-data         With --uninstall, also remove config/auth/jobs data directory
  -h, --help           Show this help message
`);
}

function locateSourceBundle(sourceRoot) {
  const candidates = [
    path.join(sourceRoot, 'bin', 'mcp-workspace-bridge.mjs'),
    path.join(sourceRoot, 'releases', 'mcp-workspace-bridge.mjs'),
    path.join(sourceRoot, 'mcp-workspace-bridge.mjs'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

function copyFileIfExists(src, dst, executable = false) {
  if (!fs.existsSync(src) || !fs.statSync(src).isFile()) {
    return false;
  }
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
  if (executable && process.platform !== 'win32') {
    try {
      fs.chmodSync(dst, 0o755);
    } catch {
      // Ignore chmod failures on non-POSIX mounts
    }
  }
  return true;
}

function writeLaunchers(binDir, installedBundlePath) {
  fs.mkdirSync(binDir, { recursive: true });
  const launchers = [];

  // POSIX launcher (macOS / Linux / Git Bash)
  const posixLauncher = path.join(binDir, 'mcp-workspace-bridge');
  const posixScript = `#!/usr/bin/env sh\nexec node "${installedBundlePath.replace(/"/g, '\\"')}" "$@"\n`;
  fs.writeFileSync(posixLauncher, posixScript, { encoding: 'utf8', mode: 0o755 });
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(posixLauncher, 0o755);
    } catch {
      // Ignore
    }
  }
  launchers.push(posixLauncher);

  // Windows CMD launcher
  const cmdLauncher = path.join(binDir, 'mcp-workspace-bridge.cmd');
  const cmdScript = `@echo off\r\nnode "${installedBundlePath}" %*\r\n`;
  fs.writeFileSync(cmdLauncher, cmdScript, 'utf8');
  launchers.push(cmdLauncher);

  // Windows PowerShell launcher
  const ps1Launcher = path.join(binDir, 'mcp-workspace-bridge.ps1');
  const ps1Script = `& node '${installedBundlePath.replace(/'/g, "''")}' @args\r\nexit $LASTEXITCODE\r\n`;
  fs.writeFileSync(ps1Launcher, ps1Script, 'utf8');
  launchers.push(ps1Launcher);

  // On macOS/Linux, also create a convenient symlink in ~/.local/bin if it exists and is writable
  const defaultBin = path.join(os.homedir(), '.mcp-workspace-bridge', 'bin');
  if (process.platform !== 'win32' && path.resolve(binDir) === path.resolve(defaultBin)) {
    const localBin = path.join(os.homedir(), '.local', 'bin');
    const localLink = path.join(localBin, 'mcp-workspace-bridge');
    try {
      if (fs.existsSync(localBin) && fs.statSync(localBin).isDirectory()) {
        try {
          const stat = fs.lstatSync(localLink);
          if (stat.isSymbolicLink()) fs.unlinkSync(localLink);
        } catch {
          // Does not exist yet
        }
        if (!fs.existsSync(localLink)) {
          fs.symlinkSync(posixLauncher, localLink);
          launchers.push(localLink);
        }
      }
    } catch {
      // Optional convenience symlink; ignore permission errors
    }
  }

  return launchers;
}

function verifyStdioHandshake(bundlePath) {
  const startedAt = Date.now();
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-verify-'));
  const tmpWs = path.join(tmpRoot, 'ws');
  const tmpData = path.join(tmpRoot, 'data');
  fs.mkdirSync(tmpWs, { recursive: true });

  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [bundlePath, 'serve', '--stdio', '--workspace', tmpWs, '--data-dir', tmpData],
      { stdio: ['pipe', 'pipe', 'pipe'] },
    );

    let stdoutBuf = '';
    let stderrBuf = '';
    let settled = false;

    const cleanup = () => {
      try {
        child.kill();
      } catch {
        // Ignore
      }
      try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
      } catch {
        // Ignore
      }
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      reject(err);
    };

    const timer = setTimeout(() => {
      fail(new Error(`MCP stdio handshake timed out after 8000ms. stderr=${stderrBuf}`));
    }, 8000);

    child.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
    });

    child.on('error', fail);

    child.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      const lines = stdoutBuf.split('\n');
      stdoutBuf = lines.pop() || '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let msg;
        try {
          msg = JSON.parse(trimmed);
        } catch {
          continue;
        }
        if (msg.id === 1 && msg.result) {
          child.stdin.write(
            JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n',
          );
          child.stdin.write(
            JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n',
          );
        } else if (msg.id === 2 && msg.result) {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          const tools = Array.isArray(msg.result.tools) ? msg.result.tools : [];
          child.stdin.end();
          cleanup();
          resolve({
            elapsedMs: Date.now() - startedAt,
            toolCount: tools.length,
            toolNames: tools.map((t) => t.name),
          });
        }
      }
    });

    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'mcp-installer-verify', version: '1.0.0' },
        },
      }) + '\n',
    );
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] || '0', 10);
  if (!Number.isFinite(nodeMajor) || nodeMajor < 20) {
    throw new Error(`Node.js >= 20.0.0 is required (found ${process.version}).`);
  }

  if (opts.uninstall) {
    const removed = [];
    if (fs.existsSync(opts.target)) {
      fs.rmSync(opts.target, { recursive: true, force: true });
      removed.push(opts.target);
    }
    for (const name of ['mcp-workspace-bridge', 'mcp-workspace-bridge.cmd', 'mcp-workspace-bridge.ps1']) {
      const f = path.join(opts.binDir, name);
      if (fs.existsSync(f)) {
        fs.rmSync(f, { force: true });
        removed.push(f);
      }
    }
    if (process.platform !== 'win32') {
      const localLink = path.join(os.homedir(), '.local', 'bin', 'mcp-workspace-bridge');
      try {
        if (fs.lstatSync(localLink).isSymbolicLink()) {
          fs.unlinkSync(localLink);
          removed.push(localLink);
        }
      } catch {
        // Ignore
      }
    }
    if (opts.purgeData && fs.existsSync(opts.dataDir)) {
      fs.rmSync(opts.dataDir, { recursive: true, force: true });
      removed.push(opts.dataDir);
    }

    console.log(
      JSON.stringify(
        {
          ok: true,
          action: 'uninstall',
          removed,
          dataPreserved: !opts.purgeData,
          dataDir: opts.dataDir,
        },
        null,
        2,
      ),
    );
    return;
  }

  const sourceBundle = locateSourceBundle(__dirname);
  if (!sourceBundle) {
    throw new Error(
      'Unable to locate pre-bundled mcp-workspace-bridge.mjs. ' +
        'If installing from source, run "npm run build:releases" first, or download releases/mcp-workspace-bridge-v1.0.0.zip.',
    );
  }

  fs.mkdirSync(opts.target, { recursive: true });
  const installedBundlePath = path.join(opts.target, 'mcp-workspace-bridge.mjs');
  copyFileIfExists(sourceBundle, installedBundlePath, true);

  const copiedFiles = ['mcp-workspace-bridge.mjs'];
  for (const rel of ['README.md', 'LICENSE', 'CHANGELOG.md']) {
    if (copyFileIfExists(path.join(__dirname, rel), path.join(opts.target, rel))) {
      copiedFiles.push(rel);
    }
  }
  if (
    copyFileIfExists(
      path.join(__dirname, 'scripts', 'start-mac.sh'),
      path.join(opts.target, 'scripts', 'start-mac.sh'),
      true,
    )
  ) {
    copiedFiles.push('scripts/start-mac.sh');
  }
  if (
    copyFileIfExists(
      path.join(__dirname, 'scripts', 'start-win.ps1'),
      path.join(opts.target, 'scripts', 'start-win.ps1'),
    )
  ) {
    copiedFiles.push('scripts/start-win.ps1');
  }

  const launchers = writeLaunchers(opts.binDir, installedBundlePath);

  let initOutput = null;
  if (opts.init) {
    const initArgs = [installedBundlePath, 'init', '--data-dir', opts.dataDir];
    if (opts.workspace) initArgs.push('--workspace', opts.workspace);
    if (opts.port) initArgs.push('--port', String(opts.port));
    if (opts.publicUrl) initArgs.push('--public-url', opts.publicUrl);
    initOutput = execFileSync(process.execPath, initArgs, { encoding: 'utf8' });
  }

  let doctor = null;
  let mcpHandshake = null;
  let verified = undefined;

  if (opts.verify) {
    const docRaw = execFileSync(
      process.execPath,
      [installedBundlePath, 'doctor', '--data-dir', opts.dataDir],
      { encoding: 'utf8' },
    );
    doctor = JSON.parse(docRaw);
    mcpHandshake = await verifyStdioHandshake(installedBundlePath);
    verified = Boolean(doctor?.ok) && mcpHandshake.toolCount === 12;
  }

  const preferredCmd =
    process.platform === 'win32'
      ? path.join(opts.binDir, 'mcp-workspace-bridge.cmd')
      : path.join(opts.binDir, 'mcp-workspace-bridge');

  const pathHint =
    process.platform === 'win32'
      ? `Add "${opts.binDir}" to User PATH, or invoke directly: "${preferredCmd}" serve`
      : `Add 'export PATH="${opts.binDir}:$PATH"' to ~/.zshrc (or ~/.bashrc), or invoke directly: "${preferredCmd}" serve`;

  const result = {
    ok: opts.verify ? Boolean(verified) : true,
    action: 'install',
    platform: process.platform,
    targetDir: opts.target,
    binDir: opts.binDir,
    dataDir: opts.dataDir,
    executable: installedBundlePath,
    launchers,
    copiedFiles,
    initialized: opts.init,
    verified,
    doctor,
    mcpHandshake,
    pathHint,
    credentialsFile: opts.init ? path.join(opts.dataDir, 'bootstrap-credentials.txt') : undefined,
    nextSteps: [
      opts.init
        ? `Check bootstrap credentials at: ${path.join(opts.dataDir, 'bootstrap-credentials.txt')}`
        : `Initialize workspace: node "${installedBundlePath}" init --workspace <your-project-dir>`,
      `Start local MCP server: node "${installedBundlePath}" serve`,
      `Open local Admin Console: http://127.0.0.1:${opts.port || 8787}/admin`,
    ],
  };

  if (initOutput) {
    process.stderr.write(initOutput);
  }
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(
    JSON.stringify(
      { ok: false, error: err instanceof Error ? err.message : String(err) },
      null,
      2,
    ),
  );
  process.exit(1);
});
