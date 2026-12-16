import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function resolveDataDir(customDir?: string): string {
  const raw =
    customDir ||
    process.env.MCP_BRIDGE_DATA_DIR ||
    path.join(os.homedir(), '.mcp-workspace-bridge');
  return path.resolve(expandHomePath(raw));
}

export function expandHomePath(inputPath: string): string {
  if (inputPath === '~') {
    return os.homedir();
  }
  if (inputPath.startsWith('~/') || inputPath.startsWith('~\\')) {
    return path.join(os.homedir(), inputPath.slice(2));
  }
  return inputPath;
}

export function ensureSecureDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(dirPath, 0o700);
    } catch {
      // Ignore on filesystems that do not support POSIX chmod
    }
  }
}

export function writeFileAtomicSecure(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  ensureSecureDir(dir);
  const tmpName = `${path.basename(filePath)}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const tmpPath = path.join(dir, tmpName);

  fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // Ignore
    }
  }

  try {
    fs.renameSync(tmpPath, filePath);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (process.platform === 'win32' && (code === 'EPERM' || code === 'EACCES' || code === 'EBUSY')) {
      fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o600 });
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure
      }
    } else {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure
      }
      throw err;
    }
  }
}

export function writeTextFileAtomic(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpName = `${path.basename(filePath)}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const tmpPath = path.join(dir, tmpName);

  fs.writeFileSync(tmpPath, content, { encoding: 'utf8' });
  try {
    fs.renameSync(tmpPath, filePath);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (process.platform === 'win32' && (code === 'EPERM' || code === 'EACCES' || code === 'EBUSY')) {
      fs.writeFileSync(filePath, content, { encoding: 'utf8' });
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore
      }
    } else {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore
      }
      throw err;
    }
  }
}
