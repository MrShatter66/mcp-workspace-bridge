#!/usr/bin/env node
/**
 * Deterministic, host-anonymized release packager for `mcp-workspace-bridge`.
 *
 * Produces all distributable artifacts under `releases/`:
 *   - mcp-workspace-bridge.mjs           (single-file zero-dependency Node >= 20 bundle)
 *   - mcp-workspace-bridge-v1.0.0.zip    (portable bundle + install.mjs + macOS/Windows scripts)
 *   - mcp-workspace-bridge-1.0.0.tgz     (offline npm-installable package with zero runtime deps)
 *   - SHA256SUMS.txt                     (SHA-256 checksums for all artifacts)
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import * as esbuild from 'esbuild';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const RELEASES_DIR = path.join(REPO_ROOT, 'releases');

const pkgJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
const VERSION = pkgJson.version;
const PROJECT_NAME = pkgJson.name;

// CRC32 implementation (uses native zlib.crc32 when available on Node >= 22.2, else JS fallback)
const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

function computeCrc32(buf) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(buf) >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Build a deterministic PKZIP archive with fixed timestamp (2026-01-01 00:00:00)
 * and POSIX executable permissions preserved for macOS/Linux unzip.
 */
function createDeterministicZip(entries) {
  const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name));
  const dosTime = 0;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of sorted) {
    const nameBuf = Buffer.from(entry.name.replace(/\\/g, '/'), 'utf8');
    const dataBuf = entry.data;
    const compressedBuf = zlib.deflateRawSync(dataBuf, { level: 9 });
    const crc = computeCrc32(dataBuf);
    const mode = entry.executable ? 0o100755 : 0o100644;

    // Local file header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // signature
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8); // deflate
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressedBuf.length, 18);
    localHeader.writeUInt32LE(dataBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra len

    localParts.push(localHeader, nameBuf, compressedBuf);

    // Central directory header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // signature
    centralHeader.writeUInt16LE((3 << 8) | 20, 4); // version made by (Unix, 2.0)
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 flag
    centralHeader.writeUInt16LE(8, 10); // deflate
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressedBuf.length, 20);
    centralHeader.writeUInt32LE(dataBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra len
    centralHeader.writeUInt16LE(0, 32); // comment len
    centralHeader.writeUInt16LE(0, 34); // disk start
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE((mode << 16) >>> 0, 38); // external attrs (Unix mode)
    centralHeader.writeUInt32LE(offset, 42); // relative offset

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressedBuf.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // EOCD signature
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

/**
 * Build a deterministic, host-anonymized POSIX USTAR .tgz archive
 * (uid=0, gid=0, uname="", gname="", mtime=0, gzip MTIME=0, OS=Unix).
 */
function createDeterministicTgz(entries) {
  const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name));
  const tarBlocks = [];

  for (const entry of sorted) {
    const header = Buffer.alloc(512, 0);
    const cleanName = entry.name.replace(/\\/g, '/');
    if (Buffer.byteLength(cleanName, 'utf8') > 100) {
      throw new Error(`Tar entry name exceeds 100 bytes: ${cleanName}`);
    }
    const modeOctal = (entry.executable ? 0o755 : 0o644).toString(8).padStart(7, '0');
    const sizeOctal = entry.data.length.toString(8).padStart(11, '0');

    header.write(cleanName, 0, 100, 'utf8');
    header.write(`${modeOctal}\0`, 100, 8, 'ascii');
    header.write('0000000\0', 108, 8, 'ascii'); // uid = 0
    header.write('0000000\0', 116, 8, 'ascii'); // gid = 0
    header.write(`${sizeOctal}\0`, 124, 12, 'ascii');
    header.write('00000000000\0', 136, 12, 'ascii'); // mtime = 0
    header.write('        ', 148, 8, 'ascii'); // checksum placeholder
    header.write('0', 156, 1, 'ascii'); // regular file
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');
    // uname (265..296) and gname (297..328) left all-zero (anonymized)

    let checksum = 0;
    for (let i = 0; i < 512; i++) {
      checksum += header[i];
    }
    header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');

    tarBlocks.push(header);
    if (entry.data.length > 0) {
      tarBlocks.push(entry.data);
      const rem = entry.data.length % 512;
      if (rem !== 0) {
        tarBlocks.push(Buffer.alloc(512 - rem, 0));
      }
    }
  }

  // Two 512-byte zero EOF blocks
  tarBlocks.push(Buffer.alloc(1024, 0));
  const tarBuf = Buffer.concat(tarBlocks);

  const gz = zlib.gzipSync(tarBuf, { level: 9 });
  // Zero out gzip MTIME (bytes 4..7) and set OS byte (9) to 0x03 (Unix) for determinism
  gz[4] = 0;
  gz[5] = 0;
  gz[6] = 0;
  gz[7] = 0;
  gz[9] = 3;
  return gz;
}

function readLfNormalized(relPath) {
  const raw = fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8');
  return Buffer.from(raw.replace(/\r\n/g, '\n'), 'utf8');
}

function readRaw(relPath) {
  return fs.readFileSync(path.join(REPO_ROOT, relPath));
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

async function main() {
  fs.mkdirSync(RELEASES_DIR, { recursive: true });

  // 1. Run TypeScript build directly via node + tsc JS entry (works cleanly on Windows & macOS)
  const tscBin = path.join(REPO_ROOT, 'node_modules', 'typescript', 'bin', 'tsc');
  execFileSync(process.execPath, [tscBin], { cwd: REPO_ROOT, stdio: 'inherit' });

  // 2. Bundle single-file zero-dependency ESM executable
  const bundleOutPath = path.join(RELEASES_DIR, `${PROJECT_NAME}.mjs`);
  await esbuild.build({
    entryPoints: [path.join(REPO_ROOT, 'src', 'cli.ts')],
    outfile: bundleOutPath,
    bundle: true,
    platform: 'node',
    target: 'node20',
    format: 'esm',
    minify: false,
    sourcemap: false,
    legalComments: 'none',
    banner: {
      js: "import { createRequire as __mcpCreateRequire } from 'node:module'; const require = __mcpCreateRequire(import.meta.url);",
    },
  });

  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(bundleOutPath, 0o755);
    } catch {
      // Ignore
    }
  }

  const bundleBuf = fs.readFileSync(bundleOutPath);

  // 3. Build portable cross-platform ZIP archive
  const zipFilename = `${PROJECT_NAME}-v${VERSION}.zip`;
  const zipEntries = [
    { name: 'install.mjs', data: readLfNormalized('install.mjs'), executable: true },
    { name: `bin/${PROJECT_NAME}.mjs`, data: bundleBuf, executable: true },
    { name: 'scripts/start-mac.sh', data: readLfNormalized('scripts/start-mac.sh'), executable: true },
    { name: 'scripts/start-win.ps1', data: readRaw('scripts/start-win.ps1'), executable: false },
    { name: 'README.md', data: readLfNormalized('README.md'), executable: false },
    { name: 'LICENSE', data: readLfNormalized('LICENSE'), executable: false },
    { name: 'CHANGELOG.md', data: readLfNormalized('CHANGELOG.md'), executable: false },
  ];
  const zipBuf = createDeterministicZip(zipEntries);
  fs.writeFileSync(path.join(RELEASES_DIR, zipFilename), zipBuf);

  // 4. Build offline npm-installable .tgz (zero external runtime dependencies!)
  const tgzFilename = `${PROJECT_NAME}-${VERSION}.tgz`;
  const standalonePkg = {
    name: pkgJson.name,
    version: pkgJson.version,
    description: pkgJson.description,
    license: pkgJson.license,
    type: 'module',
    bin: {
      [PROJECT_NAME]: `./bin/${PROJECT_NAME}.mjs`,
    },
    repository: pkgJson.repository,
    homepage: pkgJson.homepage,
    bugs: pkgJson.bugs,
    keywords: pkgJson.keywords,
    engines: pkgJson.engines,
  };
  const tgzEntries = [
    {
      name: 'package/package.json',
      data: Buffer.from(JSON.stringify(standalonePkg, null, 2) + '\n', 'utf8'),
      executable: false,
    },
    { name: `package/bin/${PROJECT_NAME}.mjs`, data: bundleBuf, executable: true },
    { name: 'package/install.mjs', data: readLfNormalized('install.mjs'), executable: true },
    { name: 'package/scripts/start-mac.sh', data: readLfNormalized('scripts/start-mac.sh'), executable: true },
    { name: 'package/scripts/start-win.ps1', data: readRaw('scripts/start-win.ps1'), executable: false },
    { name: 'package/README.md', data: readLfNormalized('README.md'), executable: false },
    { name: 'package/LICENSE', data: readLfNormalized('LICENSE'), executable: false },
    { name: 'package/CHANGELOG.md', data: readLfNormalized('CHANGELOG.md'), executable: false },
  ];
  const tgzBuf = createDeterministicTgz(tgzEntries);
  fs.writeFileSync(path.join(RELEASES_DIR, tgzFilename), tgzBuf);

  // 5. Write SHA256SUMS.txt
  const artifactNames = [zipFilename, `${PROJECT_NAME}.mjs`, tgzFilename];
  const sumLines = artifactNames.map((name) => {
    const data = fs.readFileSync(path.join(RELEASES_DIR, name));
    return `${sha256Hex(data)}  ${name}`;
  });
  fs.writeFileSync(path.join(RELEASES_DIR, 'SHA256SUMS.txt'), sumLines.join('\n') + '\n', 'utf8');

  console.log('\nBuilt deterministic release artifacts in releases/:');
  for (const line of sumLines) {
    console.log(`  ${line}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
