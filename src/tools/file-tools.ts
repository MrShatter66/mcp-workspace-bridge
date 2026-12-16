import fs from 'node:fs';
import path from 'node:path';
import { ConfigManager } from '../config/config-manager.js';
import { writeTextFileAtomic } from '../config/paths.js';
import { AuditLogger } from '../security/audit-logger.js';
import { isInsideDir, PathGuard } from '../security/path-guard.js';
import { AuthContext, PermissionDeniedError, PermissionMode } from '../types.js';

const DEFAULT_IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  '.venv',
  'venv',
  'dist',
  'build',
  'target',
  '__pycache__',
  '.next',
  '.nuxt',
  '.cache',
]);

function globToRegExp(glob: string, caseSensitive = process.platform !== 'win32'): RegExp {
  const normalized = glob.replace(/\\/g, '/');
  let regexStr = '^';
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 3;
        } else {
          regexStr += '.*';
          i += 2;
        }
      } else {
        regexStr += '[^/]*';
        i += 1;
      }
    } else if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      regexStr += '\\' + ch;
      i += 1;
    } else {
      regexStr += ch;
      i += 1;
    }
  }
  regexStr += '$';
  return new RegExp(regexStr, caseSensitive ? '' : 'i');
}

function matchesGlob(relPath: string, fileName: string, globPattern: string): boolean {
  const normalizedRel = relPath.replace(/\\/g, '/');
  const hasSlash = globPattern.includes('/') || globPattern.includes('\\');
  const regex = globToRegExp(globPattern);
  return hasSlash ? regex.test(normalizedRel) : regex.test(fileName);
}

function isLikelyBinaryBuffer(buf: Buffer): boolean {
  const checkLen = Math.min(buf.length, 8192);
  for (let i = 0; i < checkLen; i++) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

function detectLineEnding(text: string): 'crlf' | 'lf' {
  const crlfMatches = text.match(/\r\n/g)?.length ?? 0;
  const lfOnlyMatches = text.replace(/\r\n/g, '').match(/\n/g)?.length ?? 0;
  return crlfMatches > lfOnlyMatches ? 'crlf' : 'lf';
}

function normalizeToLf(text: string): string {
  return text.replace(/\r\n/g, '\n');
}

function applyLineEnding(lfText: string, style: 'lf' | 'crlf'): string {
  if (style === 'crlf') {
    return lfText.replace(/\n/g, '\r\n');
  }
  return lfText;
}

function buildCompactDiff(oldTextLf: string, newTextLf: string, filePath: string): string {
  const oldLines = oldTextLf.split('\n');
  const newLines = newTextLf.split('\n');

  let prefix = 0;
  const minLen = Math.min(oldLines.length, newLines.length);
  while (prefix < minLen && oldLines[prefix] === newLines[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const contextStart = Math.max(0, prefix - 2);
  const oldChangedEnd = oldLines.length - suffix;
  const newChangedEnd = newLines.length - suffix;
  const contextAfterEnd = Math.min(newLines.length, newChangedEnd + 2);

  const out: string[] = [
    `--- a/${path.basename(filePath)}`,
    `+++ b/${path.basename(filePath)}`,
    `@@ -${contextStart + 1},${Math.max(0, oldChangedEnd - contextStart + Math.min(2, suffix))} +${contextStart + 1},${Math.max(0, contextAfterEnd - contextStart)} @@`,
  ];

  for (let i = contextStart; i < prefix; i++) {
    out.push(` ${oldLines[i]}`);
  }
  for (let i = prefix; i < oldChangedEnd; i++) {
    out.push(`-${oldLines[i]}`);
  }
  for (let i = prefix; i < newChangedEnd; i++) {
    out.push(`+${newLines[i]}`);
  }
  for (let i = newChangedEnd; i < contextAfterEnd; i++) {
    out.push(` ${newLines[i]}`);
  }

  const maxLines = 120;
  if (out.length > maxLines) {
    return [...out.slice(0, maxLines), `... (diff truncated, ${out.length - maxLines} more lines)`].join('\n');
  }
  return out.join('\n');
}

export interface FileToolsDeps {
  configManager: ConfigManager;
  pathGuard: PathGuard;
  auditLogger: AuditLogger;
}

export class FileToolsService {
  private readonly configManager: ConfigManager;
  private readonly pathGuard: PathGuard;
  private readonly auditLogger: AuditLogger;

  constructor(deps: FileToolsDeps) {
    this.configManager = deps.configManager;
    this.pathGuard = deps.pathGuard;
    this.auditLogger = deps.auditLogger;
  }

  private toDisplayRelative(absPath: string): string {
    const allowedRoots = this.pathGuard.getCanonicalAllowedWorkspaces();
    const canonicalRoot = allowedRoots[0] || this.configManager.getConfig().workspaceRoot;
    const rel = path.relative(canonicalRoot, absPath);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      return rel.replace(/\\/g, '/');
    }
    return absPath;
  }

  listDirectory(
    params: {
      path?: string;
      recursive?: boolean;
      max_depth?: number;
      include_hidden?: boolean;
      pattern?: string;
    },
    effectiveMode: PermissionMode,
  ) {
    const targetDir = this.pathGuard.resolveAllowedPath(params.path, effectiveMode, 'read');
    const stat = fs.statSync(targetDir);
    if (!stat.isDirectory()) {
      throw new Error(`Path "${targetDir}" is not a directory.`);
    }

    const recursive = Boolean(params.recursive);
    const maxDepth = Math.max(1, Math.min(params.max_depth ?? 3, 8));
    const includeHidden = Boolean(params.include_hidden);
    const maxEntries = 500;
    const entries: Array<{
      name: string;
      relativePath: string;
      absolutePath: string;
      type: 'file' | 'directory' | 'symlink' | 'other';
      size: number;
      modifiedAt: string;
    }> = [];
    let truncated = false;

    const walk = (currentDir: string, depth: number) => {
      if (truncated) return;
      let dirEntries: fs.Dirent[];
      try {
        dirEntries = fs.readdirSync(currentDir, { withFileTypes: true });
      } catch {
        return;
      }

      dirEntries.sort((a, b) => {
        if (a.isDirectory() !== b.isDirectory()) {
          return a.isDirectory() ? -1 : 1;
        }
        return a.name.localeCompare(b.name);
      });

      for (const dirent of dirEntries) {
        if (entries.length >= maxEntries) {
          truncated = true;
          return;
        }

        if (!includeHidden && dirent.name.startsWith('.')) {
          continue;
        }
        if (recursive && !includeHidden && dirent.isDirectory() && DEFAULT_IGNORED_DIRS.has(dirent.name)) {
          continue;
        }

        const fullPath = path.join(currentDir, dirent.name);
        if (!this.pathGuard.isSafeTraversalEntry(fullPath, effectiveMode)) {
          continue;
        }

        const relFromTarget = path.relative(targetDir, fullPath).replace(/\\/g, '/');
        let entryStat: fs.Stats;
        try {
          entryStat = fs.statSync(fullPath);
        } catch {
          continue;
        }

        const entryType: 'file' | 'directory' | 'symlink' | 'other' = dirent.isSymbolicLink()
          ? 'symlink'
          : entryStat.isDirectory()
            ? 'directory'
            : entryStat.isFile()
              ? 'file'
              : 'other';

        const includeThis = !params.pattern || matchesGlob(relFromTarget, dirent.name, params.pattern);
        if (includeThis) {
          entries.push({
            name: dirent.name,
            relativePath: relFromTarget,
            absolutePath: fullPath,
            type: entryType,
            size: entryStat.isFile() ? entryStat.size : 0,
            modifiedAt: entryStat.mtime.toISOString(),
          });
        }

        if (recursive && entryStat.isDirectory() && depth < maxDepth) {
          walk(fullPath, depth + 1);
        }
      }
    };

    walk(targetDir, 1);

    return {
      directory: targetDir,
      relativeDirectory: this.toDisplayRelative(targetDir),
      totalEntries: entries.length,
      truncated,
      entries,
    };
  }

  readFile(
    params: {
      path: string;
      start_line?: number;
      end_line?: number;
    },
    effectiveMode: PermissionMode,
  ) {
    const config = this.configManager.getConfig();
    const targetPath = this.pathGuard.resolveAllowedPath(params.path, effectiveMode, 'read');
    const stat = fs.statSync(targetPath);
    if (!stat.isFile()) {
      throw new Error(`Path "${targetPath}" is not a regular file.`);
    }

    const hardMaxFileBytes = Math.max(config.maxFileReadBytes * 4, 16 * 1024 * 1024);
    if (stat.size > hardMaxFileBytes) {
      throw new Error(
        `File "${targetPath}" is ${(stat.size / (1024 * 1024)).toFixed(2)} MB, exceeding the safe read limit.`,
      );
    }

    const rawBuf = fs.readFileSync(targetPath);
    if (isLikelyBinaryBuffer(rawBuf)) {
      throw new Error(
        `File "${targetPath}" appears to be a binary file (${stat.size} bytes) and cannot be read as UTF-8 text.`,
      );
    }

    let text = rawBuf.toString('utf8');
    if (text.charCodeAt(0) === 0xfeff) {
      text = text.slice(1);
    }
    const lineEnding = detectLineEnding(text);
    const lines = normalizeToLf(text).split('\n');
    const totalLines = lines.length;

    const startLine = Math.max(1, params.start_line ?? 1);
    const defaultEnd = params.end_line ?? Math.min(totalLines, startLine + 499);
    const endLine = Math.min(totalLines, Math.max(startLine, defaultEnd));

    const selectedLines = lines.slice(startLine - 1, endLine);
    let joined = selectedLines.join('\n');
    let byteTruncated = false;

    if (Buffer.byteLength(joined, 'utf8') > config.maxFileReadBytes) {
      // Trim lines until within maxFileReadBytes
      const kept: string[] = [];
      let bytes = 0;
      for (const line of selectedLines) {
        const lineBytes = Buffer.byteLength(line, 'utf8') + 1;
        if (bytes + lineBytes > config.maxFileReadBytes) {
          byteTruncated = true;
          break;
        }
        kept.push(line);
        bytes += lineBytes;
      }
      joined = kept.join('\n');
    }

    const actualReturnedCount = joined.length === 0 && selectedLines.length === 0 ? 0 : joined.split('\n').length;
    const actualEndLine = actualReturnedCount > 0 ? startLine + actualReturnedCount - 1 : startLine;
    const numberedContent = joined
      .split('\n')
      .map((line, idx) => `${startLine + idx}: ${line}`)
      .join('\n');

    return {
      path: targetPath,
      relativePath: this.toDisplayRelative(targetPath),
      sizeBytes: stat.size,
      lineEnding,
      totalLines,
      startLine,
      endLine: actualEndLine,
      hasMore: actualEndLine < totalLines || byteTruncated,
      numberedContent,
      content: joined,
    };
  }

  searchFiles(
    params: {
      query: string;
      path?: string;
      mode?: 'content' | 'filename';
      is_regex?: boolean;
      case_sensitive?: boolean;
      include_glob?: string;
      exclude_glob?: string;
      context_lines?: number;
      max_results?: number;
    },
    effectiveMode: PermissionMode,
  ) {
    if (!params.query || params.query.length === 0) {
      throw new Error('Search query must not be empty.');
    }

    const rootDir = this.pathGuard.resolveAllowedPath(params.path, effectiveMode, 'read');
    const stat = fs.statSync(rootDir);
    const searchMode = params.mode ?? 'content';
    const caseSensitive = Boolean(params.case_sensitive);
    const contextLines = Math.max(0, Math.min(params.context_lines ?? 2, 5));
    const maxResults = Math.max(1, Math.min(params.max_results ?? 50, 200));

    let matcher: RegExp;
    if (params.is_regex) {
      matcher = new RegExp(params.query, caseSensitive ? '' : 'i');
    } else {
      const escaped = params.query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      matcher = new RegExp(escaped, caseSensitive ? '' : 'i');
    }

    const matches: Array<{
      file: string;
      relativePath: string;
      line?: number;
      column?: number;
      matchText?: string;
      contextBefore?: string[];
      contextAfter?: string[];
    }> = [];
    let filesScanned = 0;
    let truncated = false;
    const maxFileSizeForSearch = 5 * 1024 * 1024;

    const inspectFile = (fullPath: string) => {
      if (truncated) return;
      if (!this.pathGuard.isSafeTraversalEntry(fullPath, effectiveMode)) {
        return;
      }

      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/') || path.basename(fullPath);
      const fileName = path.basename(fullPath);

      if (params.include_glob && !matchesGlob(relPath, fileName, params.include_glob)) {
        return;
      }
      if (params.exclude_glob && matchesGlob(relPath, fileName, params.exclude_glob)) {
        return;
      }

      filesScanned++;

      if (searchMode === 'filename') {
        const hit =
          matcher.test(fileName) ||
          matcher.test(relPath) ||
          matchesGlob(relPath, fileName, params.query);
        if (hit) {
          matches.push({
            file: fullPath,
            relativePath: this.toDisplayRelative(fullPath),
          });
          if (matches.length >= maxResults) {
            truncated = true;
          }
        }
        return;
      }

      let fileStat: fs.Stats;
      try {
        fileStat = fs.statSync(fullPath);
      } catch {
        return;
      }
      if (!fileStat.isFile() || fileStat.size > maxFileSizeForSearch) {
        return;
      }

      let buf: Buffer;
      try {
        buf = fs.readFileSync(fullPath);
      } catch {
        return;
      }
      if (isLikelyBinaryBuffer(buf)) {
        return;
      }

      const lines = normalizeToLf(buf.toString('utf8')).split('\n');
      for (let i = 0; i < lines.length; i++) {
        const lineText = lines[i];
        const m = matcher.exec(lineText);
        if (m) {
          matches.push({
            file: fullPath,
            relativePath: this.toDisplayRelative(fullPath),
            line: i + 1,
            column: (m.index ?? 0) + 1,
            matchText: lineText.slice(0, 500),
            contextBefore:
              contextLines > 0 ? lines.slice(Math.max(0, i - contextLines), i) : undefined,
            contextAfter:
              contextLines > 0 ? lines.slice(i + 1, Math.min(lines.length, i + 1 + contextLines)) : undefined,
          });
          if (matches.length >= maxResults) {
            truncated = true;
            return;
          }
        }
      }
    };

    const walk = (dir: string) => {
      if (truncated) return;
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }

      for (const entry of entries) {
        if (truncated) return;
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (DEFAULT_IGNORED_DIRS.has(entry.name)) {
            continue;
          }
          if (!this.pathGuard.isSafeTraversalEntry(fullPath, effectiveMode)) {
            continue;
          }
          walk(fullPath);
        } else if (entry.isFile() || entry.isSymbolicLink()) {
          try {
            const st = fs.statSync(fullPath);
            if (st.isFile()) {
              inspectFile(fullPath);
            }
          } catch {
            // Broken symlink or inaccessible file
          }
        }
      }
    };

    if (stat.isFile()) {
      inspectFile(rootDir);
    } else {
      walk(rootDir);
    }

    return {
      root: rootDir,
      mode: searchMode,
      query: params.query,
      filesScanned,
      matchCount: matches.length,
      truncated,
      matches,
    };
  }

  writeFile(
    params: {
      path: string;
      content: string;
      mode?: 'overwrite' | 'create_only' | 'append';
      line_ending?: 'auto' | 'lf' | 'crlf';
    },
    effectiveMode: PermissionMode,
    auth: AuthContext,
  ) {
    const targetPath = this.pathGuard.resolveAllowedPath(params.path, effectiveMode, 'write');
    const writeMode = params.mode ?? 'overwrite';
    const exists = fs.existsSync(targetPath);

    if (exists && fs.statSync(targetPath).isDirectory()) {
      throw new Error(`Target path "${targetPath}" is a directory.`);
    }
    if (writeMode === 'create_only' && exists) {
      throw new Error(`File "${targetPath}" already exists and mode is "create_only".`);
    }

    const parentDir = path.dirname(targetPath);
    this.pathGuard.resolveAllowedPath(parentDir, effectiveMode, 'write');
    fs.mkdirSync(parentDir, { recursive: true });

    let existingText = '';
    let hasBom = false;
    let targetEnding: 'lf' | 'crlf' =
      params.line_ending === 'crlf'
        ? 'crlf'
        : params.line_ending === 'lf'
          ? 'lf'
          : process.platform === 'win32'
            ? 'crlf'
            : 'lf';

    if (exists) {
      existingText = fs.readFileSync(targetPath, 'utf8');
      if (existingText.charCodeAt(0) === 0xfeff) {
        hasBom = true;
        existingText = existingText.slice(1);
      }
      if (!params.line_ending || params.line_ending === 'auto') {
        targetEnding = detectLineEnding(existingText);
      }
    }

    const incomingLf = normalizeToLf(params.content);
    const finalLf = writeMode === 'append' ? normalizeToLf(existingText) + incomingLf : incomingLf;
    const finalContent = (hasBom ? '\ufeff' : '') + applyLineEnding(finalLf, targetEnding);

    writeTextFileAtomic(targetPath, finalContent);

    this.auditLogger.log({
      actor: auth.subject,
      clientId: auth.clientId,
      action: 'file.write',
      target: targetPath,
      allowed: true,
      effectiveMode,
      detail: `mode=${writeMode} bytes=${Buffer.byteLength(finalContent, 'utf8')}`,
    });

    return {
      path: targetPath,
      relativePath: this.toDisplayRelative(targetPath),
      mode: writeMode,
      created: !exists,
      lineEnding: targetEnding,
      bytesWritten: Buffer.byteLength(finalContent, 'utf8'),
    };
  }

  editFile(
    params: {
      path: string;
      edits: Array<{
        old_text: string;
        new_text: string;
        replace_all?: boolean;
      }>;
      dry_run?: boolean;
    },
    effectiveMode: PermissionMode,
    auth: AuthContext,
  ) {
    if (!Array.isArray(params.edits) || params.edits.length === 0) {
      throw new Error('edits must be a non-empty array.');
    }

    const targetPath = this.pathGuard.resolveAllowedPath(params.path, effectiveMode, 'write');
    if (!fs.existsSync(targetPath)) {
      throw new Error(`File "${targetPath}" does not exist.`);
    }
    const rawBuf = fs.readFileSync(targetPath);
    if (isLikelyBinaryBuffer(rawBuf)) {
      throw new Error(`File "${targetPath}" is binary and cannot be edited as text.`);
    }

    let rawText = rawBuf.toString('utf8');
    let hasBom = false;
    if (rawText.charCodeAt(0) === 0xfeff) {
      hasBom = true;
      rawText = rawText.slice(1);
    }

    const originalLineEnding = detectLineEnding(rawText);
    const originalLf = normalizeToLf(rawText);
    let currentLf = originalLf;
    let totalReplacements = 0;

    for (let i = 0; i < params.edits.length; i++) {
      const edit = params.edits[i];
      if (!edit.old_text || edit.old_text.length === 0) {
        throw new Error(`Edit #${i + 1}: old_text must not be empty.`);
      }

      const oldLf = normalizeToLf(edit.old_text);
      const newLf = normalizeToLf(edit.new_text);

      // Find all occurrences and their line numbers
      const indices: number[] = [];
      let searchPos = 0;
      while (true) {
        const found = currentLf.indexOf(oldLf, searchPos);
        if (found === -1) break;
        indices.push(found);
        searchPos = found + oldLf.length;
      }

      if (indices.length === 0) {
        throw new Error(
          `Edit #${i + 1}: old_text was not found in "${this.toDisplayRelative(targetPath)}". ` +
            `Read the file first to verify exact text and indentation.`,
        );
      }

      if (indices.length > 1 && !edit.replace_all) {
        const lineNumbers = indices.map((idx) => currentLf.slice(0, idx).split('\n').length);
        throw new Error(
          `Edit #${i + 1}: old_text matched ${indices.length} times (at lines ${lineNumbers.join(', ')}). ` +
            `Provide more surrounding context to make it unique, or set replace_all=true.`,
        );
      }

      if (edit.replace_all) {
        currentLf = currentLf.split(oldLf).join(newLf);
        totalReplacements += indices.length;
      } else {
        const idx = indices[0];
        currentLf = currentLf.slice(0, idx) + newLf + currentLf.slice(idx + oldLf.length);
        totalReplacements += 1;
      }
    }

    const diff = buildCompactDiff(originalLf, currentLf, targetPath);
    const dryRun = Boolean(params.dry_run);

    if (!dryRun) {
      const restored = (hasBom ? '\ufeff' : '') + applyLineEnding(currentLf, originalLineEnding);
      writeTextFileAtomic(targetPath, restored);
      this.auditLogger.log({
        actor: auth.subject,
        clientId: auth.clientId,
        action: 'file.edit',
        target: targetPath,
        allowed: true,
        effectiveMode,
        detail: `edits=${params.edits.length} replacements=${totalReplacements}`,
      });
    }

    return {
      path: targetPath,
      relativePath: this.toDisplayRelative(targetPath),
      editsApplied: params.edits.length,
      totalReplacements,
      lineEnding: originalLineEnding,
      dryRun,
      diff,
    };
  }

  movePath(
    params: {
      source_path: string;
      destination_path: string;
      overwrite?: boolean;
    },
    effectiveMode: PermissionMode,
    auth: AuthContext,
  ) {
    const src = this.pathGuard.resolveAllowedPath(params.source_path, effectiveMode, 'write');
    const dst = this.pathGuard.resolveAllowedPath(params.destination_path, effectiveMode, 'write');

    if (!fs.existsSync(src)) {
      throw new Error(`Source path "${src}" does not exist.`);
    }
    if (fs.existsSync(dst) && !params.overwrite) {
      throw new Error(`Destination path "${dst}" already exists. Set overwrite=true to replace it.`);
    }

    const allowedRoots = this.pathGuard.getCanonicalAllowedWorkspaces();
    if (allowedRoots.some((root) => isInsideDir(root, src) && isInsideDir(src, root))) {
      throw new PermissionDeniedError('Refusing to move a configured workspace root directory.');
    }

    fs.mkdirSync(path.dirname(dst), { recursive: true });
    if (fs.existsSync(dst) && params.overwrite) {
      fs.rmSync(dst, { recursive: true, force: true });
    }
    fs.renameSync(src, dst);

    this.auditLogger.log({
      actor: auth.subject,
      clientId: auth.clientId,
      action: 'file.move',
      target: `${src} -> ${dst}`,
      allowed: true,
      effectiveMode,
    });

    return {
      sourcePath: src,
      destinationPath: dst,
      relativeDestination: this.toDisplayRelative(dst),
    };
  }

  deletePath(
    params: {
      path: string;
      recursive?: boolean;
    },
    effectiveMode: PermissionMode,
    auth: AuthContext,
  ) {
    const target = this.pathGuard.resolveAllowedPath(params.path, effectiveMode, 'write');
    if (!fs.existsSync(target)) {
      throw new Error(`Path "${target}" does not exist.`);
    }

    const allowedRoots = this.pathGuard.getCanonicalAllowedWorkspaces();
    if (allowedRoots.some((root) => isInsideDir(root, target) && isInsideDir(target, root))) {
      throw new PermissionDeniedError('Refusing to delete a configured workspace root directory.');
    }

    const stat = fs.lstatSync(target);
    if (stat.isDirectory() && !params.recursive) {
      const children = fs.readdirSync(target);
      if (children.length > 0) {
        throw new Error(
          `Directory "${target}" is not empty. Set recursive=true to delete it and its contents.`,
        );
      }
      fs.rmdirSync(target);
    } else {
      fs.rmSync(target, { recursive: Boolean(params.recursive), force: false });
    }

    this.auditLogger.log({
      actor: auth.subject,
      clientId: auth.clientId,
      action: 'file.delete',
      target,
      allowed: true,
      effectiveMode,
      detail: `recursive=${Boolean(params.recursive)}`,
    });

    return {
      deletedPath: target,
      relativePath: this.toDisplayRelative(target),
      wasDirectory: stat.isDirectory(),
    };
  }
}
