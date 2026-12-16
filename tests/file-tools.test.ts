import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigManager } from '../src/config/config-manager.js';
import { AuditLogger } from '../src/security/audit-logger.js';
import { PathGuard } from '../src/security/path-guard.js';
import { FileToolsService } from '../src/tools/file-tools.js';
import { AuthContext } from '../src/types.js';

describe('FileToolsService (Cross-Platform Read/Search/Edit)', () => {
  let tmpRoot: string;
  let dataDir: string;
  let workspaceDir: string;
  let fileTools: FileToolsService;

  const auth: AuthContext = {
    subject: 'test-user',
    clientId: 'test-client',
    tokenId: 'tok-1',
    authType: 'pat',
    maxMode: 'follow_server',
    scopes: ['mcp:read', 'mcp:write'],
  };

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-ft-test-'));
    dataDir = path.join(tmpRoot, 'data');
    workspaceDir = path.join(tmpRoot, 'ws');
    fs.mkdirSync(path.join(workspaceDir, 'src'), { recursive: true });

    fs.writeFileSync(
      path.join(workspaceDir, 'src', 'app.ts'),
      'export function greet(name: string) {\n  return `Hello ${name}`;\n}\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(workspaceDir, 'windows-crlf.txt'),
      'line one\r\nline two\r\nline three\r\n',
      'utf8',
    );
    fs.writeFileSync(path.join(workspaceDir, 'binary.bin'), Buffer.from([0x89, 0x50, 0x00, 0x47]));

    const configManager = new ConfigManager(dataDir, { workspaceRoot: workspaceDir });
    const auditLogger = new AuditLogger(dataDir);
    const pathGuard = new PathGuard({ getConfig: () => configManager.getConfig(), dataDir });
    fileTools = new FileToolsService({ configManager, pathGuard, auditLogger });
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('lists directory entries recursively and filters by glob', () => {
    const res = fileTools.listDirectory({ recursive: true, pattern: '*.ts' }, 'workspace');
    expect(res.entries.map((e) => e.relativePath)).toEqual(['src/app.ts']);
  });

  it('reads line ranges and rejects binary files', () => {
    const read = fileTools.readFile({ path: 'src/app.ts', start_line: 2, end_line: 3 }, 'read_only');
    expect(read.startLine).toBe(2);
    expect(read.endLine).toBe(3);
    expect(read.text).toContain('return `Hello ${name}`;');
    expect('content' in read).toBe(false);

    expect(() => fileTools.readFile({ path: 'binary.bin' }, 'read_only')).toThrow(/binary/i);
  });

  it('searches by content regex and by filename', () => {
    const contentHit = fileTools.searchFiles(
      { query: 'function\\s+greet', is_regex: true, include_glob: '*.ts', context_lines: 1 },
      'read_only',
    );
    expect(contentHit.matchCount).toBe(1);
    expect(contentHit.matches[0].line).toBe(1);
    expect(contentHit.matches[0].contextAfter?.[0]).toContain('return');

    const nameHit = fileTools.searchFiles({ query: '*crlf*', mode: 'filename' }, 'read_only');
    expect(nameHit.matchCount).toBe(1);
    expect(nameHit.matches[0].relativePath).toBe('windows-crlf.txt');
  });

  it('edits Windows CRLF files with LF input and preserves original CRLF line endings', () => {
    const res = fileTools.editFile(
      {
        path: 'windows-crlf.txt',
        edits: [{ old_text: 'line one\nline two', new_text: 'line 1\nline 2' }],
      },
      'workspace',
      auth,
    );
    expect(res.lineEnding).toBe('crlf');
    expect(res.totalReplacements).toBe(1);
    expect(res.diff).toContain('-line one');
    expect(res.diff).toContain('+line 1');

    const rawAfter = fs.readFileSync(path.join(workspaceDir, 'windows-crlf.txt'), 'utf8');
    expect(rawAfter).toBe('line 1\r\nline 2\r\nline three\r\n');
  });

  it('writes, moves, and deletes files cleanly', () => {
    const written = fileTools.writeFile(
      { path: 'notes/todo.md', content: '# Todo\n- test\n', mode: 'create_only', line_ending: 'lf' },
      'workspace',
      auth,
    );
    expect(written.created).toBe(true);

    expect(() =>
      fileTools.writeFile({ path: 'notes/todo.md', content: 'dup', mode: 'create_only' }, 'workspace', auth),
    ).toThrow(/already exists/i);

    fileTools.movePath({ source_path: 'notes/todo.md', destination_path: 'notes/done.md' }, 'workspace', auth);
    expect(fs.existsSync(path.join(workspaceDir, 'notes', 'done.md'))).toBe(true);

    fileTools.deletePath({ path: 'notes', recursive: true }, 'workspace', auth);
    expect(fs.existsSync(path.join(workspaceDir, 'notes'))).toBe(false);
  });
});
