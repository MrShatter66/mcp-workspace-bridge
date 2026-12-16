import fs from 'node:fs';
import path from 'node:path';
import { ensureSecureDir } from '../config/paths.js';
import { AuditEntry } from '../types.js';

export class AuditLogger {
  readonly auditPath: string;

  constructor(dataDir: string) {
    ensureSecureDir(dataDir);
    this.auditPath = path.join(dataDir, 'audit.jsonl');
  }

  log(entry: Omit<AuditEntry, 'timestamp'>): void {
    const full: AuditEntry = {
      timestamp: new Date().toISOString(),
      ...entry,
    };
    const line = JSON.stringify(full) + '\n';
    try {
      fs.appendFileSync(this.auditPath, line, { encoding: 'utf8', mode: 0o600 });
    } catch {
      // Do not crash tool execution on audit I/O errors
    }
  }

  readRecent(limit = 100): AuditEntry[] {
    if (!fs.existsSync(this.auditPath)) {
      return [];
    }
    const content = fs.readFileSync(this.auditPath, 'utf8');
    const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const slice = lines.slice(-Math.max(1, Math.min(limit, 1000)));
    const results: AuditEntry[] = [];
    for (const line of slice) {
      try {
        results.push(JSON.parse(line) as AuditEntry);
      } catch {
        // Ignore malformed lines
      }
    }
    return results.reverse();
  }
}
