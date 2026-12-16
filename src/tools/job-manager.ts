import { ChildProcess, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { ConfigManager } from '../config/config-manager.js';
import { ensureSecureDir, writeFileAtomicSecure } from '../config/paths.js';
import { AuditLogger } from '../security/audit-logger.js';
import { PathGuard } from '../security/path-guard.js';
import { canExecuteCommands, validateCommandAllowed } from '../security/permission-engine.js';
import { AuthContext, JobRecord, JobStatus, PermissionDeniedError, PermissionMode } from '../types.js';

interface RunningJobState {
  record: JobRecord;
  child: ChildProcess;
  logPath: string;
  metaPath: string;
  timeoutHandle?: NodeJS.Timeout;
  logStream: fs.WriteStream;
  cancelling: boolean;
}

export type ShellChoice = 'auto' | 'powershell' | 'pwsh' | 'cmd' | 'zsh' | 'bash' | 'sh';

function formatJobId(): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  const datePart = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}`;
  const timePart = `${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  const rand = crypto.randomBytes(2).toString('hex');
  return `job-${datePart}-${timePart}-${rand}`;
}

function resolveShellInvocation(
  command: string,
  shellChoice: ShellChoice = 'auto',
): { executable: string; args: string[]; shellLabel: string; detached: boolean } {
  if (process.platform === 'win32') {
    if (shellChoice === 'cmd') {
      return {
        executable: process.env.ComSpec || 'cmd.exe',
        args: ['/d', '/s', '/c', command],
        shellLabel: 'cmd',
        detached: false,
      };
    }

    const psExe = shellChoice === 'pwsh' ? 'pwsh.exe' : 'powershell.exe';
    const utf8Prefix =
      '$OutputEncoding = [Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ';
    return {
      executable: psExe,
      args: ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', `${utf8Prefix}${command}`],
      shellLabel: shellChoice === 'pwsh' ? 'pwsh' : 'powershell',
      detached: false,
    };
  }

  // macOS & Linux
  let shellBin: string;
  if (shellChoice === 'zsh') {
    shellBin = '/bin/zsh';
  } else if (shellChoice === 'bash') {
    shellBin = '/bin/bash';
  } else if (shellChoice === 'sh') {
    shellBin = '/bin/sh';
  } else {
    shellBin = process.env.SHELL || (process.platform === 'darwin' ? '/bin/zsh' : '/bin/bash');
  }

  const flag = path.basename(shellBin) === 'sh' ? '-c' : '-lc';
  return {
    executable: shellBin,
    args: [flag, command],
    shellLabel: path.basename(shellBin),
    detached: true,
  };
}

function buildSanitizedEnv(extraEnv?: Record<string, string>): NodeJS.ProcessEnv {
  const clean: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (k.toUpperCase().startsWith('MCP_BRIDGE_')) {
      continue;
    }
    clean[k] = v;
  }
  clean.CI = clean.CI ?? 'true';
  clean.NO_COLOR = clean.NO_COLOR ?? '1';
  clean.FORCE_COLOR = clean.FORCE_COLOR ?? '0';

  if (extraEnv) {
    for (const [k, v] of Object.entries(extraEnv)) {
      if (!k.toUpperCase().startsWith('MCP_BRIDGE_')) {
        clean[k] = v;
      }
    }
  }
  return clean;
}

function killProcessTree(pid: number): Promise<void> {
  return new Promise((resolve) => {
    if (!pid || pid <= 0) {
      resolve();
      return;
    }

    if (process.platform === 'win32') {
      const killer = spawn('taskkill', ['/PID', String(pid), '/T', '/F'], {
        windowsHide: true,
        stdio: 'ignore',
      });
      killer.on('exit', () => resolve());
      killer.on('error', () => {
        try {
          process.kill(pid, 'SIGKILL');
        } catch {
          // Process may have already exited
        }
        resolve();
      });
      return;
    }

    // POSIX (macOS / Linux): kill entire detached process group (-pid)
    try {
      process.kill(-pid, 'SIGTERM');
    } catch {
      try {
        process.kill(pid, 'SIGTERM');
      } catch {
        resolve();
        return;
      }
    }

    const timer = setTimeout(() => {
      try {
        process.kill(-pid, 'SIGKILL');
      } catch {
        try {
          process.kill(pid, 'SIGKILL');
        } catch {
          // Already dead
        }
      }
      resolve();
    }, 3000);
    timer.unref();

    // Poll briefly so we resolve early once process exits
    const poll = setInterval(() => {
      try {
        process.kill(pid, 0);
      } catch {
        clearTimeout(timer);
        clearInterval(poll);
        resolve();
      }
    }, 150);
    poll.unref();
  });
}

export class JobManager {
  readonly jobsDir: string;
  private readonly configManager: ConfigManager;
  private readonly pathGuard: PathGuard;
  private readonly auditLogger: AuditLogger;
  private readonly running = new Map<string, RunningJobState>();
  private readonly events = new EventEmitter();

  constructor(deps: {
    dataDir: string;
    configManager: ConfigManager;
    pathGuard: PathGuard;
    auditLogger: AuditLogger;
  }) {
    this.configManager = deps.configManager;
    this.pathGuard = deps.pathGuard;
    this.auditLogger = deps.auditLogger;
    this.jobsDir = path.join(path.resolve(deps.dataDir), 'jobs');
    ensureSecureDir(this.jobsDir);
    this.events.setMaxListeners(100);
    this.recoverInterruptedJobs();
  }

  private getJobPaths(jobId: string): { dir: string; metaPath: string; logPath: string } {
    if (!/^[a-zA-Z0-9_-]+$/.test(jobId)) {
      throw new Error(`Invalid job_id format: "${jobId}".`);
    }
    const dir = path.join(this.jobsDir, jobId);
    return {
      dir,
      metaPath: path.join(dir, 'job.json'),
      logPath: path.join(dir, 'output.log'),
    };
  }

  private persistMeta(metaPath: string, record: JobRecord): void {
    writeFileAtomicSecure(metaPath, JSON.stringify(record, null, 2) + '\n');
  }

  private recoverInterruptedJobs(): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(this.jobsDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const metaPath = path.join(this.jobsDir, entry.name, 'job.json');
      if (!fs.existsSync(metaPath)) continue;
      try {
        const record = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as JobRecord;
        if (record.status === 'running') {
          record.status = 'interrupted';
          record.endedAt = new Date().toISOString();
          record.note =
            'MCP server restarted before this job finished; partial logs captured prior to restart are still available.';
          this.persistMeta(metaPath, record);
        }
      } catch {
        // Ignore corrupt job metadata
      }
    }
  }

  getRunningCount(): number {
    return this.running.size;
  }

  private readLogRange(
    logPath: string,
    options: { offset?: number; maxBytes?: number; tailLines?: number },
  ): {
    output: string;
    offset: number;
    nextOffset: number;
    totalLogBytes: number;
    hasMoreOutput: boolean;
  } {
    if (!fs.existsSync(logPath)) {
      return {
        output: '',
        offset: options.offset ?? 0,
        nextOffset: 0,
        totalLogBytes: 0,
        hasMoreOutput: false,
      };
    }

    const stat = fs.statSync(logPath);
    const totalLogBytes = stat.size;

    if (options.offset !== undefined) {
      const start = Math.max(0, Math.min(options.offset, totalLogBytes));
      const maxBytes = Math.max(256, Math.min(options.maxBytes ?? 65536, 262144));
      const toRead = Math.min(maxBytes, totalLogBytes - start);
      if (toRead <= 0) {
        return {
          output: '',
          offset: start,
          nextOffset: start,
          totalLogBytes,
          hasMoreOutput: false,
        };
      }
      const fd = fs.openSync(logPath, 'r');
      try {
        const buf = Buffer.alloc(toRead);
        const bytesRead = fs.readSync(fd, buf, 0, toRead, start);
        const nextOffset = start + bytesRead;
        return {
          output: buf.subarray(0, bytesRead).toString('utf8'),
          offset: start,
          nextOffset,
          totalLogBytes,
          hasMoreOutput: nextOffset < totalLogBytes,
        };
      } finally {
        fs.closeSync(fd);
      }
    }

    // Tail mode: read up to last 256 KB from disk and slice last tailLines lines
    const tailWindow = Math.min(totalLogBytes, 262144);
    const readStart = totalLogBytes - tailWindow;
    const fd = fs.openSync(logPath, 'r');
    let text = '';
    try {
      const buf = Buffer.alloc(tailWindow);
      const bytesRead = fs.readSync(fd, buf, 0, tailWindow, readStart);
      text = buf.subarray(0, bytesRead).toString('utf8');
    } finally {
      fs.closeSync(fd);
    }

    const tailLines = Math.max(1, Math.min(options.tailLines ?? 120, 1000));
    const lines = text.split(/\r?\n/);
    const sliced = lines.length > tailLines ? lines.slice(-tailLines).join('\n') : text;
    return {
      output: sliced,
      offset: readStart,
      nextOffset: totalLogBytes,
      totalLogBytes,
      hasMoreOutput: false,
    };
  }

  private waitForExitOrTimeout(jobId: string, waitMs: number): Promise<void> {
    if (waitMs <= 0 || !this.running.has(jobId)) {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      const onExit = () => {
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(() => {
        this.events.off(`exit:${jobId}`, onExit);
        resolve();
      }, waitMs);
      timer.unref();
      this.events.once(`exit:${jobId}`, onExit);
    });
  }

  private waitForOutputOrExit(jobId: string, waitMs: number): Promise<void> {
    if (waitMs <= 0 || !this.running.has(jobId)) {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      const finish = () => {
        clearTimeout(timer);
        this.events.off(`exit:${jobId}`, finish);
        this.events.off(`output:${jobId}`, finish);
        resolve();
      };
      const timer = setTimeout(finish, waitMs);
      timer.unref();
      this.events.once(`exit:${jobId}`, finish);
      this.events.once(`output:${jobId}`, finish);
    });
  }

  async runCommand(
    params: {
      command: string;
      cwd?: string;
      shell?: ShellChoice;
      env?: Record<string, string>;
      wait_ms?: number;
      timeout_ms?: number;
      label?: string;
    },
    effectiveMode: PermissionMode,
    auth: AuthContext,
  ) {
    const config = this.configManager.getConfig();
    validateCommandAllowed(params.command, config, effectiveMode);

    if (this.running.size >= config.maxConcurrentJobs) {
      throw new Error(
        `Maximum concurrent jobs limit (${config.maxConcurrentJobs}) reached. Wait for or cancel an active job first.`,
      );
    }

    const cwd = this.pathGuard.resolveAllowedPath(params.cwd, effectiveMode, 'exec_cwd');
    if (!fs.existsSync(cwd) || !fs.statSync(cwd).isDirectory()) {
      throw new Error(`Working directory "${cwd}" does not exist or is not a directory.`);
    }

    const jobId = formatJobId();
    const { dir, metaPath, logPath } = this.getJobPaths(jobId);
    ensureSecureDir(dir);
    fs.writeFileSync(logPath, '', { encoding: 'utf8', mode: 0o600 });

    const invocation = resolveShellInvocation(params.command, params.shell ?? 'auto');
    const startedAt = new Date().toISOString();
    const record: JobRecord = {
      jobId,
      label: params.label?.trim() || undefined,
      command: params.command,
      cwd,
      shell: invocation.shellLabel,
      status: 'running',
      startedAt,
      logBytes: 0,
      truncated: false,
      createdBy: auth.subject,
    };

    const logStream = fs.createWriteStream(logPath, { flags: 'a', encoding: 'utf8' });

    const child = spawn(invocation.executable, invocation.args, {
      cwd,
      env: buildSanitizedEnv(params.env),
      detached: invocation.detached,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    record.pid = child.pid;
    this.persistMeta(metaPath, record);

    const state: RunningJobState = {
      record,
      child,
      logPath,
      metaPath,
      logStream,
      cancelling: false,
    };
    this.running.set(jobId, state);

    this.auditLogger.log({
      actor: auth.subject,
      clientId: auth.clientId,
      action: 'command.run',
      target: `${cwd} :: ${params.command.slice(0, 200)}`,
      allowed: true,
      effectiveMode,
      detail: `jobId=${jobId} pid=${child.pid ?? 'unknown'}`,
    });

    const appendChunk = (chunk: Buffer) => {
      if (state.record.truncated) {
        return;
      }
      if (state.record.logBytes + chunk.length > config.maxJobLogBytes) {
        const remaining = Math.max(0, config.maxJobLogBytes - state.record.logBytes);
        if (remaining > 0) {
          logStream.write(chunk.subarray(0, remaining));
          state.record.logBytes += remaining;
        }
        const notice = Buffer.from('\n[mcp-workspace-bridge] Log size limit reached; further output truncated.\n');
        logStream.write(notice);
        state.record.logBytes += notice.length;
        state.record.truncated = true;
      } else {
        logStream.write(chunk);
        state.record.logBytes += chunk.length;
      }
      this.events.emit(`output:${jobId}`);
    };

    child.stdout?.on('data', appendChunk);
    child.stderr?.on('data', appendChunk);

    const timeoutMs = Math.max(5_000, Math.min(params.timeout_ms ?? 30 * 60_000, 4 * 3600_000));
    state.timeoutHandle = setTimeout(() => {
      if (state.record.status === 'running') {
        state.record.status = 'timed_out';
        state.record.note = `Job exceeded timeout of ${timeoutMs} ms and was terminated.`;
        this.persistMeta(metaPath, state.record);
        if (child.pid) {
          void killProcessTree(child.pid);
        }
      }
    }, timeoutMs);
    state.timeoutHandle.unref();

    const finalize = (exitCode: number | null, signal: NodeJS.Signals | null, errMessage?: string) => {
      if (state.timeoutHandle) {
        clearTimeout(state.timeoutHandle);
        state.timeoutHandle = undefined;
      }

      if (errMessage) {
        const errBuf = Buffer.from(`\n[spawn error] ${errMessage}\n`);
        logStream.write(errBuf);
        state.record.logBytes += errBuf.length;
      }

      if (state.cancelling) {
        state.record.status = 'cancelled';
      } else if (state.record.status === 'timed_out') {
        // Keep timed_out
      } else if (errMessage || (exitCode !== 0 && exitCode !== null) || signal) {
        state.record.status = 'failed';
      } else {
        state.record.status = 'completed';
      }

      state.record.exitCode = exitCode;
      state.record.signal = signal;
      state.record.endedAt = new Date().toISOString();

      logStream.end(() => {
        try {
          state.record.logBytes = fs.statSync(logPath).size;
        } catch {
          // Ignore
        }
        this.persistMeta(metaPath, state.record);
        this.running.delete(jobId);
        this.events.emit(`exit:${jobId}`);
      });
    };

    child.on('error', (err) => {
      finalize(-1, null, err.message);
    });
    child.on('close', (code, signal) => {
      finalize(code, signal);
    });

    const waitMs = Math.max(0, Math.min(params.wait_ms ?? 15_000, 45_000));
    await this.waitForExitOrTimeout(jobId, waitMs);

    const snapshot = this.getJobRecord(jobId)!;
    const logInfo = this.readLogRange(logPath, { tailLines: 120 });
    const elapsedMs =
      (snapshot.endedAt ? Date.parse(snapshot.endedAt) : Date.now()) - Date.parse(snapshot.startedAt);

    return {
      ...snapshot,
      elapsedMs,
      output: logInfo.output,
      nextOffset: logInfo.nextOffset,
      totalLogBytes: logInfo.totalLogBytes,
      message:
        snapshot.status === 'running'
          ? `Job ${jobId} is still running in the background. You can safely reconnect anytime and call get_job with job_id="${jobId}" (and optional offset=${logInfo.nextOffset}) to check progress.`
          : `Job ${jobId} finished with status "${snapshot.status}" (exitCode=${snapshot.exitCode}).`,
    };
  }

  getJobRecord(jobId: string): JobRecord | undefined {
    const active = this.running.get(jobId);
    if (active) {
      return { ...active.record };
    }
    try {
      const { metaPath } = this.getJobPaths(jobId);
      if (!fs.existsSync(metaPath)) return undefined;
      return JSON.parse(fs.readFileSync(metaPath, 'utf8')) as JobRecord;
    } catch {
      return undefined;
    }
  }

  async getJob(params: {
    job_id: string;
    offset?: number;
    max_bytes?: number;
    tail_lines?: number;
    wait_ms?: number;
  }) {
    const recordBefore = this.getJobRecord(params.job_id);
    if (!recordBefore) {
      throw new Error(`Job "${params.job_id}" not found. Call list_jobs to inspect known jobs.`);
    }

    const { logPath } = this.getJobPaths(params.job_id);
    const waitMs = Math.max(0, Math.min(params.wait_ms ?? 0, 25_000));

    if (recordBefore.status === 'running' && waitMs > 0) {
      const currentSize = fs.existsSync(logPath) ? fs.statSync(logPath).size : 0;
      const needsWait = params.offset === undefined || params.offset >= currentSize;
      if (needsWait) {
        await this.waitForOutputOrExit(params.job_id, waitMs);
      }
    }

    const record = this.getJobRecord(params.job_id)!;
    const logInfo = this.readLogRange(logPath, {
      offset: params.offset,
      maxBytes: params.max_bytes,
      tailLines: params.tail_lines,
    });
    const elapsedMs =
      (record.endedAt ? Date.parse(record.endedAt) : Date.now()) - Date.parse(record.startedAt);

    return {
      ...record,
      elapsedMs,
      output: logInfo.output,
      offset: logInfo.offset,
      nextOffset: logInfo.nextOffset,
      totalLogBytes: logInfo.totalLogBytes,
      hasMoreOutput: logInfo.hasMoreOutput,
    };
  }

  listJobs(params?: { status?: JobStatus; limit?: number }): JobRecord[] {
    const limit = Math.max(1, Math.min(params?.limit ?? 30, 200));
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(this.jobsDir, { withFileTypes: true });
    } catch {
      return [];
    }

    const records: JobRecord[] = [];
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const rec = this.getJobRecord(entry.name);
      if (!rec) continue;
      if (params?.status && rec.status !== params.status) continue;
      records.push(rec);
    }

    records.sort((a, b) => Date.parse(b.startedAt) - Date.parse(a.startedAt));
    return records.slice(0, limit);
  }

  async cancelJob(
    jobId: string,
    effectiveMode: PermissionMode,
    auth: AuthContext,
  ): Promise<JobRecord> {
    if (!canExecuteCommands(effectiveMode)) {
      throw new PermissionDeniedError(
        `Cancelling jobs requires "workspace_exec" or "full_access" mode (current effective mode: "${effectiveMode}").`,
      );
    }

    const state = this.running.get(jobId);
    if (!state) {
      const existing = this.getJobRecord(jobId);
      if (!existing) {
        throw new Error(`Job "${jobId}" not found.`);
      }
      return existing;
    }

    state.cancelling = true;
    state.record.status = 'cancelled';
    this.persistMeta(state.metaPath, state.record);

    this.auditLogger.log({
      actor: auth.subject,
      clientId: auth.clientId,
      action: 'command.cancel',
      target: jobId,
      allowed: true,
      effectiveMode,
      detail: `pid=${state.record.pid ?? 'unknown'}`,
    });

    if (state.child.pid) {
      await killProcessTree(state.child.pid);
    }

    await this.waitForExitOrTimeout(jobId, 3000);
    return this.getJobRecord(jobId) ?? state.record;
  }

  async cancelAllRunning(): Promise<void> {
    const ids = Array.from(this.running.keys());
    for (const id of ids) {
      const state = this.running.get(id);
      if (state?.child.pid) {
        state.cancelling = true;
        await killProcessTree(state.child.pid);
      }
    }
  }
}
