import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigManager } from '../src/config/config-manager.js';
import { AuditLogger } from '../src/security/audit-logger.js';
import { PathGuard } from '../src/security/path-guard.js';
import { JobManager } from '../src/tools/job-manager.js';
import { AuthContext, PermissionDeniedError } from '../src/types.js';

describe('JobManager (Long-Running Background Jobs & Process Tree Cancel)', () => {
  let tmpRoot: string;
  let dataDir: string;
  let workspaceDir: string;
  let configManager: ConfigManager;
  let pathGuard: PathGuard;
  let auditLogger: AuditLogger;
  let jobManager: JobManager;

  const auth: AuthContext = {
    subject: 'oauth:tester',
    clientId: 'tester',
    tokenId: 'tok-1',
    authType: 'oauth',
    maxMode: 'follow_server',
    scopes: ['mcp:read', 'mcp:write', 'mcp:exec'],
  };

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-job-test-'));
    dataDir = path.join(tmpRoot, 'data');
    workspaceDir = path.join(tmpRoot, 'ws');
    fs.mkdirSync(workspaceDir, { recursive: true });

    configManager = new ConfigManager(dataDir, { workspaceRoot: workspaceDir });
    configManager.setMode('workspace_exec');
    auditLogger = new AuditLogger(dataDir);
    pathGuard = new PathGuard({ getConfig: () => configManager.getConfig(), dataDir });
    jobManager = new JobManager({ dataDir, configManager, pathGuard, auditLogger });
  });

  afterEach(async () => {
    await jobManager.cancelAllRunning();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('runs a fast command synchronously within wait_ms and captures UTF-8 output', async () => {
    const res = await jobManager.runCommand(
      {
        command: 'node -e "console.log(\'hello-utf8-你好\')"',
        wait_ms: 10000,
        label: 'quick-echo',
      },
      'workspace_exec',
      auth,
    );

    expect(res.jobId).toMatch(/^job-\d{8}-\d{6}-[0-9a-f]{4}$/);
    expect(res.status).toBe('completed');
    expect(res.exitCode).toBe(0);
    expect(res.output).toContain('hello-utf8-你好');
  });

  it('transitions a long command into background, streams incremental logs by offset, and allows reading after mode drops to workspace', async () => {
    const scriptPath = path.join(workspaceDir, 'long-task.mjs');
    fs.writeFileSync(
      scriptPath,
      [
        'console.log("STEP_1");',
        'setTimeout(() => { console.log("STEP_2"); }, 700);',
        'setTimeout(() => { console.log("STEP_3_DONE"); process.exit(0); }, 1500);',
      ].join('\n'),
      'utf8',
    );

    const started = await jobManager.runCommand(
      {
        command: `node "${scriptPath}"`,
        wait_ms: 200,
        label: 'multi-step-build',
      },
      'workspace_exec',
      auth,
    );

    expect(started.status).toBe('running');
    expect(started.jobId).toBeTruthy();

    // Even if server permission reverts to daily 'workspace' mode, querying job progress MUST still work,
    // while launching new commands is blocked!
    configManager.setMode('workspace');
    await expect(
      jobManager.runCommand({ command: 'node -v' }, 'workspace', auth),
    ).rejects.toThrow(PermissionDeniedError);

    let offset = 0;
    let combined = '';
    let finalStatus = started.status;

    for (let attempt = 0; attempt < 25; attempt++) {
      const poll = await jobManager.getJob({
        job_id: started.jobId,
        offset,
        wait_ms: 500,
      });
      combined += poll.output;
      offset = poll.nextOffset;
      finalStatus = poll.status;
      if (finalStatus !== 'running') break;
    }

    expect(finalStatus).toBe('completed');
    expect(combined).toContain('STEP_1');
    expect(combined).toContain('STEP_2');
    expect(combined).toContain('STEP_3_DONE');

    const jobs = jobManager.listJobs({ limit: 10 });
    expect(jobs.some((j) => j.jobId === started.jobId && j.status === 'completed')).toBe(true);
  });

  it('cancels a running long task cleanly via cancelJob', async () => {
    const scriptPath = path.join(workspaceDir, 'sleeper.mjs');
    fs.writeFileSync(
      scriptPath,
      'console.log("STARTED_SLEEP"); setInterval(() => {}, 1000);\n',
      'utf8',
    );

    const started = await jobManager.runCommand(
      {
        command: `node "${scriptPath}"`,
        wait_ms: 250,
      },
      'workspace_exec',
      auth,
    );

    expect(started.status).toBe('running');

    const cancelled = await jobManager.cancelJob(started.jobId, 'workspace_exec', auth);
    expect(cancelled.status).toBe('cancelled');
    expect(jobManager.getRunningCount()).toBe(0);
  });

  it('marks stale running jobs as interrupted on server restart while preserving logs', async () => {
    const fakeJobId = 'job-20261216-010203-abcd';
    const jobDir = path.join(dataDir, 'jobs', fakeJobId);
    fs.mkdirSync(jobDir, { recursive: true });
    fs.writeFileSync(path.join(jobDir, 'output.log'), 'partial build output\n', 'utf8');
    fs.writeFileSync(
      path.join(jobDir, 'job.json'),
      JSON.stringify({
        jobId: fakeJobId,
        command: 'npm run build',
        cwd: workspaceDir,
        shell: 'powershell',
        status: 'running',
        pid: 999999,
        startedAt: new Date().toISOString(),
        logBytes: 21,
        truncated: false,
        createdBy: 'oauth:tester',
      }),
      'utf8',
    );

    const recoveredManager = new JobManager({ dataDir, configManager, pathGuard, auditLogger });
    const recovered = await recoveredManager.getJob({ job_id: fakeJobId });
    expect(recovered.status).toBe('interrupted');
    expect(recovered.output).toContain('partial build output');
  });
});
