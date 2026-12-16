import os from 'node:os';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { getRequiredAuthContext } from '../auth/request-context.js';
import { ConfigManager } from '../config/config-manager.js';
import { AuditLogger } from '../security/audit-logger.js';
import {
  computeEffectiveMode,
  describeModeCapabilities,
} from '../security/permission-engine.js';
import { AuthContext, PermissionDeniedError } from '../types.js';
import { FileToolsService } from './file-tools.js';
import { JobManager } from './job-manager.js';

export interface ToolRegistrationDeps {
  configManager: ConfigManager;
  fileTools: FileToolsService;
  jobManager: JobManager;
  auditLogger: AuditLogger;
  fallbackAuthContext?: AuthContext;
}

function sanitizePayloadForChatGptMcp(payload: unknown): unknown {
  if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
    const record = payload as Record<string, unknown>;
    if ('content' in record && !Array.isArray(record.content)) {
      const { content, ...rest } = record;
      return { ...rest, text: content };
    }
  }
  return payload;
}

function okResult(payload: unknown) {
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(sanitizePayloadForChatGptMcp(payload), null, 2),
      },
    ],
  };
}

function errorResult(err: unknown) {
  const message = err instanceof Error ? err.message : String(err);
  return {
    isError: true,
    content: [
      {
        type: 'text' as const,
        text: message,
      },
    ],
  };
}

export function registerWorkspaceTools(server: McpServer, deps: ToolRegistrationDeps): void {
  const { configManager, fileTools, jobManager, auditLogger } = deps;

  const getContext = () => {
    const auth = getRequiredAuthContext(deps.fallbackAuthContext);
    const config = configManager.getConfig();
    const effectiveMode = computeEffectiveMode(config, auth);
    return { auth, config, effectiveMode };
  };

  const logDeniedIfPermissionError = (action: string, target: string | undefined, err: unknown) => {
    if (err instanceof PermissionDeniedError) {
      try {
        const { auth, effectiveMode } = getContext();
        auditLogger.log({
          actor: auth.subject,
          clientId: auth.clientId,
          action,
          target,
          allowed: false,
          effectiveMode,
          detail: err.message,
        });
      } catch {
        // Ignore audit logging errors
      }
    }
  };

  // 1. get_status
  server.registerTool(
    'get_status',
    {
      title: 'Get Server Status & Permissions',
      description:
        'Returns OS platform, configured workspace root(s), current active permission mode, token cap, effective capabilities (read/write/exec/fullAccess), and count of active background jobs.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async () => {
      try {
        const { auth, config, effectiveMode } = getContext();
        return okResult({
          platform: process.platform,
          arch: process.arch,
          osUser: os.userInfo().username,
          workspaceRoot: config.workspaceRoot,
          allowedWorkspaces: config.allowedWorkspaces,
          serverActiveMode: config.activeMode,
          modeExpiresAt: config.modeExpiresAt ?? null,
          commandPolicy: config.commandPolicy,
          tokenMaxMode: auth.maxMode,
          effectiveMode,
          capabilities: describeModeCapabilities(effectiveMode),
          runningJobsCount: jobManager.getRunningCount(),
        });
      } catch (err) {
        return errorResult(err);
      }
    },
  );

  // 2. list_directory
  server.registerTool(
    'list_directory',
    {
      title: 'List Directory Contents',
      description:
        'List files and subdirectories inside the workspace (or anywhere on disk when full_access mode is enabled). Supports optional recursion, depth limit, hidden files toggle, and glob filtering.',
      inputSchema: {
        path: z.string().optional().describe('Directory path (relative to workspace root or absolute). Defaults to workspace root.'),
        recursive: z.boolean().optional().describe('Whether to recursively traverse subdirectories (default: false).'),
        max_depth: z.number().int().min(1).max(8).optional().describe('Maximum recursion depth when recursive=true (default: 3, max: 8).'),
        include_hidden: z.boolean().optional().describe('Include dotfiles and ignored directories like .git/node_modules (default: false).'),
        pattern: z.string().optional().describe('Optional glob filter such as "*.ts" or "src/**/*.py".'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const { effectiveMode } = getContext();
        return okResult(fileTools.listDirectory(args, effectiveMode));
      } catch (err) {
        logDeniedIfPermissionError('file.list', args.path, err);
        return errorResult(err);
      }
    },
  );

  // 3. read_file
  server.registerTool(
    'read_file',
    {
      title: 'Read Text File',
      description:
        'Read a UTF-8 text file with 1-based line numbers (returns text and numberedContent fields). Supports start_line and end_line ranges for large files.',
      inputSchema: {
        path: z.string().describe('File path (relative to workspace root or absolute).'),
        start_line: z.number().int().min(1).optional().describe('1-based inclusive starting line number (default: 1).'),
        end_line: z.number().int().min(1).optional().describe('1-based inclusive ending line number (default: start_line + 499).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const { effectiveMode } = getContext();
        return okResult(fileTools.readFile(args, effectiveMode));
      } catch (err) {
        logDeniedIfPermissionError('file.read', args.path, err);
        return errorResult(err);
      }
    },
  );

  // 4. search_files
  server.registerTool(
    'search_files',
    {
      title: 'Search Files or Contents',
      description:
        'Cross-platform search for file names or text/regex matches across workspace files. Skips binary files and common build folders (.git, node_modules, dist).',
      inputSchema: {
        query: z.string().describe('Text, regex pattern, or filename pattern to search for.'),
        path: z.string().optional().describe('Subdirectory or file path to search within (defaults to workspace root).'),
        mode: z.enum(['content', 'filename']).optional().describe('"content" searches inside files (default); "filename" matches file names/paths.'),
        is_regex: z.boolean().optional().describe('Treat query as a regular expression (default: false).'),
        case_sensitive: z.boolean().optional().describe('Case-sensitive search (default: false).'),
        include_glob: z.string().optional().describe('Only search files matching this glob (e.g. "*.ts" or "src/**/*.py").'),
        exclude_glob: z.string().optional().describe('Exclude files matching this glob.'),
        context_lines: z.number().int().min(0).max(5).optional().describe('Context lines before and after each content match (default: 2).'),
        max_results: z.number().int().min(1).max(200).optional().describe('Maximum matches to return (default: 50, max: 200).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const { effectiveMode } = getContext();
        return okResult(fileTools.searchFiles(args, effectiveMode));
      } catch (err) {
        logDeniedIfPermissionError('file.search', args.path, err);
        return errorResult(err);
      }
    },
  );

  // 5. write_file
  server.registerTool(
    'write_file',
    {
      title: 'Write or Create File',
      description:
        'Create a new file, overwrite an existing file, or append content. Requires "workspace" mode or higher.',
      inputSchema: {
        path: z.string().describe('Target file path (relative to workspace root or absolute).'),
        content: z.string().describe('UTF-8 text content to write.'),
        mode: z.enum(['overwrite', 'create_only', 'append']).optional().describe('Write behavior (default: "overwrite").'),
        line_ending: z.enum(['auto', 'lf', 'crlf']).optional().describe('Line ending style (default: "auto", preserves existing file or OS default).'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const { auth, effectiveMode } = getContext();
        return okResult(fileTools.writeFile(args, effectiveMode, auth));
      } catch (err) {
        logDeniedIfPermissionError('file.write', args.path, err);
        return errorResult(err);
      }
    },
  );

  // 6. edit_file
  server.registerTool(
    'edit_file',
    {
      title: 'Edit File (Exact Replacements)',
      description:
        'Apply one or more exact text replacements in a file with CRLF/LF preservation and unified diff output. Requires "workspace" mode or higher.',
      inputSchema: {
        path: z.string().describe('Target file path to edit.'),
        edits: z
          .array(
            z.object({
              old_text: z.string().describe('Exact text block to find.'),
              new_text: z.string().describe('Replacement text block.'),
              replace_all: z.boolean().optional().describe('Replace all occurrences instead of requiring a single unique match.'),
            }),
          )
          .min(1)
          .describe('Ordered list of replacements to apply.'),
        dry_run: z.boolean().optional().describe('Preview diff without modifying the file on disk (default: false).'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const { auth, effectiveMode } = getContext();
        return okResult(fileTools.editFile(args, effectiveMode, auth));
      } catch (err) {
        logDeniedIfPermissionError('file.edit', args.path, err);
        return errorResult(err);
      }
    },
  );

  // 7. move_path
  server.registerTool(
    'move_path',
    {
      title: 'Move or Rename File/Directory',
      description: 'Move or rename a file or directory within allowed workspace boundaries. Requires "workspace" mode or higher.',
      inputSchema: {
        source_path: z.string().describe('Existing source file or directory path.'),
        destination_path: z.string().describe('New destination path.'),
        overwrite: z.boolean().optional().describe('Overwrite destination if it already exists (default: false).'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const { auth, effectiveMode } = getContext();
        return okResult(fileTools.movePath(args, effectiveMode, auth));
      } catch (err) {
        logDeniedIfPermissionError('file.move', `${args.source_path} -> ${args.destination_path}`, err);
        return errorResult(err);
      }
    },
  );

  // 8. delete_path
  server.registerTool(
    'delete_path',
    {
      title: 'Delete File or Directory',
      description: 'Delete a file or directory inside allowed workspace boundaries (cannot delete workspace root). Requires "workspace" mode or higher.',
      inputSchema: {
        path: z.string().describe('Path to delete.'),
        recursive: z.boolean().optional().describe('Set true to delete non-empty directories recursively (default: false).'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const { auth, effectiveMode } = getContext();
        return okResult(fileTools.deletePath(args, effectiveMode, auth));
      } catch (err) {
        logDeniedIfPermissionError('file.delete', args.path, err);
        return errorResult(err);
      }
    },
  );

  // 9. run_command
  server.registerTool(
    'run_command',
    {
      title: 'Run Command / Test / Build (With Background Job ID)',
      description:
        'Execute a shell command (e.g., tests or builds) when command execution permission ("workspace_exec" or "full_access") is enabled. Waits up to wait_ms (default 15000ms); if still running or if the client disconnects, the command continues in the background and its progress can be inspected anytime using get_job with the returned jobId.',
      inputSchema: {
        command: z.string().describe('Shell command to execute.'),
        cwd: z.string().optional().describe('Working directory (defaults to workspace root; must be inside allowed workspaces unless full_access is enabled).'),
        shell: z.enum(['auto', 'powershell', 'pwsh', 'cmd', 'zsh', 'bash', 'sh']).optional().describe('Shell to use (default: "auto" -> PowerShell on Windows, zsh/bash on macOS/Linux).'),
        env: z.record(z.string()).optional().describe('Optional environment variable overrides.'),
        wait_ms: z.number().int().min(0).max(45000).optional().describe('Milliseconds to wait synchronously before returning a running jobId (default: 15000, max: 45000).'),
        timeout_ms: z.number().int().min(5000).max(14400000).optional().describe('Hard timeout for the job in milliseconds (default: 1800000 = 30 min).'),
        label: z.string().optional().describe('Optional short human-readable label for the job (e.g. "unit-tests", "docker-build").'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const { auth, effectiveMode } = getContext();
        return okResult(await jobManager.runCommand(args, effectiveMode, auth));
      } catch (err) {
        logDeniedIfPermissionError('command.run', args.command, err);
        return errorResult(err);
      }
    },
  );

  // 10. get_job
  server.registerTool(
    'get_job',
    {
      title: 'Get Background Job Progress & Logs',
      description:
        'Check status, exit code, elapsed time, and incremental or tail logs of a command job by job_id. Works after disconnects and even after temporary exec permissions revert to workspace mode.',
      inputSchema: {
        job_id: z.string().describe('The jobId returned by run_command or list_jobs.'),
        offset: z.number().int().min(0).optional().describe('Optional byte offset (pass previous nextOffset to read only new output incrementally).'),
        max_bytes: z.number().int().min(256).max(262144).optional().describe('Max bytes to return when offset is provided (default: 65536).'),
        tail_lines: z.number().int().min(1).max(1000).optional().describe('Number of trailing log lines to return when offset is omitted (default: 120).'),
        wait_ms: z.number().int().min(0).max(25000).optional().describe('Optional long-poll wait in ms for new output or completion if the job is still running (default: 0).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        getContext(); // Verify authenticated context exists
        return okResult(await jobManager.getJob(args));
      } catch (err) {
        return errorResult(err);
      }
    },
  );

  // 11. list_jobs
  server.registerTool(
    'list_jobs',
    {
      title: 'List Active and Recent Jobs',
      description:
        'List running and recently completed background command jobs with their jobId, label, status, command, and exitCode. Useful if disconnected before recording a jobId.',
      inputSchema: {
        status: z.enum(['running', 'completed', 'failed', 'cancelled', 'timed_out', 'interrupted']).optional().describe('Optional status filter.'),
        limit: z.number().int().min(1).max(200).optional().describe('Maximum jobs to list (default: 30).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        getContext();
        const jobs = jobManager.listJobs(args);
        return okResult({ count: jobs.length, jobs });
      } catch (err) {
        return errorResult(err);
      }
    },
  );

  // 12. cancel_job
  server.registerTool(
    'cancel_job',
    {
      title: 'Cancel Running Job',
      description:
        'Terminate a running background job and its entire child process tree by job_id. Requires "workspace_exec" or "full_access" mode.',
      inputSchema: {
        job_id: z.string().describe('The jobId to terminate.'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const { auth, effectiveMode } = getContext();
        return okResult(await jobManager.cancelJob(args.job_id, effectiveMode, auth));
      } catch (err) {
        logDeniedIfPermissionError('command.cancel', args.job_id, err);
        return errorResult(err);
      }
    },
  );
}
