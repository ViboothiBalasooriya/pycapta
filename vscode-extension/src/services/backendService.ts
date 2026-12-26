import { ChildProcess, spawn, SpawnOptions } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import { validatePackageName } from '../utils/validation';

export type ConnectionState =
  | 'Disconnected'
  | 'Checking'
  | 'Connected'
  | 'Backend error';

export interface BackendStatus {
  state: ConnectionState;
  connected: boolean;
  statusText: string;
  pythonPath: string;
  backendPath: string;
  pythonVersion?: string;
  modules?: string[];
  error?: string;
}

export interface ProvenanceSummary {
  package_exists?: boolean;
  package_name?: string;
  package_summary?: string | null;
  package_age_days?: number | null;
  total_releases?: number;
  latest_release_date?: string | null;
  repository_url?: string | null;
  release_files?: Array<{ version?: string; filename?: string }>;
  sha256_hashes?: string[];
  attestation_available?: boolean | null;
}

export interface ContextSummary {
  task_description?: string;
  package_name?: string;
  similarity_score?: number | null;
  model_name?: string;
}

export interface RiskSummary {
  provenance_risk?: number;
  context_risk?: number;
  overall_risk?: number;
  missing_evidence?: string[];
  provenance_breakdown?: Record<string, number>;
}

export interface InstalledPackageInfo {
  name: string;
  version: string;
}

export interface BatchAssessmentRequest {
  packageName: string;
  taskDescription: string;
}

export interface BatchAssessmentItem {
  packageName: string;
  ok: boolean;
  result?: PackageAnalysisResult;
  error?: string;
}

export type InstallationStatus =
  | 'INSTALLED'
  | 'REJECTED'
  | 'APPROVAL_REQUIRED'
  | 'VERIFICATION_FAILED'
  | 'MISSING_DEPENDENCIES'
  | 'FAILED'
  | 'TIMEOUT';

export interface McpToolInfo {
  name: string;
  description: string;
}

export interface McpConnectionStatus {
  state: ConnectionState;
  connected: boolean;
  statusText: string;
  transport?: string;
  tools: McpToolInfo[];
  lastConnectedAt?: string;
  error?: string;
}

export interface AgentAutomationStatus {
  antigravityHookConfigured: boolean;
  antigravityMcpConfigured: boolean;
  agentsMdPresent: boolean;
}

export interface SystemProtectionStatus {
  mode: 'audit' | 'protected' | 'managed';
  managedVenvDir: string;
  managedVenvExists: boolean;
  detectedAttempts: number;
  blockedAttempts: number;
  gatewayPresent: boolean;
}

export interface InstallPackageRequest {
  packageName: string;
  taskDescription: string;
  targetVersion?: string;
  humanApproved?: boolean;
  approvedPackage?: string;
  approvedVersion?: string;
}

export interface InstallationResult {
  package_name: string;
  version?: string | null;
  decision?: 'ALLOW' | 'REVIEW' | 'BLOCK' | null;
  risk_score?: number | null;
  installation_status: InstallationStatus;
  message: string;
  return_code: number | null;
  artifact_sha256?: string | null;
  artifact_verified: boolean;
  target_environment: string;
  missing_dependencies: string[];
}

export interface PackageAnalysisResult {
  package_name: string;
  decision: 'ALLOW' | 'REVIEW' | 'BLOCK';
  overall_risk: number;
  reason: string;
  requires_human_review: boolean;
  package_exists: boolean;
  provenance?: ProvenanceSummary;
  context?: ContextSummary;
  risk?: RiskSummary;
}

export type SpawnFunction = (
  command: string,
  args: readonly string[],
  options: SpawnOptions
) => ChildProcess;

export interface BackendServiceOptions {
  extensionPath?: string;
  spawnFn?: SpawnFunction;
  existsSyncFn?: (targetPath: string) => boolean;
  healthTimeoutMs?: number;
  scanTimeoutMs?: number;
}

const DEFAULT_HEALTH_TIMEOUT_MS = 20_000;
const DEFAULT_SCAN_TIMEOUT_MS = 90_000;

/**
 * Manages communication with the PyCAPTA Python backend via child_process.spawn.
 */
export class BackendService implements vscode.Disposable {
  private readonly extensionPath: string;
  private readonly spawnFn: SpawnFunction;
  private readonly existsSyncFn: (targetPath: string) => boolean;
  private readonly healthTimeoutMs: number;
  private readonly scanTimeoutMs: number;

  private readonly activeProcesses = new Set<ChildProcess>();
  private readonly activeCleanupCallbacks = new Set<() => void>();
  private inFlight = false;
  private disposed = false;

  private lastStatus: BackendStatus = {
    state: 'Disconnected',
    connected: false,
    statusText: 'Not connected – Run "PyCAPTA: Check Backend Connection".',
    pythonPath: '',
    backendPath: ''
  };

  private lastMcpStatus: McpConnectionStatus = {
    state: 'Disconnected',
    connected: false,
    statusText: 'Not checked – Run "PyCAPTA: Check MCP Connection".',
    tools: []
  };

  constructor(options: BackendServiceOptions = {}) {
    this.extensionPath =
      options.extensionPath ?? path.resolve(__dirname, '..', '..');
    this.spawnFn = options.spawnFn ?? spawn;
    this.existsSyncFn = options.existsSyncFn ?? fs.existsSync;
    this.healthTimeoutMs = options.healthTimeoutMs ?? DEFAULT_HEALTH_TIMEOUT_MS;
    this.scanTimeoutMs = options.scanTimeoutMs ?? DEFAULT_SCAN_TIMEOUT_MS;
  }

  public getLastStatus(): BackendStatus {
    return { ...this.lastStatus };
  }

  public getLastMcpStatus(): McpConnectionStatus {
    return {
      ...this.lastMcpStatus,
      tools: [...this.lastMcpStatus.tools]
    };
  }

  public getAgentAutomationStatus(): AgentAutomationStatus {
    const { backendPath } = this.resolvePaths();
    if (!backendPath) {
      return {
        antigravityHookConfigured: false,
        antigravityMcpConfigured: false,
        agentsMdPresent: false
      };
    }
    return {
      antigravityHookConfigured: this.existsSyncFn(
        path.join(backendPath, '.agents', 'hooks.json')
      ),
      antigravityMcpConfigured: this.existsSyncFn(
        path.join(backendPath, '.agents', 'mcp_config.json')
      ),
      agentsMdPresent: this.existsSyncFn(path.join(backendPath, 'AGENTS.md'))
    };
  }

  public getSystemProtectionStatus(): SystemProtectionStatus {
    const { backendPath } = this.resolvePaths();
    const managedVenvDir = this.resolveControlledVenvDir();
    const gatewayPresent = Boolean(
      backendPath &&
        this.existsSyncFn(
          path.join(backendPath, 'system_protection', 'gateway.py')
        )
    );
    let detectedAttempts = 0;
    let blockedAttempts = 0;
    const eventsPath = backendPath
      ? path.join(backendPath, 'logs', 'system_protection_events.jsonl')
      : '';
    if (eventsPath && this.existsSyncFn(eventsPath)) {
      try {
        const lines = fs.readFileSync(eventsPath, 'utf-8').split(/\r?\n/);
        for (const line of lines) {
          if (!line.trim()) {
            continue;
          }
          const entry = JSON.parse(line) as Record<string, unknown>;
          detectedAttempts += 1;
          const outcome = String(entry.outcome ?? '');
          if (outcome.startsWith('BLOCKED') || outcome === 'FAILED_CLOSED') {
            blockedAttempts += 1;
          }
        }
      } catch {
        // Ignore unreadable log lines
      }
    }
    return {
      mode: 'protected',
      managedVenvDir,
      managedVenvExists: this.existsSyncFn(managedVenvDir),
      detectedAttempts,
      blockedAttempts,
      gatewayPresent
    };
  }

  public setMcpCheckingStatus(): McpConnectionStatus {
    this.lastMcpStatus = {
      ...this.lastMcpStatus,
      state: 'Checking',
      connected: false,
      statusText: 'Testing MCP stdio handshake...'
    };
    return this.getLastMcpStatus();
  }

  public setCheckingStatus(): BackendStatus {
    const paths = this.resolvePaths();
    this.lastStatus = {
      state: 'Checking',
      connected: false,
      statusText: 'Checking PyCAPTA backend connection...',
      pythonPath: paths.pythonPath,
      backendPath: paths.backendPath
    };
    return this.getLastStatus();
  }

  /**
   * Resolve configurable Python and backend paths with safe project defaults.
   */
  public resolvePaths(): {
    pythonPath: string;
    backendPath: string;
    bridgePath: string;
  } {
    const config = vscode.workspace.getConfiguration('pycapta');
    const configuredBackend = config.get<string>('backendPath', '').trim();
    const configuredPython = config.get<string>('pythonPath', '').trim();

    let backendPath = configuredBackend;
    if (!backendPath) {
      const workspaceCandidate = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
      const parentCandidate = path.resolve(this.extensionPath, '..');
      if (
        workspaceCandidate &&
        this.existsSyncFn(path.join(workspaceCandidate, 'provenance', 'analyzer.py'))
      ) {
        backendPath = workspaceCandidate;
      } else if (
        this.existsSyncFn(path.join(parentCandidate, 'provenance', 'analyzer.py'))
      ) {
        backendPath = parentCandidate;
      } else {
        backendPath = workspaceCandidate ?? parentCandidate;
      }
    }

    let pythonPath = configuredPython;
    if (!pythonPath && backendPath) {
      const winVenv = path.join(backendPath, 'venv', 'Scripts', 'python.exe');
      const posixVenv = path.join(backendPath, 'venv', 'bin', 'python');
      if (this.existsSyncFn(winVenv)) {
        pythonPath = winVenv;
      } else if (this.existsSyncFn(posixVenv)) {
        pythonPath = posixVenv;
      }
    }

    const bridgePath = path.join(
      this.extensionPath,
      'python',
      'pycapta_bridge.py'
    );

    return { pythonPath, backendPath, bridgePath };
  }

  /**
   * Resolve the dedicated controlled virtual environment directory.
   * Defaults to <workspace or backendPath>/.pycapta-venv so installations
   * never target the global Python environment or backend venv by accident.
   */
  public resolveControlledVenvDir(): string {
    const config = vscode.workspace.getConfiguration('pycapta');
    const configured = config.get<string>('controlledVenvPath', '').trim();
    if (configured) {
      return configured;
    }
    const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    if (workspaceRoot) {
      return path.join(workspaceRoot, '.pycapta-venv');
    }
    const { backendPath } = this.resolvePaths();
    return path.join(backendPath, '.pycapta-venv');
  }

  public async checkHealth(): Promise<BackendStatus> {
    const { pythonPath, backendPath, bridgePath } = this.resolvePaths();
    const pathError = this.validateResolvedPaths(
      pythonPath,
      backendPath,
      bridgePath
    );
    if (pathError) {
      this.lastStatus = {
        state: 'Backend error',
        connected: false,
        statusText: pathError,
        pythonPath,
        backendPath,
        error: pathError
      };
      return this.getLastStatus();
    }

    try {
      const response = await this.invokeBridge(
        pythonPath,
        backendPath,
        bridgePath,
        { action: 'health_check', backend_path: backendPath },
        this.healthTimeoutMs
      );

      if (response.ok !== true || response.status !== 'connected') {
        const msg =
          typeof response.error === 'string' && response.error
            ? response.error
            : 'Unexpected health-check response from PyCAPTA backend.';
        this.lastStatus = {
          state: 'Backend error',
          connected: false,
          statusText: msg,
          pythonPath,
          backendPath,
          error: msg
        };
        return this.getLastStatus();
      }

      const pyVer =
        typeof response.python_version === 'string'
          ? response.python_version
          : undefined;
      const modules = Array.isArray(response.modules)
        ? response.modules.map((m) => String(m))
        : undefined;

      this.lastStatus = {
        state: 'Connected',
        connected: true,
        statusText: pyVer
          ? `Connected (Python ${pyVer})`
          : 'Connected to PyCAPTA backend.',
        pythonPath,
        backendPath,
        pythonVersion: pyVer,
        modules
      };
      return this.getLastStatus();
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      this.lastStatus = {
        state: 'Backend error',
        connected: false,
        statusText: msg,
        pythonPath,
        backendPath,
        error: msg
      };
      return this.getLastStatus();
    }
  }

  public async analyzePackage(
    packageName: string,
    taskDescription: string
  ): Promise<PackageAnalysisResult> {
    const pkgError = validatePackageName(packageName);
    if (pkgError) {
      throw new Error(pkgError);
    }
    const cleanedTask = taskDescription.trim();
    if (!cleanedTask) {
      throw new Error('Task description must not be empty.');
    }

    const { pythonPath, backendPath, bridgePath } = this.resolvePaths();
    const pathError = this.validateResolvedPaths(
      pythonPath,
      backendPath,
      bridgePath
    );
    if (pathError) {
      throw new Error(pathError);
    }

    const response = await this.invokeBridge(
      pythonPath,
      backendPath,
      bridgePath,
      {
        action: 'analyze_package',
        backend_path: backendPath,
        package_name: packageName.trim(),
        task_description: cleanedTask
      },
      this.scanTimeoutMs
    );

    if (response.ok !== true) {
      throw new Error(
        typeof response.error === 'string' && response.error
          ? response.error
          : 'PyCAPTA backend returned an unsuccessful response.'
      );
    }

    const result = response.result as Record<string, unknown> | undefined;
    if (
      !result ||
      typeof result !== 'object' ||
      !['ALLOW', 'REVIEW', 'BLOCK'].includes(String(result.decision)) ||
      typeof result.overall_risk !== 'number' ||
      typeof result.package_exists !== 'boolean'
    ) {
      throw new Error('Unexpected assessment payload from PyCAPTA backend.');
    }

    return result as unknown as PackageAnalysisResult;
  }

  /**
   * Read-only detection of installed Python packages in the configured interpreter.
   */
  public async listInstalledPackages(): Promise<InstalledPackageInfo[]> {
    const { pythonPath, backendPath, bridgePath } = this.resolvePaths();
    const pathError = this.validateResolvedPaths(
      pythonPath,
      backendPath,
      bridgePath
    );
    if (pathError) {
      throw new Error(pathError);
    }

    const response = await this.invokeBridge(
      pythonPath,
      backendPath,
      bridgePath,
      { action: 'list_installed', backend_path: backendPath },
      this.healthTimeoutMs
    );

    if (response.ok !== true || !Array.isArray(response.packages)) {
      throw new Error(
        typeof response.error === 'string' && response.error
          ? response.error
          : 'Unexpected installed-packages response from PyCAPTA backend.'
      );
    }

    const validated: InstalledPackageInfo[] = [];
    for (const item of response.packages) {
      if (
        item &&
        typeof item === 'object' &&
        typeof (item as Record<string, unknown>).name === 'string' &&
        typeof (item as Record<string, unknown>).version === 'string'
      ) {
        validated.push({
          name: (item as Record<string, unknown>).name as string,
          version: (item as Record<string, unknown>).version as string
        });
      }
    }
    return validated;
  }

  /**
   * Assess a batch of packages in a single Python process so ContextAnalyzer
   * loads its SentenceTransformer model only once.
   */
  public async analyzeBatch(
    requests: readonly BatchAssessmentRequest[],
    cancellationToken?: vscode.CancellationToken
  ): Promise<BatchAssessmentItem[]> {
    if (requests.length === 0) {
      return [];
    }
    if (cancellationToken?.isCancellationRequested) {
      throw new Error('Scan cancelled.');
    }

    const { pythonPath, backendPath, bridgePath } = this.resolvePaths();
    const pathError = this.validateResolvedPaths(
      pythonPath,
      backendPath,
      bridgePath
    );
    if (pathError) {
      throw new Error(pathError);
    }

    const validPayloadItems: Array<{
      package_name: string;
      task_description: string;
    }> = [];
    const preRejected = new Map<string, BatchAssessmentItem>();

    for (const req of requests) {
      const pkgErr = validatePackageName(req.packageName);
      if (pkgErr) {
        preRejected.set(req.packageName, {
          packageName: req.packageName,
          ok: false,
          error: pkgErr
        });
        continue;
      }
      const task = req.taskDescription.trim();
      if (!task) {
        preRejected.set(req.packageName, {
          packageName: req.packageName,
          ok: false,
          error: 'Task description must not be empty.'
        });
        continue;
      }
      validPayloadItems.push({
        package_name: req.packageName.trim(),
        task_description: task
      });
    }

    const backendMap = new Map<string, BatchAssessmentItem>();
    if (validPayloadItems.length > 0) {
      const batchTimeout = Math.max(
        this.scanTimeoutMs,
        validPayloadItems.length * 15_000
      );
      const response = await this.invokeBridge(
        pythonPath,
        backendPath,
        bridgePath,
        {
          action: 'analyze_batch',
          backend_path: backendPath,
          packages: validPayloadItems
        },
        batchTimeout,
        cancellationToken
      );

      if (response.ok !== true || !Array.isArray(response.results)) {
        throw new Error(
          typeof response.error === 'string' && response.error
            ? response.error
            : 'Unexpected batch assessment payload from PyCAPTA backend.'
        );
      }

      for (const rawItem of response.results) {
        if (!rawItem || typeof rawItem !== 'object') {
          continue;
        }
        const entry = rawItem as Record<string, unknown>;
        const pkgName = String(entry.package_name ?? '');
        if (entry.ok === true && this.isValidAnalysisResult(entry.result)) {
          backendMap.set(pkgName, {
            packageName: pkgName,
            ok: true,
            result: entry.result as unknown as PackageAnalysisResult
          });
        } else {
          backendMap.set(pkgName, {
            packageName: pkgName,
            ok: false,
            error:
              typeof entry.error === 'string' && entry.error
                ? entry.error
                : 'Backend assessment failed.'
          });
        }
      }
    }

    return requests.map((req) => {
      const rejected = preRejected.get(req.packageName);
      if (rejected) {
        return rejected;
      }
      const found = backendMap.get(req.packageName.trim());
      if (found) {
        return found;
      }
      return {
        packageName: req.packageName,
        ok: false,
        error: 'Missing assessment result from backend.'
      };
    });
  }

  private isValidAnalysisResult(value: unknown): boolean {
    if (!value || typeof value !== 'object') {
      return false;
    }
    const r = value as Record<string, unknown>;
    return (
      ['ALLOW', 'REVIEW', 'BLOCK'].includes(String(r.decision)) &&
      typeof r.overall_risk === 'number' &&
      typeof r.package_exists === 'boolean'
    );
  }

  /**
   * Run a fresh assessment and install a verified wheel into the dedicated
   * controlled virtual environment via ControlledInstaller.
   */
  public async installPackage(
    request: InstallPackageRequest
  ): Promise<{
    assessment: PackageAnalysisResult;
    installation: InstallationResult;
  }> {
    const pkgError = validatePackageName(request.packageName);
    if (pkgError) {
      throw new Error(pkgError);
    }
    const cleanedTask = request.taskDescription.trim();
    if (!cleanedTask) {
      throw new Error('Task description must not be empty.');
    }

    const { pythonPath, backendPath, bridgePath } = this.resolvePaths();
    const pathError = this.validateResolvedPaths(
      pythonPath,
      backendPath,
      bridgePath
    );
    if (pathError) {
      throw new Error(pathError);
    }

    const controlledVenvDir = this.resolveControlledVenvDir();

    const response = await this.invokeBridge(
      pythonPath,
      backendPath,
      bridgePath,
      {
        action: 'install_package',
        backend_path: backendPath,
        controlled_venv_dir: controlledVenvDir,
        package_name: request.packageName.trim(),
        task_description: cleanedTask,
        target_version: request.targetVersion?.trim() || undefined,
        human_approved: Boolean(request.humanApproved),
        approved_package: request.approvedPackage,
        approved_version: request.approvedVersion
      },
      this.scanTimeoutMs
    );

    if (response.ok !== true) {
      throw new Error(
        typeof response.error === 'string' && response.error
          ? response.error
          : 'Controlled installation failed in PyCAPTA backend.'
      );
    }

    const assessment = response.assessment as Record<string, unknown> | undefined;
    const installation = response.installation as Record<string, unknown> | undefined;
    if (
      !this.isValidAnalysisResult(assessment) ||
      !installation ||
      typeof installation.installation_status !== 'string'
    ) {
      throw new Error('Unexpected installation payload from PyCAPTA backend.');
    }

    return {
      assessment: assessment as unknown as PackageAnalysisResult,
      installation: installation as unknown as InstallationResult
    };
  }

  /**
   * Test a real MCP stdio handshake against mcp_server.server and list tools.
   */
  public async checkMcpConnection(): Promise<McpConnectionStatus> {
    const { pythonPath, backendPath, bridgePath } = this.resolvePaths();
    const pathError = this.validateResolvedPaths(
      pythonPath,
      backendPath,
      bridgePath
    );
    if (pathError) {
      this.lastMcpStatus = {
        state: 'Backend error',
        connected: false,
        statusText: pathError,
        tools: [],
        error: pathError
      };
      return this.getLastMcpStatus();
    }

    try {
      const response = await this.invokeBridge(
        pythonPath,
        backendPath,
        bridgePath,
        { action: 'check_mcp', backend_path: backendPath },
        this.healthTimeoutMs
      );

      if (
        response.ok !== true ||
        response.status !== 'connected' ||
        !Array.isArray(response.tools)
      ) {
        const msg =
          typeof response.error === 'string' && response.error
            ? response.error
            : 'Unexpected MCP check response.';
        this.lastMcpStatus = {
          state: 'Backend error',
          connected: false,
          statusText: msg,
          tools: [],
          error: msg
        };
        return this.getLastMcpStatus();
      }

      const tools: McpToolInfo[] = response.tools
        .filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object'))
        .map((t) => ({
          name: String(t.name ?? ''),
          description: String(t.description ?? '')
        }))
        .filter((t) => t.name.length > 0);

      this.lastMcpStatus = {
        state: 'Connected',
        connected: true,
        statusText: `Connected via stdio (${tools.length} tools)`,
        transport: String(response.transport ?? 'stdio'),
        tools,
        lastConnectedAt: new Date().toISOString()
      };
      return this.getLastMcpStatus();
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      this.lastMcpStatus = {
        state: 'Backend error',
        connected: false,
        statusText: msg,
        tools: [],
        error: msg
      };
      return this.getLastMcpStatus();
    }
  }

  public dispose(): void {
    this.disposed = true;
    for (const proc of this.activeProcesses) {
      if (!proc.killed) {
        proc.kill();
      }
    }
    this.activeProcesses.clear();
    for (const cleanup of [...this.activeCleanupCallbacks]) {
      cleanup();
    }
    this.activeCleanupCallbacks.clear();
  }

  private validateResolvedPaths(
    pythonPath: string,
    backendPath: string,
    bridgePath: string
  ): string | undefined {
    if (!backendPath || !this.existsSyncFn(backendPath)) {
      return `PyCAPTA backend directory not found: "${backendPath || '(empty)'}". Configure pycapta.backendPath.`;
    }
    if (!pythonPath || !this.existsSyncFn(pythonPath)) {
      return `Python executable not found: "${pythonPath || '(empty)'}". Configure pycapta.pythonPath.`;
    }
    if (!this.existsSyncFn(bridgePath)) {
      return `PyCAPTA bridge script not found: "${bridgePath}".`;
    }
    return undefined;
  }

  private invokeBridge(
    pythonPath: string,
    backendPath: string,
    bridgePath: string,
    payload: Record<string, unknown>,
    timeoutMs: number,
    cancellationToken?: vscode.CancellationToken
  ): Promise<Record<string, unknown>> {
    if (this.disposed) {
      return Promise.reject(new Error('BackendService has been disposed.'));
    }
    if (cancellationToken?.isCancellationRequested) {
      return Promise.reject(new Error('Scan cancelled.'));
    }
    if (this.inFlight) {
      return Promise.reject(
        new Error('Another PyCAPTA backend request is already in progress.')
      );
    }

    this.inFlight = true;

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      let settled = false;
      let stdoutData = '';
      let stderrData = '';

      const proc = this.spawnFn(pythonPath, [bridgePath], {
        cwd: backendPath,
        shell: false
      });

      this.activeProcesses.add(proc);

      let cancelSub: vscode.Disposable | undefined;
      const finish = (fn: () => void) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        cancelSub?.dispose();
        this.activeProcesses.delete(proc);
        this.activeCleanupCallbacks.delete(onDisposed);
        this.inFlight = false;
        fn();
      };

      if (cancellationToken) {
        cancelSub = cancellationToken.onCancellationRequested(() => {
          if (!proc.killed) {
            proc.kill();
          }
          finish(() => reject(new Error('Scan cancelled.')));
        });
      }

      const onDisposed = () => {
        finish(() => reject(new Error('BackendService disposed.')));
      };
      this.activeCleanupCallbacks.add(onDisposed);

      const timer = setTimeout(() => {
        if (!proc.killed) {
          proc.kill();
        }
        finish(() =>
          reject(
            new Error(
              `PyCAPTA backend request timed out after ${Math.round(timeoutMs / 1000)}s.`
            )
          )
        );
      }, timeoutMs);

      proc.stdout?.on('data', (chunk: Buffer | string) => {
        stdoutData += chunk.toString();
      });

      proc.stderr?.on('data', (chunk: Buffer | string) => {
        stderrData += chunk.toString();
      });

      proc.on('error', (err: Error) => {
        finish(() =>
          reject(new Error(`Failed to start PyCAPTA backend: ${err.message}`))
        );
      });

      proc.on('close', (code: number | null) => {
        if (settled) {
          return;
        }
        if (code !== 0) {
          const detail = stderrData.trim() || `exit code ${code}`;
          finish(() =>
            reject(new Error(`PyCAPTA backend failed (${detail}).`))
          );
          return;
        }

        const trimmed = stdoutData.trim();
        if (!trimmed) {
          finish(() =>
            reject(new Error('PyCAPTA backend returned an empty response.'))
          );
          return;
        }

        try {
          const parsed = JSON.parse(trimmed);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            finish(() =>
              reject(
                new Error('PyCAPTA backend returned non-object JSON response.')
              )
            );
            return;
          }
          finish(() => resolve(parsed as Record<string, unknown>));
        } catch {
          finish(() =>
            reject(new Error('PyCAPTA backend returned invalid JSON.'))
          );
        }
      });

      try {
        proc.stdin?.write(JSON.stringify(payload));
        proc.stdin?.end();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        finish(() =>
          reject(new Error(`Failed to send request to backend: ${msg}`))
        );
      }
    });
  }
}
