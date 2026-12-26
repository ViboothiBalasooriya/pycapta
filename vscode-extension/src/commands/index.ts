import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
import { PycaptaSidebarProvider } from '../providers/sidebarProvider';
import {
  BackendService,
  PackageAnalysisResult
} from '../services/backendService';
import {
  computeSecurityAnalytics,
  HistoryQueryOptions,
  HistoryService
} from '../services/historyService';
import { SettingsService } from '../services/settingsService';
import { WorkspaceScanService } from '../services/workspaceScanService';
import { validatePackageName } from '../utils/validation';
import { DashboardActions, DashboardPanel } from '../views/dashboardPanel';
import {
  DashboardViewState,
  MAX_RECENT_SCANS,
  WorkspaceFolderOption
} from '../views/dashboardViewModel';

export const COMMAND_IDS = {
  openDashboard: 'pycapta.openDashboard',
  scanPackage: 'pycapta.scanPackage',
  scanWorkspace: 'pycapta.scanWorkspace',
  installPackage: 'pycapta.installPackage',
  checkBackend: 'pycapta.checkBackend',
  checkMcpConnection: 'pycapta.checkMcpConnection',
  showMcpTools: 'pycapta.showMcpTools'
} as const;

function getWorkspaceFolderOptions(): WorkspaceFolderOption[] {
  return (vscode.workspace.workspaceFolders ?? []).map((folder) => ({
    name: folder.name ?? folder.uri.fsPath,
    path: folder.uri.fsPath
  }));
}

/**
 * Register all PyCAPTA Security Guard commands on the extension context.
 */
export function registerCommands(
  context: vscode.ExtensionContext,
  backendService: BackendService,
  sidebarProvider: PycaptaSidebarProvider,
  historyService?: HistoryService,
  settingsService?: SettingsService
): vscode.Disposable[] {
  const settings = settingsService ?? new SettingsService();
  const history =
    historyService ??
    new HistoryService(
      context.globalStorageUri?.fsPath ??
        path.join(os.tmpdir(), 'pycapta-history-fallback'),
      settings.getSettings().historyRetentionLimit
    );
  const workspaceScanService = new WorkspaceScanService(backendService);
  let activeCancelSource: vscode.CancellationTokenSource | undefined;
  let installInProgress = false;

  const initialFolders = getWorkspaceFolderOptions();
  const initialQuery: HistoryQueryOptions = {
    decision: 'ALL',
    source: 'ALL',
    installationStatus: 'ALL',
    sortOrder: 'newest',
    page: 1,
    pageSize: 10
  };
  const viewState: DashboardViewState = {
    backendStatus: backendService.getLastStatus(),
    scanState: 'No scan performed',
    recentScans: [],
    showDetails: false,
    workspaceFolders: initialFolders,
    selectedWorkspacePath: initialFolders[0]?.path,
    workspaceScanState: 'Idle',
    workspaceSearchQuery: '',
    workspaceDecisionFilter: 'ALL',
    installationState: 'Idle',
    installationHistory: [],
    controlledVenvPath: backendService.resolveControlledVenvDir(),
    mcpStatus: backendService.getLastMcpStatus(),
    agentAutomationStatus: backendService.getAgentAutomationStatus(),
    systemProtectionStatus: backendService.getSystemProtectionStatus(),
    historyQuery: initialQuery,
    historyResult: history.queryRecords(initialQuery),
    historyAnalytics: computeSecurityAnalytics(history.getAllRecords()),
    historyStorageError: history.getLastStorageError(),
    settingsSnapshot: settings.getSettings()
  };

  const syncUi = () => {
    viewState.workspaceFolders = getWorkspaceFolderOptions();
    if (
      !viewState.selectedWorkspacePath &&
      viewState.workspaceFolders.length > 0
    ) {
      viewState.selectedWorkspacePath = viewState.workspaceFolders[0].path;
    }
    viewState.historyResult = history.queryRecords(viewState.historyQuery);
    viewState.historyAnalytics = computeSecurityAnalytics(
      history.getAllRecords(),
      viewState.historyQuery?.fromDate,
      viewState.historyQuery?.toDate
    );
    viewState.historyStorageError = history.getLastStorageError();
    viewState.settingsSnapshot = settings.getSettings();
    viewState.controlledVenvPath = backendService.resolveControlledVenvDir();
    sidebarProvider.refresh();
    DashboardPanel.updateIfVisible(viewState);
  };

  const runHealthCheck = async (): Promise<void> => {
    viewState.backendStatus = backendService.setCheckingStatus();
    syncUi();

    const status = await backendService.checkHealth();
    viewState.backendStatus = status;
    syncUi();

    if (status.connected) {
      vscode.window.showInformationMessage(`PyCAPTA: ${status.statusText}`);
    } else {
      vscode.window.showErrorMessage(`PyCAPTA: ${status.statusText}`);
    }
  };

  const runScan = async (
    packageName: string,
    taskDescription: string
  ): Promise<PackageAnalysisResult | undefined> => {
    const pkgError = validatePackageName(packageName);
    if (pkgError) {
      viewState.scanState = 'Scan failed';
      viewState.lastScanError = pkgError;
      syncUi();
      vscode.window.showErrorMessage(pkgError);
      return undefined;
    }

    const cleanedTask = taskDescription.trim();
    if (!cleanedTask) {
      const msg = 'Task description must not be empty.';
      viewState.scanState = 'Scan failed';
      viewState.lastScanError = msg;
      syncUi();
      vscode.window.showErrorMessage(msg);
      return undefined;
    }

    viewState.scanState = 'Scan in progress';
    viewState.scanningPackage = packageName.trim();
    viewState.lastScanError = undefined;
    syncUi();

    try {
      const result = await backendService.analyzePackage(
        packageName.trim(),
        cleanedTask
      );
      viewState.scanState = 'Scan completed';
      viewState.lastScanResult = result;
      viewState.recentScans = [
        { result, timestamp: new Date().toISOString() },
        ...viewState.recentScans
      ].slice(0, MAX_RECENT_SCANS);
      history.addRecord({
        packageName: result.package_name,
        taskDescription: cleanedTask,
        decision: result.decision,
        overallRisk: result.overall_risk,
        provenanceRisk: result.risk?.provenance_risk,
        contextRisk: result.risk?.context_risk,
        reason: result.reason,
        source: 'manual',
        recordKind: 'assessment'
      });
      syncUi();

      const summary = `PyCAPTA [${result.package_name}]: ${result.decision} (Risk: ${result.overall_risk.toFixed(2)}/100) — ${result.reason}`;
      if (result.decision === 'BLOCK') {
        vscode.window.showErrorMessage(summary);
      } else if (result.decision === 'REVIEW') {
        vscode.window.showWarningMessage(summary);
      } else {
        vscode.window.showInformationMessage(summary);
      }
      return result;
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      viewState.scanState = 'Scan failed';
      viewState.lastScanError = msg;
      syncUi();
      vscode.window.showErrorMessage(`PyCAPTA scan failed: ${msg}`);
      return undefined;
    }
  };

  const runWorkspaceScan = async (requestedPath?: string): Promise<void> => {
    const folders = getWorkspaceFolderOptions();
    if (folders.length === 0) {
      const msg = 'No workspace folder is currently open.';
      viewState.workspaceScanState = 'Failed';
      viewState.workspaceScanError = msg;
      syncUi();
      vscode.window.showErrorMessage(msg);
      return;
    }

    const targetFolder =
      folders.find((f) => f.path === requestedPath) ??
      folders.find((f) => f.path === viewState.selectedWorkspacePath) ??
      folders[0];

    activeCancelSource?.dispose();
    activeCancelSource = new vscode.CancellationTokenSource();

    viewState.selectedWorkspacePath = targetFolder.path;
    viewState.workspaceScanState = 'Scanning';
    viewState.workspaceProgressText = `Scanning manifests in ${targetFolder.name}...`;
    viewState.workspaceScanError = undefined;
    syncUi();

    try {
      const summary = await workspaceScanService.scanWorkspace(
        targetFolder.name,
        targetFolder.path,
        (progress) => {
          viewState.workspaceProgressText = progress.message;
          syncUi();
        },
        activeCancelSource.token
      );
      viewState.workspaceScanSummary = summary;
      viewState.workspaceScanState = summary.cancelled
        ? 'Cancelled'
        : 'Completed';
      viewState.workspaceProgressText = undefined;
      for (const row of summary.rows) {
        if (row.assessmentStatus === 'ASSESSED' && row.rawResult) {
          history.addRecord({
            packageName: row.packageName,
            packageVersion: row.declaredVersion,
            decision: row.rawResult.decision,
            overallRisk: row.rawResult.overall_risk,
            provenanceRisk: row.rawResult.risk?.provenance_risk,
            contextRisk: row.rawResult.risk?.context_risk,
            reason: row.rawResult.reason,
            source: 'workspace',
            recordKind: 'assessment'
          });
        }
      }
      syncUi();

      vscode.window.showInformationMessage(
        `PyCAPTA Workspace Scan (${summary.workspaceName}): ${summary.totalDependencies} detected, ${summary.allowCount} ALLOW, ${summary.reviewCount} REVIEW, ${summary.blockCount} BLOCK.`
      );
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      viewState.workspaceScanState = 'Failed';
      viewState.workspaceScanError = msg;
      viewState.workspaceProgressText = undefined;
      syncUi();
      vscode.window.showErrorMessage(`PyCAPTA workspace scan failed: ${msg}`);
    } finally {
      activeCancelSource?.dispose();
      activeCancelSource = undefined;
    }
  };

  const runControlledInstall = async (
    packageName: string,
    taskDescription?: string
  ): Promise<void> => {
    if (installInProgress) {
      vscode.window.showWarningMessage(
        'Another PyCAPTA controlled installation is already in progress.'
      );
      return;
    }

    const pkgError = validatePackageName(packageName);
    if (pkgError) {
      vscode.window.showErrorMessage(pkgError);
      return;
    }

    const cleanedPkg = packageName.trim();
    const cleanedTask =
      taskDescription?.trim() ||
      `Install Python package ${cleanedPkg} into controlled virtual environment`;
    const targetVenv = backendService.resolveControlledVenvDir();

    installInProgress = true;
    viewState.controlledVenvPath = targetVenv;
    viewState.installationState = 'Installing';
    viewState.installingPackage = cleanedPkg;
    viewState.lastInstallationError = undefined;
    syncUi();

    try {
      // Step 1: Always run a fresh assessment before installation.
      const freshAssessment = await backendService.analyzePackage(
        cleanedPkg,
        cleanedTask
      );
      viewState.scanState = 'Scan completed';
      viewState.lastScanResult = freshAssessment;
      syncUi();

      const releaseFiles = freshAssessment.provenance?.release_files as
        | Array<{ version?: string }>
        | undefined;
      const latestVersion =
        releaseFiles && releaseFiles.length > 0
          ? String(releaseFiles[releaseFiles.length - 1]?.version ?? 'unknown')
          : 'unknown';

      if (freshAssessment.decision === 'BLOCK') {
        const denyMsg = `PyCAPTA BLOCKED installation of '${cleanedPkg}': ${freshAssessment.reason}`;
        viewState.installationState = 'Failed';
        viewState.lastInstallationError = denyMsg;
        syncUi();
        vscode.window.showErrorMessage(denyMsg);
        return;
      }

      let humanApproved = false;
      let approvedPackage: string | undefined;
      let approvedVersion: string | undefined;

      if (freshAssessment.decision === 'REVIEW') {
        const choice = await vscode.window.showWarningMessage(
          `PyCAPTA REVIEW REQUIRED for ${cleanedPkg}==${latestVersion}\n` +
            `Risk Score: ${freshAssessment.overall_risk.toFixed(2)} / 100\n` +
            `Reason: ${freshAssessment.reason}\n` +
            `Target Environment: ${targetVenv}`,
          { modal: true },
          'Approve & Install'
        );
        if (choice !== 'Approve & Install') {
          viewState.installationState = 'Failed';
          viewState.lastInstallationError =
            'Installation cancelled: explicit human approval was not granted.';
          syncUi();
          return;
        }
        humanApproved = true;
        approvedPackage = cleanedPkg;
        approvedVersion = latestVersion;
      }

      const outcome = await backendService.installPackage({
        packageName: cleanedPkg,
        taskDescription: cleanedTask,
        targetVersion: latestVersion !== 'unknown' ? latestVersion : undefined,
        humanApproved,
        approvedPackage,
        approvedVersion
      });

      viewState.lastInstallationResult = outcome.installation;
      viewState.installationHistory = [
        { result: outcome.installation, timestamp: new Date().toISOString() },
        ...(viewState.installationHistory ?? [])
      ].slice(0, MAX_RECENT_SCANS);
      history.addRecord({
        packageName: outcome.installation.package_name,
        packageVersion: outcome.installation.version ?? undefined,
        taskDescription: cleanedTask,
        decision: outcome.assessment.decision,
        overallRisk: outcome.assessment.overall_risk,
        reason: outcome.installation.message,
        source: 'manual',
        recordKind: 'installation',
        installationStatus: outcome.installation.installation_status,
        targetEnvironment: outcome.installation.target_environment
      });

      if (outcome.installation.installation_status === 'INSTALLED') {
        viewState.installationState = 'Completed';
        syncUi();
        vscode.window.showInformationMessage(
          `PyCAPTA: ${outcome.installation.message}`
        );
      } else {
        viewState.installationState = 'Failed';
        viewState.lastInstallationError = outcome.installation.message;
        syncUi();
        vscode.window.showErrorMessage(
          `PyCAPTA Installation (${outcome.installation.installation_status}): ${outcome.installation.message}`
        );
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      viewState.installationState = 'Failed';
      viewState.lastInstallationError = msg;
      syncUi();
      vscode.window.showErrorMessage(`PyCAPTA installation failed: ${msg}`);
    } finally {
      installInProgress = false;
    }
  };

  const actions: DashboardActions = {
    onCheckBackend: runHealthCheck,
    onScanPackage: async (pkg, task) => {
      await runScan(pkg, task);
    },
    onSelectScan: (index) => {
      const selected = viewState.recentScans[index];
      if (selected) {
        viewState.scanState = 'Scan completed';
        viewState.lastScanResult = selected.result;
        viewState.lastScanError = undefined;
        syncUi();
      }
    },
    onToggleDetails: () => {
      viewState.showDetails = !viewState.showDetails;
      syncUi();
    },
    onScanWorkspace: runWorkspaceScan,
    onCancelWorkspaceScan: () => {
      activeCancelSource?.cancel();
    },
    onSelectWorkspace: (workspacePath) => {
      viewState.selectedWorkspacePath = workspacePath;
      syncUi();
    },
    onUpdateWorkspaceFilter: (searchQuery, decisionFilter) => {
      viewState.workspaceSearchQuery = searchQuery;
      viewState.workspaceDecisionFilter = decisionFilter;
      syncUi();
    },
    onInstallPackage: async (pkg, task) => {
      await runControlledInstall(pkg, task);
    },
    onCheckMcpConnection: async () => {
      viewState.mcpStatus = backendService.setMcpCheckingStatus();
      syncUi();
      const mcpStatus = await backendService.checkMcpConnection();
      viewState.mcpStatus = mcpStatus;
      syncUi();
      if (mcpStatus.connected) {
        vscode.window.showInformationMessage(`PyCAPTA MCP: ${mcpStatus.statusText}`);
      } else {
        vscode.window.showErrorMessage(`PyCAPTA MCP: ${mcpStatus.statusText}`);
      }
    },
    onUpdateHistoryFilter: (query) => {
      viewState.historyQuery = {
        ...viewState.historyQuery,
        ...query
      };
      syncUi();
    },
    onViewHistoryRecord: (id) => {
      viewState.selectedHistoryRecord = history.getRecordById(id);
      syncUi();
    },
    onDeleteHistoryRecord: (id) => {
      history.deleteRecord(id);
      if (viewState.selectedHistoryRecord?.id === id) {
        viewState.selectedHistoryRecord = undefined;
      }
      syncUi();
    },
    onClearHistory: async () => {
      const choice = await vscode.window.showWarningMessage(
        'Clear all PyCAPTA security history records? This action cannot be undone.',
        { modal: true },
        'Clear History'
      );
      if (choice === 'Clear History') {
        history.clearHistory(true);
        viewState.selectedHistoryRecord = undefined;
        syncUi();
      }
    },
    onExportHistory: async (format) => {
      const ext = format === 'csv' ? 'csv' : 'json';
      const uri = await vscode.window.showSaveDialog({
        title: `Export PyCAPTA Security History (${ext.toUpperCase()})`,
        filters:
          format === 'csv'
            ? { 'CSV Files': ['csv'] }
            : { 'JSON Files': ['json'] }
      });
      if (!uri) {
        return;
      }
      if (fs.existsSync(uri.fsPath)) {
        const overwrite = await vscode.window.showWarningMessage(
          `File "${uri.fsPath}" already exists. Overwrite?`,
          { modal: true },
          'Overwrite'
        );
        if (overwrite !== 'Overwrite') {
          return;
        }
      }
      const content =
        format === 'csv' ? history.exportToCsv() : history.exportToJson();
      fs.writeFileSync(uri.fsPath, content, 'utf-8');
      vscode.window.showInformationMessage(
        `PyCAPTA: Exported security history to ${uri.fsPath}`
      );
    },
    onSaveSettings: async (updates) => {
      const res = await settings.saveSettings(updates);
      if (!res.valid) {
        viewState.settingsError = res.errors.join(' ');
        viewState.settingsMessage = undefined;
        syncUi();
        vscode.window.showErrorMessage(viewState.settingsError);
        return;
      }
      if (updates.historyRetentionLimit !== undefined) {
        history.setRetentionLimit(updates.historyRetentionLimit);
      }
      viewState.settingsError = undefined;
      viewState.settingsMessage = 'Settings saved.';
      syncUi();
    },
    onResetSettings: async () => {
      await settings.resetSettings();
      viewState.settingsError = undefined;
      viewState.settingsMessage = 'Settings reset to defaults.';
      syncUi();
    },
    onBrowseSettingPath: async (key) => {
      const isDir = key !== 'pythonPath';
      const picked = await vscode.window.showOpenDialog({
        canSelectFiles: !isDir,
        canSelectFolders: isDir,
        canSelectMany: false
      });
      if (picked && picked[0]) {
        await settings.saveSettings({ [key]: picked[0].fsPath });
        viewState.settingsError = undefined;
        viewState.settingsMessage = `Updated ${key}.`;
        syncUi();
      }
    }
  };

  const openDashboardDisposable = vscode.commands.registerCommand(
    COMMAND_IDS.openDashboard,
    () => {
      try {
        viewState.backendStatus = backendService.getLastStatus();
        viewState.workspaceFolders = getWorkspaceFolderOptions();
        const panel = DashboardPanel.createOrShow(
          context.extensionUri,
          viewState,
          actions
        );
        context.subscriptions.push(panel);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        vscode.window.showErrorMessage(
          `Failed to open PyCAPTA Security Dashboard: ${message}`
        );
      }
    }
  );

  const scanPackageDisposable = vscode.commands.registerCommand(
    COMMAND_IDS.scanPackage,
    async () => {
      try {
        const packageName = await vscode.window.showInputBox({
          title: 'PyCAPTA: Scan Python Package (1/2)',
          prompt: 'Enter the Python package name to assess',
          placeHolder: 'e.g., requests',
          ignoreFocusOut: true,
          validateInput: (value) => validatePackageName(value)
        });

        if (packageName === undefined) {
          return;
        }

        const taskDescription = await vscode.window.showInputBox({
          title: 'PyCAPTA: Scan Python Package (2/2)',
          prompt: 'Describe the developer task this package is needed for',
          placeHolder: 'e.g., Make HTTP GET requests to a REST API',
          ignoreFocusOut: true,
          validateInput: (value) =>
            value.trim() ? undefined : 'Task description must not be empty.'
        });

        if (taskDescription === undefined) {
          return;
        }

        await runScan(packageName, taskDescription);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        vscode.window.showErrorMessage(
          `Failed to process package scan: ${message}`
        );
      }
    }
  );

  const scanWorkspaceDisposable = vscode.commands.registerCommand(
    COMMAND_IDS.scanWorkspace,
    async () => {
      await runWorkspaceScan();
    }
  );

  const installPackageDisposable = vscode.commands.registerCommand(
    COMMAND_IDS.installPackage,
    async () => {
      const packageName = await vscode.window.showInputBox({
        title: 'PyCAPTA: Controlled Install Package (1/2)',
        prompt: 'Enter the Python package name to assess and install',
        placeHolder: 'e.g., requests',
        ignoreFocusOut: true,
        validateInput: (value) => validatePackageName(value)
      });
      if (packageName === undefined) {
        return;
      }
      const taskDescription = await vscode.window.showInputBox({
        title: 'PyCAPTA: Controlled Install Package (2/2)',
        prompt: 'Describe the developer task this package is needed for',
        placeHolder: 'e.g., Make HTTP GET requests to a REST API',
        ignoreFocusOut: true,
        validateInput: (value) =>
          value.trim() ? undefined : 'Task description must not be empty.'
      });
      if (taskDescription === undefined) {
        return;
      }
      await runControlledInstall(packageName, taskDescription);
    }
  );

  const checkBackendDisposable = vscode.commands.registerCommand(
    COMMAND_IDS.checkBackend,
    async () => {
      try {
        await runHealthCheck();
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        vscode.window.showErrorMessage(
          `Failed to check PyCAPTA backend status: ${message}`
        );
      }
    }
  );

  const checkMcpDisposable = vscode.commands.registerCommand(
    COMMAND_IDS.checkMcpConnection,
    async () => {
      viewState.mcpStatus = backendService.setMcpCheckingStatus();
      syncUi();
      const mcpStatus = await backendService.checkMcpConnection();
      viewState.mcpStatus = mcpStatus;
      syncUi();
      if (mcpStatus.connected) {
        vscode.window.showInformationMessage(`PyCAPTA MCP: ${mcpStatus.statusText}`);
      } else {
        vscode.window.showErrorMessage(`PyCAPTA MCP: ${mcpStatus.statusText}`);
      }
    }
  );

  const showMcpToolsDisposable = vscode.commands.registerCommand(
    COMMAND_IDS.showMcpTools,
    async () => {
      let mcpStatus = backendService.getLastMcpStatus();
      if (!mcpStatus.connected || mcpStatus.tools.length === 0) {
        mcpStatus = await backendService.checkMcpConnection();
        viewState.mcpStatus = mcpStatus;
        syncUi();
      }
      if (!mcpStatus.connected) {
        vscode.window.showErrorMessage(`PyCAPTA MCP: ${mcpStatus.statusText}`);
        return;
      }
      const toolList = mcpStatus.tools.map((t) => t.name).join(', ');
      vscode.window.showInformationMessage(`PyCAPTA MCP Tools: ${toolList}`);
    }
  );

  const disposables = [
    openDashboardDisposable,
    scanPackageDisposable,
    scanWorkspaceDisposable,
    installPackageDisposable,
    checkBackendDisposable,
    checkMcpDisposable,
    showMcpToolsDisposable
  ];
  context.subscriptions.push(...disposables);
  return disposables;
}
