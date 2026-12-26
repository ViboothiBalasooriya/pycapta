import {
  AgentAutomationStatus,
  BackendStatus,
  InstallationResult,
  McpConnectionStatus,
  PackageAnalysisResult,
  SystemProtectionStatus
} from '../services/backendService';
import {
  HistoryQueryOptions,
  HistoryQueryResult,
  SecurityAnalytics,
  SecurityHistoryRecord
} from '../services/historyService';
import { PycaptaSettingsSnapshot } from '../services/settingsService';
import {
  WorkspacePackageRow,
  WorkspaceScanSummary
} from '../services/workspaceScanService';

export type ScanState =
  | 'No scan performed'
  | 'Scan in progress'
  | 'Scan completed'
  | 'Scan failed';

export type WorkspaceScanState =
  | 'Idle'
  | 'Scanning'
  | 'Completed'
  | 'Cancelled'
  | 'Failed';

export type WorkspaceDecisionFilter =
  | 'ALL'
  | 'ALLOW'
  | 'REVIEW'
  | 'BLOCK'
  | 'FAILED'
  | 'UNSUPPORTED';

export interface WorkspaceFolderOption {
  name: string;
  path: string;
}

export interface RecentScanEntry {
  result: PackageAnalysisResult;
  timestamp: string;
}

export type InstallationUiState =
  | 'Idle'
  | 'Installing'
  | 'Completed'
  | 'Failed';

export interface InstallationHistoryEntry {
  result: InstallationResult;
  timestamp: string;
}

export interface DashboardViewState {
  backendStatus: BackendStatus;
  scanState: ScanState;
  scanningPackage?: string;
  lastScanResult?: PackageAnalysisResult;
  lastScanError?: string;
  recentScans: RecentScanEntry[];
  showDetails?: boolean;
  workspaceFolders?: WorkspaceFolderOption[];
  selectedWorkspacePath?: string;
  workspaceScanState?: WorkspaceScanState;
  workspaceProgressText?: string;
  workspaceScanSummary?: WorkspaceScanSummary;
  workspaceScanError?: string;
  workspaceSearchQuery?: string;
  workspaceDecisionFilter?: WorkspaceDecisionFilter;
  installationState?: InstallationUiState;
  installingPackage?: string;
  lastInstallationResult?: InstallationResult;
  lastInstallationError?: string;
  installationHistory?: InstallationHistoryEntry[];
  controlledVenvPath?: string;
  mcpStatus?: McpConnectionStatus;
  agentAutomationStatus?: AgentAutomationStatus;
  systemProtectionStatus?: SystemProtectionStatus;
  historyQuery?: HistoryQueryOptions;
  historyResult?: HistoryQueryResult;
  historyAnalytics?: SecurityAnalytics;
  historyStorageError?: string;
  selectedHistoryRecord?: SecurityHistoryRecord;
  settingsSnapshot?: PycaptaSettingsSnapshot;
  settingsMessage?: string;
  settingsError?: string;
}

export interface SecurityOverviewSummary {
  hasHistory: boolean;
  total: number;
  allow: number;
  review: number;
  block: number;
}

export type ValidatedWebviewAction =
  | { command: 'checkBackend' }
  | { command: 'scanPackage'; packageName: string; taskDescription: string }
  | { command: 'selectScan'; index: number }
  | { command: 'toggleDetails' }
  | { command: 'scanWorkspace'; workspacePath?: string }
  | { command: 'cancelWorkspaceScan' }
  | { command: 'selectWorkspace'; workspacePath: string }
  | {
      command: 'updateWorkspaceFilter';
      searchQuery: string;
      decisionFilter: WorkspaceDecisionFilter;
    }
  | {
      command: 'installPackage';
      packageName: string;
      taskDescription?: string;
    }
  | { command: 'checkMcpConnection' }
  | { command: 'updateHistoryFilter'; query: HistoryQueryOptions }
  | { command: 'viewHistoryRecord'; id: string }
  | { command: 'deleteHistoryRecord'; id: string }
  | { command: 'clearHistory' }
  | { command: 'exportHistory'; format: 'json' | 'csv' }
  | { command: 'saveSettings'; settings: Partial<PycaptaSettingsSnapshot> }
  | { command: 'resetSettings' }
  | { command: 'browseSettingPath'; key: 'pythonPath' | 'backendPath' | 'controlledVenvPath' };

export const MAX_RECENT_SCANS = 10;
const VALID_FILTERS = new Set<WorkspaceDecisionFilter>([
  'ALL',
  'ALLOW',
  'REVIEW',
  'BLOCK',
  'FAILED',
  'UNSUPPORTED'
]);

/**
 * Compute session-only overview counts from actual scan history.
 */
export function computeSecurityOverview(
  recentScans: readonly RecentScanEntry[]
): SecurityOverviewSummary {
  if (recentScans.length === 0) {
    return { hasHistory: false, total: 0, allow: 0, review: 0, block: 0 };
  }

  let allow = 0;
  let review = 0;
  let block = 0;
  for (const entry of recentScans) {
    if (entry.result.decision === 'ALLOW') {
      allow += 1;
    } else if (entry.result.decision === 'REVIEW') {
      review += 1;
    } else if (entry.result.decision === 'BLOCK') {
      block += 1;
    }
  }

  return {
    hasHistory: true,
    total: recentScans.length,
    allow,
    review,
    block
  };
}

/**
 * Filter workspace dependency rows by search query and decision/status filter.
 */
export function filterWorkspaceRows(
  rows: readonly WorkspacePackageRow[],
  searchQuery = '',
  decisionFilter: WorkspaceDecisionFilter = 'ALL'
): WorkspacePackageRow[] {
  const query = searchQuery.trim().toLowerCase();
  return rows.filter((row) => {
    if (decisionFilter !== 'ALL') {
      if (
        decisionFilter === 'FAILED' ||
        decisionFilter === 'UNSUPPORTED'
      ) {
        if (row.assessmentStatus !== decisionFilter) {
          return false;
        }
      } else if (row.decision !== decisionFilter) {
        return false;
      }
    }

    if (query) {
      const matchesName = row.packageName.toLowerCase().includes(query);
      const matchesManifest = row.sourceManifest.toLowerCase().includes(query);
      if (!matchesName && !matchesManifest) {
        return false;
      }
    }
    return true;
  });
}

/**
 * Validate and sanitize incoming messages from the Webview before acting.
 */
export function validateWebviewMessage(
  raw: unknown,
  recentScanCount: number
): ValidatedWebviewAction | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }

  const msg = raw as Record<string, unknown>;
  switch (msg.command) {
    case 'checkBackend':
      return { command: 'checkBackend' };
    case 'toggleDetails':
      return { command: 'toggleDetails' };
    case 'cancelWorkspaceScan':
      return { command: 'cancelWorkspaceScan' };
    case 'scanPackage': {
      if (
        typeof msg.packageName !== 'string' ||
        typeof msg.taskDescription !== 'string'
      ) {
        return undefined;
      }
      return {
        command: 'scanPackage',
        packageName: msg.packageName,
        taskDescription: msg.taskDescription
      };
    }
    case 'selectScan': {
      if (
        typeof msg.index !== 'number' ||
        !Number.isInteger(msg.index) ||
        msg.index < 0 ||
        msg.index >= recentScanCount
      ) {
        return undefined;
      }
      return { command: 'selectScan', index: msg.index };
    }
    case 'scanWorkspace': {
      if (
        msg.workspacePath !== undefined &&
        typeof msg.workspacePath !== 'string'
      ) {
        return undefined;
      }
      return {
        command: 'scanWorkspace',
        workspacePath: msg.workspacePath
      };
    }
    case 'selectWorkspace': {
      if (typeof msg.workspacePath !== 'string') {
        return undefined;
      }
      return {
        command: 'selectWorkspace',
        workspacePath: msg.workspacePath
      };
    }
    case 'updateWorkspaceFilter': {
      if (
        typeof msg.searchQuery !== 'string' ||
        typeof msg.decisionFilter !== 'string' ||
        !VALID_FILTERS.has(msg.decisionFilter as WorkspaceDecisionFilter)
      ) {
        return undefined;
      }
      return {
        command: 'updateWorkspaceFilter',
        searchQuery: msg.searchQuery,
        decisionFilter: msg.decisionFilter as WorkspaceDecisionFilter
      };
    }
    case 'checkMcpConnection':
      return { command: 'checkMcpConnection' };
    case 'clearHistory':
      return { command: 'clearHistory' };
    case 'resetSettings':
      return { command: 'resetSettings' };
    case 'viewHistoryRecord':
      return typeof msg.id === 'string' && msg.id
        ? { command: 'viewHistoryRecord', id: msg.id }
        : undefined;
    case 'deleteHistoryRecord':
      return typeof msg.id === 'string' && msg.id
        ? { command: 'deleteHistoryRecord', id: msg.id }
        : undefined;
    case 'exportHistory':
      return msg.format === 'json' || msg.format === 'csv'
        ? { command: 'exportHistory', format: msg.format }
        : undefined;
    case 'browseSettingPath':
      return msg.key === 'pythonPath' ||
        msg.key === 'backendPath' ||
        msg.key === 'controlledVenvPath'
        ? { command: 'browseSettingPath', key: msg.key }
        : undefined;
    case 'updateHistoryFilter':
      return msg.query && typeof msg.query === 'object'
        ? {
            command: 'updateHistoryFilter',
            query: msg.query as HistoryQueryOptions
          }
        : undefined;
    case 'saveSettings':
      return msg.settings && typeof msg.settings === 'object'
        ? {
            command: 'saveSettings',
            settings: msg.settings as Partial<PycaptaSettingsSnapshot>
          }
        : undefined;
    case 'installPackage': {
      if (
        typeof msg.packageName !== 'string' ||
        (msg.taskDescription !== undefined &&
          typeof msg.taskDescription !== 'string')
      ) {
        return undefined;
      }
      return {
        command: 'installPackage',
        packageName: msg.packageName,
        taskDescription: msg.taskDescription
      };
    }
    default:
      return undefined;
  }
}

/**
 * Escape HTML special characters so backend-provided strings render safely.
 */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
