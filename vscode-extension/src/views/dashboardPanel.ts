import * as vscode from 'vscode';
import {
  BackendStatus,
  PackageAnalysisResult
} from '../services/backendService';
import { createNonce } from '../utils/validation';
import {
  HistoryQueryOptions
} from '../services/historyService';
import {
  FIXED_BACKEND_POLICY,
  PycaptaSettingsSnapshot
} from '../services/settingsService';
import {
  computeSecurityOverview,
  DashboardViewState,
  escapeHtml,
  filterWorkspaceRows,
  ScanState,
  validateWebviewMessage,
  WorkspaceDecisionFilter
} from './dashboardViewModel';

export interface DashboardActions {
  onCheckBackend: () => void | Promise<void>;
  onScanPackage: (
    packageName: string,
    taskDescription: string
  ) => void | Promise<void>;
  onSelectScan?: (index: number) => void;
  onToggleDetails?: () => void;
  onScanWorkspace?: (workspacePath?: string) => void | Promise<void>;
  onCancelWorkspaceScan?: () => void;
  onSelectWorkspace?: (workspacePath: string) => void;
  onUpdateWorkspaceFilter?: (
    searchQuery: string,
    decisionFilter: WorkspaceDecisionFilter
  ) => void;
  onInstallPackage?: (
    packageName: string,
    taskDescription?: string
  ) => void | Promise<void>;
  onCheckMcpConnection?: () => void | Promise<void>;
  onUpdateHistoryFilter?: (query: HistoryQueryOptions) => void;
  onViewHistoryRecord?: (id: string) => void;
  onDeleteHistoryRecord?: (id: string) => void;
  onClearHistory?: () => void | Promise<void>;
  onExportHistory?: (format: 'json' | 'csv') => void | Promise<void>;
  onSaveSettings?: (
    settings: Partial<PycaptaSettingsSnapshot>
  ) => void | Promise<void>;
  onResetSettings?: () => void | Promise<void>;
  onBrowseSettingPath?: (
    key: 'pythonPath' | 'backendPath' | 'controlledVenvPath'
  ) => void | Promise<void>;
}

/**
 * Manages the PyCAPTA Security Guard Webview dashboard panel.
 */
export class DashboardPanel implements vscode.Disposable {
  public static readonly viewType = 'pycapta.dashboard';
  private static currentPanel: DashboardPanel | undefined;

  private readonly panel: vscode.WebviewPanel;
  private readonly extensionUri: vscode.Uri;
  private readonly disposables: vscode.Disposable[] = [];
  private state: DashboardViewState;

  private constructor(
    panel: vscode.WebviewPanel,
    extensionUri: vscode.Uri,
    initialState: DashboardViewState,
    actions?: DashboardActions
  ) {
    this.panel = panel;
    this.extensionUri = extensionUri;
    this.state = initialState;
    this.panel.webview.html = this.buildHtml(this.panel.webview, this.state);

    if (actions) {
      this.panel.webview.onDidReceiveMessage(
        async (rawMessage: unknown) => {
          const validated = validateWebviewMessage(
            rawMessage,
            this.state.recentScans.length
          );
          if (!validated) {
            return;
          }

          if (validated.command === 'checkBackend') {
            await actions.onCheckBackend();
          } else if (validated.command === 'scanPackage') {
            await actions.onScanPackage(
              validated.packageName,
              validated.taskDescription
            );
          } else if (validated.command === 'selectScan') {
            actions.onSelectScan?.(validated.index);
          } else if (validated.command === 'toggleDetails') {
            actions.onToggleDetails?.();
          } else if (validated.command === 'scanWorkspace') {
            await actions.onScanWorkspace?.(validated.workspacePath);
          } else if (validated.command === 'cancelWorkspaceScan') {
            actions.onCancelWorkspaceScan?.();
          } else if (validated.command === 'selectWorkspace') {
            actions.onSelectWorkspace?.(validated.workspacePath);
          } else if (validated.command === 'updateWorkspaceFilter') {
            actions.onUpdateWorkspaceFilter?.(
              validated.searchQuery,
              validated.decisionFilter
            );
          } else if (validated.command === 'installPackage') {
            await actions.onInstallPackage?.(
              validated.packageName,
              validated.taskDescription
            );
          } else if (validated.command === 'checkMcpConnection') {
            await actions.onCheckMcpConnection?.();
          } else if (validated.command === 'updateHistoryFilter') {
            actions.onUpdateHistoryFilter?.(validated.query);
          } else if (validated.command === 'viewHistoryRecord') {
            actions.onViewHistoryRecord?.(validated.id);
          } else if (validated.command === 'deleteHistoryRecord') {
            actions.onDeleteHistoryRecord?.(validated.id);
          } else if (validated.command === 'clearHistory') {
            await actions.onClearHistory?.();
          } else if (validated.command === 'exportHistory') {
            await actions.onExportHistory?.(validated.format);
          } else if (validated.command === 'saveSettings') {
            await actions.onSaveSettings?.(validated.settings);
          } else if (validated.command === 'resetSettings') {
            await actions.onResetSettings?.();
          } else if (validated.command === 'browseSettingPath') {
            await actions.onBrowseSettingPath?.(validated.key);
          }
        },
        null,
        this.disposables
      );
    }

    this.panel.onDidDispose(() => this.dispose(), null, this.disposables);
  }

  public static createOrShow(
    extensionUri: vscode.Uri,
    initialState: DashboardViewState,
    actions?: DashboardActions
  ): DashboardPanel {
    const column = vscode.window.activeTextEditor
      ? vscode.window.activeTextEditor.viewColumn
      : vscode.ViewColumn.One;

    if (DashboardPanel.currentPanel) {
      DashboardPanel.currentPanel.panel.reveal(column);
      DashboardPanel.currentPanel.update(initialState);
      return DashboardPanel.currentPanel;
    }

    const panel = vscode.window.createWebviewPanel(
      DashboardPanel.viewType,
      'PyCAPTA Security Guard',
      column ?? vscode.ViewColumn.One,
      {
        enableScripts: true,
        localResourceRoots: [vscode.Uri.joinPath(extensionUri, 'media')]
      }
    );

    DashboardPanel.currentPanel = new DashboardPanel(
      panel,
      extensionUri,
      initialState,
      actions
    );
    return DashboardPanel.currentPanel;
  }

  public static updateIfVisible(state: DashboardViewState): void {
    if (DashboardPanel.currentPanel) {
      DashboardPanel.currentPanel.update(state);
    }
  }

  public update(state: DashboardViewState): void {
    this.state = state;
    this.panel.webview.html = this.buildHtml(this.panel.webview, this.state);
  }

  public dispose(): void {
    DashboardPanel.currentPanel = undefined;
    this.panel.dispose();
    while (this.disposables.length > 0) {
      const item = this.disposables.pop();
      item?.dispose();
    }
  }

  private buildHtml(
    webview: vscode.Webview,
    viewState: DashboardViewState
  ): string {
    const nonce = createNonce();
    const styleUri = webview.asWebviewUri(
      vscode.Uri.joinPath(this.extensionUri, 'media', 'dashboard.css')
    );
    const scriptUri = webview.asWebviewUri(
      vscode.Uri.joinPath(this.extensionUri, 'media', 'dashboard.js')
    );

    const csp = [
      "default-src 'none'",
      `style-src ${webview.cspSource}`,
      `img-src ${webview.cspSource}`,
      `script-src 'nonce-${nonce}'`
    ].join('; ');

    const { backendStatus, scanState, lastScanResult, lastScanError, recentScans } =
      viewState;

    const statusBadgeClass = this.getStatusBadgeClass(backendStatus);
    const overviewHtml = this.renderOverviewSection(viewState);
    const assessmentHtml = this.renderAssessmentSection(
      scanState,
      viewState.scanningPackage,
      lastScanResult,
      lastScanError,
      viewState.showDetails
    );
    const breakdownHtml = this.renderRiskBreakdownSection(lastScanResult);
    const recentScansHtml = this.renderRecentScansSection(recentScans);
    const installationProtectionHtml =
      this.renderInstallationProtectionSection(viewState);
    const aiAgentIntegrationHtml =
      this.renderAiAgentIntegrationSection(viewState);
    const workspaceScannerHtml = this.renderWorkspaceScannerSection(viewState);
    const historyAnalyticsHtml = this.renderHistoryAndAnalyticsSection(viewState);
    const settingsHtml = this.renderSettingsSection(viewState);

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="${csp}" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PyCAPTA Security Guard</title>
  <link rel="stylesheet" href="${escapeHtml(String(styleUri))}" />
</head>
<body>
  <header class="header">
    <div class="brand">
      <div class="shield-icon" aria-hidden="true">PG</div>
      <div>
        <h1>PyCAPTA Security Guard</h1>
        <p class="subtitle">Context- and Provenance-Aware Package Security</p>
      </div>
    </div>
    <div class="header-controls">
      <span class="badge ${statusBadgeClass}" data-testid="backend-status">${escapeHtml(backendStatus.state)}</span>
      <button id="btn-refresh-backend" class="secondary" type="button">Refresh</button>
    </div>
  </header>

  <section aria-label="Security Overview">
    ${overviewHtml}
  </section>

  <main class="main-grid">
    <section class="card" aria-label="Package Scanner">
      <div class="card-header">
        <h2>Package Scanner</h2>
        <span class="badge badge-neutral">${escapeHtml(scanState)}</span>
      </div>
      <form id="scan-form">
        <div class="form-group">
          <label for="pkg-input">Package Name</label>
          <input id="pkg-input" type="text" placeholder="e.g., requests" required />
        </div>
        <div class="form-group">
          <label for="task-input">Task Description</label>
          <textarea id="task-input" rows="2" placeholder="e.g., Make HTTP GET requests to a REST API" required></textarea>
        </div>
        <button id="btn-scan-package" type="submit">Scan Package</button>
      </form>
      ${scanState === 'Scan in progress' ? `<p class="muted" style="margin-top:10px;">Scanning "${escapeHtml(viewState.scanningPackage ?? '')}"...</p>` : ''}
      ${scanState === 'Scan failed' ? `<p class="error-text">${escapeHtml(lastScanError ?? 'Scan failed.')}</p>` : ''}
    </section>

    <section class="card" aria-label="Latest Security Assessment">
      <div class="card-header">
        <h2>Latest Security Assessment</h2>
        ${lastScanResult ? `<button id="btn-toggle-details" class="secondary" type="button">${viewState.showDetails ? 'Hide Details' : 'Show Details'}</button>` : ''}
      </div>
      ${assessmentHtml}
    </section>

    <section class="card" aria-label="Risk Breakdown">
      <div class="card-header">
        <h2>Risk Breakdown</h2>
      </div>
      ${breakdownHtml}
    </section>

    <section class="card" aria-label="Recent Scans">
      <div class="card-header">
        <h2>Recent Scans</h2>
      </div>
      ${recentScansHtml}
    </section>

    <section class="card" aria-label="Installation Protection">
      ${installationProtectionHtml}
    </section>

    <section class="card" aria-label="AI Agent Integration">
      ${aiAgentIntegrationHtml}
    </section>

    <section class="card full-width" aria-label="Workspace Dependency Scanner">
      ${workspaceScannerHtml}
    </section>

    <section class="card full-width" aria-label="Security History and Analytics">
      ${historyAnalyticsHtml}
    </section>

    <section class="card full-width" aria-label="Settings Management">
      ${settingsHtml}
    </section>
  </main>

  <script nonce="${nonce}" src="${escapeHtml(String(scriptUri))}"></script>
</body>
</html>`;
  }

  private getStatusBadgeClass(status: BackendStatus): string {
    if (status.state === 'Connected') {
      return 'badge-allow';
    }
    if (status.state === 'Checking') {
      return 'badge-review';
    }
    if (status.state === 'Backend error') {
      return 'badge-block';
    }
    return 'badge-neutral';
  }

  private renderOverviewSection(viewState: DashboardViewState): string {
    const overview = computeSecurityOverview(viewState.recentScans);
    if (!overview.hasHistory) {
      return `
        <div class="card" style="margin-bottom:18px;">
          <div class="card-header">
            <h2>Security Overview</h2>
          </div>
          <p class="muted">No scan history available</p>
        </div>
      `;
    }

    return `
      <div class="overview-grid">
        <div class="stat-card">
          <div class="stat-label">Total Packages Scanned</div>
          <div class="stat-value">${overview.total}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">ALLOW</div>
          <div class="stat-value" style="color:var(--pycapta-allow);">${overview.allow}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">REVIEW</div>
          <div class="stat-value" style="color:var(--pycapta-review);">${overview.review}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">BLOCK</div>
          <div class="stat-value" style="color:var(--pycapta-block);">${overview.block}</div>
        </div>
      </div>
    `;
  }

  private renderAssessmentSection(
    scanState: ScanState,
    scanningPackage?: string,
    result?: PackageAnalysisResult,
    error?: string,
    showDetails = false
  ): string {
    if (scanState === 'No scan performed') {
      return '<p class="muted">No scan performed yet.</p>';
    }
    if (scanState === 'Scan in progress') {
      return `<p class="muted">Analyzing "${escapeHtml(scanningPackage ?? '')}" via PyCAPTA backend...</p>`;
    }
    if (scanState === 'Scan failed') {
      return `<p class="error-text">${escapeHtml(error ?? 'Scan failed.')}</p>`;
    }
    if (!result) {
      return '<p class="muted">No assessment available.</p>';
    }

    const decisionClass =
      result.decision === 'ALLOW'
        ? 'badge-allow'
        : result.decision === 'REVIEW'
          ? 'badge-review'
          : 'badge-block';

    const sim = result.context?.similarity_score;
    const simDisplay = typeof sim === 'number' ? sim.toFixed(4) : 'Not available';
    const age = result.provenance?.package_age_days;
    const ageDisplay = typeof age === 'number' ? `${age} days` : 'Not available';
    const releases = result.provenance?.total_releases;
    const releasesDisplay =
      typeof releases === 'number' ? String(releases) : 'Not available';
    const repoUrl = result.provenance?.repository_url ?? 'Not available';
    const hashesCount = Array.isArray(result.provenance?.sha256_hashes)
      ? String(result.provenance?.sha256_hashes.length)
      : 'Not available';
    const missing = result.risk?.missing_evidence ?? [];

    const detailsHtml = showDetails
      ? `
        <div class="details-box">
          <div class="kv"><strong>Package Age:</strong> ${escapeHtml(ageDisplay)}</div>
          <div class="kv"><strong>Total Releases:</strong> ${escapeHtml(releasesDisplay)}</div>
          <div class="kv"><strong>Repository URL:</strong> ${escapeHtml(repoUrl)}</div>
          <div class="kv"><strong>SHA256 Hashes:</strong> ${escapeHtml(hashesCount)}</div>
          <div class="kv"><strong>Missing Evidence:</strong> ${missing.length > 0 ? escapeHtml(missing.join(', ')) : 'None'}</div>
        </div>
      `
      : '';

    const taskDesc = result.context?.task_description ?? '';
    let actionHtml = '';
    if (result.decision === 'ALLOW') {
      actionHtml = `<div style="margin-top:10px;"><button type="button" data-install-package="${escapeHtml(result.package_name)}" data-install-task="${escapeHtml(taskDesc)}">Install into Controlled Venv</button></div>`;
    } else if (result.decision === 'REVIEW') {
      actionHtml = `<div style="margin-top:10px;"><button type="button" class="secondary" data-install-package="${escapeHtml(result.package_name)}" data-install-task="${escapeHtml(taskDesc)}">Review and Approve Install</button></div>`;
    } else {
      actionHtml = `<p class="error-text" style="margin-top:10px;">Installation denied: BLOCK decisions cannot be overridden.</p>`;
    }

    return `
      <div class="kv"><strong>Package Name:</strong> ${escapeHtml(result.package_name)}</div>
      <div class="kv"><strong>Final Decision:</strong> <span class="badge ${decisionClass}">${escapeHtml(result.decision)}</span></div>
      <div class="kv"><strong>Overall Risk Score:</strong> ${result.overall_risk.toFixed(2)} / 100</div>
      <div class="kv"><strong>Context Similarity:</strong> ${escapeHtml(simDisplay)}</div>
      <div class="kv"><strong>Package Existence:</strong> ${result.package_exists ? 'Exists on PyPI' : 'Not found on PyPI'}</div>
      <div class="kv"><strong>Reason:</strong> ${escapeHtml(result.reason)}</div>
      ${actionHtml}
      ${detailsHtml}
    `;
  }

  private renderRiskBreakdownSection(result?: PackageAnalysisResult): string {
    if (!result) {
      return '<p class="muted">Run a package scan to inspect provenance, context, and overall risk.</p>';
    }

    const provRisk = result.risk?.provenance_risk;
    const ctxRisk = result.risk?.context_risk;
    const overallRisk = result.overall_risk;

    return `
      ${this.renderProgressBar('Provenance Risk', provRisk)}
      ${this.renderProgressBar('Context Risk', ctxRisk)}
      ${this.renderProgressBar('Overall Risk', overallRisk)}
    `;
  }

  private renderProgressBar(label: string, score?: number): string {
    if (typeof score !== 'number' || Number.isNaN(score)) {
      return `
        <div class="progress-row">
          <div class="progress-label"><span>${escapeHtml(label)}</span><span>Not available</span></div>
        </div>
      `;
    }

    const clamped = Math.max(0, Math.min(100, score));
    const fillClass =
      clamped <= 30 ? 'fill-allow' : clamped <= 70 ? 'fill-review' : 'fill-block';

    return `
      <div class="progress-row">
        <div class="progress-label">
          <span>${escapeHtml(label)}</span>
          <span>${clamped.toFixed(2)} / 100</span>
        </div>
        <div class="progress-track">
          <div class="progress-fill ${fillClass}" style="width:${clamped.toFixed(1)}%;"></div>
        </div>
      </div>
    `;
  }

  private renderRecentScansSection(
    recentScans: DashboardViewState['recentScans']
  ): string {
    if (recentScans.length === 0) {
      return '<p class="muted">No scans completed in this session.</p>';
    }

    return `
      <ul class="scan-list">
        ${recentScans
          .map((entry, index) => {
            const dec = entry.result.decision;
            const cls =
              dec === 'ALLOW'
                ? 'badge-allow'
                : dec === 'REVIEW'
                  ? 'badge-review'
                  : 'badge-block';
            return `
              <li class="scan-item">
                <div>
                  <strong>${escapeHtml(entry.result.package_name)}</strong>
                  <div class="muted" style="font-size:0.78rem;">${escapeHtml(entry.timestamp)}</div>
                </div>
                <div style="display:flex;align-items:center;gap:8px;">
                  <span class="badge ${cls}">${escapeHtml(dec)} (${entry.result.overall_risk.toFixed(1)})</span>
                  <button class="secondary" type="button" data-scan-index="${index}">View</button>
                </div>
              </li>
            `;
          })
          .join('')}
      </ul>
    `;
  }

  private renderWorkspaceScannerSection(viewState: DashboardViewState): string {
    const folders = viewState.workspaceFolders ?? [];
    const selectedPath =
      viewState.selectedWorkspacePath ?? folders[0]?.path ?? '';
    const wsState = viewState.workspaceScanState ?? 'Idle';
    const summary = viewState.workspaceScanSummary;
    const searchQuery = viewState.workspaceSearchQuery ?? '';
    const decisionFilter = viewState.workspaceDecisionFilter ?? 'ALL';

    const folderSelector =
      folders.length === 0
        ? '<span class="muted">No workspace folder open.</span>'
        : folders.length === 1
          ? `<span class="muted"><strong>Workspace:</strong> ${escapeHtml(folders[0].name)} (${escapeHtml(folders[0].path)})</span>`
          : `<select id="ws-folder-select" aria-label="Select workspace folder">${folders
              .map(
                (f) =>
                  `<option value="${escapeHtml(f.path)}"${f.path === selectedPath ? ' selected' : ''}>${escapeHtml(f.name)} (${escapeHtml(f.path)})</option>`
              )
              .join('')}</select>`;

    const actionButtons =
      wsState === 'Scanning'
        ? '<button id="btn-cancel-workspace" class="secondary" type="button">Cancel Scan</button>'
        : `<button id="btn-scan-workspace" type="button"${folders.length === 0 ? ' disabled' : ''}>Scan Workspace</button>`;

    let bodyHtml = '<p class="muted">Click "Scan Workspace" to detect Python manifests and assess dependencies.</p>';
    if (wsState === 'Scanning') {
      bodyHtml = `<p class="muted">${escapeHtml(viewState.workspaceProgressText ?? 'Scanning workspace dependencies...')}</p>`;
    } else if (wsState === 'Failed') {
      bodyHtml = `<p class="error-text">${escapeHtml(viewState.workspaceScanError ?? 'Workspace scan failed.')}</p>`;
    } else if (summary) {
      const filteredRows = filterWorkspaceRows(
        summary.rows,
        searchQuery,
        decisionFilter
      );
      const tableRowsHtml =
        filteredRows.length === 0
          ? '<tr><td colspan="8" class="muted">No dependencies match the current filter.</td></tr>'
          : filteredRows
              .map((row) => {
                const riskText =
                  typeof row.riskScore === 'number'
                    ? row.riskScore.toFixed(2)
                    : '—';
                const decText = row.decision ?? '—';
                const decBadge =
                  row.decision === 'ALLOW'
                    ? 'badge-allow'
                    : row.decision === 'REVIEW'
                      ? 'badge-review'
                      : row.decision === 'BLOCK'
                        ? 'badge-block'
                        : 'badge-neutral';
                const taskCtx =
                  row.rawResult?.context?.task_description ??
                  `Workspace Python dependency (${row.sourceManifest})`;
                let rowActionHtml = '—';
                if (row.assessmentStatus === 'ASSESSED' && row.decision === 'ALLOW') {
                  rowActionHtml = `<button type="button" data-install-package="${escapeHtml(row.packageName)}" data-install-task="${escapeHtml(taskCtx)}">Install</button>`;
                } else if (
                  row.assessmentStatus === 'ASSESSED' &&
                  row.decision === 'REVIEW'
                ) {
                  rowActionHtml = `<button type="button" class="secondary" data-install-package="${escapeHtml(row.packageName)}" data-install-task="${escapeHtml(taskCtx)}">Review &amp; Approve</button>`;
                } else if (row.decision === 'BLOCK') {
                  rowActionHtml = '<span class="error-text">Denied</span>';
                }
                return `
                  <tr>
                    <td><strong>${escapeHtml(row.packageName)}</strong></td>
                    <td>${escapeHtml(row.declaredVersion)}</td>
                    <td>${escapeHtml(row.installedVersion)}</td>
                    <td>${escapeHtml(row.sourceManifest)}</td>
                    <td>${escapeHtml(riskText)}</td>
                    <td><span class="badge ${decBadge}">${escapeHtml(decText)}</span></td>
                    <td>${escapeHtml(row.assessmentStatus)}${row.reason ? `<div class="muted" style="font-size:0.78rem;">${escapeHtml(row.reason)}</div>` : ''}</td>
                    <td>${rowActionHtml}</td>
                  </tr>
                `;
              })
              .join('');

      bodyHtml = `
        <div class="mini-stats">
          <span class="mini-stat">Total: <strong>${summary.totalDependencies}</strong></span>
          <span class="mini-stat">Assessed: <strong>${summary.assessedCount}</strong></span>
          <span class="mini-stat" style="color:var(--pycapta-allow);">ALLOW: <strong>${summary.allowCount}</strong></span>
          <span class="mini-stat" style="color:var(--pycapta-review);">REVIEW: <strong>${summary.reviewCount}</strong></span>
          <span class="mini-stat" style="color:var(--pycapta-block);">BLOCK: <strong>${summary.blockCount}</strong></span>
          <span class="mini-stat">Failed: <strong>${summary.failedCount}</strong></span>
          <span class="mini-stat">Unsupported: <strong>${summary.unsupportedCount}</strong></span>
        </div>
        ${summary.installedDetectionError ? `<p class="muted" style="margin-bottom:8px;">Installed package check unavailable: ${escapeHtml(summary.installedDetectionError)}</p>` : ''}
        <div class="toolbar">
          <input id="ws-search-input" type="text" placeholder="Filter by package or manifest..." value="${escapeHtml(searchQuery)}" aria-label="Search workspace packages" />
          <select id="ws-decision-filter" aria-label="Filter by decision">
            ${(['ALL', 'ALLOW', 'REVIEW', 'BLOCK', 'FAILED', 'UNSUPPORTED'] as const)
              .map(
                (opt) =>
                  `<option value="${opt}"${opt === decisionFilter ? ' selected' : ''}>${opt}</option>`
              )
              .join('')}
          </select>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Package</th>
                <th>Declared</th>
                <th>Installed</th>
                <th>Manifest</th>
                <th>Risk</th>
                <th>Decision</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${tableRowsHtml}
            </tbody>
          </table>
        </div>
      `;
    }

    return `
      <div class="card-header">
        <h2>Workspace Package Scanner</h2>
        <span class="badge badge-neutral">${escapeHtml(wsState)}</span>
      </div>
      <div class="toolbar">
        ${folderSelector}
        ${actionButtons}
      </div>
      ${bodyHtml}
    `;
  }

  private renderInstallationProtectionSection(
    viewState: DashboardViewState
  ): string {
    const instState = viewState.installationState ?? 'Idle';
    const last = viewState.lastInstallationResult;
    const history = viewState.installationHistory ?? [];
    const venvPath = viewState.controlledVenvPath ?? '(default .pycapta-venv)';

    let statusHtml = '<p class="muted">No controlled installation attempted in this session.</p>';
    if (instState === 'Installing') {
      statusHtml = `<p class="muted">Verifying artifact SHA256 and installing "${escapeHtml(viewState.installingPackage ?? '')}"...</p>`;
    } else if (instState === 'Failed' && viewState.lastInstallationError) {
      statusHtml = `<p class="error-text">${escapeHtml(viewState.lastInstallationError)}</p>`;
    } else if (last) {
      const badgeCls =
        last.installation_status === 'INSTALLED'
          ? 'badge-allow'
          : last.installation_status === 'APPROVAL_REQUIRED'
            ? 'badge-review'
            : 'badge-block';
      statusHtml = `
        <div class="kv"><strong>Last Package:</strong> ${escapeHtml(last.package_name)}${last.version ? `==${escapeHtml(last.version)}` : ''}</div>
        <div class="kv"><strong>Status:</strong> <span class="badge ${badgeCls}">${escapeHtml(last.installation_status)}</span></div>
        <div class="kv"><strong>Artifact Verified:</strong> ${last.artifact_verified ? 'SHA256 Verified' : 'Not verified'}</div>
        ${last.artifact_sha256 ? `<div class="kv"><strong>SHA256:</strong> ${escapeHtml(last.artifact_sha256)}</div>` : ''}
        <div class="kv"><strong>Details:</strong> ${escapeHtml(last.message)}</div>
      `;
    }

    const historyHtml =
      history.length === 0
        ? ''
        : `<ul class="scan-list" style="margin-top:10px;">${history
            .slice(0, 5)
            .map(
              (h) =>
                `<li class="scan-item"><span><strong>${escapeHtml(h.result.package_name)}</strong>${h.result.version ? `==${escapeHtml(h.result.version)}` : ''}</span><span class="badge badge-neutral">${escapeHtml(h.result.installation_status)}</span></li>`
            )
            .join('')}</ul>`;

    return `
      <div class="card-header">
        <h2>Installation Protection</h2>
        <span class="badge badge-allow">Controlled Venv Active</span>
      </div>
      <div class="kv"><strong>Target Venv:</strong> ${escapeHtml(venvPath)}</div>
      ${statusHtml}
      ${historyHtml}
      <p class="muted" style="margin-top:10px;font-size:0.78rem;">Note: This extension enforces policy for PyCAPTA-initiated installs only; arbitrary external terminal commands are not universally intercepted.</p>
    `;
  }

  private renderAiAgentIntegrationSection(
    viewState: DashboardViewState
  ): string {
    const mcp = viewState.mcpStatus ?? {
      state: 'Disconnected' as const,
      connected: false,
      statusText: 'Not checked – Run "PyCAPTA: Check MCP Connection".',
      tools: []
    };
    const mcpBadge =
      mcp.state === 'Connected'
        ? 'badge-allow'
        : mcp.state === 'Checking'
          ? 'badge-review'
          : mcp.state === 'Backend error'
            ? 'badge-block'
            : 'badge-neutral';

    const toolsHtml =
      mcp.tools.length === 0
        ? '<p class="muted" style="margin-top:6px;">No MCP tools discovered yet. Click "Check MCP Connection" to probe the stdio server.</p>'
        : `<ul class="scan-list" style="margin-top:8px;">${mcp.tools
            .map(
              (t) =>
                `<li class="scan-item"><strong>${escapeHtml(t.name)}</strong><span class="muted" style="font-size:0.8rem;">${escapeHtml(t.description)}</span></li>`
            )
            .join('')}</ul>`;

    const sp = viewState.systemProtectionStatus;
    const spHtml = sp
      ? `<div class="kv"><strong>System Gateway:</strong> ${sp.gatewayPresent ? 'Available' : 'Missing'} (mode: ${escapeHtml(sp.mode)})</div>
         <div class="kv"><strong>System Events:</strong> ${sp.detectedAttempts} detected, ${sp.blockedAttempts} blocked</div>`
      : '';
    return `
      <div class="card-header">
        <h2>AI Agent &amp; System Protection</h2>
        <span class="badge ${mcpBadge}">${escapeHtml(mcp.state)}</span>
      </div>
      <div class="kv"><strong>Python Backend:</strong> ${escapeHtml(viewState.backendStatus.state)} (${escapeHtml(viewState.backendStatus.statusText)})</div>
      <div class="kv"><strong>MCP Status:</strong> ${escapeHtml(mcp.statusText)}</div>
      <div class="kv"><strong>Antigravity Hook:</strong> ${viewState.agentAutomationStatus?.antigravityHookConfigured ? 'Enforced (.agents/hooks.json)' : 'Not configured'}</div>
      <div class="kv"><strong>Advisory Rules:</strong> ${viewState.agentAutomationStatus?.agentsMdPresent ? 'Present (AGENTS.md)' : 'Missing'}</div>
      ${spHtml}
      ${mcp.lastConnectedAt ? `<div class="kv"><strong>Last Connected:</strong> ${escapeHtml(mcp.lastConnectedAt)}</div>` : ''}
      ${mcp.error ? `<p class="error-text">${escapeHtml(mcp.error)}</p>` : ''}
      <div style="margin-top:10px;">
        <button id="btn-check-mcp" class="secondary" type="button">Check MCP Connection</button>
      </div>
      ${toolsHtml}
      <p class="muted" style="margin-top:10px;font-size:0.78rem;">Antigravity workspace config: <code>.agents/mcp_config.json</code> (stdio: <code>python -m mcp_server.server</code>).</p>
    `;
  }

  private renderHistoryAndAnalyticsSection(
    viewState: DashboardViewState
  ): string {
    const analytics = viewState.historyAnalytics;
    const hist = viewState.historyResult;
    const q = viewState.historyQuery ?? {};
    const selected = viewState.selectedHistoryRecord;

    const analyticsHtml =
      !analytics || analytics.totalAssessments === 0 && analytics.installationAttempts === 0
        ? '<p class="muted">No persistent security history recorded yet.</p>'
        : `
          <div class="mini-stats">
            <span class="mini-stat">Assessments: <strong>${analytics.totalAssessments}</strong></span>
            <span class="mini-stat" style="color:var(--pycapta-allow);">ALLOW: <strong>${analytics.allowCount}</strong></span>
            <span class="mini-stat" style="color:var(--pycapta-review);">REVIEW: <strong>${analytics.reviewCount}</strong></span>
            <span class="mini-stat" style="color:var(--pycapta-block);">BLOCK: <strong>${analytics.blockCount}</strong></span>
            <span class="mini-stat">Install Attempts: <strong>${analytics.installationAttempts}</strong></span>
            <span class="mini-stat">Installed: <strong>${analytics.successfulInstallations}</strong></span>
            <span class="mini-stat">Failed Installs: <strong>${analytics.failedInstallations}</strong></span>
            <span class="mini-stat">Avg Risk: <strong>${analytics.averageRiskScore !== null ? analytics.averageRiskScore.toFixed(2) : 'N/A'}</strong></span>
          </div>
          ${
            analytics.riskTrend.length > 0
              ? `<div class="muted" style="font-size:0.8rem;margin-bottom:10px;">Risk Trend: ${analytics.riskTrend
                  .map((p) => `${escapeHtml(p.date)}: ${p.averageRisk.toFixed(1)} (${p.count})`)
                  .join(' | ')}</div>`
              : ''
          }
        `;

    const rowsHtml =
      !hist || hist.records.length === 0
        ? '<tr><td colspan="7" class="muted">No matching history records.</td></tr>'
        : hist.records
            .map((rec) => {
              const riskText =
                typeof rec.overallRisk === 'number'
                  ? rec.overallRisk.toFixed(2)
                  : '—';
              return `
                <tr>
                  <td><strong>${escapeHtml(rec.packageName)}</strong>${rec.packageVersion ? `==${escapeHtml(rec.packageVersion)}` : ''}</td>
                  <td>${escapeHtml(rec.timestamp)}</td>
                  <td>${escapeHtml(rec.source)} (${escapeHtml(rec.recordKind)})</td>
                  <td>${escapeHtml(rec.decision ?? '—')}</td>
                  <td>${escapeHtml(riskText)}</td>
                  <td>${escapeHtml(rec.installationStatus ?? '—')}</td>
                  <td>
                    <button class="secondary" type="button" data-history-view="${escapeHtml(rec.id)}">Details</button>
                    <button class="secondary" type="button" data-history-delete="${escapeHtml(rec.id)}">Delete</button>
                  </td>
                </tr>
              `;
            })
            .join('');

    const detailsHtml = selected
      ? `<div class="details-box">
           <div class="kv"><strong>Record ID:</strong> ${escapeHtml(selected.id)}</div>
           <div class="kv"><strong>Package:</strong> ${escapeHtml(selected.packageName)}</div>
           <div class="kv"><strong>Task:</strong> ${escapeHtml(selected.taskDescription ?? 'N/A')}</div>
           <div class="kv"><strong>Reason:</strong> ${escapeHtml(selected.reason ?? 'N/A')}</div>
           <div class="kv"><strong>Target Env:</strong> ${escapeHtml(selected.targetEnvironment ?? 'N/A')}</div>
         </div>`
      : '';

    return `
      <div class="card-header">
        <h2>Security History &amp; Analytics</h2>
        <div style="display:flex;gap:8px;">
          <button id="btn-export-json" class="secondary" type="button">Export JSON</button>
          <button id="btn-export-csv" class="secondary" type="button">Export CSV</button>
          <button id="btn-clear-history" class="secondary" type="button">Clear History</button>
        </div>
      </div>
      ${viewState.historyStorageError ? `<p class="error-text">${escapeHtml(viewState.historyStorageError)}</p>` : ''}
      ${analyticsHtml}
      <div class="toolbar">
        <input id="hist-search" type="text" placeholder="Search package..." value="${escapeHtml(q.searchQuery ?? '')}" />
        <select id="hist-decision">
          ${(['ALL', 'ALLOW', 'REVIEW', 'BLOCK'] as const)
            .map((d) => `<option value="${d}"${(q.decision ?? 'ALL') === d ? ' selected' : ''}>${d}</option>`)
            .join('')}
        </select>
        <select id="hist-source">
          ${(['ALL', 'manual', 'workspace', 'mcp'] as const)
            .map((s) => `<option value="${s}"${(q.source ?? 'ALL') === s ? ' selected' : ''}>${s}</option>`)
            .join('')}
        </select>
        <select id="hist-install">
          ${(['ALL', 'INSTALLED', 'REJECTED', 'APPROVAL_REQUIRED', 'FAILED'] as const)
            .map((st) => `<option value="${st}"${(q.installationStatus ?? 'ALL') === st ? ' selected' : ''}>${st}</option>`)
            .join('')}
        </select>
        <select id="hist-sort">
          <option value="newest"${(q.sortOrder ?? 'newest') === 'newest' ? ' selected' : ''}>Newest</option>
          <option value="oldest"${q.sortOrder === 'oldest' ? ' selected' : ''}>Oldest</option>
        </select>
        <input id="hist-from" type="date" value="${escapeHtml(q.fromDate ?? '')}" aria-label="From date" />
        <input id="hist-to" type="date" value="${escapeHtml(q.toDate ?? '')}" aria-label="To date" />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Package</th>
              <th>Timestamp</th>
              <th>Source</th>
              <th>Decision</th>
              <th>Risk</th>
              <th>Install</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
      ${
        hist
          ? `<div class="toolbar" style="margin-top:10px;">
               <button id="btn-hist-prev" class="secondary" type="button" data-page="${hist.page}"${hist.page <= 1 ? ' disabled' : ''}>Prev</button>
               <span class="muted">Page ${hist.page} of ${hist.totalPages} (${hist.totalMatching} records)</span>
               <button id="btn-hist-next" class="secondary" type="button" data-page="${hist.page}"${hist.page >= hist.totalPages ? ' disabled' : ''}>Next</button>
             </div>`
          : ''
      }
      ${detailsHtml}
    `;
  }

  private renderSettingsSection(viewState: DashboardViewState): string {
    const s = viewState.settingsSnapshot;
    return `
      <div class="card-header">
        <h2>Settings &amp; Security Policy</h2>
        <button id="btn-reset-settings" class="secondary" type="button">Reset to Defaults</button>
      </div>
      ${viewState.settingsMessage ? `<p class="muted" style="color:var(--pycapta-allow);margin-bottom:8px;">${escapeHtml(viewState.settingsMessage)}</p>` : ''}
      ${viewState.settingsError ? `<p class="error-text" style="margin-bottom:8px;">${escapeHtml(viewState.settingsError)}</p>` : ''}
      <form id="settings-form">
        <div class="main-grid">
          <div>
            <div class="form-group">
              <label for="set-python-path">Python Executable Path</label>
              <div style="display:flex;gap:6px;">
                <input id="set-python-path" type="text" value="${escapeHtml(s?.pythonPath ?? '')}" placeholder="Auto-detected from backendPath/venv" />
                <button class="secondary" type="button" data-browse-setting="pythonPath">Browse</button>
              </div>
            </div>
            <div class="form-group">
              <label for="set-backend-path">Backend Project Path</label>
              <div style="display:flex;gap:6px;">
                <input id="set-backend-path" type="text" value="${escapeHtml(s?.backendPath ?? '')}" placeholder="Auto-detected workspace/parent" />
                <button class="secondary" type="button" data-browse-setting="backendPath">Browse</button>
              </div>
            </div>
            <div class="form-group">
              <label for="set-venv-path">Controlled Virtual Environment Path</label>
              <div style="display:flex;gap:6px;">
                <input id="set-venv-path" type="text" value="${escapeHtml(s?.controlledVenvPath ?? '')}" placeholder="Default: .pycapta-venv" />
                <button class="secondary" type="button" data-browse-setting="controlledVenvPath">Browse</button>
              </div>
            </div>
          </div>
          <div>
            <div class="form-group">
              <label for="set-timeout">Scan Timeout (seconds, 10–600)</label>
              <input id="set-timeout" type="number" min="10" max="600" value="${s?.scanTimeoutSeconds ?? 90}" />
            </div>
            <div class="form-group">
              <label for="set-concurrency">Max Concurrent Assessments (1–25)</label>
              <input id="set-concurrency" type="number" min="1" max="25" value="${s?.maxConcurrentAssessments ?? 10}" />
            </div>
            <div class="form-group">
              <label for="set-retention">History Retention Limit (10–10000)</label>
              <input id="set-retention" type="number" min="10" max="10000" value="${s?.historyRetentionLimit ?? 500}" />
            </div>
          </div>
        </div>
        <button type="submit">Save Settings</button>
      </form>
      <div class="details-box">
        <div class="kv"><strong>Fixed Backend Policy (Read-Only):</strong> ALLOW &le; ${FIXED_BACKEND_POLICY.allowMaxRisk}, REVIEW &le; ${FIXED_BACKEND_POLICY.reviewMaxRisk}, BLOCK &gt; ${FIXED_BACKEND_POLICY.reviewMaxRisk}</div>
        <div class="kv"><strong>Fixed Scoring Weights (Read-Only):</strong> Provenance ${FIXED_BACKEND_POLICY.provenanceWeight * 100}% / Context ${FIXED_BACKEND_POLICY.contextWeight * 100}%</div>
      </div>
    `;
  }
}
