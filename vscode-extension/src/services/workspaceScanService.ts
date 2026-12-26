import * as vscode from 'vscode';
import {
  BackendService,
  InstalledPackageInfo,
  PackageAnalysisResult
} from './backendService';
import {
  DetectedDependency,
  ManifestScanWarning,
  normalizePackageName,
  scanWorkspaceManifests
} from './manifestScanner';

export type WorkspacePackageStatus =
  | 'ASSESSED'
  | 'FAILED'
  | 'UNSUPPORTED'
  | 'CANCELLED';

export interface WorkspacePackageRow {
  packageName: string;
  declaredVersion: string;
  installedVersion: string;
  sourceManifest: string;
  riskScore?: number;
  decision?: 'ALLOW' | 'REVIEW' | 'BLOCK';
  assessmentStatus: WorkspacePackageStatus;
  reason?: string;
  warnings: string[];
  rawResult?: PackageAnalysisResult;
}

export interface WorkspaceScanSummary {
  workspaceName: string;
  workspacePath: string;
  manifestsFound: string[];
  totalDependencies: number;
  assessedCount: number;
  allowCount: number;
  reviewCount: number;
  blockCount: number;
  failedCount: number;
  unsupportedCount: number;
  cancelledCount: number;
  installedPackagesCount: number;
  installedDetectionError?: string;
  warnings: ManifestScanWarning[];
  rows: WorkspacePackageRow[];
  cancelled: boolean;
}

export interface WorkspaceScanProgress {
  completed: number;
  total: number;
  message: string;
}

const DEFAULT_TASK_CONTEXT =
  'Workspace Python dependency declared in project manifest';
const BATCH_CHUNK_SIZE = 10;

/**
 * Coordinates manifest scanning, read-only installed package detection,
 * and batched PyCAPTA backend assessment for a workspace folder.
 */
export class WorkspaceScanService {
  constructor(private readonly backendService: BackendService) {}

  public async scanWorkspace(
    workspaceName: string,
    workspacePath: string,
    onProgress?: (progress: WorkspaceScanProgress) => void,
    cancellationToken?: vscode.CancellationToken
  ): Promise<WorkspaceScanSummary> {
    const manifestResult = scanWorkspaceManifests(workspacePath);

    // Read-only installed package lookup (non-fatal if interpreter fails).
    const installedMap = new Map<string, string>();
    let installedDetectionError: string | undefined;
    try {
      const installed: InstalledPackageInfo[] =
        await this.backendService.listInstalledPackages();
      for (const item of installed) {
        installedMap.set(normalizePackageName(item.name), item.version);
      }
    } catch (err) {
      installedDetectionError =
        err instanceof Error ? err.message : String(err);
    }

    const supportedDeps = manifestResult.dependencies;
    const unsupportedRows: WorkspacePackageRow[] =
      manifestResult.unsupportedDeclarations.map((dep) => ({
        packageName: dep.packageName,
        declaredVersion: dep.declaredVersion,
        installedVersion:
          installedMap.get(dep.normalizedName) ?? 'Not installed',
        sourceManifest: dep.sourceManifest,
        assessmentStatus: 'UNSUPPORTED',
        reason: dep.warnings.join(' '),
        warnings: dep.warnings
      }));

    const assessedRows: WorkspacePackageRow[] = [];
    const total = supportedDeps.length;
    let completed = 0;
    let cancelled = Boolean(cancellationToken?.isCancellationRequested);

    for (let i = 0; i < supportedDeps.length; i += BATCH_CHUNK_SIZE) {
      if (cancellationToken?.isCancellationRequested) {
        cancelled = true;
        break;
      }

      const chunk = supportedDeps.slice(i, i + BATCH_CHUNK_SIZE);
      onProgress?.({
        completed,
        total,
        message: `Assessing ${completed + 1}-${Math.min(completed + chunk.length, total)} of ${total} dependencies...`
      });

      const batchRequests = chunk.map((dep: DetectedDependency) => ({
        packageName: dep.packageName,
        taskDescription: `${DEFAULT_TASK_CONTEXT} (${dep.sourceManifest})`
      }));

      try {
        const batchResults = await this.backendService.analyzeBatch(
          batchRequests,
          cancellationToken
        );

        for (let j = 0; j < chunk.length; j += 1) {
          const dep = chunk[j];
          const item = batchResults[j];
          const installedVersion =
            installedMap.get(dep.normalizedName) ?? 'Not installed';

          if (item && item.ok && item.result) {
            assessedRows.push({
              packageName: dep.packageName,
              declaredVersion: dep.declaredVersion,
              installedVersion,
              sourceManifest: dep.sourceManifest,
              riskScore: item.result.overall_risk,
              decision: item.result.decision,
              assessmentStatus: 'ASSESSED',
              reason: item.result.reason,
              warnings: dep.warnings,
              rawResult: item.result
            });
          } else {
            assessedRows.push({
              packageName: dep.packageName,
              declaredVersion: dep.declaredVersion,
              installedVersion,
              sourceManifest: dep.sourceManifest,
              assessmentStatus: 'FAILED',
              reason: item?.error ?? 'Backend assessment failed.',
              warnings: dep.warnings
            });
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.toLowerCase().includes('cancelled')) {
          cancelled = true;
          for (const dep of chunk) {
            assessedRows.push({
              packageName: dep.packageName,
              declaredVersion: dep.declaredVersion,
              installedVersion:
                installedMap.get(dep.normalizedName) ?? 'Not installed',
              sourceManifest: dep.sourceManifest,
              assessmentStatus: 'CANCELLED',
              reason: 'Scan cancelled by user.',
              warnings: dep.warnings
            });
          }
          break;
        }

        for (const dep of chunk) {
          assessedRows.push({
            packageName: dep.packageName,
            declaredVersion: dep.declaredVersion,
            installedVersion:
              installedMap.get(dep.normalizedName) ?? 'Not installed',
            sourceManifest: dep.sourceManifest,
            assessmentStatus: 'FAILED',
            reason: msg,
            warnings: dep.warnings
          });
        }
      }

      completed += chunk.length;
      onProgress?.({
        completed,
        total,
        message: `Assessed ${completed} of ${total} dependencies.`
      });
    }

    if (cancelled && assessedRows.length < supportedDeps.length) {
      for (const dep of supportedDeps.slice(assessedRows.length)) {
        assessedRows.push({
          packageName: dep.packageName,
          declaredVersion: dep.declaredVersion,
          installedVersion:
            installedMap.get(dep.normalizedName) ?? 'Not installed',
          sourceManifest: dep.sourceManifest,
          assessmentStatus: 'CANCELLED',
          reason: 'Scan cancelled by user.',
          warnings: dep.warnings
        });
      }
    }

    const allRows = [...assessedRows, ...unsupportedRows];
    return {
      workspaceName,
      workspacePath: manifestResult.workspacePath,
      manifestsFound: manifestResult.manifestsFound,
      totalDependencies: allRows.length,
      assessedCount: allRows.filter((r) => r.assessmentStatus === 'ASSESSED')
        .length,
      allowCount: allRows.filter((r) => r.decision === 'ALLOW').length,
      reviewCount: allRows.filter((r) => r.decision === 'REVIEW').length,
      blockCount: allRows.filter((r) => r.decision === 'BLOCK').length,
      failedCount: allRows.filter((r) => r.assessmentStatus === 'FAILED')
        .length,
      unsupportedCount: unsupportedRows.length,
      cancelledCount: allRows.filter((r) => r.assessmentStatus === 'CANCELLED')
        .length,
      installedPackagesCount: installedMap.size,
      installedDetectionError,
      warnings: manifestResult.warnings,
      rows: allRows,
      cancelled
    };
  }
}
