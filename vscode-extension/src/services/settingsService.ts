import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';

export interface PycaptaSettingsSnapshot {
  pythonPath: string;
  backendPath: string;
  controlledVenvPath: string;
  autoScan: boolean;
  scanTimeoutSeconds: number;
  maxConcurrentAssessments: number;
  historyRetentionLimit: number;
  blockHighRiskPackages: boolean;
  requireHumanApproval: boolean;
}

export interface FixedSecurityPolicy {
  allowMaxRisk: number;
  reviewMaxRisk: number;
  provenanceWeight: number;
  contextWeight: number;
}

export const FIXED_BACKEND_POLICY: FixedSecurityPolicy = {
  allowMaxRisk: 30,
  reviewMaxRisk: 70,
  provenanceWeight: 0.6,
  contextWeight: 0.4
};

export interface SettingsValidationResult {
  valid: boolean;
  errors: string[];
}

/**
 * Manages VS Code workspace/global configuration for PyCAPTA Security Guard
 * without exposing secrets or modifying user Python environments.
 */
export class SettingsService {
  constructor(
    private readonly existsSyncFn: (targetPath: string) => boolean = fs.existsSync
  ) {}

  public getSettings(): PycaptaSettingsSnapshot {
    const cfg = vscode.workspace.getConfiguration('pycapta');
    return {
      pythonPath: cfg.get<string>('pythonPath', ''),
      backendPath: cfg.get<string>('backendPath', ''),
      controlledVenvPath: cfg.get<string>('controlledVenvPath', ''),
      autoScan: cfg.get<boolean>('autoScan', false),
      scanTimeoutSeconds: cfg.get<number>('scanTimeoutSeconds', 90),
      maxConcurrentAssessments: cfg.get<number>('maxConcurrentAssessments', 10),
      historyRetentionLimit: cfg.get<number>('historyRetentionLimit', 500),
      blockHighRiskPackages: cfg.get<boolean>('blockHighRiskPackages', true),
      requireHumanApproval: cfg.get<boolean>('requireHumanApproval', true)
    };
  }

  public validateSettings(
    candidate: Partial<PycaptaSettingsSnapshot>
  ): SettingsValidationResult {
    const errors: string[] = [];

    if (candidate.pythonPath && candidate.pythonPath.trim()) {
      const p = path.resolve(candidate.pythonPath.trim());
      if (!this.existsSyncFn(p)) {
        errors.push(`Python executable not found: "${candidate.pythonPath.trim()}".`);
      }
    }

    if (candidate.backendPath && candidate.backendPath.trim()) {
      const b = path.resolve(candidate.backendPath.trim());
      if (!this.existsSyncFn(b)) {
        errors.push(`Backend directory not found: "${candidate.backendPath.trim()}".`);
      }
    }

    if (candidate.scanTimeoutSeconds !== undefined) {
      if (
        !Number.isInteger(candidate.scanTimeoutSeconds) ||
        candidate.scanTimeoutSeconds < 10 ||
        candidate.scanTimeoutSeconds > 600
      ) {
        errors.push('Scan timeout must be an integer between 10 and 600 seconds.');
      }
    }

    if (candidate.maxConcurrentAssessments !== undefined) {
      if (
        !Number.isInteger(candidate.maxConcurrentAssessments) ||
        candidate.maxConcurrentAssessments < 1 ||
        candidate.maxConcurrentAssessments > 25
      ) {
        errors.push('Max concurrent assessments must be between 1 and 25.');
      }
    }

    if (candidate.historyRetentionLimit !== undefined) {
      if (
        !Number.isInteger(candidate.historyRetentionLimit) ||
        candidate.historyRetentionLimit < 10 ||
        candidate.historyRetentionLimit > 10000
      ) {
        errors.push('History retention limit must be between 10 and 10000.');
      }
    }

    return { valid: errors.length === 0, errors };
  }

  public async saveSettings(
    updates: Partial<PycaptaSettingsSnapshot>
  ): Promise<SettingsValidationResult> {
    const validation = this.validateSettings(updates);
    if (!validation.valid) {
      return validation;
    }

    const cfg = vscode.workspace.getConfiguration('pycapta');
    const target = vscode.ConfigurationTarget.Global;

    const keys: Array<keyof PycaptaSettingsSnapshot> = [
      'pythonPath',
      'backendPath',
      'controlledVenvPath',
      'autoScan',
      'scanTimeoutSeconds',
      'maxConcurrentAssessments',
      'historyRetentionLimit'
    ];

    for (const key of keys) {
      if (updates[key] !== undefined) {
        await cfg.update(key, updates[key], target);
      }
    }

    return { valid: true, errors: [] };
  }

  public async resetSettings(): Promise<void> {
    const cfg = vscode.workspace.getConfiguration('pycapta');
    const target = vscode.ConfigurationTarget.Global;
    const keys: Array<keyof PycaptaSettingsSnapshot> = [
      'pythonPath',
      'backendPath',
      'controlledVenvPath',
      'autoScan',
      'scanTimeoutSeconds',
      'maxConcurrentAssessments',
      'historyRetentionLimit'
    ];
    for (const key of keys) {
      await cfg.update(key, undefined, target);
    }
  }
}
