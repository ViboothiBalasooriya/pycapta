import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

export const HISTORY_SCHEMA_VERSION = 1;
export const DEFAULT_RETENTION_LIMIT = 500;

export type HistoryRequestSource = 'manual' | 'workspace' | 'mcp';
export type HistoryRecordKind = 'assessment' | 'installation';
export type HistoryDecision = 'ALLOW' | 'REVIEW' | 'BLOCK';

export interface SecurityHistoryRecord {
  id: string;
  timestamp: string;
  packageName: string;
  packageVersion?: string;
  taskDescription?: string;
  decision?: HistoryDecision;
  overallRisk?: number;
  provenanceRisk?: number;
  contextRisk?: number;
  reason?: string;
  source: HistoryRequestSource;
  recordKind: HistoryRecordKind;
  installationStatus?: string;
  targetEnvironment?: string;
}

export interface HistoryQueryOptions {
  searchQuery?: string;
  decision?: 'ALL' | HistoryDecision;
  installationStatus?: string;
  source?: 'ALL' | HistoryRequestSource;
  fromDate?: string;
  toDate?: string;
  sortOrder?: 'newest' | 'oldest';
  page?: number;
  pageSize?: number;
}

export interface HistoryQueryResult {
  records: SecurityHistoryRecord[];
  totalMatching: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export interface RiskTrendPoint {
  date: string;
  averageRisk: number;
  count: number;
}

export interface SecurityAnalytics {
  totalAssessments: number;
  allowCount: number;
  reviewCount: number;
  blockCount: number;
  installationAttempts: number;
  successfulInstallations: number;
  failedInstallations: number;
  averageRiskScore: number | null;
  riskTrend: RiskTrendPoint[];
}

const VALID_DECISIONS = new Set<string>(['ALLOW', 'REVIEW', 'BLOCK']);
const VALID_SOURCES = new Set<string>(['manual', 'workspace', 'mcp']);
const VALID_KINDS = new Set<string>(['assessment', 'installation']);

/**
 * Neutralize CSV formula injection (=, +, -, @, tab, CR) and quote RFC 4180 cells.
 */
export function escapeCsvCell(value: unknown): string {
  if (value === undefined || value === null) {
    return '""';
  }
  let text = String(value);
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  const escaped = text.replace(/"/g, '""');
  return `"${escaped}"`;
}

/**
 * Compute accurate analytics from stored records without double-counting
 * installation attempts as separate package assessments.
 */
export function computeSecurityAnalytics(
  records: readonly SecurityHistoryRecord[],
  fromDate?: string,
  toDate?: string
): SecurityAnalytics {
  const fromMs = fromDate ? Date.parse(fromDate) : NaN;
  const toMs = toDate ? Date.parse(toDate) : NaN;

  const filtered = records.filter((rec) => {
    const ts = Date.parse(rec.timestamp);
    if (!Number.isNaN(fromMs) && (Number.isNaN(ts) || ts < fromMs)) {
      return false;
    }
    if (!Number.isNaN(toMs) && (Number.isNaN(ts) || ts > toMs)) {
      return false;
    }
    return true;
  });

  let totalAssessments = 0;
  let allowCount = 0;
  let reviewCount = 0;
  let blockCount = 0;
  let installationAttempts = 0;
  let successfulInstallations = 0;
  let failedInstallations = 0;

  let riskSum = 0;
  let riskCount = 0;
  const trendMap = new Map<string, { sum: number; count: number }>();

  for (const rec of filtered) {
    if (rec.recordKind === 'assessment') {
      totalAssessments += 1;
      if (rec.decision === 'ALLOW') {
        allowCount += 1;
      } else if (rec.decision === 'REVIEW') {
        reviewCount += 1;
      } else if (rec.decision === 'BLOCK') {
        blockCount += 1;
      }

      if (typeof rec.overallRisk === 'number' && !Number.isNaN(rec.overallRisk)) {
        riskSum += rec.overallRisk;
        riskCount += 1;
        const day = rec.timestamp.slice(0, 10);
        const existing = trendMap.get(day) ?? { sum: 0, count: 0 };
        existing.sum += rec.overallRisk;
        existing.count += 1;
        trendMap.set(day, existing);
      }
    } else if (rec.recordKind === 'installation') {
      installationAttempts += 1;
      if (rec.installationStatus === 'INSTALLED') {
        successfulInstallations += 1;
      } else if (
        rec.installationStatus &&
        rec.installationStatus !== 'APPROVAL_REQUIRED'
      ) {
        failedInstallations += 1;
      }
    }
  }

  const riskTrend: RiskTrendPoint[] = Array.from(trendMap.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, agg]) => ({
      date,
      averageRisk: Number((agg.sum / agg.count).toFixed(2)),
      count: agg.count
    }));

  return {
    totalAssessments,
    allowCount,
    reviewCount,
    blockCount,
    installationAttempts,
    successfulInstallations,
    failedInstallations,
    averageRiskScore:
      riskCount > 0 ? Number((riskSum / riskCount).toFixed(2)) : null,
    riskTrend
  };
}

/**
 * Persistent security history manager with atomic writes, corruption recovery,
 * retention limits, filtering, pagination, and JSON/CSV export.
 */
export class HistoryService {
  private readonly storageFilePath: string;
  private retentionLimit: number;
  private records: SecurityHistoryRecord[] = [];
  private lastStorageError?: string;

  constructor(
    storageDir: string,
    retentionLimit = DEFAULT_RETENTION_LIMIT
  ) {
    const resolvedDir = path.resolve(storageDir);
    this.storageFilePath = path.join(resolvedDir, 'security-history.json');
    this.retentionLimit = Math.max(1, retentionLimit);
  }

  public getStorageFilePath(): string {
    return this.storageFilePath;
  }

  public getLastStorageError(): string | undefined {
    return this.lastStorageError;
  }

  public setRetentionLimit(limit: number): void {
    if (Number.isInteger(limit) && limit >= 1) {
      this.retentionLimit = limit;
      this.enforceRetention();
      this.save();
    }
  }

  public load(): { loaded: number; error?: string } {
    this.lastStorageError = undefined;
    if (!fs.existsSync(this.storageFilePath)) {
      this.records = [];
      return { loaded: 0 };
    }

    try {
      const rawText = fs.readFileSync(this.storageFilePath, 'utf-8');
      const parsed = JSON.parse(rawText) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.records)) {
        this.lastStorageError =
          'Corrupted history storage format: expected object with records array.';
        return { loaded: this.records.length, error: this.lastStorageError };
      }

      const recovered: SecurityHistoryRecord[] = [];
      let skipped = 0;
      for (const item of parsed.records) {
        const validated = this.validateRecord(item);
        if (validated) {
          recovered.push(validated);
        } else {
          skipped += 1;
        }
      }

      this.records = recovered;
      this.enforceRetention();
      if (skipped > 0) {
        this.lastStorageError = `Recovered ${recovered.length} valid records; skipped ${skipped} corrupted entries.`;
      }
      return { loaded: recovered.length, error: this.lastStorageError };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.lastStorageError = `Failed to parse history storage: ${msg}`;
      return { loaded: this.records.length, error: this.lastStorageError };
    }
  }

  public addRecord(
    input: Omit<SecurityHistoryRecord, 'id' | 'timestamp'> & {
      id?: string;
      timestamp?: string;
    }
  ): SecurityHistoryRecord {
    const record: SecurityHistoryRecord = {
      id: input.id ?? crypto.randomUUID(),
      timestamp: input.timestamp ?? new Date().toISOString(),
      packageName: input.packageName,
      packageVersion: input.packageVersion,
      taskDescription: input.taskDescription,
      decision: input.decision,
      overallRisk: input.overallRisk,
      provenanceRisk: input.provenanceRisk,
      contextRisk: input.contextRisk,
      reason: input.reason,
      source: input.source,
      recordKind: input.recordKind,
      installationStatus: input.installationStatus,
      targetEnvironment: input.targetEnvironment
    };

    // Prevent duplicate records by ID or identical recent entry within 2 seconds.
    const isDuplicate = this.records.some((existing) => {
      if (existing.id === record.id) {
        return true;
      }
      const timeDiff = Math.abs(
        Date.parse(existing.timestamp) - Date.parse(record.timestamp)
      );
      return (
        timeDiff <= 2000 &&
        existing.packageName === record.packageName &&
        existing.recordKind === record.recordKind &&
        existing.decision === record.decision &&
        existing.installationStatus === record.installationStatus &&
        existing.source === record.source
      );
    });

    if (isDuplicate) {
      return record;
    }

    this.records.unshift(record);
    this.enforceRetention();
    this.save();
    return record;
  }

  public getAllRecords(): SecurityHistoryRecord[] {
    return [...this.records];
  }

  public getRecordById(id: string): SecurityHistoryRecord | undefined {
    return this.records.find((r) => r.id === id);
  }

  public deleteRecord(id: string): boolean {
    const before = this.records.length;
    this.records = this.records.filter((r) => r.id !== id);
    if (this.records.length !== before) {
      this.save();
      return true;
    }
    return false;
  }

  public clearHistory(confirmed: boolean): boolean {
    if (!confirmed) {
      return false;
    }
    this.records = [];
    this.save();
    return true;
  }

  public queryRecords(options: HistoryQueryOptions = {}): HistoryQueryResult {
    const query = (options.searchQuery ?? '').trim().toLowerCase();
    const decision = options.decision ?? 'ALL';
    const instStatus = options.installationStatus ?? 'ALL';
    const source = options.source ?? 'ALL';
    const fromMs = options.fromDate ? Date.parse(options.fromDate) : NaN;
    const toMs = options.toDate ? Date.parse(options.toDate) : NaN;
    const sortOrder = options.sortOrder ?? 'newest';
    const pageSize = Math.max(1, options.pageSize ?? 10);

    const filtered = this.records.filter((rec) => {
      if (query && !rec.packageName.toLowerCase().includes(query)) {
        return false;
      }
      if (decision !== 'ALL' && rec.decision !== decision) {
        return false;
      }
      if (
        instStatus !== 'ALL' &&
        (rec.installationStatus ?? 'NONE') !== instStatus
      ) {
        return false;
      }
      if (source !== 'ALL' && rec.source !== source) {
        return false;
      }
      const ts = Date.parse(rec.timestamp);
      if (!Number.isNaN(fromMs) && (Number.isNaN(ts) || ts < fromMs)) {
        return false;
      }
      if (!Number.isNaN(toMs) && (Number.isNaN(ts) || ts > toMs)) {
        return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      const diff = Date.parse(a.timestamp) - Date.parse(b.timestamp);
      return sortOrder === 'oldest' ? diff : -diff;
    });

    const totalMatching = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalMatching / pageSize));
    const page = Math.max(1, Math.min(options.page ?? 1, totalPages));
    const start = (page - 1) * pageSize;

    return {
      records: filtered.slice(start, start + pageSize),
      totalMatching,
      page,
      pageSize,
      totalPages
    };
  }

  public exportToJson(records: readonly SecurityHistoryRecord[] = this.records): string {
    return JSON.stringify(
      {
        schemaVersion: HISTORY_SCHEMA_VERSION,
        exportedAt: new Date().toISOString(),
        recordCount: records.length,
        records
      },
      null,
      2
    );
  }

  public exportToCsv(records: readonly SecurityHistoryRecord[] = this.records): string {
    const headers = [
      'id',
      'timestamp',
      'packageName',
      'packageVersion',
      'source',
      'recordKind',
      'decision',
      'overallRisk',
      'provenanceRisk',
      'contextRisk',
      'installationStatus',
      'targetEnvironment',
      'reason'
    ];
    const lines = [headers.map((h) => escapeCsvCell(h)).join(',')];

    for (const rec of records) {
      lines.push(
        [
          rec.id,
          rec.timestamp,
          rec.packageName,
          rec.packageVersion ?? '',
          rec.source,
          rec.recordKind,
          rec.decision ?? '',
          rec.overallRisk ?? '',
          rec.provenanceRisk ?? '',
          rec.contextRisk ?? '',
          rec.installationStatus ?? '',
          rec.targetEnvironment ?? '',
          rec.reason ?? ''
        ]
          .map((cell) => escapeCsvCell(cell))
          .join(',')
      );
    }

    return lines.join('\n');
  }

  private enforceRetention(): void {
    if (this.records.length > this.retentionLimit) {
      this.records = this.records.slice(0, this.retentionLimit);
    }
  }

  private save(): void {
    const dir = path.dirname(this.storageFilePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.storageFilePath}.${process.pid}.${Date.now()}.tmp`;
    const payload = JSON.stringify(
      {
        schemaVersion: HISTORY_SCHEMA_VERSION,
        records: this.records
      },
      null,
      2
    );
    fs.writeFileSync(tmpPath, payload, 'utf-8');
    fs.renameSync(tmpPath, this.storageFilePath);
  }

  private validateRecord(raw: unknown): SecurityHistoryRecord | undefined {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return undefined;
    }
    const r = raw as Record<string, unknown>;
    if (
      typeof r.id !== 'string' ||
      !r.id ||
      typeof r.timestamp !== 'string' ||
      !r.timestamp ||
      typeof r.packageName !== 'string' ||
      !r.packageName ||
      typeof r.source !== 'string' ||
      !VALID_SOURCES.has(r.source) ||
      typeof r.recordKind !== 'string' ||
      !VALID_KINDS.has(r.recordKind)
    ) {
      return undefined;
    }

    if (r.decision !== undefined && !VALID_DECISIONS.has(String(r.decision))) {
      return undefined;
    }

    return {
      id: r.id,
      timestamp: r.timestamp,
      packageName: r.packageName,
      packageVersion:
        typeof r.packageVersion === 'string' ? r.packageVersion : undefined,
      taskDescription:
        typeof r.taskDescription === 'string' ? r.taskDescription : undefined,
      decision: r.decision as HistoryDecision | undefined,
      overallRisk:
        typeof r.overallRisk === 'number' ? r.overallRisk : undefined,
      provenanceRisk:
        typeof r.provenanceRisk === 'number' ? r.provenanceRisk : undefined,
      contextRisk:
        typeof r.contextRisk === 'number' ? r.contextRisk : undefined,
      reason: typeof r.reason === 'string' ? r.reason : undefined,
      source: r.source as HistoryRequestSource,
      recordKind: r.recordKind as HistoryRecordKind,
      installationStatus:
        typeof r.installationStatus === 'string'
          ? r.installationStatus
          : undefined,
      targetEnvironment:
        typeof r.targetEnvironment === 'string'
          ? r.targetEnvironment
          : undefined
    };
  }
}
