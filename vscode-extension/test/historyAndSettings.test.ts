import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createVscodeMock, installVscodeMock, MockState } from './vscodeMock';

describe('PyCAPTA Security Guard – Step 07 History, Analytics, Settings & Export', () => {
  let restoreMock: () => void;
  let state: MockState;
  let historyModule: typeof import('../src/services/historyService');
  let settingsModule: typeof import('../src/services/settingsService');
  let tempDirs: string[] = [];

  function makeTempDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pycapta-step07-'));
    tempDirs.push(dir);
    return dir;
  }

  beforeEach(() => {
    const mock = createVscodeMock();
    state = mock.state;
    restoreMock = installVscodeMock(mock.vscodeMock);

    for (const key of Object.keys(require.cache)) {
      if (key.includes('out\\src') || key.includes('out/src')) {
        delete require.cache[key];
      }
    }

    historyModule = require('../src/services/historyService');
    settingsModule = require('../src/services/settingsService');
  });

  afterEach(() => {
    restoreMock();
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  it('persists, reloads, deduplicates, paginates, deletes, and clears history with confirmation', () => {
    const dir = makeTempDir();
    const svc = new historyModule.HistoryService(dir, 3);
    assert.strictEqual(svc.load().loaded, 0);

    const r1 = svc.addRecord({
      packageName: 'requests',
      decision: 'ALLOW',
      overallRisk: 10,
      source: 'manual',
      recordKind: 'assessment',
      timestamp: '2026-12-25T10:00:00.000Z'
    });
    // Duplicate within 2s is ignored
    svc.addRecord({
      packageName: 'requests',
      decision: 'ALLOW',
      overallRisk: 10,
      source: 'manual',
      recordKind: 'assessment',
      timestamp: '2026-12-25T10:00:01.000Z'
    });
    assert.strictEqual(svc.getAllRecords().length, 1);

    svc.addRecord({
      packageName: 'new-pkg',
      decision: 'REVIEW',
      overallRisk: 45,
      source: 'workspace',
      recordKind: 'assessment',
      timestamp: '2026-12-25T10:05:00.000Z'
    });
    svc.addRecord({
      packageName: 'ghost-pkg',
      decision: 'BLOCK',
      overallRisk: 100,
      source: 'mcp',
      recordKind: 'assessment',
      timestamp: '2026-12-25T10:10:00.000Z'
    });
    // 4th record triggers retention limit=3
    svc.addRecord({
      packageName: 'pydantic',
      decision: 'ALLOW',
      overallRisk: 5,
      source: 'manual',
      recordKind: 'assessment',
      timestamp: '2026-12-25T10:15:00.000Z'
    });

    const reloaded = new historyModule.HistoryService(dir, 3);
    assert.strictEqual(reloaded.load().loaded, 3);

    const page1 = reloaded.queryRecords({ page: 1, pageSize: 2, sortOrder: 'newest' });
    assert.strictEqual(page1.records.length, 2);
    assert.strictEqual(page1.totalPages, 2);

    assert.strictEqual(reloaded.deleteRecord(r1.id), false); // evicted by retention
    assert.strictEqual(reloaded.clearHistory(false), false);
    assert.strictEqual(reloaded.clearHistory(true), true);
    assert.strictEqual(reloaded.getAllRecords().length, 0);
  });

  it('recovers valid records from partially corrupted storage without wiping all history', () => {
    const dir = makeTempDir();
    const file = path.join(dir, 'security-history.json');
    fs.writeFileSync(
      file,
      JSON.stringify({
        schemaVersion: 1,
        records: [
          {
            id: 'valid-1',
            timestamp: '2026-12-25T10:00:00.000Z',
            packageName: 'requests',
            source: 'manual',
            recordKind: 'assessment',
            decision: 'ALLOW',
            overallRisk: 12
          },
          { bad: 'record' }
        ]
      }),
      'utf-8'
    );

    const svc = new historyModule.HistoryService(dir);
    const res = svc.load();
    assert.strictEqual(res.loaded, 1);
    assert.ok(res.error?.includes('Recovered 1 valid records'));
  });

  it('computes analytics without double-counting installations as assessments', () => {
    const analytics = historyModule.computeSecurityAnalytics([
      {
        id: '1',
        timestamp: '2026-12-25T10:00:00.000Z',
        packageName: 'requests',
        source: 'manual',
        recordKind: 'assessment',
        decision: 'ALLOW',
        overallRisk: 20
      },
      {
        id: '2',
        timestamp: '2026-12-25T10:01:00.000Z',
        packageName: 'requests',
        source: 'manual',
        recordKind: 'installation',
        decision: 'ALLOW',
        overallRisk: 20,
        installationStatus: 'INSTALLED'
      },
      {
        id: '3',
        timestamp: '2026-12-25T10:02:00.000Z',
        packageName: 'ghost',
        source: 'workspace',
        recordKind: 'assessment',
        decision: 'BLOCK',
        overallRisk: 100
      }
    ]);

    assert.strictEqual(analytics.totalAssessments, 2);
    assert.strictEqual(analytics.allowCount, 1);
    assert.strictEqual(analytics.blockCount, 1);
    assert.strictEqual(analytics.installationAttempts, 1);
    assert.strictEqual(analytics.successfulInstallations, 1);
    assert.strictEqual(analytics.averageRiskScore, 60);
    assert.strictEqual(analytics.riskTrend.length, 1);
  });

  it('exports JSON and CSV with CSV formula injection protection', () => {
    const dir = makeTempDir();
    const svc = new historyModule.HistoryService(dir);
    svc.addRecord({
      packageName: '=CMD("calc")',
      decision: 'BLOCK',
      overallRisk: 100,
      source: 'manual',
      recordKind: 'assessment',
      reason: '+malicious'
    });

    const jsonOut = JSON.parse(svc.exportToJson());
    assert.strictEqual(jsonOut.recordCount, 1);

    const csvOut = svc.exportToCsv();
    assert.ok(csvOut.includes('"\'=CMD(""calc"")"'));
    assert.ok(csvOut.includes('"\'+malicious"'));
  });

  it('validates, saves, and resets settings without touching real user config', async () => {
    const svc = new settingsModule.SettingsService((p) => p.includes('valid'));
    const bad = await svc.saveSettings({
      pythonPath: 'C:/missing/python.exe',
      scanTimeoutSeconds: 5
    });
    assert.strictEqual(bad.valid, false);
    assert.strictEqual(bad.errors.length, 2);

    const ok = await svc.saveSettings({
      pythonPath: 'C:/valid/python.exe',
      scanTimeoutSeconds: 120,
      historyRetentionLimit: 250
    });
    assert.strictEqual(ok.valid, true);
    assert.strictEqual(state.configValues.scanTimeoutSeconds, 120);

    await svc.resetSettings();
    assert.strictEqual(state.configValues.scanTimeoutSeconds, undefined);
  });
});
