/* eslint-disable @typescript-eslint/no-explicit-any */
import * as assert from 'assert';
import { createVscodeMock, installVscodeMock, MockState } from './vscodeMock';

describe('PyCAPTA Security Guard – Step 03 Dashboard UI', () => {
  let restoreMock: () => void;
  let state: MockState;
  let dashboardModule: typeof import('../src/views/dashboardPanel');
  let viewModel: typeof import('../src/views/dashboardViewModel');

  beforeEach(() => {
    const mock = createVscodeMock();
    state = mock.state;
    restoreMock = installVscodeMock(mock.vscodeMock);

    for (const key of Object.keys(require.cache)) {
      if (key.includes('out\\src') || key.includes('out/src')) {
        delete require.cache[key];
      }
    }

    dashboardModule = require('../src/views/dashboardPanel');
    viewModel = require('../src/views/dashboardViewModel');
  });

  afterEach(() => {
    restoreMock();
  });

  const baseStatus = {
    state: 'Disconnected' as const,
    connected: false,
    statusText: 'Not connected',
    pythonPath: '',
    backendPath: ''
  };

  it('renders initial dashboard with empty overview, recent scans, and pending Step 05/06 notices', () => {
    const panel = dashboardModule.DashboardPanel.createOrShow(
      { fsPath: 'C:/mock/ext' } as never,
      {
        backendStatus: baseStatus,
        scanState: 'No scan performed',
        recentScans: [],
        showDetails: false
      }
    );

    const html = state.createdPanels[0].webview.html;
    assert.ok(html.includes('PyCAPTA Security Guard'));
    assert.ok(html.includes('No scan history available'));
    assert.ok(html.includes('No scan performed yet.'));
    assert.ok(html.includes('No scans completed in this session.'));
    assert.ok(html.includes('Installation Protection'));
    assert.ok(html.includes('Controlled Venv Active'));
    assert.ok(html.includes('Check MCP Connection'));
    panel.dispose();
  });

  it('renders ALLOW, REVIEW, and BLOCK visual states and risk breakdown bars', () => {
    const panel = dashboardModule.DashboardPanel.createOrShow(
      { fsPath: 'C:/mock/ext' } as never,
      {
        backendStatus: { ...baseStatus, state: 'Connected', connected: true },
        scanState: 'Scan completed',
        lastScanResult: {
          package_name: 'requests',
          decision: 'ALLOW',
          overall_risk: 12.5,
          reason: 'Safe package.',
          requires_human_review: false,
          package_exists: true,
          risk: { provenance_risk: 0, context_risk: 31.25, overall_risk: 12.5 }
        },
        recentScans: [],
        showDetails: true
      }
    );

    let html = state.createdPanels[0].webview.html;
    assert.ok(html.includes('badge-allow'));
    assert.ok(html.includes('Provenance Risk'));
    assert.ok(html.includes('Context Risk'));

    panel.update({
      backendStatus: baseStatus,
      scanState: 'Scan completed',
      lastScanResult: {
        package_name: 'new-pkg',
        decision: 'REVIEW',
        overall_risk: 45.0,
        reason: 'Needs review.',
        requires_human_review: true,
        package_exists: true
      },
      recentScans: [],
      showDetails: false
    });
    html = state.createdPanels[0].webview.html;
    assert.ok(html.includes('badge-review'));
    assert.ok(html.includes('Not available'));

    panel.update({
      backendStatus: baseStatus,
      scanState: 'Scan completed',
      lastScanResult: {
        package_name: 'ghost-pkg',
        decision: 'BLOCK',
        overall_risk: 100.0,
        reason: 'Not on PyPI.',
        requires_human_review: false,
        package_exists: false
      },
      recentScans: [],
      showDetails: false
    });
    html = state.createdPanels[0].webview.html;
    assert.ok(html.includes('badge-block'));
    panel.dispose();
  });

  it('updates security overview and recent scans list when session scans exist', () => {
    const panel = dashboardModule.DashboardPanel.createOrShow(
      { fsPath: 'C:/mock/ext' } as never,
      {
        backendStatus: baseStatus,
        scanState: 'Scan completed',
        recentScans: [
          {
            timestamp: '2026-12-25T10:50:00.000Z',
            result: {
              package_name: 'requests',
              decision: 'ALLOW',
              overall_risk: 10.0,
              reason: 'OK',
              requires_human_review: false,
              package_exists: true
            }
          },
          {
            timestamp: '2026-12-25T10:51:00.000Z',
            result: {
              package_name: 'ghost-pkg',
              decision: 'BLOCK',
              overall_risk: 100.0,
              reason: 'Missing',
              requires_human_review: false,
              package_exists: false
            }
          }
        ],
        showDetails: false
      }
    );

    const html = state.createdPanels[0].webview.html;
    assert.ok(html.includes('Total Packages Scanned'));
    assert.ok(html.includes('2026-12-25T10:50:00.000Z'));
    assert.ok(html.includes('data-scan-index="0"'));
    panel.dispose();
  });

  it('validates Webview messages and routes valid scanner submissions', async () => {
    assert.strictEqual(viewModel.validateWebviewMessage(null, 0), undefined);
    assert.strictEqual(viewModel.validateWebviewMessage('bad', 0), undefined);
    assert.strictEqual(
      viewModel.validateWebviewMessage({ command: 'unknown' }, 0),
      undefined
    );
    assert.strictEqual(
      viewModel.validateWebviewMessage({ command: 'selectScan', index: 5 }, 1),
      undefined
    );
    assert.strictEqual(
      viewModel.validateWebviewMessage(
        { command: 'scanPackage', packageName: 123, taskDescription: 'x' },
        0
      ),
      undefined
    );

    let scannedPkg = '';
    let scannedTask = '';
    const panel = dashboardModule.DashboardPanel.createOrShow(
      { fsPath: 'C:/mock/ext' } as never,
      {
        backendStatus: baseStatus,
        scanState: 'No scan performed',
        recentScans: [],
        showDetails: false
      },
      {
        onCheckBackend: () => undefined,
        onScanPackage: (pkg, task) => {
          scannedPkg = pkg;
          scannedTask = task;
        }
      }
    );

    const handler = state.createdPanels[0].messageHandler;
    await handler({ command: 'evil' });
    await handler({
      command: 'scanPackage',
      packageName: 'requests',
      taskDescription: 'HTTP requests'
    });
    assert.strictEqual(scannedPkg, 'requests');
    assert.strictEqual(scannedTask, 'HTTP requests');
    panel.dispose();
  });

  it('escapes untrusted package names and warning strings safely', () => {
    const panel = dashboardModule.DashboardPanel.createOrShow(
      { fsPath: 'C:/mock/ext' } as never,
      {
        backendStatus: baseStatus,
        scanState: 'Scan completed',
        lastScanResult: {
          package_name: '<script>alert(1)</script>',
          decision: 'BLOCK',
          overall_risk: 100,
          reason: '<img src=x onerror=alert(1)>',
          requires_human_review: false,
          package_exists: false
        },
        recentScans: [],
        showDetails: false
      }
    );

    const html = state.createdPanels[0].webview.html;
    assert.ok(!html.includes('<script>alert(1)</script>'));
    assert.ok(!html.includes('<img src=x onerror=alert(1)>'));
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    panel.dispose();
  });
});
