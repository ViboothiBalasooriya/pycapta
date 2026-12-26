/* eslint-disable @typescript-eslint/no-explicit-any */
import * as assert from 'assert';
import { EventEmitter } from 'events';
import { createVscodeMock, installVscodeMock, MockState } from './vscodeMock';

function createFakeProcess(behavior: {
  stdout?: string;
  stderr?: string;
  exitCode?: number | null;
}) {
  const proc = new EventEmitter() as any;
  proc.stdout = new EventEmitter();
  proc.stderr = new EventEmitter();
  proc.killed = false;
  proc.kill = () => {
    proc.killed = true;
  };
  proc.stdin = {
    write: () => true,
    end: () => {
      setImmediate(() => {
        if (behavior.stdout !== undefined) {
          proc.stdout.emit('data', Buffer.from(behavior.stdout));
        }
        if (behavior.stderr !== undefined) {
          proc.stderr.emit('data', Buffer.from(behavior.stderr));
        }
        proc.emit('close', behavior.exitCode ?? 0);
      });
    }
  };
  return proc;
}

describe('PyCAPTA Security Guard – Step 05 Installation Protection', () => {
  let restoreMock: () => void;
  let state: MockState;
  let backendServiceModule: typeof import('../src/services/backendService');
  let dashboardModule: typeof import('../src/views/dashboardPanel');

  beforeEach(() => {
    const mock = createVscodeMock();
    state = mock.state;
    restoreMock = installVscodeMock(mock.vscodeMock);

    for (const key of Object.keys(require.cache)) {
      if (key.includes('out\\src') || key.includes('out/src')) {
        delete require.cache[key];
      }
    }

    backendServiceModule = require('../src/services/backendService');
    dashboardModule = require('../src/views/dashboardPanel');
  });

  afterEach(() => {
    restoreMock();
  });

  it('installs ALLOW package via BackendService with shell: false and verified SHA256 payload', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe',
      controlledVenvPath: 'C:/mock/pycapta/.pycapta-venv'
    };

    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      spawnFn: (_cmd, _args, opts) => {
        assert.strictEqual(opts.shell, false);
        return createFakeProcess({
          stdout: JSON.stringify({
            ok: true,
            action: 'install_package',
            assessment: {
              package_name: 'requests',
              decision: 'ALLOW',
              overall_risk: 15.0,
              reason: 'Allowed',
              requires_human_review: false,
              package_exists: true
            },
            installation: {
              package_name: 'requests',
              version: '2.32.3',
              decision: 'ALLOW',
              risk_score: 15.0,
              installation_status: 'INSTALLED',
              message: 'Verified SHA256 and installed.',
              return_code: 0,
              artifact_sha256: 'a'.repeat(64),
              artifact_verified: true,
              target_environment: 'C:/mock/pycapta/.pycapta-venv/Scripts/python.exe',
              missing_dependencies: []
            }
          })
        });
      }
    });

    const outcome = await svc.installPackage({
      packageName: 'requests',
      taskDescription: 'Make HTTP requests'
    });
    assert.strictEqual(outcome.installation.installation_status, 'INSTALLED');
    assert.strictEqual(outcome.installation.artifact_verified, true);
  });

  it('rejects invalid package names before invoking backend install', async () => {
    const svc = new backendServiceModule.BackendService({
      existsSyncFn: () => true
    });
    await assert.rejects(
      () =>
        svc.installPackage({
          packageName: 'requests && whoami',
          taskDescription: 'HTTP'
        }),
      /Invalid package name/
    );
  });

  it('renders Install for ALLOW, Review & Approve for REVIEW, and no install button for BLOCK', () => {
    const baseStatus = {
      state: 'Connected' as const,
      connected: true,
      statusText: 'Connected',
      pythonPath: '',
      backendPath: ''
    };

    const panel = dashboardModule.DashboardPanel.createOrShow(
      { fsPath: 'C:/mock/ext' } as never,
      {
        backendStatus: baseStatus,
        scanState: 'Scan completed',
        lastScanResult: {
          package_name: 'requests',
          decision: 'ALLOW',
          overall_risk: 12.0,
          reason: 'Safe',
          requires_human_review: false,
          package_exists: true
        },
        recentScans: [],
        controlledVenvPath: 'C:/ws/.pycapta-venv'
      }
    );
    assert.ok(state.createdPanels[0].webview.html.includes('Install into Controlled Venv'));

    panel.update({
      backendStatus: baseStatus,
      scanState: 'Scan completed',
      lastScanResult: {
        package_name: 'new-pkg',
        decision: 'REVIEW',
        overall_risk: 45.0,
        reason: 'New package',
        requires_human_review: true,
        package_exists: true
      },
      recentScans: []
    });
    assert.ok(state.createdPanels[0].webview.html.includes('Review and Approve Install'));

    panel.update({
      backendStatus: baseStatus,
      scanState: 'Scan completed',
      lastScanResult: {
        package_name: 'ghost-pkg',
        decision: 'BLOCK',
        overall_risk: 100.0,
        reason: 'Not found',
        requires_human_review: false,
        package_exists: false
      },
      recentScans: []
    });
    const blockHtml = state.createdPanels[0].webview.html;
    assert.ok(blockHtml.includes('BLOCK decisions cannot be overridden'));
    assert.ok(!blockHtml.includes('data-install-package="ghost-pkg"'));
    panel.dispose();
  });
});
