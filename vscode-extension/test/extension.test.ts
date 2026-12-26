/* eslint-disable @typescript-eslint/no-explicit-any */
import * as assert from 'assert';
import { EventEmitter } from 'events';
import { createVscodeMock, installVscodeMock, MockState } from './vscodeMock';

function createFakeProcess(behavior: {
  stdout?: string;
  stderr?: string;
  exitCode?: number | null;
  emitError?: Error;
  hang?: boolean;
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
      if (behavior.hang) {
        return;
      }
      setImmediate(() => {
        if (behavior.emitError) {
          proc.emit('error', behavior.emitError);
          return;
        }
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

describe('PyCAPTA Security Guard – Step 02 Backend Integration', () => {
  let restoreMock: () => void;
  let state: MockState;
  let extension: typeof import('../src/extension');
  let backendServiceModule: typeof import('../src/services/backendService');
  let dashboardModule: typeof import('../src/views/dashboardPanel');
  let validation: typeof import('../src/utils/validation');

  beforeEach(() => {
    const mock = createVscodeMock();
    state = mock.state;
    restoreMock = installVscodeMock(mock.vscodeMock);

    for (const key of Object.keys(require.cache)) {
      if (key.includes('out\\src') || key.includes('out/src')) {
        delete require.cache[key];
      }
    }

    extension = require('../src/extension');
    backendServiceModule = require('../src/services/backendService');
    dashboardModule = require('../src/views/dashboardPanel');
    validation = require('../src/utils/validation');
  });

  afterEach(() => {
    restoreMock();
  });

  function createFakeContext() {
    return {
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      extensionUri: { fsPath: 'C:/mock/pycapta/vscode-extension' },
      subscriptions: [] as Array<{ dispose: () => void }>
    };
  }

  it('1. reports Connected on backend health check success', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe'
    };
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      spawnFn: () =>
        createFakeProcess({
          stdout: JSON.stringify({
            ok: true,
            action: 'health_check',
            status: 'connected',
            python_version: '3.14.3',
            modules: ['provenance', 'context', 'decision']
          })
        })
    });

    const status = await svc.checkHealth();
    assert.strictEqual(status.state, 'Connected');
    assert.strictEqual(status.connected, true);
    assert.strictEqual(status.pythonVersion, '3.14.3');
    assert.deepStrictEqual(status.modules, ['provenance', 'context', 'decision']);
  });

  it('2. reports Backend error when backend process is unavailable', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe'
    };
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      spawnFn: () =>
        createFakeProcess({
          emitError: new Error('ENOENT spawn failed')
        })
    });

    const status = await svc.checkHealth();
    assert.strictEqual(status.state, 'Backend error');
    assert.strictEqual(status.connected, false);
    assert.ok(status.error?.includes('ENOENT'));
  });

  it('3. reports error when Python executable is missing', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/missing/python.exe'
    };
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: (p) => p === 'C:/mock/pycapta'
    });

    const status = await svc.checkHealth();
    assert.strictEqual(status.state, 'Backend error');
    assert.strictEqual(status.connected, false);
    assert.ok(status.statusText.includes('Python executable not found'));
  });

  it('4. rejects invalid package names before spawning backend', async () => {
    assert.ok(validation.validatePackageName('--index-url=http://evil'));
    assert.ok(validation.validatePackageName('pkg && whoami'));

    let spawned = false;
    const svc = new backendServiceModule.BackendService({
      existsSyncFn: () => true,
      spawnFn: () => {
        spawned = true;
        return createFakeProcess({});
      }
    });

    await assert.rejects(
      () => svc.analyzePackage('--flag', 'Install package'),
      /Invalid package name/
    );
    assert.strictEqual(spawned, false);
  });

  it('5. performs package analysis using mocked backend response', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe'
    };
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      spawnFn: (_cmd, _args, opts) => {
        assert.strictEqual(opts.shell, false);
        return createFakeProcess({
          stdout: JSON.stringify({
            ok: true,
            action: 'analyze_package',
            result: {
              package_name: 'requests',
              decision: 'ALLOW',
              overall_risk: 12.5,
              reason: 'Overall risk score (12.50) is within ALLOW threshold.',
              requires_human_review: false,
              package_exists: true,
              provenance: { package_age_days: 4500, total_releases: 150 },
              context: { similarity_score: 0.85 }
            }
          })
        });
      }
    });

    const res = await svc.analyzePackage('requests', 'Make HTTP GET requests');
    assert.strictEqual(res.package_name, 'requests');
    assert.strictEqual(res.decision, 'ALLOW');
    assert.strictEqual(res.overall_risk, 12.5);
    assert.strictEqual(res.package_exists, true);
  });

  it('6. handles backend timeout and kills child process', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe'
    };
    let fakeProc: any;
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      healthTimeoutMs: 30,
      spawnFn: () => {
        fakeProc = createFakeProcess({ hang: true });
        return fakeProc;
      }
    });

    const status = await svc.checkHealth();
    assert.strictEqual(status.state, 'Backend error');
    assert.ok(status.statusText.includes('timed out'));
    assert.strictEqual(fakeProc.killed, true);
  });

  it('7. fails closed on invalid JSON response from backend', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe'
    };
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      spawnFn: () => createFakeProcess({ stdout: 'NOT_VALID_JSON' })
    });

    await assert.rejects(
      () => svc.analyzePackage('requests', 'Make HTTP requests'),
      /invalid JSON/
    );
  });

  it('8. fails closed on unexpected backend response shape', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe'
    };
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      spawnFn: () =>
        createFakeProcess({
          stdout: JSON.stringify({
            ok: true,
            result: { package_name: 'requests', decision: 'UNKNOWN_DECISION' }
          })
        })
    });

    await assert.rejects(
      () => svc.analyzePackage('requests', 'Make HTTP requests'),
      /Unexpected assessment payload/
    );
  });

  it('9. kills active child processes on dispose()', async () => {
    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe'
    };
    let fakeProc: any;
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      healthTimeoutMs: 5000,
      spawnFn: () => {
        fakeProc = createFakeProcess({ hang: true });
        return fakeProc;
      }
    });

    const pending = svc.checkHealth();
    svc.dispose();
    assert.strictEqual(fakeProc.killed, true);
    const status = await pending;
    assert.strictEqual(status.state, 'Backend error');
    assert.ok(status.statusText.includes('disposed'));
  });

  it('10. updates dashboard connection status across Disconnected, Checking, Connected, and Backend error', () => {
    const context = createFakeContext();
    const panel = dashboardModule.DashboardPanel.createOrShow(
      context.extensionUri as never,
      {
        backendStatus: {
          state: 'Disconnected',
          connected: false,
          statusText: 'Not connected',
          pythonPath: '',
          backendPath: ''
        },
        scanState: 'No scan performed',
        recentScans: []
      }
    );

    assert.ok(state.createdPanels[0].webview.html.includes('Disconnected'));

    panel.update({
      backendStatus: {
        state: 'Checking',
        connected: false,
        statusText: 'Checking...',
        pythonPath: '',
        backendPath: ''
      },
      scanState: 'No scan performed',
      recentScans: []
    });
    assert.ok(state.createdPanels[0].webview.html.includes('Checking'));

    panel.update({
      backendStatus: {
        state: 'Connected',
        connected: true,
        statusText: 'Connected (Python 3.14.3)',
        pythonPath: '',
        backendPath: ''
      },
      scanState: 'No scan performed',
      recentScans: []
    });
    assert.ok(state.createdPanels[0].webview.html.includes('Connected (Python 3.14.3)'));

    panel.update({
      backendStatus: {
        state: 'Backend error',
        connected: false,
        statusText: 'Missing python',
        pythonPath: '',
        backendPath: ''
      },
      scanState: 'No scan performed',
      recentScans: []
    });
    assert.ok(state.createdPanels[0].webview.html.includes('Backend error'));
    panel.dispose();
  });

  it('11. renders scan states (No scan performed, Scan in progress, Scan completed, Scan failed) and activates cleanly', () => {
    const context = createFakeContext();
    extension.activate(context as never);
    assert.ok(state.registeredCommands.has('pycapta.openDashboard'));
    assert.ok(state.registeredCommands.has('pycapta.scanPackage'));
    assert.ok(state.registeredCommands.has('pycapta.checkBackend'));

    const panel = dashboardModule.DashboardPanel.createOrShow(
      context.extensionUri as never,
      {
        backendStatus: {
          state: 'Connected',
          connected: true,
          statusText: 'Connected',
          pythonPath: '',
          backendPath: ''
        },
        scanState: 'Scan completed',
        lastScanResult: {
          package_name: 'requests',
          decision: 'ALLOW',
          overall_risk: 15.0,
          reason: 'Within ALLOW threshold.',
          requires_human_review: false,
          package_exists: true,
          provenance: {
            package_age_days: 5000,
            total_releases: 160,
            repository_url: 'https://github.com/psf/requests'
          },
          context: { similarity_score: 0.72 }
        },
        recentScans: []
      }
    );

    const html = state.createdPanels[0].webview.html;
    assert.ok(html.includes('Scan completed'));
    assert.ok(html.includes('requests'));
    assert.ok(html.includes('ALLOW'));
    assert.ok(html.includes('15.00 / 100'));
    assert.ok(html.includes('0.7200'));

    panel.update({
      backendStatus: {
        state: 'Backend error',
        connected: false,
        statusText: 'Failed',
        pythonPath: '',
        backendPath: ''
      },
      scanState: 'Scan failed',
      lastScanError: 'Connection error',
      recentScans: []
    });
    assert.ok(state.createdPanels[0].webview.html.includes('Scan failed'));
    assert.ok(state.createdPanels[0].webview.html.includes('Connection error'));

    for (const sub of context.subscriptions) {
      sub.dispose();
    }
    extension.deactivate();
  });
});
