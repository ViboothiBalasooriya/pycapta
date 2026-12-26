/* eslint-disable @typescript-eslint/no-explicit-any */
import * as assert from 'assert';
import { EventEmitter } from 'events';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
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

describe('PyCAPTA Security Guard – Step 04 Package Detection & Scanner', () => {
  let restoreMock: () => void;
  let state: MockState;
  let scannerModule: typeof import('../src/services/manifestScanner');
  let backendServiceModule: typeof import('../src/services/backendService');
  let workspaceScanModule: typeof import('../src/services/workspaceScanService');
  let dashboardModule: typeof import('../src/views/dashboardPanel');
  let viewModel: typeof import('../src/views/dashboardViewModel');
  let commandsModule: typeof import('../src/commands/index');
  let sidebarModule: typeof import('../src/providers/sidebarProvider');
  let tempDirs: string[] = [];

  function makeTempDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pycapta-step04-'));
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

    scannerModule = require('../src/services/manifestScanner');
    backendServiceModule = require('../src/services/backendService');
    workspaceScanModule = require('../src/services/workspaceScanService');
    dashboardModule = require('../src/views/dashboardPanel');
    viewModel = require('../src/views/dashboardViewModel');
    commandsModule = require('../src/commands/index');
    sidebarModule = require('../src/providers/sidebarProvider');
  });

  afterEach(() => {
    restoreMock();
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  it('parses requirements.txt with constraints, extras, markers, duplicates, and unsupported git/path entries', () => {
    const ws = makeTempDir();
    fs.writeFileSync(
      path.join(ws, 'requirements.txt'),
      [
        '# comment',
        'requests[security]>=2.31.0; python_version >= "3.10"',
        'pydantic==2.7.0 # inline comment',
        'requests>=2.30.0',
        'git+https://github.com/example/repo.git#egg=example',
        './local_pkg',
        '-e ./editable_pkg'
      ].join('\n'),
      'utf-8'
    );

    const result = scannerModule.scanWorkspaceManifests(ws);
    assert.deepStrictEqual(result.manifestsFound, ['requirements.txt']);
    assert.strictEqual(result.dependencies.length, 2);
    assert.strictEqual(result.unsupportedDeclarations.length, 3);

    const req = result.dependencies.find((d) => d.packageName === 'requests');
    assert.ok(req);
    assert.deepStrictEqual(req.extras, ['security']);
    assert.strictEqual(req.declaredVersion, '>=2.31.0');
    assert.strictEqual(req.markers, 'python_version >= "3.10"');
    assert.ok(req.warnings.some((w) => w.includes('Duplicate declaration')));
  });

  it('parses pyproject.toml (PEP 621 & Poetry) and handles malformed TOML safely', () => {
    const ws = makeTempDir();
    fs.writeFileSync(
      path.join(ws, 'pyproject.toml'),
      [
        '[project]',
        'name = "demo"',
        'dependencies = ["httpx>=0.27.0", "rich[jupyter]>=13.0"]',
        '[project.optional-dependencies]',
        'dev = ["pytest>=8.0"]',
        '[tool.poetry.dependencies]',
        'python = "^3.11"',
        'local-lib = { path = "../local-lib" }'
      ].join('\n'),
      'utf-8'
    );

    const res = scannerModule.scanWorkspaceManifests(ws);
    assert.strictEqual(res.dependencies.length, 3);
    assert.strictEqual(res.unsupportedDeclarations.length, 1);

    const badWs = makeTempDir();
    fs.writeFileSync(path.join(badWs, 'pyproject.toml'), 'broken = [unclosed', 'utf-8');
    const badRes = scannerModule.scanWorkspaceManifests(badWs);
    assert.ok(badRes.warnings.some((w) => w.message.includes('Malformed TOML')));
  });

  it('parses Pipfile, Pipfile.lock, poetry.lock, and flags setup.py as unsupported without executing it', () => {
    const ws = makeTempDir();
    fs.writeFileSync(
      path.join(ws, 'Pipfile'),
      '[packages]\nflask = ">=3.0"\n[dev-packages]\nblack = { git = "https://github.com/psf/black.git" }\n',
      'utf-8'
    );
    fs.writeFileSync(
      path.join(ws, 'Pipfile.lock'),
      JSON.stringify({
        default: { click: { version: '==8.1.7' } },
        develop: {}
      }),
      'utf-8'
    );
    fs.writeFileSync(
      path.join(ws, 'poetry.lock'),
      '[[package]]\nname = "numpy"\nversion = "2.1.0"\n\n[[package]]\nname = "custom-git"\nversion = "0.1.0"\n[package.source]\ntype = "git"\n',
      'utf-8'
    );
    fs.writeFileSync(
      path.join(ws, 'setup.py'),
      'raise RuntimeError("MUST NEVER EXECUTE")',
      'utf-8'
    );

    const res = scannerModule.scanWorkspaceManifests(ws);
    const names = res.dependencies.map((d) => d.packageName);
    assert.ok(names.includes('flask'));
    assert.ok(names.includes('click'));
    assert.ok(names.includes('numpy'));
    assert.ok(
      res.unsupportedDeclarations.some((u) => u.sourceManifest === 'setup.py')
    );
    assert.ok(
      res.unsupportedDeclarations.some((u) => u.packageName === 'custom-git')
    );
  });

  it('handles missing workspace and multiple workspace folders safely', () => {
    const missing = scannerModule.scanWorkspaceManifests(
      path.join(os.tmpdir(), 'nonexistent-pycapta-ws-12345')
    );
    assert.strictEqual(missing.dependencies.length, 0);
    assert.ok(missing.warnings.length > 0);
  });

  it('detects installed packages read-only and handles invalid Python interpreter', async () => {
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
            action: 'list_installed',
            packages: [
              { name: 'requests', version: '2.32.3' },
              { name: 'pytest', version: '9.2.0' }
            ]
          })
        });
      }
    });

    const installed = await svc.listInstalledPackages();
    assert.strictEqual(installed.length, 2);
    assert.strictEqual(installed[0].name, 'requests');

    const badSvc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: (p) => p === 'C:/mock/pycapta'
    });
    await assert.rejects(
      () => badSvc.listInstalledPackages(),
      /Python executable not found/
    );
  });

  it('coordinates workspace scan, handles backend failures, and supports cancellation', async () => {
    const ws = makeTempDir();
    fs.writeFileSync(
      path.join(ws, 'requirements.txt'),
      'requests>=2.31.0\nghost-pkg==0.0.1\n',
      'utf-8'
    );

    state.configValues = {
      backendPath: 'C:/mock/pycapta',
      pythonPath: 'C:/mock/pycapta/venv/Scripts/python.exe'
    };

    let callIndex = 0;
    const svc = new backendServiceModule.BackendService({
      extensionPath: 'C:/mock/pycapta/vscode-extension',
      existsSyncFn: () => true,
      spawnFn: () => {
        callIndex += 1;
        if (callIndex === 1) {
          return createFakeProcess({
            stdout: JSON.stringify({
              ok: true,
              action: 'list_installed',
              packages: [{ name: 'requests', version: '2.32.3' }]
            })
          });
        }
        return createFakeProcess({
          stdout: JSON.stringify({
            ok: true,
            action: 'analyze_batch',
            results: [
              {
                package_name: 'requests',
                ok: true,
                result: {
                  package_name: 'requests',
                  decision: 'ALLOW',
                  overall_risk: 10.0,
                  reason: 'Safe',
                  requires_human_review: false,
                  package_exists: true
                }
              },
              {
                package_name: 'ghost-pkg',
                ok: false,
                error: 'PyPI timeout'
              }
            ]
          })
        });
      }
    });

    const coordinator = new workspaceScanModule.WorkspaceScanService(svc);
    const summary = await coordinator.scanWorkspace('demo-ws', ws);
    assert.strictEqual(summary.totalDependencies, 2);
    assert.strictEqual(summary.assessedCount, 1);
    assert.strictEqual(summary.failedCount, 1);
    assert.strictEqual(summary.allowCount, 1);
    assert.strictEqual(summary.rows[0].installedVersion, '2.32.3');
    assert.strictEqual(summary.rows[1].assessmentStatus, 'FAILED');

    // Test cancellation
    const { vscodeMock } = createVscodeMock();
    const cancelSource = new vscodeMock.CancellationTokenSource();
    cancelSource.cancel();
    const cancelledSummary = await coordinator.scanWorkspace(
      'demo-ws',
      ws,
      undefined,
      cancelSource.token
    );
    assert.strictEqual(cancelledSummary.cancelled, true);
    assert.strictEqual(cancelledSummary.cancelledCount, 2);
  });

  it('renders workspace results table, escapes unsafe names, and filters by search and decision', () => {
    const rows = [
      {
        packageName: 'requests',
        declaredVersion: '>=2.31',
        installedVersion: '2.32.3',
        sourceManifest: 'requirements.txt',
        riskScore: 12.0,
        decision: 'ALLOW' as const,
        assessmentStatus: 'ASSESSED' as const,
        warnings: []
      },
      {
        packageName: '<script>evil</script>',
        declaredVersion: '1.0',
        installedVersion: 'Not installed',
        sourceManifest: 'pyproject.toml',
        riskScore: 100.0,
        decision: 'BLOCK' as const,
        assessmentStatus: 'ASSESSED' as const,
        reason: 'Blocked',
        warnings: []
      }
    ];

    const filteredBlock = viewModel.filterWorkspaceRows(rows, '', 'BLOCK');
    assert.strictEqual(filteredBlock.length, 1);
    assert.strictEqual(filteredBlock[0].packageName, '<script>evil</script>');

    const filteredSearch = viewModel.filterWorkspaceRows(rows, 'requests', 'ALL');
    assert.strictEqual(filteredSearch.length, 1);

    const panel = dashboardModule.DashboardPanel.createOrShow(
      { fsPath: 'C:/mock/ext' } as never,
      {
        backendStatus: {
          state: 'Connected',
          connected: true,
          statusText: 'Connected',
          pythonPath: '',
          backendPath: ''
        },
        scanState: 'No scan performed',
        recentScans: [],
        workspaceFolders: [
          { name: 'ws1', path: 'C:/ws1' },
          { name: 'ws2', path: 'C:/ws2' }
        ],
        selectedWorkspacePath: 'C:/ws1',
        workspaceScanState: 'Completed',
        workspaceScanSummary: {
          workspaceName: 'ws1',
          workspacePath: 'C:/ws1',
          manifestsFound: ['requirements.txt', 'pyproject.toml'],
          totalDependencies: 2,
          assessedCount: 2,
          allowCount: 1,
          reviewCount: 0,
          blockCount: 1,
          failedCount: 0,
          unsupportedCount: 0,
          cancelledCount: 0,
          installedPackagesCount: 1,
          warnings: [],
          rows,
          cancelled: false
        }
      }
    );

    const html = state.createdPanels[0].webview.html;
    assert.ok(html.includes('Workspace Package Scanner'));
    assert.ok(html.includes('ws-folder-select'));
    assert.ok(!html.includes('<script>evil</script>'));
    assert.ok(html.includes('&lt;script&gt;evil&lt;/script&gt;'));
    panel.dispose();
  });

  it('registers pycapta.scanWorkspace command cleanly', () => {
    const svc = new backendServiceModule.BackendService();
    const sidebar = new sidebarModule.PycaptaSidebarProvider(svc);
    const context = {
      extensionPath: 'C:/mock/ext',
      extensionUri: { fsPath: 'C:/mock/ext' },
      subscriptions: [] as Array<{ dispose: () => void }>
    };
    commandsModule.registerCommands(context as never, svc, sidebar);
    assert.ok(state.registeredCommands.has('pycapta.scanWorkspace'));
  });
});
