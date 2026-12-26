/* eslint-disable @typescript-eslint/no-explicit-any */
import * as assert from 'assert';
import { EventEmitter } from 'events';
import { createVscodeMock, installVscodeMock, MockState } from './vscodeMock';

function createFakeProcess(behavior: { stdout?: string; exitCode?: number | null }) {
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
        proc.emit('close', behavior.exitCode ?? 0);
      });
    }
  };
  return proc;
}

describe('PyCAPTA Security Guard – Step 06 MCP Integration', () => {
  let restoreMock: () => void;
  let state: MockState;
  let backendServiceModule: typeof import('../src/services/backendService');
  let commandsModule: typeof import('../src/commands/index');
  let sidebarModule: typeof import('../src/providers/sidebarProvider');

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
    commandsModule = require('../src/commands/index');
    sidebarModule = require('../src/providers/sidebarProvider');
  });

  afterEach(() => {
    restoreMock();
  });

  it('checks MCP stdio connection and lists registered tools', async () => {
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
            action: 'check_mcp',
            status: 'connected',
            transport: 'stdio',
            tools: [
              { name: 'analyze_package', description: 'Run full assessment' },
              { name: 'controlled_install_package', description: 'Install verified wheel' }
            ]
          })
        });
      }
    });

    const status = await svc.checkMcpConnection();
    assert.strictEqual(status.state, 'Connected');
    assert.strictEqual(status.connected, true);
    assert.strictEqual(status.tools.length, 2);
    assert.strictEqual(status.tools[0].name, 'analyze_package');
  });

  it('registers pycapta.checkMcpConnection and pycapta.showMcpTools commands', () => {
    const svc = new backendServiceModule.BackendService();
    const sidebar = new sidebarModule.PycaptaSidebarProvider(svc);
    const context = {
      extensionPath: 'C:/mock/ext',
      extensionUri: { fsPath: 'C:/mock/ext' },
      subscriptions: [] as Array<{ dispose: () => void }>
    };
    commandsModule.registerCommands(context as never, svc, sidebar);
    assert.ok(state.registeredCommands.has('pycapta.checkMcpConnection'));
    assert.ok(state.registeredCommands.has('pycapta.showMcpTools'));
  });
});
