/* eslint-disable @typescript-eslint/no-explicit-any */
import Module = require('module');

export interface MockState {
  registeredCommands: Map<string, (...args: any[]) => any>;
  registeredTreeProviders: Map<string, any>;
  infoMessages: string[];
  warningMessages: string[];
  errorMessages: string[];
  createdPanels: any[];
  inputBoxQueue: Array<string | undefined>;
  configValues: Record<string, unknown>;
  workspaceFolderPath?: string;
}

export function createVscodeMock(): { vscodeMock: any; state: MockState } {
  const state: MockState = {
    registeredCommands: new Map(),
    registeredTreeProviders: new Map(),
    infoMessages: [],
    warningMessages: [],
    errorMessages: [],
    createdPanels: [],
    inputBoxQueue: [],
    configValues: {}
  };

  class MockEventEmitter {
    public event = () => ({ dispose: () => undefined });
    public fire(): void {}
    public dispose(): void {}
  }

  class MockTreeItem {
    public description?: string;
    public command?: any;
    constructor(
      public readonly label: string,
      public readonly collapsibleState?: number
    ) {}
  }

  class MockCancellationTokenSource {
    private readonly listeners: Array<() => void> = [];
    public token = {
      isCancellationRequested: false,
      onCancellationRequested: (cb: () => void) => {
        this.listeners.push(cb);
        return { dispose: () => undefined };
      }
    };
    public cancel(): void {
      this.token.isCancellationRequested = true;
      for (const cb of this.listeners) {
        cb();
      }
    }
    public dispose(): void {}
  }

  const vscodeMock = {
    CancellationTokenSource: MockCancellationTokenSource,
    ConfigurationTarget: { Global: 1, Workspace: 2 },
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    EventEmitter: MockEventEmitter,
    ViewColumn: { One: 1 },
    Uri: {
      joinPath: (base: { fsPath: string }, ...segments: string[]) => ({
        fsPath: [base.fsPath, ...segments].join('/')
      })
    },
    workspace: {
      get workspaceFolders() {
        return state.workspaceFolderPath
          ? [{ uri: { fsPath: state.workspaceFolderPath } }]
          : undefined;
      },
      getConfiguration: () => ({
        get: <T>(key: string, defaultValue: T): T =>
          key in state.configValues
            ? (state.configValues[key] as T)
            : defaultValue,
        update: async (key: string, value: unknown) => {
          if (value === undefined) {
            delete state.configValues[key];
          } else {
            state.configValues[key] = value;
          }
        }
      })
    },
    window: {
      activeTextEditor: undefined,
      registerTreeDataProvider: (viewId: string, provider: any) => {
        state.registeredTreeProviders.set(viewId, provider);
        return { dispose: () => state.registeredTreeProviders.delete(viewId) };
      },
      showInputBox: async (options?: {
        validateInput?: (value: string) => string | undefined;
      }) => {
        const next = state.inputBoxQueue.shift();
        if (next !== undefined && options?.validateInput) {
          const err = options.validateInput(next);
          if (err) {
            throw new Error(`Input validation rejected: ${err}`);
          }
        }
        return next;
      },
      showInformationMessage: (msg: string) => {
        state.infoMessages.push(msg);
      },
      showWarningMessage: (msg: string) => {
        state.warningMessages.push(msg);
      },
      showErrorMessage: (msg: string) => {
        state.errorMessages.push(msg);
      },
      createWebviewPanel: (
        viewType: string,
        title: string,
        _column: number,
        _options: any
      ) => {
        let disposed = false;
        const panel = {
          viewType,
          title,
          revealed: false,
          webview: {
            html: '',
            cspSource: 'vscode-webview://mock',
            asWebviewUri: (uri: { fsPath: string }) => uri.fsPath,
            onDidReceiveMessage: (cb: (msg: any) => void) => {
              (panel as any).messageHandler = cb;
              return { dispose: () => undefined };
            }
          },
          reveal: () => {
            panel.revealed = true;
          },
          onDidDispose: (_cb: () => void) => ({ dispose: () => undefined }),
          dispose: () => {
            disposed = true;
          },
          isDisposed: () => disposed
        };
        state.createdPanels.push(panel);
        return panel;
      }
    },
    commands: {
      registerCommand: (id: string, handler: (...args: any[]) => any) => {
        state.registeredCommands.set(id, handler);
        return { dispose: () => state.registeredCommands.delete(id) };
      }
    }
  };

  return { vscodeMock, state };
}

export function installVscodeMock(vscodeMock: any): () => void {
  const modAny = Module as any;
  const originalLoad = modAny._load;
  modAny._load = function (request: string, parent: any, isMain: boolean) {
    if (request === 'vscode') {
      return vscodeMock;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  return () => {
    modAny._load = originalLoad;
  };
}
