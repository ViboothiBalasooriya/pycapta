import * as path from 'path';
import * as vscode from 'vscode';
import { registerCommands } from './commands';
import { PycaptaSidebarProvider } from './providers/sidebarProvider';
import { BackendService } from './services/backendService';
import { HistoryService } from './services/historyService';
import { SettingsService } from './services/settingsService';

let sidebarProvider: PycaptaSidebarProvider | undefined;
let backendService: BackendService | undefined;

/**
 * Activate the PyCAPTA Security Guard VS Code extension.
 */
export function activate(context: vscode.ExtensionContext): void {
  try {
    const settingsService = new SettingsService();
    const currentSettings = settingsService.getSettings();
    const storageDir =
      context.globalStorageUri?.fsPath ??
      path.join(context.extensionPath, '.pycapta-storage');
    const historyService = new HistoryService(
      storageDir,
      currentSettings.historyRetentionLimit
    );
    historyService.load();

    backendService = new BackendService({
      extensionPath: context.extensionPath
    });

    sidebarProvider = new PycaptaSidebarProvider(backendService);
    const treeViewDisposable = vscode.window.registerTreeDataProvider(
      'pycapta.securityView',
      sidebarProvider
    );

    context.subscriptions.push(
      treeViewDisposable,
      sidebarProvider,
      backendService
    );
    registerCommands(
      context,
      backendService,
      sidebarProvider,
      historyService,
      settingsService
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    vscode.window.showErrorMessage(
      `PyCAPTA Security Guard failed to activate: ${message}`
    );
    throw error;
  }
}

/**
 * Clean up extension resources and child processes on deactivation.
 */
export function deactivate(): void {
  sidebarProvider?.dispose();
  sidebarProvider = undefined;
  backendService?.dispose();
  backendService = undefined;
}
