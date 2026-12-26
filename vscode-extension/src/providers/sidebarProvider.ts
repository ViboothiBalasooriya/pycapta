import * as vscode from 'vscode';
import { BackendService } from '../services/backendService';

export class SidebarItem extends vscode.TreeItem {
  constructor(
    label: string,
    description: string,
    command?: vscode.Command
  ) {
    super(label, vscode.TreeItemCollapsibleState.None);
    this.description = description;
    this.command = command;
  }
}

/**
 * Provides tree items for the PyCAPTA Security sidebar view.
 */
export class PycaptaSidebarProvider implements vscode.TreeDataProvider<SidebarItem> {
  private readonly onDidChangeTreeDataEmitter = new vscode.EventEmitter<
    SidebarItem | undefined | void
  >();
  public readonly onDidChangeTreeData = this.onDidChangeTreeDataEmitter.event;

  constructor(private readonly backendService: BackendService) {}

  public refresh(): void {
    this.onDidChangeTreeDataEmitter.fire();
  }

  public getTreeItem(element: SidebarItem): vscode.TreeItem {
    return element;
  }

  public getChildren(): SidebarItem[] {
    const status = this.backendService.getLastStatus();
    return [
      new SidebarItem('Backend Status', status.state),
      new SidebarItem('Open Security Dashboard', 'Webview', {
        command: 'pycapta.openDashboard',
        title: 'PyCAPTA: Open Security Dashboard'
      }),
      new SidebarItem('Scan Python Package', 'Assess', {
        command: 'pycapta.scanPackage',
        title: 'PyCAPTA: Scan Python Package'
      }),
      new SidebarItem('Scan Workspace', 'Manifests', {
        command: 'pycapta.scanWorkspace',
        title: 'PyCAPTA: Scan Workspace Dependencies'
      }),
      new SidebarItem('Check Backend Connection', 'Health', {
        command: 'pycapta.checkBackend',
        title: 'PyCAPTA: Check Backend Connection'
      })
    ];
  }

  public dispose(): void {
    this.onDidChangeTreeDataEmitter.dispose();
  }
}
