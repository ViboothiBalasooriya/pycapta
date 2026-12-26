(function () {
  const vscode = acquireVsCodeApi();

  const refreshBtn = document.getElementById('btn-refresh-backend');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', function () {
      vscode.postMessage({ command: 'checkBackend' });
    });
  }

  const scanForm = document.getElementById('scan-form');
  const pkgInput = document.getElementById('pkg-input');
  const taskInput = document.getElementById('task-input');
  if (scanForm) {
    scanForm.addEventListener('submit', function (event) {
      event.preventDefault();
      vscode.postMessage({
        command: 'scanPackage',
        packageName: pkgInput ? pkgInput.value : '',
        taskDescription: taskInput ? taskInput.value : ''
      });
    });
  }

  const toggleDetailsBtn = document.getElementById('btn-toggle-details');
  if (toggleDetailsBtn) {
    toggleDetailsBtn.addEventListener('click', function () {
      vscode.postMessage({ command: 'toggleDetails' });
    });
  }

  const selectButtons = document.querySelectorAll('[data-scan-index]');
  for (let i = 0; i < selectButtons.length; i += 1) {
    selectButtons[i].addEventListener('click', function (event) {
      const target = event.currentTarget;
      const rawIdx = target.getAttribute('data-scan-index');
      const index = rawIdx !== null ? Number(rawIdx) : -1;
      if (Number.isInteger(index) && index >= 0) {
        vscode.postMessage({ command: 'selectScan', index: index });
      }
    });
  }

  const wsSelect = document.getElementById('ws-folder-select');
  if (wsSelect) {
    wsSelect.addEventListener('change', function () {
      vscode.postMessage({
        command: 'selectWorkspace',
        workspacePath: wsSelect.value
      });
    });
  }

  const wsScanBtn = document.getElementById('btn-scan-workspace');
  if (wsScanBtn) {
    wsScanBtn.addEventListener('click', function () {
      vscode.postMessage({
        command: 'scanWorkspace',
        workspacePath: wsSelect ? wsSelect.value : undefined
      });
    });
  }

  const wsCancelBtn = document.getElementById('btn-cancel-workspace');
  if (wsCancelBtn) {
    wsCancelBtn.addEventListener('click', function () {
      vscode.postMessage({ command: 'cancelWorkspaceScan' });
    });
  }

  const wsSearch = document.getElementById('ws-search-input');
  const wsFilter = document.getElementById('ws-decision-filter');
  function emitFilterUpdate() {
    vscode.postMessage({
      command: 'updateWorkspaceFilter',
      searchQuery: wsSearch ? wsSearch.value : '',
      decisionFilter: wsFilter ? wsFilter.value : 'ALL'
    });
  }
  if (wsSearch) {
    wsSearch.addEventListener('change', emitFilterUpdate);
  }
  if (wsFilter) {
    wsFilter.addEventListener('change', emitFilterUpdate);
  }

  const installButtons = document.querySelectorAll('[data-install-package]');
  for (let i = 0; i < installButtons.length; i += 1) {
    installButtons[i].addEventListener('click', function (event) {
      const target = event.currentTarget;
      const pkg = target.getAttribute('data-install-package');
      const task = target.getAttribute('data-install-task') || undefined;
      if (pkg) {
        vscode.postMessage({
          command: 'installPackage',
          packageName: pkg,
          taskDescription: task
        });
      }
    });
  }
  const checkMcpBtn = document.getElementById('btn-check-mcp');
  if (checkMcpBtn) {
    checkMcpBtn.addEventListener('click', function () {
      vscode.postMessage({ command: 'checkMcpConnection' });
    });
  }

  function emitHistoryFilter(pageOverride) {
    const search = document.getElementById('hist-search');
    const dec = document.getElementById('hist-decision');
    const src = document.getElementById('hist-source');
    const inst = document.getElementById('hist-install');
    const sort = document.getElementById('hist-sort');
    const from = document.getElementById('hist-from');
    const to = document.getElementById('hist-to');
    vscode.postMessage({
      command: 'updateHistoryFilter',
      query: {
        searchQuery: search ? search.value : '',
        decision: dec ? dec.value : 'ALL',
        source: src ? src.value : 'ALL',
        installationStatus: inst ? inst.value : 'ALL',
        sortOrder: sort ? sort.value : 'newest',
        fromDate: from && from.value ? from.value : undefined,
        toDate: to && to.value ? to.value : undefined,
        page: pageOverride || 1
      }
    });
  }

  for (const id of ['hist-search', 'hist-decision', 'hist-source', 'hist-install', 'hist-sort', 'hist-from', 'hist-to']) {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener('change', function () { emitHistoryFilter(1); });
    }
  }

  const prevPage = document.getElementById('btn-hist-prev');
  if (prevPage) {
    prevPage.addEventListener('click', function () {
      const p = Number(prevPage.getAttribute('data-page') || '1');
      emitHistoryFilter(Math.max(1, p - 1));
    });
  }
  const nextPage = document.getElementById('btn-hist-next');
  if (nextPage) {
    nextPage.addEventListener('click', function () {
      const p = Number(nextPage.getAttribute('data-page') || '1');
      emitHistoryFilter(p + 1);
    });
  }

  for (const btn of document.querySelectorAll('[data-history-view]')) {
    btn.addEventListener('click', function (e) {
      const id = e.currentTarget.getAttribute('data-history-view');
      if (id) vscode.postMessage({ command: 'viewHistoryRecord', id: id });
    });
  }
  for (const btn of document.querySelectorAll('[data-history-delete]')) {
    btn.addEventListener('click', function (e) {
      const id = e.currentTarget.getAttribute('data-history-delete');
      if (id) vscode.postMessage({ command: 'deleteHistoryRecord', id: id });
    });
  }

  const clearHistBtn = document.getElementById('btn-clear-history');
  if (clearHistBtn) {
    clearHistBtn.addEventListener('click', function () {
      vscode.postMessage({ command: 'clearHistory' });
    });
  }
  const exportJsonBtn = document.getElementById('btn-export-json');
  if (exportJsonBtn) {
    exportJsonBtn.addEventListener('click', function () {
      vscode.postMessage({ command: 'exportHistory', format: 'json' });
    });
  }
  const exportCsvBtn = document.getElementById('btn-export-csv');
  if (exportCsvBtn) {
    exportCsvBtn.addEventListener('click', function () {
      vscode.postMessage({ command: 'exportHistory', format: 'csv' });
    });
  }

  const settingsForm = document.getElementById('settings-form');
  if (settingsForm) {
    settingsForm.addEventListener('submit', function (e) {
      e.preventDefault();
      const py = document.getElementById('set-python-path');
      const bk = document.getElementById('set-backend-path');
      const venv = document.getElementById('set-venv-path');
      const timeout = document.getElementById('set-timeout');
      const conc = document.getElementById('set-concurrency');
      const ret = document.getElementById('set-retention');
      vscode.postMessage({
        command: 'saveSettings',
        settings: {
          pythonPath: py ? py.value : '',
          backendPath: bk ? bk.value : '',
          controlledVenvPath: venv ? venv.value : '',
          scanTimeoutSeconds: timeout ? Number(timeout.value) : 90,
          maxConcurrentAssessments: conc ? Number(conc.value) : 10,
          historyRetentionLimit: ret ? Number(ret.value) : 500
        }
      });
    });
  }

  const resetSettingsBtn = document.getElementById('btn-reset-settings');
  if (resetSettingsBtn) {
    resetSettingsBtn.addEventListener('click', function () {
      vscode.postMessage({ command: 'resetSettings' });
    });
  }
  for (const btn of document.querySelectorAll('[data-browse-setting]')) {
    btn.addEventListener('click', function (e) {
      const key = e.currentTarget.getAttribute('data-browse-setting');
      if (key) vscode.postMessage({ command: 'browseSettingPath', key: key });
    });
  }
})();
