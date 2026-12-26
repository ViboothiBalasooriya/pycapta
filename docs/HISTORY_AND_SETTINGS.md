# PyCAPTA Security Guard – Security History & Settings (`Step 07`)

## History Storage Architecture

- Stored under `ExtensionContext.globalStorageUri` (`security-history.json`) using a versioned schema (`schemaVersion: 1`).
- Writes use a temporary file + atomic `fs.renameSync` to prevent partial writes.
- Corrupted individual records are skipped while preserving all valid records and surfacing a storage warning.

## Analytics

- `computeSecurityAnalytics()` separates `recordKind === "assessment"` from `recordKind === "installation"` so installation attempts are never double-counted as assessments.
- Supports date-range filtering (`fromDate`, `toDate`), decision counts, installation outcomes, average risk score, and daily risk trends.

## Settings Management

- Configurable settings (`pycapta.pythonPath`, `pycapta.backendPath`, `pycapta.controlledVenvPath`, `pycapta.scanTimeoutSeconds`, `pycapta.maxConcurrentAssessments`, `pycapta.historyRetentionLimit`) are validated before saving.
- Fixed backend security policies (`ALLOW <= 30`, `REVIEW <= 70`, `BLOCK > 70`, `60% provenance / 40% context`) are displayed read-only and cannot be weakened from the UI.

## Export & Data Portability

- Supports JSON and CSV export via VS Code's `showSaveDialog` with explicit overwrite confirmation.
- CSV cells neutralize formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) by prefixing `'`.
