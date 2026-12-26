import * as fs from 'fs';
import * as path from 'path';
import { parse as parseToml } from 'smol-toml';

export type DependencySupportStatus = 'SUPPORTED' | 'UNSUPPORTED';

export interface DetectedDependency {
  packageName: string;
  normalizedName: string;
  declaredVersion: string;
  extras: string[];
  markers?: string;
  sourceManifest: string;
  supportStatus: DependencySupportStatus;
  warnings: string[];
  rawDeclaration: string;
}

export interface ManifestScanWarning {
  manifest: string;
  message: string;
}

export interface ManifestScanResult {
  workspacePath: string;
  manifestsFound: string[];
  dependencies: DetectedDependency[];
  unsupportedDeclarations: DetectedDependency[];
  warnings: ManifestScanWarning[];
  totalDetectedRaw: number;
}

const MAX_MANIFEST_BYTES = 5 * 1024 * 1024; // 5 MB safety limit
const PEP508_NAME_RE = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)/;
const VCS_PREFIXES = ['git+', 'hg+', 'svn+', 'bzr+'];

export function normalizePackageName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-');
}

function stripInlineComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i).trim();
      }
    }
  }
  return line.trim();
}

function isVcsOrUrlOrPath(spec: string): boolean {
  const lower = spec.toLowerCase();
  if (VCS_PREFIXES.some((p) => lower.startsWith(p))) {
    return true;
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(spec)) {
    return true;
  }
  if (
    spec.startsWith('./') ||
    spec.startsWith('../') ||
    spec.startsWith('/') ||
    spec.startsWith('.\\') ||
    spec.startsWith('..\\') ||
    /^[A-Za-z]:[\\/]/.test(spec) ||
    spec.endsWith('.whl') ||
    spec.endsWith('.tar.gz') ||
    spec.endsWith('.zip')
  ) {
    return true;
  }
  return false;
}

/**
 * Parse a PEP 508 dependency specifier into structured fields.
 */
export function parsePep508Requirement(
  rawSpec: string,
  sourceManifest: string
): DetectedDependency {
  const trimmed = rawSpec.trim();

  if (isVcsOrUrlOrPath(trimmed)) {
    return {
      packageName: trimmed,
      normalizedName: trimmed.toLowerCase(),
      declaredVersion: 'VCS/URL/Path',
      extras: [],
      sourceManifest,
      supportStatus: 'UNSUPPORTED',
      warnings: ['Direct VCS, URL, or local path dependency cannot be assessed via PyPI.'],
      rawDeclaration: trimmed
    };
  }

  // Split environment marker ';'
  let specPart = trimmed;
  let markers: string | undefined;
  const semiIdx = trimmed.indexOf(';');
  if (semiIdx !== -1) {
    specPart = trimmed.slice(0, semiIdx).trim();
    markers = trimmed.slice(semiIdx + 1).trim() || undefined;
  }

  // Handle PEP 508 direct URL: name @ https://... or name @ git+...
  const atIdx = specPart.indexOf(' @ ');
  if (atIdx !== -1) {
    const namePart = specPart.slice(0, atIdx).trim();
    const urlPart = specPart.slice(atIdx + 3).trim();
    return {
      packageName: namePart || trimmed,
      normalizedName: normalizePackageName(namePart || trimmed),
      declaredVersion: urlPart,
      extras: [],
      markers,
      sourceManifest,
      supportStatus: 'UNSUPPORTED',
      warnings: [`Direct URL/VCS reference (${urlPart}) is unsupported for PyPI assessment.`],
      rawDeclaration: trimmed
    };
  }

  const nameMatch = PEP508_NAME_RE.exec(specPart);
  if (!nameMatch) {
    return {
      packageName: trimmed,
      normalizedName: trimmed.toLowerCase(),
      declaredVersion: 'Unknown',
      extras: [],
      markers,
      sourceManifest,
      supportStatus: 'UNSUPPORTED',
      warnings: ['Malformed dependency declaration.'],
      rawDeclaration: trimmed
    };
  }

  const packageName = nameMatch[1];
  let remainder = specPart.slice(packageName.length).trim();
  const extras: string[] = [];

  if (remainder.startsWith('[')) {
    const closeIdx = remainder.indexOf(']');
    if (closeIdx === -1) {
      return {
        packageName,
        normalizedName: normalizePackageName(packageName),
        declaredVersion: 'Malformed',
        extras: [],
        markers,
        sourceManifest,
        supportStatus: 'UNSUPPORTED',
        warnings: ['Malformed extras bracket in dependency declaration.'],
        rawDeclaration: trimmed
      };
    }
    const extrasRaw = remainder.slice(1, closeIdx);
    for (const ex of extrasRaw.split(',')) {
      const cleaned = ex.trim();
      if (cleaned) {
        extras.push(cleaned);
      }
    }
    remainder = remainder.slice(closeIdx + 1).trim();
  }

  // Strip surrounding parentheses used in some specs like requests (>=2.0)
  if (remainder.startsWith('(') && remainder.endsWith(')')) {
    remainder = remainder.slice(1, -1).trim();
  }

  const warnings: string[] = [];
  if (markers) {
    warnings.push(`Environment marker: ${markers}`);
  }

  return {
    packageName,
    normalizedName: normalizePackageName(packageName),
    declaredVersion: remainder || '*',
    extras,
    markers,
    sourceManifest,
    supportStatus: 'SUPPORTED',
    warnings,
    rawDeclaration: trimmed
  };
}

function readSafeTextFile(
  filePath: string,
  manifestLabel: string,
  warnings: ManifestScanWarning[]
): string | undefined {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      return undefined;
    }
    if (stat.size > MAX_MANIFEST_BYTES) {
      warnings.push({
        manifest: manifestLabel,
        message: `Skipped ${manifestLabel}: file exceeds ${MAX_MANIFEST_BYTES / (1024 * 1024)} MB safety limit.`
      });
      return undefined;
    }
    return fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    warnings.push({
      manifest: manifestLabel,
      message: `Unable to read ${manifestLabel}: ${msg}`
    });
    return undefined;
  }
}

function joinContinuedLines(content: string): string[] {
  const rawLines = content.split(/\r?\n/);
  const logical: string[] = [];
  let buffer = '';

  for (const raw of rawLines) {
    const withoutBom = raw.replace(/^\uFEFF/, '');
    if (withoutBom.trimEnd().endsWith('\\')) {
      buffer += withoutBom.trimEnd().slice(0, -1) + ' ';
    } else {
      logical.push((buffer + withoutBom).trim());
      buffer = '';
    }
  }
  if (buffer.trim()) {
    logical.push(buffer.trim());
  }
  return logical;
}

export function parseRequirementsTxtContent(
  content: string,
  manifestLabel: string,
  workspaceRoot: string,
  warnings: ManifestScanWarning[],
  visitedFiles: Set<string>
): DetectedDependency[] {
  const deps: DetectedDependency[] = [];
  const lines = joinContinuedLines(content);

  for (const rawLine of lines) {
    const line = stripInlineComment(rawLine);
    if (!line) {
      continue;
    }

    if (line.startsWith('-r ') || line.startsWith('--requirement ')) {
      const targetRel = line.replace(/^(-r|--requirement)\s+/, '').trim();
      const resolved = path.resolve(
        workspaceRoot,
        path.dirname(manifestLabel),
        targetRel
      );
      const relToRoot = path.relative(workspaceRoot, resolved);
      if (relToRoot.startsWith('..') || path.isAbsolute(relToRoot)) {
        warnings.push({
          manifest: manifestLabel,
          message: `Skipped requirement include outside workspace: ${targetRel}`
        });
        continue;
      }
      if (!visitedFiles.has(resolved) && fs.existsSync(resolved)) {
        visitedFiles.add(resolved);
        const childText = readSafeTextFile(resolved, relToRoot, warnings);
        if (childText !== undefined) {
          deps.push(
            ...parseRequirementsTxtContent(
              childText,
              relToRoot,
              workspaceRoot,
              warnings,
              visitedFiles
            )
          );
        }
      }
      continue;
    }

    if (line.startsWith('-e ') || line.startsWith('--editable ')) {
      const target = line.replace(/^(-e|--editable)\s+/, '').trim();
      deps.push({
        packageName: target,
        normalizedName: target.toLowerCase(),
        declaredVersion: 'editable',
        extras: [],
        sourceManifest: manifestLabel,
        supportStatus: 'UNSUPPORTED',
        warnings: ['Editable (-e) dependency is unsupported for PyPI assessment.'],
        rawDeclaration: line
      });
      continue;
    }

    if (line.startsWith('-')) {
      warnings.push({
        manifest: manifestLabel,
        message: `Skipped pip option line: ${line}`
      });
      continue;
    }

    deps.push(parsePep508Requirement(line, manifestLabel));
  }

  return deps;
}

export function parsePyprojectTomlContent(
  content: string,
  manifestLabel: string,
  warnings: ManifestScanWarning[]
): DetectedDependency[] {
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(content) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    warnings.push({
      manifest: manifestLabel,
      message: `Malformed TOML in ${manifestLabel}: ${msg}`
    });
    return [];
  }

  const deps: DetectedDependency[] = [];

  // PEP 621 [project] dependencies & optional-dependencies
  const project = doc.project as Record<string, unknown> | undefined;
  if (project && typeof project === 'object') {
    if (Array.isArray(project.dependencies)) {
      for (const item of project.dependencies) {
        if (typeof item === 'string' && item.trim()) {
          deps.push(parsePep508Requirement(item, manifestLabel));
        }
      }
    }
    const optDeps = project['optional-dependencies'] as
      | Record<string, unknown>
      | undefined;
    if (optDeps && typeof optDeps === 'object') {
      for (const groupList of Object.values(optDeps)) {
        if (Array.isArray(groupList)) {
          for (const item of groupList) {
            if (typeof item === 'string' && item.trim()) {
              deps.push(parsePep508Requirement(item, manifestLabel));
            }
          }
        }
      }
    }
  }

  // Poetry [tool.poetry.dependencies] & groups
  const tool = doc.tool as Record<string, unknown> | undefined;
  const poetry = tool?.poetry as Record<string, unknown> | undefined;
  if (poetry && typeof poetry === 'object') {
    const collectPoetryTable = (table: unknown) => {
      if (!table || typeof table !== 'object') {
        return;
      }
      for (const [name, spec] of Object.entries(
        table as Record<string, unknown>
      )) {
        if (name.toLowerCase() === 'python') {
          continue;
        }
        deps.push(parseStructuredTableSpec(name, spec, manifestLabel));
      }
    };

    collectPoetryTable(poetry.dependencies);
    collectPoetryTable(poetry['dev-dependencies']);

    const groups = poetry.group as Record<string, unknown> | undefined;
    if (groups && typeof groups === 'object') {
      for (const groupObj of Object.values(groups)) {
        if (groupObj && typeof groupObj === 'object') {
          collectPoetryTable(
            (groupObj as Record<string, unknown>).dependencies
          );
        }
      }
    }
  }

  return deps;
}

function parseStructuredTableSpec(
  name: string,
  spec: unknown,
  manifestLabel: string
): DetectedDependency {
  const normalizedName = normalizePackageName(name);
  if (typeof spec === 'string') {
    return {
      packageName: name,
      normalizedName,
      declaredVersion: spec.trim() || '*',
      extras: [],
      sourceManifest: manifestLabel,
      supportStatus: 'SUPPORTED',
      warnings: [],
      rawDeclaration: `${name} = "${spec}"`
    };
  }

  if (spec && typeof spec === 'object' && !Array.isArray(spec)) {
    const obj = spec as Record<string, unknown>;
    if (obj.git || obj.path || obj.url || obj.editable) {
      const kind = obj.git
        ? 'git'
        : obj.path
          ? 'path'
          : obj.url
            ? 'url'
            : 'editable';
      return {
        packageName: name,
        normalizedName,
        declaredVersion: String(obj[kind] ?? kind),
        extras: [],
        sourceManifest: manifestLabel,
        supportStatus: 'UNSUPPORTED',
        warnings: [`${kind} dependency declaration is unsupported for PyPI assessment.`],
        rawDeclaration: `${name} = ${JSON.stringify(obj)}`
      };
    }

    const version =
      typeof obj.version === 'string' ? obj.version.trim() : '*';
    const extras = Array.isArray(obj.extras)
      ? obj.extras.map((e) => String(e))
      : [];
    const markers =
      typeof obj.markers === 'string' ? obj.markers.trim() : undefined;
    const warnings = markers ? [`Environment marker: ${markers}`] : [];

    return {
      packageName: name,
      normalizedName,
      declaredVersion: version || '*',
      extras,
      markers,
      sourceManifest: manifestLabel,
      supportStatus: 'SUPPORTED',
      warnings,
      rawDeclaration: `${name} = ${JSON.stringify(obj)}`
    };
  }

  return {
    packageName: name,
    normalizedName,
    declaredVersion: 'Unknown',
    extras: [],
    sourceManifest: manifestLabel,
    supportStatus: 'UNSUPPORTED',
    warnings: ['Unrecognized dependency table format.'],
    rawDeclaration: `${name} = ${String(spec)}`
  };
}

export function parsePipfileContent(
  content: string,
  manifestLabel: string,
  warnings: ManifestScanWarning[]
): DetectedDependency[] {
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(content) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    warnings.push({
      manifest: manifestLabel,
      message: `Malformed TOML in ${manifestLabel}: ${msg}`
    });
    return [];
  }

  const deps: DetectedDependency[] = [];
  for (const sectionName of ['packages', 'dev-packages']) {
    const section = doc[sectionName];
    if (section && typeof section === 'object' && !Array.isArray(section)) {
      for (const [name, spec] of Object.entries(
        section as Record<string, unknown>
      )) {
        deps.push(parseStructuredTableSpec(name, spec, manifestLabel));
      }
    }
  }
  return deps;
}

export function parsePipfileLockContent(
  content: string,
  manifestLabel: string,
  warnings: ManifestScanWarning[]
): DetectedDependency[] {
  let doc: Record<string, unknown>;
  try {
    const parsed = JSON.parse(content);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Root JSON value must be an object.');
    }
    doc = parsed as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    warnings.push({
      manifest: manifestLabel,
      message: `Malformed JSON in ${manifestLabel}: ${msg}`
    });
    return [];
  }

  const deps: DetectedDependency[] = [];
  for (const sectionName of ['default', 'develop']) {
    const section = doc[sectionName];
    if (section && typeof section === 'object' && !Array.isArray(section)) {
      for (const [name, spec] of Object.entries(
        section as Record<string, unknown>
      )) {
        deps.push(parseStructuredTableSpec(name, spec, manifestLabel));
      }
    }
  }
  return deps;
}

export function parsePoetryLockContent(
  content: string,
  manifestLabel: string,
  warnings: ManifestScanWarning[]
): DetectedDependency[] {
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(content) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    warnings.push({
      manifest: manifestLabel,
      message: `Malformed TOML in ${manifestLabel}: ${msg}`
    });
    return [];
  }

  const packages = doc.package;
  if (!Array.isArray(packages)) {
    return [];
  }

  const deps: DetectedDependency[] = [];
  for (const entry of packages) {
    if (!entry || typeof entry !== 'object') {
      continue;
    }
    const pkg = entry as Record<string, unknown>;
    const name = typeof pkg.name === 'string' ? pkg.name.trim() : '';
    if (!name) {
      continue;
    }
    const version =
      typeof pkg.version === 'string' ? pkg.version.trim() : '*';
    const source = pkg.source as Record<string, unknown> | undefined;
    const sourceType =
      source && typeof source.type === 'string' ? source.type.toLowerCase() : '';

    if (sourceType && !['pypi', 'legacy'].includes(sourceType)) {
      deps.push({
        packageName: name,
        normalizedName: normalizePackageName(name),
        declaredVersion: version,
        extras: [],
        sourceManifest: manifestLabel,
        supportStatus: 'UNSUPPORTED',
        warnings: [`poetry.lock non-PyPI source type '${sourceType}' is unsupported.`],
        rawDeclaration: `${name}==${version} (source=${sourceType})`
      });
    } else {
      deps.push({
        packageName: name,
        normalizedName: normalizePackageName(name),
        declaredVersion: version,
        extras: [],
        sourceManifest: manifestLabel,
        supportStatus: 'SUPPORTED',
        warnings: [],
        rawDeclaration: `${name}==${version}`
      });
    }
  }
  return deps;
}

export function parseSetupCfgContent(
  content: string,
  manifestLabel: string,
  warnings: ManifestScanWarning[]
): DetectedDependency[] {
  const deps: DetectedDependency[] = [];
  const lines = content.split(/\r?\n/);
  let currentSection = '';
  let inInstallRequires = false;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) {
      continue;
    }

    const sectionMatch = /^\[(.+)\]$/.exec(trimmed);
    if (sectionMatch) {
      currentSection = sectionMatch[1].trim().toLowerCase();
      inInstallRequires = false;
      continue;
    }

    if (currentSection !== 'options') {
      continue;
    }

    if (/^install_requires\s*=/.test(trimmed)) {
      inInstallRequires = true;
      const rhs = trimmed.split('=').slice(1).join('=').trim();
      if (rhs) {
        if (rhs.startsWith('attr:') || rhs.startsWith('file:')) {
          warnings.push({
            manifest: manifestLabel,
            message: `Dynamic setup.cfg directive '${rhs}' cannot be statically resolved.`
          });
        } else {
          deps.push(parsePep508Requirement(rhs, manifestLabel));
        }
      }
      continue;
    }

    if (inInstallRequires) {
      if (/^\s+/.test(rawLine) && !trimmed.includes('=')) {
        deps.push(parsePep508Requirement(trimmed, manifestLabel));
      } else {
        inInstallRequires = false;
      }
    }
  }

  return deps;
}

/**
 * Scan a single VS Code workspace folder for supported Python dependency manifests.
 * Never executes setup.py or leaves the workspace folder boundary.
 */
export function scanWorkspaceManifests(workspacePath: string): ManifestScanResult {
  const warnings: ManifestScanWarning[] = [];
  if (!workspacePath || !fs.existsSync(workspacePath)) {
    warnings.push({
      manifest: '(workspace)',
      message: `Workspace folder does not exist: "${workspacePath}".`
    });
    return {
      workspacePath,
      manifestsFound: [],
      dependencies: [],
      unsupportedDeclarations: [],
      warnings,
      totalDetectedRaw: 0
    };
  }

  const root = path.resolve(workspacePath);
  const manifestsFound: string[] = [];
  const rawDependencies: DetectedDependency[] = [];
  const visitedReqFiles = new Set<string>();

  const reqPath = path.join(root, 'requirements.txt');
  if (fs.existsSync(reqPath)) {
    manifestsFound.push('requirements.txt');
    visitedReqFiles.add(reqPath);
    const text = readSafeTextFile(reqPath, 'requirements.txt', warnings);
    if (text !== undefined) {
      rawDependencies.push(
        ...parseRequirementsTxtContent(
          text,
          'requirements.txt',
          root,
          warnings,
          visitedReqFiles
        )
      );
    }
  }

  const pyprojectPath = path.join(root, 'pyproject.toml');
  if (fs.existsSync(pyprojectPath)) {
    manifestsFound.push('pyproject.toml');
    const text = readSafeTextFile(pyprojectPath, 'pyproject.toml', warnings);
    if (text !== undefined) {
      rawDependencies.push(
        ...parsePyprojectTomlContent(text, 'pyproject.toml', warnings)
      );
    }
  }

  const pipfilePath = path.join(root, 'Pipfile');
  if (fs.existsSync(pipfilePath)) {
    manifestsFound.push('Pipfile');
    const text = readSafeTextFile(pipfilePath, 'Pipfile', warnings);
    if (text !== undefined) {
      rawDependencies.push(
        ...parsePipfileContent(text, 'Pipfile', warnings)
      );
    }
  }

  const pipfileLockPath = path.join(root, 'Pipfile.lock');
  if (fs.existsSync(pipfileLockPath)) {
    manifestsFound.push('Pipfile.lock');
    const text = readSafeTextFile(pipfileLockPath, 'Pipfile.lock', warnings);
    if (text !== undefined) {
      rawDependencies.push(
        ...parsePipfileLockContent(text, 'Pipfile.lock', warnings)
      );
    }
  }

  const poetryLockPath = path.join(root, 'poetry.lock');
  if (fs.existsSync(poetryLockPath)) {
    manifestsFound.push('poetry.lock');
    const text = readSafeTextFile(poetryLockPath, 'poetry.lock', warnings);
    if (text !== undefined) {
      rawDependencies.push(
        ...parsePoetryLockContent(text, 'poetry.lock', warnings)
      );
    }
  }

  const setupCfgPath = path.join(root, 'setup.cfg');
  if (fs.existsSync(setupCfgPath)) {
    manifestsFound.push('setup.cfg');
    const text = readSafeTextFile(setupCfgPath, 'setup.cfg', warnings);
    if (text !== undefined) {
      rawDependencies.push(
        ...parseSetupCfgContent(text, 'setup.cfg', warnings)
      );
    }
  }

  const setupPyPath = path.join(root, 'setup.py');
  if (fs.existsSync(setupPyPath)) {
    manifestsFound.push('setup.py');
    const msg =
      'setup.py is unsupported because evaluating it safely without executing arbitrary Python code is not possible.';
    warnings.push({ manifest: 'setup.py', message: msg });
    rawDependencies.push({
      packageName: 'setup.py',
      normalizedName: 'setup.py',
      declaredVersion: 'Unsupported',
      extras: [],
      sourceManifest: 'setup.py',
      supportStatus: 'UNSUPPORTED',
      warnings: [msg],
      rawDeclaration: 'setup.py'
    });
  }

  // Deduplicate supported dependencies while preserving duplicate warnings.
  const dedupedMap = new Map<string, DetectedDependency>();
  const unsupportedDeclarations: DetectedDependency[] = [];

  for (const dep of rawDependencies) {
    if (dep.supportStatus === 'UNSUPPORTED') {
      unsupportedDeclarations.push(dep);
      continue;
    }

    const existing = dedupedMap.get(dep.normalizedName);
    if (!existing) {
      dedupedMap.set(dep.normalizedName, { ...dep, warnings: [...dep.warnings] });
    } else {
      const dupMsg = `Duplicate declaration in ${dep.sourceManifest} (${dep.declaredVersion}).`;
      existing.warnings.push(dupMsg);
      if (!existing.sourceManifest.includes(dep.sourceManifest)) {
        existing.sourceManifest = `${existing.sourceManifest}, ${dep.sourceManifest}`;
      }
    }
  }

  return {
    workspacePath: root,
    manifestsFound,
    dependencies: Array.from(dedupedMap.values()),
    unsupportedDeclarations,
    warnings,
    totalDetectedRaw: rawDependencies.length
  };
}
