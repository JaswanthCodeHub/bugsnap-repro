export type Ecosystem = "npm" | "PyPI";

export type ResolvedDependency = {
  name: string;
  version: string;
  ecosystem: Ecosystem;
};

export type UnresolvedDependency = {
  filePath: string;
  name: string;
  spec: string;
  ecosystem: Ecosystem;
  reason: string;
};

export type DependencyFileKind =
  | "package.json"
  | "package-lock.json"
  | "pnpm-lock.yaml"
  | "yarn.lock"
  | "requirements.txt"
  | "pyproject.toml"
  | "poetry.lock"
  | "uv.lock"
  | "Pipfile.lock"
  | "Pipfile";

export type DeclaredSpec = {
  name: string;
  spec: string;
  section?: string;
  exactVersion?: string;
};

export interface ManifestLockfileMismatch {
  manifestPath: string;
  lockfilePath: string;
  ecosystem: Ecosystem;
  packageName: string;
  manifestSpec: string;
  lockfileVersions: string[];
  reason: string;
}

export interface ParsedDependencyFile {
  filePath: string;
  dir: string;
  kind: DependencyFileKind;
  malformed: boolean;
  unsupported: boolean;
  truncated: boolean;
  workspaceLinks: number;
  resolved: ResolvedDependency[];
  unresolved: UnresolvedDependency[];
  declaredNpm?: DeclaredSpec[];
  declaredPy?: DeclaredSpec[];
  exactDeclaredNpm?: DeclaredSpec[];
  exactDeclaredPy?: DeclaredSpec[];
  npmLockMap?: Map<string, string[]>;
  pyLockMap?: Map<string, string[]>;
  packageMeta?: { name?: string; version?: string };
}

export interface RepositoryDependencyResolution {
  supportedManifests: number;
  unsupportedManifests: number;
  malformedManifests: number;
  workspaceLinks: number;
  manifestPaths: string[];
  unsupportedPaths: string[];
  incompleteFiles: Set<string>;
  resolvedEntries: Array<{ filePath: string; dependency: ResolvedDependency }>;
  uniqueResolvedCount: number;
  unresolvedDependencies: UnresolvedDependency[];
  truncatedByPackageLimit: boolean;
  manifestLockfileMismatches: ManifestLockfileMismatch[];
  lockfileSnapshots: Array<{ filePath: string; kind: DependencyFileKind; dir: string; packages: Record<string, string[]> }>;
  declaredSnapshots: Array<{ filePath: string; ecosystem: Ecosystem; name: string; spec: string }>;
}

const MAX_LINES = 100_000;
const MAX_LOCKFILE_ENTRIES = 5_000;
const MAX_JSON_DEPTH = 32;

const NPM_NAME_RE = /^(?:@[a-z\d_.-]+\/)?[a-z\d_.-]+$/i;
const NPM_EXACT_RE = /^\d+\.\d+\.\d+(?:-[a-z\d.-]+)?$/i;
const PY_NAME_RE = /^[a-z\d_.-]+$/i;
const PY_EXACT_RE = /^\d+(?:\.\d+){1,4}(?:(?:a|b|rc|post|dev)\d+|[a-z\d.]*)?$/i;

export function normalizePyName(name: string) {
  return name.trim().toLowerCase().replace(/[-_.]+/g, "-");
}

function dirOf(filePath: string) {
  const idx = filePath.lastIndexOf("/");
  return idx === -1 ? "" : filePath.slice(0, idx);
}

function ancestorDirs(dir: string) {
  const dirs: string[] = [dir];
  let current = dir;
  while (current) {
    const idx = current.lastIndexOf("/");
    current = idx === -1 ? "" : current.slice(0, idx);
    dirs.push(current);
  }
  return dirs;
}

export function classifyDependencyFile(filePath: string): DependencyFileKind | null {
  if (/(^|\/)package-lock\.json$/i.test(filePath)) return "package-lock.json";
  if (/(^|\/)package\.json$/i.test(filePath)) return "package.json";
  if (/(^|\/)pnpm-lock\.yaml$/i.test(filePath)) return "pnpm-lock.yaml";
  if (/(^|\/)yarn\.lock$/i.test(filePath)) return "yarn.lock";
  if (/(^|\/)requirements(?:[-_.][a-z\d_-]+)?\.txt$/i.test(filePath)) return "requirements.txt";
  if (/(^|\/)pyproject\.toml$/i.test(filePath)) return "pyproject.toml";
  if (/(^|\/)poetry\.lock$/i.test(filePath)) return "poetry.lock";
  if (/(^|\/)uv\.lock$/i.test(filePath)) return "uv.lock";
  if (/(^|\/)Pipfile\.lock$/i.test(filePath)) return "Pipfile.lock";
  if (/(^|\/)Pipfile$/i.test(filePath)) return "Pipfile";
  return null;
}

function addLockVersion(map: Map<string, string[]>, key: string, version: string) {
  const list = map.get(key);
  if (!list) map.set(key, [version]);
  else if (!list.includes(version)) list.push(version);
}

function safeSpec(spec: unknown) {
  if (typeof spec !== "string") return String(spec ?? "").slice(0, 80);
  // Omit embedded URL credentials if any manifest contains one.
  return spec.trim().replace(/([a-z][a-z\d+.-]*:\/\/)[^\s/@]+:[^\s/@]+@/gi, "$1[REDACTED]@").slice(0, 120);
}

function extractNpmNameFromKey(key: string) {
  const marker = "node_modules/";
  const idx = key.lastIndexOf(marker);
  if (idx === -1) return null;
  const candidate = key.slice(idx + marker.length);
  return NPM_NAME_RE.test(candidate) ? candidate : null;
}

function parsePackageLock(filePath: string, source: string): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind: "package-lock.json",
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    npmLockMap: new Map(),
  };

  let json: any;
  try {
    json = JSON.parse(source);
  } catch {
    base.malformed = true;
    return base;
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    base.malformed = true;
    return base;
  }

  const dedup = new Map<string, ResolvedDependency>();
  const addResolved = (name: string, version: string) => {
    dedup.set(`${name}:${version}`, { name, version, ecosystem: "npm" });
    addLockVersion(base.npmLockMap!, name, version);
  };

  if (json.packages && typeof json.packages === "object" && !Array.isArray(json.packages)) {
    const entries = Object.entries(json.packages as Record<string, any>);
    let count = 0;
    for (const [key, value] of entries) {
      if (key === "") continue;
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        base.malformed = true;
        continue;
      }
      if (value.link === true) {
        base.workspaceLinks++;
        continue;
      }
      if (!key.includes("node_modules/")) continue;
      count++;
      if (count > MAX_LOCKFILE_ENTRIES) {
        base.truncated = true;
        break;
      }
      const pkgName = typeof value.name === "string" && NPM_NAME_RE.test(value.name)
        ? value.name
        : extractNpmNameFromKey(key);
      if (!pkgName) continue;
      const version = typeof value.version === "string" ? value.version.trim() : "";
      if (NPM_EXACT_RE.test(version)) {
        addResolved(pkgName, version);
      } else {
        base.unresolved.push({
          filePath,
          name: pkgName,
          spec: safeSpec(value.resolved ?? value.version ?? "unresolved"),
          ecosystem: "npm",
          reason: "Non-registry or non-exact package-lock entry",
        });
      }
    }
    base.resolved = [...dedup.values()];
    return base;
  }

  if (json.dependencies && typeof json.dependencies === "object" && !Array.isArray(json.dependencies)) {
    let count = 0;
    const walk = (deps: Record<string, any>, depth: number) => {
      if (depth > MAX_JSON_DEPTH) {
        base.truncated = true;
        return;
      }
      for (const [name, info] of Object.entries(deps)) {
        if (!NPM_NAME_RE.test(name) || !info || typeof info !== "object") continue;
        count++;
        if (count > MAX_LOCKFILE_ENTRIES) {
          base.truncated = true;
          return;
        }
        const version = typeof info.version === "string" ? info.version.trim() : "";
        if (NPM_EXACT_RE.test(version)) {
          addResolved(name, version);
        } else if (version.startsWith("file:") || info.bundled) {
          base.workspaceLinks++;
        } else {
          base.unresolved.push({
            filePath,
            name,
            spec: safeSpec(version || "missing"),
            ecosystem: "npm",
            reason: "Non-exact legacy package-lock entry",
          });
        }
        if (info.dependencies && typeof info.dependencies === "object" && !Array.isArray(info.dependencies)) {
          walk(info.dependencies, depth + 1);
        }
      }
    };
    walk(json.dependencies, 0);
    base.resolved = [...dedup.values()];
    return base;
  }

  base.malformed = true;
  return base;
}

function stripQuotes(value: string) {
  const s = value.trim();
  if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) {
    return s.slice(1, -1);
  }
  return s;
}

function parsePnpmPackageKey(rawKey: string): { name: string; version: string } | null {
  let key = stripQuotes(rawKey.trim().replace(/:$/, "").trim());
  if (!key) return null;
  if (key.startsWith("/")) key = key.slice(1);
  // Strip pnpm peer-dependency suffixes such as (react@18.2.0) or _react@18.2.0
  const parenIdx = key.indexOf("(");
  if (parenIdx > 0) key = key.slice(0, parenIdx);
  const underscoreIdx = key.indexOf("_");
  if (underscoreIdx > 0) {
    // Only treat _ as peer separator if a @ or / precedes it cleanly
    const before = key.slice(0, underscoreIdx);
    if (/^(?:@[^/]+\/)?[^/@]+(?:@|\/)\d+\.\d+\.\d+/.test(before)) {
      key = before;
    }
  }

  // v6/v9 format: @scope/name@1.2.3 or name@1.2.3
  const atSep = key.lastIndexOf("@");
  if (atSep > 0) {
    const name = key.slice(0, atSep);
    const version = key.slice(atSep + 1);
    if (NPM_NAME_RE.test(name) && NPM_EXACT_RE.test(version)) {
      return { name, version };
    }
  }
  // v5 format: @scope/name/1.2.3 or name/1.2.3
  const slashSep = key.lastIndexOf("/");
  if (slashSep > 0) {
    const name = key.slice(0, slashSep);
    const version = key.slice(slashSep + 1);
    if (NPM_NAME_RE.test(name) && NPM_EXACT_RE.test(version)) {
      return { name, version };
    }
  }
  return null;
}

function parsePnpmLock(filePath: string, source: string): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind: "pnpm-lock.yaml",
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    npmLockMap: new Map(),
  };

  const lines = source.split(/\r?\n/);
  if (lines.length > MAX_LINES) {
    base.truncated = true;
    return base;
  }

  let lockfileVersion: string | null = null;
  let section = "";
  let inPackages = false;
  let pkgIndent = -1;
  let currentPkgKey: string | null = null;
  let currentIsLink = false;
  let currentIsNonRegistry = false;
  const dedup = new Map<string, ResolvedDependency>();
  let entries = 0;

  const flushCurrent = () => {
    if (!currentPkgKey) return;
    entries++;
    if (entries > MAX_LOCKFILE_ENTRIES) {
      base.truncated = true;
      currentPkgKey = null;
      return;
    }
    if (currentIsLink) {
      base.workspaceLinks++;
      currentPkgKey = null;
      return;
    }
    const parsed = parsePnpmPackageKey(currentPkgKey);
    if (parsed && !currentIsNonRegistry) {
      dedup.set(`${parsed.name}:${parsed.version}`, { ...parsed, ecosystem: "npm" });
      addLockVersion(base.npmLockMap!, parsed.name, parsed.version);
    } else {
      const cleaned = stripQuotes(currentPkgKey.replace(/:$/, "").trim());
      base.unresolved.push({
        filePath,
        name: parsed?.name ?? cleaned.slice(0, 80),
        spec: safeSpec(cleaned),
        ecosystem: "npm",
        reason: currentIsNonRegistry ? "Non-registry pnpm resolution (git/tarball/directory)" : "Unrecognized pnpm package version",
      });
    }
    currentPkgKey = null;
    currentIsLink = false;
    currentIsNonRegistry = false;
  };

  for (const rawLine of lines) {
    if (!rawLine.trim() || rawLine.trim().startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const trimmed = rawLine.trim();

    if (indent === 0) {
      flushCurrent();
      inPackages = false;
      const verMatch = trimmed.match(/^lockfileVersion:\s*(.+)$/);
      if (verMatch) {
        lockfileVersion = stripQuotes(verMatch[1]);
        continue;
      }
      section = trimmed.replace(/:.*$/, "");
      if (section === "packages") {
        inPackages = true;
        pkgIndent = -1;
      }
      continue;
    }

    if (!inPackages) {
      if (section === "importers" && /version:\s*['"]?link:/i.test(trimmed)) {
        base.workspaceLinks++;
      }
      continue;
    }

    if (pkgIndent === -1) pkgIndent = indent;
    if (indent === pkgIndent && trimmed.endsWith(":")) {
      flushCurrent();
      if (base.truncated) break;
      currentPkgKey = trimmed;
      currentIsLink = false;
      currentIsNonRegistry = false;
    } else if (currentPkgKey && indent > pkgIndent) {
      if (/\b(?:directory|type:\s*git|tarball)\b/i.test(trimmed)) {
        if (/\bdirectory\b/i.test(trimmed)) currentIsLink = true;
        else currentIsNonRegistry = true;
      }
    }
  }
  flushCurrent();

  const major = lockfileVersion ? Number.parseInt(lockfileVersion.split(".")[0], 10) : NaN;
  if (!lockfileVersion || !Number.isFinite(major) || major < 5) {
    base.unsupported = true;
    return base;
  }

  base.resolved = [...dedup.values()];
  return base;
}

function extractYarnSelectorName(selector: string): { name: string; isWorkspace: boolean; isNonRegistry: boolean } | null {
  const s = stripQuotes(selector.trim());
  if (!s) return null;
  const scoped = s.startsWith("@");
  const searchStart = scoped ? s.indexOf("/") + 1 : 0;
  if (scoped && searchStart <= 1) return null;
  const atIdx = s.indexOf("@", searchStart);
  if (atIdx <= 0) return null;
  const name = s.slice(0, atIdx);
  const spec = s.slice(atIdx + 1);
  if (!NPM_NAME_RE.test(name)) return null;
  const isWorkspace = spec.startsWith("workspace:");
  const isNonRegistry = /^(?:git\+|github:|https?:|file:|link:|portal:|patch:)/i.test(spec);
  return { name, isWorkspace, isNonRegistry };
}

function parseYarnLock(filePath: string, source: string): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind: "yarn.lock",
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    npmLockMap: new Map(),
  };

  const lines = source.split(/\r?\n/);
  if (lines.length > MAX_LINES) {
    base.truncated = true;
    return base;
  }

  const dedup = new Map<string, ResolvedDependency>();
  let currentHeaders: string[] = [];
  let currentVersion: string | null = null;
  let currentResolution: string | null = null;
  let inMetadata = false;
  let entries = 0;
  let sawBlock = false;

  const flushBlock = () => {
    if (!currentHeaders.length) return;
    sawBlock = true;
    const firstInfo = extractYarnSelectorName(currentHeaders[0]);
    currentHeaders = [];
    const version = currentVersion;
    const resolution = currentResolution;
    currentVersion = null;
    currentResolution = null;
    if (!firstInfo) return;
    entries++;
    if (entries > MAX_LOCKFILE_ENTRIES) {
      base.truncated = true;
      return;
    }
    if (firstInfo.isWorkspace || version === "0.0.0-use.local") {
      base.workspaceLinks++;
      return;
    }
    const nonRegistry =
      firstInfo.isNonRegistry ||
      (!!resolution && /(?:@git\+|@github:|@https?:|@file:|@link:|@portal:|@patch:)/i.test(resolution));
    if (!nonRegistry && version && NPM_EXACT_RE.test(version)) {
      dedup.set(`${firstInfo.name}:${version}`, { name: firstInfo.name, version, ecosystem: "npm" });
      addLockVersion(base.npmLockMap!, firstInfo.name, version);
    } else {
      base.unresolved.push({
        filePath,
        name: firstInfo.name,
        spec: safeSpec(version ?? resolution ?? "unresolved"),
        ecosystem: "npm",
        reason: nonRegistry ? "Non-registry yarn resolution" : "Missing or non-exact yarn resolved version",
      });
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      if (!trimmed && currentHeaders.length) flushBlock();
      continue;
    }
    const indent = rawLine.length - rawLine.trimStart().length;
    if (indent === 0) {
      flushBlock();
      if (base.truncated) break;
      if (trimmed === "__metadata:") {
        inMetadata = true;
        continue;
      }
      inMetadata = false;
      if (!trimmed.endsWith(":")) {
        base.malformed = true;
        continue;
      }
      currentHeaders = trimmed.slice(0, -1).split(",").map((p) => p.trim()).filter(Boolean);
      continue;
    }
    if (inMetadata || !currentHeaders.length) continue;

    // Yarn v1: `version "1.2.3"` | Yarn Berry: `version: 1.2.3`
    const verMatch = trimmed.match(/^version(?:\s*:\s*|\s+)(.+)$/);
    if (verMatch) {
      currentVersion = stripQuotes(verMatch[1]);
      continue;
    }
    const resMatch = trimmed.match(/^resolution(?:\s*:\s*|\s+)(.+)$/);
    if (resMatch) {
      currentResolution = stripQuotes(resMatch[1]);
    }
  }
  flushBlock();

  if (!sawBlock && lines.some((l) => l.trim() && !l.trim().startsWith("#"))) {
    base.malformed = true;
  }

  base.resolved = [...dedup.values()];
  return base;
}

function parsePackageJson(filePath: string, source: string): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind: "package.json",
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    declaredNpm: [],
    exactDeclaredNpm: [],
  };

  let json: any;
  try {
    json = JSON.parse(source);
  } catch {
    base.malformed = true;
    return base;
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    base.malformed = true;
    return base;
  }

  if (typeof json.name === "string" || typeof json.version === "string") {
    base.packageMeta = {
      name: typeof json.name === "string" ? json.name : undefined,
      version: typeof json.version === "string" ? json.version : undefined,
    };
  }

  const sections = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;
  for (const section of sections) {
    const record = json[section];
    if (record === undefined) continue;
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      base.malformed = true;
      return base;
    }
    for (const [name, spec] of Object.entries(record)) {
      if (!NPM_NAME_RE.test(name) || typeof spec !== "string") {
        base.malformed = true;
        continue;
      }
      const cleaned = spec.trim();
      if (NPM_EXACT_RE.test(cleaned)) {
        if (section === "dependencies" || section === "devDependencies") {
          base.resolved.push({ name, version: cleaned, ecosystem: "npm" });
          base.exactDeclaredNpm!.push({ name, spec: cleaned, section, exactVersion: cleaned });
        } else {
          // Optional/peer dependencies still need lockfile verification or explicit tracking.
          base.declaredNpm!.push({ name, spec: cleaned, section });
        }
      } else {
        base.declaredNpm!.push({ name, spec: cleaned, section });
      }
    }
  }
  return base;
}

function parseRequirementsTxt(filePath: string, source: string): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind: "requirements.txt",
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    declaredPy: [],
    exactDeclaredPy: [],
    pyLockMap: new Map(),
  };

  // Join explicit line continuations first.
  const logicalLines: string[] = [];
  let buffer = "";
  for (const raw of source.split(/\r?\n/)) {
    const stripped = raw.replace(/\r$/, "");
    if (stripped.endsWith("\\")) {
      buffer += stripped.slice(0, -1) + " ";
    } else {
      logicalLines.push(buffer + stripped);
      buffer = "";
    }
    if (logicalLines.length > MAX_LINES) {
      base.truncated = true;
      break;
    }
  }
  if (buffer) logicalLines.push(buffer);

  const dedup = new Map<string, ResolvedDependency>();
  for (const rawLine of logicalLines) {
    const noComment = rawLine.replace(/(?:^|\s)#.*$/, "").trim();
    if (!noComment) continue;
    // Remove pip hashes (`--hash=sha256:...`) and environment markers (`; python_version < ...`)
    const noHashes = noComment.replace(/\s+--hash=\S+/g, "").trim();
    const semiIdx = noHashes.indexOf(";");
    const req = (semiIdx === -1 ? noHashes : noHashes.slice(0, semiIdx)).trim();
    if (!req) continue;

    if (/^--?(?:index-url|extra-index-url|find-links|trusted-host|no-index|no-binary|only-binary|prefer-binary|require-hashes|pre|no-deps)\b/i.test(req)) {
      continue;
    }
    if (/^(?:-r|--requirement|-c|--constraint|-e|--editable)\b/i.test(req) || /^(?:git\+|hg\+|svn\+|bzr\+|https?:\/\/|file:\/\/|\.{0,2}\/)/i.test(req)) {
      base.unresolved.push({
        filePath,
        name: req.slice(0, 80),
        spec: safeSpec(req),
        ecosystem: "PyPI",
        reason: "External requirement file, VCS URL, or editable install cannot be statically verified",
      });
      continue;
    }

    const exactMatch = req.match(/^([a-z\d_.-]+)(?:\[[a-z\d_,.\s-]+\])?\s*==\s*([a-z\d.]+)$/i);
    if (exactMatch && PY_NAME_RE.test(exactMatch[1]) && PY_EXACT_RE.test(exactMatch[2])) {
      const name = exactMatch[1];
      const version = exactMatch[2];
      const norm = normalizePyName(name);
      dedup.set(`${norm}:${version}`, { name, version, ecosystem: "PyPI" });
      base.exactDeclaredPy!.push({ name, spec: `==${version}`, exactVersion: version });
      addLockVersion(base.pyLockMap!, norm, version);
      continue;
    }

    const rangeMatch = req.match(/^([a-z\d_.-]+)(?:\[[a-z\d_,.\s-]+\])?\s*(.*)$/i);
    if (rangeMatch && PY_NAME_RE.test(rangeMatch[1])) {
      base.declaredPy!.push({
        name: rangeMatch[1],
        spec: safeSpec(rangeMatch[2] || "*"),
      });
    } else {
      base.unresolved.push({
        filePath,
        name: req.slice(0, 80),
        spec: safeSpec(req),
        ecosystem: "PyPI",
        reason: "Unsupported requirement syntax",
      });
    }
  }

  base.resolved = [...dedup.values()];
  return base;
}

function parsePyLockToml(filePath: string, source: string, kind: "poetry.lock" | "uv.lock"): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind,
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    pyLockMap: new Map(),
  };

  const lines = source.split(/\r?\n/);
  if (lines.length > MAX_LINES) {
    base.truncated = true;
    return base;
  }

  const dedup = new Map<string, ResolvedDependency>();
  let inPkg = false;
  let pkgName = "";
  let pkgVersion = "";
  let nonRegistry = false;
  let count = 0;

  const flushPkg = () => {
    if (!inPkg || !pkgName) return;
    count++;
    if (count > MAX_LOCKFILE_ENTRIES) {
      base.truncated = true;
      return;
    }
    if (!nonRegistry && PY_NAME_RE.test(pkgName) && PY_EXACT_RE.test(pkgVersion)) {
      const norm = normalizePyName(pkgName);
      dedup.set(`${norm}:${pkgVersion}`, { name: pkgName, version: pkgVersion, ecosystem: "PyPI" });
      addLockVersion(base.pyLockMap!, norm, pkgVersion);
    } else if (pkgName) {
      base.unresolved.push({
        filePath,
        name: pkgName,
        spec: safeSpec(pkgVersion || "non-pypi"),
        ecosystem: "PyPI",
        reason: nonRegistry ? `Non-PyPI source in ${kind}` : `Invalid version in ${kind}`,
      });
    }
    pkgName = "";
    pkgVersion = "";
    nonRegistry = false;
  };

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (trimmed === "[[package]]") {
      flushPkg();
      if (base.truncated) break;
      inPkg = true;
      continue;
    }
    if (trimmed.startsWith("[") && trimmed !== "[package.source]") {
      flushPkg();
      inPkg = false;
      continue;
    }
    if (!inPkg) continue;

    const nameMatch = trimmed.match(/^name\s*=\s*"([^"]+)"/);
    if (nameMatch) {
      pkgName = nameMatch[1].trim();
      continue;
    }
    const verMatch = trimmed.match(/^version\s*=\s*"([^"]+)"/);
    if (verMatch) {
      pkgVersion = verMatch[1].trim();
      continue;
    }
    if (/^(?:type\s*=\s*"(?:git|directory|url|path)"|source\s*=\s*\{[^}]*(?:git|path|directory|url)\s*=)/i.test(trimmed)) {
      nonRegistry = true;
    }
  }
  flushPkg();

  base.resolved = [...dedup.values()];
  return base;
}

function parsePipfileLock(filePath: string, source: string): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind: "Pipfile.lock",
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    pyLockMap: new Map(),
  };

  let json: any;
  try {
    json = JSON.parse(source);
  } catch {
    base.malformed = true;
    return base;
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    base.malformed = true;
    return base;
  }

  const dedup = new Map<string, ResolvedDependency>();
  for (const section of ["default", "develop"] as const) {
    const block = json[section];
    if (!block || typeof block !== "object" || Array.isArray(block)) continue;
    for (const [name, info] of Object.entries<any>(block)) {
      if (!PY_NAME_RE.test(name) || !info || typeof info !== "object") continue;
      const rawVer = typeof info.version === "string" ? info.version.trim() : "";
      const m = rawVer.match(/^==\s*([a-z\d.]+)$/i);
      if (m && PY_EXACT_RE.test(m[1])) {
        const norm = normalizePyName(name);
        dedup.set(`${norm}:${m[1]}`, { name, version: m[1], ecosystem: "PyPI" });
        addLockVersion(base.pyLockMap!, norm, m[1]);
      } else {
        base.unresolved.push({
          filePath,
          name,
          spec: safeSpec(rawVer || info.git || info.path || "unresolved"),
          ecosystem: "PyPI",
          reason: "Non-exact or VCS Pipfile.lock entry",
        });
      }
    }
  }
  base.resolved = [...dedup.values()];
  return base;
}

function parsePyprojectToml(filePath: string, source: string): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind: "pyproject.toml",
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    declaredPy: [],
    exactDeclaredPy: [],
  };

  const lines = source.split(/\r?\n/);
  if (lines.length > MAX_LINES) {
    base.truncated = true;
    return base;
  }

  let section = "";
  let inArray = false;
  const items: string[] = [];

  const recordPep508 = (rawEntry: string) => {
    const cleaned = stripQuotes(rawEntry).split(";")[0].trim();
    if (!cleaned) return;
    const exactMatch = cleaned.match(/^([a-z\d_.-]+)(?:\[[a-z\d_,.\s-]+\])?\s*==\s*([a-z\d.]+)$/i);
    if (exactMatch && PY_NAME_RE.test(exactMatch[1]) && PY_EXACT_RE.test(exactMatch[2])) {
      base.resolved.push({ name: exactMatch[1], version: exactMatch[2], ecosystem: "PyPI" });
      base.exactDeclaredPy!.push({ name: exactMatch[1], spec: `==${exactMatch[2]}`, exactVersion: exactMatch[2] });
      return;
    }
    const nameMatch = cleaned.match(/^([a-z\d_.-]+)(?:\[[a-z\d_,.\s-]+\])?\s*(.*)$/i);
    if (nameMatch && PY_NAME_RE.test(nameMatch[1])) {
      base.declaredPy!.push({ name: nameMatch[1], spec: safeSpec(nameMatch[2] || "*") });
    } else {
      base.unresolved.push({
        filePath,
        name: cleaned.slice(0, 80),
        spec: safeSpec(cleaned),
        ecosystem: "PyPI",
        reason: "Unrecognized pyproject.toml dependency",
      });
    }
  };

  for (const raw of lines) {
    const noComment = raw.replace(/(?:^|\s)#.*$/, "").trim();
    if (!noComment) continue;

    if (inArray) {
      const endIdx = noComment.indexOf("]");
      const chunk = endIdx === -1 ? noComment : noComment.slice(0, endIdx);
      for (const m of chunk.matchAll(/["']([^"']+)["']/g)) {
        items.push(m[1]);
      }
      if (endIdx !== -1) {
        inArray = false;
        for (const item of items.splice(0)) recordPep508(item);
      }
      continue;
    }

    const secMatch = noComment.match(/^\[+([^\]]+)\]+$/);
    if (secMatch) {
      section = secMatch[1].trim();
      continue;
    }

    if (section === "project" || section === "project.optional-dependencies") {
      const arrMatch = noComment.match(/^(?:dependencies|[a-z\d_.-]+)\s*=\s*\[(.*)$/i);
      if (arrMatch) {
        const rest = arrMatch[1];
        const endIdx = rest.indexOf("]");
        const chunk = endIdx === -1 ? rest : rest.slice(0, endIdx);
        for (const m of chunk.matchAll(/["']([^"']+)["']/g)) {
          items.push(m[1]);
        }
        if (endIdx === -1) inArray = true;
        else for (const item of items.splice(0)) recordPep508(item);
      }
    } else if (/^tool\.poetry\.(?:group\.[^.]+\.)?(?:dependencies|dev-dependencies)$/.test(section)) {
      const kv = noComment.match(/^([a-z\d_.-]+)\s*=\s*(.+)$/i);
      if (!kv) continue;
      const pkg = kv[1];
      if (pkg.toLowerCase() === "python") continue;
      const rhs = kv[2].trim();
      const strVal = rhs.match(/^["']([^"']+)["']$/)?.[1];
      const objVer = rhs.match(/version\s*=\s*["']([^"']+)["']/)?.[1];
      const spec = strVal ?? objVer ?? rhs;
      const exact = spec.match(/^==\s*([a-z\d.]+)$/i)?.[1] ?? (PY_EXACT_RE.test(spec) ? spec : null);
      if (exact && !/[*^~<>]/.test(spec)) {
        base.resolved.push({ name: pkg, version: exact, ecosystem: "PyPI" });
        base.exactDeclaredPy!.push({ name: pkg, spec: `==${exact}`, exactVersion: exact });
      } else {
        base.declaredPy!.push({ name: pkg, spec: safeSpec(spec) });
      }
    }
  }

  return base;
}

function parsePipfile(filePath: string, source: string): ParsedDependencyFile {
  const base: ParsedDependencyFile = {
    filePath,
    dir: dirOf(filePath),
    kind: "Pipfile",
    malformed: false,
    unsupported: false,
    truncated: false,
    workspaceLinks: 0,
    resolved: [],
    unresolved: [],
    declaredPy: [],
    exactDeclaredPy: [],
  };

  let section = "";
  for (const raw of source.split(/\r?\n/)) {
    const noComment = raw.replace(/(?:^|\s)#.*$/, "").trim();
    if (!noComment) continue;
    const sec = noComment.match(/^\[([^\]]+)\]$/);
    if (sec) {
      section = sec[1].trim();
      continue;
    }
    if (section !== "packages" && section !== "dev-packages") continue;
    const kv = noComment.match(/^([a-z\d_.-]+)\s*=\s*(.+)$/i);
    if (!kv) continue;
    const spec = stripQuotes(kv[2]);
    const exact = spec.match(/^==\s*([a-z\d.]+)$/i)?.[1];
    if (exact && PY_EXACT_RE.test(exact)) {
      base.resolved.push({ name: kv[1], version: exact, ecosystem: "PyPI" });
      base.exactDeclaredPy!.push({ name: kv[1], spec: `==${exact}`, exactVersion: exact });
    } else {
      base.declaredPy!.push({ name: kv[1], spec: safeSpec(spec) });
    }
  }
  return base;
}

export function parseDependencyFile(filePath: string, source: string): ParsedDependencyFile | null {
  const kind = classifyDependencyFile(filePath);
  if (!kind) return null;
  switch (kind) {
    case "package-lock.json": return parsePackageLock(filePath, source);
    case "package.json": return parsePackageJson(filePath, source);
    case "pnpm-lock.yaml": return parsePnpmLock(filePath, source);
    case "yarn.lock": return parseYarnLock(filePath, source);
    case "requirements.txt": return parseRequirementsTxt(filePath, source);
    case "pyproject.toml": return parsePyprojectToml(filePath, source);
    case "poetry.lock": return parsePyLockToml(filePath, source, "poetry.lock");
    case "uv.lock": return parsePyLockToml(filePath, source, "uv.lock");
    case "Pipfile.lock": return parsePipfileLock(filePath, source);
    case "Pipfile": return parsePipfile(filePath, source);
  }
}

function parseSemverNums(raw: string): { nums: number[]; pre: string } | null {
  const cleaned = raw.trim().replace(/^v/i, "").split("+")[0];
  if (!cleaned || !/^\d/.test(cleaned)) return null;
  const dashIdx = cleaned.indexOf("-");
  const core = dashIdx >= 0 ? cleaned.slice(0, dashIdx) : cleaned;
  const pre = dashIdx >= 0 ? cleaned.slice(dashIdx + 1) : "";
  const m = core.match(/^(\d+(?:\.\d+)*)(?:(?:a|b|rc|post|dev)\d+)?$/i);
  if (!m) return null;
  const nums = m[1].split(".").map(Number);
  return nums.every(Number.isFinite) ? { nums, pre } : null;
}

function compareParsedVersion(a: string, b: string): number {
  const pa = parseSemverNums(a);
  const pb = parseSemverNums(b);
  if (!pa || !pb) return a.localeCompare(b);
  const len = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < len; i++) {
    const da = pa.nums[i] ?? 0;
    const db = pb.nums[i] ?? 0;
    if (da !== db) return da < db ? -1 : 1;
  }
  if (!pa.pre && !pb.pre) return 0;
  if (!pa.pre) return 1;
  if (!pb.pre) return -1;
  return pa.pre.localeCompare(pb.pre);
}

function matchSingleComparator(version: string, rawComp: string): boolean {
  const comp = rawComp.trim();
  if (!comp || comp === "*" || /^x$/i.test(comp) || /^latest$/i.test(comp)) return true;

  const caret = comp.match(/^\^v?(\d+(?:\.\d+){0,3}(?:-[a-z\d.-]+)?)$/i);
  if (caret) {
    const base = caret[1];
    const parsed = parseSemverNums(base);
    if (!parsed) return false;
    if (compareParsedVersion(version, base) < 0) return false;
    const [maj = 0, min = 0, pat = 0] = parsed.nums;
    let upper: string;
    if (maj > 0) upper = `${maj + 1}.0.0-0`;
    else if (min > 0) upper = `0.${min + 1}.0-0`;
    else upper = `0.0.${pat + 1}-0`;
    return compareParsedVersion(version, upper) < 0;
  }

  const tilde = comp.match(/^(?:~=|~)v?(\d+(?:\.\d+){0,3}(?:-[a-z\d.-]+)?)$/i);
  if (tilde) {
    const base = tilde[1];
    const parsed = parseSemverNums(base);
    if (!parsed) return false;
    if (compareParsedVersion(version, base) < 0) return false;
    const [maj = 0, min = 0] = parsed.nums;
    const upper = parsed.nums.length >= 2 ? `${maj}.${min + 1}.0-0` : `${maj + 1}.0.0-0`;
    return compareParsedVersion(version, upper) < 0;
  }

  const opMatch = comp.match(/^(===|==|!=|>=|<=|>|<|=)?\s*v?(\d+(?:\.\d+){0,4}(?:[a-z\d._-]+)?)$/i);
  if (opMatch) {
    const op = opMatch[1] || "==";
    const target = opMatch[2];
    const cmp = compareParsedVersion(version, target);
    if (op === "=" || op === "==" || op === "===") return cmp === 0;
    if (op === "!=") return cmp !== 0;
    if (op === ">=") return cmp >= 0;
    if (op === "<=") return cmp <= 0;
    if (op === ">") return cmp > 0;
    if (op === "<") return cmp < 0;
  }

  return false;
}

export function specSatisfiedByVersion(ecosystem: Ecosystem, spec: string, version: string): boolean {
  const cleaned = spec.trim();
  if (!cleaned || cleaned === "*" || /^x$/i.test(cleaned) || /^latest$/i.test(cleaned)) return true;
  if (/^(?:workspace|file|link|portal|patch|npm|git\+|github:|https?:):/i.test(cleaned)) {
    return false;
  }
  const orClauses = cleaned.split("||").map((c) => c.trim()).filter(Boolean);
  if (orClauses.length === 0) return false;
  return orClauses.some((clause) => {
    const tokens = clause
      .split(ecosystem === "PyPI" ? /\s*,\s*|\s+/ : /\s*,\s*|\s+/)
      .map((t) => t.trim())
      .filter(Boolean);
    if (tokens.length === 0) return false;
    // Handle hyphen range "1.0.0 - 2.0.0"
    if (tokens.length === 3 && tokens[1] === "-") {
      return (
        compareParsedVersion(version, tokens[0]) >= 0 &&
        compareParsedVersion(version, tokens[2]) <= 0
      );
    }
    return tokens.every((tok) => matchSingleComparator(version, tok));
  });
}

export function resolveRepositoryDependencies(
  parsedFiles: ParsedDependencyFile[],
  options: { maxPackages?: number } = {},
): RepositoryDependencyResolution {
  const maxPackages = options.maxPackages ?? 2000;
  const incompleteFiles = new Set<string>();
  const unresolvedDependencies: UnresolvedDependency[] = [];
  const manifestPaths: string[] = [];
  const unsupportedPaths: string[] = [];
  const manifestLockfileMismatches: ManifestLockfileMismatch[] = [];
  const declaredSnapshots: Array<{ filePath: string; ecosystem: Ecosystem; name: string; spec: string }> = [];
  const lockfileSnapshots: Array<{ filePath: string; kind: DependencyFileKind; dir: string; packages: Record<string, string[]> }> = [];
  let supportedManifests = 0;
  let unsupportedManifests = 0;
  let malformedManifests = 0;
  let workspaceLinks = 0;

  const npmLocksByDir = new Map<string, ParsedDependencyFile[]>();
  const pyLocksByDir = new Map<string, ParsedDependencyFile[]>();
  const workspacePkgVersions = new Map<string, string>();

  for (const file of parsedFiles) {
    workspaceLinks += file.workspaceLinks;
    if (file.malformed) malformedManifests++;
    if (file.unsupported) unsupportedManifests++;
    if (!file.malformed && !file.unsupported) {
      supportedManifests++;
      manifestPaths.push(file.filePath);
    } else {
      unsupportedPaths.push(file.filePath);
      incompleteFiles.add(file.filePath);
    }
    if (file.truncated || file.unresolved.length > 0) {
      incompleteFiles.add(file.filePath);
      unresolvedDependencies.push(...file.unresolved);
    }
    if (file.npmLockMap && !file.malformed && !file.unsupported) {
      const list = npmLocksByDir.get(file.dir) ?? [];
      list.push(file);
      npmLocksByDir.set(file.dir, list);
      if (lockfileSnapshots.length < 30) {
        const packages: Record<string, string[]> = {};
        let pkgCount = 0;
        for (const [pkg, vers] of file.npmLockMap.entries()) {
          if (pkgCount++ >= 2000) break;
          packages[pkg] = vers;
        }
        lockfileSnapshots.push({ filePath: file.filePath, kind: file.kind, dir: file.dir, packages });
      }
    }
    if (file.pyLockMap && !file.malformed && !file.unsupported) {
      const list = pyLocksByDir.get(file.dir) ?? [];
      list.push(file);
      pyLocksByDir.set(file.dir, list);
      if (lockfileSnapshots.length < 30) {
        const packages: Record<string, string[]> = {};
        let pkgCount = 0;
        for (const [pkg, vers] of file.pyLockMap.entries()) {
          if (pkgCount++ >= 2000) break;
          packages[pkg] = vers;
        }
        lockfileSnapshots.push({ filePath: file.filePath, kind: file.kind, dir: file.dir, packages });
      }
    }
    if (file.kind === "package.json" && file.packageMeta?.name) {
      workspacePkgVersions.set(file.packageMeta.name, file.packageMeta.version ?? "");
    }
  }

  const allEntries: Array<{ filePath: string; dependency: ResolvedDependency }> = [];
  const addEntry = (filePath: string, dependency: ResolvedDependency) => {
    allEntries.push({ filePath, dependency });
  };

  for (const file of parsedFiles) {
    if (file.malformed || file.unsupported) continue;

    for (const dep of file.resolved) {
      addEntry(file.filePath, dep);
    }

    if (file.kind === "package.json") {
      const lockDirs = ancestorDirs(file.dir);
      const applicableLocks = lockDirs.flatMap((d) => npmLocksByDir.get(d) ?? []);

      for (const decl of file.exactDeclaredNpm ?? []) {
        if (declaredSnapshots.length < 2000) {
          declaredSnapshots.push({ filePath: file.filePath, ecosystem: "npm", name: decl.name, spec: decl.spec });
        }
        for (const lock of applicableLocks) {
          const versions = lock.npmLockMap?.get(decl.name);
          if (versions?.length) {
            for (const version of versions) {
              addEntry(file.filePath, { name: decl.name, version, ecosystem: "npm" });
            }
            if (!versions.some((v) => specSatisfiedByVersion("npm", decl.spec, v))) {
              manifestLockfileMismatches.push({
                manifestPath: file.filePath,
                lockfilePath: lock.filePath,
                ecosystem: "npm",
                packageName: decl.name,
                manifestSpec: decl.spec,
                lockfileVersions: versions,
                reason: `Manifest ${file.filePath} specifies ${decl.name}@${decl.spec}, while lockfile ${lock.filePath} resolves ${versions.join(", ")}.`,
              });
            }
            break;
          }
        }
      }

      if (file.declaredNpm?.length) {
        for (const decl of file.declaredNpm) {
          if (declaredSnapshots.length < 2000) {
            declaredSnapshots.push({ filePath: file.filePath, ecosystem: "npm", name: decl.name, spec: decl.spec });
          }
          if (decl.spec.startsWith("workspace:") && workspacePkgVersions.has(decl.name)) {
            workspaceLinks++;
            continue;
          }
          let matchedVersions: string[] | undefined;
          let matchedLockPath: string | null = null;
          for (const lock of applicableLocks) {
            const versions = lock.npmLockMap?.get(decl.name);
            if (versions?.length) {
              matchedVersions = versions;
              matchedLockPath = lock.filePath;
              break;
            }
          }
          if (matchedVersions?.length) {
            for (const version of matchedVersions) {
              addEntry(file.filePath, { name: decl.name, version, ecosystem: "npm" });
            }
            if (matchedLockPath && !matchedVersions.some((v) => specSatisfiedByVersion("npm", decl.spec, v))) {
              manifestLockfileMismatches.push({
                manifestPath: file.filePath,
                lockfilePath: matchedLockPath,
                ecosystem: "npm",
                packageName: decl.name,
                manifestSpec: decl.spec,
                lockfileVersions: matchedVersions,
                reason: `Manifest ${file.filePath} declares ${decl.name}@${decl.spec}, while lockfile ${matchedLockPath} still resolves ${matchedVersions.join(", ")}.`,
              });
            }
          } else {
            incompleteFiles.add(file.filePath);
            unresolvedDependencies.push({
              filePath: file.filePath,
              name: decl.name,
              spec: decl.spec,
              ecosystem: "npm",
              reason: applicableLocks.length
                ? `Declared ${decl.section} range not resolved in lockfile`
                : `Unpinned ${decl.section} range without an applicable lockfile`,
            });
          }
        }
      }
    }

    if (file.kind === "pyproject.toml" || file.kind === "requirements.txt" || file.kind === "Pipfile") {
      const lockDirs = ancestorDirs(file.dir);
      const applicablePyLocks = lockDirs
        .flatMap((d) => pyLocksByDir.get(d) ?? [])
        .filter((l) => l.filePath !== file.filePath);

      for (const decl of file.exactDeclaredPy ?? []) {
        if (declaredSnapshots.length < 2000) {
          declaredSnapshots.push({ filePath: file.filePath, ecosystem: "PyPI", name: decl.name, spec: decl.spec });
        }
        const norm = normalizePyName(decl.name);
        for (const lock of applicablePyLocks) {
          const versions = lock.pyLockMap?.get(norm);
          if (versions?.length) {
            for (const version of versions) {
              addEntry(file.filePath, { name: decl.name, version, ecosystem: "PyPI" });
            }
            if (!versions.some((v) => specSatisfiedByVersion("PyPI", decl.spec, v))) {
              manifestLockfileMismatches.push({
                manifestPath: file.filePath,
                lockfilePath: lock.filePath,
                ecosystem: "PyPI",
                packageName: decl.name,
                manifestSpec: decl.spec,
                lockfileVersions: versions,
                reason: `Manifest ${file.filePath} specifies ${decl.name}${decl.spec}, while lockfile ${lock.filePath} resolves ${versions.join(", ")}.`,
              });
            }
            break;
          }
        }
      }

      if (file.declaredPy?.length) {
        for (const decl of file.declaredPy) {
          if (declaredSnapshots.length < 2000) {
            declaredSnapshots.push({ filePath: file.filePath, ecosystem: "PyPI", name: decl.name, spec: decl.spec });
          }
          const norm = normalizePyName(decl.name);
          let matchedVersions: string[] | undefined;
          let matchedLockPath: string | null = null;
          for (const lock of applicablePyLocks) {
            const versions = lock.pyLockMap?.get(norm);
            if (versions?.length) {
              matchedVersions = versions;
              matchedLockPath = lock.filePath;
              break;
            }
          }
          if (matchedVersions?.length) {
            for (const version of matchedVersions) {
              addEntry(file.filePath, { name: decl.name, version, ecosystem: "PyPI" });
            }
            if (matchedLockPath && !matchedVersions.some((v) => specSatisfiedByVersion("PyPI", decl.spec, v))) {
              manifestLockfileMismatches.push({
                manifestPath: file.filePath,
                lockfilePath: matchedLockPath,
                ecosystem: "PyPI",
                packageName: decl.name,
                manifestSpec: decl.spec,
                lockfileVersions: matchedVersions,
                reason: `Manifest ${file.filePath} declares ${decl.name}${decl.spec}, while lockfile ${matchedLockPath} resolves ${matchedVersions.join(", ")}.`,
              });
            }
          } else {
            incompleteFiles.add(file.filePath);
            unresolvedDependencies.push({
              filePath: file.filePath,
              name: decl.name,
              spec: decl.spec,
              ecosystem: "PyPI",
              reason: applicablePyLocks.length
                ? "Declared Python version range not resolved in lockfile"
                : "Unpinned Python version range without a lockfile",
            });
          }
        }
      }
    }
  }

  // Deduplicate exact (filePath, ecosystem, normalizedName, version) entries,
  // while capping unique OSV-queryable packages at maxPackages.
  const perFileDedup = new Map<string, { filePath: string; dependency: ResolvedDependency }>();
  const uniqueKeys = new Set<string>();
  let truncatedByPackageLimit = false;
  for (const entry of allEntries) {
    const normName = entry.dependency.ecosystem === "PyPI"
      ? normalizePyName(entry.dependency.name)
      : entry.dependency.name;
    const pkgKey = `${entry.dependency.ecosystem}:${normName}:${entry.dependency.version}`;
    if (!uniqueKeys.has(pkgKey) && uniqueKeys.size >= maxPackages) {
      truncatedByPackageLimit = true;
      incompleteFiles.add(entry.filePath);
      continue;
    }
    uniqueKeys.add(pkgKey);
    perFileDedup.set(`${entry.filePath}::${pkgKey}`, entry);
  }

  return {
    supportedManifests,
    unsupportedManifests,
    malformedManifests,
    workspaceLinks,
    manifestPaths,
    unsupportedPaths,
    incompleteFiles,
    resolvedEntries: [...perFileDedup.values()],
    uniqueResolvedCount: uniqueKeys.size,
    unresolvedDependencies,
    truncatedByPackageLimit,
    manifestLockfileMismatches,
    lockfileSnapshots,
    declaredSnapshots,
  };
}
