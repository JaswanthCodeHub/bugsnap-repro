import { createHash } from "node:crypto";
import ts from "typescript";
import { maskSecrets, type Finding } from "./analysis.js";
import { parseOsvContext } from "./analysis-engine.js";
import { eligiblePath, type GithubService } from "./github.js";
import { normalizePyName, parseDependencyFile } from "./lockfiles.js";
import { compareVersions } from "./osv-advisories.js";
import {
  remediationFor,
  safeSuggestedCode,
  validRemediationDiff,
  type ProposalStatusLabel,
} from "./remediation.js";

export type PatchReviewStatus =
  | "PENDING_REVIEW"
  | "DEVELOPER_APPROVED"
  | "REJECTED"
  | "STALE"
  | "UNSUPPORTED";

export interface PatchValidationChecks {
  authorizedRepository: boolean;
  safePath: boolean;
  commitPinned: boolean;
  notStale: boolean;
  fragmentMatchesCommit: boolean;
  singleFileScoped: boolean;
  noUnrelatedChanges: boolean;
  syntaxValid: boolean | null;
  secretSafe: boolean;
}

export interface DependencyPatchContext {
  ecosystem: "npm" | "PyPI" | null;
  packageName: string | null;
  currentVersion: string | null;
  candidateFixedVersion: string | null;
  manifestPath: string | null;
  lockfilePath: string | null;
  dependencyKind: "DIRECT" | "TRANSITIVE" | "MANIFEST_ONLY" | "UNKNOWN";
  requiresLockfileRegeneration: boolean;
  recommendedCommand: string | null;
  manualInstructions: string[];
}

export interface PatchFileChange {
  filePath: string;
  startLine: number;
  endLine: number;
  originalFragment: string;
  proposedReplacement: string;
  unifiedDiff: string;
  expectedChange: string;
  originalSha256: string;
  patchedSha256: string;
  mode?: string;
}

export interface PatchProposal {
  proposalId: string;
  patchDigest: string;
  repositoryId: string;
  repositoryOwner?: string;
  repositoryRepoName?: string;
  repositoryName: string;
  sourceBranch: string;
  targetBaseBranch?: string;
  baseCommitSha: string | null;
  findingId: string;
  ruleId: string;
  affectedFilePath: string;
  affectedFiles: string[];
  fileChanges: PatchFileChange[];
  startLine: number;
  endLine: number;
  originalSourceFragment: string;
  proposedReplacement: string;
  expectedChange: string;
  unifiedDiff: string;
  verificationInstructions: string[];
  compatibilityLimitations: string[];
  reviewStatus: PatchReviewStatus;
  proposalLabel: ProposalStatusLabel;
  applicablePatch: boolean;
  isVerifiedBugFix: false;
  requiresLockfileRegeneration?: boolean;
  lockfileRegenerationValidated?: boolean;
  developerApprovalBlocked?: boolean;
  approvalValid?: boolean;
  approvalInvalidationReason?: string | null;
  dependencyContext?: DependencyPatchContext;
  notice: string;
  validationChecks: PatchValidationChecks;
  rejectionReason?: string;
}

export interface PatchGenerationContext {
  findingId: string;
  finding: Readonly<Finding>;
  repository: {
    id: string;
    owner: string;
    name: string;
    branch: string;
    commitSha: string;
  };
  scan: {
    id: string;
    commitSha: string | null;
    inspectedPaths?: string[];
  };
  advisoryFixedVersion?: string | null;
  approvedByAudit?: boolean;
  maxFileBytes?: number;
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function computePatchDigest(params: {
  repositoryId: string;
  owner: string;
  name: string;
  baseBranch: string;
  baseCommitSha: string | null;
  findingId: string;
  fileChanges: Array<Pick<PatchFileChange, "filePath" | "originalSha256" | "patchedSha256" | "unifiedDiff">>;
}): string {
  return createHash("sha256")
    .update(
      JSON.stringify([
        "bugsnap-patch-v1",
        params.repositoryId,
        params.owner.toLowerCase(),
        params.name.toLowerCase(),
        params.baseBranch,
        params.baseCommitSha ?? "none",
        params.findingId,
        params.fileChanges.map((c) => [c.filePath, c.originalSha256, c.patchedSha256, c.unifiedDiff]),
      ]),
    )
    .digest("hex");
}

export function applyUnifiedDiff(
  originalContent: string,
  unifiedDiff: string,
): { ok: true; content: string } | { ok: false; reason: string } {
  const eol = originalContent.includes("\r\n") ? "\r\n" : "\n";
  const trailingNewline = originalContent.endsWith("\n");
  const origLines = originalContent.split(/\r?\n/);
  if (trailingNewline && origLines.at(-1) === "") origLines.pop();

  const diffLines = unifiedDiff.replace(/\r\n/g, "\n").split("\n");
  if (diffLines.length < 3 || !diffLines[0].startsWith("--- ") || !diffLines[1].startsWith("+++ ")) {
    return { ok: false, reason: "Malformed unified diff header." };
  }

  const out: string[] = [];
  let origIdx = 0;
  let i = 2;
  let hunkCount = 0;

  while (i < diffLines.length) {
    const header = diffLines[i];
    if (header === "") {
      i++;
      continue;
    }
    const m = header.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (!m) {
      return { ok: false, reason: `Invalid hunk header in unified diff: ${header.slice(0, 60)}` };
    }
    hunkCount++;
    const oldStart = Number(m[1]);
    const oldCount = m[2] !== undefined ? Number(m[2]) : 1;
    const newCount = m[4] !== undefined ? Number(m[4]) : 1;
    const targetStartIdx = oldStart === 0 ? 0 : oldStart - 1;

    if (targetStartIdx < origIdx || targetStartIdx > origLines.length) {
      return { ok: false, reason: "Unified diff hunk position is out of range for source file." };
    }
    while (origIdx < targetStartIdx) {
      out.push(origLines[origIdx++]);
    }

    i++;
    let seenOld = 0;
    let seenNew = 0;
    while (i < diffLines.length && !diffLines[i].startsWith("@@ ")) {
      const line = diffLines[i];
      if (line === "\\ No newline at end of file") {
        i++;
        continue;
      }
      if (line.startsWith(" ")) {
        const expected = line.slice(1);
        if (origIdx >= origLines.length || origLines[origIdx] !== expected) {
          return { ok: false, reason: "Original source content no longer matches diff context." };
        }
        out.push(origLines[origIdx++]);
        seenOld++;
        seenNew++;
      } else if (line.startsWith("-")) {
        const expected = line.slice(1);
        if (origIdx >= origLines.length || origLines[origIdx] !== expected) {
          return { ok: false, reason: "Original source content no longer matches removed diff line." };
        }
        origIdx++;
        seenOld++;
      } else if (line.startsWith("+")) {
        out.push(line.slice(1));
        seenNew++;
      } else if (line === "" && i === diffLines.length - 1) {
        break;
      } else {
        return { ok: false, reason: "Unexpected line prefix in unified diff." };
      }
      i++;
    }

    if (seenOld !== oldCount || seenNew !== newCount) {
      return { ok: false, reason: "Unified diff hunk line counts do not match patch lines." };
    }
  }

  if (hunkCount === 0) {
    return { ok: false, reason: "Unified diff contains no hunks." };
  }

  while (origIdx < origLines.length) {
    out.push(origLines[origIdx++]);
  }

  const joined = out.join(eol) + (trailingNewline ? eol : "");
  return { ok: true, content: joined };
}

function buildMinimalUnifiedDiffFromFiles(
  filePath: string,
  originalContent: string,
  newContent: string,
): string {
  const origLines = originalContent.split(/\r?\n/);
  if (originalContent.endsWith("\n") && origLines.at(-1) === "") origLines.pop();
  const newLines = newContent.split(/\r?\n/);
  if (newContent.endsWith("\n") && newLines.at(-1) === "") newLines.pop();

  let prefix = 0;
  while (prefix < origLines.length && prefix < newLines.length && origLines[prefix] === newLines[prefix]) {
    prefix++;
  }
  let suffix = 0;
  while (
    suffix < origLines.length - prefix &&
    suffix < newLines.length - prefix &&
    origLines[origLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const ctxBeforeStart = Math.max(0, prefix - 3);
  const ctxBefore = origLines.slice(ctxBeforeStart, prefix);
  const removed = origLines.slice(prefix, origLines.length - suffix);
  const added = newLines.slice(prefix, newLines.length - suffix);
  const ctxAfterEnd = Math.min(origLines.length, origLines.length - suffix + 3);
  const ctxAfter = origLines.slice(origLines.length - suffix, ctxAfterEnd);

  const oldStart = ctxBeforeStart + 1;
  const oldCount = ctxBefore.length + removed.length + ctxAfter.length;
  const newCount = ctxBefore.length + added.length + ctxAfter.length;

  return [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${oldStart},${oldCount} +${oldStart},${newCount} @@`,
    ...ctxBefore.map((l) => ` ${l}`),
    ...removed.map((l) => `-${l}`),
    ...added.map((l) => `+${l}`),
    ...ctxAfter.map((l) => ` ${l}`),
  ].join("\n");
}

export function isSafeRepositoryPath(filePath: string): boolean {
  return (
    typeof filePath === "string" &&
    filePath.length > 0 &&
    filePath.length <= 400 &&
    !filePath.startsWith("/") &&
    !/[\\\x00-\x1f\x7f]/.test(filePath) &&
    !filePath.split("/").some((p) => ["..", ".", ""].includes(p)) &&
    maskSecrets(filePath) === filePath &&
    eligiblePath(filePath)
  );
}

export function validatePatchedSyntax(filePath: string, patchedContent: string): boolean | null {
  if (/\.[cm]?[jt]sx?$/i.test(filePath)) {
    const kind = /\.tsx$/i.test(filePath)
      ? ts.ScriptKind.TSX
      : /\.jsx$/i.test(filePath)
        ? ts.ScriptKind.JSX
        : /\.[cm]?ts$/i.test(filePath)
          ? ts.ScriptKind.TS
          : ts.ScriptKind.JS;
    const sf = ts.createSourceFile(filePath, patchedContent, ts.ScriptTarget.Latest, true, kind);
    const diagnostics = (sf as ts.SourceFile & { parseDiagnostics?: unknown[] }).parseDiagnostics;
    return Array.isArray(diagnostics) ? diagnostics.length === 0 : true;
  }
  if (/\.json$/i.test(filePath)) {
    try {
      JSON.parse(patchedContent);
      return true;
    } catch {
      return false;
    }
  }
  return null;
}

function dirOf(filePath: string): string {
  const idx = filePath.lastIndexOf("/");
  return idx === -1 ? "" : filePath.slice(0, idx);
}

function ancestorDirs(dir: string): string[] {
  const dirs = [dir];
  let cur = dir;
  while (cur) {
    const idx = cur.lastIndexOf("/");
    cur = idx === -1 ? "" : cur.slice(0, idx);
    dirs.push(cur);
  }
  return dirs;
}

export function resolveDependencyContextFromPaths(params: {
  filePath: string;
  ecosystem: "npm" | "PyPI" | null;
  packageName: string | null;
  currentVersion: string | null;
  candidateFixedVersion: string | null;
  repoPaths: string[];
  manifestContent?: string | null;
}): DependencyPatchContext {
  const { filePath, ecosystem, packageName, currentVersion, candidateFixedVersion, repoPaths, manifestContent } = params;
  const dir = dirOf(filePath);
  const dirs = ancestorDirs(dir);
  const pathSet = new Set(repoPaths);

  let manifestPath: string | null = null;
  let lockfilePath: string | null = null;

  if (ecosystem === "npm") {
    const localPkg = dir ? `${dir}/package.json` : "package.json";
    if (/package\.json$/i.test(filePath)) manifestPath = filePath;
    else if (pathSet.has(localPkg)) manifestPath = localPkg;
    else {
      for (const d of dirs) {
        const cand = d ? `${d}/package.json` : "package.json";
        if (pathSet.has(cand)) {
          manifestPath = cand;
          break;
        }
      }
    }

    if (/(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$/i.test(filePath)) {
      lockfilePath = filePath;
    } else {
      for (const d of dirs) {
        for (const name of ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"]) {
          const cand = d ? `${d}/${name}` : name;
          if (pathSet.has(cand)) {
            lockfilePath = cand;
            break;
          }
        }
        if (lockfilePath) break;
      }
    }
  } else if (ecosystem === "PyPI") {
    if (/(?:requirements(?:[-_.][a-z\d_-]+)?\.txt|pyproject\.toml|Pipfile)$/i.test(filePath)) {
      manifestPath = filePath;
    } else {
      for (const d of dirs) {
        for (const name of ["pyproject.toml", "Pipfile", "requirements.txt"]) {
          const cand = d ? `${d}/${name}` : name;
          if (pathSet.has(cand)) {
            manifestPath = cand;
            break;
          }
        }
        if (manifestPath) break;
      }
    }

    if (/(?:poetry\.lock|uv\.lock|Pipfile\.lock)$/i.test(filePath)) {
      lockfilePath = filePath;
    } else {
      for (const d of dirs) {
        for (const name of ["poetry.lock", "uv.lock", "Pipfile.lock"]) {
          const cand = d ? `${d}/${name}` : name;
          if (pathSet.has(cand)) {
            lockfilePath = cand;
            break;
          }
        }
        if (lockfilePath) break;
      }
    }
  }

  let dependencyKind: DependencyPatchContext["dependencyKind"] = "UNKNOWN";
  if (packageName && manifestContent && manifestPath) {
    if (/package\.json$/i.test(manifestPath)) {
      try {
        const json = JSON.parse(manifestContent);
        const sections = [
          json.dependencies,
          json.devDependencies,
          json.optionalDependencies,
          json.peerDependencies,
        ];
        const declared = sections.some(
          (sec) => sec && typeof sec === "object" && Object.prototype.hasOwnProperty.call(sec, packageName),
        );
        dependencyKind = declared ? (lockfilePath ? "DIRECT" : "MANIFEST_ONLY") : lockfilePath ? "TRANSITIVE" : "UNKNOWN";
      } catch {
        dependencyKind = "UNKNOWN";
      }
    } else if (/requirements/i.test(manifestPath)) {
      const targetNorm = normalizePyName(packageName);
      const declared = manifestContent
        .split(/\r?\n/)
        .some((l) => {
          const m = l.match(/^\s*([a-z\d_.-]+)\s*(?:[=<>!~]|\[|$)/i);
          return Boolean(m && normalizePyName(m[1]) === targetNorm);
        });
      dependencyKind = declared ? (lockfilePath ? "DIRECT" : "MANIFEST_ONLY") : lockfilePath ? "TRANSITIVE" : "UNKNOWN";
    } else if (/pyproject\.toml|Pipfile$/i.test(manifestPath)) {
      const targetNorm = normalizePyName(packageName);
      const declared = manifestContent
        .split(/\r?\n/)
        .some((l) => l.toLowerCase().includes(targetNorm));
      dependencyKind = declared ? (lockfilePath ? "DIRECT" : "MANIFEST_ONLY") : lockfilePath ? "TRANSITIVE" : "UNKNOWN";
    }
  } else if (!lockfilePath && manifestPath && manifestPath === filePath) {
    dependencyKind = "MANIFEST_ONLY";
  } else if (lockfilePath && !manifestPath) {
    dependencyKind = "TRANSITIVE";
  }

  const isLockfileTarget = /(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|Pipfile\.lock)$/i.test(
    filePath,
  );
  const requiresLockfileRegeneration = isLockfileTarget || Boolean(lockfilePath);

  const pkg = packageName ?? "<package>";
  const verSuffix = candidateFixedVersion ? `@${candidateFixedVersion}` : "";
  const cwdHint = dir ? ` (in ${dir})` : "";

  let recommendedCommand: string | null = null;
  const manualInstructions: string[] = [];

  if (ecosystem === "npm") {
    if (lockfilePath?.endsWith("pnpm-lock.yaml")) {
      recommendedCommand =
        dependencyKind === "TRANSITIVE"
          ? `pnpm update ${pkg}${verSuffix}`
          : `pnpm up ${pkg}${verSuffix}`;
    } else if (lockfilePath?.endsWith("yarn.lock")) {
      recommendedCommand = `yarn up ${pkg}${verSuffix}`;
    } else if (requiresLockfileRegeneration) {
      recommendedCommand =
        dependencyKind === "TRANSITIVE"
          ? `npm update ${pkg}`
          : `npm install ${pkg}${verSuffix}`;
    } else if (candidateFixedVersion) {
      recommendedCommand = `Update ${manifestPath ?? filePath} to "${pkg}": "${candidateFixedVersion}"`;
    }
  } else if (ecosystem === "PyPI") {
    if (lockfilePath?.endsWith("poetry.lock")) {
      recommendedCommand = candidateFixedVersion ? `poetry add ${pkg}@^${candidateFixedVersion}` : `poetry update ${pkg}`;
    } else if (lockfilePath?.endsWith("uv.lock")) {
      recommendedCommand = `uv lock --upgrade-package ${pkg}`;
    } else if (lockfilePath?.endsWith("Pipfile.lock")) {
      recommendedCommand = `pipenv update ${pkg}`;
    } else if (candidateFixedVersion) {
      recommendedCommand = `Pin ${pkg}==${candidateFixedVersion} in ${manifestPath ?? filePath}`;
    }
  }

  if (requiresLockfileRegeneration) {
    manualInstructions.push(
      `Dependency ${pkg}${currentVersion ? `@${currentVersion}` : ""} is backed by lockfile ${lockfilePath ?? filePath} (${dependencyKind.toLowerCase()} dependency).`,
      `Never edit lockfile hashes or resolved blocks manually.`,
      ...(recommendedCommand
        ? [`Run \`${recommendedCommand}\`${cwdHint} using your package manager so the manifest and lockfile stay consistent.`]
        : [`Upgrade ${pkg} using your package manager${cwdHint} after confirming a fixed version in the OSV advisory.`]),
      ...(dependencyKind === "TRANSITIVE"
        ? [
            `If ${pkg} is a transitive dependency and the parent package has not released a patched version, inspect \`npm ls ${pkg}\` / \`pipdeptree\` or apply an explicit package-manager override only after testing.`,
          ]
        : []),
      "Run build, typecheck, and regression tests, commit both the updated manifest and lockfile, then rescan.",
    );
  } else if (candidateFixedVersion) {
    manualInstructions.push(
      `Update ${pkg} from ${currentVersion ?? "current version"} to advisory-supported candidate ${candidateFixedVersion} in ${filePath}.`,
      "Run build and tests, commit the updated manifest, and rescan at the new commit.",
    );
  }

  return {
    ecosystem,
    packageName,
    currentVersion,
    candidateFixedVersion,
    manifestPath,
    lockfilePath,
    dependencyKind,
    requiresLockfileRegeneration,
    recommendedCommand,
    manualInstructions,
  };
}

export function findDependencyDeclarationLine(
  filePath: string,
  lines: string[],
  packageName: string | null,
  currentVersion: string | null,
): number | null {
  if (!packageName) return null;
  if (/package\.json$/i.test(filePath)) {
    const pkgEsc = packageName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`^\\s*"${pkgEsc}"\\s*:\\s*"[^"]+"`);
    for (let i = 0; i < lines.length; i++) {
      if (re.test(lines[i])) return i + 1;
    }
  } else if (/requirements(?:[-_.][a-z\d_-]+)?\.txt$/i.test(filePath)) {
    const targetNorm = normalizePyName(packageName);
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^\s*([a-z\d_.-]+)\s*==\s*([a-z\d.]+)/i);
      if (m && normalizePyName(m[1]) === targetNorm && (!currentVersion || m[2] === currentVersion)) {
        return i + 1;
      }
    }
  }
  return null;
}

function buildUnifiedDiff(
  filePath: string,
  startLine: number,
  originalLines: string[],
  replacementLines: string[],
  contextBefore: string[] = [],
  contextAfter: string[] = [],
): string {
  const hunkStart = Math.max(1, startLine - contextBefore.length);
  const oldCount = contextBefore.length + originalLines.length + contextAfter.length;
  const newCount = contextBefore.length + replacementLines.length + contextAfter.length;
  return [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${hunkStart},${oldCount} +${hunkStart},${newCount} @@`,
    ...contextBefore.map((l) => ` ${l}`),
    ...originalLines.map((l) => `-${l}`),
    ...replacementLines.map((l) => `+${l}`),
    ...contextAfter.map((l) => ` ${l}`),
  ].join("\n");
}

function lineMatchesRule(ruleId: string, fragment: string): boolean {
  switch (ruleId) {
    case "TLS-VERIFY-DISABLED":
      return /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0/i.test(
        fragment,
      );
    case "JS-HTML-SINK":
      return /\.innerHTML\s*=|dangerouslySetInnerHTML/.test(fragment);
    case "JS-DYNAMIC-EVAL":
      return /\b(?:eval|Function)\s*\(/.test(fragment);
    case "JS-SHELL-EXEC":
      return /\bexec(?:Sync)?\s*\(/.test(fragment);
    case "PY-SHELL-TRUE":
      return /\bshell\s*=\s*True\b/.test(fragment);
    case "SECRET-CREDENTIAL":
      return /password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|token|private_key|gh[pousr]_|github_pat_|AKIA|sk-|BEGIN .*PRIVATE KEY/i.test(
        fragment,
      );
    case "OSV-DEPENDENCY":
      return fragment.trim().length > 0;
    default:
      return false;
  }
}

function proposeLineReplacement(
  ruleId: string,
  filePath: string,
  originalLine: string,
  finding: Readonly<Finding>,
  advisoryFixedVersion?: string | null,
): {
  replacement: string | null;
  expectedChange: string;
  validatedProposal: boolean;
  reason?: string;
} {
  switch (ruleId) {
    case "TLS-VERIFY-DISABLED": {
      if (/rejectUnauthorized\s*:\s*false/.test(originalLine)) {
        return {
          replacement: originalLine.replace(/rejectUnauthorized\s*:\s*false/, "rejectUnauthorized: true"),
          expectedChange: "Re-enable TLS certificate validation (`rejectUnauthorized: true`).",
          validatedProposal: true,
        };
      }
      if (/verify\s*=\s*False/.test(originalLine)) {
        return {
          replacement: originalLine.replace(/verify\s*=\s*False/, "verify=True"),
          expectedChange: "Re-enable Python TLS certificate verification (`verify=True`).",
          validatedProposal: true,
        };
      }
      return {
        replacement: null,
        expectedChange: "Remove `NODE_TLS_REJECT_UNAUTHORIZED=0` and configure a trusted CA bundle.",
        validatedProposal: false,
        reason: "Environment TLS override requires reviewing deployment CA configuration manually.",
      };
    }

    case "JS-HTML-SINK": {
      if (/\.innerHTML\s*=/.test(originalLine)) {
        return {
          replacement: originalLine.replace(/\.innerHTML(\s*=)/, ".textContent$1"),
          expectedChange:
            "Replace `.innerHTML =` with `.textContent =` to render content as text instead of HTML markup.",
          validatedProposal: true,
        };
      }
      return {
        replacement: null,
        expectedChange:
          "Replace `dangerouslySetInnerHTML` with safe JSX text rendering or sanitize HTML with a reviewed sanitizer.",
        validatedProposal: false,
        reason: "JSX `dangerouslySetInnerHTML` requires confirming whether plain text or sanitized HTML is intended.",
      };
    }

    case "JS-DYNAMIC-EVAL": {
      const simpleEval = originalLine.match(/\beval\s*\(([^()]+)\)/);
      if (simpleEval) {
        return {
          replacement: originalLine.replace(/\beval\s*\(([^()]+)\)/, "JSON.parse($1)"),
          expectedChange:
            "Replace `eval(...)` with `JSON.parse(...)`; confirm callers supply JSON rather than arbitrary JS expressions.",
          validatedProposal: true,
        };
      }
      return {
        replacement: null,
        expectedChange: "Replace dynamic `eval`/`Function` invocation with explicit parsing or allowlisted dispatch.",
        validatedProposal: false,
        reason: "Complex or multi-argument dynamic evaluation requires manual semantic refactoring.",
      };
    }

    case "JS-SHELL-EXEC":
      return {
        replacement: null,
        expectedChange:
          "Refactor `exec`/`execSync` to `execFile`/`execFileSync` with a fixed executable and validated argument array.",
        validatedProposal: false,
        reason: "Splitting shell command strings into fixed executable and validated argument arrays requires human review.",
      };

    case "PY-SHELL-TRUE":
      return {
        replacement: null,
        expectedChange:
          "Refactor `subprocess(..., shell=True)` to pass an explicit argument list with `shell=False`.",
        validatedProposal: false,
        reason: "Converting shell command strings into argument arrays with `shell=False` requires human review.",
      };

    case "SECRET-CREDENTIAL":
      return {
        replacement: null,
        expectedChange:
          "Revoke and rotate any exposed credential, then replace the hardcoded literal with a runtime environment or secret-manager lookup.",
        validatedProposal: false,
        reason: "Credential lines are redacted and require out-of-band rotation plus environment secret wiring.",
      };

    case "OSV-DEPENDENCY": {
      const osv = parseOsvContext(finding);
      if (!osv?.packageName || !osv?.currentVersion || !advisoryFixedVersion) {
        return {
          replacement: null,
          expectedChange:
            "Select a compatible unaffected version from the linked OSV advisory and regenerate the lockfile.",
          validatedProposal: false,
          reason:
            "No verified compatible fixed version is present in advisory evidence; review the OSV advisory before editing.",
        };
      }
      if (/package\.json$/i.test(filePath)) {
        const pkgEsc = osv.packageName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const re = new RegExp(`("${pkgEsc}"\\s*:\\s*"[~^]?)[^"]+(")`);
        if (re.test(originalLine)) {
          return {
            replacement: originalLine.replace(re, `$1${advisoryFixedVersion}$2`),
            expectedChange: `Update ${osv.packageName} from ${osv.currentVersion} to advisory-supported candidate ${advisoryFixedVersion}.`,
            validatedProposal: true,
          };
        }
      }
      if (/requirements(?:[-_.][a-z\d_-]+)?\.txt$/i.test(filePath)) {
        const pkgEsc = osv.packageName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const re = new RegExp(`(^\\s*${pkgEsc}\\s*==\\s*)[^\\s#]+`, "i");
        if (re.test(originalLine)) {
          return {
            replacement: originalLine.replace(re, `$1${advisoryFixedVersion}`),
            expectedChange: `Pin ${osv.packageName}==${advisoryFixedVersion} per advisory evidence.`,
            validatedProposal: true,
          };
        }
      }
      return {
        replacement: null,
        expectedChange: `Update ${osv.packageName} to ${advisoryFixedVersion} via package manager so lockfiles stay consistent.`,
        validatedProposal: false,
        reason: "Lockfile edits must be regenerated with the package manager rather than patched manually.",
      };
    }

    default:
      return {
        replacement: null,
        expectedChange: "Manual investigation required.",
        validatedProposal: false,
        reason: "Unsupported rule for automated patch proposal.",
      };
  }
}

export function validatePatchProposalInputs(params: {
  filePath: string;
  baseCommitSha: string | null;
  currentRepoCommitSha: string;
  inspectedPaths?: string[];
  originalSource: string;
  startLine: number;
  endLine: number;
  proposedReplacement: string;
  unifiedDiff: string;
  ruleId: string;
}): { valid: boolean; checks: PatchValidationChecks; reason?: string } {
  const safePath = isSafeRepositoryPath(params.filePath);
  const authorizedRepository =
    safePath &&
    (!params.inspectedPaths ||
      params.inspectedPaths.length === 0 ||
      params.inspectedPaths.includes(params.filePath));
  const commitPinned =
    typeof params.baseCommitSha === "string" && /^[a-f\d]{40}$/i.test(params.baseCommitSha);
  const notStale =
    commitPinned &&
    params.baseCommitSha!.toLowerCase() === params.currentRepoCommitSha.toLowerCase();

  const lines = params.originalSource.split(/\r?\n/);
  const validRange =
    Number.isInteger(params.startLine) &&
    params.startLine >= 1 &&
    params.endLine >= params.startLine &&
    params.endLine <= lines.length;

  const originalSlice = validRange
    ? lines.slice(params.startLine - 1, params.endLine).join("\n")
    : "";
  const fragmentMatchesCommit = validRange && lineMatchesRule(params.ruleId, originalSlice);

  const singleFileScoped = safePath && validRemediationDiff(params.unifiedDiff, params.filePath);

  const diffLines = params.unifiedDiff.split("\n");
  const hunkCount = diffLines.filter((l) => l.startsWith("@@ ")).length;
  const noUnrelatedChanges =
    singleFileScoped &&
    hunkCount === 1 &&
    !params.proposedReplacement.includes("\n--- ") &&
    !params.proposedReplacement.includes("\n+++ ");

  const replacementLines = params.proposedReplacement.split(/\r?\n/);
  const patchedLines = [
    ...lines.slice(0, params.startLine - 1),
    ...replacementLines,
    ...lines.slice(params.endLine),
  ];
  const patchedFull = patchedLines.join("\n");
  const syntaxValid = validRange ? validatePatchedSyntax(params.filePath, patchedFull) : false;

  const secretSafe =
    maskSecrets(params.proposedReplacement) === params.proposedReplacement &&
    maskSecrets(params.unifiedDiff) === params.unifiedDiff &&
    safeSuggestedCode(params.proposedReplacement);

  const checks: PatchValidationChecks = {
    authorizedRepository,
    safePath,
    commitPinned,
    notStale,
    fragmentMatchesCommit,
    singleFileScoped,
    noUnrelatedChanges,
    syntaxValid,
    secretSafe,
  };

  if (!safePath) return { valid: false, checks, reason: "Unsafe or invalid target file path." };
  if (!authorizedRepository) return { valid: false, checks, reason: "Target file was not part of the authorized scan." };
  if (!commitPinned) return { valid: false, checks, reason: "Scan is missing a pinned 40-character commit SHA." };
  if (!notStale) return { valid: false, checks, reason: "Proposal is stale: repository HEAD commit has changed since the scan." };
  if (!fragmentMatchesCommit) return { valid: false, checks, reason: "Pinned source fragment no longer matches the finding location." };
  if (!singleFileScoped || !noUnrelatedChanges) return { valid: false, checks, reason: "Patch diff failed single-file scoping validation." };
  if (syntaxValid === false) return { valid: false, checks, reason: "Generated patch produced invalid syntax for the target file." };
  if (!secretSafe) return { valid: false, checks, reason: "Generated replacement failed safety or credential redaction checks." };

  return { valid: true, checks };
}

export async function generatePatchProposal(
  ctx: PatchGenerationContext,
  github: GithubService,
  signal?: AbortSignal,
): Promise<PatchProposal> {
  const { finding, repository, scan, findingId } = ctx;
  const repoName = `${repository.owner}/${repository.name}`;
  const safePath = maskSecrets(finding.filePath);

  const baseId = createHash("sha256")
    .update(JSON.stringify([repository.id, scan.commitSha ?? "none", findingId, safePath]))
    .digest("hex")
    .slice(0, 16);

  if (!isSafeRepositoryPath(finding.filePath)) {
    const emptyDigest = computePatchDigest({
      repositoryId: repository.id,
      owner: repository.owner,
      name: repository.name,
      baseBranch: repository.branch,
      baseCommitSha: scan.commitSha,
      findingId,
      fileChanges: [],
    });
    return {
      proposalId: baseId,
      patchDigest: emptyDigest,
      repositoryId: repository.id,
      repositoryOwner: repository.owner,
      repositoryRepoName: repository.name,
      repositoryName: repoName,
      sourceBranch: repository.branch,
      targetBaseBranch: repository.branch,
      baseCommitSha: scan.commitSha,
      findingId,
      ruleId: finding.ruleId,
      affectedFilePath: safePath,
      affectedFiles: [],
      fileChanges: [],
      startLine: finding.startLine,
      endLine: finding.endLine,
      originalSourceFragment: "// Unsafe path rejected",
      proposedReplacement: "// Unsafe path rejected",
      expectedChange: "Target file path failed repository path safety validation.",
      unifiedDiff: "",
      verificationInstructions: ["Verify the finding path belongs to an eligible repository file."],
      compatibilityLimitations: ["Unsafe file path rejected; no repository modifications permitted."],
      reviewStatus: "UNSUPPORTED",
      proposalLabel: "ILLUSTRATIVE_RECOMMENDATION",
      applicablePatch: false,
      isVerifiedBugFix: false,
      notice: "Unsafe or ineligible target file path rejected. No patch proposal generated.",
      rejectionReason: "Unsafe or ineligible target file path rejected.",
      validationChecks: {
        authorizedRepository: false,
        safePath: false,
        commitPinned: Boolean(scan.commitSha && /^[a-f\d]{40}$/i.test(scan.commitSha)),
        notStale: Boolean(scan.commitSha && scan.commitSha === repository.commitSha),
        fragmentMatchesCommit: false,
        singleFileScoped: false,
        noUnrelatedChanges: false,
        syntaxValid: null,
        secretSafe: true,
      },
    };
  }

  const illustrative = remediationFor(finding, {
    advisoryMetadata: ctx.advisoryFixedVersion
      ? { fixedVersions: [ctx.advisoryFixedVersion], candidateVersion: ctx.advisoryFixedVersion }
      : undefined,
  });

  const makeIllustrativeFallback = (
    reviewStatus: PatchReviewStatus,
    rejectionReason: string,
    overrides: Partial<PatchValidationChecks> = {},
    fragment = illustrative.beforeExample,
    replacement = illustrative.afterExample,
    label: ProposalStatusLabel = "ILLUSTRATIVE_RECOMMENDATION",
    extra: Partial<PatchProposal> = {},
  ): PatchProposal => {
    const emptyDigest = computePatchDigest({
      repositoryId: repository.id,
      owner: repository.owner,
      name: repository.name,
      baseBranch: repository.branch,
      baseCommitSha: scan.commitSha,
      findingId,
      fileChanges: [],
    });
    return {
      proposalId: baseId,
      patchDigest: emptyDigest,
      repositoryId: repository.id,
      repositoryOwner: repository.owner,
      repositoryRepoName: repository.name,
      repositoryName: repoName,
      sourceBranch: repository.branch,
      targetBaseBranch: repository.branch,
      baseCommitSha: scan.commitSha,
      findingId,
      ruleId: finding.ruleId,
      affectedFilePath: safePath,
      affectedFiles: [],
      fileChanges: [],
      startLine: finding.startLine,
      endLine: finding.endLine,
      originalSourceFragment: maskSecrets(fragment),
      proposedReplacement: maskSecrets(replacement),
      expectedChange: illustrative.recommendedSolution,
      unifiedDiff: extra.unifiedDiff ?? illustrative.diff,
      verificationInstructions: illustrative.exactVerificationInstructions,
      compatibilityLimitations: illustrative.compatibilityConsiderations ?? [],
      reviewStatus,
      proposalLabel: label,
      applicablePatch: false,
      isVerifiedBugFix: false,
      notice:
        extra.notice ??
        "Illustrative recommendation only — not a directly applicable or context-validated patch. No repository writes were performed.",
      rejectionReason,
      validationChecks: {
        authorizedRepository: isSafeRepositoryPath(finding.filePath),
        safePath: isSafeRepositoryPath(finding.filePath),
        commitPinned: Boolean(scan.commitSha && /^[a-f\d]{40}$/i.test(scan.commitSha)),
        notStale: Boolean(scan.commitSha && scan.commitSha === repository.commitSha),
        fragmentMatchesCommit: false,
        singleFileScoped: true,
        noUnrelatedChanges: true,
        syntaxValid: null,
        secretSafe: true,
        ...overrides,
      },
      ...extra,
    };
  };

  if (finding.classification === "FALSE_POSITIVE" || finding.classification === "FIXED") {
    return makeIllustrativeFallback(
      "UNSUPPORTED",
      `Finding classification is ${finding.classification}; no patch proposal is required.`,
    );
  }

  if (!scan.commitSha || !/^[a-f\d]{40}$/i.test(scan.commitSha)) {
    return makeIllustrativeFallback(
      "STALE",
      "Scan has no pinned base commit SHA.",
      { commitPinned: false, notStale: false },
    );
  }

  if (scan.commitSha.toLowerCase() !== repository.commitSha.toLowerCase()) {
    return makeIllustrativeFallback(
      "STALE",
      `Proposal is stale: scan commit (${scan.commitSha.slice(0, 10)}) does not match repository head (${repository.commitSha.slice(0, 10)}). Run a fresh scan before proposing a patch.`,
      { notStale: false },
    );
  }

  const treeRes = await github.fetchTreeAtCommit(repository.owner, repository.name, scan.commitSha, signal);
  const treeEntries = treeRes.ok ? treeRes.tree : undefined;
  const repoPaths = treeEntries ? treeEntries.map((t) => t.path) : (scan.inspectedPaths ?? []);

  const fetched = await github.fetchFileAtCommit(
    repository.owner,
    repository.name,
    scan.commitSha,
    finding.filePath,
    ctx.maxFileBytes ?? 256_000,
    signal,
    treeEntries,
  );

  if (!fetched.ok) {
    return makeIllustrativeFallback(
      fetched.code === "UNSAFE_PATH" ? "UNSUPPORTED" : "PENDING_REVIEW",
      fetched.reason,
      { authorizedRepository: fetched.code !== "UNSAFE_PATH" },
    );
  }

  const lines = fetched.content.split(/\r?\n/);
  const effectiveLineCount = fetched.content.endsWith("\n") && lines.at(-1) === "" ? lines.length - 1 : lines.length;

  // Dependency patch proposal with manifest + lockfile consistency enforcement
  if (finding.ruleId === "OSV-DEPENDENCY") {
    const osv = parseOsvContext(finding);
    let manifestContent: string | null = /package\.json$|requirements|pyproject\.toml|Pipfile$/i.test(finding.filePath)
      ? fetched.content
      : null;

    const preliminaryCtx = resolveDependencyContextFromPaths({
      filePath: finding.filePath,
      ecosystem: osv?.ecosystem ?? null,
      packageName: osv?.packageName ?? null,
      currentVersion: osv?.currentVersion ?? null,
      candidateFixedVersion: ctx.advisoryFixedVersion ?? null,
      repoPaths,
      manifestContent,
    });

    if (!manifestContent && preliminaryCtx.manifestPath) {
      const mFetched = await github.fetchFileAtCommit(
        repository.owner,
        repository.name,
        scan.commitSha,
        preliminaryCtx.manifestPath,
        ctx.maxFileBytes ?? 256_000,
        signal,
        treeEntries,
      );
      if (mFetched.ok) manifestContent = mFetched.content;
    }

    const depCtx = resolveDependencyContextFromPaths({
      filePath: finding.filePath,
      ecosystem: osv?.ecosystem ?? null,
      packageName: osv?.packageName ?? null,
      currentVersion: osv?.currentVersion ?? null,
      candidateFixedVersion: ctx.advisoryFixedVersion ?? null,
      repoPaths,
      manifestContent,
    });

    if (depCtx.requiresLockfileRegeneration) {
      // Optionally build an informational manifest-only preview diff if direct dependency in manifest,
      // while explicitly blocking automatic approval because lockfile regeneration is required.
      let previewDiff = "";
      let previewFragment = `${osv?.packageName ?? "package"}@${osv?.currentVersion ?? "unknown"}`;
      let previewReplacement = depCtx.recommendedCommand ?? illustrative.recommendedSolution;
      let startLine = finding.startLine;

      if (depCtx.manifestPath && manifestContent && depCtx.candidateFixedVersion) {
        const mLines = manifestContent.split(/\r?\n/);
        const declLine = findDependencyDeclarationLine(
          depCtx.manifestPath,
          mLines,
          osv?.packageName ?? null,
          osv?.currentVersion ?? null,
        );
        if (declLine !== null) {
          startLine = declLine;
          const origLine = mLines[declLine - 1];
          const cand = proposeLineReplacement("OSV-DEPENDENCY", depCtx.manifestPath, origLine, finding, depCtx.candidateFixedVersion);
          if (cand.replacement && cand.replacement !== origLine) {
            previewFragment = origLine;
            previewReplacement = cand.replacement;
            previewDiff = buildUnifiedDiff(depCtx.manifestPath, declLine, [origLine], [cand.replacement]);
          } else if (cand.replacement === origLine) {
            previewFragment = origLine;
            previewReplacement = `${origLine} (manifest already permits ${depCtx.candidateFixedVersion}; lockfile regeneration required)`;
          }
        }
      }

      return makeIllustrativeFallback(
        "PENDING_REVIEW",
        "Lockfile-backed dependency updates require package-manager execution to regenerate lockfile integrity hashes and dependency resolutions consistently. Automatic patch approval is blocked.",
        { fragmentMatchesCommit: true, syntaxValid: null },
        previewFragment,
        previewReplacement,
        depCtx.candidateFixedVersion ? "UNVALIDATED_PATCH_PROPOSAL" : "ILLUSTRATIVE_RECOMMENDATION",
        {
          startLine,
          endLine: startLine,
          unifiedDiff: previewDiff,
          requiresLockfileRegeneration: true,
          developerApprovalBlocked: true,
          dependencyContext: depCtx,
          notice:
            "Requires developer package-manager execution for lockfile consistency. Never edit lockfiles manually; automatic patch approval is blocked.",
          verificationInstructions: [
            ...depCtx.manualInstructions,
            ...illustrative.exactVerificationInstructions,
          ],
        },
      );
    }

    // Standalone manifest (no lockfile present in repository)
    const declLine = findDependencyDeclarationLine(
      finding.filePath,
      lines,
      osv?.packageName ?? null,
      osv?.currentVersion ?? null,
    );
    if (!declLine) {
      return makeIllustrativeFallback(
        "PENDING_REVIEW",
        `Could not locate exact declaration line for ${osv?.packageName ?? "package"} in ${safePath}.`,
        { fragmentMatchesCommit: false },
        undefined,
        undefined,
        "ILLUSTRATIVE_RECOMMENDATION",
        { dependencyContext: depCtx, requiresLockfileRegeneration: false },
      );
    }
    const origLine = lines[declLine - 1];
    const cand = proposeLineReplacement("OSV-DEPENDENCY", finding.filePath, origLine, finding, ctx.advisoryFixedVersion);
    if (!cand.replacement || !cand.validatedProposal || cand.replacement === origLine) {
      return makeIllustrativeFallback(
        "PENDING_REVIEW",
        cand.replacement === origLine
          ? `Manifest at ${safePath}:${declLine} already specifies ${ctx.advisoryFixedVersion}.`
          : (cand.reason ?? "No advisory-supported fixed version available."),
        { fragmentMatchesCommit: true },
        origLine,
        illustrative.proposedCorrectedCode,
        "ILLUSTRATIVE_RECOMMENDATION",
        { startLine: declLine, endLine: declLine, dependencyContext: depCtx, requiresLockfileRegeneration: false },
      );
    }

    const ctxBefore = declLine > 1 ? [lines[declLine - 2]] : [];
    const ctxAfter = declLine < effectiveLineCount ? [lines[declLine]] : [];
    const unifiedDiff = buildUnifiedDiff(finding.filePath, declLine, [origLine], [cand.replacement], ctxBefore, ctxAfter);
    const validation = validatePatchProposalInputs({
      filePath: finding.filePath,
      baseCommitSha: scan.commitSha,
      currentRepoCommitSha: repository.commitSha,
      originalSource: fetched.content,
      startLine: declLine,
      endLine: declLine,
      proposedReplacement: cand.replacement,
      unifiedDiff,
      ruleId: finding.ruleId,
    });
    if (!validation.valid) {
      return makeIllustrativeFallback(
        validation.checks.notStale ? "UNSUPPORTED" : "STALE",
        validation.reason ?? "Manifest patch validation failed.",
        validation.checks,
        origLine,
        illustrative.proposedCorrectedCode,
        "ILLUSTRATIVE_RECOMMENDATION",
        { dependencyContext: depCtx },
      );
    }

    const label: ProposalStatusLabel = ctx.approvedByAudit
      ? "DEVELOPER_APPROVED_PROPOSAL"
      : "CONTEXT_VALIDATED_PATCH_PROPOSAL";

    const appliedManifest = applyUnifiedDiff(fetched.content, unifiedDiff);
    if (!appliedManifest.ok) {
      return makeIllustrativeFallback(
        "UNSUPPORTED",
        appliedManifest.reason,
        validation.checks,
        origLine,
        illustrative.proposedCorrectedCode,
        "ILLUSTRATIVE_RECOMMENDATION",
        { dependencyContext: depCtx },
      );
    }

    const fileChanges: PatchFileChange[] = [
      {
        filePath: finding.filePath,
        startLine: declLine,
        endLine: declLine,
        originalFragment: origLine,
        proposedReplacement: cand.replacement,
        unifiedDiff,
        expectedChange: cand.expectedChange,
        originalSha256: sha256Hex(fetched.content),
        patchedSha256: sha256Hex(appliedManifest.content),
        mode: fetched.mode,
      },
    ];
    const patchDigest = computePatchDigest({
      repositoryId: repository.id,
      owner: repository.owner,
      name: repository.name,
      baseBranch: repository.branch,
      baseCommitSha: scan.commitSha,
      findingId,
      fileChanges,
    });

    return {
      proposalId: createHash("sha256")
        .update(JSON.stringify([repository.id, scan.commitSha, findingId, unifiedDiff]))
        .digest("hex")
        .slice(0, 16),
      patchDigest,
      repositoryId: repository.id,
      repositoryOwner: repository.owner,
      repositoryRepoName: repository.name,
      repositoryName: repoName,
      sourceBranch: repository.branch,
      targetBaseBranch: repository.branch,
      baseCommitSha: scan.commitSha,
      findingId,
      ruleId: finding.ruleId,
      affectedFilePath: safePath,
      affectedFiles: [safePath],
      fileChanges,
      startLine: declLine,
      endLine: declLine,
      originalSourceFragment: origLine,
      proposedReplacement: cand.replacement,
      expectedChange: cand.expectedChange,
      unifiedDiff,
      verificationInstructions: illustrative.exactVerificationInstructions,
      compatibilityLimitations: [
        "Standalone manifest update only (no lockfile detected). Run package manager install & tests after applying.",
        ...(illustrative.compatibilityConsiderations ?? []),
      ],
      reviewStatus: ctx.approvedByAudit ? "DEVELOPER_APPROVED" : "PENDING_REVIEW",
      proposalLabel: label,
      applicablePatch: true,
      isVerifiedBugFix: false,
      requiresLockfileRegeneration: false,
      developerApprovalBlocked: false,
      approvalValid: Boolean(ctx.approvedByAudit),
      dependencyContext: depCtx,
      notice: ctx.approvedByAudit
        ? "Developer-approved manifest patch proposal. Run tests and rescan at a new commit."
        : "Context-validated standalone manifest patch proposal pinned to this commit. A context-validated proposal is not a verified bug fix; human review and tests are required.",
      validationChecks: validation.checks,
    };
  }

  if (
    !Number.isInteger(finding.startLine) ||
    finding.startLine < 1 ||
    finding.endLine < finding.startLine ||
    finding.endLine > effectiveLineCount
  ) {
    return makeIllustrativeFallback(
      "STALE",
      `Target line range ${finding.startLine}-${finding.endLine} is out of bounds for ${safePath} (${lines.length} lines) at commit ${scan.commitSha.slice(0, 10)}.`,
    );
  }

  const originalFragmentRaw = lines.slice(finding.startLine - 1, finding.endLine).join("\n");
  if (!lineMatchesRule(finding.ruleId, originalFragmentRaw)) {
    return makeIllustrativeFallback(
      "STALE",
      `Pinned source at ${safePath}:${finding.startLine} no longer matches rule ${finding.ruleId}.`,
    );
  }

  const safeFragment = maskSecrets(originalFragmentRaw);
  const candidate = proposeLineReplacement(
    finding.ruleId,
    finding.filePath,
    originalFragmentRaw,
    finding,
    ctx.advisoryFixedVersion,
  );

  if (!candidate.replacement || !candidate.validatedProposal) {
    return makeIllustrativeFallback(
      "PENDING_REVIEW",
      candidate.reason ?? "Automatic replacement is not safe for this finding; manual adaptation is required.",
      { fragmentMatchesCommit: true },
      safeFragment,
      illustrative.proposedCorrectedCode,
      finding.ruleId === "SECRET-CREDENTIAL"
        ? "ILLUSTRATIVE_RECOMMENDATION"
        : "UNVALIDATED_PATCH_PROPOSAL",
    );
  }

  const ctxBefore = finding.startLine > 1 ? [maskSecrets(lines[finding.startLine - 2])] : [];
  const ctxAfter = finding.endLine < effectiveLineCount ? [maskSecrets(lines[finding.endLine])] : [];
  const unifiedDiff = buildUnifiedDiff(
    finding.filePath,
    finding.startLine,
    originalFragmentRaw.split(/\r?\n/),
    candidate.replacement.split(/\r?\n/),
    ctxBefore,
    ctxAfter,
  );

  const validation = validatePatchProposalInputs({
    filePath: finding.filePath,
    baseCommitSha: scan.commitSha,
    currentRepoCommitSha: repository.commitSha,
    originalSource: fetched.content,
    startLine: finding.startLine,
    endLine: finding.endLine,
    proposedReplacement: candidate.replacement,
    unifiedDiff,
    ruleId: finding.ruleId,
  });

  if (!validation.valid) {
    return makeIllustrativeFallback(
      validation.checks.notStale ? "UNSUPPORTED" : "STALE",
      validation.reason ?? "Patch proposal validation failed.",
      validation.checks,
      safeFragment,
      illustrative.proposedCorrectedCode,
    );
  }

  const label: ProposalStatusLabel = ctx.approvedByAudit
    ? "DEVELOPER_APPROVED_PROPOSAL"
    : "CONTEXT_VALIDATED_PATCH_PROPOSAL";

  const appliedSource = applyUnifiedDiff(fetched.content, unifiedDiff);
  if (!appliedSource.ok) {
    return makeIllustrativeFallback(
      "UNSUPPORTED",
      appliedSource.reason,
      validation.checks,
      safeFragment,
      illustrative.proposedCorrectedCode,
    );
  }

  const fileChanges: PatchFileChange[] = [
    {
      filePath: finding.filePath,
      startLine: finding.startLine,
      endLine: finding.endLine,
      originalFragment: safeFragment,
      proposedReplacement: candidate.replacement,
      unifiedDiff,
      expectedChange: candidate.expectedChange,
      originalSha256: sha256Hex(fetched.content),
      patchedSha256: sha256Hex(appliedSource.content),
      mode: fetched.mode,
    },
  ];
  const patchDigest = computePatchDigest({
    repositoryId: repository.id,
    owner: repository.owner,
    name: repository.name,
    baseBranch: repository.branch,
    baseCommitSha: scan.commitSha,
    findingId,
    fileChanges,
  });

  return {
    proposalId: createHash("sha256")
      .update(JSON.stringify([repository.id, scan.commitSha, findingId, unifiedDiff]))
      .digest("hex")
      .slice(0, 16),
    patchDigest,
    repositoryId: repository.id,
    repositoryOwner: repository.owner,
    repositoryRepoName: repository.name,
    repositoryName: repoName,
    sourceBranch: repository.branch,
    targetBaseBranch: repository.branch,
    baseCommitSha: scan.commitSha,
    findingId,
    ruleId: finding.ruleId,
    affectedFilePath: safePath,
    affectedFiles: [safePath],
    fileChanges,
    startLine: finding.startLine,
    endLine: finding.endLine,
    originalSourceFragment: safeFragment,
    proposedReplacement: candidate.replacement,
    expectedChange: candidate.expectedChange,
    unifiedDiff,
    verificationInstructions: illustrative.exactVerificationInstructions,
    compatibilityLimitations: illustrative.compatibilityConsiderations ?? [],
    reviewStatus: ctx.approvedByAudit ? "DEVELOPER_APPROVED" : "PENDING_REVIEW",
    proposalLabel: label,
    applicablePatch: true,
    isVerifiedBugFix: false,
    approvalValid: Boolean(ctx.approvedByAudit),
    notice: ctx.approvedByAudit
      ? "Developer-approved patch proposal (ready for authorized GitHub PR creation). Not yet applied or verified via rescan."
      : "Context-validated patch proposal pinned to this commit. A context-validated proposal is not a verified bug fix; human review and tests are required.",
    validationChecks: validation.checks,
  };
}

export async function validateRegeneratedLockfileProposal(
  ctx: PatchGenerationContext & {
    lockfileContent: string;
    manifestContent?: string;
  },
  github: GithubService,
  signal?: AbortSignal,
): Promise<{ ok: true; proposal: PatchProposal } | { ok: false; reason: string; statusCode?: number }> {
  const { finding, repository, scan, findingId } = ctx;
  if (finding.ruleId !== "OSV-DEPENDENCY") {
    return { ok: false, reason: "Lockfile regeneration applies only to dependency findings.", statusCode: 400 };
  }
  if (!scan.commitSha || !/^[a-f\d]{40}$/i.test(scan.commitSha) || scan.commitSha.toLowerCase() !== repository.commitSha.toLowerCase()) {
    return { ok: false, reason: "Proposal is stale: run a fresh repository scan before submitting regenerated lockfiles.", statusCode: 409 };
  }
  const maxBytes = ctx.maxFileBytes ?? 256_000;
  if (typeof ctx.lockfileContent !== "string" || !ctx.lockfileContent.trim() || Buffer.byteLength(ctx.lockfileContent, "utf8") > maxBytes) {
    return { ok: false, reason: `Regenerated lockfile must be non-empty UTF-8 text within ${maxBytes} bytes.`, statusCode: 400 };
  }
  if (ctx.lockfileContent.includes("\0") || maskSecrets(ctx.lockfileContent) !== ctx.lockfileContent) {
    return { ok: false, reason: "Regenerated lockfile failed safety or secret-redaction checks.", statusCode: 400 };
  }
  if (ctx.manifestContent !== undefined) {
    if (typeof ctx.manifestContent !== "string" || !ctx.manifestContent.trim() || Buffer.byteLength(ctx.manifestContent, "utf8") > maxBytes) {
      return { ok: false, reason: `Regenerated manifest must be non-empty UTF-8 text within ${maxBytes} bytes.`, statusCode: 400 };
    }
    if (ctx.manifestContent.includes("\0") || maskSecrets(ctx.manifestContent) !== ctx.manifestContent) {
      return { ok: false, reason: "Regenerated manifest failed safety or secret-redaction checks.", statusCode: 400 };
    }
  }

  const treeRes = await github.fetchTreeAtCommit(repository.owner, repository.name, scan.commitSha, signal);
  const treeEntries = treeRes.ok ? treeRes.tree : undefined;
  const repoPaths = treeEntries ? treeEntries.map((t) => t.path) : (scan.inspectedPaths ?? []);
  const osv = parseOsvContext(finding);

  const prelim = resolveDependencyContextFromPaths({
    filePath: finding.filePath,
    ecosystem: osv?.ecosystem ?? null,
    packageName: osv?.packageName ?? null,
    currentVersion: osv?.currentVersion ?? null,
    candidateFixedVersion: ctx.advisoryFixedVersion ?? null,
    repoPaths,
  });

  if (!prelim.lockfilePath || !isSafeRepositoryPath(prelim.lockfilePath)) {
    return { ok: false, reason: "No eligible lockfile path could be resolved for this finding.", statusCode: 400 };
  }

  const origLockRes = await github.fetchFileAtCommit(
    repository.owner,
    repository.name,
    scan.commitSha,
    prelim.lockfilePath,
    maxBytes,
    signal,
    treeEntries,
  );
  if (!origLockRes.ok) {
    return { ok: false, reason: origLockRes.reason, statusCode: 409 };
  }

  let origManifestRes: Awaited<ReturnType<GithubService["fetchFileAtCommit"]>> | null = null;
  if (prelim.manifestPath && isSafeRepositoryPath(prelim.manifestPath)) {
    origManifestRes = await github.fetchFileAtCommit(
      repository.owner,
      repository.name,
      scan.commitSha,
      prelim.manifestPath,
      maxBytes,
      signal,
      treeEntries,
    );
  }

  const origParsedLock = parseDependencyFile(prelim.lockfilePath, origLockRes.content);
  const nextParsedLock = parseDependencyFile(prelim.lockfilePath, ctx.lockfileContent);
  if (!nextParsedLock || nextParsedLock.malformed || nextParsedLock.unsupported || nextParsedLock.truncated) {
    return { ok: false, reason: `Submitted lockfile ${prelim.lockfilePath} could not be parsed cleanly or is unsupported.`, statusCode: 400 };
  }

  // Prevent lockfile fabrication or wiping unrelated dependencies into a stub.
  if (origParsedLock && origParsedLock.resolved.length >= 2) {
    if (nextParsedLock.resolved.length < Math.max(1, Math.floor(origParsedLock.resolved.length * 0.5))) {
      return {
        ok: false,
        reason: "Submitted lockfile drops too many existing resolved dependencies; regenerate cleanly with your package manager instead of fabricating a partial lockfile.",
        statusCode: 400,
      };
    }
  }

  const pkgName = osv?.packageName;
  const vulnVer = osv?.currentVersion;
  if (!pkgName) {
    return { ok: false, reason: "Unable to determine target package name for lockfile verification.", statusCode: 400 };
  }

  const resolvedMatches = nextParsedLock.resolved.filter((d) =>
    osv?.ecosystem === "PyPI"
      ? normalizePyName(d.name) === normalizePyName(pkgName)
      : d.name === pkgName,
  );
  if (resolvedMatches.length === 0) {
    return {
      ok: false,
      reason: `Regenerated lockfile does not contain a resolved entry for ${pkgName}.`,
      statusCode: 400,
    };
  }
  if (vulnVer && resolvedMatches.some((d) => d.version === vulnVer)) {
    return {
      ok: false,
      reason: `Regenerated lockfile still resolves vulnerable ${pkgName}@${vulnVer}.`,
      statusCode: 400,
    };
  }
  if (ctx.advisoryFixedVersion && !resolvedMatches.some((d) => compareVersions(d.version, ctx.advisoryFixedVersion!) >= 0)) {
    return {
      ok: false,
      reason: `Regenerated lockfile resolves ${pkgName} (${resolvedMatches.map((d) => d.version).join(", ")}), which does not satisfy advisory candidate ${ctx.advisoryFixedVersion}.`,
      statusCode: 400,
    };
  }

  // Additional package-lock.json integrity hash anti-fabrication check
  if (/package-lock\.json$/i.test(prelim.lockfilePath)) {
    try {
      const origJson = JSON.parse(origLockRes.content);
      const nextJson = JSON.parse(ctx.lockfileContent);
      const origPkgs = Object.values(origJson.packages ?? {}) as any[];
      const origHasIntegrity = origPkgs.some((p) => p && typeof p.integrity === "string" && p.integrity.length > 0);
      if (origHasIntegrity && nextJson.packages && typeof nextJson.packages === "object") {
        const pkgEntries = Object.entries<any>(nextJson.packages).filter(
          ([k, v]) =>
            (k === `node_modules/${pkgName}` || k.endsWith(`/node_modules/${pkgName}`)) &&
            v &&
            typeof v === "object",
        );
        const missingIntegrity = pkgEntries.some(
          ([, v]) =>
            typeof v.integrity !== "string" ||
            !/^sha(?:256|384|512)-[A-Za-z\d+/=]{16,}$/.test(v.integrity),
        );
        if (pkgEntries.length === 0 || missingIntegrity) {
          return {
            ok: false,
            reason: "Regenerated package-lock.json is missing valid package integrity hashes; never fabricate lockfile entries manually.",
            statusCode: 400,
          };
        }
      }
    } catch {
      return { ok: false, reason: "Invalid package-lock.json JSON structure.", statusCode: 400 };
    }
  }

  if (ctx.lockfileContent === origLockRes.content) {
    return { ok: false, reason: "Submitted lockfile is identical to the pinned commit lockfile.", statusCode: 400 };
  }

  const fileChanges: PatchFileChange[] = [];
  if (ctx.manifestContent !== undefined && prelim.manifestPath && origManifestRes?.ok) {
    const manifestSyntax = validatePatchedSyntax(prelim.manifestPath, ctx.manifestContent);
    const parsedManifest = parseDependencyFile(prelim.manifestPath, ctx.manifestContent);
    if (manifestSyntax === false || !parsedManifest || parsedManifest.malformed || parsedManifest.unsupported) {
      return { ok: false, reason: `Submitted manifest ${prelim.manifestPath} failed syntax or dependency format validation.`, statusCode: 400 };
    }
    if (ctx.manifestContent !== origManifestRes.content) {
      const mDiff = buildMinimalUnifiedDiffFromFiles(prelim.manifestPath, origManifestRes.content, ctx.manifestContent);
      const roundTripM = applyUnifiedDiff(origManifestRes.content, mDiff);
      if (!roundTripM.ok || roundTripM.content !== ctx.manifestContent) {
        return { ok: false, reason: "Unable to verify deterministic unified diff for submitted manifest.", statusCode: 400 };
      }
      fileChanges.push({
        filePath: prelim.manifestPath,
        startLine: 1,
        endLine: 1,
        originalFragment: `${pkgName}@${vulnVer ?? "unknown"}`,
        proposedReplacement: `${pkgName}@${resolvedMatches[0].version}`,
        unifiedDiff: mDiff,
        expectedChange: `Update manifest declaration for ${pkgName}.`,
        originalSha256: sha256Hex(origManifestRes.content),
        patchedSha256: sha256Hex(ctx.manifestContent),
        mode: origManifestRes.mode,
      });
    }
  }

  const lDiff = buildMinimalUnifiedDiffFromFiles(prelim.lockfilePath, origLockRes.content, ctx.lockfileContent);
  const roundTripL = applyUnifiedDiff(origLockRes.content, lDiff);
  if (!roundTripL.ok || roundTripL.content !== ctx.lockfileContent) {
    return { ok: false, reason: "Unable to verify deterministic unified diff for submitted lockfile.", statusCode: 400 };
  }
  fileChanges.push({
    filePath: prelim.lockfilePath,
    startLine: 1,
    endLine: 1,
    originalFragment: `${pkgName}@${vulnVer ?? "unknown"}`,
    proposedReplacement: `${pkgName}@${resolvedMatches.map((d) => d.version).join(", ")}`,
    unifiedDiff: lDiff,
    expectedChange: `Update lockfile resolution for ${pkgName} to ${resolvedMatches.map((d) => d.version).join(", ")}.`,
    originalSha256: sha256Hex(origLockRes.content),
    patchedSha256: sha256Hex(ctx.lockfileContent),
    mode: origLockRes.mode,
  });

  const combinedDiff = fileChanges.map((c) => c.unifiedDiff).join("\n\n");
  if (Buffer.byteLength(combinedDiff, "utf8") > 512_000) {
    return { ok: false, reason: "Regenerated lockfile diff exceeds the 512 KB patch size safety limit.", statusCode: 400 };
  }

  const depCtx = resolveDependencyContextFromPaths({
    filePath: finding.filePath,
    ecosystem: osv?.ecosystem ?? null,
    packageName: osv?.packageName ?? null,
    currentVersion: osv?.currentVersion ?? null,
    candidateFixedVersion: ctx.advisoryFixedVersion ?? null,
    repoPaths,
    manifestContent: ctx.manifestContent ?? (origManifestRes?.ok ? origManifestRes.content : null),
  });
  const illustrative = remediationFor(finding, {
    advisoryMetadata: ctx.advisoryFixedVersion
      ? { fixedVersions: [ctx.advisoryFixedVersion], candidateVersion: ctx.advisoryFixedVersion }
      : undefined,
  });

  const patchDigest = computePatchDigest({
    repositoryId: repository.id,
    owner: repository.owner,
    name: repository.name,
    baseBranch: repository.branch,
    baseCommitSha: scan.commitSha,
    findingId,
    fileChanges,
  });

  const affectedFiles = fileChanges.map((c) => c.filePath);
  const proposal: PatchProposal = {
    proposalId: createHash("sha256")
      .update(JSON.stringify([repository.id, scan.commitSha, findingId, patchDigest]))
      .digest("hex")
      .slice(0, 16),
    patchDigest,
    repositoryId: repository.id,
    repositoryOwner: repository.owner,
    repositoryRepoName: repository.name,
    repositoryName: `${repository.owner}/${repository.name}`,
    sourceBranch: repository.branch,
    targetBaseBranch: repository.branch,
    baseCommitSha: scan.commitSha,
    findingId,
    ruleId: finding.ruleId,
    affectedFilePath: prelim.lockfilePath,
    affectedFiles,
    fileChanges,
    startLine: 1,
    endLine: 1,
    originalSourceFragment: `${pkgName}@${vulnVer ?? "unknown"}`,
    proposedReplacement: `${pkgName}@${resolvedMatches[0].version}`,
    expectedChange: `Validated developer-regenerated dependency update for ${pkgName} -> ${resolvedMatches.map((d) => d.version).join(", ")}.`,
    unifiedDiff: combinedDiff,
    verificationInstructions: [
      ...depCtx.manualInstructions,
      ...illustrative.exactVerificationInstructions,
    ],
    compatibilityLimitations: [
      ...(illustrative.compatibilityConsiderations ?? []),
      "Developer-regenerated manifest/lockfile changes must be verified with CI, build, and tests before merging.",
    ],
    reviewStatus: "PENDING_REVIEW",
    proposalLabel: "CONTEXT_VALIDATED_PATCH_PROPOSAL",
    applicablePatch: true,
    isVerifiedBugFix: false,
    requiresLockfileRegeneration: true,
    lockfileRegenerationValidated: true,
    developerApprovalBlocked: false,
    approvalValid: false,
    dependencyContext: depCtx,
    notice:
      "Developer-regenerated manifest and lockfile diff validated for package resolution and integrity structure. Review the diff and approve before creating a GitHub pull request.",
    validationChecks: {
      authorizedRepository: true,
      safePath: affectedFiles.every((p) => isSafeRepositoryPath(p)),
      commitPinned: true,
      notStale: true,
      fragmentMatchesCommit: true,
      singleFileScoped: fileChanges.length === 1,
      noUnrelatedChanges: true,
      syntaxValid: true,
      secretSafe: true,
    },
  };

  return { ok: true, proposal };
}
