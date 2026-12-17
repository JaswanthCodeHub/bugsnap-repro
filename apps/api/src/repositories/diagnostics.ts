export type CoverageReasonCategory =
  | "FILE_INSPECTION"
  | "STATIC_ANALYSIS"
  | "DEPENDENCY_ANALYSIS"
  | "VULNERABILITY_LOOKUP";

export interface CoverageReason {
  code: string;
  category: CoverageReasonCategory;
  message: string;
}

export interface UnresolvedDependencySample {
  filePath: string;
  name: string;
  spec: string;
  ecosystem: "npm" | "PyPI";
  reason: string;
}

export interface OversizedFileSample {
  filePath: string;
  sizeBytes: number;
}

export interface CoverageLimitationGuidance {
  code: string;
  category: CoverageReasonCategory;
  title: string;
  summary: string;
  whyLimited: string;
  affectedItems: string[];
  configuredLimit?: string;
  recommendedActions: string[];
  scannerConfigOptions: string[];
  canEstablishAbsence: false;
}

export interface CoverageDiagnostics {
  fileInspection: {
    eligible: number;
    inspected: number;
    skipped: number;
    oversizedFiles: number;
    oversizedSamples?: OversizedFileSample[];
    maxFileBytes?: number;
    sensitiveExcluded: number;
    binaryOrEncodingSkipped: number;
    truncatedByTreeLimit: boolean;
    truncatedByFileLimit: boolean;
    truncatedByByteLimit: boolean;
    complete: boolean;
  };
  staticAnalysis: {
    complete: boolean;
    oversizedLineFiles: number;
    oversizedLinePaths?: string[];
    truncatedByFindingLimit: boolean;
    disabledRules: string[];
  };
  dependencyAnalysis: {
    supportedManifests: number;
    unsupportedManifests: number;
    malformedManifests: number;
    resolvedPackages: number;
    unresolvedDependencies: number;
    workspaceLinks: number;
    manifestPaths: string[];
    unsupportedPaths: string[];
    unresolvedSamples: UnresolvedDependencySample[];
    truncatedByPackageLimit: boolean;
    complete: boolean;
  };
  vulnerabilityLookup: {
    enabled: boolean;
    queriedPackages: number;
    succeededPackages: number;
    failedPackages: number;
    requestsAttempted: number;
    requestsSucceeded: number;
    requestsFailed: number;
    truncatedByRequestLimit: boolean;
    rateLimited: boolean;
    timedOut: boolean;
    complete: boolean;
  };
  overall: {
    complete: boolean;
    reasons: CoverageReason[];
  };
}

export function remediateCoverageDiagnostics(
  diag: CoverageDiagnostics | null | undefined,
): CoverageLimitationGuidance[] {
  if (!diag || diag.overall.complete) return [];
  const guides: CoverageLimitationGuidance[] = [];

  for (const reason of diag.overall.reasons) {
    switch (reason.code) {
      case "OVERSIZED_FILES": {
        const limit = diag.fileInspection.maxFileBytes;
        const limitText = limit ? `${limit.toLocaleString()} bytes` : "the configured per-file byte limit";
        const affectedItems = (diag.fileInspection.oversizedSamples ?? []).map(
          (s) => `${s.filePath} (${s.sizeBytes.toLocaleString()} bytes)`,
        );
        guides.push({
          code: reason.code,
          category: reason.category,
          title: "Files exceeded per-file inspection size limit",
          summary: reason.message,
          whyLimited: `The scanner enforces a bounded per-file byte limit (${limitText}) to prevent memory exhaustion and AST parser timeouts on bundled or generated assets.`,
          affectedItems: affectedItems.length
            ? affectedItems
            : [`${diag.fileInspection.oversizedFiles} eligible file(s) exceeded ${limitText} (paths not recorded in older scan metadata).`],
          configuredLimit: limitText,
          recommendedActions: [
            "Review whether oversized files are generated bundles, lockfiles, or large data fixtures that should be moved to an excluded build directory or named *.min.* / *.generated.*.",
            "Split large monolithic source modules into smaller focused files so static analysis covers them reliably.",
            "Inspect oversized source files manually if they contain security-sensitive business logic.",
          ],
          scannerConfigOptions: [
            "Increase SCAN_MAX_FILE_BYTES up to the safe upper bound (1,000,000 bytes) if legitimate source files exceed 256,000 bytes.",
          ],
          canEstablishAbsence: false,
        });
        break;
      }

      case "OVERSIZED_SOURCE_LINES": {
        const paths = diag.staticAnalysis.oversizedLinePaths ?? [];
        guides.push({
          code: reason.code,
          category: reason.category,
          title: "Oversized source lines limited contextual analysis",
          summary: reason.message,
          whyLimited:
            "Lines exceeding 4,096 characters (common in minified bundles, inline SVG/base64 blobs, or unformatted generated code) exceed bounded line-level credential context matching.",
          affectedItems: paths.length
            ? paths
            : [`${diag.staticAnalysis.oversizedLineFiles} file(s) contained lines > 4,096 characters.`],
          configuredLimit: "4,096 characters per line",
          recommendedActions: [
            "Run a code formatter (e.g., Prettier or Black) on hand-written source files so statements wrap cleanly.",
            "Ensure compiled or minified artifacts use standard build directories (`dist/`, `build/`) or `.min.` naming so they do not pollute source coverage.",
            "Review any inline large data strings manually for embedded credentials or unsafe constructs.",
          ],
          scannerConfigOptions: [
            "Line-length bounds are fixed for ReDoS and memory safety; format or separate generated assets to restore complete line coverage.",
          ],
          canEstablishAbsence: false,
        });
        break;
      }

      case "UNRESOLVED_DEPENDENCY_RANGES": {
        const samples = diag.dependencyAnalysis.unresolvedSamples ?? [];
        const affectedItems = samples.map(
          (u) => `${u.filePath}: ${u.name} (${u.spec}) — ${u.reason}`,
        );
        guides.push({
          code: reason.code,
          category: reason.category,
          title: "Unresolved dependency ranges prevent advisory matching",
          summary: reason.message,
          whyLimited:
            "Vulnerability databases (OSV) require exact resolved package versions. Floating semver ranges (^, ~, >=), git URLs, or manifests without a committed lockfile cannot be deterministically matched to advisories.",
          affectedItems: affectedItems.length
            ? affectedItems
            : [`${diag.dependencyAnalysis.unresolvedDependencies} declaration(s) across ${diag.dependencyAnalysis.manifestPaths.join(", ") || "manifests"}.`],
          recommendedActions: [
            "Generate and commit a deterministic lockfile alongside your manifest (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`, or `Pipfile.lock`).",
            "For Python `requirements.txt` without a lockfile, pin exact versions using `package==x.y.z` (e.g., via `pip-compile` or `uv pip compile`).",
            "Rerun the repository scan after committing the lockfile so every dependency resolves to an exact version.",
          ],
          scannerConfigOptions: [
            "Ensure lockfiles are not excluded by `.gitignore` or placed inside excluded `dist/`/`vendor/` directories.",
          ],
          canEstablishAbsence: false,
        });
        break;
      }

      case "OSV_LOOKUP_FAILED":
      case "OSV_RATE_LIMITED":
      case "OSV_TIMEOUT":
      case "OSV_REQUEST_LIMIT_REACHED": {
        const v = diag.vulnerabilityLookup;
        const canRetry = reason.code !== "OSV_REQUEST_LIMIT_REACHED";
        guides.push({
          code: reason.code,
          category: reason.category,
          title:
            reason.code === "OSV_REQUEST_LIMIT_REACHED"
              ? "OSV batch request cap reached before checking all packages"
              : "OSV vulnerability lookup did not complete for all packages",
          summary: reason.message,
          whyLimited:
            "Failed, timed-out, rate-limited, or truncated OSV lookups cannot establish that unchecked packages are free of known vulnerabilities.",
          affectedItems: [
            `${v.failedPackages} of ${v.queriedPackages} resolved package(s) unchecked (${v.requestsFailed}/${v.requestsAttempted} OSV requests failed).`,
          ],
          configuredLimit: `${v.requestsAttempted} OSV batch requests attempted`,
          recommendedActions: [
            canRetry
              ? "Retry the scan shortly; transient OSV outages, timeouts, and rate limits typically clear on retry."
              : "Increase the bounded OSV request limit or split oversized monorepo dependency trees if needed.",
            "Treat unchecked packages as unknown risk rather than safe until a scan achieves `vulnerabilityLookup.complete = true`.",
          ],
          scannerConfigOptions: [
            "SCAN_MAX_OSV_REQUESTS can be raised within bounded limits (up to 50 batch requests of 100 packages each).",
          ],
          canEstablishAbsence: false,
        });
        break;
      }

      case "FILE_LIMIT_REACHED":
      case "BYTE_LIMIT_REACHED":
      case "TREE_TRUNCATED": {
        guides.push({
          code: reason.code,
          category: reason.category,
          title: "Repository size exceeded bounded scan limits",
          summary: reason.message,
          whyLimited:
            "Repository inspection stops at configured file count, byte count, or GitHub tree API limits to preserve worker stability.",
          affectedItems: [
            `${diag.fileInspection.inspected} of ${diag.fileInspection.eligible} eligible files inspected.`,
          ],
          recommendedActions: [
            "Ensure build artifacts, vendored libraries, and large assets reside in standard excluded folders (`dist/`, `build/`, `vendor/`, `generated/`).",
            "Manually inspect uncovered files or increase bounded scanner limits where appropriate.",
          ],
          scannerConfigOptions: [
            "SCAN_MAX_FILES (up to 1,000) and SCAN_MAX_TOTAL_BYTES (up to 25,000,000 bytes) are configurable within safe bounds.",
          ],
          canEstablishAbsence: false,
        });
        break;
      }

      case "SENSITIVE_PATHS_EXCLUDED": {
        guides.push({
          code: reason.code,
          category: reason.category,
          title: "Credential-bearing file paths excluded",
          summary: reason.message,
          whyLimited:
            "Paths containing recognized secret patterns are excluded from inspection and persistence so credentials embedded in filenames are never stored.",
          affectedItems: [
            `${diag.fileInspection.sensitiveExcluded} path(s) excluded for secret safety.`,
          ],
          recommendedActions: [
            "Rename files so credentials or tokens do not appear in file or directory names.",
            "Rotate any credential that appeared in a committed file path.",
          ],
          scannerConfigOptions: [],
          canEstablishAbsence: false,
        });
        break;
      }

      default: {
        guides.push({
          code: reason.code,
          category: reason.category,
          title: `Coverage limitation: ${reason.code}`,
          summary: reason.message,
          whyLimited: "Scanner coverage was constrained for this category; uninspected items remain unverified.",
          affectedItems: [],
          recommendedActions: [
            "Review the scan warnings and diagnostics details before treating missing findings as absence of risk.",
          ],
          scannerConfigOptions: [],
          canEstablishAbsence: false,
        });
        break;
      }
    }
  }

  return guides;
}

export function extractCoverageDiagnostics(scan: { githubStatus?: unknown } | null | undefined): CoverageDiagnostics | null {
  const raw = scan?.githubStatus;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const diag = (raw as Record<string, unknown>).coverageDiagnostics;
  if (!diag || typeof diag !== "object" || Array.isArray(diag)) return null;
  return diag as CoverageDiagnostics;
}
