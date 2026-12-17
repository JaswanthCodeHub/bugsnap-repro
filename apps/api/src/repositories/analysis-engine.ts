import { maskSecrets, type Finding } from "./analysis.js";
import type { Classification } from "./detection.js";
import { RULES } from "./rules.js";

export type EvidenceConfidence = "LOW" | "MEDIUM" | "HIGH";
export type FindingSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface RootCauseEpistemicBreakdown {
  confirmedEvidence: string[];
  detectorInference: string[];
  aiHypotheses: string[];
  unknownInformation: string[];
}

export interface RootCauseAnalysis {
  findingTitle: string;
  findingCategory: string;
  ruleId: string;
  severity: FindingSeverity;
  evidenceConfidence: EvidenceConfidence;
  classificationStatus: Classification;
  repositoryName: string;
  scannedBranch: string;
  sourceCommitSha: string | null;
  affectedFilePath: string;
  lineRange: { start: number; end: number } | null;
  relevantCodeEvidence: string;
  whyDetected: string;
  probableRootCause: string;
  potentialImpact: string;
  preconditions: string[];
  recommendedDeveloperAction: string;
  verificationRequirements: string[];
  analysisConfidence: EvidenceConfidence;
  evidenceSufficient: boolean;
  knownLimitations: string[];
  epistemicBreakdown: RootCauseEpistemicBreakdown;
}

export interface AnalysisContext {
  repositoryName?: string;
  scannedBranch?: string;
  sourceCommitSha?: string | null;
  aiHypotheses?: string[];
  advisoryMetadata?: {
    advisoryId?: string;
    ecosystem?: "npm" | "PyPI" | null;
    packageName?: string;
    currentVersion?: string;
    fixedVersions?: string[];
    candidateVersion?: string | null;
    severityLevel?: string;
    cvssScore?: number | null;
    summary?: string | null;
    withdrawn?: string | null;
    preconditions?: string[];
  };
}

export function inferEcosystemFromPath(filePath: string): "npm" | "PyPI" | null {
  if (/(?:^|\/)(?:package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock)$/i.test(filePath)) return "npm";
  if (/(?:^|\/)(?:requirements(?:[-_.][a-z\d_-]+)?\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile(?:\.lock)?)$/i.test(filePath)) {
    return "PyPI";
  }
  return null;
}

export function parseOsvContext(
  finding: Pick<Finding, "ruleId" | "title" | "evidence" | "references"> & {
    description?: string;
    filePath?: string;
  },
) {
  if (finding.ruleId !== "OSV-DEPENDENCY") return null;
  const titleMatch = finding.title.match(/^([A-Z\d-]+):\s*(.+)$/i);
  const advisoryId = titleMatch?.[1] ?? finding.references?.[0]?.split("/").at(-1) ?? null;
  const packageName = titleMatch?.[2]?.trim() ?? null;
  const versionMatch = finding.evidence.match(/exact version\s+([^\s,]+)/i);
  const currentVersion = versionMatch?.[1] ?? null;
  const ecoMatch = finding.description?.match(/\((npm|PyPI)\)\s+as affected/i);
  const ecosystem =
    ecoMatch?.[1] === "PyPI" || ecoMatch?.[1] === "npm"
      ? (ecoMatch[1] as "npm" | "PyPI")
      : finding.filePath
        ? inferEcosystemFromPath(finding.filePath)
        : null;
  const advisoryUrl = finding.references?.find((r) => r.startsWith("https://osv.dev/vulnerability/")) ?? null;
  return { advisoryId, ecosystem, packageName, currentVersion, advisoryUrl };
}

export function buildRootCauseAnalysis(
  rawFinding: Readonly<Finding>,
  context: AnalysisContext = {},
): RootCauseAnalysis {
  const rule = RULES.find((r) => r.id === rawFinding.ruleId);
  const safeFilePath = maskSecrets(rawFinding.filePath || "");
  const safeEvidence = maskSecrets(rawFinding.evidence || "").trim();
  const hasLineRange =
    Number.isInteger(rawFinding.startLine) &&
    rawFinding.startLine > 0 &&
    Number.isInteger(rawFinding.endLine) &&
    rawFinding.endLine >= rawFinding.startLine;

  const lineRange = hasLineRange
    ? { start: rawFinding.startLine, end: rawFinding.endLine }
    : null;

  const hasUsableEvidence =
    Boolean(safeFilePath) &&
    Boolean(safeEvidence) &&
    !/unavailable|missing/i.test(safeEvidence) &&
    hasLineRange;

  const category = rawFinding.category ?? rule?.category ?? "SECURITY";
  const classificationStatus: Classification = rawFinding.classification ?? "NEEDS_REVIEW";
  const repositoryName = context.repositoryName?.trim() || "Unknown repository";
  const scannedBranch = context.scannedBranch?.trim() || "Unknown branch";
  const sourceCommitSha = context.sourceCommitSha?.trim() || null;

  const confirmedEvidence: string[] = [
    `Rule ${rawFinding.ruleId} (${category}) matched in ${safeFilePath || "unknown path"}${lineRange ? ` at lines ${lineRange.start}-${lineRange.end}` : ""}.`,
  ];
  if (sourceCommitSha) {
    confirmedEvidence.push(`Pinned scan commit: ${sourceCommitSha}.`);
  }
  if (rawFinding.evidenceQuality) {
    confirmedEvidence.push(`Detector evidence quality: ${rawFinding.evidenceQuality}.`);
  }

  const detectorInference: string[] = [];
  const unknownInformation: string[] = [];
  const preconditions: string[] = [];
  const verificationRequirements: string[] = [];
  const knownLimitations: string[] = [
    "Static pattern and AST matching do not perform inter-procedural taint analysis or runtime execution.",
    "Evidence confidence reflects detector match quality, not confirmed exploitability.",
  ];

  let whyDetected = rule?.description ?? "A static detection rule matched this location.";
  let probableRootCause = "Insufficient context to determine exact root cause without inspecting the pinned source file.";
  let potentialImpact = "Potential security or reliability exposure depending on runtime reachability and trust boundaries.";
  let recommendedDeveloperAction = rule?.fix ?? rawFinding.suggestedFix ?? "Inspect the source location and apply a reviewed remediation.";
  let analysisConfidence: EvidenceConfidence = rawFinding.confidence;

  switch (rawFinding.ruleId) {
    case "SECRET-CREDENTIAL": {
      const quality = rawFinding.evidenceQuality ?? "PATTERN";
      whyDetected =
        quality === "CREDENTIAL_FORMAT"
          ? "A recognized credential token format (e.g., provider prefix or private key header) was matched in source or configuration."
          : quality === "HIGH_ENTROPY"
            ? "An assignment to a sensitive identifier name contained a high-entropy literal outside recognized template placeholders."
            : "A sensitive identifier assignment matched a non-placeholder literal value.";
      probableRootCause =
        "A credential or secret-like string was committed directly into source or configuration instead of being injected at runtime from a secret manager or environment variable.";
      potentialImpact =
        "If the credential is active and tied to an accessible environment, unauthorized actors with repository or build artifact access could authenticate as the associated service or account.";
      preconditions.push(
        "The matched string must be an active, non-revoked credential rather than a benign test or stale fixture.",
        "An attacker or unauthorized user must have read access to the repository, history, or packaged artifact.",
      );
      recommendedDeveloperAction =
        "Verify whether the credential is real. If real, revoke and rotate it immediately, move configuration to a server-side secret manager or environment variable, and audit git history.";
      verificationRequirements.push(
        "Confirm whether the secret was ever active in external provider audit logs.",
        "Verify the replacement reads from runtime configuration without hardcoded defaults.",
        "Run a comparable rescan on a new commit after replacing the literal (and scrub history if required by policy).",
      );
      unknownInformation.push(
        "Whether the detected credential is currently active, revoked, or a synthetic test value (validity is never tested).",
        "Scope of permissions granted to the credential if active.",
      );
      knownLimitations.push("Secret values are deliberately omitted and masked from persisted findings and analysis outputs.");
      break;
    }

    case "JS-DYNAMIC-EVAL": {
      whyDetected =
        "TypeScript AST inspection identified a direct call or constructor invocation of `eval` or `Function` outside comments and string literals.";
      probableRootCause =
        "Dynamic code evaluation was used instead of structured parsing, static dispatch, or declarative configuration.";
      potentialImpact =
        "If attacker-controlled or untrusted data reaches the evaluated argument, arbitrary JavaScript code execution may occur in the host runtime or browser context.";
      preconditions.push(
        "Untrusted or user-controlled input must flow into the `eval`/`Function` argument without strict validation.",
        "Runtime CSP or sandboxing must permit dynamic code evaluation.",
      );
      recommendedDeveloperAction =
        "Inspect the call site at the pinned commit. Replace `eval`/`Function` with `JSON.parse`, an explicit lookup map, or a safe parser if dynamic evaluation is unnecessary.";
      verificationRequirements.push(
        "Trace all callers and arguments feeding the dynamic evaluation call.",
        "Add unit tests with malformed and malicious payloads to confirm safe rejection.",
        "Verify comparable rescan at a new commit confirms absence of the AST call.",
      );
      unknownInformation.push(
        "Whether any untrusted input can reach this call site (no inter-procedural data-flow proof).",
        "Whether the runtime enforces strict Content-Security-Policy blocking `unsafe-eval`.",
      );
      break;
    }

    case "JS-HTML-SINK": {
      whyDetected =
        "TypeScript AST inspection detected a dynamic `innerHTML` assignment or React `dangerouslySetInnerHTML` attribute.";
      probableRootCause =
        "HTML content is being injected directly into the DOM rather than rendered as plain text or sanitized through an allowlisted HTML sanitizer.";
      potentialImpact =
        "If unsanitized user-controlled strings reach this HTML sink, Cross-Site Scripting (XSS) can allow arbitrary script execution in users' browsers.";
      preconditions.push(
        "Untrusted or user-supplied data must reach the sink without contextual HTML escaping or robust sanitization (e.g., DOMPurify).",
      );
      recommendedDeveloperAction =
        "Use `textContent` or standard React JSX text interpolation when plain text is intended. If rich HTML is required, sanitize with a reviewed sanitizer and restrict allowed tags/attributes.";
      verificationRequirements.push(
        "Trace the origin of the assigned HTML value.",
        "Test XSS payloads such as `<img src=x onerror=alert(1)>` in automated tests to confirm inert rendering or sanitization.",
        "Rescan on a new commit once updated.",
      );
      unknownInformation.push(
        "Whether upstream sanitization (such as DOMPurify) already cleans the input before this sink.",
        "Whether the content originates exclusively from trusted static templates.",
      );
      break;
    }

    case "JS-SHELL-EXEC": {
      whyDetected =
        "TypeScript AST inspection resolved an imported or required `exec` or `execSync` call from `node:child_process` (`RegExp.exec` excluded).";
      probableRootCause =
        "A shell-spawning child process API is invoked, which passes a command string through an OS shell interpreter.";
      potentialImpact =
        "If unvalidated or improperly escaped input is interpolated into the command string, OS command injection can execute arbitrary system commands with the process's privileges.";
      preconditions.push(
        "Dynamic or untrusted input must be concatenated or interpolated into the command string.",
      );
      recommendedDeveloperAction =
        "Replace `exec`/`execSync` with `execFile` or `spawn` using a fixed executable path, an explicit array of validated arguments, and `shell: false`.";
      verificationRequirements.push(
        "Inspect all arguments passed to the child process call.",
        "Verify shell metacharacters (e.g. `;`, `|`, `$()`) are rejected or passed safely as literal arguments.",
        "Run integration tests and rescan at a new commit.",
      );
      unknownInformation.push(
        "Whether the command string is purely constant or incorporates untrusted inputs.",
        "Runtime privilege level and OS environment of the executing process.",
      );
      break;
    }

    case "PY-SHELL-TRUE": {
      whyDetected =
        "Static line scanning detected `shell=True` in a Python file outside comments.";
      probableRootCause =
        "A Python `subprocess` call explicitly enables shell interpretation (`shell=True`), delegating argument parsing to the system shell.";
      potentialImpact =
        "If external or unvalidated input is included in the command, OS command injection can occur.";
      preconditions.push(
        "A command string containing untrusted or dynamically constructed values must be passed while `shell=True` is active.",
      );
      recommendedDeveloperAction =
        "Pass an argument list (`list[str]`) to `subprocess.run` / `Popen` with `shell=False` and validate every argument against an allowlist.";
      verificationRequirements.push(
        "Inspect the full `subprocess` call in the Python source file.",
        "Add pytest tests verifying argument handling with shell metacharacters.",
        "Rescan at a new commit after refactoring.",
      );
      unknownInformation.push(
        "Whether the command argument is a fixed literal or dynamically constructed from external input.",
      );
      break;
    }

    case "TLS-VERIFY-DISABLED": {
      whyDetected =
        "Static/AST analysis detected explicit disabling of TLS certificate verification (`rejectUnauthorized: false`, `verify=False`, or `NODE_TLS_REJECT_UNAUTHORIZED=0`).";
      probableRootCause =
        "TLS certificate validation was explicitly bypassed, commonly introduced as a temporary workaround for self-signed or misconfigured certificates.";
      potentialImpact =
        "An active network attacker on the path (MitM) can intercept or tamper with encrypted traffic without failing certificate validation.";
      preconditions.push(
        "This configuration must be active in a non-isolated or production network path where traffic integrity/confidentiality matters.",
      );
      recommendedDeveloperAction =
        "Re-enable certificate verification (`rejectUnauthorized: true` / `verify=True`) and configure the proper trusted CA bundle for internal or development certificates.";
      verificationRequirements.push(
        "Confirm trusted CA certificates are installed/configured where needed.",
        "Verify invalid or self-signed untrusted certificates are rejected in test assertions.",
        "Rescan at a new commit.",
      );
      unknownInformation.push(
        "Whether this configuration is restricted to local development/test scripts or reachable in production.",
      );
      break;
    }

    case "OSV-DEPENDENCY": {
      const osv = parseOsvContext(rawFinding);
      const pkg = context.advisoryMetadata?.packageName ?? osv?.packageName ?? "the declared package";
      const ver = context.advisoryMetadata?.currentVersion ?? osv?.currentVersion;
      const advId = context.advisoryMetadata?.advisoryId ?? osv?.advisoryId ?? "the linked OSV advisory";
      const sevLevel = context.advisoryMetadata?.severityLevel;
      const cvssScore = context.advisoryMetadata?.cvssScore;
      const candidateVersion =
        context.advisoryMetadata?.candidateVersion ?? context.advisoryMetadata?.fixedVersions?.[0] ?? null;
      const advSummary = context.advisoryMetadata?.summary;

      if (advId) confirmedEvidence.push(`Matched OSV advisory identifier: ${advId}.`);
      if (pkg && ver) confirmedEvidence.push(`Resolved exact package version: ${pkg}@${ver}.`);
      if (sevLevel && sevLevel !== "UNKNOWN") {
        confirmedEvidence.push(
          `Advisory severity: ${sevLevel}${cvssScore !== null && cvssScore !== undefined ? ` (CVSS ${cvssScore})` : ""}.`,
        );
      }
      if (context.advisoryMetadata?.withdrawn) {
        confirmedEvidence.push(`Advisory withdrawn timestamp: ${context.advisoryMetadata.withdrawn}.`);
      }

      whyDetected =
        `Exact dependency resolution matched ${pkg}${ver ? `@${ver}` : ""} against OSV vulnerability advisory ${advId}.`;
      probableRootCause = advSummary
        ? `${advSummary} (Manifest/lockfile pins ${pkg}${ver ? `@${ver}` : ""} inside the affected range.)`
        : "The project's manifest or lockfile pins a dependency version listed within the affected version range of a published security advisory.";
      potentialImpact =
        sevLevel && sevLevel !== "UNKNOWN"
          ? `OSV advisory reports ${sevLevel} severity${cvssScore !== null && cvssScore !== undefined ? ` (CVSS ${cvssScore})` : ""}. Actual application exposure depends on whether the vulnerable package code path is reachable.`
          : "Application exposure depends on whether the vulnerable package code path is reachable and what exploit preconditions apply in the advisory.";

      if (context.advisoryMetadata?.preconditions?.length) {
        preconditions.push(...context.advisoryMetadata.preconditions);
      } else {
        preconditions.push(
          "The vulnerable module or function described in the advisory must be loaded or invoked in your runtime path.",
          "Advisory-specific preconditions (input shape, configuration, platform) must hold.",
        );
      }

      recommendedDeveloperAction = candidateVersion
        ? `Advisory-supported candidate version ${candidateVersion} resolves the matched advisory range(s) for ${pkg}. Verify dependency compatibility, regenerate your lockfile cleanly via the package manager if applicable, and run regression tests.`
        : `Review advisory ${advId} at ${osv?.advisoryUrl ?? "https://osv.dev/"} to confirm severity, affected symbols, and any published fixed version or mitigation before modifying dependencies.`;

      verificationRequirements.push(
        "Verify whether the affected module or API in " + pkg + " is reachable in this repository.",
        "Confirm lockfile consistency after upgrading via your package manager (`npm install`, `pnpm update`, `poetry update`, etc.).",
        "Run full build, typecheck, and regression test suites, then rescan at the new commit.",
      );
      unknownInformation.push(
        "Whether the vulnerable function or feature in the dependency is actually called by this repository.",
      );
      if (!sevLevel || sevLevel === "UNKNOWN") {
        unknownInformation.push("Advisory severity/CVSS is unknown or unavailable from OSV metadata.");
      }
      if (!candidateVersion) {
        unknownInformation.push("No verified fixed version is currently resolved for all active advisories on this package.");
      }
      if (!context.advisoryMetadata?.fixedVersions?.length && (!sevLevel || sevLevel === "UNKNOWN")) {
        knownLimitations.push("Full OSV advisory details were unavailable or did not publish a fixed version.");
      }
      break;
    }

    default: {
      analysisConfidence = "LOW";
      unknownInformation.push("This finding rule does not have extended root-cause heuristics; additional manual investigation is required.");
      break;
    }
  }

  detectorInference.push(
    `Why detected: ${whyDetected}`,
    `Probable pattern root cause: ${probableRootCause}`,
  );

  if (!hasUsableEvidence) {
    analysisConfidence = "LOW";
    unknownInformation.push("Finding lacks complete line-range or detector evidence; additional investigation is required.");
    knownLimitations.push("Evidence is insufficient to pinpoint exact source lines without inspecting the repository directly.");
  }

  const aiHypotheses = (context.aiHypotheses ?? [])
    .map((item) => maskSecrets(item).trim())
    .filter(Boolean);

  return {
    findingTitle: rawFinding.title,
    findingCategory: category,
    ruleId: rawFinding.ruleId,
    severity: rawFinding.severity,
    evidenceConfidence: rawFinding.confidence,
    classificationStatus,
    repositoryName,
    scannedBranch,
    sourceCommitSha,
    affectedFilePath: safeFilePath,
    lineRange,
    relevantCodeEvidence: safeEvidence || "Code evidence omitted or unavailable; inspect the pinned commit.",
    whyDetected,
    probableRootCause,
    potentialImpact,
    preconditions,
    recommendedDeveloperAction,
    verificationRequirements,
    analysisConfidence,
    evidenceSufficient: hasUsableEvidence,
    knownLimitations,
    epistemicBreakdown: {
      confirmedEvidence,
      detectorInference,
      aiHypotheses,
      unknownInformation,
    },
  };
}
