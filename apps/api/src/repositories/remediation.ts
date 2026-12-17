import { maskSecrets, type Finding } from "./analysis.js";
import { parseOsvContext } from "./analysis-engine.js";
import { RULES } from "./rules.js";

export type ProposalStatusLabel =
  | "ILLUSTRATIVE_RECOMMENDATION"
  | "UNVALIDATED_PATCH_PROPOSAL"
  | "CONTEXT_VALIDATED_PATCH_PROPOSAL"
  | "DEVELOPER_APPROVED_PROPOSAL";

export interface RemediationAdvisoryEvidence {
  advisoryId: string | null;
  packageName: string | null;
  currentVersion: string | null;
  advisoryUrl: string | null;
  compatibleFixedVersions: string[];
  candidateFixedVersion: string | null;
  upgradeKind?: "ADVISORY_SUPPORTED_CANDIDATE" | "NONE_AVAILABLE";
  testedCompatible?: false;
  severity?: string | null;
  cvssScore?: number | null;
  summary?: string | null;
  compatibilityNote?: string | null;
  withdrawnAdvisoryIds?: string[];
  applicableAdvisoryIds?: string[];
  evidenceSource: "OSV_ADVISORY_METADATA" | "BATCH_ID_ONLY";
}

export interface RemediationOptions {
  originalSnippet?: string | null;
  advisoryMetadata?: {
    fixedVersions?: string[];
    candidateVersion?: string | null;
    summary?: string | null;
    severity?: string | null;
    cvssScore?: number | null;
    compatibilityNote?: string | null;
    upgradeKind?: "ADVISORY_SUPPORTED_CANDIDATE" | "NONE_AVAILABLE";
    withdrawnAdvisoryIds?: string[];
    applicableAdvisoryIds?: string[];
    unresolvedReason?: string | null;
    recommendedCommand?: string | null;
  };
}

export interface RemediationRecommendation {
  // Legacy Phase 2-9 fields preserved for full backward compatibility
  kind: "ILLUSTRATIVE_EXAMPLE";
  proposalLabel: ProposalStatusLabel;
  applicablePatch: boolean;
  sourceContextAvailable: boolean;
  summary: string;
  filePath: string;
  startLine: number;
  endLine: number;
  beforeExample: string;
  afterExample: string;
  diff: string;
  explanation: string;
  securityImplications: string;
  verificationSteps: string[];
  regressionRisks: string[];
  remainingUncertainty: string;

  // Phase 10 14-point intelligent fix recommendation contract
  problemExplanation: string;
  recommendedSolution: string;
  whySolutionWorks: string;
  originalAffectedCode: string | null;
  proposedCorrectedCode: string;
  stepByStepInstructions: string[];
  alternativeSolutions: string[];
  compatibilityConsiderations: string[];
  potentialSideEffects: string[];
  requiredConfigurationChanges: string[];
  recommendedRegressionTests: string[];
  exactVerificationInstructions: string[];
  recommendationConfidence: "LOW" | "MEDIUM" | "HIGH";
  reviewRequirements: string[];
  advisoryEvidence?: RemediationAdvisoryEvidence;
}

export function safeSuggestedCode(code: string) {
  return (
    code.length <= 4000 &&
    !/\b(?:eval|exec|execSync|Function)\s*\(|shell\s*[:=]\s*(?:true|True)|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|\b(?:ghp_|github_pat_|sk-)[A-Za-z\d_]{15,}|\brm\s+-rf|DROP\s+DATABASE|migrate\s+reset|reset\s+--hard|docker\s+.+down\s+.+-v/i.test(
      code,
    )
  );
}

export function validRemediationDiff(diff: string, path: string) {
  return (
    path.length <= 400 &&
    !/[\r\n\x00-\x1f\\]/.test(path) &&
    !path.startsWith("/") &&
    !path.split("/").includes("..") &&
    diff.length <= 12_000 &&
    diff.startsWith(`--- a/${path}\n+++ b/${path}\n@@ `) &&
    diff.split("\n").filter((l) => l.startsWith("--- ") || l.startsWith("+++ ")).length === 2
  );
}

export function remediationFor(
  f: Finding,
  options: RemediationOptions = {},
): RemediationRecommendation {
  const rule = RULES.find((r) => r.id === f.ruleId);
  const safePath = maskSecrets(f.filePath);
  const before = rule?.before ?? "// Context unavailable";
  const after =
    rule?.after ?? "// Review the finding and obtain source context before editing.";

  const diff = [
    `--- a/${safePath}`,
    `+++ b/${safePath}`,
    `@@ -1,${before.split("\n").length} +1,${after.split("\n").length} @@`,
    ...before.split("\n").map((l) => "-" + l),
    ...after.split("\n").map((l) => "+" + l),
  ].join("\n");

  if (!validRemediationDiff(diff, safePath)) {
    throw Error("Unsafe remediation location");
  }

  const snippetSafe =
    f.ruleId !== "SECRET-CREDENTIAL" &&
    typeof options.originalSnippet === "string" &&
    options.originalSnippet.trim().length > 0
      ? maskSecrets(options.originalSnippet.slice(0, 2000))
      : null;

  let problemExplanation =
    rule?.description ?? f.description ?? "A supported static pattern matched at this location.";
  let recommendedSolution = rule?.fix ?? f.suggestedFix;
  let whySolutionWorks =
    "Removing the unsafe construct or replacing it with a validated, constrained alternative eliminates the dangerous pattern detected by the rule.";
  let proposedCorrectedCode = safeSuggestedCode(after)
    ? after
    : "// Review the finding manually and replace with a safe implementation.";
  let stepByStepInstructions: string[] = [
    `Inspect ${safePath}:${f.startLine}-${f.endLine} at the pinned scan commit.`,
    "Confirm whether untrusted input or sensitive data interacts with this code path.",
    "Apply a reviewed change preserving required application behavior.",
    "Run unit, integration, and security regression tests, then trigger a rescan at the new commit.",
  ];
  let alternativeSolutions: string[] = [
    "Refactor the surrounding module to enforce strict input validation at trust boundaries before reaching this call.",
  ];
  let compatibilityConsiderations: string[] = [
    "Confirm callers and downstream consumers continue receiving the expected return types and error handling.",
  ];
  let potentialSideEffects: string[] = [
    "Stricter validation or safer APIs may reject malformed legacy inputs that were previously accepted.",
  ];
  let requiredConfigurationChanges: string[] = ["None required unless environment configuration is modified."];
  let recommendedRegressionTests: string[] = [
    "Add a focused test covering normal valid inputs and malformed or adversarial inputs.",
  ];
  let exactVerificationInstructions: string[] = [
    `Verify ${safePath}:${f.startLine}-${f.endLine} against the pinned commit before editing.`,
    "Run the project's test suite and build/typecheck checks.",
    "Commit the reviewed fix to the repository and run a comparable BugSnap rescan on the new commit.",
  ];
  let recommendationConfidence: "LOW" | "MEDIUM" | "HIGH" = f.confidence === "HIGH" ? "MEDIUM" : "LOW";
  let reviewRequirements: string[] = [
    "Human code review is required because this illustrative recommendation has not been verified against full repository data flow.",
  ];
  let advisoryEvidence: RemediationAdvisoryEvidence | undefined;

  switch (f.ruleId) {
    case "SECRET-CREDENTIAL": {
      problemExplanation =
        "A potential hardcoded credential or high-entropy secret assignment was detected in repository source or configuration.";
      recommendedSolution =
        "Revoke and rotate any real credential immediately, remove the literal from tracked files, and load it from a server-side secret manager or runtime environment variable.";
      whySolutionWorks =
        "Revocation invalidates any exposed token, while runtime secret injection ensures secrets are never stored in source control, build logs, or client bundles.";
      stepByStepInstructions = [
        "Determine whether the matched binding in " +
          `${safePath}:${f.startLine}` +
          " represents a real credential or a benign local/test placeholder.",
        "If real, immediately revoke and rotate the credential in the issuing provider console.",
        "Replace the literal assignment with a runtime lookup (e.g., process.env.SERVICE_API_KEY) and fail fast on missing configuration.",
        "Keep real credentials out of .env files committed to git; document only placeholder names in .env.example.",
        "Audit provider access logs and scrub git history if required by your security policy.",
      ];
      alternativeSolutions = [
        "Use short-lived OIDC / workload identity federation or managed IAM roles instead of static long-lived API keys.",
        "If the value is a benign test fixture, rename or mark it clearly with an obvious placeholder pattern and classify accordingly after review.",
      ];
      compatibilityConsiderations = [
        "Deployment environments (CI, staging, production) must have the runtime secret variable populated before deploying the code change.",
      ];
      potentialSideEffects = [
        "Revoking the old secret will immediately break any running service still using the exposed value until rotated credentials are deployed.",
      ];
      requiredConfigurationChanges = [
        "Configure the secret in your deployment platform's secret manager / environment variable store.",
      ];
      recommendedRegressionTests = [
        "Add a startup configuration test verifying that missing required secret environment variables throw a clear configuration error.",
      ];
      exactVerificationInstructions = [
        "Verify the old credential no longer authenticates against the upstream provider.",
        "Confirm the application boots with the rotated secret injected via environment configuration.",
        "Run a comparable BugSnap rescan on the new commit to confirm SECRET-CREDENTIAL absence.",
      ];
      recommendationConfidence = f.confidence === "HIGH" ? "HIGH" : "MEDIUM";
      reviewRequirements = [
        "Confirm credential validity/exposure scope out-of-band without pasting the secret into tickets or prompts.",
        "Original secret material is intentionally redacted and never shown or exported.",
      ];
      break;
    }

    case "JS-DYNAMIC-EVAL": {
      problemExplanation =
        "Direct dynamic code evaluation (`eval` or `new Function`) executes arbitrary strings as JavaScript code in the current scope or global context.";
      recommendedSolution =
        "Replace dynamic code evaluation with `JSON.parse` for structured data, an explicit allowlisted operation map, or a safe sandboxed expression parser.";
      whySolutionWorks =
        "Data parsers and allowlisted dispatch tables parse values without compiling or executing arbitrary JavaScript statements.";
      stepByStepInstructions = [
        `Inspect the argument passed to eval/Function at ${safePath}:${f.startLine}-${f.endLine}.`,
        "Identify the intended dynamic behavior (JSON deserialization, property lookup, or formula evaluation).",
        "Replace with `JSON.parse` + schema validation, a `Map`/`switch` operation dispatch, or a dedicated non-eval expression evaluator.",
      ];
      alternativeSolutions = [
        "Use `JSON.parse()` with Zod/JSON Schema validation if parsing serialized objects.",
        "Use a `Record<string, (...args) => unknown>` lookup table if selecting functions dynamically by name.",
      ];
      compatibilityConsiderations = [
        "Callers passing non-JSON JavaScript expressions (e.g., functions, comments, trailing commas) will need valid JSON or explicit expression grammar.",
      ];
      potentialSideEffects = [
        "`JSON.parse` throws `SyntaxError` on malformed input; wrap with error handling to return safe 400/validation errors.",
      ];
      requiredConfigurationChanges = [
        "Consider enforcing Content-Security-Policy without `'unsafe-eval'` in browser environments.",
      ];
      recommendedRegressionTests = [
        "Test valid expected inputs pass and verify arbitrary JS payloads (e.g., `process.exit(1)` or `(() => 1)()`) are rejected as invalid syntax.",
      ];
      recommendationConfidence = "MEDIUM";
      break;
    }

    case "JS-HTML-SINK": {
      problemExplanation =
        "Assigning dynamic content to `element.innerHTML` or React `dangerouslySetInnerHTML` parses HTML markup and can execute embedded scripts or event handlers.";
      recommendedSolution =
        "Use `textContent` or standard React JSX interpolation for plain text; if rich HTML rendering is strictly required, sanitize with a vetted HTML sanitizer (e.g., DOMPurify) before rendering.";
      whySolutionWorks =
        "`textContent` and React JSX text nodes treat input strictly as character data rather than executable DOM markup, preventing XSS injection.";
      stepByStepInstructions = [
        `Inspect the data flowing into the HTML sink at ${safePath}:${f.startLine}-${f.endLine}.`,
        "If only plain text is needed, switch `innerHTML` to `textContent` or remove `dangerouslySetInnerHTML`.",
        "If formatted HTML is required, sanitize the HTML string with an allowlist sanitizer such as `DOMPurify.sanitize(html)` right before the sink.",
      ];
      alternativeSolutions = [
        "Construct DOM elements safely via `document.createElement` and `textContent`.",
        "Parse structured Markdown/rich-text AST into safe React components instead of raw HTML strings.",
      ];
      compatibilityConsiderations = [
        "Switching to `textContent` will display HTML tags literally if callers intentionally passed markup.",
      ];
      potentialSideEffects = [
        "Aggressive HTML sanitization may strip inline styles or custom attributes unless explicitly allowlisted.",
      ];
      requiredConfigurationChanges = [
        "Ensure Content-Security-Policy (`script-src`) restricts inline scripts as defense in depth.",
      ];
      recommendedRegressionTests = [
        "Verify payloads like `<img src=x onerror=alert(1)>` and `<script>alert(1)</script>` do not create executable elements or event handlers.",
      ];
      recommendationConfidence = "MEDIUM";
      break;
    }

    case "JS-SHELL-EXEC": {
      problemExplanation =
        "`child_process.exec` and `execSync` invoke a system shell (`/bin/sh` or `cmd.exe`), allowing shell metacharacters in interpolated arguments to alter command execution.";
      recommendedSolution =
        "Replace `exec`/`execSync` with `execFile`/`execFileSync` or `spawn` using a fixed executable path and an explicit argument array with `shell: false`.";
      whySolutionWorks =
        "`execFile` and `spawn` (with `shell: false`) pass arguments directly to the OS process `execve` syscall without shell interpretation or splitting.";
      stepByStepInstructions = [
        `Review the command and arguments at ${safePath}:${f.startLine}-${f.endLine}.`,
        "Split the command into a fixed executable path/name and an explicit `string[]` argument list.",
        "Validate any user-derived arguments against a strict allowlist (regex or enum) before passing them to `execFile` / `spawn`.",
      ];
      alternativeSolutions = [
        "Replace external CLI calls with native Node.js library APIs (e.g., `node:fs` instead of shelling out to `cp`/`rm`/`ls`).",
      ];
      compatibilityConsiderations = [
        "Shell features such as pipes (`|`), globbing (`*`), and environment variable expansion (`$VAR`) will no longer run automatically without a shell.",
      ];
      potentialSideEffects = [
        "On Windows, `.cmd`/`.bat` scripts cannot be invoked directly without a shell or explicit `cmd.exe` wrapper; prefer direct binary paths or native Node APIs.",
      ];
      recommendedRegressionTests = [
        "Test that inputs containing `;`, `&&`, `|`, or backticks are treated strictly as literal argument strings or rejected by validation.",
      ];
      recommendationConfidence = "HIGH";
      break;
    }

    case "PY-SHELL-TRUE": {
      problemExplanation =
        "Python `subprocess` calls with `shell=True` evaluate the command string through `/bin/sh` or `cmd.exe`, creating OS command injection risk when inputs are dynamic.";
      recommendedSolution =
        "Use `subprocess.run([...], shell=False, check=True)` with an explicit list of validated string arguments and a fixed executable.";
      whySolutionWorks =
        "With `shell=False` and an argument sequence, Python passes each element directly to the OS process API without shell metacharacter interpretation.";
      stepByStepInstructions = [
        `Inspect the subprocess call at ${safePath}:${f.startLine}-${f.endLine}.`,
        "Convert the command string into a list of discrete tokens `[executable, arg1, arg2]`.",
        "Set `shell=False` (or omit it, as `False` is the default) and validate dynamic arguments before calling.",
      ];
      alternativeSolutions = [
        "Use Python standard library modules (`pathlib`, `shutil`, `os`) instead of invoking external shell utilities.",
      ];
      compatibilityConsiderations = [
        "Shell built-ins, redirections (`>`), and pipelines (`|`) must be implemented in Python rather than shell syntax.",
      ];
      potentialSideEffects = [
        "Adding `check=True` raises `CalledProcessError` on non-zero exit codes; verify callers handle or expect that exception.",
      ];
      recommendedRegressionTests = [
        "Add pytest coverage confirming inputs with `; echo injected` do not execute additional commands.",
      ];
      recommendationConfidence = "MEDIUM";
      break;
    }

    case "TLS-VERIFY-DISABLED": {
      problemExplanation =
        "TLS certificate verification is explicitly disabled (`rejectUnauthorized: false`, `verify=False`, or `NODE_TLS_REJECT_UNAUTHORIZED=0`), allowing man-in-the-middle attacks.";
      recommendedSolution =
        "Re-enable TLS certificate validation (`rejectUnauthorized: true` / `verify=True`) and trust any required private CA explicitly via configuration.";
      whySolutionWorks =
        "Validating server certificates against trusted Certificate Authorities ensures clients communicate only with the authentic endpoint over an encrypted channel.";
      stepByStepInstructions = [
        `Locate the TLS configuration at ${safePath}:${f.startLine}-${f.endLine}.`,
        "Remove `NODE_TLS_REJECT_UNAUTHORIZED=0` or switch `rejectUnauthorized` / `verify` back to `true` / `True`.",
        "If connecting to an internal service with a private CA, supply the CA certificate via `NODE_EXTRA_CA_CERTS`, `ca` option, or `REQUESTS_CA_BUNDLE`.",
      ];
      alternativeSolutions = [
        "For local-only development, generate a locally trusted certificate (e.g., via `mkcert`) rather than disabling TLS validation in code.",
      ];
      compatibilityConsiderations = [
        "Connections to servers with expired, mismatched-hostname, or untrusted self-signed certificates will fail once verification is enforced.",
      ];
      potentialSideEffects = [
        "Downstream HTTP/TLS calls to misconfigured internal endpoints may error until valid certificates or CA bundles are configured.",
      ];
      requiredConfigurationChanges = [
        "Configure `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` if private internal CAs are used.",
      ];
      recommendedRegressionTests = [
        "Add a test verifying TLS connections reject untrusted/self-signed certificates unless the expected CA is explicitly configured.",
      ];
      recommendationConfidence = "HIGH";
      break;
    }

    case "OSV-DEPENDENCY": {
      const osv = parseOsvContext(f);
      const pkg = osv?.packageName ?? "affected-package";
      const ver = osv?.currentVersion ?? "unknown";
      const advId = osv?.advisoryId ?? "OSV advisory";
      const meta = options.advisoryMetadata;
      const fixedVersions = (meta?.fixedVersions ?? [])
        .map((v) => v.trim())
        .filter((v) => /^[\w.+-]{1,80}$/.test(v));
      const candidateFixed = meta?.candidateVersion ?? fixedVersions[0] ?? null;
      const resolvedFromOsv = Boolean(meta && (fixedVersions.length > 0 || meta.summary || meta.severity));

      advisoryEvidence = {
        advisoryId: osv?.advisoryId ?? null,
        packageName: osv?.packageName ?? null,
        currentVersion: osv?.currentVersion ?? null,
        advisoryUrl: osv?.advisoryUrl ?? null,
        compatibleFixedVersions: fixedVersions,
        candidateFixedVersion: candidateFixed,
        upgradeKind: candidateFixed ? "ADVISORY_SUPPORTED_CANDIDATE" : "NONE_AVAILABLE",
        testedCompatible: false,
        severity: meta?.severity ?? null,
        cvssScore: meta?.cvssScore ?? null,
        summary: meta?.summary ?? null,
        compatibilityNote: meta?.compatibilityNote ?? null,
        withdrawnAdvisoryIds: meta?.withdrawnAdvisoryIds ?? [],
        applicableAdvisoryIds: meta?.applicableAdvisoryIds ?? (osv?.advisoryId ? [osv.advisoryId] : []),
        evidenceSource: resolvedFromOsv ? "OSV_ADVISORY_METADATA" : "BATCH_ID_ONLY",
      };

      problemExplanation = meta?.summary
        ? `The manifest or lockfile (${safePath}) resolves ${pkg}@${ver}, which is affected by ${advId}: ${meta.summary}`
        : `The manifest or lockfile (${safePath}) resolves ${pkg}@${ver}, which matches published OSV advisory ${advId}.`;

      if (candidateFixed) {
        recommendedSolution =
          `Upgrade ${pkg} from ${ver} to advisory-supported candidate version ${candidateFixed}` +
          (meta?.applicableAdvisoryIds && meta.applicableAdvisoryIds.length > 1
            ? ` (satisfies ${meta.applicableAdvisoryIds.length} applicable advisories)`
            : "") +
          `, regenerate the lockfile with your package manager, and verify compatibility via tests.`;
        proposedCorrectedCode = meta?.recommendedCommand
          ? meta.recommendedCommand
          : safePath.endsWith("requirements.txt")
            ? `${pkg}==${candidateFixed}`
            : `"${pkg}": "${candidateFixed}"`;
      } else {
        recommendedSolution =
          meta?.unresolvedReason
            ? `${meta.unresolvedReason} Inspect advisory ${advId} (${osv?.advisoryUrl ?? "https://osv.dev/"}) to verify reachability and available mitigations.`
            : `Inspect advisory ${advId} (${osv?.advisoryUrl ?? "https://osv.dev/"}) to verify whether ${pkg}@${ver} is reachable in this repository and identify an advisory-confirmed unaffected version before upgrading.`;
        proposedCorrectedCode =
          "// No verified fixed version is included in batch OSV metadata.\n" +
          `// Review ${osv?.advisoryUrl ?? "the linked OSV advisory"} before updating ${pkg}@${ver}.`;
      }

      whySolutionWorks =
        "Updating a vulnerable dependency to an advisory-verified unaffected version removes the known vulnerable code from the resolved dependency tree while preserving lockfile determinism.";
      stepByStepInstructions = [
        `Review ${osv?.advisoryUrl ?? "the linked OSV advisory"} to confirm affected functionality and preconditions for ${pkg}.`,
        `Check whether the affected module or API in ${pkg} is imported or reachable in your repository.`,
        candidateFixed
          ? meta?.recommendedCommand
            ? `Run \`${meta.recommendedCommand}\` (or update the manifest to ${candidateFixed} and regenerate your lockfile via your package manager).`
            : `Update ${pkg} to advisory-supported candidate ${candidateFixed} (published fixed versions: ${fixedVersions.join(", ")}) and regenerate your lockfile cleanly.`
          : `Select a compatible fixed version directly from the verified advisory (never guess versions or blindly upgrade unrelated dependencies).`,
        "Run full build, typecheck, and regression test suites before committing the updated manifest and lockfile.",
      ];
      alternativeSolutions = [
        "If no compatible non-breaking upgrade exists yet, evaluate vendor mitigations, feature flags, or disabling the vulnerable code path.",
        "If the vulnerability is in a dev-only or unreachable transitive dependency, document the assessment as ACCEPTED_RISK with an expiration review date.",
      ];
      compatibilityConsiderations = [
        ...(meta?.compatibilityNote ? [meta.compatibilityNote] : []),
        "Check major/minor version release notes for breaking API changes before upgrading across semver boundaries.",
        "Ensure peer dependency constraints across your monorepo or Python environment remain satisfied.",
      ];
      potentialSideEffects = [
        "Blindly upgrading all dependencies can introduce breaking changes or unintended transitive shifts; scope upgrades strictly to the verified package and its lockfile resolution.",
      ];
      requiredConfigurationChanges = [
        "Regenerate and commit the corresponding lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, or `uv.lock`) so exact versions stay verifiable.",
      ];
      recommendedRegressionTests = [
        "Run the full application test suite and smoke-test any features integrating with " + pkg + ".",
      ];
      exactVerificationInstructions = [
        `Confirm lockfile resolution pins ${pkg} to an unaffected version.`,
        "Run build, typecheck, and automated tests.",
        "Rescan the updated commit in BugSnap to confirm the OSV advisory no longer matches.",
      ];
      recommendationConfidence = candidateFixed ? "HIGH" : "LOW";
      reviewRequirements = [
        candidateFixed
          ? "Candidate version is advisory-supported, NOT a tested compatible upgrade in your codebase."
          : "Fixed version must be confirmed from the OSV advisory page before making manifest changes.",
        "Verify exploit reachability and run your test suite after package-manager upgrade.",
      ];
      break;
    }

    default:
      break;
  }

  return {
    kind: "ILLUSTRATIVE_EXAMPLE",
    proposalLabel: "ILLUSTRATIVE_RECOMMENDATION",
    applicablePatch: false,
    sourceContextAvailable: Boolean(snippetSafe),
    summary: rule?.fix ?? f.suggestedFix,
    filePath: safePath,
    startLine: f.startLine,
    endLine: f.endLine,
    beforeExample: before,
    afterExample: after,
    diff,
    explanation:
      "Illustrative rule example; the before/after text is not your repository source. Do not apply this as a patch. Inspect the pinned source location and adapt the change manually.",
    securityImplications:
      "Review input trust, credential exposure and security behavior before making the change. No repository files are modified.",
    verificationSteps: exactVerificationInstructions,
    regressionRisks: potentialSideEffects,
    remainingUncertainty:
      "Source context and data flow are unavailable to this preview; no fix or test result is verified.",

    problemExplanation,
    recommendedSolution,
    whySolutionWorks,
    originalAffectedCode: snippetSafe,
    proposedCorrectedCode,
    stepByStepInstructions,
    alternativeSolutions,
    compatibilityConsiderations,
    potentialSideEffects,
    requiredConfigurationChanges,
    recommendedRegressionTests,
    exactVerificationInstructions,
    recommendationConfidence,
    reviewRequirements,
    ...(advisoryEvidence && { advisoryEvidence }),
  };
}
