import { maskSecrets, type Finding } from "./analysis.js";
import type { RootCauseAnalysis } from "./analysis-engine.js";
import type { PatchProposal } from "./patch-proposals.js";
import type { RemediationRecommendation } from "./remediation.js";
import type { FixVerificationRecord } from "./verification.js";

export interface DeveloperRemediationReport {
  reportVersion: "1.0";
  generatedAt: string;
  filename: string;
  repository: {
    name: string;
    url: string;
    branch: string;
    commitSha: string | null;
  };
  finding: {
    id: string;
    issueId: string | null;
    fingerprint: string | null;
    ruleId: string;
    title: string;
    category: string;
    severity: string;
    classification: string;
    confidence: string;
    status: string;
    location: string;
  };
  rootCause: RootCauseAnalysis;
  remediation: RemediationRecommendation;
  patchProposal: {
    status: string;
    proposalLabel: string;
    applicablePatch: boolean;
    isVerifiedBugFix: false;
    unifiedDiff: string | null;
  };
  verificationInstructions: string[];
  remainingUncertainty: string[];
  githubIntegrationDraft: {
    issueTitle: string;
    labels: string[];
    baseBranch: string;
    baseCommitSha: string | null;
    readyForFutureWrite: boolean;
  };
  verification?: FixVerificationRecord | null;
  markdown: string;
}

export function buildDeveloperReport(params: {
  findingId: string;
  issueId?: string | null;
  fingerprint?: string | null;
  status: string;
  finding: Readonly<Finding>;
  repository: {
    owner: string;
    name: string;
    url: string;
    branch: string;
  };
  commitSha: string | null;
  rootCause: RootCauseAnalysis;
  remediation: RemediationRecommendation;
  patchProposal?: PatchProposal | null;
  verification?: FixVerificationRecord | null;
}): DeveloperRemediationReport {
  const { finding, repository, commitSha, rootCause, remediation, patchProposal } = params;
  const repoName = `${repository.owner}/${repository.name}`;
  const safePath = maskSecrets(finding.filePath);
  const location = `${safePath}:${finding.startLine}-${finding.endLine}`;
  const shortId = params.findingId.replace(/[^a-zA-Z0-9_-]/g, "").slice(-10) || "finding";
  const filename = `bugsnap-remediation-${shortId}.md`;

  const effectivePatchLabel = patchProposal?.proposalLabel ?? remediation.proposalLabel;
  const effectivePatchStatus = patchProposal?.reviewStatus ?? "ILLUSTRATIVE_ONLY";
  const safeDiff = patchProposal?.applicablePatch ? maskSecrets(patchProposal.unifiedDiff) : null;

  const remainingUncertainty = [
    ...rootCause.epistemicBreakdown.unknownInformation,
    remediation.remainingUncertainty,
  ].map((line) => maskSecrets(line));

  const lines: string[] = [
    `# BugSnap Remediation Report: ${maskSecrets(finding.title)}`,
    "",
    "> **Notice:** This report documents a static/advisory finding and recommended remediation. A generated recommendation or context-validated patch proposal is **not** a verified bug fix until reviewed, tested, and confirmed absent in a comparable rescan at a new commit.",
    "",
    "## Summary",
    `- **Repository:** ${repoName} (${repository.url})`,
    `- **Branch:** \`${repository.branch}\``,
    `- **Source Commit:** \`${commitSha ?? "Unknown"}\``,
    `- **Finding Reference:** \`${params.findingId}\`${params.issueId ? ` (Issue: \`${params.issueId}\`)` : ""}`,
    `- **Rule ID:** \`${finding.ruleId}\` (${rootCause.findingCategory})`,
    `- **Severity:** ${finding.severity}`,
    `- **Classification:** ${rootCause.classificationStatus}`,
    `- **Evidence Confidence:** ${finding.confidence}`,
    `- **Finding Status:** ${params.status}`,
    `- **Location:** \`${location}\``,
    "",
    "## Root Cause Analysis",
    `- **Why Detected:** ${maskSecrets(rootCause.whyDetected)}`,
    `- **Probable Root Cause:** ${maskSecrets(rootCause.probableRootCause)}`,
    `- **Potential Impact:** ${maskSecrets(rootCause.potentialImpact)}`,
    `- **Analysis Confidence:** ${rootCause.analysisConfidence}`,
    "",
    "### Confirmed Evidence",
    ...rootCause.epistemicBreakdown.confirmedEvidence.map((e) => `- ${maskSecrets(e)}`),
    "",
    "### Preconditions",
    ...(rootCause.preconditions.length
      ? rootCause.preconditions.map((p) => `- ${maskSecrets(p)}`)
      : ["- None recorded; manual review required."]),
    "",
    "## Recommended Fix",
    `**Problem:** ${maskSecrets(remediation.problemExplanation)}`,
    "",
    `**Recommended Solution:** ${maskSecrets(remediation.recommendedSolution)}`,
    "",
    `**Why This Addresses the Issue:** ${maskSecrets(remediation.whySolutionWorks)}`,
    "",
    "### Implementation Instructions",
    ...remediation.stepByStepInstructions.map((s, i) => `${i + 1}. ${maskSecrets(s)}`),
    "",
    "### Compatibility & Side Effects",
    ...remediation.compatibilityConsiderations.map((c) => `- Compatibility: ${maskSecrets(c)}`),
    ...remediation.potentialSideEffects.map((s) => `- Side effect: ${maskSecrets(s)}`),
    "",
    "## Patch Proposal Status",
    `- **Proposal Classification:** \`${effectivePatchLabel}\``,
    `- **Review Status:** \`${effectivePatchStatus}\``,
    `- **Directly Applicable:** ${patchProposal?.applicablePatch ? "Yes (context-validated at pinned commit; human review required)" : "No (illustrative recommendation only)"}`,
    "",
  ];

  if (safeDiff) {
    lines.push("### Context-Validated Unified Diff", "```diff", safeDiff, "```", "");
  } else {
    lines.push(
      "### Illustrative Code Guidance (Not Directly Applicable)",
      "```",
      maskSecrets(remediation.proposedCorrectedCode),
      "```",
      "",
    );
  }

  lines.push(
    "## Verification & Regression Tests",
    ...remediation.exactVerificationInstructions.map((v, i) => `${i + 1}. ${maskSecrets(v)}`),
    "",
    "### Recommended Regression Tests",
    ...remediation.recommendedRegressionTests.map((t) => `- ${maskSecrets(t)}`),
    "",
    "## Remaining Uncertainty",
    ...remainingUncertainty.map((u) => `- ${u}`),
    "",
  );

  if (params.verification) {
    const v = params.verification;
    lines.push(
      "## Post-Merge Fix Verification",
      `- **Verification Status:** ${v.resultStatus}`,
      `- **Summary:** ${maskSecrets(v.summary)}`,
      `- **Merged Commit:** \`${v.pullRequest.mergeCommitSha ?? "N/A"}\``,
      `- **Verification Scan:** \`${v.verificationScan.id ?? "Pending"}\` (\`${v.verificationScan.status ?? "N/A"}\`)`,
      `- **Last Verified:** ${v.lastVerifiedAt ?? "Not verified yet"}`,
      "",
    );
  }

  const markdown = maskSecrets(lines.join("\n"));

  return {
    reportVersion: "1.0",
    generatedAt: new Date().toISOString(),
    filename,
    repository: {
      name: repoName,
      url: repository.url,
      branch: repository.branch,
      commitSha,
    },
    finding: {
      id: params.findingId,
      issueId: params.issueId ?? null,
      fingerprint: params.fingerprint ?? null,
      ruleId: finding.ruleId,
      title: maskSecrets(finding.title),
      category: rootCause.findingCategory,
      severity: finding.severity,
      classification: rootCause.classificationStatus,
      confidence: finding.confidence,
      status: params.status,
      location,
    },
    rootCause,
    remediation,
    patchProposal: {
      status: effectivePatchStatus,
      proposalLabel: effectivePatchLabel,
      applicablePatch: Boolean(patchProposal?.applicablePatch),
      isVerifiedBugFix: false,
      unifiedDiff: safeDiff,
    },
    verificationInstructions: remediation.exactVerificationInstructions.map(maskSecrets),
    remainingUncertainty,
    githubIntegrationDraft: {
      issueTitle: `[BugSnap] ${maskSecrets(finding.title)} (${finding.ruleId})`,
      labels: ["bugsnap", finding.severity.toLowerCase(), rootCause.findingCategory.toLowerCase()],
      baseBranch: repository.branch,
      baseCommitSha: commitSha,
      readyForFutureWrite: Boolean(
        patchProposal?.reviewStatus === "DEVELOPER_APPROVED" &&
          patchProposal?.applicablePatch &&
          !patchProposal?.requiresLockfileRegeneration &&
          !patchProposal?.developerApprovalBlocked,
      ),
    },
    ...(params.verification !== undefined ? { verification: params.verification } : {}),
    markdown,
  };
}
