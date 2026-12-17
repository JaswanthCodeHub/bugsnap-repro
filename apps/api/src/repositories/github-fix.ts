import { randomUUID } from "node:crypto";
import type { Prisma, PrismaClient } from "../generated/prisma/client.js";
import { maskSecrets, type Finding } from "./analysis.js";
import { buildRootCauseAnalysis, parseOsvContext } from "./analysis-engine.js";
import type { ScanConfig } from "./config.js";
import { GithubService, RepositoryError, type GitHubWriteCapability } from "./github.js";
import { ensureIssue } from "./intelligence.js";
import { enqueueVerificationScan, evaluateFixVerification, getVerificationPolicy, type FixVerificationRecord } from "./verification.js";
import {
  applyUnifiedDiff,
  computePatchDigest,
  isSafeRepositoryPath,
  sha256Hex,
  validatePatchedSyntax,
  type PatchFileChange,
  type PatchProposal,
} from "./patch-proposals.js";
import { remediationFor, safeSuggestedCode } from "./remediation.js";

export type GitHubFixStep =
  | "CREATING_FIX_BRANCH"
  | "BRANCH_CREATED"
  | "CREATING_COMMIT"
  | "COMMIT_CREATED"
  | "CREATING_PULL_REQUEST"
  | "PULL_REQUEST_OPEN"
  | "PULL_REQUEST_MERGED"
  | "PULL_REQUEST_CLOSED"
  | "FAILED_OR_BLOCKED";

export type GitHubFixWorkflowStatus =
  | "RECOMMENDATION_ONLY"
  | "PATCH_VALIDATED"
  | "APPROVAL_REQUIRED"
  | "APPROVED"
  | "CREATING_FIX_BRANCH"
  | "CREATING_COMMIT"
  | "CREATING_PULL_REQUEST"
  | "PULL_REQUEST_OPEN"
  | "PULL_REQUEST_MERGED"
  | "PULL_REQUEST_CLOSED"
  | "VERIFICATION_PENDING"
  | "FAILED_OR_BLOCKED";

export interface GitHubFixApprovalSummary {
  approved: boolean;
  valid: boolean;
  proposalId: string | null;
  patchDigest: string | null;
  baseCommitSha: string | null;
  approvedAt: string | null;
  approvedBy: string | null;
  invalidationReason: string | null;
}

export interface GitHubFixWorkflowRecord {
  workflowId: string | null;
  workflowStatus: GitHubFixWorkflowStatus;
  step: GitHubFixStep | null;
  repositoryOwner: string;
  repositoryName: string;
  baseBranch: string;
  baseCommitSha: string | null;
  fixBranch: string | null;
  plannedFixBranch: string;
  proposalId: string | null;
  patchDigest: string | null;
  branchCreated: boolean;
  commitCreated: boolean;
  createdCommitSha: string | null;
  prNumber: number | null;
  prUrl: string | null;
  prStatus: "OPEN" | "MERGED" | "CLOSED" | null;
  prCreatedAt: string | null;
  merged: boolean;
  mergedAt: string | null;
  mergeCommitSha: string | null;
  failedStep: string | null;
  failureCode: string | null;
  failureMessage: string | null;
  recoveryInstructions: string[];
  lastSyncedAt: string | null;
  verificationNotice: string | null;
}

export interface RescanHandoffInfo {
  readyForPostMergeRescan: boolean;
  repositoryId: string;
  baseBranch: string;
  expectedNewCommitSha: string | null;
  previousScanCommitSha: string | null;
  message: string;
}

export interface StoredRegeneratedProposalPayload {
  proposalId: string;
  patchDigest: string;
  baseCommitSha: string;
  repositoryId: string;
  findingId: string;
  affectedFiles: string[];
  fileChanges: PatchFileChange[];
  expectedChange: string;
  unifiedDiff: string;
  verificationInstructions: string[];
  compatibilityLimitations: string[];
  advisoryFixedVersion?: string | null;
}

const LEASE_TTL_MS = 60_000;
const MAX_PATCH_FILES = 2;
const MAX_TOTAL_DIFF_BYTES = 512_000;
const PROTECTED_BRANCH_NAMES = new Set(["main", "master", "develop", "release", "head"]);

export function buildFixBranchName(findingId: string): string {
  const cleaned = findingId
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, "-")
    .replace(/^[.-]+|[.-]+$/g, "")
    .slice(0, 64);
  return `bugsnap/fix-${cleaned || "finding"}`;
}

export function validateFixBranchName(branchName: string, protectedBranches: string[] = []): string {
  if (typeof branchName !== "string") {
    throw new RepositoryError("Fix branch name must be a string.", 400, "INVALID_BRANCH_NAME");
  }
  const trimmed = branchName.trim();
  if (
    !trimmed ||
    trimmed.length > 120 ||
    trimmed.startsWith("refs/") ||
    trimmed.startsWith("/") ||
    trimmed.endsWith("/") ||
    trimmed.endsWith(".") ||
    trimmed.endsWith(".lock") ||
    trimmed.includes("..") ||
    trimmed.includes("//") ||
    trimmed.includes("@{") ||
    /[\s\\~^:?*\[\x00-\x1f\x7f]/.test(trimmed) ||
    !/^bugsnap\/fix-[a-z0-9][a-z0-9._-]{0,95}$/.test(trimmed)
  ) {
    throw new RepositoryError(
      "Invalid fix branch name. Use 'bugsnap/fix-<identifier>' with safe ref characters only.",
      400,
      "INVALID_BRANCH_NAME",
    );
  }
  const lower = trimmed.toLowerCase();
  if (
    PROTECTED_BRANCH_NAMES.has(lower) ||
    protectedBranches.some((b) => typeof b === "string" && b.trim().toLowerCase() === lower)
  ) {
    throw new RepositoryError(
      "Fix branch cannot target or overwrite a protected or base branch.",
      400,
      "PROTECTED_BRANCH_RESTRICTED",
    );
  }
  return trimmed;
}

function asObj(val: unknown): Record<string, any> | null {
  return val && typeof val === "object" && !Array.isArray(val) ? (val as Record<string, any>) : null;
}

function sortAuditsDesc<T extends { createdAt?: Date | string }>(audits: T[]): T[] {
  return [...audits].sort((a, b) => {
    const ta = a.createdAt ? new Date(a.createdAt).getTime() : 0;
    const tb = b.createdAt ? new Date(b.createdAt).getTime() : 0;
    return tb - ta;
  });
}

export function extractLatestRegeneratedProposal(
  audits: Array<{ action: string; details?: unknown; createdAt?: Date | string }>,
  repo: { id: string; owner: string; name: string; branch: string; commitSha: string },
  scanCommitSha: string | null,
  finding: Readonly<Finding> & { id: string },
  approval?: GitHubFixApprovalSummary,
): PatchProposal | null {
  if (!scanCommitSha || scanCommitSha !== repo.commitSha) return null;
  const sorted = sortAuditsDesc(audits);
  const regen = sorted.find((a) => a.action === "REGENERATED_PATCH_PROPOSED");
  if (!regen) return null;
  const d = asObj(regen.details) as StoredRegeneratedProposalPayload | null;
  if (!d || d.repositoryId !== repo.id || d.baseCommitSha !== scanCommitSha || !Array.isArray(d.fileChanges) || d.fileChanges.length === 0) {
    return null;
  }
  const approved = Boolean(
    approval?.valid &&
      approval.patchDigest === d.patchDigest &&
      approval.baseCommitSha === scanCommitSha,
  );
  return {
    proposalId: d.proposalId,
    patchDigest: d.patchDigest,
    repositoryId: repo.id,
    repositoryOwner: repo.owner,
    repositoryRepoName: repo.name,
    repositoryName: `${repo.owner}/${repo.name}`,
    sourceBranch: repo.branch,
    targetBaseBranch: repo.branch,
    baseCommitSha: scanCommitSha,
    findingId: finding.id,
    ruleId: finding.ruleId,
    affectedFilePath: maskSecrets(d.affectedFiles[0] ?? finding.filePath),
    affectedFiles: d.affectedFiles.map(maskSecrets),
    fileChanges: d.fileChanges,
    startLine: finding.startLine,
    endLine: finding.endLine,
    originalSourceFragment: d.fileChanges[0]?.originalFragment ?? finding.filePath,
    proposedReplacement: d.fileChanges[0]?.proposedReplacement ?? "Regenerated dependency lockfile",
    expectedChange: d.expectedChange,
    unifiedDiff: d.unifiedDiff,
    verificationInstructions: d.verificationInstructions ?? [],
    compatibilityLimitations: d.compatibilityLimitations ?? [],
    reviewStatus: approved ? "DEVELOPER_APPROVED" : "PENDING_REVIEW",
    proposalLabel: approved ? "DEVELOPER_APPROVED_PROPOSAL" : "CONTEXT_VALIDATED_PATCH_PROPOSAL",
    applicablePatch: true,
    isVerifiedBugFix: false,
    requiresLockfileRegeneration: true,
    lockfileRegenerationValidated: true,
    developerApprovalBlocked: false,
    approvalValid: approved,
    approvalInvalidationReason: approval?.invalidationReason ?? null,
    notice: approved
      ? "Developer-approved regenerated manifest and lockfile update. Ready for authorized GitHub PR creation."
      : "Validated developer-regenerated manifest and lockfile diff. Review and approve before creating a GitHub pull request.",
    validationChecks: {
      authorizedRepository: true,
      safePath: d.affectedFiles.every((p) => isSafeRepositoryPath(p)),
      commitPinned: true,
      notStale: true,
      fragmentMatchesCommit: true,
      singleFileScoped: d.fileChanges.length === 1,
      noUnrelatedChanges: true,
      syntaxValid: true,
      secretSafe: true,
    },
  };
}

export function evaluatePatchApproval(
  audits: Array<{ action: string; actorId?: string | null; details?: unknown; reason?: string; createdAt?: Date | string }>,
  repo: { id: string; commitSha: string },
  scanCommitSha: string | null,
  expectedPatchDigest?: string | null,
): GitHubFixApprovalSummary {
  const sorted = sortAuditsDesc(audits);
  const latestApproval = sorted.find((a) => a.action === "PATCH_APPROVED");
  if (!latestApproval) {
    return {
      approved: false,
      valid: false,
      proposalId: null,
      patchDigest: null,
      baseCommitSha: null,
      approvedAt: null,
      approvedBy: null,
      invalidationReason: null,
    };
  }
  const d = asObj(latestApproval.details) ?? {};
  const approvedAt = latestApproval.createdAt ? new Date(latestApproval.createdAt).toISOString() : null;
  const approvedCommit = typeof d.baseCommitSha === "string" ? d.baseCommitSha : typeof d.commitSha === "string" ? d.commitSha : null;
  const approvedDigest = typeof d.patchDigest === "string" ? d.patchDigest : null;
  const proposalId = typeof d.proposalId === "string" ? d.proposalId : null;

  const latestInvalidation = sorted.find((a) => a.action === "PATCH_APPROVAL_INVALIDATED");
  const invalidTime = latestInvalidation?.createdAt ? new Date(latestInvalidation.createdAt).getTime() : -1;
  const approveTime = latestApproval.createdAt ? new Date(latestApproval.createdAt).getTime() : 0;

  let invalidationReason: string | null = null;
  if (latestInvalidation && invalidTime >= approveTime) {
    invalidationReason = latestInvalidation.reason ?? "Prior approval was invalidated; renewed approval is required.";
  } else if (d.repositoryId && d.repositoryId !== repo.id) {
    invalidationReason = "Prior approval was bound to a different repository.";
  } else if (!scanCommitSha || !approvedCommit || approvedCommit.toLowerCase() !== scanCommitSha.toLowerCase()) {
    invalidationReason = "Source commit changed since approval; run a fresh scan and renew approval.";
  } else if (scanCommitSha.toLowerCase() !== repo.commitSha.toLowerCase()) {
    invalidationReason = "Repository head commit moved ahead of the scanned commit; run a fresh scan and renew approval.";
  } else if (expectedPatchDigest && approvedDigest && approvedDigest !== expectedPatchDigest) {
    invalidationReason = "Proposed patch digest changed since prior approval; review the updated diff and renew approval.";
  } else if (expectedPatchDigest && !approvedDigest) {
    invalidationReason = "Prior approval lacks a bound patch digest; renew approval for the validated patch.";
  }

  return {
    approved: true,
    valid: invalidationReason === null,
    proposalId,
    patchDigest: approvedDigest,
    baseCommitSha: approvedCommit,
    approvedAt,
    approvedBy: latestApproval.actorId ?? null,
    invalidationReason,
  };
}

export function deriveGitHubFixState(params: {
  audits: Array<{ action: string; actorId?: string | null; reason?: string; details?: unknown; createdAt?: Date | string }>;
  repository: { id: string; owner: string; name: string; branch: string; commitSha: string };
  scan: { id: string; commitSha: string | null };
  findingId: string;
  proposal?: PatchProposal | null;
}): {
  approval: GitHubFixApprovalSummary;
  workflow: GitHubFixWorkflowRecord;
  handoffForRescan: RescanHandoffInfo;
} {
  const { audits, repository, scan, findingId, proposal } = params;
  const sorted = sortAuditsDesc(audits);
  const approval = evaluatePatchApproval(sorted, repository, scan.commitSha, proposal?.patchDigest ?? null);
  const plannedFixBranch = buildFixBranchName(findingId);

  const latestWorkflowAudit = sorted.find(
    (a) => a.action === "GITHUB_FIX_WORKFLOW" || a.action === "GITHUB_PR_STATUS",
  );
  const wd = asObj(latestWorkflowAudit?.details);

  if (!wd) {
    let workflowStatus: GitHubFixWorkflowStatus = "RECOMMENDATION_ONLY";
    if (approval.valid) workflowStatus = "APPROVED";
    else if (proposal?.applicablePatch) workflowStatus = "PATCH_VALIDATED";
    else if (proposal && !proposal.applicablePatch) workflowStatus = "RECOMMENDATION_ONLY";

    return {
      approval,
      workflow: {
        workflowId: null,
        workflowStatus,
        step: null,
        repositoryOwner: repository.owner,
        repositoryName: repository.name,
        baseBranch: repository.branch,
        baseCommitSha: scan.commitSha,
        fixBranch: null,
        plannedFixBranch,
        proposalId: proposal?.proposalId ?? approval.proposalId,
        patchDigest: proposal?.patchDigest ?? approval.patchDigest,
        branchCreated: false,
        commitCreated: false,
        createdCommitSha: null,
        prNumber: null,
        prUrl: null,
        prStatus: null,
        prCreatedAt: null,
        merged: false,
        mergedAt: null,
        mergeCommitSha: null,
        failedStep: null,
        failureCode: null,
        failureMessage: null,
        recoveryInstructions: [],
        lastSyncedAt: null,
        verificationNotice: null,
      },
      handoffForRescan: {
        readyForPostMergeRescan: false,
        repositoryId: repository.id,
        baseBranch: repository.branch,
        expectedNewCommitSha: null,
        previousScanCommitSha: scan.commitSha,
        message: "Post-merge rescan handoff becomes active after a fix pull request is merged.",
      },
    };
  }

  const step = (typeof wd.step === "string" ? wd.step : null) as GitHubFixStep | null;
  const prStatus = (wd.prStatus === "OPEN" || wd.prStatus === "MERGED" || wd.prStatus === "CLOSED" ? wd.prStatus : null) as
    | "OPEN"
    | "MERGED"
    | "CLOSED"
    | null;
  const merged = Boolean(wd.merged || prStatus === "MERGED");
  const mergeCommitSha = typeof wd.mergeCommitSha === "string" ? wd.mergeCommitSha : null;

  let workflowStatus: GitHubFixWorkflowStatus = "FAILED_OR_BLOCKED";
  if (merged) {
    workflowStatus = "VERIFICATION_PENDING";
  } else if (prStatus === "OPEN" || step === "PULL_REQUEST_OPEN") {
    workflowStatus = "PULL_REQUEST_OPEN";
  } else if (prStatus === "CLOSED" || step === "PULL_REQUEST_CLOSED") {
    workflowStatus = "PULL_REQUEST_CLOSED";
  } else if (step === "CREATING_FIX_BRANCH") {
    workflowStatus = "CREATING_FIX_BRANCH";
  } else if (step === "BRANCH_CREATED" || step === "CREATING_COMMIT") {
    workflowStatus = "CREATING_COMMIT";
  } else if (step === "COMMIT_CREATED" || step === "CREATING_PULL_REQUEST") {
    workflowStatus = "CREATING_PULL_REQUEST";
  } else if (step === "FAILED_OR_BLOCKED") {
    workflowStatus = "FAILED_OR_BLOCKED";
  }

  const verificationNotice = merged ? "Fix merged — verification pending." : null;

  return {
    approval,
    workflow: {
      workflowId: typeof wd.workflowId === "string" ? wd.workflowId : null,
      workflowStatus,
      step,
      repositoryOwner: repository.owner,
      repositoryName: repository.name,
      baseBranch: typeof wd.baseBranch === "string" ? wd.baseBranch : repository.branch,
      baseCommitSha: typeof wd.baseCommitSha === "string" ? wd.baseCommitSha : scan.commitSha,
      fixBranch: typeof wd.fixBranch === "string" ? wd.fixBranch : null,
      plannedFixBranch: typeof wd.fixBranch === "string" ? wd.fixBranch : plannedFixBranch,
      proposalId: typeof wd.proposalId === "string" ? wd.proposalId : approval.proposalId,
      patchDigest: typeof wd.patchDigest === "string" ? wd.patchDigest : approval.patchDigest,
      branchCreated: Boolean(wd.branchCreated),
      commitCreated: Boolean(wd.commitCreated),
      createdCommitSha: typeof wd.createdCommitSha === "string" ? wd.createdCommitSha : null,
      prNumber: typeof wd.prNumber === "number" ? wd.prNumber : null,
      prUrl: typeof wd.prUrl === "string" && wd.prUrl.startsWith("https://github.com/") ? wd.prUrl : null,
      prStatus,
      prCreatedAt: typeof wd.prCreatedAt === "string" ? wd.prCreatedAt : null,
      merged,
      mergedAt: typeof wd.mergedAt === "string" ? wd.mergedAt : null,
      mergeCommitSha,
      failedStep: typeof wd.failedStep === "string" ? wd.failedStep : null,
      failureCode: typeof wd.failureCode === "string" ? wd.failureCode : null,
      failureMessage: typeof wd.failureMessage === "string" ? wd.failureMessage : null,
      recoveryInstructions: Array.isArray(wd.recoveryInstructions) ? wd.recoveryInstructions.map(String) : [],
      lastSyncedAt: typeof wd.lastSyncedAt === "string" ? wd.lastSyncedAt : null,
      verificationNotice,
    },
    handoffForRescan: {
      readyForPostMergeRescan: merged,
      repositoryId: repository.id,
      baseBranch: repository.branch,
      expectedNewCommitSha: mergeCommitSha,
      previousScanCommitSha: scan.commitSha,
      message: merged
        ? "Fix merged — verification pending. Run a repository scan at the merged commit to verify detector absence (Phase 12)."
        : "Post-merge rescan handoff becomes active after the pull request is merged.",
    },
  };
}

function buildPullRequestBody(params: {
  findingId: string;
  issueId: string;
  finding: Readonly<Finding>;
  repository: { owner: string; name: string; branch: string; url: string };
  baseCommitSha: string;
  proposal: PatchProposal;
  advisoryReferences: string[];
}): string {
  const { finding, repository, baseCommitSha, proposal } = params;
  const rc = buildRootCauseAnalysis(finding, {
    repositoryName: `${repository.owner}/${repository.name}`,
    scannedBranch: repository.branch,
    sourceCommitSha: baseCommitSha,
  });
  const rem = remediationFor(finding, {
    originalSnippet: proposal.originalSourceFragment,
  });

  const lines = [
    `## Security Fix Proposal — Finding \`${params.findingId}\``,
    "",
    "> **Important Notice:** This pull request applies a developer-reviewed, context-validated patch proposal generated by BugSnap. Merging this pull request does **not** independently verify the fix; run tests and execute a post-merge BugSnap rescan to verify detector absence.",
    "",
    "### Finding & Target",
    `- **Finding ID:** \`${params.findingId}\` (Issue: \`${params.issueId}\`)`,
    `- **Detected Issue:** ${maskSecrets(finding.title)} (\`${finding.ruleId}\`)`,
    `- **Severity / Confidence:** ${finding.severity} / ${finding.confidence}`,
    `- **Affected Source Location:** \`${maskSecrets(finding.filePath)}:${finding.startLine}-${finding.endLine}\``,
    `- **Base Branch & Commit:** \`${repository.branch}\` @ \`${baseCommitSha}\``,
    `- **Approved Patch Digest:** \`${proposal.patchDigest}\``,
    "",
    "### Root Cause Explanation",
    `- **Why Detected:** ${maskSecrets(rc.whyDetected)}`,
    `- **Probable Root Cause:** ${maskSecrets(rc.probableRootCause)}`,
    "",
    "### Recommended Fix",
    maskSecrets(proposal.expectedChange),
    "",
    "### Changed Files",
    ...proposal.affectedFiles.map((f) => `- \`${maskSecrets(f)}\``),
    "",
    ...(params.advisoryReferences.length > 0
      ? [
          "### Advisory References",
          ...params.advisoryReferences.slice(0, 10).map((url) => `- ${url}`),
          "",
        ]
      : []),
    "### Verification Instructions",
    ...proposal.verificationInstructions.slice(0, 8).map((v, i) => `${i + 1}. ${maskSecrets(v)}`),
    "",
    "### Remaining Compatibility & Security Limitations",
    ...proposal.compatibilityLimitations.slice(0, 6).map((c) => `- ${maskSecrets(c)}`),
    ...rem.regressionRisks.slice(0, 3).map((r) => `- ${maskSecrets(r)}`),
    "- BugSnap does not automatically merge pull requests or mark findings FIXED upon PR creation or merge.",
  ];

  return maskSecrets(lines.join("\n"));
}

function buildRecoveryInstructions(failedStep: string, code: string | undefined, branchCreated: boolean, commitCreated: boolean, fixBranch: string | null): string[] {
  const instructions: string[] = [];
  if (code === "STALE_PROPOSAL") {
    instructions.push("Run a fresh BugSnap scan on the repository to capture the latest base commit.");
    instructions.push("Generate a new patch proposal and provide renewed developer approval before creating a PR.");
    return instructions;
  }
  if (code === "EXPIRED_OR_INVALID_CREDENTIALS" || code === "INSUFFICIENT_PERMISSIONS" || code === "READ_ONLY") {
    instructions.push("Update server-side GitHub credentials (GitHub App or repository-scoped fine-grained token with Contents: write and Pull requests: write).");
  } else if (code === "RATE_LIMITED") {
    instructions.push("Wait for the GitHub API rate limit window to reset, then click Retry GitHub pull request.");
  } else if (code === "PROTECTED_BRANCH_RESTRICTED") {
    instructions.push("Review repository branch protection and rulesets blocking writes or branch creation.");
  } else if (code === "BRANCH_CONFLICT" || code === "CONCURRENT_MODIFICATION") {
    instructions.push(`Inspect existing branch '${fixBranch ?? "bugsnap/fix-..."}' on GitHub before retrying so concurrent developer commits are never overwritten.`);
  } else {
    instructions.push("Check GitHub API availability and click Retry GitHub pull request.");
  }

  if (commitCreated && fixBranch) {
    instructions.push(`Your fix branch '${fixBranch}' and approved commit were preserved on GitHub. Retrying will resume directly at pull request creation without duplicating commits.`);
  } else if (branchCreated && fixBranch) {
    instructions.push(`Your fix branch '${fixBranch}' was created and preserved on GitHub. Retrying will reuse that branch without force pushing.`);
  }
  if (failedStep) {
    instructions.push(`Failed workflow phase: ${failedStep.toLowerCase().replaceAll("_", " ")}.`);
  }
  return instructions;
}

export async function executeGitHubFixWorkflow(params: {
  db: PrismaClient;
  github: GithubService;
  actorId: string;
  findingRow: any;
  proposalLoader: () => Promise<PatchProposal>;
  input: {
    proposalId: string;
    patchDigest: string;
    baseCommitSha: string;
    confirmed: boolean;
    branchName?: string;
  };
  maxFileBytes?: number;
  signal?: AbortSignal;
}): Promise<{ alreadyExists: boolean; workflow: GitHubFixWorkflowRecord; message: string }> {
  const { db, github, actorId, findingRow, input, signal } = params;
  const repo = findingRow.scan.repository;
  const scan = findingRow.scan;

  if (input.confirmed !== true) {
    throw new RepositoryError("Explicit developer confirmation is required before modifying GitHub.", 400, "CONFIRMATION_REQUIRED");
  }
  if (typeof input.proposalId !== "string" || !input.proposalId.trim() || input.proposalId.length > 64) {
    throw new RepositoryError("Valid proposalId is required.", 400);
  }
  if (typeof input.patchDigest !== "string" || !/^[a-f\d]{64}$/i.test(input.patchDigest)) {
    throw new RepositoryError("Valid 64-character patchDigest is required.", 400, "INVALID_PATCH_DIGEST");
  }
  if (typeof input.baseCommitSha !== "string" || !/^[a-f\d]{40}$/i.test(input.baseCommitSha)) {
    throw new RepositoryError("Valid 40-character baseCommitSha is required.", 400, "STALE_PROPOSAL");
  }

  const normalizedDigest = input.patchDigest.toLowerCase();
  const normalizedBaseSha = input.baseCommitSha.toLowerCase();
  const maxBytes = params.maxFileBytes ?? 256_000;

  // Phase 1: Short serialized DB transaction to enforce idempotency, concurrency lease, and approval binding.
  const prep = await db.$transaction(async (tx) => {
    const issue = await ensureIssue(tx, findingRow, scan);
    const lockKey = `github-fix:${repo.id}:${issue.id}`;
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${lockKey}))`;

    const freshRepo = await tx.repository.findUniqueOrThrow({ where: { id: repo.id } });
    const freshScan = await tx.repositoryScan.findUniqueOrThrow({ where: { id: scan.id } });
    const audits = await tx.repositoryAudit.findMany({
      where: { repositoryId: repo.id, issueId: issue.id },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: 40,
    });

    const state = deriveGitHubFixState({
      audits,
      repository: freshRepo,
      scan: freshScan,
      findingId: findingRow.id,
    });

    // Idempotent return if an open or merged PR already exists for the exact approved patch & commit
    if (
      (state.workflow.prStatus === "OPEN" || state.workflow.prStatus === "MERGED") &&
      state.workflow.prNumber &&
      state.workflow.prUrl &&
      state.workflow.patchDigest === normalizedDigest &&
      state.workflow.baseCommitSha?.toLowerCase() === normalizedBaseSha
    ) {
      return {
        mode: "ALREADY_EXISTS" as const,
        issueId: issue.id,
        workflow: state.workflow,
      };
    }

    // Check active lease on an in-flight request
    const latestWf = audits.find((a) => a.action === "GITHUB_FIX_WORKFLOW");
    const wd = asObj(latestWf?.details);
    const leaseExp = typeof wd?.leaseExpiresAt === "string" ? Date.parse(wd.leaseExpiresAt) : 0;
    if (
      wd &&
      ["CREATING_FIX_BRANCH", "CREATING_COMMIT", "CREATING_PULL_REQUEST"].includes(String(wd.step)) &&
      leaseExp > Date.now()
    ) {
      throw new RepositoryError(
        "A GitHub pull request workflow is already in progress for this finding.",
        409,
        "WORKFLOW_IN_PROGRESS",
      );
    }

    // Enforce explicit developer approval bound to exact repo + commit + digest
    const approval = evaluatePatchApproval(audits, freshRepo, freshScan.commitSha, normalizedDigest);
    if (!approval.approved) {
      throw new RepositoryError(
        "Developer approval is required before creating a GitHub fix branch or pull request.",
        409,
        "MISSING_APPROVAL",
      );
    }
    if (!approval.valid) {
      const code =
        approval.invalidationReason?.includes("digest")
          ? "INVALID_PATCH_DIGEST"
          : "STALE_PROPOSAL";
      throw new RepositoryError(
        approval.invalidationReason ?? "Developer approval is no longer valid; renewed approval is required.",
        409,
        code,
      );
    }
    if (
      approval.baseCommitSha?.toLowerCase() !== normalizedBaseSha ||
      freshScan.commitSha?.toLowerCase() !== normalizedBaseSha ||
      freshRepo.commitSha.toLowerCase() !== normalizedBaseSha
    ) {
      throw new RepositoryError(
        "Source commit is stale relative to the approved patch proposal. Run a fresh scan and renew approval.",
        409,
        "STALE_PROPOSAL",
      );
    }
    if (approval.patchDigest?.toLowerCase() !== normalizedDigest) {
      throw new RepositoryError(
        "Patch digest does not match the developer-approved proposal.",
        409,
        "INVALID_PATCH_DIGEST",
      );
    }
    if (approval.proposalId && approval.proposalId !== input.proposalId.trim()) {
      throw new RepositoryError(
        "Proposal identifier does not match the developer-approved proposal.",
        409,
        "INVALID_PATCH_DIGEST",
      );
    }

    const canResumePrior =
      Boolean(wd) &&
      wd?.patchDigest === normalizedDigest &&
      String(wd?.baseCommitSha ?? "").toLowerCase() === normalizedBaseSha &&
      wd?.prStatus !== "CLOSED";

    const fixBranch = validateFixBranchName(
      (canResumePrior && typeof wd?.fixBranch === "string" ? wd.fixBranch : null) ??
        input.branchName ??
        buildFixBranchName(findingRow.id),
      [freshRepo.branch, freshRepo.defaultBranch],
    );

    const resumeBranchCreated = Boolean(canResumePrior && wd?.branchCreated && wd?.fixBranch === fixBranch);
    const resumeCommitSha =
      canResumePrior && wd?.commitCreated && typeof wd?.createdCommitSha === "string" && /^[a-f\d]{40}$/i.test(wd.createdCommitSha)
        ? wd.createdCommitSha
        : null;
    const priorCreatingBranchCrash =
      canResumePrior && wd?.step === "CREATING_FIX_BRANCH" && !wd?.branchCreated;
    const priorCreatingCommitCrash =
      canResumePrior && wd?.step === "CREATING_COMMIT" && !wd?.commitCreated;

    const workflowId =
      canResumePrior && typeof wd?.workflowId === "string" ? wd.workflowId : randomUUID();

    const initialStep: GitHubFixStep = resumeCommitSha
      ? "CREATING_PULL_REQUEST"
      : resumeBranchCreated
        ? "CREATING_COMMIT"
        : "CREATING_FIX_BRANCH";

    const leaseExpiresAt = new Date(Date.now() + LEASE_TTL_MS).toISOString();
    const initialDetails = {
      workflowId,
      step: initialStep,
      findingId: findingRow.id,
      proposalId: input.proposalId.trim(),
      patchDigest: normalizedDigest,
      repositoryId: freshRepo.id,
      repositoryOwner: freshRepo.owner,
      repositoryName: freshRepo.name,
      baseBranch: freshRepo.branch,
      baseCommitSha: normalizedBaseSha,
      fixBranch,
      branchCreated: resumeBranchCreated,
      commitCreated: Boolean(resumeCommitSha),
      createdCommitSha: resumeCommitSha,
      prNumber: null,
      prUrl: null,
      prStatus: null,
      prCreatedAt: null,
      merged: false,
      mergedAt: null,
      mergeCommitSha: null,
      failedStep: null,
      failureCode: null,
      failureMessage: null,
      recoveryInstructions: [],
      leaseExpiresAt,
      lastSyncedAt: new Date().toISOString(),
    };

    await tx.repositoryAudit.create({
      data: {
        repositoryId: freshRepo.id,
        issueId: issue.id,
        actorId,
        action: "GITHUB_FIX_WORKFLOW",
        reason: maskSecrets(
          `Started GitHub fix workflow (${initialStep.toLowerCase().replaceAll("_", " ")}) on branch ${fixBranch}.`,
        ),
        details: initialDetails as unknown as Prisma.InputJsonValue,
      },
    });

    return {
      mode: "PROCEED" as const,
      issueId: issue.id,
      repo: freshRepo,
      scan: freshScan,
      workflowId,
      fixBranch,
      resumeBranchCreated,
      resumeCommitSha,
      priorCreatingBranchCrash,
      priorCreatingCommitCrash,
      baseDetails: initialDetails,
    };
  });

  if (prep.mode === "ALREADY_EXISTS") {
    return {
      alreadyExists: true,
      workflow: prep.workflow,
      message: `Pull request #${prep.workflow.prNumber} already exists for this approved patch.`,
    };
  }

  let currentStep: GitHubFixStep = prep.baseDetails.step as GitHubFixStep;
  let branchCreated = prep.resumeBranchCreated;
  let commitCreated = Boolean(prep.resumeCommitSha);
  let createdCommitSha: string | null = prep.resumeCommitSha;
  let currentDetails: Record<string, any> = { ...prep.baseDetails };

  const persistProgress = async (
    step: GitHubFixStep,
    actionReason: string,
    patch: Record<string, unknown>,
    action: "GITHUB_FIX_WORKFLOW" | "PATCH_APPROVAL_INVALIDATED" = "GITHUB_FIX_WORKFLOW",
  ) => {
    currentStep = step;
    currentDetails = {
      ...currentDetails,
      ...patch,
      step,
      branchCreated,
      commitCreated,
      createdCommitSha,
      lastSyncedAt: new Date().toISOString(),
    };
    await db.repositoryAudit.create({
      data: {
        repositoryId: prep.repo.id,
        issueId: prep.issueId,
        actorId,
        action,
        reason: github.scrubSecret(actionReason),
        details: currentDetails as unknown as Prisma.InputJsonValue,
      },
    });
  };

  try {
    // Phase 2: Verify actual GitHub write capability before modifying anything
    const writeAccess = await github.checkWriteAccess(prep.repo.owner, prep.repo.name, prep.repo.branch, signal);
    if (!writeAccess.canWrite) {
      const statusCode =
        writeAccess.status === "EXPIRED_OR_INVALID_CREDENTIALS"
          ? 401
          : writeAccess.status === "RATE_LIMITED"
            ? 429
            : writeAccess.status === "UNAVAILABLE"
              ? 502
              : 403;
      throw new RepositoryError(writeAccess.reason, statusCode, writeAccess.status);
    }

    const { token: writeToken } = await github.resolveWriteToken(prep.repo.owner, prep.repo.name, signal);

    // Phase 3: Verify live GitHub base commit has not drifted (reject stale proposals)
    const liveHead = await github.getBranchHead(prep.repo.owner, prep.repo.name, prep.repo.branch, writeToken, signal);
    if (liveHead.commitSha.toLowerCase() !== normalizedBaseSha) {
      await db.repositoryAudit.create({
        data: {
          repositoryId: prep.repo.id,
          issueId: prep.issueId,
          actorId,
          action: "PATCH_APPROVAL_INVALIDATED",
          reason: `Base branch '${prep.repo.branch}' moved on GitHub from ${normalizedBaseSha.slice(0, 10)} to ${liveHead.commitSha.slice(0, 10)}.`,
          details: { previousCommitSha: normalizedBaseSha, liveHeadSha: liveHead.commitSha },
        },
      });
      throw new RepositoryError(
        `Proposal is stale: GitHub branch '${prep.repo.branch}' moved to commit ${liveHead.commitSha.slice(0, 10)}. Run a fresh scan and renew approval.`,
        409,
        "STALE_PROPOSAL",
      );
    }

    // Phase 4: Re-load and strictly verify approved patch proposal contents against pinned GitHub blobs
    const proposal = await params.proposalLoader();
    if (!proposal.applicablePatch || (proposal.requiresLockfileRegeneration && !proposal.lockfileRegenerationValidated) || proposal.developerApprovalBlocked) {
      throw new RepositoryError(
        "Unvalidated, illustrative, or unregenerated-lockfile proposals cannot enter the GitHub write workflow.",
        409,
        "UNVALIDATED_PATCH",
      );
    }
    if (proposal.patchDigest.toLowerCase() !== normalizedDigest) {
      throw new RepositoryError(
        "Current patch proposal digest does not match the developer-approved digest; renewed approval is required.",
        409,
        "INVALID_PATCH_DIGEST",
      );
    }
    if (proposal.fileChanges.length === 0 || proposal.fileChanges.length > MAX_PATCH_FILES) {
      throw new RepositoryError("Patch file count exceeds safe repository write bounds.", 400, "PATCH_BOUNDS_EXCEEDED");
    }

    const totalDiffBytes = Buffer.byteLength(proposal.unifiedDiff, "utf8");
    if (totalDiffBytes === 0 || totalDiffBytes > MAX_TOTAL_DIFF_BYTES) {
      throw new RepositoryError("Patch diff size exceeds safe repository write bounds.", 400, "PATCH_BOUNDS_EXCEEDED");
    }

    const treeRes = await github.fetchTreeAtCommit(prep.repo.owner, prep.repo.name, normalizedBaseSha, signal);
    const treeEntries = treeRes.ok ? treeRes.tree : undefined;

    const preparedFiles: Array<{ filePath: string; content: string; mode: string }> = [];
    for (const change of proposal.fileChanges) {
      if (!isSafeRepositoryPath(change.filePath)) {
        throw new RepositoryError("Patch contains an unsafe or disallowed file path.", 400, "UNSAFE_PATH");
      }
      if (!proposal.affectedFiles.includes(change.filePath)) {
        throw new RepositoryError("Patch contains an unintended file path outside approved scope.", 400, "UNINTENDED_FILE_CHANGE");
      }
      const fetched = await github.fetchFileAtCommit(
        prep.repo.owner,
        prep.repo.name,
        normalizedBaseSha,
        change.filePath,
        maxBytes,
        signal,
        treeEntries,
      );
      if (!fetched.ok) {
        throw new RepositoryError(fetched.reason, 409, fetched.code);
      }
      if (sha256Hex(fetched.content) !== change.originalSha256) {
        throw new RepositoryError(
          `Original source content for ${change.filePath} no longer matches the approved proposal.`,
          409,
          "SOURCE_MISMATCH",
        );
      }
      const applied = applyUnifiedDiff(fetched.content, change.unifiedDiff);
      if (!applied.ok) {
        throw new RepositoryError(applied.reason, 409, "SOURCE_MISMATCH");
      }
      if (sha256Hex(applied.content) !== change.patchedSha256) {
        throw new RepositoryError(
          `Applied patch hash for ${change.filePath} did not match the approved patch digest.`,
          409,
          "INVALID_PATCH_DIGEST",
        );
      }
      if (maskSecrets(applied.content) !== applied.content || github.scrubSecret(applied.content) !== applied.content) {
        throw new RepositoryError("Patched file failed secret-redaction safety checks.", 400, "SECRET_IN_PATCH");
      }
      if (
        !/(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|Pipfile\.lock)$/i.test(change.filePath) &&
        !safeSuggestedCode(change.proposedReplacement)
      ) {
        throw new RepositoryError("Proposed code replacement failed safety checks.", 400, "UNSAFE_PATCH_CONTENT");
      }
      if (validatePatchedSyntax(change.filePath, applied.content) === false) {
        throw new RepositoryError(`Patched syntax check failed for ${change.filePath}.`, 400, "SYNTAX_INVALID");
      }
      preparedFiles.push({
        filePath: change.filePath,
        content: applied.content,
        mode: fetched.mode || change.mode || "100644",
      });
    }

    // Re-verify canonical digest matches approved digest
    const verifiedDigest = computePatchDigest({
      repositoryId: prep.repo.id,
      owner: prep.repo.owner,
      name: prep.repo.name,
      baseBranch: prep.repo.branch,
      baseCommitSha: normalizedBaseSha,
      findingId: findingRow.id,
      fileChanges: proposal.fileChanges,
    });
    if (verifiedDigest !== normalizedDigest) {
      throw new RepositoryError("Verified patch digest mismatch.", 409, "INVALID_PATCH_DIGEST");
    }

    // Phase 5A: Safe fix branch creation (never overwrite protected branches, never force push)
    if (!createdCommitSha) {
      const existingRef = await github.getBranchRef(prep.repo.owner, prep.repo.name, prep.fixBranch, writeToken, signal);
      if (existingRef.exists && existingRef.sha) {
        if (existingRef.sha.toLowerCase() !== normalizedBaseSha) {
          // Check if a prior crashed commit attempt actually succeeded on GitHub
          const tipDetails = await github.getCommitDetails(prep.repo.owner, prep.repo.name, existingRef.sha, writeToken, signal);
          if (
            (prep.resumeBranchCreated || prep.priorCreatingCommitCrash) &&
            tipDetails.parents.some((p) => p.toLowerCase() === normalizedBaseSha) &&
            tipDetails.message.includes(`Approved patch digest: ${normalizedDigest.slice(0, 16)}`)
          ) {
            branchCreated = true;
            commitCreated = true;
            createdCommitSha = existingRef.sha;
          } else {
            throw new RepositoryError(
              `Branch '${prep.fixBranch}' already exists on GitHub with an unexpected commit (${existingRef.sha.slice(0, 10)}).`,
              409,
              prep.resumeBranchCreated ? "CONCURRENT_MODIFICATION" : "BRANCH_CONFLICT",
            );
          }
        } else if (prep.resumeBranchCreated || prep.priorCreatingBranchCrash) {
          branchCreated = true;
        } else {
          throw new RepositoryError(
            `Fix branch '${prep.fixBranch}' already exists on GitHub. Resolve the naming conflict before creating a pull request.`,
            409,
            "BRANCH_CONFLICT",
          );
        }
      } else {
        await github.createBranch(prep.repo.owner, prep.repo.name, prep.fixBranch, normalizedBaseSha, writeToken, signal);
        branchCreated = true;
      }

      if (!commitCreated) {
        await persistProgress(
          "BRANCH_CREATED",
          `Created or verified dedicated fix branch ${prep.fixBranch} from ${normalizedBaseSha.slice(0, 10)}.`,
          { leaseExpiresAt: new Date(Date.now() + LEASE_TTL_MS).toISOString() },
        );
      }
    }

    // Phase 5B: Atomic Commit Creation
    if (!createdCommitSha) {
      await persistProgress(
        "CREATING_COMMIT",
        `Creating atomic commit for ${preparedFiles.map((f) => f.filePath).join(", ")} on ${prep.fixBranch}.`,
        { leaseExpiresAt: new Date(Date.now() + LEASE_TTL_MS).toISOString() },
      );

      // Re-verify branch tip still matches baseCommitSha before creating commit
      const refCheck = await github.getBranchRef(prep.repo.owner, prep.repo.name, prep.fixBranch, writeToken, signal);
      if (!refCheck.exists || refCheck.sha?.toLowerCase() !== normalizedBaseSha) {
        throw new RepositoryError(
          `Fix branch '${prep.fixBranch}' changed concurrently before commit creation.`,
          409,
          "CONCURRENT_MODIFICATION",
        );
      }

      const treeEntriesForCommit: Array<{ path: string; mode: string; sha: string }> = [];
      for (const file of preparedFiles) {
        const blob = await github.createBlob(prep.repo.owner, prep.repo.name, file.content, writeToken, signal);
        treeEntriesForCommit.push({ path: file.filePath, mode: file.mode, sha: blob.sha });
      }
      const newTree = await github.createTree(
        prep.repo.owner,
        prep.repo.name,
        liveHead.treeSha,
        treeEntriesForCommit,
        writeToken,
        signal,
      );
      const commitMsg = [
        `fix(security): remediate finding ${findingRow.id}`,
        "",
        `Rule: ${findingRow.ruleId}`,
        `Affected files: ${preparedFiles.map((f) => f.filePath).join(", ")}`,
        `Base commit: ${normalizedBaseSha}`,
        `Approved patch digest: ${normalizedDigest.slice(0, 16)}`,
        "",
        "Applied from developer-approved BugSnap remediation proposal. Run CI tests and rescan post-merge.",
      ].join("\n");
      const createdCommit = await github.createCommit(
        prep.repo.owner,
        prep.repo.name,
        { message: commitMsg, treeSha: newTree.sha, parentSha: normalizedBaseSha },
        writeToken,
        signal,
      );

      // Final hard guard before updating ref
      validateFixBranchName(prep.fixBranch, [prep.repo.branch, prep.repo.defaultBranch]);
      await github.updateBranchRef(prep.repo.owner, prep.repo.name, prep.fixBranch, createdCommit.sha, writeToken, signal);

      commitCreated = true;
      createdCommitSha = createdCommit.sha;
      await persistProgress(
        "COMMIT_CREATED",
        `Committed approved fix ${createdCommitSha.slice(0, 10)} to ${prep.fixBranch}.`,
        { leaseExpiresAt: new Date(Date.now() + LEASE_TTL_MS).toISOString() },
      );
    }

    // Phase 5C: Create Pull Request (idempotent check first)
    await persistProgress(
      "CREATING_PULL_REQUEST",
      `Opening pull request from ${prep.fixBranch} into ${prep.repo.branch}.`,
      { leaseExpiresAt: new Date(Date.now() + LEASE_TTL_MS).toISOString() },
    );

    let pr = await github.findPullRequestForBranch(
      prep.repo.owner,
      prep.repo.name,
      prep.fixBranch,
      prep.repo.branch,
      writeToken,
      signal,
    );
    let alreadyAdoptedPr = false;
    if (pr && (pr.state === "open" || pr.merged)) {
      alreadyAdoptedPr = true;
    } else {
      const prTitle = github
        .scrubSecret(`fix(security): remediate ${findingRow.ruleId} in ${findingRow.filePath} (${findingRow.id})`)
        .slice(0, 200);
      const prBody = buildPullRequestBody({
        findingId: findingRow.id,
        issueId: prep.issueId,
        finding: findingRow,
        repository: prep.repo,
        baseCommitSha: normalizedBaseSha,
        proposal,
        advisoryReferences: Array.isArray(findingRow.references) ? findingRow.references : [],
      });
      pr = await github.createPullRequest(
        prep.repo.owner,
        prep.repo.name,
        {
          title: prTitle,
          body: prBody,
          head: prep.fixBranch,
          base: prep.repo.branch,
        },
        writeToken,
        signal,
      );
    }

    const finalPrStatus = pr.merged ? "MERGED" : pr.state === "closed" ? "CLOSED" : "OPEN";
    const finalStep: GitHubFixStep =
      finalPrStatus === "MERGED"
        ? "PULL_REQUEST_MERGED"
        : finalPrStatus === "CLOSED"
          ? "PULL_REQUEST_CLOSED"
          : "PULL_REQUEST_OPEN";

    await persistProgress(
      finalStep,
      pr.merged
        ? `Pull request #${pr.number} is merged (${pr.url}). Fix merged — verification pending.`
        : `Pull request #${pr.number} opened (${pr.url}) from ${prep.fixBranch} into ${prep.repo.branch}.`,
      {
        prNumber: pr.number,
        prUrl: pr.url,
        prStatus: finalPrStatus,
        prCreatedAt: pr.createdAt,
        merged: pr.merged,
        mergedAt: pr.mergedAt,
        mergeCommitSha: pr.mergeCommitSha,
        failedStep: null,
        failureCode: null,
        failureMessage: null,
        recoveryInstructions: [],
        leaseExpiresAt: null,
      },
    );

    const auditsAfter = await db.repositoryAudit.findMany({
      where: { repositoryId: prep.repo.id, issueId: prep.issueId },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: 40,
    });
    const derived = deriveGitHubFixState({
      audits: auditsAfter,
      repository: prep.repo,
      scan: prep.scan,
      findingId: findingRow.id,
      proposal,
    });

    return {
      alreadyExists: alreadyAdoptedPr,
      workflow: derived.workflow,
      message: pr.merged
        ? "Fix merged — verification pending."
        : `Pull request #${pr.number} created on ${prep.repo.owner}/${prep.repo.name}. Finding remains open until fixed and verified by rescan.`,
    };
  } catch (err) {
    const repoErr =
      err instanceof RepositoryError
        ? err
        : new RepositoryError("GitHub fix workflow failed safely. Retry without deleting preserved branch state.", 502, "UNAVAILABLE");
    const safeMsg = github.scrubSecret(repoErr.message);
    const recovery = buildRecoveryInstructions(
      currentStep,
      repoErr.code,
      branchCreated,
      commitCreated,
      prep.fixBranch,
    );

    await db.repositoryAudit
      .create({
        data: {
          repositoryId: prep.repo.id,
          issueId: prep.issueId,
          actorId,
          action: "GITHUB_FIX_WORKFLOW",
          reason: github.scrubSecret(`GitHub workflow failed at ${currentStep}: ${safeMsg}`),
          details: {
            ...currentDetails,
            step: "FAILED_OR_BLOCKED",
            branchCreated,
            commitCreated,
            createdCommitSha,
            failedStep: currentStep,
            failureCode: repoErr.code ?? "FAILED",
            failureMessage: safeMsg,
            recoveryInstructions: recovery,
            leaseExpiresAt: null,
            lastSyncedAt: new Date().toISOString(),
          } as unknown as Prisma.InputJsonValue,
        },
      })
      .catch(() => {});

    throw new RepositoryError(safeMsg, repoErr.statusCode, repoErr.code);
  }
}

export async function refreshPullRequestStatus(params: {
  db: PrismaClient;
  github: GithubService;
  actorId: string;
  findingRow: any;
  signal?: AbortSignal;
  limits?: ScanConfig;
  callerAuthorizedForScan?: boolean;
  onVerificationQueued?: () => void;
}): Promise<{
  workflow: GitHubFixWorkflowRecord;
  handoffForRescan: RescanHandoffInfo;
  message: string;
  autoVerificationTriggered: boolean;
  verificationScanId: string | null;
  verification?: FixVerificationRecord;
}> {
  const {
    db,
    github,
    actorId,
    findingRow,
    signal,
    limits,
    callerAuthorizedForScan = false,
    onVerificationQueued,
  } = params;
  const repo = findingRow.scan.repository;
  const scan = findingRow.scan;

  if (!findingRow.issueId) {
    throw new RepositoryError("No pull request workflow exists for this finding yet.", 404, "NOT_FOUND");
  }

  const audits = await db.repositoryAudit.findMany({
    where: { repositoryId: repo.id, issueId: findingRow.issueId },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 40,
  });
  const currentState = deriveGitHubFixState({
    audits,
    repository: repo,
    scan,
    findingId: findingRow.id,
  });

  if (!currentState.workflow.prNumber) {
    throw new RepositoryError("No GitHub pull request has been created for this finding yet.", 409, "NO_PULL_REQUEST");
  }

  let token: string | undefined;
  if (github.hasWriteCredentials()) {
    try {
      token = (await github.resolveWriteToken(repo.owner, repo.name, signal)).token;
    } catch {
      token = undefined;
    }
  }

  const pr = await github.getPullRequest(repo.owner, repo.name, currentState.workflow.prNumber, token, signal);
  const prStatus = pr.merged ? "MERGED" : pr.state === "closed" ? "CLOSED" : "OPEN";
  const step: GitHubFixStep =
    prStatus === "MERGED"
      ? "PULL_REQUEST_MERGED"
      : prStatus === "CLOSED"
        ? "PULL_REQUEST_CLOSED"
        : "PULL_REQUEST_OPEN";

  const latestWf = audits.find((a) => a.action === "GITHUB_FIX_WORKFLOW" || a.action === "GITHUB_PR_STATUS");
  const prevDetails = asObj(latestWf?.details) ?? {};
  const syncedBaseBranch = pr.baseRef || (typeof prevDetails.baseBranch === "string" ? prevDetails.baseBranch : repo.branch);

  await db.repositoryAudit.create({
    data: {
      repositoryId: repo.id,
      issueId: findingRow.issueId,
      actorId,
      action: "GITHUB_PR_STATUS",
      reason: pr.merged
        ? `Pull request #${pr.number} merged (${pr.mergeCommitSha?.slice(0, 10) ?? "commit unknown"}). Fix merged — verification pending.`
        : `Pull request #${pr.number} status synced: ${prStatus.toLowerCase()}.`,
      details: {
        ...prevDetails,
        step,
        findingId: findingRow.id,
        baseBranch: syncedBaseBranch,
        prHeadRef: pr.headRef,
        prNumber: pr.number,
        prUrl: pr.url,
        prStatus,
        prCreatedAt: pr.createdAt,
        merged: pr.merged,
        mergedAt: pr.mergedAt,
        mergeCommitSha: pr.mergeCommitSha,
        failedStep: null,
        failureCode: null,
        failureMessage: null,
        recoveryInstructions: [],
        leaseExpiresAt: null,
        lastSyncedAt: new Date().toISOString(),
      } as unknown as Prisma.InputJsonValue,
    },
  });

  const updatedAudits = await db.repositoryAudit.findMany({
    where: { repositoryId: repo.id, issueId: findingRow.issueId },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 40,
  });
  const next = deriveGitHubFixState({
    audits: updatedAudits,
    repository: repo,
    scan,
    findingId: findingRow.id,
  });

  let autoVerificationTriggered = false;
  let verificationScanId: string | null = null;
  if (pr.merged && limits) {
    const policy = await getVerificationPolicy(db, repo.id);
    if (policy.autoVerifyOnMerge && (callerAuthorizedForScan || policy.explicitlyConfigured)) {
      const enqueueRes = await enqueueVerificationScan({
        db,
        findingRow,
        actorId,
        limits,
        trigger: "AUTO_ON_MERGE",
        automatic: true,
      });
      autoVerificationTriggered = enqueueRes.enqueued;
      verificationScanId = enqueueRes.scan?.id ?? null;
      if (enqueueRes.enqueued) {
        onVerificationQueued?.();
      }
    }
  }

  const verification = await evaluateFixVerification({ db, findingRow });

  return {
    workflow: next.workflow,
    handoffForRescan: next.handoffForRescan,
    autoVerificationTriggered,
    verificationScanId,
    verification,
    message: pr.merged
      ? "Fix merged — verification pending."
      : prStatus === "CLOSED"
        ? `Pull request #${pr.number} is closed without merging.`
        : `Pull request #${pr.number} is open.`,
  };
}
