import { Prisma, type PrismaClient } from "../generated/prisma/client.js";
import { maskSecrets } from "./analysis.js";
import { parseOsvContext } from "./analysis-engine.js";
import type { ScanConfig } from "./config.js";
import type { CoverageDiagnostics } from "./diagnostics.js";
import { RepositoryError } from "./github.js";
import { deriveGitHubFixState, type GitHubFixWorkflowRecord } from "./github-fix.js";
import type { ManifestLockfileMismatch } from "./lockfiles.js";
import { isVersionAffectedByAdvisory, OsvAdvisoryClient, type OsvAdvisoryDetail } from "./osv-advisories.js";
import { RULE_SEMANTICS_VERSIONS, enabledRuleIds } from "./rules.js";

type DbOrTx = PrismaClient | Prisma.TransactionClient;

export type FixVerificationResultStatus =
  | "VERIFICATION_PENDING"
  | "VERIFIED_DETECTOR_FIX"
  | "FINDING_PERSISTS"
  | "FINDING_REGRESSED"
  | "VERIFICATION_INCONCLUSIVE"
  | "VERIFICATION_FAILED"
  | "VERIFICATION_BLOCKED";

export interface VerificationPolicy {
  autoVerifyOnMerge: boolean;
  autoCloseLinkedReports: boolean;
  updatedAt: string | null;
  updatedBy: string | null;
  explicitlyConfigured: boolean;
}

export interface VerificationContext {
  mode: "POST_MERGE_VERIFICATION";
  findingId: string;
  issueId: string;
  workflowId: string;
  originalScanId: string;
  originalCommitSha: string | null;
  approvedPatchDigest: string | null;
  prNumber: number;
  prUrl: string | null;
  baseBranch: string;
  fixBranch: string | null;
  pinnedCommitSha: string;
  requestedBy: string;
  requestedAt: string;
  trigger: "AUTO_ON_MERGE" | "MANUAL_VERIFY" | "MANUAL_RETRY";
  closeLinkedReportRequested?: boolean;
  branchHeadSha?: string | null;
  branchAdvanced?: boolean;
}

export interface ScanDependencySnapshot {
  resolved: Array<{ name: string; version: string; ecosystem: "npm" | "PyPI" }>;
  lockfileSnapshots: Array<{
    filePath: string;
    ecosystem: "npm" | "PyPI";
    packages: Record<string, string[]>;
  }>;
  declaredSnapshots: Array<{
    filePath: string;
    ecosystem: "npm" | "PyPI";
    packages: Record<string, string>;
  }>;
  manifestLockfileMismatches: ManifestLockfileMismatch[];
  failedFilePaths: string[];
}

export interface ScanDetectorConfigSnapshot {
  scannerVersion: string;
  enabledRules: string[];
  disabledRules: string[];
  ruleSemantics: Record<string, string>;
}

export interface ScanTreeSummarySnapshot {
  totalEntries: number;
  truncated: boolean;
  oversizedPaths: string[];
  allTreePathsSample: string[];
}

export interface DependencyVerificationDetail {
  ecosystem: "npm" | "PyPI" | null;
  packageName: string | null;
  originalAdvisoryId: string | null;
  originalVersion: string | null;
  verifiedResolvedVersions: string[];
  manifestDeclaredVersions: string[];
  lockfileConsistent: boolean;
  lockfileMismatchReason: string | null;
  osvLookupSucceeded: boolean;
  advisoryStillApplicable: boolean | null;
  concurrentAdvisoriesOnPackage: Array<{
    advisoryId: string;
    title: string;
    status: string;
    severity: string;
    filePath: string;
  }>;
  newlyIntroducedAdvisories: Array<{
    findingId: string | null;
    issueId: string | null;
    advisoryId: string | null;
    packageName: string | null;
    title: string;
    severity: string;
    filePath: string;
    samePackage: boolean;
  }>;
}

export interface SourceVerificationDetail {
  affectedFilePath: string;
  fileInTargetTree: boolean | null;
  fileInspectedAtTargetCommit: boolean;
  fileDeletedOrRenamed: boolean;
  sameRuleNewFindingsInFile: Array<{
    findingId: string;
    filePath: string;
    startLine: number;
    title: string;
  }>;
  sameRuleNewFindingsElsewhere: Array<{
    findingId: string;
    filePath: string;
    startLine: number;
    title: string;
  }>;
  detectorEnabled: boolean;
  detectorSemanticsComparable: boolean;
  scannerVersionMatch: boolean;
  coverageNotes: string[];
}

export interface VerificationComparisonSummary {
  originalFindings: number;
  currentFindings: number;
  verifiedDetectorFixes: number;
  persistingFindings: number;
  newFindings: number;
  regressedFindings: number;
  inconclusiveFindings: number;
}

export interface FixVerificationRecord {
  resultStatus: FixVerificationResultStatus;
  summary: string;
  originalFindingId: string;
  originalIssueId: string | null;
  originalFindingStatus: string;
  originalClassification: string;
  originalScanId: string;
  originalCommitSha: string | null;
  approvedPatch: {
    approved: boolean;
    proposalId: string | null;
    patchDigest: string | null;
    approvedAt: string | null;
    approvedBy: string | null;
  };
  pullRequest: {
    workflowId: string | null;
    prNumber: number | null;
    prUrl: string | null;
    prStatus: "OPEN" | "MERGED" | "CLOSED" | null;
    baseBranch: string;
    fixBranch: string | null;
    merged: boolean;
    mergedAt: string | null;
    mergeCommitSha: string | null;
  };
  verificationScan: {
    id: string | null;
    status: string | null;
    commitSha: string | null;
    branchHeadSha: string | null;
    branchAdvanced: boolean;
    scannerVersion: string | null;
    enabledRules: string[];
    ruleSemanticsVersion: string | null;
    originalRuleSemanticsVersion: string | null;
    startedAt: string | null;
    completedAt: string | null;
    coverageComplete: boolean | null;
  };
  policy: VerificationPolicy;
  linkedReport: {
    reportId: string | null;
    title: string | null;
    status: string | null;
    autoClosePermitted: boolean;
    developerApprovedClosure: boolean;
    allLinkedFindingsVerified: boolean;
    remainingUnresolvedCount: number;
    closureBlockedReason: string | null;
  };
  dependencyVerification: DependencyVerificationDetail | null;
  sourceVerification: SourceVerificationDetail | null;
  comparisonSummary: VerificationComparisonSummary | null;
  verificationEvidence: string[];
  remainingLimitations: string[];
  lastVerifiedAt: string | null;
  canVerify: boolean;
  canRetry: boolean;
  regressionDetected: boolean;
  regressedScanId: string | null;
  regressedCommitSha: string | null;
}

export interface VerificationReportDocument {
  reportVersion: "1.0";
  generatedAt: string;
  filename: string;
  repository: {
    id: string;
    name: string;
    url: string;
    branch: string;
  };
  verification: FixVerificationRecord;
  markdown: string;
}

export const DEFAULT_VERIFICATION_POLICY: VerificationPolicy = {
  autoVerifyOnMerge: true,
  autoCloseLinkedReports: false,
  updatedAt: null,
  updatedBy: null,
  explicitlyConfigured: false,
};

const VALID_SHA = /^[0-9a-f]{40}$/i;

function asObj(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function normalizeSha(sha: string | null | undefined): string | null {
  if (typeof sha !== "string") return null;
  const trimmed = sha.trim().toLowerCase();
  return VALID_SHA.test(trimmed) ? trimmed : null;
}

export function isSuppressedIssue(issue: {
  suppressed?: boolean | null;
  suppressionExpiresAt?: Date | string | null;
} | null | undefined): boolean {
  if (!issue?.suppressed) return false;
  if (!issue.suppressionExpiresAt) return true;
  return new Date(issue.suppressionExpiresAt) > new Date();
}

export function extractVerificationContext(scan: { githubStatus?: unknown } | null | undefined): VerificationContext | null {
  const root = asObj(scan?.githubStatus);
  const ctx = asObj(root?.verificationContext);
  if (!ctx || ctx.mode !== "POST_MERGE_VERIFICATION") return null;
  if (typeof ctx.findingId !== "string" || typeof ctx.workflowId !== "string" || typeof ctx.pinnedCommitSha !== "string") {
    return null;
  }
  return ctx as unknown as VerificationContext;
}

export function extractDetectorConfig(scan: {
  scannerVersion?: string;
  enabledRules?: string[];
  githubStatus?: unknown;
}): ScanDetectorConfigSnapshot {
  const root = asObj(scan.githubStatus);
  const cfg = asObj(root?.detectorConfig);
  const rawSemantics = asObj(cfg?.ruleSemantics);
  const ruleSemantics: Record<string, string> = {};
  if (rawSemantics) {
    for (const [k, v] of Object.entries(rawSemantics)) {
      if (typeof v === "string") ruleSemantics[k] = v;
    }
  }
  return {
    scannerVersion: typeof cfg?.scannerVersion === "string" ? cfg.scannerVersion : (scan.scannerVersion ?? "2.0.0"),
    enabledRules: Array.isArray(cfg?.enabledRules)
      ? cfg.enabledRules.filter((x): x is string => typeof x === "string")
      : (scan.enabledRules ?? []),
    disabledRules: Array.isArray(cfg?.disabledRules)
      ? cfg.disabledRules.filter((x): x is string => typeof x === "string")
      : [],
    ruleSemantics,
  };
}

export function extractTreeSummary(scan: { githubStatus?: unknown }): ScanTreeSummarySnapshot | null {
  const root = asObj(scan.githubStatus);
  const summary = asObj(root?.treeSummary);
  if (!summary) return null;
  return {
    totalEntries: Number(summary.totalEntries) || 0,
    truncated: Boolean(summary.truncated),
    oversizedPaths: Array.isArray(summary.oversizedPaths)
      ? summary.oversizedPaths.filter((p): p is string => typeof p === "string")
      : [],
    allTreePathsSample: Array.isArray(summary.allTreePathsSample)
      ? summary.allTreePathsSample.filter((p): p is string => typeof p === "string")
      : [],
  };
}

export function extractDependencySnapshot(scan: { githubStatus?: unknown }): ScanDependencySnapshot | null {
  const root = asObj(scan.githubStatus);
  const snap = asObj(root?.dependencySnapshot);
  if (!snap) return null;
  return {
    resolved: Array.isArray(snap.resolved) ? (snap.resolved as ScanDependencySnapshot["resolved"]) : [],
    lockfileSnapshots: Array.isArray(snap.lockfileSnapshots)
      ? (snap.lockfileSnapshots as ScanDependencySnapshot["lockfileSnapshots"])
      : [],
    declaredSnapshots: Array.isArray(snap.declaredSnapshots)
      ? (snap.declaredSnapshots as ScanDependencySnapshot["declaredSnapshots"])
      : [],
    manifestLockfileMismatches: Array.isArray(snap.manifestLockfileMismatches)
      ? (snap.manifestLockfileMismatches as ManifestLockfileMismatch[])
      : [],
    failedFilePaths: Array.isArray(snap.failedFilePaths)
      ? snap.failedFilePaths.filter((p): p is string => typeof p === "string")
      : [],
  };
}

export function derivePolicyFromAudits(
  audits: Array<{ action: string; actorId?: string | null; details?: unknown; createdAt?: Date | string }>,
): VerificationPolicy {
  const latest = audits
    .filter((a) => a.action === "VERIFICATION_POLICY")
    .sort((a, b) => new Date(b.createdAt ?? 0).getTime() - new Date(a.createdAt ?? 0).getTime())[0];
  if (!latest) return { ...DEFAULT_VERIFICATION_POLICY };
  const details = asObj(latest.details);
  return {
    autoVerifyOnMerge:
      typeof details?.autoVerifyOnMerge === "boolean"
        ? details.autoVerifyOnMerge
        : DEFAULT_VERIFICATION_POLICY.autoVerifyOnMerge,
    autoCloseLinkedReports:
      typeof details?.autoCloseLinkedReports === "boolean"
        ? details.autoCloseLinkedReports
        : DEFAULT_VERIFICATION_POLICY.autoCloseLinkedReports,
    updatedAt: latest.createdAt ? new Date(latest.createdAt).toISOString() : null,
    updatedBy: latest.actorId ?? null,
    explicitlyConfigured: true,
  };
}

export async function getVerificationPolicy(db: DbOrTx, repositoryId: string): Promise<VerificationPolicy> {
  const audits = await db.repositoryAudit.findMany({
    where: { repositoryId, action: "VERIFICATION_POLICY" },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 5,
  });
  return derivePolicyFromAudits(audits);
}

export async function setRepositoryVerificationPolicy(params: {
  db: PrismaClient;
  repositoryId: string;
  actorId: string;
  autoVerifyOnMerge?: boolean;
  autoCloseLinkedReports?: boolean;
  reason?: string;
  scope?: "REPOSITORY" | "WORKSPACE";
  workspaceId?: string;
}): Promise<VerificationPolicy> {
  const current = await getVerificationPolicy(params.db, params.repositoryId);
  const autoVerifyOnMerge =
    typeof params.autoVerifyOnMerge === "boolean" ? params.autoVerifyOnMerge : current.autoVerifyOnMerge;
  const autoCloseLinkedReports =
    typeof params.autoCloseLinkedReports === "boolean" ? params.autoCloseLinkedReports : current.autoCloseLinkedReports;
  const now = new Date().toISOString();
  const audit = await params.db.repositoryAudit.create({
    data: {
      repositoryId: params.repositoryId,
      actorId: params.actorId,
      action: "VERIFICATION_POLICY",
      reason:
        maskSecrets(params.reason ?? "").trim() ||
        `Verification policy updated: autoVerifyOnMerge=${autoVerifyOnMerge}, autoCloseLinkedReports=${autoCloseLinkedReports}.`,
      details: {
        autoVerifyOnMerge,
        autoCloseLinkedReports,
        scope: params.scope ?? "REPOSITORY",
        ...(params.workspaceId ? { workspaceId: params.workspaceId } : {}),
        updatedAt: now,
      } as unknown as Prisma.InputJsonValue,
    },
  });
  return {
    autoVerifyOnMerge,
    autoCloseLinkedReports,
    updatedAt: audit.createdAt.toISOString(),
    updatedBy: params.actorId,
    explicitlyConfigured: true,
  };
}

export async function setWorkspaceVerificationPolicy(params: {
  db: PrismaClient;
  workspaceId: string;
  actorId: string;
  autoVerifyOnMerge?: boolean;
  autoCloseLinkedReports?: boolean;
  reason?: string;
}): Promise<{ policy: VerificationPolicy; updatedRepositories: number }> {
  const repos = await params.db.repository.findMany({
    where: { project: { workspaceId: params.workspaceId } },
    select: { id: true },
  });
  let lastPolicy: VerificationPolicy = {
    autoVerifyOnMerge: params.autoVerifyOnMerge ?? DEFAULT_VERIFICATION_POLICY.autoVerifyOnMerge,
    autoCloseLinkedReports: params.autoCloseLinkedReports ?? DEFAULT_VERIFICATION_POLICY.autoCloseLinkedReports,
    updatedAt: new Date().toISOString(),
    updatedBy: params.actorId,
    explicitlyConfigured: true,
  };
  for (const r of repos) {
    lastPolicy = await setRepositoryVerificationPolicy({
      db: params.db,
      repositoryId: r.id,
      actorId: params.actorId,
      autoVerifyOnMerge: params.autoVerifyOnMerge,
      autoCloseLinkedReports: params.autoCloseLinkedReports,
      reason: params.reason,
      scope: "WORKSPACE",
      workspaceId: params.workspaceId,
    });
  }
  return { policy: lastPolicy, updatedRepositories: repos.length };
}

function nonFatalBlockOrThrow(
  automatic: boolean,
  message: string,
  statusCode: number,
  code: string,
): { enqueued: false; blocked: true; deduplicated: false; status: "VERIFICATION_BLOCKED"; reason: string; scan: null } {
  if (!automatic) {
    throw new RepositoryError(message, statusCode, code);
  }
  return {
    enqueued: false,
    blocked: true,
    deduplicated: false,
    status: "VERIFICATION_BLOCKED",
    reason: message,
    scan: null,
  };
}

export async function enqueueVerificationScan(params: {
  db: PrismaClient;
  findingRow: any;
  actorId: string;
  limits: ScanConfig;
  trigger: "AUTO_ON_MERGE" | "MANUAL_VERIFY" | "MANUAL_RETRY";
  forceRetry?: boolean;
  closeLinkedReportRequested?: boolean;
  automatic?: boolean;
}): Promise<{
  enqueued: boolean;
  blocked: boolean;
  deduplicated: boolean;
  status: FixVerificationResultStatus;
  reason: string;
  scan: any | null;
}> {
  const { db, findingRow, actorId, limits, trigger, forceRetry = false, closeLinkedReportRequested, automatic = false } = params;
  const repo = findingRow.scan.repository;
  const originalScan = findingRow.scan;

  if (!findingRow.issueId || !findingRow.issue) {
    return nonFatalBlockOrThrow(automatic, "Finding issue identity has not been initialized.", 409, "ISSUE_MISSING");
  }

  const issue = findingRow.issue;
  if (issue.classification === "FALSE_POSITIVE" || issue.classification === "ACCEPTED_RISK" || isSuppressedIssue(issue)) {
    const reason = "Cannot verify fix or mark fixed when finding is suppressed, accepted risk, or false positive.";
    await db.repositoryAudit.create({
      data: {
        repositoryId: repo.id,
        issueId: issue.id,
        actorId,
        action: "FIX_VERIFICATION",
        reason,
        details: {
          status: "VERIFICATION_BLOCKED",
          findingId: findingRow.id,
          classification: issue.classification,
          suppressed: isSuppressedIssue(issue),
          evaluatedAt: new Date().toISOString(),
        } as unknown as Prisma.InputJsonValue,
      },
    });
    return nonFatalBlockOrThrow(automatic, reason, 409, "VERIFICATION_BLOCKED");
  }

  const audits = await db.repositoryAudit.findMany({
    where: { repositoryId: repo.id, OR: [{ issueId: issue.id }, { issueId: null }] },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 60,
  });
  const issueAudits = audits.filter((a) => a.issueId === issue.id);
  const ghState = deriveGitHubFixState({
    audits: issueAudits,
    repository: repo,
    scan: originalScan,
    findingId: findingRow.id,
  });
  const wf = ghState.workflow;

  if (!wf.workflowId || !wf.prNumber) {
    return nonFatalBlockOrThrow(automatic, "No GitHub pull request workflow exists for this finding.", 409, "NO_PULL_REQUEST");
  }
  if (!wf.merged || wf.prStatus !== "MERGED") {
    const msg =
      wf.prStatus === "CLOSED"
        ? `Pull request #${wf.prNumber} was closed without merging.`
        : `Pull request #${wf.prNumber} has not merged yet.`;
    return nonFatalBlockOrThrow(automatic, msg, 409, "PR_NOT_MERGED");
  }

  const mergeCommitSha = normalizeSha(wf.mergeCommitSha);
  if (!mergeCommitSha) {
    const reason = `Pull request #${wf.prNumber} is marked merged, but GitHub did not provide a valid 40-character merge commit SHA. Branch head cannot be substituted silently.`;
    await db.repositoryAudit.create({
      data: {
        repositoryId: repo.id,
        issueId: issue.id,
        actorId,
        action: "FIX_VERIFICATION",
        reason,
        details: {
          status: "VERIFICATION_BLOCKED",
          findingId: findingRow.id,
          workflowId: wf.workflowId,
          prNumber: wf.prNumber,
          evaluatedAt: new Date().toISOString(),
        } as unknown as Prisma.InputJsonValue,
      },
    });
    return nonFatalBlockOrThrow(automatic, reason, 409, "MISSING_MERGE_COMMIT");
  }

  if (wf.repositoryOwner.toLowerCase() !== repo.owner.toLowerCase() || wf.repositoryName.toLowerCase() !== repo.name.toLowerCase()) {
    const reason = `Pull request repository ${wf.repositoryOwner}/${wf.repositoryName} does not match ${repo.owner}/${repo.name}.`;
    return nonFatalBlockOrThrow(automatic, reason, 409, "REPOSITORY_MISMATCH");
  }
  if (wf.baseBranch !== repo.branch) {
    const reason = `Pull request base branch '${wf.baseBranch}' does not match tracked branch '${repo.branch}'.`;
    await db.repositoryAudit.create({
      data: {
        repositoryId: repo.id,
        issueId: issue.id,
        actorId,
        action: "FIX_VERIFICATION",
        reason,
        details: {
          status: "VERIFICATION_BLOCKED",
          findingId: findingRow.id,
          workflowId: wf.workflowId,
          prNumber: wf.prNumber,
          mergeCommitSha,
          evaluatedAt: new Date().toISOString(),
        } as unknown as Prisma.InputJsonValue,
      },
    });
    return nonFatalBlockOrThrow(automatic, reason, 409, "BRANCH_MISMATCH");
  }

  const project = await db.project.findUniqueOrThrow({ where: { id: repo.projectId }, select: { workspaceId: true } });

  const txResult = await db.$transaction(async (tx) => {
    // Share the same workspace advisory lock as POST /repositories/:repositoryId/scans
    // so manual scans and verification scans serialize cleanly against the one-active-scan index.
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${project.workspaceId}))`;
    const recentScans = await tx.repositoryScan.findMany({
      where: { repositoryId: repo.id },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: 60,
    });

    // Deduplicate: active scan on exact commit or exact workflow
    const activeMatch = recentScans.find((s) => {
      if (s.status !== "QUEUED" && s.status !== "RUNNING") return false;
      const ctx = extractVerificationContext(s);
      return (
        (ctx?.workflowId === wf.workflowId && normalizeSha(ctx.pinnedCommitSha) === mergeCommitSha) ||
        normalizeSha(s.commitSha) === mergeCommitSha
      );
    });
    if (activeMatch) {
      return {
        enqueued: false,
        blocked: false,
        deduplicated: true,
        status: "VERIFICATION_PENDING" as FixVerificationResultStatus,
        reason: `Verification scan ${activeMatch.id} is already ${activeMatch.status.toLowerCase()} for commit ${mergeCommitSha.slice(0, 10)}.`,
        scan: activeMatch,
      };
    }

    // Prevent hitting RepositoryScan_one_active_per_repository when another repository scan is active
    const otherActive = recentScans.find((s) => s.status === "QUEUED" || s.status === "RUNNING");
    if (otherActive) {
      if (automatic) {
        return {
          enqueued: false,
          blocked: false,
          deduplicated: true,
          status: "VERIFICATION_PENDING" as FixVerificationResultStatus,
          reason: `Another repository scan (${otherActive.id}) is currently ${otherActive.status.toLowerCase()}; trigger Verify Fix once it completes.`,
          scan: otherActive,
        };
      }
      throw new RepositoryError(
        "A scan is already queued or running for this repository. Wait for it to finish before verifying.",
        409,
        "SCAN_IN_PROGRESS",
      );
    }

    if (!forceRetry) {
      const completedMatch = recentScans.find((s) => {
        if (s.status !== "COMPLETED") return false;
        const ctx = extractVerificationContext(s);
        return (
          (ctx?.workflowId === wf.workflowId && normalizeSha(ctx.pinnedCommitSha) === mergeCommitSha) ||
          normalizeSha(s.commitSha) === mergeCommitSha
        );
      });
      if (completedMatch) {
        return {
          enqueued: false,
          blocked: false,
          deduplicated: true,
          status: "VERIFICATION_PENDING" as FixVerificationResultStatus,
          reason: `Merged commit ${mergeCommitSha.slice(0, 10)} has already been scanned in ${completedMatch.id}.`,
          scan: completedMatch,
        };
      }

      const failedMatch = recentScans.find((s) => {
        if (s.status !== "FAILED" && s.status !== "CANCELLED") return false;
        const ctx = extractVerificationContext(s);
        return ctx?.workflowId === wf.workflowId && normalizeSha(ctx.pinnedCommitSha) === mergeCommitSha;
      });
      if (failedMatch && automatic) {
        return {
          enqueued: false,
          blocked: false,
          deduplicated: true,
          status: "VERIFICATION_FAILED" as FixVerificationResultStatus,
          reason: `Previous verification attempt failed (${failedMatch.error ?? "scan failed"}). Use Retry Failed Verification to re-attempt.`,
          scan: failedMatch,
        };
      }
    }

    const month = new Date();
    month.setUTCDate(1);
    month.setUTCHours(0, 0, 0, 0);
    const monthlyCount = await tx.repositoryScan.count({
      where: {
        repository: { project: { workspaceId: project.workspaceId } },
        createdAt: { gte: month },
      },
    });
    if (monthlyCount >= limits.monthlyScans) {
      if (automatic) {
        return {
          enqueued: false,
          blocked: true,
          deduplicated: false,
          status: "VERIFICATION_BLOCKED" as FixVerificationResultStatus,
          reason: "Workspace monthly scan limit reached before automatic post-merge verification could be queued.",
          scan: null,
        };
      }
      throw new RepositoryError("Workspace monthly scan limit reached.", 429, "MONTHLY_SCAN_LIMIT");
    }

    const verificationContext: VerificationContext = {
      mode: "POST_MERGE_VERIFICATION",
      findingId: findingRow.id,
      issueId: issue.id,
      workflowId: wf.workflowId!,
      originalScanId: originalScan.id,
      originalCommitSha: normalizeSha(originalScan.commitSha) ?? originalScan.commitSha ?? null,
      approvedPatchDigest: wf.patchDigest ?? ghState.approval.patchDigest ?? null,
      prNumber: wf.prNumber!,
      prUrl: wf.prUrl ?? null,
      baseBranch: wf.baseBranch,
      fixBranch: wf.fixBranch ?? null,
      pinnedCommitSha: mergeCommitSha,
      requestedBy: actorId,
      requestedAt: new Date().toISOString(),
      trigger,
      ...(typeof closeLinkedReportRequested === "boolean" ? { closeLinkedReportRequested } : {}),
    };

    const createdScan = await tx.repositoryScan.create({
      data: {
        repositoryId: repo.id,
        status: "QUEUED",
        commitSha: mergeCommitSha,
        enabledRules: enabledRuleIds(repo.ruleOverrides),
        githubStatus: {
          verificationContext,
        } as unknown as Prisma.InputJsonValue,
      },
    });

    await tx.repositoryAudit.create({
      data: {
        repositoryId: repo.id,
        issueId: issue.id,
        actorId,
        action: "FIX_VERIFICATION_REQUESTED",
        reason: `Queued commit-pinned verification scan for PR #${wf.prNumber} merge commit ${mergeCommitSha.slice(0, 10)}.`,
        details: {
          workflowId: wf.workflowId,
          prNumber: wf.prNumber,
          mergeCommitSha,
          verificationScanId: createdScan.id,
          findingId: findingRow.id,
          trigger,
          ...(typeof closeLinkedReportRequested === "boolean" ? { closeLinkedReportRequested } : {}),
        } as unknown as Prisma.InputJsonValue,
      },
    });

    return {
      enqueued: true,
      blocked: false,
      deduplicated: false,
      status: "VERIFICATION_PENDING" as FixVerificationResultStatus,
      reason: `Verification scan ${createdScan.id} queued for merged commit ${mergeCommitSha.slice(0, 10)}.`,
      scan: createdScan,
    };
  });

  return txResult;
}

function normalizePkgName(name: string, ecosystem: "npm" | "PyPI" | null): string {
  const t = name.trim().toLowerCase();
  return ecosystem === "PyPI" ? t.replace(/[-_.]+/g, "-") : t;
}

function isFileInPathSet(paths: string[], targetPath: string): boolean {
  const clean = targetPath.trim();
  return paths.some((p) => p === clean);
}

function selectVerificationScan(params: {
  scans: any[];
  issueId: string | null;
  findingId: string;
  workflow: GitHubFixWorkflowRecord;
  requestedScanIds: string[];
}): any | null {
  const { scans, issueId, findingId, workflow, requestedScanIds } = params;
  const mergeSha = normalizeSha(workflow.mergeCommitSha);

  // 1. Explicit verification scans linked by request audit or verificationContext
  const linked = scans.filter((s) => {
    const ctx = extractVerificationContext(s);
    if (requestedScanIds.includes(s.id)) return true;
    if (ctx) {
      if (workflow.workflowId && ctx.workflowId === workflow.workflowId) return true;
      if (ctx.findingId === findingId || (issueId && ctx.issueId === issueId)) return true;
    }
    return false;
  });

  const matchingMergeLinked = mergeSha
    ? linked.filter((s) => normalizeSha(s.commitSha) === mergeSha || normalizeSha(extractVerificationContext(s)?.pinnedCommitSha) === mergeSha)
    : linked;
  const candidateLinked = matchingMergeLinked.length > 0 ? matchingMergeLinked : linked;

  if (candidateLinked.length > 0) {
    // Sort newest first; prefer active QUEUED/RUNNING if newer than any completed
    const sorted = [...candidateLinked].sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
    );
    return sorted[0];
  }

  // 2. Fallback: any scan targeting the exact merge commit SHA
  if (mergeSha) {
    const byCommit = scans
      .filter((s) => normalizeSha(s.commitSha) === mergeSha)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    if (byCommit.length > 0) return byCommit[0];
  }

  return null;
}

export async function evaluateFixVerification(params: {
  db: DbOrTx;
  findingRow: any;
  advisoryCache?: Map<string, OsvAdvisoryDetail>;
}): Promise<FixVerificationRecord> {
  const { db: rootDb, findingRow: initialFindingRow, advisoryCache } = params;
  const runSnapshot = async (snapshotDb: DbOrTx): Promise<FixVerificationRecord> => {
    const freshFinding =
      "$transaction" in rootDb && initialFindingRow?.id
        ? await snapshotDb.scanFinding.findUnique({
            where: { id: initialFindingRow.id },
            include: { issue: true, scan: { include: { repository: true } } },
          })
        : null;
    return evaluateFixVerificationSnapshot({
      db: snapshotDb,
      findingRow: freshFinding ?? initialFindingRow,
      advisoryCache,
    });
  };
  if ("$transaction" in rootDb && typeof rootDb.$transaction === "function") {
    return rootDb.$transaction(runSnapshot, {
      isolationLevel: Prisma.TransactionIsolationLevel.RepeatableRead,
    });
  }
  return runSnapshot(rootDb);
}

async function evaluateFixVerificationSnapshot(params: {
  db: DbOrTx;
  findingRow: any;
  advisoryCache?: Map<string, OsvAdvisoryDetail>;
}): Promise<FixVerificationRecord> {
  const { db, findingRow, advisoryCache } = params;
  const originalScan = findingRow.scan;
  const repo = originalScan.repository;
  const issue = findingRow.issue ?? null;
  const issueId = issue?.id ?? findingRow.issueId ?? null;

  const audits = await db.repositoryAudit.findMany({
    where: {
      repositoryId: repo.id,
      OR: [...(issueId ? [{ issueId }] : []), { action: "VERIFICATION_POLICY" }],
    },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 80,
  });

  const policyAudits = audits.filter((a) => a.action === "VERIFICATION_POLICY");
  const policy = derivePolicyFromAudits(policyAudits);
  const issueAudits = issueId ? audits.filter((a) => a.issueId === issueId) : [];

  const ghState = deriveGitHubFixState({
    audits: issueAudits,
    repository: repo,
    scan: originalScan,
    findingId: findingRow.id,
  });
  const wf = ghState.workflow;
  const approval = ghState.approval;

  // Check if developer explicitly approved closing linked report
  const approvalAudit = issueAudits.find((a) => a.action === "PATCH_APPROVED" || a.action === "REMEDIATION_ACCEPTED");
  const requestAudits = issueAudits.filter((a) => a.action === "FIX_VERIFICATION_REQUESTED");
  const requestedScanIds = requestAudits
    .map((a) => asObj(a.details)?.verificationScanId)
    .filter((id): id is string => typeof id === "string");

  const scans = await db.repositoryScan.findMany({
    where: { repositoryId: repo.id },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 80,
  });

  const vScan = selectVerificationScan({
    scans,
    issueId,
    findingId: findingRow.id,
    workflow: wf,
    requestedScanIds,
  });

  const vCtx = vScan ? extractVerificationContext(vScan) : null;
  const developerApprovedClosure = Boolean(
    asObj(approvalAudit?.details)?.closeLinkedReport === true ||
      vCtx?.closeLinkedReportRequested === true ||
      requestAudits.some((a) => asObj(a.details)?.closeLinkedReportRequested === true),
  );
  const autoClosePermitted = policy.autoCloseLinkedReports || developerApprovedClosure;

  const origDetector = extractDetectorConfig(originalScan);
  const originalRuleSemantics = origDetector.ruleSemantics[findingRow.ruleId] ?? null;

  const mergeSha = normalizeSha(wf.mergeCommitSha);
  const origSha = normalizeSha(originalScan.commitSha) ?? originalScan.commitSha ?? null;
  const vSha = vScan ? normalizeSha(vScan.commitSha) ?? vScan.commitSha ?? null : null;

  // Resolve linked BugReport details
  const reportId = findingRow.reportId ?? issue?.reportId ?? null;
  let reportRow: { id: string; title: string; status: string; resolutionNotes: string | null } | null = null;
  if (reportId) {
    reportRow = await db.bugReport.findUnique({
      where: { id: reportId },
      select: { id: true, title: true, status: true, resolutionNotes: true },
    });
  }

  const baseRecord = (overrides: Partial<FixVerificationRecord>): FixVerificationRecord => {
    const vDet = vScan ? extractDetectorConfig(vScan) : null;
    const branchHeadSha = vCtx?.branchHeadSha ?? repo.commitSha ?? null;
    const branchAdvanced = Boolean(
      vCtx?.branchAdvanced ??
        (vSha && branchHeadSha && normalizeSha(vSha) !== normalizeSha(branchHeadSha)),
    );
    return {
      resultStatus: "VERIFICATION_PENDING",
      summary: "Verification pending.",
      originalFindingId: findingRow.id,
      originalIssueId: issueId,
      originalFindingStatus: findingRow.status,
      originalClassification: issue?.classification ?? findingRow.classification,
      originalScanId: originalScan.id,
      originalCommitSha: origSha,
      approvedPatch: {
        approved: Boolean(approval.approved && (approval.valid || wf.workflowId)),
        proposalId: wf.proposalId ?? approval.proposalId,
        patchDigest: wf.patchDigest ?? approval.patchDigest,
        approvedAt: approval.approvedAt,
        approvedBy: approval.approvedBy,
      },
      pullRequest: {
        workflowId: wf.workflowId,
        prNumber: wf.prNumber,
        prUrl: wf.prUrl,
        prStatus: wf.prStatus,
        baseBranch: wf.baseBranch,
        fixBranch: wf.fixBranch,
        merged: wf.merged,
        mergedAt: wf.mergedAt,
        mergeCommitSha: wf.mergeCommitSha,
      },
      verificationScan: {
        id: vScan?.id ?? null,
        status: vScan?.status ?? null,
        commitSha: vSha,
        branchHeadSha,
        branchAdvanced,
        scannerVersion: vScan?.scannerVersion ?? null,
        enabledRules: vScan?.enabledRules ?? [],
        ruleSemanticsVersion: vDet?.ruleSemantics[findingRow.ruleId] ?? null,
        originalRuleSemanticsVersion: originalRuleSemantics,
        startedAt: vScan?.startedAt ? new Date(vScan.startedAt).toISOString() : null,
        completedAt: vScan?.completedAt ? new Date(vScan.completedAt).toISOString() : null,
        coverageComplete: vScan ? Boolean(vScan.coverageComplete) : null,
      },
      policy,
      linkedReport: {
        reportId: reportRow?.id ?? reportId ?? null,
        title: reportRow?.title ?? null,
        status: reportRow?.status ?? null,
        autoClosePermitted,
        developerApprovedClosure,
        allLinkedFindingsVerified: false,
        remainingUnresolvedCount: reportRow ? 1 : 0,
        closureBlockedReason: null,
      },
      dependencyVerification: null,
      sourceVerification: null,
      comparisonSummary: null,
      verificationEvidence: [],
      remainingLimitations: [],
      lastVerifiedAt: vScan?.completedAt ? new Date(vScan.completedAt).toISOString() : null,
      canVerify: Boolean(wf.merged && mergeSha && wf.baseBranch === repo.branch),
      canRetry: Boolean(vScan && (vScan.status === "FAILED" || vScan.status === "CANCELLED")),
      regressionDetected: false,
      regressedScanId: null,
      regressedCommitSha: null,
      ...overrides,
    };
  };

  // Pre-scan blocker: FALSE_POSITIVE / ACCEPTED_RISK / Suppressed
  const effectiveClass = issue?.classification ?? findingRow.classification;
  if (effectiveClass === "FALSE_POSITIVE" || effectiveClass === "ACCEPTED_RISK" || isSuppressedIssue(issue)) {
    return baseRecord({
      resultStatus: "VERIFICATION_BLOCKED",
      summary: "Verification blocked: suppressed, accepted-risk, and false-positive classifications cannot be recorded as verified fixes.",
      verificationEvidence: [
        `Original classification '${effectiveClass}' preserved; suppression active: ${isSuppressedIssue(issue) ? "yes" : "no"}.`,
      ],
      remainingLimitations: [
        "Only active vulnerabilities without suppression or risk-acceptance exemptions can transition to verified fixed.",
      ],
      canVerify: false,
    });
  }

  // PR state checks
  if (!wf.prNumber) {
    return baseRecord({
      resultStatus: wf.workflowId ? "VERIFICATION_PENDING" : "VERIFICATION_BLOCKED",
      summary: wf.workflowId
        ? "Pull request has not been created yet; verification starts after pull request merge."
        : "No GitHub fix workflow exists for this finding.",
      remainingLimitations: ["Create and merge the GitHub fix pull request before verifying the fix."],
      canVerify: false,
    });
  }

  if (!wf.merged || wf.prStatus !== "MERGED") {
    if (wf.prStatus === "CLOSED") {
      return baseRecord({
        resultStatus: "VERIFICATION_BLOCKED",
        summary: `Pull request #${wf.prNumber} was closed without merging.`,
        remainingLimitations: ["Merged commit required for post-merge verification."],
        canVerify: false,
      });
    }
    return baseRecord({
      resultStatus: "VERIFICATION_PENDING",
      summary: `Waiting for pull request #${wf.prNumber} to merge before verification scan runs.`,
      remainingLimitations: ["Pull request has not been merged yet."],
      canVerify: false,
    });
  }

  if (!mergeSha) {
    return baseRecord({
      resultStatus: "VERIFICATION_BLOCKED",
      summary: `Pull request #${wf.prNumber} is merged without a valid 40-character merge commit SHA.`,
      verificationEvidence: [`Reported mergeCommitSha: ${wf.mergeCommitSha ?? "missing"}.`],
      remainingLimitations: ["Missing valid merge commit SHA prevents commit-pinned verification. Sync PR status from GitHub."],
      canVerify: false,
    });
  }

  if (wf.repositoryOwner.toLowerCase() !== repo.owner.toLowerCase() || wf.repositoryName.toLowerCase() !== repo.name.toLowerCase()) {
    return baseRecord({
      resultStatus: "VERIFICATION_BLOCKED",
      summary: "Pull request repository does not match tracked BugSnap repository.",
      canVerify: false,
    });
  }

  if (wf.baseBranch !== repo.branch) {
    return baseRecord({
      resultStatus: "VERIFICATION_BLOCKED",
      summary: `Pull request merged into '${wf.baseBranch}', which differs from tracked branch '${repo.branch}'.`,
      remainingLimitations: ["Repository tracked branch mismatch blocks automated verification."],
      canVerify: false,
    });
  }

  // Scan state checks
  if (!vScan) {
    return baseRecord({
      resultStatus: "VERIFICATION_PENDING",
      summary: `Pull request #${wf.prNumber} merged at commit ${mergeSha.slice(0, 10)}; verification scan has not started yet.`,
      verificationEvidence: [
        `Target merge commit: ${mergeSha}`,
        `Approved patch digest: ${wf.patchDigest ?? "recorded"}`,
      ],
      remainingLimitations: ["Run 'Verify Fix' to queue a commit-pinned scan at the merged commit."],
      canVerify: true,
    });
  }

  if (vScan.status === "QUEUED" || vScan.status === "RUNNING") {
    return baseRecord({
      resultStatus: "VERIFICATION_PENDING",
      summary: `Verification scan is currently ${vScan.status.toLowerCase()} for merged commit ${mergeSha.slice(0, 10)}.`,
      verificationEvidence: [`Verification scan ID: ${vScan.id} (${vScan.status})`],
      remainingLimitations: ["Waiting for bounded repository scanner to finish inspecting merged commit."],
      canVerify: false,
    });
  }

  if (vScan.status === "FAILED" || vScan.status === "CANCELLED") {
    const errDetails = asObj(asObj(vScan.githubStatus)?.verificationError);
    const errMsg = maskSecrets(String(vScan.error ?? errDetails?.message ?? "Verification scan failed before completion."));
    return baseRecord({
      resultStatus: "VERIFICATION_FAILED",
      summary: `Verification scan failed at commit ${mergeSha.slice(0, 10)}: ${errMsg}`,
      verificationEvidence: [
        `Failed scan ID: ${vScan.id}`,
        `Target commit: ${mergeSha}`,
      ],
      remainingLimitations: [errMsg, "Use 'Retry Failed Verification' to enqueue a fresh commit-pinned scan."],
      canVerify: true,
      canRetry: true,
    });
  }

  // vScan.status === "COMPLETED" -> Perform rigorous evidence & comparability inspection
  const vScanFindings = await db.scanFinding.findMany({
    where: { scanId: vScan.id },
    include: { issue: true },
  });
  const origScanFindings = await db.scanFinding.findMany({
    where: { scanId: originalScan.id },
    include: { issue: true },
  });

  const vDet = extractDetectorConfig(vScan);
  const vDiag = (asObj(vScan.githubStatus)?.coverageDiagnostics as CoverageDiagnostics | undefined) ?? null;
  const vTree = extractTreeSummary(vScan);
  const vDepSnap = extractDependencySnapshot(vScan);

  const evidence: string[] = [];
  const limitations: string[] = [];

  evidence.push(`Original scan ${originalScan.id} at commit ${origSha ?? "unknown"} (${origDetector.scannerVersion}).`);
  evidence.push(`Verification scan ${vScan.id} inspected commit ${vSha ?? "unknown"} for PR #${wf.prNumber} (merge commit ${mergeSha}).`);
  if (vCtx?.branchAdvanced && vCtx?.branchHeadSha) {
    limitations.push(
      `Branch '${repo.branch}' has since advanced to ${vCtx.branchHeadSha.slice(0, 10)}; verification remains pinned to merged commit ${mergeSha.slice(0, 10)}.`,
    );
  }

  // Check if issue or fingerprint reappeared in a SUBSEQUENT scan after vScan
  const subsequentScans = scans
    .filter(
      (s) =>
        s.status === "COMPLETED" &&
        s.id !== vScan.id &&
        new Date(s.createdAt).getTime() > new Date(vScan.createdAt).getTime() &&
        normalizeSha(s.commitSha) !== mergeSha,
    )
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

  let regressedFinding: any = null;
  let regressedScan: any = null;
  for (const laterScan of subsequentScans) {
    const matchLater = await db.scanFinding.findFirst({
      where: {
        scanId: laterScan.id,
        OR: [
          ...(issueId ? [{ issueId }] : []),
          ...(findingRow.fingerprint ? [{ fingerprint: findingRow.fingerprint }] : []),
        ],
      },
    });
    if (matchLater) {
      regressedFinding = matchLater;
      regressedScan = laterScan;
      break;
    }
  }

  // Also check explicit FIX_REGRESSED audit recorded after vScan completion
  const regressionAudit = issueAudits.find(
    (a) =>
      a.action === "FIX_REGRESSED" &&
      new Date(a.createdAt).getTime() >= new Date(vScan.completedAt ?? vScan.createdAt).getTime(),
  );

  // Build comparison summary across originalScan -> vScan
  const origIssueIds = new Set(origScanFindings.map((f) => f.issueId).filter(Boolean));
  const vIssueIds = new Set(vScanFindings.map((f) => f.issueId).filter(Boolean));
  const newInVScan = vScanFindings.filter((f) => f.changeType === "NEW" || (f.issueId && !origIssueIds.has(f.issueId)));
  const regressedInVScan = vScanFindings.filter((f) => f.changeType === "REGRESSED");
  const persistingInVScan = vScanFindings.filter(
    (f) => f.changeType === "PERSISTING" || (f.changeType !== "NEW" && f.changeType !== "REGRESSED" && f.issueId && origIssueIds.has(f.issueId)),
  );
  const missingFromOrig = origScanFindings.filter((f) => !f.issueId || !vIssueIds.has(f.issueId));

  // Direct presence in vScan
  const presentInVScan = vScanFindings.find(
    (f) =>
      (issueId && f.issueId === issueId) ||
      (findingRow.fingerprint && f.fingerprint === findingRow.fingerprint),
  );

  // Dependency verification logic
  const osvCtx = findingRow.ruleId === "OSV-DEPENDENCY" ? parseOsvContext(findingRow) : null;
  let dependencyDetail: DependencyVerificationDetail | null = null;

  if (findingRow.ruleId === "OSV-DEPENDENCY" && osvCtx) {
    const pkgNorm = osvCtx.packageName ? normalizePkgName(osvCtx.packageName, osvCtx.ecosystem) : null;
    const osvLookupOk =
      Boolean(vDiag ? vDiag.vulnerabilityLookup.enabled && vDiag.vulnerabilityLookup.complete : vScan.coverageComplete) &&
      !(vDepSnap?.failedFilePaths ?? []).includes(findingRow.filePath);

    const verifiedVersionsSet = new Set<string>();
    const declaredVersionsSet = new Set<string>();
    let targetMismatch: ManifestLockfileMismatch | null = null;

    if (vDepSnap && pkgNorm) {
      for (const snap of vDepSnap.lockfileSnapshots) {
        if (osvCtx.ecosystem && snap.ecosystem !== osvCtx.ecosystem) continue;
        for (const [k, vers] of Object.entries(snap.packages)) {
          if (normalizePkgName(k, snap.ecosystem) === pkgNorm) {
            for (const v of vers) verifiedVersionsSet.add(v);
          }
        }
      }
      for (const decl of vDepSnap.declaredSnapshots) {
        if (osvCtx.ecosystem && decl.ecosystem !== osvCtx.ecosystem) continue;
        for (const [k, spec] of Object.entries(decl.packages)) {
          if (normalizePkgName(k, decl.ecosystem) === pkgNorm) declaredVersionsSet.add(spec);
        }
      }
      if (verifiedVersionsSet.size === 0) {
        for (const r of vDepSnap.resolved) {
          if (osvCtx.ecosystem && r.ecosystem !== osvCtx.ecosystem) continue;
          if (normalizePkgName(r.name, r.ecosystem) === pkgNorm) verifiedVersionsSet.add(r.version);
        }
      }
      targetMismatch =
        vDepSnap.manifestLockfileMismatches.find(
          (m) =>
            (!osvCtx.ecosystem || m.ecosystem === osvCtx.ecosystem) &&
            normalizePkgName(m.packageName, m.ecosystem) === pkgNorm,
        ) ?? null;
    }

    const verifiedResolvedVersions = [...verifiedVersionsSet];
    const manifestDeclaredVersions = [...declaredVersionsSet];

    // Check if advisory still applies to any lockfile-resolved version
    let advisoryDetail: OsvAdvisoryDetail | null = null;
    if (osvCtx.advisoryId && advisoryCache?.has(osvCtx.advisoryId)) {
      advisoryDetail = advisoryCache.get(osvCtx.advisoryId) ?? null;
    }
    let advisoryStillApplicable: boolean | null = presentInVScan ? true : null;
    if (!advisoryStillApplicable && advisoryDetail && advisoryDetail.status === "RESOLVED" && verifiedResolvedVersions.length > 0) {
      advisoryStillApplicable = verifiedResolvedVersions.some((v) => isVersionAffectedByAdvisory(v, advisoryDetail!));
    } else if (!presentInVScan && osvLookupOk && verifiedResolvedVersions.length > 0 && !targetMismatch) {
      advisoryStillApplicable = false;
    }

    // Same-package / other findings & newly introduced advisories in vScan
    const samePackageFindings = vScanFindings.filter((f) => {
      if (f.ruleId !== "OSV-DEPENDENCY") return false;
      const ctx = parseOsvContext(f);
      return Boolean(pkgNorm && ctx?.packageName && normalizePkgName(ctx.packageName, ctx.ecosystem) === pkgNorm);
    });

    const newlyIntroducedMap = new Map<string, DependencyVerificationDetail["newlyIntroducedAdvisories"][number]>();
    for (const f of newInVScan) {
      if (f.ruleId !== "OSV-DEPENDENCY") continue;
      const ctx = parseOsvContext(f);
      const normPkg = ctx?.packageName ? normalizePkgName(ctx.packageName, ctx.ecosystem) : f.filePath;
      const key = `${ctx?.advisoryId ?? f.title}:${normPkg}`;
      const samePkg = Boolean(pkgNorm && ctx?.packageName && normalizePkgName(ctx.packageName, ctx.ecosystem) === pkgNorm);
      const entry = {
        findingId: f.id,
        issueId: f.issueId ?? null,
        advisoryId: ctx?.advisoryId ?? null,
        packageName: ctx?.packageName ?? null,
        title: f.title,
        severity: f.severity,
        filePath: maskSecrets(f.filePath),
        samePackage: samePkg,
      };
      const prev = newlyIntroducedMap.get(key);
      if (!prev || (!/lock|\.txt$/i.test(prev.filePath) && /lock|\.txt$/i.test(entry.filePath))) {
        newlyIntroducedMap.set(key, entry);
      }
    }
    const newlyIntroducedAdvisories = [...newlyIntroducedMap.values()];

    // Does the same advisory appear under a different file (e.g. manifest -> lockfile path)?
    const sameAdvisoryElsewhere = samePackageFindings.find((f) => {
      const ctx = parseOsvContext(f);
      return osvCtx.advisoryId && ctx?.advisoryId === osvCtx.advisoryId;
    });
    if (sameAdvisoryElsewhere) {
      advisoryStillApplicable = true;
    }

    dependencyDetail = {
      ecosystem: osvCtx.ecosystem,
      packageName: osvCtx.packageName,
      originalAdvisoryId: osvCtx.advisoryId,
      originalVersion: osvCtx.currentVersion,
      verifiedResolvedVersions,
      manifestDeclaredVersions,
      lockfileConsistent: !targetMismatch,
      lockfileMismatchReason: targetMismatch?.reason ?? null,
      osvLookupSucceeded: osvLookupOk,
      advisoryStillApplicable,
      concurrentAdvisoriesOnPackage: samePackageFindings.map((f) => ({
        advisoryId: parseOsvContext(f)?.advisoryId ?? f.title,
        title: f.title,
        status: f.status,
        severity: f.severity,
        filePath: maskSecrets(f.filePath),
      })),
      newlyIntroducedAdvisories,
    };
  }

  // Comparability & detector checks
  const detectorEnabled = vScan.enabledRules.includes(findingRow.ruleId);
  const scannerVersionMatch = vScan.scannerVersion === originalScan.scannerVersion;
  const vRuleSem = vDet.ruleSemantics[findingRow.ruleId] ?? null;
  const detectorSemanticsComparable =
    scannerVersionMatch && (!originalRuleSemantics || !vRuleSem || originalRuleSemantics === vRuleSem);
  const targetCommitMatched = normalizeSha(vSha) === mergeSha;
  const commitChanged = !origSha || !vSha || normalizeSha(origSha) !== normalizeSha(vSha);

  // Source-level inspection detail
  let sourceDetail: SourceVerificationDetail | null = null;
  if (findingRow.ruleId !== "OSV-DEPENDENCY") {
    const fileInTargetTree = vTree
      ? vTree.truncated
        ? isFileInPathSet(vTree.allTreePathsSample, findingRow.filePath) ? true : null
        : isFileInPathSet(vTree.allTreePathsSample, findingRow.filePath)
      : vScan.inspectedPaths.includes(findingRow.filePath)
        ? true
        : null;
    const fileInspectedAtTargetCommit = vScan.inspectedPaths.includes(findingRow.filePath);
    const fileDeletedOrRenamed = fileInTargetTree === false && !fileInspectedAtTargetCommit;

    const sameRuleNewInFile = newInVScan
      .filter((f) => f.ruleId === findingRow.ruleId && f.filePath === findingRow.filePath)
      .map((f) => ({ findingId: f.id, filePath: maskSecrets(f.filePath), startLine: f.startLine, title: f.title }));
    const sameRuleNewElsewhere = newInVScan
      .filter((f) => f.ruleId === findingRow.ruleId && f.filePath !== findingRow.filePath)
      .map((f) => ({ findingId: f.id, filePath: maskSecrets(f.filePath), startLine: f.startLine, title: f.title }));

    sourceDetail = {
      affectedFilePath: maskSecrets(findingRow.filePath),
      fileInTargetTree,
      fileInspectedAtTargetCommit,
      fileDeletedOrRenamed,
      sameRuleNewFindingsInFile: sameRuleNewInFile,
      sameRuleNewFindingsElsewhere: sameRuleNewElsewhere,
      detectorEnabled,
      detectorSemanticsComparable,
      scannerVersionMatch,
      coverageNotes: [],
    };
  }

  // Decide verification result status strictly according to Section 3, 4, 5, 6, 7 rules
  let resultStatus: FixVerificationResultStatus = "VERIFICATION_INCONCLUSIVE";
  let summary = "";

  // Check finding persistence first (including manifest-updated-but-lockfile-still-vulnerable)
  const samePkgVulnFinding =
    findingRow.ruleId === "OSV-DEPENDENCY" && dependencyDetail?.advisoryStillApplicable === true;

  if (presentInVScan || samePkgVulnFinding) {
    resultStatus = "FINDING_PERSISTS";
    if (dependencyDetail?.lockfileMismatchReason) {
      summary = `Finding persists at commit ${mergeSha.slice(0, 10)}: ${dependencyDetail.lockfileMismatchReason}`;
      evidence.push(dependencyDetail.lockfileMismatchReason);
    } else if (presentInVScan) {
      summary = `Original finding still detected in ${maskSecrets(presentInVScan.filePath)} at commit ${mergeSha.slice(0, 10)}.`;
      evidence.push(`Matched finding ${presentInVScan.id} (${presentInVScan.ruleId}) at line ${presentInVScan.startLine}.`);
    } else {
      summary = `Dependency vulnerability ${dependencyDetail?.originalAdvisoryId ?? ""} remains applicable to lockfile version ${dependencyDetail?.verifiedResolvedVersions.join(", ")}.`;
      evidence.push(summary);
    }
    limitations.push("The pull request did not eliminate the detector condition on the merged commit.");
  } else if (!targetCommitMatched) {
    resultStatus = "VERIFICATION_INCONCLUSIVE";
    summary = `Verification inconclusive: scan inspected commit ${vSha ?? "unknown"} instead of merged commit ${mergeSha}.`;
    limitations.push("Branch head or another commit cannot substitute for the PR merged commit SHA.");
  } else if (!commitChanged) {
    resultStatus = "VERIFICATION_INCONCLUSIVE";
    summary = "Verification inconclusive: verification scan ran on the same commit SHA as the original scan.";
    limitations.push("A distinct post-merge commit is required to confirm code remediation.");
  } else if (!detectorEnabled) {
    resultStatus = "VERIFICATION_INCONCLUSIVE";
    summary = `Verification inconclusive: detector rule '${findingRow.ruleId}' was disabled during the verification scan.`;
    limitations.push("Disabled detector rules never prove a finding was fixed.");
  } else if (!detectorSemanticsComparable) {
    resultStatus = "VERIFICATION_INCONCLUSIVE";
    summary = `Verification inconclusive: detector version/semantics changed (${origDetector.scannerVersion}/${originalRuleSemantics ?? "?"} vs ${vScan.scannerVersion}/${vRuleSem ?? "?"}).`;
    limitations.push("Incomparable detector versions or semantics prevent verifying remediation.");
  } else if (findingRow.ruleId === "OSV-DEPENDENCY" && dependencyDetail) {
    // Dependency-specific reliability checks
    if (!dependencyDetail.osvLookupSucceeded) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = "Verification inconclusive: OSV vulnerability lookup did not complete cleanly for the updated commit.";
      limitations.push("Failed, timed-out, rate-limited, or truncated OSV lookups cannot establish absence of dependency advisories.");
    } else if (vDiag && (!vDiag.dependencyAnalysis.complete || vDiag.fileInspection.truncatedByTreeLimit || vDiag.fileInspection.truncatedByFileLimit || vDiag.fileInspection.truncatedByByteLimit || vDiag.fileInspection.oversizedFiles > 0)) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = "Verification inconclusive: dependency or repository file coverage was incomplete during the verification scan.";
      for (const r of vDiag.overall.reasons) limitations.push(r.message);
    } else if (!vDiag && !vScan.coverageComplete) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = "Verification inconclusive: verification scan reported incomplete coverage.";
      limitations.push("Incomplete scan coverage cannot establish dependency fix absence.");
    } else if (
      dependencyDetail.verifiedResolvedVersions.length === 0 &&
      !vScan.inspectedPaths.includes(findingRow.filePath)
    ) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = `Verification inconclusive: lockfile or manifest evidence for '${dependencyDetail.packageName ?? "package"}' was not inspected at the target commit.`;
      limitations.push("Original manifest/lockfile was removed or skipped without resolved safe lockfile evidence.");
    } else if (!dependencyDetail.lockfileConsistent) {
      resultStatus = "FINDING_PERSISTS";
      summary = dependencyDetail.lockfileMismatchReason ?? "Manifest and lockfile versions diverge.";
      limitations.push("Regenerate the lockfile so declared and locked versions match.");
    } else if (regressedFinding || regressionAudit) {
      resultStatus = "FINDING_REGRESSED";
      summary = `Finding verified absent at PR merge commit ${mergeSha.slice(0, 10)}, but regressed in subsequent scan ${regressedScan?.id ?? ""}`.trim() + ".";
      evidence.push(
        `Previously absent at commit ${mergeSha.slice(0, 10)}; reappeared in scan ${regressedScan?.id ?? "subsequent"} at commit ${regressedScan?.commitSha ?? "unknown"}.`,
      );
      limitations.push("Vulnerability reintroduced after verification; linked bug report must remain open/reopened.");
    } else {
      resultStatus = "VERIFIED_DETECTOR_FIX";
      const verStr = dependencyDetail.verifiedResolvedVersions.join(", ") || "updated package";
      summary = `Verified detector fix: lockfile resolves ${dependencyDetail.packageName ?? "package"}@${verStr} at commit ${mergeSha.slice(0, 10)} and OSV advisory lookup completed without triggering ${dependencyDetail.originalAdvisoryId ?? "the original advisory"}.`;
      evidence.push(`Resolved lockfile version(s): ${verStr}`);
      evidence.push("OSV vulnerability lookup succeeded for all inspected resolved packages.");
      if (dependencyDetail.concurrentAdvisoriesOnPackage.length > 0) {
        limitations.push(
          `${dependencyDetail.concurrentAdvisoriesOnPackage.length} other advisory finding(s) still affect ${dependencyDetail.packageName ?? "this package"}.`,
        );
      }
      if (dependencyDetail.newlyIntroducedAdvisories.length > 0) {
        limitations.push(
          `${dependencyDetail.newlyIntroducedAdvisories.length} newly introduced dependency advisory finding(s) detected in this commit; reported separately.`,
        );
      }
      limitations.push("Static and advisory verification does not verify runtime compatibility or full application test execution.");
    }
  } else {
    // Source code finding verification checks
    const fileDeletedOrRenamed = sourceDetail?.fileDeletedOrRenamed ?? false;
    const fileInspected = sourceDetail?.fileInspectedAtTargetCommit ?? vScan.inspectedPaths.includes(findingRow.filePath);
    const oversizedLineHit = Boolean(vDiag?.staticAnalysis?.oversizedLinePaths?.includes(findingRow.filePath));
    const staticTruncated = Boolean(
      vDiag?.staticAnalysis?.truncatedByFindingLimit ||
        vDiag?.fileInspection?.truncatedByTreeLimit ||
        vDiag?.fileInspection?.truncatedByFileLimit ||
        vDiag?.fileInspection?.truncatedByByteLimit ||
        (vDiag?.fileInspection?.oversizedFiles ?? 0) > 0 ||
        (vDiag?.staticAnalysis?.oversizedLineFiles ?? 0) > 0,
    );
    const sameRuleNewInFile = sourceDetail?.sameRuleNewFindingsInFile ?? [];
    const sameRuleNewElsewhere = sourceDetail?.sameRuleNewFindingsElsewhere ?? [];

    if (oversizedLineHit) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = `Verification inconclusive: '${maskSecrets(findingRow.filePath)}' contained oversized lines exceeding static analyzer line bounds.`;
      limitations.push("Oversized lines skipped by static analysis prevent verifying absence.");
    } else if (staticTruncated) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = "Verification inconclusive: static scan hit tree/file/byte/oversized or finding limits.";
      for (const r of vDiag?.overall?.reasons ?? []) limitations.push(r.message);
    } else if (!vDiag && !vScan.coverageComplete) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = "Verification inconclusive: verification scan coverage was marked incomplete.";
      limitations.push("Missing finding under incomplete coverage cannot be marked verified fixed.");
    } else if (fileDeletedOrRenamed) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      const movedHint = sameRuleNewElsewhere.length
        ? ` A new ${findingRow.ruleId} finding appeared in ${sameRuleNewElsewhere.map((x) => x.filePath).join(", ")}.`
        : "";
      summary = `Verification inconclusive: affected file '${maskSecrets(findingRow.filePath)}' was removed or renamed at commit ${mergeSha.slice(0, 10)}.${movedHint}`;
      limitations.push("Deleted or renamed files are treated conservatively; confirm vulnerable logic was not relocated outside scanned paths.");
      sourceDetail?.coverageNotes.push("Target file absent from merged commit tree.");
    } else if (!fileInspected) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = `Verification inconclusive: affected file '${maskSecrets(findingRow.filePath)}' was not inspected during the verification scan.`;
      limitations.push("Affected file must be inspected at the merged commit to confirm fix absence.");
    } else if (sameRuleNewInFile.length > 0) {
      resultStatus = "VERIFICATION_INCONCLUSIVE";
      summary = `Verification inconclusive: original fingerprint cleared, but a new ${findingRow.ruleId} finding appeared in '${maskSecrets(findingRow.filePath)}' (possible code move or refactor).`;
      limitations.push("Review the new finding in the same file before closing this remediation.");
      evidence.push(`New ${findingRow.ruleId} occurrence at line ${sameRuleNewInFile[0].startLine}.`);
    } else if (regressedFinding || regressionAudit) {
      resultStatus = "FINDING_REGRESSED";
      summary = `Finding verified absent at PR merge commit ${mergeSha.slice(0, 10)}, but regressed in subsequent scan ${regressedScan?.id ?? ""}.`.trim();
      evidence.push(
        `Previously absent at commit ${mergeSha.slice(0, 10)}; reappeared in scan ${regressedScan?.id ?? "subsequent"} at commit ${regressedScan?.commitSha ?? "unknown"}.`,
      );
      limitations.push("Vulnerability reappeared in a later scan; issue remains unresolved.");
    } else {
      resultStatus = "VERIFIED_DETECTOR_FIX";
      summary = `Verified detector fix: affected file '${maskSecrets(findingRow.filePath)}' was inspected at merged commit ${mergeSha.slice(0, 10)} under rule '${findingRow.ruleId}' and the finding is absent.`;
      evidence.push(`Inspected file: ${maskSecrets(findingRow.filePath)} at commit ${mergeSha}.`);
      evidence.push(`Detector rule ${findingRow.ruleId} (${vScan.scannerVersion}, semantics ${vRuleSem ?? "default"}) enabled.`);
      limitations.push("Static pattern/AST absence does not replace application runtime tests or full security review.");
    }
  }

  // Linked BugReport closure eligibility analysis
  let allLinkedFindingsVerified = false;
  let remainingUnresolvedCount = 0;
  let closureBlockedReason: string | null = null;

  if (reportRow) {
    const linkedIssues = await db.findingIssue.findMany({
      where: {
        repositoryId: repo.id,
        OR: [{ reportId: reportRow.id }, { findings: { some: { reportId: reportRow.id } } }],
      },
    });
    const linkedScanFindings = await db.scanFinding.findMany({
      where: { reportId: reportRow.id },
      include: { issue: true },
    });

    for (const li of linkedIssues) {
      if (li.id === issueId) {
        if (resultStatus !== "VERIFIED_DETECTOR_FIX") remainingUnresolvedCount++;
      } else if (!li.absentSinceScanId && li.classification !== "FALSE_POSITIVE" && li.classification !== "ACCEPTED_RISK") {
        remainingUnresolvedCount++;
      }
    }
    for (const lsf of linkedScanFindings) {
      if (lsf.id === findingRow.id || lsf.issueId === issueId) continue;
      if (lsf.status === "OPEN" && !lsf.issue?.absentSinceScanId) remainingUnresolvedCount++;
    }

    // Check report description/resolutionNotes for references to unrelated open findings in the same repo
    if (remainingUnresolvedCount === 0 && dependencyDetail?.newlyIntroducedAdvisories.some((n) => n.samePackage)) {
      remainingUnresolvedCount++;
      closureBlockedReason = `Newly introduced advisory affects upgraded package ${dependencyDetail.packageName}; report cannot auto-close.`;
    }
    if (remainingUnresolvedCount === 0 && dependencyDetail && dependencyDetail.concurrentAdvisoriesOnPackage.some((a) => a.status === "OPEN")) {
      remainingUnresolvedCount++;
      closureBlockedReason = `Unresolved concurrent advisories remain on ${dependencyDetail.packageName}; report cannot auto-close.`;
    }
    if (remainingUnresolvedCount === 0 && sourceDetail?.sameRuleNewFindingsInFile.length) {
      remainingUnresolvedCount++;
      closureBlockedReason = "A new finding under the same rule appeared in this file; report cannot auto-close.";
    }

    if (resultStatus === "VERIFIED_DETECTOR_FIX" && remainingUnresolvedCount === 0) {
      allLinkedFindingsVerified = true;
    } else if (!closureBlockedReason && remainingUnresolvedCount > 0) {
      closureBlockedReason =
        resultStatus !== "VERIFIED_DETECTOR_FIX"
          ? `Original finding status is ${resultStatus}.`
          : `${remainingUnresolvedCount} additional linked finding(s) remain unresolved on this bug report.`;
    }
    if (!closureBlockedReason && resultStatus === "VERIFIED_DETECTOR_FIX" && !autoClosePermitted) {
      closureBlockedReason = "Automatic bug report closure is disabled in policy and no explicit developer closure consent was recorded.";
    }
  }

  // Build comparison summary (when vScan exists)
  const inconclusiveCount =
    resultStatus === "VERIFICATION_INCONCLUSIVE"
      ? 1 + missingFromOrig.filter((f) => f.id !== findingRow.id && (!vDiag || !vScan.coverageComplete)).length
      : vScan.coverageComplete
        ? 0
        : missingFromOrig.length;
  const verifiedFixesCount =
    resultStatus === "VERIFIED_DETECTOR_FIX"
      ? Math.max(1, missingFromOrig.length - (vScan.coverageComplete ? 0 : missingFromOrig.length - 1))
      : vScan.coverageComplete
        ? missingFromOrig.filter((f) => f.id !== findingRow.id).length
        : 0;

  const comparisonSummary: VerificationComparisonSummary = {
    originalFindings: origScanFindings.length,
    currentFindings: vScanFindings.length,
    verifiedDetectorFixes: verifiedFixesCount,
    persistingFindings: persistingInVScan.length,
    newFindings: newInVScan.length,
    regressedFindings: regressedInVScan.length + (resultStatus === "FINDING_REGRESSED" && !regressedInVScan.length ? 1 : 0),
    inconclusiveFindings: inconclusiveCount,
  };

  return baseRecord({
    resultStatus,
    summary,
    dependencyVerification: dependencyDetail,
    sourceVerification: sourceDetail,
    comparisonSummary,
    verificationEvidence: evidence,
    remainingLimitations: limitations,
    linkedReport: {
      reportId: reportRow?.id ?? reportId ?? null,
      title: reportRow?.title ?? null,
      status: reportRow?.status ?? null,
      autoClosePermitted,
      developerApprovedClosure,
      allLinkedFindingsVerified,
      remainingUnresolvedCount,
      closureBlockedReason,
    },
    regressionDetected: Boolean(regressedFinding || regressionAudit || resultStatus === "FINDING_REGRESSED"),
    regressedScanId: regressedScan?.id ?? (asObj(regressionAudit?.details)?.scanId as string | undefined) ?? null,
    regressedCommitSha: regressedScan?.commitSha ?? (asObj(regressionAudit?.details)?.commitSha as string | undefined) ?? null,
  });
}

function appendResolutionNote(existing: string | null | undefined, note: string): string {
  const cleanedExisting = (existing ?? "").trim();
  if (!cleanedExisting) return note;
  if (cleanedExisting.includes(note)) return cleanedExisting;
  return `${cleanedExisting}\n${note}`.slice(0, 8000);
}

export async function applyVerificationOutcomeToDb(params: {
  tx: DbOrTx;
  findingRow: any;
  record: FixVerificationRecord;
  actorId?: string | null;
}): Promise<FixVerificationRecord> {
  const { tx, findingRow, actorId = null } = params;
  let record = params.record;
  const repoId = findingRow.scan.repositoryId;
  const issueId = record.originalIssueId;

  if (!issueId) return record;

  const existingAudits = await tx.repositoryAudit.findMany({
    where: { repositoryId: repoId, issueId, action: "FIX_VERIFICATION" },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 5,
  });
  const latestAudit = existingAudits[0];
  const latestAuditDetails = asObj(latestAudit?.details);
  const alreadyRecordedSameOutcome =
    latestAuditDetails?.status === record.resultStatus &&
    latestAuditDetails?.verificationScanId === record.verificationScan.id &&
    latestAuditDetails?.mergeCommitSha === record.pullRequest.mergeCommitSha;

  if (record.resultStatus === "VERIFIED_DETECTOR_FIX") {
    // Preserve original classification! Update absentSinceScanId and ScanFinding status to RESOLVED.
    await tx.findingIssue.update({
      where: { id: issueId },
      data: {
        absentSinceScanId: record.verificationScan.id,
      },
    });
    await tx.scanFinding.update({
      where: { id: findingRow.id },
      data: { status: "RESOLVED" },
    });

    // Update linked BugReport
    const reportId = record.linkedReport.reportId;
    if (reportId) {
      const report = await tx.bugReport.findUnique({ where: { id: reportId } });
      if (report) {
        const shouldClose = record.linkedReport.autoClosePermitted && record.linkedReport.allLinkedFindingsVerified;
        const nextReportStatus = shouldClose
          ? "CLOSED"
          : report.status === "CLOSED"
            ? "CLOSED"
            : "RESOLVED";
        const noteLine = `[BugSnap Verification ${new Date().toISOString()}] PR #${record.pullRequest.prNumber ?? "?"} merged (${record.pullRequest.mergeCommitSha?.slice(0, 10) ?? "unknown"}) verified fixed in scan ${record.verificationScan.id}. Classification preserved: ${record.originalClassification}.${shouldClose ? " Linked issue automatically closed per verification policy." : ""}`;
        await tx.bugReport.update({
          where: { id: report.id },
          data: {
            status: nextReportStatus,
            resolutionNotes: appendResolutionNote(report.resolutionNotes, noteLine),
          },
        });
        record = {
          ...record,
          originalFindingStatus: "RESOLVED",
          linkedReport: {
            ...record.linkedReport,
            status: nextReportStatus,
          },
        };
      }
    } else {
      record = { ...record, originalFindingStatus: "RESOLVED" };
    }
  } else if (record.resultStatus === "FINDING_REGRESSED" || record.resultStatus === "FINDING_PERSISTS") {
    await tx.findingIssue.update({
      where: { id: issueId },
      data: {
        absentSinceScanId: null,
      },
    });
    if (findingRow.status === "RESOLVED") {
      await tx.scanFinding.update({
        where: { id: findingRow.id },
        data: { status: "OPEN" },
      });
    }
    if (record.resultStatus === "FINDING_REGRESSED" && record.linkedReport.reportId) {
      const report = await tx.bugReport.findUnique({ where: { id: record.linkedReport.reportId } });
      if (report && (report.status === "CLOSED" || report.status === "RESOLVED")) {
        const reopenNote = `[BugSnap Regression ${new Date().toISOString()}] Finding reappeared in scan ${record.regressedScanId ?? record.verificationScan.id ?? "subsequent"} at commit ${record.regressedCommitSha ?? "unknown"}; report reopened.`;
        await tx.bugReport.update({
          where: { id: report.id },
          data: {
            status: "OPEN",
            resolutionNotes: appendResolutionNote(report.resolutionNotes, reopenNote),
          },
        });
        record = {
          ...record,
          originalFindingStatus: "OPEN",
          linkedReport: { ...record.linkedReport, status: "OPEN" },
        };
      }
    }
  }

  if (!alreadyRecordedSameOutcome) {
    await tx.repositoryAudit.create({
      data: {
        repositoryId: repoId,
        issueId,
        actorId,
        action: "FIX_VERIFICATION",
        reason: maskSecrets(record.summary).slice(0, 2000),
        details: {
          status: record.resultStatus,
          findingId: findingRow.id,
          workflowId: record.pullRequest.workflowId,
          prNumber: record.pullRequest.prNumber,
          prUrl: record.pullRequest.prUrl,
          mergeCommitSha: record.pullRequest.mergeCommitSha,
          verificationScanId: record.verificationScan.id,
          verifiedAt: record.lastVerifiedAt ?? new Date().toISOString(),
          originalClassification: record.originalClassification,
          linkedReportId: record.linkedReport.reportId,
          linkedReportStatus: record.linkedReport.status,
          dependencyResolvedVersions: record.dependencyVerification?.verifiedResolvedVersions ?? null,
          newlyIntroducedAdvisoryCount: record.dependencyVerification?.newlyIntroducedAdvisories.length ?? 0,
        } as unknown as Prisma.InputJsonValue,
      },
    });
  }

  return record;
}

export async function finalizeVerificationForScan(params: {
  tx: DbOrTx;
  scan: any;
  advisoryCache?: Map<string, OsvAdvisoryDetail>;
}): Promise<void> {
  const { tx, scan, advisoryCache } = params;
  const ctx = extractVerificationContext(scan);
  const scanSha = normalizeSha(scan.commitSha);

  // Locate finding rows directly referenced by verificationContext OR any open PR merge workflow pointing to scan.commitSha
  const targetFindingIds = new Set<string>();
  if (ctx?.findingId) targetFindingIds.add(ctx.findingId);

  if (scanSha) {
    const mergeAudits = await tx.repositoryAudit.findMany({
      where: {
        repositoryId: scan.repositoryId,
        action: { in: ["GITHUB_PR_STATUS", "GITHUB_FIX_WORKFLOW"] },
      },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: 60,
    });
    const issueIdsSeen = new Set<string>();
    for (const a of mergeAudits) {
      if (!a.issueId || issueIdsSeen.has(a.issueId)) continue;
      issueIdsSeen.add(a.issueId);
      const d = asObj(a.details);
      if (d && (d.merged === true || d.prStatus === "MERGED") && normalizeSha(d.mergeCommitSha as string) === scanSha) {
        if (typeof d.findingId === "string") targetFindingIds.add(d.findingId);
        else {
          const sf = await tx.scanFinding.findFirst({
            where: { issueId: a.issueId },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
            select: { id: true },
          });
          if (sf) targetFindingIds.add(sf.id);
        }
      }
    }
  }

  for (const findingId of targetFindingIds) {
    const row = await tx.scanFinding.findUnique({
      where: { id: findingId },
      include: { scan: { include: { repository: true } }, issue: true },
    });
    if (!row || row.scan.repositoryId !== scan.repositoryId) continue;
    const evaluated = await evaluateFixVerification({ db: tx, findingRow: row, advisoryCache });
    await applyVerificationOutcomeToDb({ tx, findingRow: row, record: evaluated, actorId: ctx?.requestedBy ?? null });
  }
}

export async function recordVerificationScanFailure(params: {
  db: PrismaClient;
  scanId: string;
  errorMessage: string;
}): Promise<void> {
  const { db, scanId, errorMessage } = params;
  const scan = await db.repositoryScan.findUnique({
    where: { id: scanId },
    select: { id: true, repositoryId: true, commitSha: true, githubStatus: true },
  });
  if (!scan) return;
  const ctx = extractVerificationContext(scan);
  const existingStatus = asObj(scan.githubStatus) ?? {};
  const safeErr = maskSecrets(errorMessage).slice(0, 500);

  await db.repositoryScan.update({
    where: { id: scanId },
    data: {
      status: "FAILED",
      error: safeErr,
      completedAt: new Date(),
      githubStatus: {
        ...existingStatus,
        verificationError: {
          code: "VERIFICATION_SCAN_FAILED",
          message: safeErr,
          failedAt: new Date().toISOString(),
        },
      } as unknown as Prisma.InputJsonValue,
    },
  });

  if (ctx?.issueId) {
    await db.repositoryAudit.create({
      data: {
        repositoryId: scan.repositoryId,
        issueId: ctx.issueId,
        actorId: ctx.requestedBy ?? null,
        action: "FIX_VERIFICATION",
        reason: `Verification scan ${scanId} failed: ${safeErr}`,
        details: {
          status: "VERIFICATION_FAILED",
          findingId: ctx.findingId,
          workflowId: ctx.workflowId,
          prNumber: ctx.prNumber,
          mergeCommitSha: ctx.pinnedCommitSha,
          verificationScanId: scanId,
          error: safeErr,
          evaluatedAt: new Date().toISOString(),
        } as unknown as Prisma.InputJsonValue,
      },
    });
  }
}

export async function prefetchAdvisoryForFinding(
  findingRow: any,
  advisories: OsvAdvisoryClient,
  signal?: AbortSignal,
): Promise<Map<string, OsvAdvisoryDetail>> {
  const cache = new Map<string, OsvAdvisoryDetail>();
  if (findingRow.ruleId !== "OSV-DEPENDENCY") return cache;
  const ctx = parseOsvContext(findingRow);
  if (ctx?.advisoryId) {
    try {
      const detail = await advisories.getAdvisory(ctx.advisoryId, undefined, signal);
      cache.set(ctx.advisoryId, detail);
    } catch {
      // Best-effort; scan querybatch coverage still handles primary verification
    }
  }
  return cache;
}

export async function buildRepositoryVerificationSummary(db: DbOrTx, repositoryId: string): Promise<VerificationComparisonSummary & {
  pendingVerifications: number;
  failedVerifications: number;
  blockedVerifications: number;
  lastVerifiedAt: string | null;
}> {
  const scans = await db.repositoryScan.findMany({
    where: { repositoryId, status: "COMPLETED" },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 25,
  });
  const latestScan = scans[0] ?? null;
  const previousScan = scans[1] ?? null;

  const issues = await db.findingIssue.findMany({
    where: { repositoryId },
    select: {
      id: true,
      classification: true,
      suppressed: true,
      suppressionExpiresAt: true,
      absentSinceScanId: true,
      firstScanId: true,
      lastScanId: true,
    },
  });

  const latestAudits = await db.repositoryAudit.findMany({
    where: { repositoryId, action: "FIX_VERIFICATION" },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 100,
  });

  const latestStatusByIssue = new Map<string, { status: string; verifiedAt: string | null }>();
  for (const a of latestAudits) {
    if (!a.issueId || latestStatusByIssue.has(a.issueId)) continue;
    const d = asObj(a.details);
    if (typeof d?.status === "string") {
      latestStatusByIssue.set(a.issueId, {
        status: d.status,
        verifiedAt: typeof d.verifiedAt === "string" ? d.verifiedAt : a.createdAt.toISOString(),
      });
    }
  }

  let verifiedDetectorFixes = 0;
  let persistingFindings = 0;
  let regressedFindings = 0;
  let inconclusiveFindings = 0;
  let pendingVerifications = 0;
  let failedVerifications = 0;
  let blockedVerifications = 0;
  let newFindings = 0;

  if (latestScan) {
    const latestScanFindings = await db.scanFinding.findMany({
      where: { scanId: latestScan.id },
      select: { issueId: true, changeType: true },
    });
    for (const f of latestScanFindings) {
      if (f.changeType === "NEW") newFindings++;
      else if (f.changeType === "REGRESSED") regressedFindings++;
      else if (f.changeType === "PERSISTING") persistingFindings++;
    }
  }

  for (const issue of issues) {
    const sup = isSuppressedIssue(issue);
    const exempt = issue.classification === "FALSE_POSITIVE" || issue.classification === "ACCEPTED_RISK" || sup;
    const latestOutcome = latestStatusByIssue.get(issue.id);

    if (!exempt && (issue.classification === "FIXED" || (issue.absentSinceScanId && latestOutcome?.status === "VERIFIED_DETECTOR_FIX"))) {
      verifiedDetectorFixes++;
    } else if (latestOutcome?.status === "FINDING_REGRESSED") {
      regressedFindings++;
    } else if (latestOutcome?.status === "VERIFICATION_INCONCLUSIVE") {
      inconclusiveFindings++;
    } else if (latestOutcome?.status === "VERIFICATION_FAILED") {
      failedVerifications++;
    } else if (latestOutcome?.status === "VERIFICATION_BLOCKED") {
      blockedVerifications++;
    } else if (latestOutcome?.status === "VERIFICATION_PENDING") {
      pendingVerifications++;
    }
  }

  const pendingScanCount = await db.repositoryScan.count({
    where: { repositoryId, status: { in: ["QUEUED", "RUNNING"] } },
  });
  if (pendingScanCount > 0 && pendingVerifications === 0) {
    const activeScans = await db.repositoryScan.findMany({
      where: { repositoryId, status: { in: ["QUEUED", "RUNNING"] } },
      select: { githubStatus: true },
    });
    pendingVerifications = activeScans.filter((s) => Boolean(extractVerificationContext(s))).length;
  }

  let lastVerifiedAt: string | null = null;
  for (const entry of latestStatusByIssue.values()) {
    if (entry.status === "VERIFIED_DETECTOR_FIX" && entry.verifiedAt) {
      if (!lastVerifiedAt || new Date(entry.verifiedAt) > new Date(lastVerifiedAt)) {
        lastVerifiedAt = entry.verifiedAt;
      }
    }
  }

  return {
    originalFindings: previousScan ? previousScan.totalFindings : latestScan?.totalFindings ?? 0,
    currentFindings: latestScan?.totalFindings ?? 0,
    verifiedDetectorFixes,
    persistingFindings,
    newFindings,
    regressedFindings,
    inconclusiveFindings,
    pendingVerifications,
    failedVerifications,
    blockedVerifications,
    lastVerifiedAt,
  };
}

export function buildVerificationReport(params: {
  findingRow: any;
  record: FixVerificationRecord;
}): VerificationReportDocument {
  const { findingRow, record } = params;
  const repo = findingRow.scan.repository;
  const shortId = findingRow.id.replace(/[^a-zA-Z0-9_-]/g, "").slice(-10) || "finding";
  const generatedAt = new Date().toISOString();
  const repoName = `${repo.owner}/${repo.name}`;

  const lines: string[] = [
    `# BugSnap Fix Verification Report: ${maskSecrets(findingRow.title)}`,
    "",
    `> **Verification Status:** **${record.resultStatus}** — ${maskSecrets(record.summary)}`,
    "",
    "## Workflow & Commit Lineage",
    `- **Repository:** ${repoName} (\`${repo.branch}\`)`,
    `- **Original Finding:** \`${record.originalFindingId}\` (${findingRow.ruleId}, status: \`${record.originalFindingStatus}\`, classification preserved: \`${record.originalClassification}\`)`,
    `- **Original Scan / Commit:** \`${record.originalScanId}\` / \`${record.originalCommitSha ?? "Unknown"}\``,
    `- **Approved Patch:** ${record.approvedPatch.approved ? `Approved (\`${record.approvedPatch.patchDigest ?? "digest recorded"}\`)` : "Not approved"}`,
    `- **Pull Request:** ${record.pullRequest.prNumber ? `#${record.pullRequest.prNumber} (${record.pullRequest.prStatus})` : "None"}`,
    `- **Merged Commit SHA:** \`${record.pullRequest.mergeCommitSha ?? "N/A"}\``,
    `- **Verification Scan / Commit:** \`${record.verificationScan.id ?? "Not run"}\` (\`${record.verificationScan.status ?? "N/A"}\`) / \`${record.verificationScan.commitSha ?? "N/A"}\``,
    ...(record.verificationScan.branchAdvanced
      ? [`- **Branch Head:** \`${record.verificationScan.branchHeadSha ?? "unknown"}\` (branch advanced after PR merge; verification stayed pinned to merged commit)`]
      : []),
    `- **Detector & Coverage:** \`${record.verificationScan.scannerVersion ?? "N/A"}\` (coverage complete: ${record.verificationScan.coverageComplete === null ? "unknown" : record.verificationScan.coverageComplete ? "yes" : "no"})`,
    `- **Last Verified At:** ${record.lastVerifiedAt ?? "Not verified yet"}`,
    "",
    "## Verification Evidence",
    ...(record.verificationEvidence.length
      ? record.verificationEvidence.map((e) => `- ${maskSecrets(e)}`)
      : ["- No verification evidence recorded yet."]),
    "",
    "## Remaining Limitations & Scope Boundaries",
    ...(record.remainingLimitations.length
      ? record.remainingLimitations.map((l) => `- ${maskSecrets(l)}`)
      : ["- Detector verification confirms scanned static/advisory rules only; run application test suites independently."]),
  ];

  if (record.dependencyVerification) {
    const dv = record.dependencyVerification;
    lines.push(
      "",
      "## Dependency Fix Verification",
      `- **Package:** \`${dv.packageName ?? "unknown"}\` (${dv.ecosystem ?? "unknown"})`,
      `- **Original Advisory / Version:** \`${dv.originalAdvisoryId ?? "unknown"}\` @ \`${dv.originalVersion ?? "unknown"}\``,
      `- **Lockfile Resolved Version(s):** ${dv.verifiedResolvedVersions.length ? dv.verifiedResolvedVersions.map((v) => `\`${v}\``).join(", ") : "Unavailable"}`,
      `- **Manifest vs Lockfile Consistent:** ${dv.lockfileConsistent ? "Yes" : `No (${maskSecrets(dv.lockfileMismatchReason ?? "mismatch")})`}`,
      `- **OSV Lookup Succeeded:** ${dv.osvLookupSucceeded ? "Yes" : "No"}`,
      `- **Newly Introduced Advisories:** ${dv.newlyIntroducedAdvisories.length ? dv.newlyIntroducedAdvisories.map((n) => `\`${n.title}\` (${n.severity})`).join(", ") : "None"}`,
    );
  }

  if (record.linkedReport.reportId) {
    lines.push(
      "",
      "## Linked Bug Report",
      `- **Report ID:** \`${record.linkedReport.reportId}\` (${maskSecrets(record.linkedReport.title ?? "")})`,
      `- **Report Status:** \`${record.linkedReport.status ?? "Unknown"}\``,
      `- **Auto-Close Permitted:** ${record.linkedReport.autoClosePermitted ? "Yes" : "No"}`,
      ...(record.linkedReport.closureBlockedReason ? [`- **Closure Note:** ${maskSecrets(record.linkedReport.closureBlockedReason)}`] : []),
    );
  }

  lines.push("");

  return {
    reportVersion: "1.0",
    generatedAt,
    filename: `bugsnap-verification-${shortId}.md`,
    repository: {
      id: repo.id,
      name: repoName,
      url: repo.url,
      branch: repo.branch,
    },
    verification: record,
    markdown: lines.join("\n"),
  };
}
