import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Prisma, PrismaClient } from "../generated/prisma/client.js";
import { RULES, enabledRuleIds } from "./rules.js";
import { classifications } from "./detection.js";
import { compareScans, decorateFinding, ensureIssue, safeReason } from "./intelligence.js";
import { explainSafely, type ExplanationProvider } from "./explanations.js";
import { GithubService, RepositoryError } from "./github.js";
import {
  deriveGitHubFixState,
  evaluatePatchApproval,
  executeGitHubFixWorkflow,
  extractLatestRegeneratedProposal,
  refreshPullRequestStatus,
} from "./github-fix.js";
import { maskSecrets } from "./analysis.js";
import { buildRootCauseAnalysis, parseOsvContext } from "./analysis-engine.js";
import { scanConfig, type ScanConfig } from "./config.js";
import { extractCoverageDiagnostics, remediateCoverageDiagnostics } from "./diagnostics.js";
import { OsvAdvisoryClient, resolveFindingAdvisoryBundle } from "./osv-advisories.js";
import {
  generatePatchProposal,
  resolveDependencyContextFromPaths,
  validateRegeneratedLockfileProposal,
  type DependencyPatchContext,
  type PatchProposal,
} from "./patch-proposals.js";
import { remediationFor } from "./remediation.js";
import { buildDeveloperReport } from "./reports.js";
import type { ScanWorker } from "./worker.js";
import {
  applyVerificationOutcomeToDb,
  buildRepositoryVerificationSummary,
  buildVerificationReport,
  enqueueVerificationScan,
  evaluateFixVerification,
  getVerificationPolicy,
  isSuppressedIssue,
  prefetchAdvisoryForFinding,
  setRepositoryVerificationPolicy,
  setWorkspaceVerificationPolicy,
} from "./verification.js";

const manifestCache = new Map<string, { expires: number; content: string | null }>();

export async function loadFindingDependencySupport(
  db: PrismaClient,
  row: any,
  rawScan: { id: string; inspectedPaths?: string[] | null; commitSha?: string | null },
  repository: { owner: string; name: string },
  advisories: OsvAdvisoryClient,
  github: GithubService,
  limits: ScanConfig,
): Promise<{
  advisoryBundle: Awaited<ReturnType<typeof resolveFindingAdvisoryBundle>>;
  dependencyContext: DependencyPatchContext | null;
}> {
  if (row.ruleId !== "OSV-DEPENDENCY") {
    return { advisoryBundle: null, dependencyContext: null };
  }

  const osv = parseOsvContext(row);
  const siblings = await db.scanFinding.findMany({
    where: { scanId: rawScan.id, ruleId: "OSV-DEPENDENCY" },
    select: {
      id: true,
      ruleId: true,
      title: true,
      description: true,
      evidence: true,
      references: true,
      filePath: true,
    },
    take: 500,
  });

  const advisoryBundle = await resolveFindingAdvisoryBundle({
    advisories,
    finding: row,
    siblingFindings: siblings,
    signal: AbortSignal.timeout(10_000),
  });

  const repoPaths = rawScan.inspectedPaths ?? [];
  const prelim = resolveDependencyContextFromPaths({
    filePath: row.filePath,
    ecosystem: osv?.ecosystem ?? null,
    packageName: osv?.packageName ?? null,
    currentVersion: osv?.currentVersion ?? null,
    candidateFixedVersion: advisoryBundle?.advisory.candidateFixedVersion ?? null,
    repoPaths,
  });

  let manifestContent: string | null = null;
  if (prelim.manifestPath && rawScan.commitSha && /^[a-f\d]{40}$/i.test(rawScan.commitSha)) {
    const cacheKey = `${rawScan.id}:${rawScan.commitSha}:${prelim.manifestPath}`;
    const cached = manifestCache.get(cacheKey);
    if (cached && cached.expires > Date.now()) {
      manifestContent = cached.content;
    } else {
      try {
        const fetched = await github.fetchFileAtCommit(
          repository.owner,
          repository.name,
          rawScan.commitSha,
          prelim.manifestPath,
          limits.maxFileBytes,
          AbortSignal.timeout(8_000),
        );
        manifestContent = fetched.ok ? fetched.content : null;
      } catch {
        manifestContent = null;
      }
      if (manifestCache.size >= 100) manifestCache.delete(manifestCache.keys().next().value!);
      manifestCache.set(cacheKey, { expires: Date.now() + 300_000, content: manifestContent });
    }
  }

  const dependencyContext = resolveDependencyContextFromPaths({
    filePath: row.filePath,
    ecosystem: osv?.ecosystem ?? null,
    packageName: osv?.packageName ?? null,
    currentVersion: osv?.currentVersion ?? null,
    candidateFixedVersion: advisoryBundle?.advisory.candidateFixedVersion ?? null,
    repoPaths,
    manifestContent,
  });

  return { advisoryBundle, dependencyContext };
}

export function intelligenceRoutes(
  app: FastifyInstance,
  db: PrismaClient,
  authenticate: (req: FastifyRequest, reply: FastifyReply) => Promise<void>,
  access: (projectId: string, userId: string, manage?: boolean) => Promise<any>,
  repository: (id: string, userId: string, manage?: boolean) => Promise<any>,
  finding: (id: string, userId: string, manage?: boolean) => Promise<any>,
  provider?: ExplanationProvider,
  github: GithubService = new GithubService(),
  limits: ScanConfig = scanConfig(),
  advisories: OsvAdvisoryClient = new OsvAdvisoryClient(),
  worker?: ScanWorker,
) {
  const auth = { onRequest: authenticate };

  app.get<{ Params: { workspaceId: string } }>("/workspaces/:workspaceId/finding-overview", auth, async (req) => {
    if (!(await db.membership.findFirst({ where: { workspaceId: req.params.workspaceId, userId: req.user.sub } }))) {
      throw new RepositoryError("Workspace not found or access denied.", 404);
    }
    const where = { project: { workspaceId: req.params.workspaceId } };
    const [repositories, repositoryTotal, candidateFixedIssues] = await Promise.all([
      db.repository.findMany({
        where,
        take: 100,
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        include: { scans: { orderBy: [{ createdAt: "desc" }, { id: "desc" }], take: 1, include: { findings: { include: { issue: true }, take: 2000 } } } },
      }),
      db.repository.count({ where }),
      db.findingIssue.findMany({
        where: {
          repository: where,
          classification: { notIn: ["FALSE_POSITIVE", "ACCEPTED_RISK"] },
          OR: [{ classification: "FIXED" }, { absentSinceScanId: { not: null } }],
        },
        select: {
          id: true,
          classification: true,
          absentSinceScanId: true,
          suppressed: true,
          suppressionExpiresAt: true,
        },
      }),
    ]);

    const nonSuppressedCandidates = candidateFixedIssues.filter((i) => !isSuppressedIssue(i));
    const phase12CheckIds = nonSuppressedCandidates.filter((i) => i.classification !== "FIXED").map((i) => i.id);
    const verifiedIssueIds = new Set(nonSuppressedCandidates.filter((i) => i.classification === "FIXED").map((i) => i.id));
    if (phase12CheckIds.length > 0) {
      const audits = await db.repositoryAudit.findMany({
        where: { issueId: { in: phase12CheckIds }, action: "FIX_VERIFICATION" },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      });
      const seenIssue = new Set<string>();
      for (const a of audits) {
        if (!a.issueId || seenIssue.has(a.issueId)) continue;
        seenIssue.add(a.issueId);
        const st = (a.details as any)?.status;
        if (st === "VERIFIED_DETECTOR_FIX") verifiedIssueIds.add(a.issueId);
      }
    }
    const fixedIssues = verifiedIssueIds.size;

    const repoSummaries = await Promise.all(repositories.map((r) => buildRepositoryVerificationSummary(db, r.id)));
    const verificationOverview = {
      verifiedDetectorFixes: fixedIssues,
      persistingFindings: repoSummaries.reduce((sum, s) => sum + s.persistingFindings, 0),
      newFindings: repoSummaries.reduce((sum, s) => sum + s.newFindings, 0),
      regressedFindings: repoSummaries.reduce((sum, s) => sum + s.regressedFindings, 0),
      inconclusiveFindings: repoSummaries.reduce((sum, s) => sum + s.inconclusiveFindings, 0),
      pendingVerifications: repoSummaries.reduce((sum, s) => sum + s.pendingVerifications, 0),
      failedVerifications: repoSummaries.reduce((sum, s) => sum + s.failedVerifications, 0),
      blockedVerifications: repoSummaries.reduce((sum, s) => sum + s.blockedVerifications, 0),
    };

    const rows = repositories.flatMap((repo) => (repo.scans[0]?.status === "COMPLETED" ? repo.scans[0].findings.map(decorateFinding) : []));
    const count = (field: string) =>
      Object.entries(
        rows.reduce((acc: Record<string, number>, row: any) => {
          acc[row[field]] = (acc[row[field]] ?? 0) + 1;
          return acc;
        }, {}),
      ).map(([value, total]) => ({ value, total }));
    const snapshots = repositories.map((repo, idx) => {
      const scan = repo.scans[0];
      const diagnostics = extractCoverageDiagnostics(scan);
      return {
        repositoryId: repo.id,
        projectId: repo.projectId,
        name: `${repo.owner}/${repo.name}`,
        scanId: scan?.id ?? null,
        status: scan?.status ?? "NOT_SCANNED",
        commitSha: scan?.commitSha ?? null,
        findings: scan?.status === "COMPLETED" ? scan.findings.length : null,
        filesInspected: scan?.filesInspected ?? null,
        filesEligible: scan?.filesEligible ?? null,
        coverageComplete: scan?.coverageComplete ?? false,
        warnings: scan?.warnings ?? [],
        diagnostics,
        coverageRemediation: remediateCoverageDiagnostics(diagnostics),
        verificationSummary: repoSummaries[idx],
      };
    });
    return {
      repositoryTotal,
      repositories: snapshots,
      limited: repositoryTotal > repositories.length,
      totalFindings: rows.length,
      uniqueIssues: new Set(rows.map((f) => f.issueId ?? f.fingerprint ?? f.id)).size,
      fixedIssues,
      suppressed: rows.filter((f) => f.suppressed).length,
      classifications: count("classification"),
      confidence: count("confidence"),
      severity: count("severity"),
      verificationOverview,
      unavailableRepositories: snapshots.filter((r) => r.status !== "COMPLETED").length,
      coverageComplete:
        repositoryTotal > 0 &&
        repositoryTotal === repositories.length &&
        snapshots.every((r) => r.status === "COMPLETED" && r.coverageComplete),
      notice:
        "Counts describe latest completed snapshots only when the latest scan succeeded. Failed, pending and unscanned repositories have unavailable counts; partial scans do not establish repository security.",
    };
  });

  const reason = (value: unknown) => {
    if (typeof value !== "string" || value.trim().length < 5 || value.length > 2000) {
      throw new RepositoryError("Provide a review reason containing 5–2000 characters.");
    }
    return safeReason(value);
  };

  app.get<{ Params: { repositoryId: string } }>("/repositories/:repositoryId/rules", auth, async (req) => {
    const repo = await repository(req.params.repositoryId, req.user.sub);
    const enabled = enabledRuleIds(repo.ruleOverrides);
    return { rules: RULES.map(({ before, after, ...rule }) => ({ ...rule, enabled: enabled.includes(rule.id) })) };
  });

  app.put<{ Params: { repositoryId: string }; Body: { rules: Record<string, boolean>; reason: string } }>(
    "/repositories/:repositoryId/rules",
    auth,
    async (req) => {
      const repo = await repository(req.params.repositoryId, req.user.sub, true);
      const note = reason(req.body?.reason);
      const rules = req.body?.rules;
      if (
        !rules ||
        typeof rules !== "object" ||
        Array.isArray(rules) ||
        Object.entries(rules).some(([id, v]) => typeof v !== "boolean" || !RULES.some((r) => r.id === id && r.configurable))
      ) {
        throw new RepositoryError("Only configurable registered rules accept boolean overrides. Credential checks remain enabled.");
      }
      return db.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${repo.id}))`;
        const current = await tx.repository.findUniqueOrThrow({ where: { id: repo.id } });
        const next = { ...((current.ruleOverrides as Record<string, boolean>) ?? {}), ...rules };
        await tx.repository.update({ where: { id: repo.id }, data: { ruleOverrides: next } });
        await tx.repositoryAudit.create({
          data: { repositoryId: repo.id, actorId: req.user.sub, action: "RULE_CONFIG", reason: note, details: next },
        });
        return { enabledRules: enabledRuleIds(next), message: "Rule changes apply to future scans and are visible in coverage metadata." };
      });
    },
  );

  app.post<{ Params: { findingId: string }; Body: { classification: string; reason: string } }>(
    "/findings/:findingId/review",
    auth,
    async (req) => {
      const row = await finding(req.params.findingId, req.user.sub, true);
      const note = reason(req.body.reason);
      if (req.body.classification === "FIXED") {
        throw new RepositoryError("FIXED requires verified absence in a comparable rescan at a different commit.", 409);
      }
      if (!classifications.includes(req.body.classification as any)) {
        throw new RepositoryError("Invalid classification.");
      }
      return db.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${row.scan.repositoryId}))`;
        const issue = await ensureIssue(tx, row, row.scan);
        await tx.findingIssue.update({ where: { id: issue.id }, data: { classification: req.body.classification as any, classificationReason: note } });
        await tx.repositoryAudit.create({
          data: {
            repositoryId: row.scan.repositoryId,
            issueId: issue.id,
            actorId: req.user.sub,
            action: "CLASSIFY",
            reason: note,
            details: { from: issue.classification, to: req.body.classification, findingId: row.id },
          },
        });
        return decorateFinding(await tx.scanFinding.findUniqueOrThrow({ where: { id: row.id }, include: { issue: true } }));
      });
    },
  );

  app.post<{ Params: { findingId: string }; Body: { suppressed: boolean; reason: string; expiresAt?: string } }>(
    "/findings/:findingId/suppression",
    auth,
    async (req) => {
      const row = await finding(req.params.findingId, req.user.sub, true);
      const note = reason(req.body.reason);
      const expiry = req.body.expiresAt ? new Date(req.body.expiresAt) : null;
      if (
        typeof req.body.suppressed !== "boolean" ||
        (expiry && (!Number.isFinite(expiry.getTime()) || expiry.getTime() <= Date.now() || expiry.getTime() > Date.now() + 366 * 86400_000))
      ) {
        throw new RepositoryError("Use a boolean suppression state and an optional future expiry within one year.");
      }
      return db.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${row.scan.repositoryId}))`;
        const issue = await ensureIssue(tx, row, row.scan);
        await tx.findingIssue.update({
          where: { id: issue.id },
          data: {
            suppressed: req.body.suppressed,
            suppressionReason: req.body.suppressed ? note : null,
            suppressedBy: req.body.suppressed ? req.user.sub : null,
            suppressedAt: req.body.suppressed ? new Date() : null,
            suppressionExpiresAt: req.body.suppressed ? expiry : null,
          },
        });
        await tx.repositoryAudit.create({
          data: {
            repositoryId: row.scan.repositoryId,
            issueId: issue.id,
            actorId: req.user.sub,
            action: req.body.suppressed ? "SUPPRESS" : "UNSUPPRESS",
            reason: note,
            details: { expiresAt: expiry?.toISOString() ?? null },
          },
        });
        return { message: "Suppression review recorded; history and findings retained." };
      });
    },
  );

  app.post<{ Params: { findingId: string }; Body: { decision: string; reason: string } }>(
    "/findings/:findingId/remediation/review",
    auth,
    async (req) => {
      const row = await finding(req.params.findingId, req.user.sub, true);
      const note = reason(req.body.reason);
      if (!["ACCEPTED", "REJECTED", "FIX_REQUESTED"].includes(req.body.decision)) {
        throw new RepositoryError("Invalid remediation review decision.");
      }
      return db.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${row.scan.repositoryId}))`;
        const issue = await ensureIssue(tx, row, row.scan);
        await tx.repositoryAudit.create({
          data: { repositoryId: row.scan.repositoryId, issueId: issue.id, actorId: req.user.sub, action: `REMEDIATION_${req.body.decision}`, reason: note },
        });
        return {
          message:
            req.body.decision === "FIX_REQUESTED"
              ? "Fix recorded for verification. Run a comparable scan of a different commit; classification is not marked FIXED yet."
              : "Remediation review recorded. No repository changes made.",
        };
      });
    },
  );

  const explanationCache = new Map<string, { expires: number; result: Awaited<ReturnType<typeof explainSafely>> }>();
  const pending = new Map<string, Promise<Awaited<ReturnType<typeof explainSafely>>>>();
  const patchCache = new Map<string, { expires: number; proposal: PatchProposal }>();

  app.post<{ Params: { findingId: string }; Body?: { force?: boolean } }>(
    "/findings/:findingId/explanation",
    { ...auth, config: { rateLimit: { hook: "preHandler", max: 10, timeWindow: "1 minute", keyGenerator: (req) => req.user.sub } } },
    async (req) => {
      const raw = await finding(req.params.findingId, req.user.sub);
      const row = decorateFinding(raw);
      const repo = raw.scan.repository;
      const commitSha = raw.scan.commitSha ?? "unknown";
      const key = `${row.id}:${commitSha}:${row.classification}`;
      const force = req.body?.force === true;

      if (!force) {
        const cached = explanationCache.get(key);
        if (cached && cached.expires > Date.now()) return cached.result;
      }
      if (pending.has(key)) return pending.get(key);
      if (pending.size >= 2) throw new RepositoryError("AI explanation service is busy. Try again shortly.", 503);

      const support = await loadFindingDependencySupport(db, row, raw.scan, repo, advisories, github, limits);
      const task = explainSafely(provider, row, 15_000, {
        repositoryName: `${repo.owner}/${repo.name}`,
        scannedBranch: repo.branch,
        sourceCommitSha: raw.scan.commitSha,
        advisoryMetadata: support.advisoryBundle?.advisoryMetadata,
      });
      pending.set(key, task);
      try {
        const result = await task;
        if (result.available) {
          if (explanationCache.size >= 100) explanationCache.delete(explanationCache.keys().next().value!);
          explanationCache.set(key, { expires: Date.now() + 300_000, result });
        }
        return result;
      } finally {
        pending.delete(key);
      }
    },
  );

  app.post<{ Params: { findingId: string }; Body?: { baseCommitSha?: string; advisoryFixedVersion?: string } }>(
    "/findings/:findingId/patch-proposal",
    { ...auth, config: { rateLimit: { hook: "preHandler", max: 10, timeWindow: "1 minute", keyGenerator: (req) => req.user.sub } } },
    async (req, reply) => {
      const raw = await finding(req.params.findingId, req.user.sub);
      const row = decorateFinding(raw);
      const repo = raw.scan.repository;

      if (typeof req.body?.baseCommitSha === "string" && req.body.baseCommitSha !== raw.scan.commitSha) {
        throw new RepositoryError("Requested base commit SHA does not match the scanned commit; proposal is stale.", 409, "STALE_PROPOSAL");
      }

      const explicitFixedVersion =
        typeof req.body?.advisoryFixedVersion === "string" && /^[\w.+-]{1,80}$/.test(req.body.advisoryFixedVersion.trim())
          ? req.body.advisoryFixedVersion.trim()
          : undefined;

      const support = await loadFindingDependencySupport(db, row, raw.scan, repo, advisories, github, limits);
      const fixedVersion = explicitFixedVersion ?? support.advisoryBundle?.advisory.candidateFixedVersion ?? undefined;

      const audits = row.issueId
        ? await db.repositoryAudit.findMany({
            where: { repositoryId: repo.id, issueId: row.issueId },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
            take: 40,
          })
        : [];

      const controller = new AbortController();
      const timeout = AbortSignal.timeout(15_000);
      const signal = AbortSignal.any([controller.signal, timeout]);

      const regenApproval = evaluatePatchApproval(audits, repo, raw.scan.commitSha);
      const regeneratedProposal = !explicitFixedVersion
        ? extractLatestRegeneratedProposal(audits, repo, raw.scan.commitSha, row, regenApproval)
        : null;

      let proposal: PatchProposal;
      if (regeneratedProposal) {
        const approval = evaluatePatchApproval(audits, repo, raw.scan.commitSha, regeneratedProposal.patchDigest);
        proposal = {
          ...regeneratedProposal,
          approvalValid: approval.valid,
          approvalInvalidationReason: approval.invalidationReason,
          reviewStatus: approval.valid ? "DEVELOPER_APPROVED" : "PENDING_REVIEW",
          proposalLabel: approval.valid ? "DEVELOPER_APPROVED_PROPOSAL" : "CONTEXT_VALIDATED_PATCH_PROPOSAL",
          dependencyContext: regeneratedProposal.dependencyContext ?? support.dependencyContext ?? undefined,
        };
      } else {
        const generated = await generatePatchProposal(
          {
            findingId: row.id,
            finding: row,
            repository: {
              id: repo.id,
              owner: repo.owner,
              name: repo.name,
              branch: repo.branch,
              commitSha: repo.commitSha,
            },
            scan: {
              id: raw.scan.id,
              commitSha: raw.scan.commitSha,
              inspectedPaths: raw.scan.inspectedPaths,
            },
            advisoryFixedVersion: fixedVersion,
            approvedByAudit: false,
            maxFileBytes: limits.maxFileBytes,
          },
          github,
          signal,
        );
        const approval = evaluatePatchApproval(audits, repo, raw.scan.commitSha, generated.patchDigest);
        const isApproved = Boolean(generated.applicablePatch && approval.valid);
        proposal = {
          ...generated,
          approvalValid: isApproved,
          approvalInvalidationReason: approval.invalidationReason,
          reviewStatus: isApproved ? "DEVELOPER_APPROVED" : generated.reviewStatus,
          proposalLabel: isApproved ? "DEVELOPER_APPROVED_PROPOSAL" : generated.proposalLabel,
          notice: isApproved
            ? "Developer-approved patch proposal (ready for authorized GitHub PR creation). Not yet applied or verified via rescan."
            : generated.notice,
        };
      }

      if (proposal.validationChecks.safePath === false) {
        return reply.code(400).send({ error: proposal.rejectionReason ?? "Unsafe target path.", code: "UNSAFE_PATH", proposal });
      }
      if (proposal.reviewStatus === "STALE") {
        return reply.code(409).send({ error: proposal.rejectionReason ?? "Proposal is stale.", code: "STALE_PROPOSAL", proposal });
      }

      const cacheKey = `${row.id}:${raw.scan.commitSha ?? "unknown"}`;
      if (patchCache.size >= 100) patchCache.delete(patchCache.keys().next().value!);
      patchCache.set(cacheKey, { expires: Date.now() + 300_000, proposal });

      return {
        proposal,
        advisory: support.advisoryBundle
          ? { ...support.advisoryBundle.advisory, primaryAdvisory: support.advisoryBundle.primaryAdvisory }
          : null,
        dependencyContext: proposal.dependencyContext ?? support.dependencyContext,
      };
    },
  );

  app.post<{
    Params: { findingId: string };
    Body: { proposalId?: string; patchDigest?: string; baseCommitSha?: string; reason?: string; closeLinkedReport?: boolean };
  }>(
    "/findings/:findingId/patch-proposal/approve",
    auth,
    async (req) => {
      const raw = await finding(req.params.findingId, req.user.sub, true);
      const row = decorateFinding(raw);
      const repo = raw.scan.repository;
      const note = reason(req.body?.reason);
      const proposalId = typeof req.body?.proposalId === "string" ? req.body.proposalId.trim() : "";
      if (!proposalId || proposalId.length > 64) {
        throw new RepositoryError("Valid proposalId is required to approve a patch proposal.");
      }

      const audits = row.issueId
        ? await db.repositoryAudit.findMany({
            where: { repositoryId: repo.id, issueId: row.issueId },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
            take: 40,
          })
        : [];
      const regenProposal = extractLatestRegeneratedProposal(audits, repo, raw.scan.commitSha, row);

      let proposal: PatchProposal | null = null;
      if (regenProposal && regenProposal.proposalId === proposalId) {
        proposal = regenProposal;
      } else {
        const support = await loadFindingDependencySupport(db, row, raw.scan, repo, advisories, github, limits);
        proposal = await generatePatchProposal(
          {
            findingId: row.id,
            finding: row,
            repository: { id: repo.id, owner: repo.owner, name: repo.name, branch: repo.branch, commitSha: repo.commitSha },
            scan: { id: raw.scan.id, commitSha: raw.scan.commitSha, inspectedPaths: raw.scan.inspectedPaths },
            advisoryFixedVersion: support.advisoryBundle?.advisory.candidateFixedVersion ?? undefined,
            maxFileBytes: limits.maxFileBytes,
          },
          github,
          AbortSignal.timeout(15_000),
        );
      }

      if (proposal.proposalId !== proposalId) {
        throw new RepositoryError("Patch proposal does not match current commit context.", 409, "INVALID_PATCH_DIGEST");
      }
      if (typeof req.body?.baseCommitSha === "string" && req.body.baseCommitSha.toLowerCase() !== (proposal.baseCommitSha ?? "").toLowerCase()) {
        throw new RepositoryError("Base commit SHA does not match the current repository scan; approval rejected.", 409, "STALE_PROPOSAL");
      }
      if (typeof req.body?.patchDigest === "string" && req.body.patchDigest.toLowerCase() !== proposal.patchDigest.toLowerCase()) {
        throw new RepositoryError("Patch digest does not match the validated proposal; review the current diff and retry.", 409, "INVALID_PATCH_DIGEST");
      }
      if (proposal.reviewStatus === "STALE" || raw.scan.commitSha !== repo.commitSha) {
        throw new RepositoryError("Cannot approve a stale patch proposal; run a new scan first.", 409, "STALE_PROPOSAL");
      }
      if ((proposal.requiresLockfileRegeneration && !proposal.lockfileRegenerationValidated) || proposal.developerApprovalBlocked) {
        throw new RepositoryError(
          "Cannot approve patch automatically because package-manager lockfile regeneration is required for dependency consistency.",
          409,
          "LOCKFILE_REGENERATION_REQUIRED",
        );
      }
      if (!proposal.applicablePatch) {
        throw new RepositoryError("Only a context-validated patch proposal can be developer-approved.", 409, "UNVALIDATED_PATCH");
      }

      await db.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${repo.id}))`;
        const issue = await ensureIssue(tx, raw, raw.scan);
        await tx.repositoryAudit.create({
          data: {
            repositoryId: repo.id,
            issueId: issue.id,
            actorId: req.user.sub,
            action: "PATCH_APPROVED",
            reason: note,
            details: {
              findingId: row.id,
              proposalId: proposal!.proposalId,
              patchDigest: proposal!.patchDigest,
              repositoryId: repo.id,
              repositoryOwner: repo.owner,
              repositoryName: repo.name,
              baseBranch: repo.branch,
              baseCommitSha: proposal!.baseCommitSha,
              commitSha: raw.scan.commitSha,
              filePath: row.filePath,
              affectedFiles: proposal!.affectedFiles,
              proposalLabel: "DEVELOPER_APPROVED_PROPOSAL",
              ...(req.body?.closeLinkedReport === true ? { closeLinkedReport: true } : {}),
            },
          },
        });
      });

      const approved: PatchProposal = {
        ...proposal,
        reviewStatus: "DEVELOPER_APPROVED",
        proposalLabel: "DEVELOPER_APPROVED_PROPOSAL",
        approvalValid: true,
        approvalInvalidationReason: null,
        notice:
          "Developer-approved patch proposal (ready for authorized GitHub PR creation). Finding remains open until fixed and verified by rescan.",
      };
      const cacheKey = `${row.id}:${raw.scan.commitSha ?? "unknown"}`;
      patchCache.set(cacheKey, { expires: Date.now() + 300_000, proposal: approved });

      return {
        proposal: approved,
        message: "Patch proposal approved and bound to repository commit and digest. Finding classification remains unchanged until verified by rescan.",
      };
    },
  );

  async function requireWorkspaceManagerRole(projectId: string, userId: string) {
    const project = await db.project.findFirst({
      where: { id: projectId, workspace: { memberships: { some: { userId } } } },
      select: { workspaceId: true },
    });
    if (!project) throw new RepositoryError("Project not found or access denied.", 404);
    const membership = await db.membership.findFirst({
      where: { workspaceId: project.workspaceId, userId },
      select: { role: true },
    });
    if (!membership || !["OWNER", "ADMIN"].includes(membership.role)) {
      throw new RepositoryError(
        "Workspace membership alone cannot authorize repository writes; Owner or Admin role is required.",
        403,
        "INSUFFICIENT_WORKSPACE_ROLE",
      );
    }
    return membership.role;
  }

  async function isWorkspaceManager(projectId: string, userId: string): Promise<boolean> {
    const project = await db.project.findUnique({ where: { id: projectId }, select: { workspaceId: true } });
    if (!project) return false;
    const m = await db.membership.findFirst({ where: { workspaceId: project.workspaceId, userId }, select: { role: true } });
    return Boolean(m && ["OWNER", "ADMIN"].includes(m.role));
  }

  app.get<{ Params: { repositoryId: string } }>("/repositories/:repositoryId/github-access", auth, async (req) => {
    const repo = await repository(req.params.repositoryId, req.user.sub, false);
    const bugsnapAuthorized = await isWorkspaceManager(repo.projectId, req.user.sub);
    const cap = await github.checkWriteAccess(repo.owner, repo.name, repo.branch, AbortSignal.timeout(10_000));
    return {
      ...cap,
      bugsnapAuthorized,
      repositoryId: repo.id,
      owner: repo.owner,
      name: repo.name,
    };
  });

  app.post<{
    Params: { findingId: string };
    Body: {
      baseCommitSha?: string;
      lockfileContent?: string;
      manifestContent?: string;
      advisoryFixedVersion?: string;
    };
  }>(
    "/findings/:findingId/patch-proposal/regenerated-lockfile",
    { ...auth, config: { rateLimit: { hook: "preHandler", max: 10, timeWindow: "1 minute", keyGenerator: (req) => req.user.sub } } },
    async (req) => {
      const raw = await finding(req.params.findingId, req.user.sub, false);
      const row = decorateFinding(raw);
      const repo = raw.scan.repository;
      await requireWorkspaceManagerRole(repo.projectId, req.user.sub);

      if (typeof req.body?.baseCommitSha === "string" && req.body.baseCommitSha !== raw.scan.commitSha) {
        throw new RepositoryError("Base commit SHA does not match the scanned commit; run a fresh scan.", 409, "STALE_PROPOSAL");
      }

      const explicitFixedVersion =
        typeof req.body?.advisoryFixedVersion === "string" && /^[\w.+-]{1,80}$/.test(req.body.advisoryFixedVersion.trim())
          ? req.body.advisoryFixedVersion.trim()
          : undefined;
      const support = await loadFindingDependencySupport(db, row, raw.scan, repo, advisories, github, limits);
      const fixedVersion = explicitFixedVersion ?? support.advisoryBundle?.advisory.candidateFixedVersion ?? undefined;

      const result = await validateRegeneratedLockfileProposal(
        {
          findingId: row.id,
          finding: row,
          repository: {
            id: repo.id,
            owner: repo.owner,
            name: repo.name,
            branch: repo.branch,
            commitSha: repo.commitSha,
          },
          scan: {
            id: raw.scan.id,
            commitSha: raw.scan.commitSha,
            inspectedPaths: raw.scan.inspectedPaths,
          },
          advisoryFixedVersion: fixedVersion,
          lockfileContent: typeof req.body?.lockfileContent === "string" ? req.body.lockfileContent : "",
          manifestContent: typeof req.body?.manifestContent === "string" ? req.body.manifestContent : undefined,
          maxFileBytes: limits.maxFileBytes,
        },
        github,
        AbortSignal.timeout(15_000),
      );

      if (!result.ok) {
        throw new RepositoryError(result.reason, result.statusCode ?? 400, "LOCKFILE_VALIDATION_FAILED");
      }

      const proposal = result.proposal;
      await db.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${repo.id}))`;
        const issue = await ensureIssue(tx, raw, raw.scan);
        await tx.repositoryAudit.create({
          data: {
            repositoryId: repo.id,
            issueId: issue.id,
            actorId: req.user.sub,
            action: "REGENERATED_PATCH_PROPOSED",
            reason: maskSecrets(
              `Validated developer-regenerated lockfile update for ${proposal.affectedFiles.join(", ")} (digest ${proposal.patchDigest.slice(0, 12)}).`,
            ),
            details: {
              proposalId: proposal.proposalId,
              patchDigest: proposal.patchDigest,
              baseCommitSha: proposal.baseCommitSha,
              repositoryId: repo.id,
              findingId: row.id,
              affectedFiles: proposal.affectedFiles,
              fileChanges: proposal.fileChanges,
              expectedChange: proposal.expectedChange,
              unifiedDiff: proposal.unifiedDiff,
              verificationInstructions: proposal.verificationInstructions,
              compatibilityLimitations: proposal.compatibilityLimitations,
              advisoryFixedVersion: fixedVersion ?? null,
            } as unknown as Prisma.InputJsonValue,
          },
        });
      });

      const cacheKey = `${row.id}:${raw.scan.commitSha ?? "unknown"}`;
      patchCache.set(cacheKey, { expires: Date.now() + 300_000, proposal });

      return {
        proposal,
        dependencyContext: proposal.dependencyContext ?? support.dependencyContext,
        message: "Developer-regenerated manifest and lockfile diff validated. Review and approve before creating a GitHub pull request.",
      };
    },
  );

  app.get<{ Params: { findingId: string } }>("/findings/:findingId/github-fix", auth, async (req) => {
    const raw = await finding(req.params.findingId, req.user.sub, false);
    const row = decorateFinding(raw);
    const repo = raw.scan.repository;
    const bugsnapAuthorized = await isWorkspaceManager(repo.projectId, req.user.sub);

    const audits = row.issueId
      ? await db.repositoryAudit.findMany({
          where: { repositoryId: repo.id, issueId: row.issueId },
          orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          take: 40,
        })
      : [];

    const cacheKey = `${row.id}:${raw.scan.commitSha ?? "unknown"}`;
    const cached = patchCache.get(cacheKey);
    const cachedProposal = cached && cached.expires > Date.now() ? cached.proposal : null;
    const regeneratedProposal = extractLatestRegeneratedProposal(audits, repo, raw.scan.commitSha, row);
    let activeProposal = regeneratedProposal ?? (cachedProposal?.applicablePatch ? cachedProposal : null);

    if (!activeProposal) {
      const preCheck = deriveGitHubFixState({ audits, repository: repo, scan: raw.scan, findingId: row.id });
      if (preCheck.approval.valid) {
        const support = await loadFindingDependencySupport(db, row, raw.scan, repo, advisories, github, limits);
        const rebuilt = await generatePatchProposal(
          {
            findingId: row.id,
            finding: row,
            repository: {
              id: repo.id,
              owner: repo.owner,
              name: repo.name,
              branch: repo.branch,
              commitSha: repo.commitSha,
            },
            scan: {
              id: raw.scan.id,
              commitSha: raw.scan.commitSha,
              inspectedPaths: raw.scan.inspectedPaths,
            },
            advisoryFixedVersion: support.advisoryBundle?.advisory.candidateFixedVersion ?? undefined,
            approvedByAudit: true,
            maxFileBytes: limits.maxFileBytes,
          },
          github,
          AbortSignal.timeout(10_000),
        ).catch(() => null);
        if (rebuilt?.applicablePatch && (!preCheck.approval.patchDigest || rebuilt.patchDigest === preCheck.approval.patchDigest)) {
          activeProposal = rebuilt;
          patchCache.set(cacheKey, { expires: Date.now() + 300_000, proposal: rebuilt });
        }
      }
    }

    const writeAccess = await github.checkWriteAccess(repo.owner, repo.name, repo.branch, AbortSignal.timeout(10_000));
    const derived = deriveGitHubFixState({
      audits,
      repository: repo,
      scan: raw.scan,
      findingId: row.id,
      proposal: activeProposal,
    });

    const durableProposal =
      (derived.approval.valid || Boolean(regeneratedProposal)) && activeProposal?.applicablePatch
        ? activeProposal
        : null;

    const verification = await evaluateFixVerification({ db, findingRow: raw });

    return {
      writeAccess: {
        ...writeAccess,
        bugsnapAuthorized,
      },
      ...derived,
      verification,
      regeneratedProposal,
      activeProposal: durableProposal,
    };
  });

  app.post<{
    Params: { findingId: string };
    Body: {
      proposalId?: string;
      patchDigest?: string;
      baseCommitSha?: string;
      confirmed?: boolean;
      branchName?: string;
    };
  }>(
    "/findings/:findingId/github-fix",
    { ...auth, config: { rateLimit: { hook: "preHandler", max: 10, timeWindow: "1 minute", keyGenerator: (req) => req.user.sub } } },
    async (req) => {
      const raw = await finding(req.params.findingId, req.user.sub, false);
      const row = decorateFinding(raw);
      const repo = raw.scan.repository;
      await requireWorkspaceManagerRole(repo.projectId, req.user.sub);

      const proposalLoader = async (): Promise<PatchProposal> => {
        const audits = row.issueId
          ? await db.repositoryAudit.findMany({
              where: { repositoryId: repo.id, issueId: row.issueId },
              orderBy: [{ createdAt: "desc" }, { id: "desc" }],
              take: 40,
            })
          : [];
        const regen = extractLatestRegeneratedProposal(audits, repo, raw.scan.commitSha, row);
        if (regen && regen.proposalId === req.body?.proposalId) {
          return regen;
        }
        const support = await loadFindingDependencySupport(db, row, raw.scan, repo, advisories, github, limits);
        return generatePatchProposal(
          {
            findingId: row.id,
            finding: row,
            repository: {
              id: repo.id,
              owner: repo.owner,
              name: repo.name,
              branch: repo.branch,
              commitSha: repo.commitSha,
            },
            scan: {
              id: raw.scan.id,
              commitSha: raw.scan.commitSha,
              inspectedPaths: raw.scan.inspectedPaths,
            },
            advisoryFixedVersion: support.advisoryBundle?.advisory.candidateFixedVersion ?? undefined,
            maxFileBytes: limits.maxFileBytes,
          },
          github,
          AbortSignal.timeout(15_000),
        );
      };

      return executeGitHubFixWorkflow({
        db,
        github,
        actorId: req.user.sub,
        findingRow: raw,
        proposalLoader,
        input: {
          proposalId: typeof req.body?.proposalId === "string" ? req.body.proposalId : "",
          patchDigest: typeof req.body?.patchDigest === "string" ? req.body.patchDigest : "",
          baseCommitSha: typeof req.body?.baseCommitSha === "string" ? req.body.baseCommitSha : "",
          confirmed: req.body?.confirmed === true,
          branchName: typeof req.body?.branchName === "string" ? req.body.branchName : undefined,
        },
        maxFileBytes: limits.maxFileBytes,
        signal: AbortSignal.timeout(20_000),
      });
    },
  );

  app.post<{ Params: { findingId: string } }>(
    "/findings/:findingId/github-fix/refresh",
    { ...auth, config: { rateLimit: { hook: "preHandler", max: 20, timeWindow: "1 minute", keyGenerator: (req) => req.user.sub } } },
    async (req) => {
      const raw = await finding(req.params.findingId, req.user.sub, false);
      const callerAuthorizedForScan = await isWorkspaceManager(raw.scan.repository.projectId, req.user.sub);
      return refreshPullRequestStatus({
        db,
        github,
        actorId: req.user.sub,
        findingRow: raw,
        signal: AbortSignal.timeout(10_000),
        limits,
        callerAuthorizedForScan,
        onVerificationQueued: () => worker?.kick(),
      });
    },
  );

  app.get<{ Params: { repositoryId: string } }>(
    "/repositories/:repositoryId/verification-policy",
    auth,
    async (req) => {
      const repo = await repository(req.params.repositoryId, req.user.sub, false);
      const policy = await getVerificationPolicy(db, repo.id);
      return { repositoryId: repo.id, policy };
    },
  );

  app.put<{
    Params: { repositoryId: string };
    Body: { autoVerifyOnMerge?: boolean; autoCloseLinkedReports?: boolean; reason?: string };
  }>(
    "/repositories/:repositoryId/verification-policy",
    auth,
    async (req) => {
      const repo = await repository(req.params.repositoryId, req.user.sub, false);
      await requireWorkspaceManagerRole(repo.projectId, req.user.sub);
      const policy = await setRepositoryVerificationPolicy({
        db,
        repositoryId: repo.id,
        actorId: req.user.sub,
        autoVerifyOnMerge: req.body?.autoVerifyOnMerge,
        autoCloseLinkedReports: req.body?.autoCloseLinkedReports,
        reason: typeof req.body?.reason === "string" ? req.body.reason : undefined,
      });
      return { repositoryId: repo.id, policy };
    },
  );

  app.put<{
    Params: { workspaceId: string };
    Body: { autoVerifyOnMerge?: boolean; autoCloseLinkedReports?: boolean; reason?: string };
  }>(
    "/workspaces/:workspaceId/verification-policy",
    auth,
    async (req) => {
      const membership = await db.membership.findFirst({
        where: { workspaceId: req.params.workspaceId, userId: req.user.sub },
        select: { role: true },
      });
      if (!membership) throw new RepositoryError("Workspace not found or access denied.", 404);
      if (!["OWNER", "ADMIN"].includes(membership.role)) {
        throw new RepositoryError("Only workspace Owners or Admins can modify verification policies.", 403, "INSUFFICIENT_WORKSPACE_ROLE");
      }
      const res = await setWorkspaceVerificationPolicy({
        db,
        workspaceId: req.params.workspaceId,
        actorId: req.user.sub,
        autoVerifyOnMerge: req.body?.autoVerifyOnMerge,
        autoCloseLinkedReports: req.body?.autoCloseLinkedReports,
        reason: typeof req.body?.reason === "string" ? req.body.reason : undefined,
      });
      return { workspaceId: req.params.workspaceId, ...res };
    },
  );

  app.get<{ Params: { repositoryId: string } }>(
    "/repositories/:repositoryId/verification-summary",
    auth,
    async (req) => {
      const repo = await repository(req.params.repositoryId, req.user.sub, false);
      const summary = await buildRepositoryVerificationSummary(db, repo.id);
      return { repositoryId: repo.id, summary };
    },
  );

  app.get<{ Params: { findingId: string } }>(
    "/findings/:findingId/verification",
    auth,
    async (req) => {
      const raw = await finding(req.params.findingId, req.user.sub, false);
      const advisoryCache = await prefetchAdvisoryForFinding(raw, advisories, AbortSignal.timeout(8_000));
      const verification = await evaluateFixVerification({ db, findingRow: raw, advisoryCache });
      return { verification };
    },
  );

  app.post<{
    Params: { findingId: string };
    Body: { forceRetry?: boolean; closeLinkedReport?: boolean };
  }>(
    "/findings/:findingId/verify-fix",
    { ...auth, config: { rateLimit: { hook: "preHandler", max: 15, timeWindow: "1 minute", keyGenerator: (req) => req.user.sub } } },
    async (req, reply) => {
      const raw = await finding(req.params.findingId, req.user.sub, false);
      await requireWorkspaceManagerRole(raw.scan.repository.projectId, req.user.sub);
      const forceRetry = req.body?.forceRetry === true;
      const closeLinkedReport = req.body?.closeLinkedReport === true ? true : undefined;
      const enqueue = await enqueueVerificationScan({
        db,
        findingRow: raw,
        actorId: req.user.sub,
        limits,
        trigger: forceRetry ? "MANUAL_RETRY" : "MANUAL_VERIFY",
        forceRetry,
        closeLinkedReportRequested: closeLinkedReport,
        automatic: false,
      });
      if (enqueue.enqueued) {
        worker?.kick();
      }
      const advisoryCache = await prefetchAdvisoryForFinding(raw, advisories, AbortSignal.timeout(8_000));
      let verification = await evaluateFixVerification({ db, findingRow: raw, advisoryCache });
      if (verification.verificationScan.status === "COMPLETED") {
        verification = await db.$transaction(async (tx) =>
          applyVerificationOutcomeToDb({ tx, findingRow: raw, record: verification, actorId: req.user.sub }),
        );
      }
      if (enqueue.enqueued) {
        return reply.code(202).send({
          enqueued: true,
          deduplicated: false,
          verificationScanId: enqueue.scan?.id ?? null,
          message: enqueue.reason,
          verification,
        });
      }
      return {
        enqueued: false,
        deduplicated: enqueue.deduplicated,
        verificationScanId: enqueue.scan?.id ?? null,
        message: enqueue.reason,
        verification,
      };
    },
  );

  app.post<{
    Params: { findingId: string };
    Body: { syncPullRequest?: boolean };
  }>(
    "/findings/:findingId/verification/refresh",
    { ...auth, config: { rateLimit: { hook: "preHandler", max: 25, timeWindow: "1 minute", keyGenerator: (req) => req.user.sub } } },
    async (req) => {
      const raw = await finding(req.params.findingId, req.user.sub, false);
      const repo = raw.scan.repository;
      const audits = raw.issueId
        ? await db.repositoryAudit.findMany({
            where: { repositoryId: repo.id, issueId: raw.issueId },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
            take: 40,
          })
        : [];
      const current = deriveGitHubFixState({
        audits,
        repository: repo,
        scan: raw.scan,
        findingId: raw.id,
      });

      if (req.body?.syncPullRequest !== false && current.workflow.prNumber && (!current.workflow.merged || !current.workflow.mergeCommitSha)) {
        const callerAuthorizedForScan = await isWorkspaceManager(repo.projectId, req.user.sub);
        await refreshPullRequestStatus({
          db,
          github,
          actorId: req.user.sub,
          findingRow: raw,
          signal: AbortSignal.timeout(10_000),
          limits,
          callerAuthorizedForScan,
          onVerificationQueued: () => worker?.kick(),
        });
      }

      const refreshedFinding = await finding(req.params.findingId, req.user.sub, false);
      const advisoryCache = await prefetchAdvisoryForFinding(refreshedFinding, advisories, AbortSignal.timeout(8_000));
      let verification = await evaluateFixVerification({ db, findingRow: refreshedFinding, advisoryCache });
      if (verification.verificationScan.status === "COMPLETED") {
        verification = await db.$transaction(async (tx) =>
          applyVerificationOutcomeToDb({ tx, findingRow: refreshedFinding, record: verification, actorId: req.user.sub }),
        );
      }
      return { verification };
    },
  );

  app.get<{ Params: { findingId: string } }>(
    "/findings/:findingId/verification/report",
    auth,
    async (req) => {
      const raw = await finding(req.params.findingId, req.user.sub, false);
      const advisoryCache = await prefetchAdvisoryForFinding(raw, advisories, AbortSignal.timeout(8_000));
      const record = await evaluateFixVerification({ db, findingRow: raw, advisoryCache });
      return { report: buildVerificationReport({ findingRow: raw, record }) };
    },
  );

  app.get<{ Params: { findingId: string } }>("/findings/:findingId/report", auth, async (req) => {
    const raw = await finding(req.params.findingId, req.user.sub);
    const row = decorateFinding(raw);
    const repo = raw.scan.repository;
    const cacheKey = `${row.id}:${raw.scan.commitSha ?? "unknown"}`;
    const cachedPatch = patchCache.get(cacheKey);
    const patchProposal = cachedPatch && cachedPatch.expires > Date.now() ? cachedPatch.proposal : null;

    const support = await loadFindingDependencySupport(db, row, raw.scan, repo, advisories, github, limits);
    const rootCause = buildRootCauseAnalysis(row, {
      repositoryName: `${repo.owner}/${repo.name}`,
      scannedBranch: repo.branch,
      sourceCommitSha: raw.scan.commitSha,
      advisoryMetadata: support.advisoryBundle?.advisoryMetadata,
    });
    const remediation = remediationFor(row, {
      originalSnippet: patchProposal?.applicablePatch ? patchProposal.originalSourceFragment : undefined,
      advisoryMetadata: support.advisoryBundle?.advisoryMetadata,
    });

    const verification = await evaluateFixVerification({ db, findingRow: raw });
    const report = buildDeveloperReport({
      findingId: row.id,
      issueId: row.issueId,
      fingerprint: row.fingerprint,
      status: row.status,
      finding: row,
      repository: {
        owner: repo.owner,
        name: repo.name,
        branch: repo.branch,
        url: repo.url,
      },
      commitSha: raw.scan.commitSha,
      rootCause,
      remediation,
      patchProposal,
      verification,
    });

    return { report };
  });

  app.get<{ Params: { findingId: string }; Querystring: { page?: string } }>("/findings/:findingId/history", auth, async (req) => {
    const row = await finding(req.params.findingId, req.user.sub);
    const page = Number(req.query.page ?? 1);
    if (!Number.isInteger(page) || page < 1 || page > 10000) throw new RepositoryError("Invalid history page.");
    const where = row.issueId ? { issueId: row.issueId } : { id: row.id };
    const [occurrences, audits, total, auditTotal] = await Promise.all([
      db.scanFinding.findMany({
        where,
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        skip: (page - 1) * 25,
        take: 25,
        select: {
          id: true,
          scanId: true,
          filePath: true,
          startLine: true,
          severity: true,
          confidence: true,
          createdAt: true,
          scan: { select: { commitSha: true, scannerVersion: true, status: true } },
        },
      }),
      db.repositoryAudit.findMany({
        where: { repositoryId: row.scan.repositoryId, ...(row.issueId ? { issueId: row.issueId } : { id: "no-legacy-audit" }) },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        skip: (page - 1) * 25,
        take: 25,
      }),
      db.scanFinding.count({ where }),
      row.issueId ? db.repositoryAudit.count({ where: { issueId: row.issueId } }) : Promise.resolve(0),
    ]);
    return { occurrences, audits, total, auditTotal, page, pageSize: 25 };
  });

  app.get<{ Params: { repositoryId: string }; Querystring: { from?: string; to?: string; page?: string } }>(
    "/repositories/:repositoryId/compare",
    auth,
    async (req) => {
      const repo = await repository(req.params.repositoryId, req.user.sub);
      const page = Number(req.query.page ?? 1);
      if (!Number.isInteger(page) || page < 1 || page > 10000) throw new RepositoryError("Invalid comparison page.");
      const recent = await db.repositoryScan.findMany({ where: { repositoryId: repo.id }, orderBy: [{ createdAt: "desc" }, { id: "desc" }], take: 2 });
      const from = req.query.from ?? recent[1]?.id;
      const to = req.query.to ?? recent[0]?.id;
      if (!from || !to) return { available: false, reason: "Run at least two scans to compare history." };
      const [older, newer] = await Promise.all([
        db.repositoryScan.findFirst({ where: { id: from, repositoryId: repo.id } }),
        db.repositoryScan.findFirst({ where: { id: to, repositoryId: repo.id } }),
      ]);
      if (!older || !newer) throw new RepositoryError("Scan not found in this repository.", 404);
      if (older.id === newer.id || older.createdAt > newer.createdAt) throw new RepositoryError("Select an earlier and a later scan.");
      const [oldRows, newRows] = await Promise.all([
        db.scanFinding.findMany({ where: { scanId: older.id }, include: { issue: true }, take: 2000 }),
        db.scanFinding.findMany({ where: { scanId: newer.id }, include: { issue: true }, take: 2000 }),
      ]);
      const comparison = compareScans(older, newer, oldRows.map(decorateFinding), newRows.map(decorateFinding));
      return {
        available: true,
        ...comparison,
        total: comparison.changes.length,
        page,
        pageSize: 25,
        changes: comparison.changes.slice((page - 1) * 25, page * 25),
      };
    },
  );

  app.get<{ Params: { reportId: string } }>("/reports/:reportId/finding-context", auth, async (req) => {
    const report = await db.bugReport.findUnique({ where: { id: req.params.reportId }, include: { finding: true, issue: true } });
    if (!report) throw new RepositoryError("Report not found.", 404);
    const project = await access(report.projectId, req.user.sub);
    const latest = report.issue
      ? await db.scanFinding.findFirst({ where: { issueId: report.issue.id }, orderBy: [{ createdAt: "desc" }, { id: "desc" }] })
      : report.finding;
    const memberships = await db.membership.findMany({
      where: { workspaceId: project.workspaceId },
      select: { userId: true, user: { select: { name: true, email: true } } },
    });
    return { findingId: latest?.id ?? null, issueId: report.issue?.id ?? report.finding?.issueId ?? null, assignees: memberships };
  });

  app.patch<{ Params: { reportId: string }; Body: { assigneeId?: string | null; resolutionNotes?: string } }>(
    "/reports/:reportId/triage",
    auth,
    async (req) => {
      const report = await db.bugReport.findUnique({ where: { id: req.params.reportId } });
      if (!report) throw new RepositoryError("Report not found.", 404);
      const project = await access(report.projectId, req.user.sub, true);
      const { assigneeId, resolutionNotes } = req.body;
      if (
        (assigneeId !== undefined && assigneeId !== null && typeof assigneeId !== "string") ||
        (resolutionNotes !== undefined && (typeof resolutionNotes !== "string" || resolutionNotes.length > 4000))
      ) {
        throw new RepositoryError("Invalid assignee or resolution notes.");
      }
      if (assigneeId && !(await db.membership.findFirst({ where: { workspaceId: project.workspaceId, userId: assigneeId } }))) {
        throw new RepositoryError("Assignee must belong to this workspace.", 400);
      }
      return db.bugReport.update({
        where: { id: report.id },
        data: {
          ...(assigneeId !== undefined && { assigneeId: assigneeId || null }),
          ...(resolutionNotes !== undefined && { resolutionNotes: maskSecrets(resolutionNotes.trim()).slice(0, 4000) }),
        },
      });
    },
  );
}
