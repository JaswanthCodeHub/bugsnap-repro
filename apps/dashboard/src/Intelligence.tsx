import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import type {
  Api,
  AiResult,
  FindingDetailData,
  FixVerificationRecord,
  FixVerificationResultStatus,
  GitHubFixStateResponse,
  GitHubFixWorkflowStatus,
  GitHubWriteCapability,
  PatchProposal,
  RepositoryScan,
  VerificationReportDocument,
} from "./api";
import { classifications, label, message } from "./api";
import {
  Badge,
  Callout,
  CodeBlock,
  DiffViewer,
  Empty,
  ErrorState,
  Form,
  Loading,
  Modal,
  PanelTitle,
  ProgressBar,
  field,
  useLoad,
} from "./ui";
import { Icon } from "./Icon";

export function FindingAssessment({ f }: { f: FindingDetailData }) {
  return (
    <div className="finding-assessment">
      <div className="finding-subhead">
        <h4>Finding assessment</h4>
        <Badge value={f.classification} />
        {f.lifecycle && (
          <span className="meta-chip">
            Lifecycle: <strong>{label(f.lifecycle.stage)}</strong>
          </span>
        )}
        {f.suppressed && <Badge value="DISMISSED" size="sm" />}
      </div>
      <p className="finding-reason">{f.classificationReason}</p>
      <div className="finding-meta-chips">
        <span className="meta-chip">
          Category: <strong>{f.category ?? "Security"}</strong>
        </span>
        <span className="meta-chip">
          Evidence quality:{" "}
          <strong>{f.evidenceQuality ?? "Legacy pattern"}</strong>
        </span>
        <span className="meta-chip">
          Occurrences in this scan: <strong>{f.occurrences ?? 1}</strong>
        </span>
        {f.lifecycle && (
          <span className="meta-chip">
            Verification:{" "}
            <strong>{label(f.lifecycle.verificationStatus)}</strong>
          </span>
        )}
      </div>
      <Callout tone="info" icon="info">
        Confidence describes evidence strength; severity describes potential
        impact. Neither establishes exploitability.
      </Callout>
      {f.issue && (
        <dl className="properties scan-meta-grid">
          <div>
            <dt>First observed commit</dt>
            <dd>
              <code className="slug-chip" title={f.issue.firstCommit}>
                {f.issue.firstCommit.slice(0, 12)}
              </code>
            </dd>
          </div>
          <div>
            <dt>Last observed commit</dt>
            <dd>
              <code className="slug-chip" title={f.issue.lastCommit}>
                {f.issue.lastCommit.slice(0, 12)}
              </code>
            </dd>
          </div>
        </dl>
      )}
      {f.suppressed && (
        <Callout tone="warning" icon="lock" title="Suppressed finding">
          Suppressed: {f.issue?.suppressionReason || "No reason recorded."}{" "}
          {f.issue?.suppressionExpiresAt
            ? `Expires ${new Date(f.issue.suppressionExpiresAt).toLocaleString()}`
            : "No expiry set."}
        </Callout>
      )}
    </div>
  );
}

export function FindingRootCausePanel({
  f,
  ai,
  busy,
  onGenerate,
  onCopyNotice,
}: {
  f: FindingDetailData;
  ai?: AiResult;
  busy: boolean;
  onGenerate: (force?: boolean) => void;
  onCopyNotice: (msg: string) => void;
}) {
  const rc = ai?.deterministicFallback?.rootCause ?? f.rootCause;
  if (!rc) return null;

  const explanationText = [
    `# Root Cause Analysis: ${rc.findingTitle} (${rc.ruleId})`,
    `Repository: ${rc.repositoryName} (${rc.scannedBranch})`,
    `Commit: ${rc.sourceCommitSha ?? "Unknown"}`,
    `Location: ${rc.affectedFilePath}${rc.lineRange ? `:${rc.lineRange.start}-${rc.lineRange.end}` : ""}`,
    `Why detected: ${rc.whyDetected}`,
    `Probable root cause: ${rc.probableRootCause}`,
    `Potential impact: ${rc.potentialImpact}`,
    `Analysis confidence: ${rc.analysisConfidence}`,
    `Recommended action: ${rc.recommendedDeveloperAction}`,
  ].join("\n");

  return (
    <section className="detail-section root-cause-section" aria-label="Root cause analysis">
      <div className="finding-subhead">
        <h4>Root Cause</h4>
        <span className="meta-chip">
          Analysis confidence: <strong>{rc.analysisConfidence}</strong>
        </span>
        {!rc.evidenceSufficient && (
          <span className="meta-chip">Insufficient source evidence</span>
        )}
      </div>

      <div className="actions">
        <button
          type="button"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(explanationText);
              onCopyNotice("Root cause explanation copied.");
            } catch {
              onCopyNotice("Unable to copy explanation automatically.");
            }
          }}
        >
          <Icon name="copy" size={14} />
          Copy explanation
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => onGenerate(Boolean(ai))}
        >
          <Icon name="sparkles" size={14} />
          {busy ? "Analyzing…" : ai ? "Regenerate analysis" : "Generate analysis"}
        </button>
      </div>

      {ai && !ai.available && (
        <Callout tone="warning" icon="info" title="Deterministic analysis refreshed (external AI unconfigured)">
          {ai.configurationError ?? ai.reason}
        </Callout>
      )}
      {ai?.available && ai.explanation && (
        <Callout tone="info" icon="sparkles" title="AI explanation summary (advisory only)">
          {ai.explanation.summary ?? ai.explanation.issue}
        </Callout>
      )}
      {!f.ai.available && f.ai.setupInstructions && f.ai.setupInstructions.length > 0 && (
        <details className="detail-disclosure">
          <summary>Configure AI provider ({f.ai.configurationError ?? f.ai.reason})</summary>
          <div className="ai-setup-box">
            {f.ai.setupInstructions.map((cfg) => (
              <div key={cfg.provider} className="ai-setup-item">
                <strong>{cfg.provider}</strong>
                <div className="finding-meta-chips">
                  {cfg.envVars.map((envVar) => (
                    <code key={envVar} className="slug-chip">{envVar}</code>
                  ))}
                </div>
                <p className="muted">
                  Models: {cfg.recommendedModels.join(", ")} · {cfg.notes}
                </p>
              </div>
            ))}
          </div>
        </details>
      )}

      {!rc.evidenceSufficient && (
        <Callout tone="warning" icon="warning">
          Evidence is incomplete for automated localization; additional manual investigation is required at the pinned commit.
        </Callout>
      )}

      <dl className="properties">
        <div>
          <dt>Why detected</dt>
          <dd>{rc.whyDetected}</dd>
        </div>
        <div>
          <dt>Probable root cause</dt>
          <dd>{rc.probableRootCause}</dd>
        </div>
        <div>
          <dt>Potential impact</dt>
          <dd>{rc.potentialImpact}</dd>
        </div>
        <div>
          <dt>Developer action</dt>
          <dd>{rc.recommendedDeveloperAction}</dd>
        </div>
      </dl>

      {rc.preconditions.length > 0 && (
        <div className="remediation-list-card">
          <h5>Preconditions required for impact</h5>
          <ul>
            {rc.preconditions.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="epistemic-grid">
        <div className="remediation-list-card">
          <h5>Confirmed evidence</h5>
          <ul>
            {rc.epistemicBreakdown.confirmedEvidence.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
        <div className="remediation-list-card">
          <h5>Detector-based inference</h5>
          <ul>
            {rc.epistemicBreakdown.detectorInference.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
        <div className="remediation-list-card">
          <h5>AI-generated hypotheses</h5>
          {rc.epistemicBreakdown.aiHypotheses.length > 0 ? (
            <ul>
              {rc.epistemicBreakdown.aiHypotheses.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          ) : (
            <p className="muted">
              None generated. AI hypotheses remain optional and unverified.
            </p>
          )}
        </div>
        <div className="remediation-list-card">
          <h5>Unknown information</h5>
          <ul>
            {rc.epistemicBreakdown.unknownInformation.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      </div>

      {rc.knownLimitations.length > 0 && (
        <details className="detail-disclosure">
          <summary>Known analysis limitations ({rc.knownLimitations.length})</summary>
          <ul className="warning-list">
            {rc.knownLimitations.map((lim) => (
              <li key={lim}>{lim}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

const ACCESS_STATUS_META: Record<
  GitHubWriteCapability["status"],
  { label: string; tone: "ok" | "warn" | "danger" }
> = {
  AUTHORIZED_WRITE: { label: "Authorized repository write access", tone: "ok" },
  READ_ONLY: { label: "Read-only repository access", tone: "warn" },
  INSUFFICIENT_PERMISSIONS: { label: "Insufficient GitHub permissions", tone: "danger" },
  EXPIRED_OR_INVALID_CREDENTIALS: { label: "Expired or invalid credentials", tone: "danger" },
  PROTECTED_BRANCH_RESTRICTED: { label: "Protected branch restriction", tone: "danger" },
  RATE_LIMITED: { label: "GitHub rate limit reached", tone: "warn" },
  UNAVAILABLE: { label: "GitHub access check unavailable", tone: "warn" },
};

const WORKFLOW_STATUS_META: Record<
  GitHubFixWorkflowStatus,
  { label: string; tone: "ok" | "warn" | "danger" | "accent" }
> = {
  RECOMMENDATION_ONLY: { label: "Recommendation only", tone: "warn" },
  PATCH_VALIDATED: { label: "Patch validated", tone: "accent" },
  APPROVAL_REQUIRED: { label: "Approval required", tone: "warn" },
  APPROVED: { label: "Approved", tone: "ok" },
  CREATING_FIX_BRANCH: { label: "Creating fix branch", tone: "accent" },
  CREATING_COMMIT: { label: "Creating commit", tone: "accent" },
  CREATING_PULL_REQUEST: { label: "Creating pull request", tone: "accent" },
  PULL_REQUEST_OPEN: { label: "Pull request open", tone: "ok" },
  PULL_REQUEST_MERGED: { label: "Pull request merged", tone: "ok" },
  PULL_REQUEST_CLOSED: { label: "Pull request closed", tone: "warn" },
  VERIFICATION_PENDING: { label: "Verification pending", tone: "warn" },
  FAILED_OR_BLOCKED: { label: "Failed or blocked", tone: "danger" },
};

const VERIFICATION_RESULT_META: Record<
  FixVerificationResultStatus,
  { label: string; tone: "ok" | "warn" | "danger" | "accent" }
> = {
  VERIFICATION_PENDING: { label: "Verification pending", tone: "warn" },
  VERIFIED_DETECTOR_FIX: { label: "Verified detector fix", tone: "ok" },
  FINDING_PERSISTS: { label: "Finding persists", tone: "danger" },
  FINDING_REGRESSED: { label: "Finding regressed", tone: "danger" },
  VERIFICATION_INCONCLUSIVE: { label: "Verification inconclusive", tone: "warn" },
  VERIFICATION_FAILED: { label: "Verification failed", tone: "danger" },
  VERIFICATION_BLOCKED: { label: "Verification blocked", tone: "danger" },
};

export function FindingTriagePanel({
  api,
  f,
  manage,
  updated,
  statusForm,
  aiState,
  onOpenScanner,
  onViewScan,
  onCompareScans,
}: {
  api: Api;
  f: FindingDetailData;
  manage: boolean;
  updated: () => void;
  statusForm?: ReactNode;
  aiState?: {
    ai?: AiResult;
    busy: boolean;
    failure: string;
    generateAi: (force?: boolean) => Promise<void>;
  };
  onOpenScanner?: () => void;
  onViewScan?: (scanId: string) => void;
  onCompareScans?: (fromScanId: string, toScanId: string) => void;
}) {
  const [notice, setNotice] = useState("");
  const [localAi, setLocalAi] = useState<AiResult>();
  const [localBusy, setLocalBusy] = useState(false);
  const [localFailure, setLocalFailure] = useState("");
  const [patchProposal, setPatchProposal] = useState<PatchProposal | null>(null);
  const [patchBusy, setPatchBusy] = useState(false);
  const [patchError, setPatchError] = useState("");
  const [advisoryFixedVersion, setAdvisoryFixedVersion] = useState("");
  const [githubTick, refreshGithub] = useState(0);
  const [confirmPrOpen, setConfirmPrOpen] = useState(false);
  const [confirmDiffChecked, setConfirmDiffChecked] = useState(false);
  const [prBusy, setPrBusy] = useState(false);
  const [prStepHint, setPrStepHint] = useState<"" | "CREATING_FIX_BRANCH" | "CREATING_COMMIT" | "CREATING_PULL_REQUEST">("");
  const [prError, setPrError] = useState("");
  const [prRefreshing, setPrRefreshing] = useState(false);
  const [customBranch, setCustomBranch] = useState("");
  const [verifyTick, refreshVerify] = useState(0);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verifyError, setVerifyError] = useState("");
  const [verificationReport, setVerificationReport] = useState<VerificationReportDocument | null>(null);
  const [verificationReportBusy, setVerificationReportBusy] = useState(false);
  const prLockRef = useRef(false);
  const r = f.remediation;

  const githubFixQuery = useLoad<GitHubFixStateResponse>(
    () => api.githubFixStatus(f.id),
    [api, f.id, githubTick],
    true,
  );
  const verificationQuery = useLoad<{ verification: FixVerificationRecord }>(
    () => api.findingVerification(f.id),
    [api, f.id, verifyTick, githubTick],
    true,
  );

  useEffect(() => {
    setPatchProposal(null);
    setPatchError("");
    setPrError("");
    setConfirmPrOpen(false);
    setConfirmDiffChecked(false);
    setPrStepHint("");
    setCustomBranch("");
    setVerifyError("");
    setVerificationReport(null);
  }, [f.id]);

  const liveVerification =
    verificationQuery.data?.verification ??
    githubFixQuery.data?.verification ??
    f.verification ??
    null;

  const vScanActive = Boolean(
    liveVerification?.verificationScan.status &&
      ["QUEUED", "RUNNING"].includes(liveVerification.verificationScan.status),
  );
  const prevScanActiveRef = useRef(false);
  useEffect(() => {
    const wasActive = prevScanActiveRef.current;
    prevScanActiveRef.current = vScanActive;
    if (wasActive && !vScanActive) {
      updated();
    }
    if (!vScanActive) return;
    const timer = setInterval(() => refreshVerify((n) => n + 1), 1200);
    return () => clearInterval(timer);
  }, [vScanActive]);

  const effectiveProposal =
    patchProposal ??
    githubFixQuery.data?.activeProposal ??
    githubFixQuery.data?.regeneratedProposal ??
    f.githubFix?.regeneratedProposal ??
    null;

  const ai = aiState ? aiState.ai : localAi;
  const busy = aiState ? aiState.busy : localBusy;
  const failure = aiState ? aiState.failure : localFailure;

  function changed(text: string) {
    setNotice(text);
    refreshGithub((n) => n + 1);
    updated();
  }

  async function generateAi(force = false) {
    if (aiState) {
      await aiState.generateAi(force);
      return;
    }
    setLocalBusy(true);
    setLocalFailure("");
    try {
      setLocalAi(await api.explainFinding(f.id, force));
    } catch (e) {
      setLocalFailure(message(e));
    } finally {
      setLocalBusy(false);
    }
  }

  async function requestPatchProposal() {
    setPatchBusy(true);
    setPatchError("");
    try {
      const res = await api.generatePatchProposal(f.id, {
        ...(f.scanSummary?.commitSha && { baseCommitSha: f.scanSummary.commitSha }),
        ...(advisoryFixedVersion.trim() && { advisoryFixedVersion: advisoryFixedVersion.trim() }),
      });
      setPatchProposal(res.proposal);
      refreshGithub((n) => n + 1);
    } catch (e) {
      setPatchError(message(e));
    } finally {
      setPatchBusy(false);
    }
  }

  async function handleRefreshPrStatus() {
    if (prRefreshing) return;
    setPrRefreshing(true);
    setPrError("");
    try {
      const res = await api.refreshGitHubPullRequestStatus(f.id);
      refreshVerify((n) => n + 1);
      changed(res.message);
    } catch (e) {
      setPrError(message(e));
    } finally {
      setPrRefreshing(false);
    }
  }

  async function handleVerifyFix(forceRetry = false) {
    if (verifyBusy) return;
    setVerifyBusy(true);
    setVerifyError("");
    try {
      const res = await api.verifyFix(f.id, { forceRetry });
      refreshVerify((n) => n + 1);
      changed(res.message);
    } catch (e) {
      setVerifyError(message(e));
    } finally {
      setVerifyBusy(false);
    }
  }

  async function handleRefreshVerification() {
    if (verifyBusy) return;
    setVerifyBusy(true);
    setVerifyError("");
    try {
      await api.refreshFixVerification(f.id, { syncPullRequest: true });
      refreshVerify((n) => n + 1);
      refreshGithub((n) => n + 1);
      updated();
    } catch (e) {
      setVerifyError(message(e));
    } finally {
      setVerifyBusy(false);
    }
  }

  async function handleViewVerificationReport() {
    if (verificationReportBusy) return;
    setVerificationReportBusy(true);
    setVerifyError("");
    try {
      const res = await api.verificationReportDocument(f.id);
      setVerificationReport(res.report);
    } catch (e) {
      setVerifyError(message(e));
    } finally {
      setVerificationReportBusy(false);
    }
  }

  async function submitCreatePr() {
    if (
      !confirmDiffChecked ||
      prLockRef.current ||
      !effectiveProposal?.applicablePatch ||
      !effectiveProposal.patchDigest ||
      !effectiveProposal.baseCommitSha
    ) {
      return;
    }
    prLockRef.current = true;
    setPrBusy(true);
    setPrError("");
    setPrStepHint("CREATING_FIX_BRANCH");
    const stepTimer1 = setTimeout(() => setPrStepHint("CREATING_COMMIT"), 120);
    const stepTimer2 = setTimeout(() => setPrStepHint("CREATING_PULL_REQUEST"), 260);
    try {
      const res = await api.createGitHubPullRequest(f.id, {
        proposalId: effectiveProposal.proposalId,
        patchDigest: effectiveProposal.patchDigest,
        baseCommitSha: effectiveProposal.baseCommitSha,
        confirmed: true,
        ...(customBranch.trim() && { branchName: customBranch.trim() }),
      });
      setConfirmPrOpen(false);
      setConfirmDiffChecked(false);
      changed(res.message);
    } catch (e) {
      setPrError(message(e));
      setConfirmPrOpen(false);
      setConfirmDiffChecked(false);
      refreshGithub((n) => n + 1);
    } finally {
      clearTimeout(stepTimer1);
      clearTimeout(stepTimer2);
      prLockRef.current = false;
      setPrBusy(false);
      setPrStepHint("");
    }
  }

  const writeAccess = githubFixQuery.data?.writeAccess;
  const approvalState = githubFixQuery.data?.approval ?? f.githubFix?.approval;
  const workflow = githubFixQuery.data?.workflow ?? f.githubFix?.workflow;
  const handoff = githubFixQuery.data?.handoffForRescan ?? f.githubFix?.handoffForRescan;

  const isApprovedForActive = Boolean(
    effectiveProposal?.applicablePatch &&
      (effectiveProposal.reviewStatus === "DEVELOPER_APPROVED" ||
        (approvalState?.valid &&
          (!effectiveProposal.patchDigest ||
            !approvalState.patchDigest ||
            approvalState.patchDigest === effectiveProposal.patchDigest))),
  );

  let derivedWorkflowStatus: GitHubFixWorkflowStatus = workflow?.workflowStatus ?? "RECOMMENDATION_ONLY";
  if (prStepHint) {
    derivedWorkflowStatus = prStepHint;
  } else if (
    !workflow ||
    ["RECOMMENDATION_ONLY", "PATCH_VALIDATED", "APPROVAL_REQUIRED", "APPROVED"].includes(workflow.workflowStatus)
  ) {
    if (isApprovedForActive) {
      derivedWorkflowStatus = "APPROVED";
    } else if (effectiveProposal?.applicablePatch) {
      derivedWorkflowStatus = "APPROVAL_REQUIRED";
    } else if (effectiveProposal && !effectiveProposal.applicablePatch) {
      derivedWorkflowStatus =
        effectiveProposal.requiresLockfileRegeneration && !effectiveProposal.lockfileRegenerationValidated
          ? "FAILED_OR_BLOCKED"
          : "RECOMMENDATION_ONLY";
    }
  }

  const workflowMeta = WORKFLOW_STATUS_META[derivedWorkflowStatus];
  const accessMeta = writeAccess ? ACCESS_STATUS_META[writeAccess.status] : null;
  const effectiveAccessTone =
    writeAccess && !writeAccess.bugsnapAuthorized && writeAccess.status === "AUTHORIZED_WRITE"
      ? "warn"
      : accessMeta?.tone ?? "warn";
  const effectiveAccessLabel =
    writeAccess && !writeAccess.bugsnapAuthorized
      ? "Read-only workspace role (Owner/Admin required)"
      : accessMeta?.label ?? "Checking GitHub access…";

  const hasActiveOrDonePr = Boolean(
    workflow && (workflow.prStatus === "OPEN" || workflow.prStatus === "MERGED"),
  );
  const canOpenConfirmPr = Boolean(
    manage &&
      writeAccess?.canWrite &&
      effectiveProposal?.applicablePatch &&
      effectiveProposal.patchDigest &&
      effectiveProposal.baseCommitSha &&
      isApprovedForActive &&
      !hasActiveOrDonePr &&
      !prBusy,
  );

  const instructionsText = r
    ? [
        `Fix recommendation for ${f.title} (${f.ruleId})`,
        r.recommendedSolution ?? r.summary,
        ...(r.stepByStepInstructions ?? r.verificationSteps).map((s, i) => `${i + 1}. ${s}`),
      ].join("\n")
    : "";

  return (
    <div className="finding-triage-panel">
      {notice && (
        <Callout tone="success" icon="check">
          {notice}
        </Callout>
      )}

      {manage && (
        <div className="triage-disclosures">
          <details className="detail-disclosure">
            <summary>Review classification</summary>
            <Form
              key={`${f.id}:${f.classification}`}
              action="Save finding review"
              submit={async (d) => {
                await api.reviewFinding(
                  f.id,
                  field(d, "classification"),
                  field(d, "reviewReason"),
                );
                changed("Finding review saved.");
              }}
            >
              <label>
                Classification
                <select
                  className="cap-select"
                  name="classification"
                  defaultValue={
                    f.classification === "FIXED"
                      ? "NEEDS_REVIEW"
                      : f.classification
                  }
                >
                  {classifications
                    .filter((c) => c !== "FIXED")
                    .map((c) => (
                      <option key={c} value={c}>
                        {label(c)}
                      </option>
                    ))}
                </select>
              </label>
              <label>
                Review reason
                <textarea
                  name="reviewReason"
                  required
                  minLength={5}
                  maxLength={2000}
                  placeholder="Document why this finding is confirmed, false positive, needs review, or accepted risk…"
                />
              </label>
            </Form>
            <small className="field-hint">
              FIXED is assigned only after a reviewed finding disappears in a
              comparable rescan of a different commit.
            </small>
          </details>

          <details className="detail-disclosure">
            <summary>Finding suppression</summary>
            <Form
              key={`${f.id}:suppressed:${String(f.suppressed)}`}
              action={
                f.suppressed
                  ? "Unsuppress finding"
                  : "Suppress reviewed finding"
              }
              submit={async (d) => {
                const raw = field(d, "suppressionExpiry");
                await api.suppressFinding(
                  f.id,
                  !f.suppressed,
                  field(d, "suppressionReason"),
                  raw ? new Date(raw).toISOString() : undefined,
                );
                changed("Suppression review saved.");
              }}
            >
              <label>
                Reason
                <textarea
                  name="suppressionReason"
                  required
                  minLength={5}
                  maxLength={2000}
                  placeholder="Explain the suppression or unsuppression rationale…"
                />
              </label>
              {!f.suppressed && (
                <label>
                  Optional expiry
                  <input name="suppressionExpiry" type="datetime-local" />
                </label>
              )}
            </Form>
          </details>
        </div>
      )}

      {/* Primary Action: Secure Patch Proposal & GitHub Automatic Fix Workflow */}
      <div className="detail-section patch-proposal-box">
        <div className="finding-subhead">
          <h4>Secure patch proposal &amp; GitHub pull request workflow</h4>
          <span className={`diag-pill ${workflowMeta.tone === "ok" ? "ok" : workflowMeta.tone === "danger" ? "danger" : workflowMeta.tone === "accent" ? "accent" : "warn"}`}>
            {workflowMeta.label}
          </span>
          {workflow?.merged && (
            <span className="diag-pill ok">Pull request merged</span>
          )}
          <span className="meta-chip">
            {effectiveProposal ? label(effectiveProposal.proposalLabel) : "Commit-pinned validation"}
          </span>
          {f.dependencyContext?.dependencyKind && (
            <span className="meta-chip">
              Dependency: <strong>{label(f.dependencyContext.dependencyKind)}</strong>
            </span>
          )}
        </div>

        {/* GitHub Write-Access & Patch Eligibility Status */}
        <div className="github-status-bar" aria-label="GitHub fix integration status">
          <span className={`diag-pill ${effectiveAccessTone === "ok" ? "ok" : effectiveAccessTone === "danger" ? "danger" : "warn"}`}>
            {effectiveAccessLabel}
          </span>
          <span className="meta-chip">
            Patch eligibility:{" "}
            <strong>
              {effectiveProposal
                ? effectiveProposal.applicablePatch
                  ? "Eligible (context-validated)"
                  : effectiveProposal.requiresLockfileRegeneration && !effectiveProposal.lockfileRegenerationValidated
                    ? "Blocked — lockfile regeneration required"
                    : "Recommendation only"
                : "Generate proposal to check"}
            </strong>
          </span>
          {writeAccess?.baseBranchProtected && (
            <span className="meta-chip">
              <Icon name="lock" size={12} />
              Protected branch: PR required
            </span>
          )}
          <span className="meta-chip">
            Finding classification: <strong>{label(f.classification)}</strong>
          </span>
        </div>

        {writeAccess && !writeAccess.canWrite && (
          <Callout tone={writeAccess.status === "EXPIRED_OR_INVALID_CREDENTIALS" || writeAccess.status === "INSUFFICIENT_PERMISSIONS" || writeAccess.status === "PROTECTED_BRANCH_RESTRICTED" ? "danger" : "warning"} icon="lock" title={effectiveAccessLabel}>
            <p>{writeAccess.reason}</p>
            <p className="callout-detail">{writeAccess.leastPrivilegeNote}</p>
          </Callout>
        )}
        {writeAccess?.canWrite && !writeAccess.bugsnapAuthorized && (
          <Callout tone="warning" icon="lock" title="Workspace Owner or Admin required">
            Workspace membership alone cannot modify an external repository. Ask a workspace Owner or Admin to approve and create the pull request.
          </Callout>
        )}
        {githubFixQuery.error && (
          <ErrorState
            title="Unable to verify GitHub write access"
            error={githubFixQuery.error}
            onRetry={() => refreshGithub((n) => n + 1)}
          />
        )}

        {f.ruleId === "OSV-DEPENDENCY" && (
          <div className="dependency-action-summary">
            {f.advisory?.candidateFixedVersion ? (
              <Callout tone="info" icon="shield" title={`Advisory-supported candidate version: ${f.advisory.candidateFixedVersion}`}>
                <p>
                  {f.advisory.compatibilityNote}
                </p>
                {f.dependencyContext?.recommendedCommand && (
                  <div className="command-copy-row">
                    <code>{f.dependencyContext.recommendedCommand}</code>
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(f.dependencyContext!.recommendedCommand!);
                          setNotice("Package-manager update command copied.");
                        } catch {
                          setNotice("Copy the package-manager command above manually.");
                        }
                      }}
                    >
                      <Icon name="copy" size={14} />
                      Copy command
                    </button>
                  </div>
                )}
              </Callout>
            ) : (
              <Callout tone="warning" icon="warning" title="Manual advisory version review required">
                {f.advisory?.compatibilityNote ??
                  "No single advisory-supported fixed version was automatically verified. Check the linked OSV advisory before editing."}
              </Callout>
            )}

            {f.advisory?.candidateFixedVersion ? (
              <details className="detail-disclosure">
                <summary>Override advisory candidate version (manual fallback)</summary>
                <label>
                  Custom advisory fixed version (optional)
                  <input
                    type="text"
                    maxLength={80}
                    placeholder={`Default auto-selected: ${f.advisory.candidateFixedVersion}`}
                    value={advisoryFixedVersion}
                    onChange={(e) => setAdvisoryFixedVersion(e.target.value)}
                  />
                </label>
              </details>
            ) : (
              <label>
                Advisory-verified fixed version (optional manual fallback)
                <input
                  type="text"
                  maxLength={80}
                  placeholder="e.g. 0.18.13 (only from verified OSV advisory)"
                  value={advisoryFixedVersion}
                  onChange={(e) => setAdvisoryFixedVersion(e.target.value)}
                />
              </label>
            )}
          </div>
        )}

        <p className="muted">
          Retrieves bounded source at the pinned scan commit to validate path safety, commit freshness, syntax, and diff scope. GitHub changes occur only after explicit developer approval and confirmation.
        </p>
        <div className="actions">
          <button
            type="button"
            disabled={patchBusy}
            onClick={() => void requestPatchProposal()}
          >
            <Icon name="terminal" size={14} />
            {patchBusy ? "Validating patch proposal…" : "Generate patch proposal"}
          </button>
          <button
            type="button"
            disabled={!effectiveProposal?.applicablePatch}
            title={
              effectiveProposal?.applicablePatch
                ? "Copy commit-validated patch diff"
                : "Generate a context-validated patch proposal first; illustrative examples cannot be copied as patches."
            }
            onClick={async () => {
              if (!effectiveProposal?.applicablePatch) return;
              try {
                await navigator.clipboard.writeText(effectiveProposal.unifiedDiff);
                setNotice("Applicable patch diff copied. Review and test before applying.");
              } catch {
                setNotice("Select the context-validated diff below and copy it manually.");
              }
            }}
          >
            <Icon name="copy" size={14} />
            Copy applicable patch
          </button>
        </div>

        {patchError && (
          <ErrorState title="Patch proposal rejected" error={patchError} />
        )}

        {effectiveProposal && (
          <div className="patch-proposal-result">
            <Callout
              tone={effectiveProposal.applicablePatch ? "info" : "warning"}
              icon={effectiveProposal.applicablePatch ? "check" : "warning"}
              title={`${label(effectiveProposal.proposalLabel)} · ${label(effectiveProposal.reviewStatus)}`}
            >
              <p>{effectiveProposal.notice}</p>
              {effectiveProposal.rejectionReason && (
                <p className="callout-detail">{effectiveProposal.rejectionReason}</p>
              )}
              {effectiveProposal.approvalInvalidationReason && (
                <p className="callout-detail">{effectiveProposal.approvalInvalidationReason}</p>
              )}
            </Callout>

            <div className="finding-meta-chips">
              <span className="meta-chip">
                Safe path: <strong>{effectiveProposal.validationChecks.safePath ? "Pass" : "Fail"}</strong>
              </span>
              <span className="meta-chip">
                Commit pinned: <strong>{effectiveProposal.validationChecks.commitPinned ? "Pass" : "Fail"}</strong>
              </span>
              <span className="meta-chip">
                Freshness: <strong>{effectiveProposal.validationChecks.notStale ? "Current" : "Stale"}</strong>
              </span>
              <span className="meta-chip">
                Fragment match: <strong>{effectiveProposal.validationChecks.fragmentMatchesCommit ? "Yes" : "No"}</strong>
              </span>
              <span className="meta-chip">
                Syntax: <strong>{effectiveProposal.validationChecks.syntaxValid === null ? "N/A" : effectiveProposal.validationChecks.syntaxValid ? "Valid" : "Invalid"}</strong>
              </span>
              <span className="meta-chip">
                Secret safe: <strong>{effectiveProposal.validationChecks.secretSafe ? "Pass" : "Fail"}</strong>
              </span>
            </div>

            {effectiveProposal.requiresLockfileRegeneration && !effectiveProposal.lockfileRegenerationValidated && (
              <div className="remediation-list-card">
                <h5>Lockfile regeneration required (automatic patch approval blocked)</h5>
                {effectiveProposal.dependencyContext?.manifestPath && (
                  <p className="muted">
                    Manifest: <code className="slug-chip">{effectiveProposal.dependencyContext.manifestPath}</code>
                    {effectiveProposal.dependencyContext.lockfilePath && (
                      <>
                        {" "}· Lockfile: <code className="slug-chip">{effectiveProposal.dependencyContext.lockfilePath}</code>
                      </>
                    )}
                  </p>
                )}
                {effectiveProposal.dependencyContext?.recommendedCommand && (
                  <div className="command-copy-row">
                    <code>{effectiveProposal.dependencyContext.recommendedCommand}</code>
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(effectiveProposal.dependencyContext!.recommendedCommand!);
                          setNotice("Package-manager update command copied.");
                        } catch {
                          setNotice("Copy the package-manager command above manually.");
                        }
                      }}
                    >
                      <Icon name="copy" size={14} />
                      Copy command
                    </button>
                  </div>
                )}
                {effectiveProposal.dependencyContext?.manualInstructions && (
                  <ol>
                    {effectiveProposal.dependencyContext.manualInstructions.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ol>
                )}
                {effectiveProposal.unifiedDiff && (
                  <DiffViewer
                    diff={effectiveProposal.unifiedDiff}
                    label="Informational manifest diff preview (requires lockfile regeneration — not auto-approvable)"
                    copyable={false}
                  />
                )}
                {manage && (
                  <details className="detail-disclosure">
                    <summary>Submit developer-regenerated manifest &amp; lockfile for validation</summary>
                    <p className="muted">
                      Run the package manager command locally with lifecycle scripts disabled (e.g.{" "}
                      <code>--ignore-scripts</code>), then submit the regenerated lockfile (and updated manifest if modified) so BugSnap can verify resolved package versions and integrity hashes before review.
                    </p>
                    <Form
                      action="Validate regenerated lockfile"
                      submit={async (d) => {
                        const lockfileContent = String(d.get("lockfileContent") ?? "");
                        const manifestContentRaw = String(d.get("manifestContent") ?? "");
                        const res = await api.submitRegeneratedLockfile(f.id, {
                          ...(f.scanSummary?.commitSha && { baseCommitSha: f.scanSummary.commitSha }),
                          lockfileContent,
                          ...(manifestContentRaw.trim() && { manifestContent: manifestContentRaw }),
                          ...(advisoryFixedVersion.trim() && { advisoryFixedVersion: advisoryFixedVersion.trim() }),
                        });
                        setPatchProposal(res.proposal);
                        changed(res.message);
                      }}
                    >
                      <label>
                        Regenerated lockfile content ({effectiveProposal.dependencyContext?.lockfilePath ?? "lockfile"})
                        <textarea
                          name="lockfileContent"
                          required
                          placeholder="Paste the regenerated lockfile content produced by your package manager…"
                        />
                      </label>
                      <label>
                        Updated manifest content (optional if manifest changed)
                        <textarea
                          name="manifestContent"
                          placeholder="Paste updated package.json / pyproject.toml if modified…"
                        />
                      </label>
                    </Form>
                  </details>
                )}
              </div>
            )}

            {effectiveProposal.applicablePatch && (
              <>
                <div className="remediation-list-card">
                  <h5>Review proposed changes before approval or GitHub submission</h5>
                  <dl className="properties">
                    <div>
                      <dt>Repository</dt>
                      <dd>{effectiveProposal.repositoryName}</dd>
                    </div>
                    <div>
                      <dt>Target base branch</dt>
                      <dd><code className="slug-chip">{effectiveProposal.targetBaseBranch ?? effectiveProposal.sourceBranch}</code></dd>
                    </div>
                    <div>
                      <dt>Base commit SHA</dt>
                      <dd><code className="slug-chip">{effectiveProposal.baseCommitSha ?? "Unknown"}</code></dd>
                    </div>
                    <div>
                      <dt>Finding identifier</dt>
                      <dd><code className="slug-chip">{effectiveProposal.findingId}</code></dd>
                    </div>
                    <div>
                      <dt>Affected files</dt>
                      <dd>
                        {(effectiveProposal.affectedFiles ?? [effectiveProposal.affectedFilePath]).map((file) => (
                          <code key={file} className="slug-chip">{file}</code>
                        ))}
                      </dd>
                    </div>
                    {effectiveProposal.patchDigest && (
                      <div>
                        <dt>Patch digest</dt>
                        <dd><code className="slug-chip">{effectiveProposal.patchDigest.slice(0, 16)}</code></dd>
                      </div>
                    )}
                  </dl>

                  {effectiveProposal.fileChanges && effectiveProposal.fileChanges.length > 0 ? (
                    effectiveProposal.fileChanges.map((fc) => (
                      <div key={fc.filePath} className="proposed-change-file">
                        <CodeBlock
                          code={fc.proposedReplacement}
                          label={`Proposed code change (${fc.filePath}:${fc.startLine}-${fc.endLine})`}
                        />
                      </div>
                    ))
                  ) : (
                    <CodeBlock
                      code={effectiveProposal.proposedReplacement}
                      label={`Proposed code change (${effectiveProposal.affectedFilePath})`}
                    />
                  )}

                  {effectiveProposal.compatibilityLimitations && effectiveProposal.compatibilityLimitations.length > 0 && (
                    <div className="compatibility-notes">
                      <strong>Compatibility &amp; security limitations:</strong>
                      <ul>
                        {effectiveProposal.compatibilityLimitations.map((lim) => (
                          <li key={lim}>{lim}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>

                <DiffViewer
                  diff={effectiveProposal.unifiedDiff}
                  label="Context-validated patch proposal diff"
                />

                {manage && !isApprovedForActive && (
                  <Form
                    action="Approve patch proposal"
                    submit={async (d) => {
                      const closeConsent = d.get("closeLinkedReport") === "yes";
                      const res = await api.approvePatchProposal(
                        f.id,
                        effectiveProposal.proposalId,
                        field(d, "patchApprovalReason"),
                        {
                          ...(effectiveProposal.patchDigest && { patchDigest: effectiveProposal.patchDigest }),
                          ...(effectiveProposal.baseCommitSha && { baseCommitSha: effectiveProposal.baseCommitSha }),
                          ...(closeConsent && { closeLinkedReport: true }),
                        },
                      );
                      setPatchProposal(res.proposal);
                      changed(res.message);
                    }}
                  >
                    <label>
                      Developer approval reason
                      <textarea
                        name="patchApprovalReason"
                        required
                        minLength={5}
                        maxLength={2000}
                        placeholder="Confirm this validated diff was reviewed and tested…"
                      />
                    </label>
                    {f.reportId && (
                      <label className="checkbox-inline">
                        <input type="checkbox" name="closeLinkedReport" value="yes" />
                        <span>Automatically close linked bug report once post-merge verification passes</span>
                      </label>
                    )}
                  </Form>
                )}

                {manage && isApprovedForActive && !hasActiveOrDonePr && (
                  <div className="github-pr-launch-bar">
                    <Callout tone="success" icon="check" title="Developer approved — bound to commit & patch digest">
                      Approved for {effectiveProposal.repositoryName} ({effectiveProposal.targetBaseBranch ?? effectiveProposal.sourceBranch}) at commit{" "}
                      <code>{effectiveProposal.baseCommitSha?.slice(0, 10)}</code>.
                    </Callout>
                    <div className="actions">
                      <button
                        type="button"
                        className="primary"
                        disabled={!canOpenConfirmPr}
                        onClick={() => {
                          setPrError("");
                          setConfirmDiffChecked(false);
                          setConfirmPrOpen(true);
                        }}
                      >
                        <Icon name="repo" size={14} />
                        {prBusy
                          ? "Creating GitHub pull request…"
                          : workflow?.workflowStatus === "FAILED_OR_BLOCKED"
                            ? "Retry GitHub pull request"
                            : "Create GitHub pull request"}
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {prError && <ErrorState title="GitHub pull request workflow error" error={prError} />}

        {/* Durable GitHub Branch / Commit / Pull Request Status Panel */}
        {workflow && (workflow.branchCreated || workflow.commitCreated || workflow.prNumber || workflow.workflowStatus === "FAILED_OR_BLOCKED") && (
          <div className="remediation-list-card github-fix-card" aria-label="GitHub fix workflow details">
            <div className="finding-subhead">
              <h5>GitHub fix branch &amp; pull request status</h5>
              <span className={`diag-pill ${workflowMeta.tone === "ok" ? "ok" : workflowMeta.tone === "danger" ? "danger" : workflowMeta.tone === "accent" ? "accent" : "warn"}`}>
                {workflowMeta.label}
              </span>
              {workflow.merged && (
                <span className="diag-pill ok">Pull request merged</span>
              )}
            </div>

            {workflow.merged && (
              <Callout tone="warning" icon="clock" title="Fix merged — verification pending.">
                <p>
                  Pull request #{workflow.prNumber} was merged
                  {workflow.mergeCommitSha ? ` (merge commit ${workflow.mergeCommitSha.slice(0, 10)})` : ""}.
                  Merging a pull request does not independently mark this finding fixed; run a comparable repository scan on the updated commit to verify detector absence (Phase 12).
                </p>
              </Callout>
            )}

            <dl className="properties">
              <div>
                <dt>Fix branch</dt>
                <dd><code className="slug-chip">{workflow.fixBranch ?? workflow.plannedFixBranch}</code></dd>
              </div>
              <div>
                <dt>Target base branch</dt>
                <dd>
                  <code className="slug-chip">{workflow.baseBranch}</code>{" "}
                  {workflow.baseCommitSha && (
                    <code className="slug-chip">{workflow.baseCommitSha.slice(0, 10)}</code>
                  )}
                </dd>
              </div>
              {workflow.createdCommitSha && (
                <div>
                  <dt>Commit SHA</dt>
                  <dd><code className="slug-chip">{workflow.createdCommitSha}</code></dd>
                </div>
              )}
              {workflow.prNumber && (
                <div>
                  <dt>Pull request</dt>
                  <dd>
                    #{workflow.prNumber} · <strong>{workflow.prStatus ? label(workflow.prStatus) : "open"}</strong>
                  </dd>
                </div>
              )}
            </dl>

            {workflow.workflowStatus === "FAILED_OR_BLOCKED" && workflow.failureMessage && (
              <ErrorState
                title={`Failed at ${workflow.failedStep ? label(workflow.failedStep) : "workflow step"}`}
                error={workflow.failureMessage}
              />
            )}

            {workflow.recoveryInstructions.length > 0 && (
              <div>
                <strong>Recovery guidance:</strong>
                <ul>
                  {workflow.recoveryInstructions.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="actions">
              {workflow.prUrl && (
                <a
                  className="button-link"
                  href={workflow.prUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  <Icon name="external" size={14} />
                  Open pull request
                </a>
              )}
              {workflow.prNumber && (
                <button
                  type="button"
                  disabled={prRefreshing}
                  onClick={() => void handleRefreshPrStatus()}
                >
                  <Icon name="refresh" size={14} />
                  {prRefreshing ? "Refreshing PR status…" : "Refresh pull request status"}
                </button>
              )}
              {workflow.merged && handoff?.readyForPostMergeRescan && onOpenScanner && (
                <button type="button" className="primary" onClick={onOpenScanner}>
                  <Icon name="scan" size={14} />
                  Open repository scanner for verification
                </button>
              )}
            </div>
          </div>
        )}
        {/* Durable Phase 12 Fix Verification Panel */}
        {liveVerification && (liveVerification.pullRequest.prNumber || liveVerification.verificationScan.id || liveVerification.resultStatus !== "VERIFICATION_BLOCKED") && (
          <div className="remediation-list-card fix-verification-card" aria-label="Post-merge fix verification details">
            <div className="finding-subhead">
              <h5>Post-merge fix verification</h5>
              <Badge value={liveVerification.resultStatus} />
            </div>

            <Callout
              tone={
                liveVerification.resultStatus === "VERIFIED_DETECTOR_FIX"
                  ? "success"
                  : liveVerification.resultStatus === "FINDING_PERSISTS" ||
                      liveVerification.resultStatus === "FINDING_REGRESSED" ||
                      liveVerification.resultStatus === "VERIFICATION_FAILED" ||
                      liveVerification.resultStatus === "VERIFICATION_BLOCKED"
                    ? "danger"
                    : "warning"
              }
              icon={
                liveVerification.resultStatus === "VERIFIED_DETECTOR_FIX"
                  ? "check"
                  : liveVerification.resultStatus === "VERIFICATION_PENDING"
                    ? "clock"
                    : "warning"
              }
              title={VERIFICATION_RESULT_META[liveVerification.resultStatus].label}
            >
              <p>{liveVerification.summary}</p>
            </Callout>

            {vScanActive && (
              <div className="verification-progress" aria-live="polite">
                <ProgressBar
                  value={liveVerification.verificationScan.status === "RUNNING" ? 65 : 25}
                  label={`Verification scan ${liveVerification.verificationScan.status?.toLowerCase() ?? "queued"}`}
                  tone="accent"
                />
              </div>
            )}

            <dl className="properties">
              <div>
                <dt>Original finding status</dt>
                <dd>
                  <Badge value={liveVerification.originalFindingStatus} size="sm" />{" "}
                  <small className="muted">(classification preserved: {label(liveVerification.originalClassification)})</small>
                </dd>
              </div>
              <div>
                <dt>Original scan &amp; commit</dt>
                <dd>
                  <code className="slug-chip">{liveVerification.originalScanId}</code>{" "}
                  <code className="slug-chip">{liveVerification.originalCommitSha?.slice(0, 12) ?? "Unknown"}</code>
                </dd>
              </div>
              <div>
                <dt>Approved patch</dt>
                <dd>
                  {liveVerification.approvedPatch.approved ? (
                    <>
                      <strong>Approved</strong>{" "}
                      {liveVerification.approvedPatch.patchDigest && (
                        <code className="slug-chip">{liveVerification.approvedPatch.patchDigest.slice(0, 16)}</code>
                      )}
                    </>
                  ) : (
                    <span className="muted">Not approved</span>
                  )}
                </dd>
              </div>
              <div>
                <dt>GitHub pull request</dt>
                <dd>
                  {liveVerification.pullRequest.prNumber
                    ? `#${liveVerification.pullRequest.prNumber} · ${label(liveVerification.pullRequest.prStatus ?? "OPEN")} (${liveVerification.pullRequest.baseBranch})`
                    : "None"}
                </dd>
              </div>
              <div>
                <dt>Merged commit</dt>
                <dd>
                  <code className="slug-chip">{liveVerification.pullRequest.mergeCommitSha ?? "Not merged"}</code>
                  {liveVerification.verificationScan.branchAdvanced && liveVerification.verificationScan.branchHeadSha && (
                    <small className="muted">
                      {" "}· branch head now <code className="slug-chip">{liveVerification.verificationScan.branchHeadSha.slice(0, 10)}</code> (pinned verification preserved)
                    </small>
                  )}
                </dd>
              </div>
              <div>
                <dt>Verification scan</dt>
                <dd>
                  {liveVerification.verificationScan.id ? (
                    <>
                      <code className="slug-chip">{liveVerification.verificationScan.id}</code>{" "}
                      <Badge value={liveVerification.verificationScan.status ?? "QUEUED"} size="sm" />{" "}
                      {liveVerification.verificationScan.commitSha && (
                        <code className="slug-chip">{liveVerification.verificationScan.commitSha.slice(0, 10)}</code>
                      )}
                    </>
                  ) : (
                    <span className="muted">Not started yet</span>
                  )}
                </dd>
              </div>
              <div>
                <dt>Last verified timestamp</dt>
                <dd>{liveVerification.lastVerifiedAt ? new Date(liveVerification.lastVerifiedAt).toLocaleString() : "Not verified yet"}</dd>
              </div>
              {liveVerification.linkedReport.reportId && (
                <div>
                  <dt>Linked bug report</dt>
                  <dd>
                    <code className="slug-chip">{liveVerification.linkedReport.reportId}</code>{" "}
                    <Badge value={liveVerification.linkedReport.status ?? "OPEN"} size="sm" />
                    {liveVerification.linkedReport.closureBlockedReason && (
                      <small className="muted"> · {liveVerification.linkedReport.closureBlockedReason}</small>
                    )}
                  </dd>
                </div>
              )}
            </dl>

            {liveVerification.comparisonSummary && (
              <div className="verification-summary-grid" aria-label="Before and after verification summary">
                <div className="verification-stat">
                  <span>Original findings</span>
                  <strong>{liveVerification.comparisonSummary.originalFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>Current findings</span>
                  <strong>{liveVerification.comparisonSummary.currentFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>Verified fixes</span>
                  <strong>{liveVerification.comparisonSummary.verifiedDetectorFixes}</strong>
                </div>
                <div className="verification-stat">
                  <span>Persisting</span>
                  <strong>{liveVerification.comparisonSummary.persistingFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>New</span>
                  <strong>{liveVerification.comparisonSummary.newFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>Regressed</span>
                  <strong>{liveVerification.comparisonSummary.regressedFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>Inconclusive</span>
                  <strong>{liveVerification.comparisonSummary.inconclusiveFindings}</strong>
                </div>
              </div>
            )}

            {liveVerification.dependencyVerification && (
              <div className="remediation-list-card">
                <h5>Dependency &amp; lockfile verification</h5>
                <ul>
                  <li>
                    <strong>Package:</strong>{" "}
                    <code>{liveVerification.dependencyVerification.packageName ?? "Unknown"}</code>{" "}
                    ({liveVerification.dependencyVerification.ecosystem ?? "unknown"})
                  </li>
                  <li>
                    <strong>Lockfile resolved versions:</strong>{" "}
                    {liveVerification.dependencyVerification.verifiedResolvedVersions.length
                      ? liveVerification.dependencyVerification.verifiedResolvedVersions.join(", ")
                      : "None resolved"}
                  </li>
                  <li>
                    <strong>Manifest vs lockfile consistent:</strong>{" "}
                    {liveVerification.dependencyVerification.lockfileConsistent
                      ? "Yes"
                      : `No — ${liveVerification.dependencyVerification.lockfileMismatchReason}`}
                  </li>
                  <li>
                    <strong>OSV lookup coverage:</strong>{" "}
                    {liveVerification.dependencyVerification.osvLookupSucceeded ? "Complete" : "Incomplete / failed"}
                  </li>
                </ul>
                {liveVerification.dependencyVerification.newlyIntroducedAdvisories.length > 0 && (
                  <Callout tone="warning" icon="warning" title="Newly introduced dependency advisories detected">
                    <ul>
                      {liveVerification.dependencyVerification.newlyIntroducedAdvisories.map((adv, idx) => (
                        <li key={`${adv.title}:${idx}`}>
                          <strong>{adv.title}</strong> ({adv.severity}) in <code>{adv.filePath}</code>
                          {adv.samePackage ? " · same upgraded package" : ""}
                        </li>
                      ))}
                    </ul>
                  </Callout>
                )}
              </div>
            )}

            {liveVerification.verificationEvidence.length > 0 && (
              <div>
                <strong>Verification evidence:</strong>
                <ul>
                  {liveVerification.verificationEvidence.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              </div>
            )}

            {liveVerification.remainingLimitations.length > 0 && (
              <div>
                <strong>Remaining limitations:</strong>
                <ul>
                  {liveVerification.remainingLimitations.map((lim) => (
                    <li key={lim}>{lim}</li>
                  ))}
                </ul>
              </div>
            )}

            {verifyError && <ErrorState title="Fix verification action failed" error={verifyError} />}

            <div className="actions">
              {manage &&
                liveVerification.canVerify &&
                !vScanActive &&
                liveVerification.resultStatus !== "VERIFIED_DETECTOR_FIX" &&
                !liveVerification.canRetry && (
                  <button
                    type="button"
                    className="primary"
                    disabled={verifyBusy}
                    onClick={() => void handleVerifyFix(false)}
                  >
                    <Icon name="check" size={14} />
                    {verifyBusy ? "Starting verification…" : "Verify Fix"}
                  </button>
                )}
              {manage && liveVerification.canRetry && (
                <button
                  type="button"
                  className="primary"
                  disabled={verifyBusy || vScanActive}
                  onClick={() => void handleVerifyFix(true)}
                >
                  <Icon name="refresh" size={14} />
                  {verifyBusy ? "Retrying verification…" : "Retry Failed Verification"}
                </button>
              )}
              {(liveVerification.pullRequest.prNumber || liveVerification.verificationScan.id) && (
                <button
                  type="button"
                  disabled={verifyBusy}
                  onClick={() => void handleRefreshVerification()}
                >
                  <Icon name="refresh" size={14} />
                  Refresh Verification Status
                </button>
              )}
              {liveVerification.verificationScan.id && onViewScan && (
                <button
                  type="button"
                  onClick={() => onViewScan(liveVerification.verificationScan.id!)}
                >
                  <Icon name="scan" size={14} />
                  View Verification Scan
                </button>
              )}
              {liveVerification.verificationScan.id && liveVerification.originalScanId && onCompareScans && (
                <button
                  type="button"
                  onClick={() => onCompareScans(liveVerification.originalScanId, liveVerification.verificationScan.id!)}
                >
                  <Icon name="history" size={14} />
                  Compare Scans
                </button>
              )}
              {liveVerification.pullRequest.prUrl && (
                <a
                  className="button-link"
                  href={liveVerification.pullRequest.prUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  <Icon name="external" size={14} />
                  Open GitHub Pull Request
                </a>
              )}
              <button
                type="button"
                disabled={verificationReportBusy}
                onClick={() => void handleViewVerificationReport()}
              >
                <Icon name="file" size={14} />
                {verificationReportBusy ? "Preparing report…" : "View Verification Report"}
              </button>
            </div>
          </div>
        )}
      </div>

      {verificationReport && (
        <Modal
          title="Fix verification report"
          size="lg"
          close={() => setVerificationReport(null)}
        >
          <div className="detail-section">
            <CodeBlock code={verificationReport.markdown} label={verificationReport.filename} />
            <div className="actions">
              <a
                className="button-link primary"
                href={`data:text/markdown;charset=utf-8,${encodeURIComponent(verificationReport.markdown)}`}
                download={verificationReport.filename}
              >
                Download Markdown Report
              </a>
              <button type="button" onClick={() => setVerificationReport(null)}>
                Close report
              </button>
            </div>
          </div>
        </Modal>
      )}

      {confirmPrOpen && effectiveProposal?.applicablePatch && (
        <Modal
          title="Confirm GitHub pull request creation"
          size="lg"
          close={() => {
            if (!prBusy) setConfirmPrOpen(false);
          }}
        >
          <Callout tone="info" icon="repo" title="Explicit developer confirmation required before GitHub writes">
            BugSnap will create a dedicated fix branch, commit only the approved file changes, and open a pull request. Protected/main branches are never directly overwritten or auto-merged.
          </Callout>
          <dl className="properties">
            <div>
              <dt>Repository</dt>
              <dd>{effectiveProposal.repositoryName}</dd>
            </div>
            <div>
              <dt>Target base branch</dt>
              <dd><code className="slug-chip">{effectiveProposal.targetBaseBranch ?? effectiveProposal.sourceBranch}</code></dd>
            </div>
            <div>
              <dt>Base commit SHA</dt>
              <dd><code className="slug-chip">{effectiveProposal.baseCommitSha}</code></dd>
            </div>
            <div>
              <dt>Fix branch</dt>
              <dd><code className="slug-chip">{customBranch.trim() || workflow?.plannedFixBranch || `bugsnap/fix-${f.id}`}</code></dd>
            </div>
            <div>
              <dt>Finding identifier</dt>
              <dd><code className="slug-chip">{f.id}</code></dd>
            </div>
            <div>
              <dt>Affected files</dt>
              <dd>{(effectiveProposal.affectedFiles ?? [effectiveProposal.affectedFilePath]).join(", ")}</dd>
            </div>
            <div>
              <dt>Patch digest</dt>
              <dd><code className="slug-chip">{effectiveProposal.patchDigest}</code></dd>
            </div>
          </dl>

          <DiffViewer diff={effectiveProposal.unifiedDiff} label="Approved diff to commit" copyable={false} />

          {effectiveProposal.verificationInstructions.length > 0 && (
            <div className="remediation-list-card">
              <h5>Recommended verification steps</h5>
              <ol>
                {effectiveProposal.verificationInstructions.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            </div>
          )}

          {effectiveProposal.compatibilityLimitations && effectiveProposal.compatibilityLimitations.length > 0 && (
            <div className="remediation-list-card">
              <h5>Dependency &amp; compatibility limitations</h5>
              <ul>
                {effectiveProposal.compatibilityLimitations.map((lim) => (
                  <li key={lim}>{lim}</li>
                ))}
              </ul>
            </div>
          )}

          <Form
            action="Confirm & create pull request"
            submit={async () => {
              await submitCreatePr();
            }}
          >
            <label>
              Fix branch name (optional override starting with bugsnap/fix-)
              <input
                type="text"
                name="fixBranchOverride"
                maxLength={120}
                placeholder={workflow?.plannedFixBranch ?? `bugsnap/fix-${f.id}`}
                value={customBranch}
                onChange={(e) => setCustomBranch(e.target.value)}
              />
            </label>
            <label className="checkbox-inline">
              <input
                type="checkbox"
                checked={confirmDiffChecked}
                onChange={(e) => setConfirmDiffChecked(e.target.checked)}
                required
              />
              <span>
                I reviewed the exact diff above and authorize BugSnap to create the fix branch, commit, and pull request without touching main directly.
              </span>
            </label>
          </Form>
        </Modal>
      )}

      <div className="detail-section">
        <div className="finding-subhead">
          <h4>Recommended Fix &amp; Remediation preview</h4>
          <span className="meta-chip">
            {r?.proposalLabel ? label(r.proposalLabel) : "Illustrative only"}
          </span>
          {r?.recommendationConfidence && (
            <span className="meta-chip">
              Confidence: <strong>{r.recommendationConfidence}</strong>
            </span>
          )}
        </div>
        {r ? (
          <>
            <Callout tone="info" icon="info" title={r.recommendedSolution ?? r.summary}>
              {r.problemExplanation && <p>{r.problemExplanation}</p>}
              <p className="callout-detail">{r.explanation}</p>
              {r.whySolutionWorks && (
                <p className="callout-detail">
                  <strong>Why this addresses the issue:</strong> {r.whySolutionWorks}
                </p>
              )}
            </Callout>

            <div className="actions">
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(instructionsText);
                    setNotice("Fix instructions copied.");
                  } catch {
                    setNotice("Copy fix instructions manually from above.");
                  }
                }}
              >
                <Icon name="copy" size={14} />
                Copy fix instructions
              </button>
            </div>

            {r.advisoryEvidence && (
              <div className="remediation-list-card">
                <h5>Dependency advisory evidence</h5>
                <p className="muted">
                  Package: <strong>{r.advisoryEvidence.packageName ?? "Unknown"}</strong>{" "}
                  ({r.advisoryEvidence.currentVersion ?? "unknown"}) · Advisory:{" "}
                  <code>{r.advisoryEvidence.advisoryId ?? "OSV"}</code>
                  {r.advisoryEvidence.severity && r.advisoryEvidence.severity !== "UNKNOWN" && (
                    <> · Severity: <strong>{r.advisoryEvidence.severity}</strong></>
                  )}
                  {typeof r.advisoryEvidence.cvssScore === "number" && (
                    <> (CVSS {r.advisoryEvidence.cvssScore.toFixed(1)})</>
                  )}
                </p>
                <p className="muted">
                  {r.advisoryEvidence.candidateFixedVersion
                    ? `Advisory-supported candidate version: ${r.advisoryEvidence.candidateFixedVersion} (not compatibility-tested). Published fixed versions: ${r.advisoryEvidence.compatibleFixedVersions.join(", ")}`
                    : "No verified fixed version is currently available in OSV advisory metadata. Review the advisory URL before editing."}
                </p>
                {r.advisoryEvidence.compatibilityNote && (
                  <p className="muted">{r.advisoryEvidence.compatibilityNote}</p>
                )}
              </div>
            )}

            <details className="detail-disclosure" open>
              <summary>Illustrative rule example (not an executable patch)</summary>
              <DiffViewer diff={r.diff} label="Suggested remediation diff" copyable={false} />
              <div className="illustrative-code-block">
                {r.originalAffectedCode && (
                  <CodeBlock
                    code={r.originalAffectedCode}
                    label="Original affected code (masked)"
                    copyable={false}
                  />
                )}
                <CodeBlock
                  code={r.proposedCorrectedCode ?? r.afterExample}
                  label="Illustrative corrected code"
                  copyable={false}
                />
                <div className="actions">
                  <button
                    type="button"
                    disabled={!effectiveProposal?.applicablePatch}
                    onClick={async () => {
                      if (!effectiveProposal?.applicablePatch) return;
                      try {
                        await navigator.clipboard.writeText(effectiveProposal.proposedReplacement);
                        setNotice("Validated replacement snippet copied.");
                      } catch {
                        setNotice("Copy from the validated patch above.");
                      }
                    }}
                  >
                    <Icon name="copy" size={14} />
                    {effectiveProposal?.applicablePatch ? "Copy validated replacement" : "Illustrative example (not copyable as patch)"}
                  </button>
                </div>
              </div>
            </details>

            {r.stepByStepInstructions && r.stepByStepInstructions.length > 0 && (
              <div className="remediation-list-card">
                <h5>Step-by-step implementation instructions</h5>
                <ol>
                  {r.stepByStepInstructions.map((s) => (
                    <li key={s}>{s}</li>
                  ))}
                </ol>
              </div>
            )}

            <details className="detail-disclosure">
              <summary>Compatibility, side effects &amp; alternatives</summary>
              <div className="remediation-lists">
                {r.alternativeSolutions && r.alternativeSolutions.length > 0 && (
                  <div className="remediation-list-card">
                    <h5>Alternative solutions</h5>
                    <ul>
                      {r.alternativeSolutions.map((s) => (
                        <li key={s}>{s}</li>
                      ))}
                    </ul>
                  </div>
                )}
                <div className="remediation-list-card">
                  <h5>Compatibility &amp; side effects</h5>
                  <ul>
                    {(r.compatibilityConsiderations ?? []).map((s) => (
                      <li key={`c:${s}`}>{s}</li>
                    ))}
                    {(r.potentialSideEffects ?? r.regressionRisks).map((s) => (
                      <li key={`r:${s}`}>{s}</li>
                    ))}
                  </ul>
                </div>
              </div>
              {r.requiredConfigurationChanges && r.requiredConfigurationChanges.length > 0 && (
                <div className="remediation-list-card">
                  <h5>Required configuration changes</h5>
                  <ul>
                    {r.requiredConfigurationChanges.map((c) => (
                      <li key={c}>{c}</li>
                    ))}
                  </ul>
                </div>
              )}
              <p className="finding-implications">{r.securityImplications}</p>
              <p className="muted">{r.remainingUncertainty}</p>
            </details>
          </>
        ) : (
          <Callout tone="warning" icon="warning">
            Source context unavailable; inspect the original commit before
            editing.
          </Callout>
        )}

        {manage && (
          <div className="remediation-decision-box">
            <Form
              action="Record remediation decision"
              submit={async (d) => {
                const response = await api.reviewRemediation(
                  f.id,
                  field(d, "remediationDecision"),
                  field(d, "remediationReason"),
                );
                changed(response.message);
              }}
            >
              <label>
                Decision
                <select name="remediationDecision">
                  <option value="ACCEPTED">
                    Accept for manual implementation
                  </option>
                  <option value="REJECTED">Reject suggestion</option>
                  <option value="FIX_REQUESTED">
                    Mark manual fix for rescan verification
                  </option>
                </select>
              </label>
              <label>
                Reason
                <textarea
                  name="remediationReason"
                  minLength={5}
                  maxLength={2000}
                  required
                  placeholder="Document manual review or verification notes…"
                />
              </label>
            </Form>
          </div>
        )}
      </div>

      {/* Verification Section */}
      <section className="detail-section verification-section" aria-label="Verification requirements">
        <div className="finding-subhead">
          <h4>Verification</h4>
          {f.lifecycle && (
            <Badge value={f.lifecycle.verificationStatus === "VERIFIED_ABSENCE" ? "FIXED" : f.lifecycle.verificationStatus === "REGRESSED" ? "REGRESSED" : "NEEDS_REVIEW"} size="sm" />
          )}
        </div>
        {r && (
          <div className="remediation-lists">
            <div className="remediation-list-card">
              <h5>Recommended regression tests</h5>
              <ul>
                {(r.recommendedRegressionTests ?? r.regressionRisks).map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ul>
            </div>
            <div className="remediation-list-card">
              <h5>Manual &amp; rescan verification steps</h5>
              <ol>
                {(r.exactVerificationInstructions ?? r.verificationSteps).map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ol>
            </div>
          </div>
        )}
        {f.lifecycle && (
          <Callout tone="info" icon="info">
            {f.lifecycle.summary}{" "}
            {f.lifecycle.requiresRescanAtNewCommit
              ? "A comparable rescan at a new commit with matching rules and file coverage is required to verify absence."
              : ""}
          </Callout>
        )}
        {statusForm}
      </section>

      <div className="detail-section ai-section">
        <div className="finding-subhead">
          <h4>AI finding analysis &amp; deterministic fallback</h4>
          <span className="meta-chip">
            {f.ai.available && f.ai.provider ? `Provider: ${f.ai.provider}` : "Deterministic active"}
          </span>
        </div>
        <p className="muted">{f.ai.configurationError ?? f.ai.reason}</p>
        <div className="actions">
          <button
            type="button"
            disabled={busy}
            onClick={() => void generateAi(Boolean(ai))}
          >
            <Icon name="sparkles" size={15} />
            {busy
              ? "Generating analysis…"
              : ai
                ? "Regenerate AI / deterministic analysis"
                : "Generate AI explanation"}
          </button>
        </div>
        {!f.ai.available && f.ai.setupInstructions && f.ai.setupInstructions.length > 0 && (
          <details className="detail-disclosure">
            <summary>AI provider setup instructions</summary>
            <div className="ai-setup-box">
              {f.ai.setupInstructions.map((cfg) => (
                <div key={cfg.provider} className="ai-setup-item">
                  <strong>{cfg.provider}</strong>
                  <div className="finding-meta-chips">
                    {cfg.envVars.map((envVar) => (
                      <code key={envVar} className="slug-chip">{envVar}</code>
                    ))}
                  </div>
                  <p className="muted">
                    Models: {cfg.recommendedModels.join(", ")} · {cfg.notes}
                  </p>
                </div>
              ))}
            </div>
          </details>
        )}
        {failure && (
          <ErrorState title="AI explanation failed" error={failure} />
        )}
        {ai && (
          <Callout tone={ai.available ? "info" : "warning"} icon="sparkles">
            <strong>{ai.source === "AI" ? "AI source:" : "Deterministic fallback:"}</strong>{" "}
            {ai.reason}
          </Callout>
        )}
        {ai?.available && ai.explanation && (
          <section className="generated-advice">
            <Callout tone="warning" icon="warning">
              <strong>
                AI-generated advice — unverified. No raw repository source was
                supplied.
              </strong>
            </Callout>
            {Object.entries(ai.explanation).map(([key, value]) => (
              <div key={key} className="ai-field">
                <h5>{label(key)}</h5>
                {key === "correctedCode" && typeof value === "string" ? (
                  <CodeBlock
                    code={value}
                    label="AI illustrative suggestion"
                  />
                ) : Array.isArray(value) ? (
                  <ul>
                    {value.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                ) : (
                  <p>{String(value)}</p>
                )}
              </div>
            ))}
          </section>
        )}
        {ai && !ai.available && ai.deterministicFallback && (
          <section className="generated-advice">
            <h5>{ai.deterministicFallback.label} (AI unavailable)</h5>
            <p>{ai.deterministicFallback.remediation.recommendedSolution}</p>
          </section>
        )}
      </div>
    </div>
  );
}

export function FindingAuditHistory({
  api,
  f,
  revision,
}: {
  api: Api;
  f: FindingDetailData;
  revision: number;
}) {
  const [historyPage, setHistoryPage] = useState(1);
  const [localTick, refresh] = useState(0);
  const history = useLoad(
    () => api.findingHistory(f.id, historyPage),
    [api, f.id, revision, localTick, historyPage],
  );

  return (
    <div className="finding-history-panel">
      <h4>Observation and review history</h4>
      {f.issue && (
        <dl className="properties">
          <div>
            <dt>First detected</dt>
            <dd>
              {new Date(f.issue.firstSeenAt).toLocaleString()} ·{" "}
              <code className="slug-chip">{f.issue.firstCommit}</code>
            </dd>
          </div>
          <div>
            <dt>Last detected</dt>
            <dd>
              {new Date(f.issue.lastSeenAt).toLocaleString()} ·{" "}
              <code className="slug-chip">{f.issue.lastCommit}</code>
            </dd>
          </div>
          {f.lifecycle && (
            <div>
              <dt>Lifecycle states</dt>
              <dd className="finding-meta-chips">
                {f.lifecycle.activeStates.map((s) => (
                  <Badge key={s} value={s} size="sm" />
                ))}
              </dd>
            </div>
          )}
        </dl>
      )}
      {history.error ? (
        <ErrorState
          title="Unable to load finding history"
          error={history.error}
          onRetry={() => refresh((n) => n + 1)}
          retryLabel="Retry finding history"
        />
      ) : !history.data ? (
        <Loading label="Loading observation and audit history…" />
      ) : (
        <>
          <div className="history-block">
            <h5>Scan observations ({history.data.total})</h5>
            {history.data.occurrences.length === 0 ? (
              <p className="muted">No scan observations recorded.</p>
            ) : (
              <ul className="timeline-list">
                {history.data.occurrences.map((o) => (
                  <li key={o.id} className="timeline-item">
                    <div className="timeline-main">
                      <code className="slug-chip">
                        {o.scan.commitSha?.slice(0, 12) ?? "Unknown commit"}
                      </code>
                      <Badge value={o.severity} size="sm" />
                      <span className="meta-chip">{o.confidence}</span>
                    </div>
                    <small>
                      line {o.startLine} · scanner {o.scan.scannerVersion} ·{" "}
                      {label(o.scan.status)}
                    </small>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="history-block">
            <h5>Audit trail ({history.data.auditTotal})</h5>
            {history.data.audits.length === 0 ? (
              <p className="muted">
                No human review, suppression, or rule audits recorded yet.
              </p>
            ) : (
              <ul className="timeline-list">
                {history.data.audits.map((a) => (
                  <li key={a.id} className="timeline-item">
                    <div className="timeline-main">
                      <span className="audit-action">{label(a.action)}</span>
                      <small>{new Date(a.createdAt).toLocaleString()}</small>
                    </div>
                    <p>{a.reason}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="pagination history-pagination">
            <span>History page {historyPage}</span>
            <div className="result-controls">
              <button
                type="button"
                disabled={historyPage === 1}
                onClick={() => setHistoryPage((n) => n - 1)}
              >
                Previous observations
              </button>
              <button
                type="button"
                disabled={
                  historyPage * 25 >=
                  Math.max(history.data.total, history.data.auditTotal)
                }
                onClick={() => setHistoryPage((n) => n + 1)}
              >
                Next observations
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export function FindingIntelligence({
  api,
  f,
  manage,
  updated,
  onOpenScanner,
  onViewScan,
  onCompareScans,
}: {
  api: Api;
  f: FindingDetailData;
  manage: boolean;
  updated: () => void;
  onOpenScanner?: () => void;
  onViewScan?: (scanId: string) => void;
  onCompareScans?: (fromScanId: string, toScanId: string) => void;
}) {
  const [revision, refresh] = useState(0);
  function handleUpdate() {
    refresh((n) => n + 1);
    updated();
  }
  return (
    <>
      <FindingAssessment f={f} />
      <FindingTriagePanel
        api={api}
        f={f}
        manage={manage}
        updated={handleUpdate}
        onOpenScanner={onOpenScanner}
        onViewScan={onViewScan}
        onCompareScans={onCompareScans}
      />
      <FindingAuditHistory api={api} f={f} revision={revision} />
    </>
  );
}

export function RuleManagement({
  api,
  repositoryId,
  manage,
}: {
  api: Api;
  repositoryId: string;
  manage: boolean;
}) {
  const [revision, refresh] = useState(0);
  const [savedNotice, setSavedNotice] = useState("");
  const rules = useLoad(
    () => api.rules(repositoryId),
    [api, repositoryId, revision],
  );

  return (
    <details className="card rule-management-card">
      <summary>Scanner rule management</summary>
      <p className="muted rule-intro">
        Rule changes affect future scans; coverage and the audit trail record
        overrides. Credential detection cannot be disabled.
      </p>
      {savedNotice && (
        <Callout tone="success" icon="check">
          {savedNotice}
        </Callout>
      )}
      {rules.error ? (
        <ErrorState
          title="Unable to load scanner rules"
          error={rules.error}
          onRetry={() => refresh((n) => n + 1)}
        />
      ) : !rules.data ? (
        <Loading label="Loading scanner rules…" />
      ) : manage ? (
        <Form
          action="Save scanner rule settings"
          submit={async (d) => {
            const settings = Object.fromEntries(
              rules.data!.rules
                .filter((r) => r.configurable)
                .map((r) => [r.id, d.get(`rule-${r.id}`) === "on"]),
            );
            await api.updateRules(
              repositoryId,
              settings,
              field(d, "ruleReason"),
            );
            setSavedNotice(
              "Rule changes saved for future scans and recorded in the audit trail.",
            );
            refresh((n) => n + 1);
          }}
        >
          <div className="rule-list">
            {rules.data.rules.map((r) => (
              <label className="rule-setting" key={r.id}>
                <input
                  type="checkbox"
                  name={`rule-${r.id}`}
                  defaultChecked={r.enabled}
                  disabled={!r.configurable}
                />
                <span className="rule-body">
                  <span className="rule-title-row">
                    <strong>{r.title}</strong>
                    <code className="slug-chip">{r.id}</code>
                    <Badge value={r.severity} size="sm" />
                    <span className="meta-chip">{r.category}</span>
                    {!r.configurable && (
                      <span className="mandatory-pill">
                        <Icon name="lock" size={12} />
                        Mandatory
                      </span>
                    )}
                  </span>
                  <small>{r.description}</small>
                </span>
              </label>
            ))}
          </div>
          <label>
            Reason for changes
            <textarea
              name="ruleReason"
              required
              minLength={5}
              maxLength={2000}
              placeholder="Explain why these rule overrides apply to future scans…"
            />
          </label>
        </Form>
      ) : (
        <ul className="rule-readonly-list">
          {rules.data.rules.map((r) => (
            <li key={r.id}>
              <div>
                <strong>{r.title}</strong>
                <code className="slug-chip">{r.id}</code>
              </div>
              <div className="actions">
                {!r.configurable && (
                  <span className="mandatory-pill">
                    <Icon name="lock" size={12} />
                    Mandatory
                  </span>
                )}
                <Badge
                  value={r.enabled ? "CONNECTED" : "DISMISSED"}
                  size="sm"
                />
                <span>{r.enabled ? "Enabled" : "Disabled"}</span>
              </div>
            </li>
          ))}
        </ul>
      )}
    </details>
  );
}

export function ScanComparison({
  api,
  repositoryId,
  scans,
  initialFrom = "",
  initialTo = "",
}: {
  api: Api;
  repositoryId: string;
  scans: RepositoryScan[];
  initialFrom?: string;
  initialTo?: string;
}) {
  const [from, setFrom] = useState(initialFrom);
  const [to, setTo] = useState(initialTo);
  useEffect(() => {
    if (initialFrom) setFrom(initialFrom);
    if (initialTo) setTo(initialTo);
  }, [initialFrom, initialTo]);
  const [page, setPage] = useState(1);
  const [revision, refresh] = useState(0);
  const observations = scans
    .map((s) => `${s.id}:${s.status}:${s.totalFindings}:${s.completedAt}`)
    .join("|");
  const result = useLoad(
    () => api.compareScans(repositoryId, from, to, page),
    [api, repositoryId, from, to, page, revision, observations],
  );

  return (
    <section className="card">
      <PanelTitle icon="history">Scan comparison</PanelTitle>
      <div className="fields comparison-selectors">
        <label>
          Earlier scan
          <select
            aria-label="Earlier scan"
            value={from}
            onChange={(e) => {
              setFrom(e.target.value);
              setPage(1);
            }}
          >
            <option value="">Previous scan</option>
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                {new Date(s.createdAt).toLocaleString()} ·{" "}
                {s.commitSha?.slice(0, 8)} · {s.status}
              </option>
            ))}
          </select>
        </label>
        <label>
          Later scan
          <select
            aria-label="Later scan"
            value={to}
            onChange={(e) => {
              setTo(e.target.value);
              setPage(1);
            }}
          >
            <option value="">Latest scan</option>
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                {new Date(s.createdAt).toLocaleString()} ·{" "}
                {s.commitSha?.slice(0, 8)} · {s.status}
              </option>
            ))}
          </select>
        </label>
      </div>

      {result.error ? (
        <ErrorState
          title="Unable to compare scans"
          error={result.error}
          onRetry={() => refresh((n) => n + 1)}
          retryLabel="Retry comparison"
        />
      ) : !result.data ? (
        <Loading label="Comparing repository scans…" />
      ) : !result.data.available ? (
        <Empty icon="history">
          <h3>Comparison unavailable</h3>
          <p>{result.data.reason}</p>
        </Empty>
      ) : (
        <div className="comparison-body">
          <Callout
            tone={result.data.fullyComparable ? "success" : "warning"}
            icon={result.data.fullyComparable ? "check" : "warning"}
            title={
              result.data.fullyComparable
                ? "Comparable scan coverage"
                : "Coverage differs or is incomplete; missing findings may remain unknown."
            }
          >
            {result.data.limitations && <p>{result.data.limitations}</p>}
          </Callout>

          <div className="comparison-meta">
            <div>
              <small>Commit diff</small>
              <div className="commit-diff-pair">
                <code className="slug-chip" title={result.data.previousCommit ?? undefined}>
                  {result.data.previousCommit ? result.data.previousCommit.slice(0, 12) : "Unknown"}
                </code>
                <Icon name="arrow" size={14} />
                <code className="slug-chip" title={result.data.currentCommit ?? undefined}>
                  {result.data.currentCommit ? result.data.currentCommit.slice(0, 12) : "Unknown"}
                </code>
              </div>
            </div>
            {result.data.coverage && (
              <div>
                <small>Files inspected</small>
                <p className="coverage-comparison-line">
                  {result.data.coverage.previous.inspected}/
                  {result.data.coverage.previous.eligible} →{" "}
                  {result.data.coverage.current.inspected}/
                  {result.data.coverage.current.eligible}
                </p>
              </div>
            )}
          </div>

          <div className="severity-summary comparison-summary">
            {Object.entries(result.data.summary ?? {}).map(
              ([state, count]) => (
                <span key={state} className="summary-pill">
                  <Badge value={state} size="sm" />
                  <span className="sr-only">: </span>
                  <strong>{count}</strong>
                </span>
              ),
            )}
          </div>

          {result.data.verificationSummary && (
            <div className="remediation-list-card">
              <h5>Before and after comparison summary</h5>
              <div className="verification-summary-grid" aria-label="Before and after comparison summary">
                <div className="verification-stat">
                  <span>Original findings</span>
                  <strong>{result.data.verificationSummary.originalFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>Current findings</span>
                  <strong>{result.data.verificationSummary.currentFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>Verified fixes</span>
                  <strong>{result.data.verificationSummary.verifiedDetectorFixes}</strong>
                </div>
                <div className="verification-stat">
                  <span>Persisting</span>
                  <strong>{result.data.verificationSummary.persistingFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>New</span>
                  <strong>{result.data.verificationSummary.newFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>Regressed</span>
                  <strong>{result.data.verificationSummary.regressedFindings}</strong>
                </div>
                <div className="verification-stat">
                  <span>Inconclusive</span>
                  <strong>{result.data.verificationSummary.inconclusiveFindings}</strong>
                </div>
              </div>
            </div>
          )}

          {!result.data.changes?.length ? (
            <Empty icon="history">
              <p>No finding state changes recorded on this page.</p>
            </Empty>
          ) : (
            <div className="scroll">
              <table aria-label="Scan comparison changes" className="comparison-table">
                <thead>
                  <tr>
                    <th scope="col">State</th>
                    <th scope="col">Finding</th>
                    <th scope="col">Location</th>
                    <th scope="col">Changes</th>
                  </tr>
                </thead>
                <tbody>
                  {result.data.changes.map((c) => (
                    <tr key={`${c.state}:${c.findingId}`}>
                      <td>
                        <Badge value={c.state} size="sm" />
                      </td>
                      <td>
                        <strong>{c.title}</strong>
                        <small className="issue-ref">{c.ruleId}</small>
                      </td>
                      <td>
                        <code className="slug-chip">{c.filePath}</code>
                      </td>
                      <td>
                        <div className="actions">
                          {c.severityChanged && (
                            <span className="meta-chip">Severity changed</span>
                          )}
                          {c.confidenceChanged && (
                            <span className="meta-chip">
                              Confidence changed
                            </span>
                          )}
                          {!c.severityChanged && !c.confidenceChanged && (
                            <span className="muted">—</span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="pagination">
            <span>
              {result.data.total ?? 0} changes · Page {page}
            </span>
            <div className="result-controls">
              <button
                type="button"
                disabled={page === 1}
                onClick={() => setPage((n) => n - 1)}
              >
                Previous comparison results
              </button>
              <button
                type="button"
                disabled={page * 25 >= (result.data.total ?? 0)}
                onClick={() => setPage((n) => n + 1)}
              >
                Next comparison results
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
