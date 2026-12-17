export const statuses = ["OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"] as const;
export const severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;
export type Status = (typeof statuses)[number];
export type Severity = (typeof severities)[number];
export const classifications=["CONFIRMED","FALSE_POSITIVE","NEEDS_REVIEW","ACCEPTED_RISK","FIXED"] as const;
export type Classification=typeof classifications[number];
export type Role = "MEMBER" | "ADMIN" | "OWNER";
export interface User {
  id: string;
  email: string;
  name: string | null;
}
export interface Workspace {
  id: string;
  name: string;
  slug: string;
  role: Role;
}
export interface Member {
  userId: string;
  role: Role;
  user: User;
}
export interface Project {
  id: string;
  name: string;
  slug: string;
  description: string | null;
}
export interface Report {
  assigneeId?:string|null; resolutionNotes?:string|null;
  id: string;
  projectId: string;
  title: string;
  description: string;
  pageUrl: string;
  severity: Severity;
  status: Status;
  createdAt: string;
  updatedAt: string;
  browserName: string | null;
  browserVersion: string | null;
  operatingSystem: string | null;
  viewportWidth: number | null;
  viewportHeight: number | null;
}
export interface ReportInput {
  title: string;
  description: string;
  pageUrl: string;
  severity: Severity;
  browserName?: string;
  browserVersion?: string;
  operatingSystem?: string;
  viewportWidth?: number;
  viewportHeight?: number;
}
export interface Repository {
  id:string; projectId:string; owner:string; name:string; url:string; branch:string;
  defaultBranch:string; description:string|null; language:string|null; commitSha:string; visibility:string; status:string;
}
export interface CoverageReason {
  code: string;
  category: "FILE_INSPECTION" | "STATIC_ANALYSIS" | "DEPENDENCY_ANALYSIS" | "VULNERABILITY_LOOKUP";
  message: string;
}
export interface UnresolvedDependencySample {
  filePath: string;
  name: string;
  spec: string;
  ecosystem: "npm" | "PyPI";
  reason: string;
}
export interface CoverageDiagnostics {
  fileInspection: {
    eligible: number;
    inspected: number;
    skipped: number;
    oversizedFiles: number;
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
export interface CoverageLimitationGuidance {
  code: string;
  category: "FILE_INSPECTION" | "STATIC_ANALYSIS" | "DEPENDENCY_ANALYSIS" | "VULNERABILITY_LOOKUP";
  title: string;
  summary: string;
  whyLimited: string;
  affectedItems: string[];
  configuredLimit?: string;
  recommendedActions: string[];
  scannerConfigOptions: string[];
  canEstablishAbsence: false;
}
export interface RepositoryScan {
  inspectedPaths?:string[]; enabledRules?:string[]; coverageComplete?:boolean; placeholderCount?:number;
  diagnostics?: CoverageDiagnostics | null;
  coverageRemediation?: CoverageLimitationGuidance[];
  verificationContext?: { mode: string; prNumber: number; pinnedCommitSha: string; trigger: string } | null;
  id:string; repositoryId:string; status:"QUEUED"|"RUNNING"|"COMPLETED"|"FAILED"|"CANCELLED";
  commitSha:string|null; createdAt:string; startedAt:string|null; completedAt:string|null;
  filesInspected:number; filesEligible:number; totalBytes:number; totalFindings:number;
  warnings:string[]; error:string|null; scannerVersion:string;
}
export interface ScanFinding {
  fingerprint?:string|null; category?:string; classification:Classification; classificationReason:string; evidenceQuality?:string; occurrences?:number; suppressed?:boolean;
  issue?:{id:string;firstCommit:string;lastCommit:string;firstSeenAt:string;lastSeenAt:string;suppressionReason:string|null;suppressionExpiresAt:string|null;absentSinceScanId:string|null}|null;
  id:string; scanId:string; ruleId:string; title:string; description:string; severity:Severity;
  confidence:string; filePath:string; startLine:number; endLine:number; evidence:string; suggestedFix:string;
  references:string[]; status:"OPEN"|"RESOLVED"|"DISMISSED"|"REPORTED"; reportId:string|null;
}
export interface ReviewBreakdown {
  potentialFindings: number;
  confirmedVulnerabilities: number;
  suspectedFalsePositives: number;
  developerReviewedFalsePositives: number;
  acceptedRisk: number;
  verifiedDetectorFixes: number;
  uniqueIssues: number;
  totalOccurrences: number;
  duplicateOccurrences: number;
}
export interface FindingGroupItem {
  id: string;
  issueId: string | null;
  fingerprint: string | null;
  ruleId: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: string;
  classification: Classification;
  status: "OPEN" | "RESOLVED" | "DISMISSED" | "REPORTED";
  filePath: string;
  startLine: number;
  endLine: number;
  evidence: string;
  occurrences: number;
  suppressed: boolean;
  rootCauseSummary: string;
  recommendedFixSummary: string;
}
export interface FindingGroupDependencyContext {
  ecosystem: "npm" | "PyPI" | null;
  packageName: string | null;
  currentVersion: string | null;
  advisoryId: string | null;
  contextDir: string;
  siblingAdvisoryIds: string[];
}
export interface FindingGroup {
  groupKey: string;
  repositoryName: string;
  category: string;
  ruleId: string;
  ruleTitle: string;
  highestSeverity: Severity;
  uniqueFindings: number;
  affectedLocations: number;
  totalOccurrences: number;
  classificationSummary: { value: string; count: number }[];
  confidenceSummary: { value: string; count: number }[];
  dependencyContext?: FindingGroupDependencyContext;
  findings: FindingGroupItem[];
}
export interface FindingsResult {
  analytics?:{
    total:number;
    uniqueIssues?:number;
    totalOccurrences?:number;
    duplicateOccurrences?:number;
    reviewBreakdown?:ReviewBreakdown;
    classifications:{value:string;count:number}[];
    confidence:{value:string;count:number}[];
    categories:{value:string;count:number}[];
    suppressed:number;
  };
  findings:ScanFinding[]; total:number; page:number; pageSize:number; summary:{severity:Severity;_count:number}[];
  groups?: FindingGroup[];
  totalGroups?: number;
  groupPage?: number;
  groupPageSize?: number;
}
export interface RootCauseAnalysis {
  findingTitle: string;
  findingCategory: string;
  ruleId: string;
  severity: Severity;
  evidenceConfidence: "LOW" | "MEDIUM" | "HIGH";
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
  analysisConfidence: "LOW" | "MEDIUM" | "HIGH";
  evidenceSufficient: boolean;
  knownLimitations: string[];
  epistemicBreakdown: {
    confirmedEvidence: string[];
    detectorInference: string[];
    aiHypotheses: string[];
    unknownInformation: string[];
  };
}
export interface Remediation {
  kind:string;
  proposalLabel?: "ILLUSTRATIVE_RECOMMENDATION" | "UNVALIDATED_PATCH_PROPOSAL" | "CONTEXT_VALIDATED_PATCH_PROPOSAL" | "DEVELOPER_APPROVED_PROPOSAL";
  applicablePatch:boolean;sourceContextAvailable:boolean;summary:string;explanation:string;beforeExample:string;afterExample:string;diff:string;securityImplications:string;verificationSteps:string[];regressionRisks:string[];remainingUncertainty:string;
  problemExplanation?: string;
  recommendedSolution?: string;
  whySolutionWorks?: string;
  originalAffectedCode?: string | null;
  proposedCorrectedCode?: string;
  stepByStepInstructions?: string[];
  alternativeSolutions?: string[];
  compatibilityConsiderations?: string[];
  potentialSideEffects?: string[];
  requiredConfigurationChanges?: string[];
  recommendedRegressionTests?: string[];
  exactVerificationInstructions?: string[];
  recommendationConfidence?: "LOW" | "MEDIUM" | "HIGH";
  reviewRequirements?: string[];
  advisoryEvidence?: {
    advisoryId: string | null;
    packageName: string | null;
    currentVersion: string | null;
    advisoryUrl: string | null;
    compatibleFixedVersions: string[];
    candidateFixedVersion?: string | null;
    upgradeKind?: "ADVISORY_SUPPORTED_CANDIDATE" | "NONE_AVAILABLE";
    testedCompatible?: boolean;
    severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
    cvssScore?: number | null;
    summary?: string | null;
    compatibilityNote?: string | null;
    withdrawnAdvisoryIds?: string[];
    applicableAdvisoryIds?: string[];
    recommendedCommand?: string | null;
    evidenceSource: "OSV_ADVISORY_METADATA" | "BATCH_ID_ONLY";
  };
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
export interface OsvAffectedRange {
  type: string;
  introduced: string | null;
  fixed: string | null;
  lastAffected: string | null;
}
export interface OsvAdvisoryDetail {
  status: "RESOLVED" | "NOT_FOUND" | "UNAVAILABLE" | "MALFORMED";
  advisoryId: string;
  advisoryUrl: string;
  aliases: string[];
  summary: string | null;
  details: string | null;
  withdrawn: string | null;
  isWithdrawn: boolean;
  severity: {
    level: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
    cvssScore: number | null;
    cvssVector: string | null;
    cvssType: string | null;
    source: "CVSS" | "DATABASE_SPECIFIC" | "ECOSYSTEM_SPECIFIC" | "UNKNOWN";
  };
  affectedPackage: {
    ecosystem: string | null;
    name: string | null;
  };
  affectedRanges: OsvAffectedRange[];
  affectedVersions: string[];
  fixedVersions: string[];
  references: { type: string; url: string }[];
  preconditions: string[];
  error?: string;
}
export interface PackageFixResolution {
  ecosystem: "npm" | "PyPI" | null;
  packageName: string | null;
  currentVersion: string | null;
  candidateFixedVersion: string | null;
  upgradeKind: "ADVISORY_SUPPORTED_CANDIDATE" | "NONE_AVAILABLE";
  testedCompatible: false;
  compatibilityNote: string;
  sameMajorCandidate: boolean | null;
  applicableAdvisoryIds: string[];
  withdrawnAdvisoryIds: string[];
  highestSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
  allAdvisoriesSatisfied: boolean;
  unresolvedReason: string | null;
  advisories: OsvAdvisoryDetail[];
  primaryAdvisory?: OsvAdvisoryDetail | null;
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
  patchDigest?: string;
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
  affectedFiles?: string[];
  fileChanges?: PatchFileChange[];
  startLine: number;
  endLine: number;
  originalSourceFragment: string;
  proposedReplacement: string;
  expectedChange: string;
  unifiedDiff: string;
  verificationInstructions: string[];
  compatibilityLimitations?: string[];
  reviewStatus: "PENDING_REVIEW" | "DEVELOPER_APPROVED" | "REJECTED" | "STALE" | "UNSUPPORTED";
  proposalLabel: "ILLUSTRATIVE_RECOMMENDATION" | "UNVALIDATED_PATCH_PROPOSAL" | "CONTEXT_VALIDATED_PATCH_PROPOSAL" | "DEVELOPER_APPROVED_PROPOSAL";
  applicablePatch: boolean;
  isVerifiedBugFix: false;
  requiresLockfileRegeneration?: boolean;
  lockfileRegenerationValidated?: boolean;
  developerApprovalBlocked?: boolean;
  approvalValid?: boolean;
  approvalInvalidationReason?: string | null;
  dependencyContext?: DependencyPatchContext;
  notice: string;
  validationChecks: {
    authorizedRepository: boolean;
    safePath: boolean;
    commitPinned: boolean;
    notStale: boolean;
    fragmentMatchesCommit: boolean;
    singleFileScoped: boolean;
    noUnrelatedChanges: boolean;
    syntaxValid: boolean | null;
    secretSafe: boolean;
  };
  rejectionReason?: string;
}
export type GitHubAccessStatus =
  | "AUTHORIZED_WRITE"
  | "READ_ONLY"
  | "INSUFFICIENT_PERMISSIONS"
  | "EXPIRED_OR_INVALID_CREDENTIALS"
  | "PROTECTED_BRANCH_RESTRICTED"
  | "RATE_LIMITED"
  | "UNAVAILABLE";
export interface GitHubWriteCapability {
  status: GitHubAccessStatus;
  canWrite: boolean;
  authMode: "GITHUB_APP" | "TOKEN" | "PUBLIC_UNAUTHENTICATED";
  bugsnapAuthorized?: boolean;
  baseBranch: string;
  baseBranchProtected: boolean;
  currentHeadSha: string | null;
  permissions: {
    pull: boolean;
    push: boolean;
    pullRequests: boolean;
  };
  leastPrivilegeNote: string;
  reason: string;
  checkedAt: string;
}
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
  step: string | null;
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
export interface GitHubFixStateResponse {
  writeAccess: GitHubWriteCapability;
  approval: GitHubFixApprovalSummary;
  workflow: GitHubFixWorkflowRecord;
  handoffForRescan: RescanHandoffInfo;
  verification?: FixVerificationRecord;
  regeneratedProposal?: PatchProposal | null;
  activeProposal?: PatchProposal | null;
}
export interface FindingLifecycle {
  stage: string;
  activeStates: string[];
  classification: string;
  changeType: string;
  verificationStatus: "NOT_STARTED" | "PENDING_RESCAN" | "VERIFIED_ABSENCE" | "REGRESSED" | "INCONCLUSIVE" | "FAILED" | "BLOCKED";
  remediationDecision: string | null;
  patchProposalApproved: boolean;
  requiresRescanAtNewCommit: boolean;
  summary: string;
}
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
  concurrentAdvisoriesOnPackage: {
    advisoryId: string;
    title: string;
    status: string;
    severity: string;
    filePath: string;
  }[];
  newlyIntroducedAdvisories: {
    findingId: string | null;
    issueId: string | null;
    advisoryId: string | null;
    packageName: string | null;
    title: string;
    severity: string;
    filePath: string;
    samePackage: boolean;
  }[];
}
export interface SourceVerificationDetail {
  affectedFilePath: string;
  fileInTargetTree: boolean | null;
  fileInspectedAtTargetCommit: boolean;
  fileDeletedOrRenamed: boolean;
  sameRuleNewFindingsInFile: {
    findingId: string;
    filePath: string;
    startLine: number;
    title: string;
  }[];
  sameRuleNewFindingsElsewhere: {
    findingId: string;
    filePath: string;
    startLine: number;
    title: string;
  }[];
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
  repository: { id: string; name: string; url: string; branch: string };
  verification: FixVerificationRecord;
  markdown: string;
}
export interface DeveloperRemediationReport {
  reportVersion: "1.0";
  generatedAt: string;
  filename: string;
  markdown: string;
  patchProposal: {
    status: string;
    proposalLabel: string;
    applicablePatch: boolean;
    isVerifiedBugFix: false;
    unifiedDiff: string | null;
  };
}
export interface AiSetupInstructions {
  provider: string;
  envVars: string[];
  recommendedModels: string[];
  notes: string;
}
export interface AiStatusInfo {
  available: boolean;
  providerConfigured?: boolean;
  provider: string | null;
  model: string | null;
  reason: string;
  configurationError: string | null;
  setupInstructions: AiSetupInstructions[];
}
export interface AiResult {
  available:boolean;
  provider?: string | null;
  model?: string | null;
  reason:string;
  configurationError?: string | null;
  setupInstructions?: AiSetupInstructions[];
  generated?:boolean;
  verified?:boolean;
  source?: "AI" | "DETERMINISTIC_FALLBACK";
  explanation?:{
    issue:string;detection:string;impact:string;fix:string;verification:string;summary?:string;scenario?:string;uncertainty?:string;correctedCode?:string;
    probableRootCause?: string;
    preconditions?: string[];
    stepByStepFix?: string[];
    alternativeSolutions?: string[];
    compatibilityConsiderations?: string[];
    regressionTests?: string[];
  };
  deterministicFallback?: {
    source: "DETERMINISTIC_ENGINE";
    verified: false;
    label: string;
    rootCause: RootCauseAnalysis;
    remediation: Remediation;
  };
}
export interface FindingDetailData extends ScanFinding {
  repository?: { id: string; projectId: string; owner: string; name: string; branch: string; url: string; commitSha: string };
  scanSummary?: { id: string; commitSha: string | null; scannerVersion: string; status: string; completedAt: string | null; coverageComplete: boolean };
  rootCause?: RootCauseAnalysis;
  lifecycle?: FindingLifecycle;
  remediation:Remediation;
  advisory?: PackageFixResolution | null;
  dependencyContext?: DependencyPatchContext | null;
  githubFix?: {
    approval: GitHubFixApprovalSummary;
    workflow: GitHubFixWorkflowRecord;
    handoffForRescan: RescanHandoffInfo;
    regeneratedProposal?: PatchProposal | null;
  };
  verification?: FixVerificationRecord;
  ai: AiStatusInfo;
}
export interface FindingHistory {occurrences:{id:string;scanId:string;startLine:number;severity:string;confidence:string;scan:{commitSha:string;scannerVersion:string;status:string}}[];audits:{id:string;action:string;reason:string;createdAt:string;actorId:string|null}[];total:number;auditTotal:number;page:number;pageSize:number;}
export interface Rule {id:string;category:string;title:string;description:string;severity:string;enabled:boolean;configurable:boolean;documentation:string;}
export interface Comparison {available:boolean;reason?:string;fullyComparable?:boolean;previousCommit?:string;currentCommit?:string;limitations?:string;summary?:Record<string,number>;verificationSummary?:VerificationComparisonSummary;coverage?:{previous:{inspected:number;eligible:number;complete:boolean};current:{inspected:number;eligible:number;complete:boolean}};changes?:{findingId:string;ruleId:string;title:string;filePath:string;state:string;severityChanged:boolean;confidenceChanged:boolean}[];total?:number;page?:number;}
export function validGithubUrl(value:string) {
  if (value.length>1000 || /[%\\\s]/.test(value)) return false;
  try {
    const url=new URL(value);
    return url.protocol==="https:" && url.host==="github.com" && !url.username && !url.password && !url.search && !url.hash &&
      /^\/[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?\/[a-z\d_.-]{1,100}(?:\/tree\/[a-z\d_.-]{1,100})?\/?$/i.test(url.pathname) && !url.pathname.includes("/../");
  } catch { return false; }
}
function readCookie(name: string): string {
  if (typeof document === "undefined" || !document.cookie) return "";
  for (const part of document.cookie.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    if (part.slice(0, eq).trim() === name) {
      const raw = part.slice(eq + 1).trim();
      try {
        return decodeURIComponent(raw);
      } catch {
        return raw;
      }
    }
  }
  return "";
}
const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
export class ApiError extends Error {
  status: number;
  constructor(msg: string, status: number) {
    super(msg);
    this.name = "ApiError";
    this.status = status;
  }
}
export function client(
  token = "",
  expired = () => {},
  sessionActive = Boolean(token),
  csrfToken = "",
) {
  let activeCsrf = csrfToken;
  async function request<T>(
    url: string,
    method = "GET",
    body?: object,
  ): Promise<T> {
    let response: Response;
    const csrf = !token && UNSAFE_METHODS.has(method.toUpperCase())
      ? readCookie("bugsnap_csrf") || activeCsrf
      : "";
    try {
      response = await fetch("/api" + url, {
        method,
        cache: "no-store",
        credentials: "same-origin",
        redirect: "error",
        headers: {
          ...(body && { "Content-Type": "application/json" }),
          ...(token && { Authorization: "Bearer " + token }),
          ...(csrf && { "X-CSRF-Token": csrf }),
        },
        body: body && JSON.stringify(body),
      });
    } catch {
      throw Error("Cannot reach the API. Check your connection and try again.");
    }
    if (response.status === 401 && sessionActive) expired();
    const data = await response.json().catch(() => null);
    if (!response.ok)
      throw new ApiError(
        typeof data?.error === "string"
          ? data.error
          : "Request failed (" + response.status + ").",
        response.status,
      );
    if (!data || typeof data !== "object")
      throw Error("The API returned an unreadable response.");
    if (typeof (data as { csrfToken?: unknown }).csrfToken === "string") {
      activeCsrf = (data as { csrfToken: string }).csrfToken;
    }
    return data as T;
  }
  const id = encodeURIComponent;
  return {
    findingOverview:(w:string)=>request<FindingOverview>(`/workspaces/${id(w)}/finding-overview`),
    auth: (
      mode: "login" | "register",
      body: { email: string; password: string; name?: string },
    ) =>
      request<{ accessToken?: string; expiresIn: number; maxExpiresIn?: number; csrfToken?: string; user?: User }>(
        "/auth/" + mode,
        "POST",
        body,
      ),
    me: () => request<{ user: User; expiresIn?: number; maxExpiresIn?: number; csrfToken?: string }>("/auth/me"),
    refresh: () => request<{ accessToken?: string; expiresIn: number; maxExpiresIn?: number; csrfToken?: string; user?: User }>("/auth/refresh", "POST", {}),
    logout: () => request<{ message: string }>("/auth/logout", "POST", {}),
    workspaces: () => request<{ workspaces: Workspace[] }>("/workspaces"),
    workspace: (name: string, slug: string) =>
      request<{ workspace: Workspace }>("/workspaces", "POST", { name, slug }),
    members: (w: string) =>
      request<{ members: Member[] }>("/workspaces/" + id(w) + "/members"),
    invite: (w: string, email: string, role: Role) =>
      request("/workspaces/" + id(w) + "/members", "POST", { email, role }),
    role: (w: string, u: string, role: Role) =>
      request("/workspaces/" + id(w) + "/members/" + id(u) + "/role", "PATCH", {
        role,
      }),
    projects: (w: string) =>
      request<{ projects: Project[] }>("/projects?workspaceId=" + id(w)),
    project: (
      workspaceId: string,
      name: string,
      slug: string,
      description: string,
    ) =>
      request<Project>("/projects", "POST", {
        workspaceId,
        name,
        slug,
        description,
      }),
    reports: (p: string) =>
      request<{ reports: Report[] }>("/projects/" + id(p) + "/reports"),
    workspaceReports: (w: string) =>
      request<{ reports: Report[] }>("/workspaces/" + id(w) + "/reports"),
    editProject: (p: string, details: Pick<Project, "name" | "slug"> & { description: string }) =>
      request<Project>("/projects/" + id(p), "PATCH", details),
    create: (p: string, body: ReportInput) =>
      request<Report>("/projects/" + id(p) + "/reports", "POST", body),
    report: (r: string) => request<Report>("/reports/" + id(r)),
    update: (r: string, fields: Partial<Pick<Report, "status" | "severity" | "title" | "description" | "pageUrl">>) =>
      request<Report>("/reports/" + id(r), "PATCH", fields),
    remove: (r: string) => request("/reports/" + id(r), "DELETE"),
    repositories:(p:string)=>request<{repositories:Repository[]}>(`/projects/${id(p)}/repositories`),
    connectRepository:(p:string,url:string)=>request<Repository>(`/projects/${id(p)}/repositories`,"POST",{url}),
    disconnectRepository:(r:string)=>request(`/repositories/${id(r)}`,"DELETE"),
    startScan:(r:string)=>request<RepositoryScan>(`/repositories/${id(r)}/scans`,"POST",{}),
    scans:(r:string,page=1)=>request<{scans:RepositoryScan[];total:number}>(`/repositories/${id(r)}/scans?page=${page}`),
    scan:(s:string)=>request<RepositoryScan>(`/scans/${id(s)}`),
    findings:(s:string,filters:Record<string,string>)=>request<FindingsResult>(`/scans/${id(s)}/findings?${new URLSearchParams(filters)}`),
    finding:(f:string)=>request<FindingDetailData>(`/findings/${id(f)}`),
    findingStatus:(f:string,status:string)=>request<ScanFinding>(`/findings/${id(f)}/status`,"PATCH",{status}),
    findingReport:(f:string)=>request<Report>(`/findings/${id(f)}/create-report`,"POST",{reviewed:true}),
    reviewFinding:(f:string,classification:string,reason:string)=>request(`/findings/${id(f)}/review`,"POST",{classification,reason}),
    suppressFinding:(f:string,suppressed:boolean,reason:string,expiresAt?:string)=>request(`/findings/${id(f)}/suppression`,"POST",{suppressed,reason,...(expiresAt&&{expiresAt})}),
    reviewRemediation:(f:string,decision:string,reason:string)=>request<{message:string}>(`/findings/${id(f)}/remediation/review`,"POST",{decision,reason}),
    explainFinding:(f:string,force=false)=>request<AiResult>(`/findings/${id(f)}/explanation`,"POST",force?{force:true}:{}),
    generatePatchProposal:(f:string,options:{baseCommitSha?:string;advisoryFixedVersion?:string}={})=>request<{proposal:PatchProposal;advisory?:PackageFixResolution|null;dependencyContext?:DependencyPatchContext|null}>(`/findings/${id(f)}/patch-proposal`,"POST",options),
    approvePatchProposal:(f:string,proposalId:string,reason:string,options?:{patchDigest?:string;baseCommitSha?:string;closeLinkedReport?:boolean})=>request<{proposal:PatchProposal;message:string}>(`/findings/${id(f)}/patch-proposal/approve`,"POST",{proposalId,reason,...options}),
    submitRegeneratedLockfile:(f:string,body:{baseCommitSha?:string;lockfileContent:string;manifestContent?:string;advisoryFixedVersion?:string})=>request<{proposal:PatchProposal;dependencyContext?:DependencyPatchContext|null;message:string}>(`/findings/${id(f)}/patch-proposal/regenerated-lockfile`,"POST",body),
    repositoryGithubAccess:(r:string)=>request<GitHubWriteCapability>(`/repositories/${id(r)}/github-access`),
    githubFixStatus:(f:string)=>request<GitHubFixStateResponse>(`/findings/${id(f)}/github-fix`),
    createGitHubPullRequest:(f:string,body:{proposalId:string;patchDigest:string;baseCommitSha:string;confirmed:true;branchName?:string})=>request<{alreadyExists:boolean;workflow:GitHubFixWorkflowRecord;message:string}>(`/findings/${id(f)}/github-fix`,"POST",body),
    refreshGitHubPullRequestStatus:(f:string)=>request<{workflow:GitHubFixWorkflowRecord;handoffForRescan:RescanHandoffInfo;autoVerificationTriggered?:boolean;verificationScanId?:string|null;verification?:FixVerificationRecord;message:string}>(`/findings/${id(f)}/github-fix/refresh`,"POST",{}),
    verificationPolicy:(r:string)=>request<{repositoryId:string;policy:VerificationPolicy}>(`/repositories/${id(r)}/verification-policy`),
    updateVerificationPolicy:(r:string,body:{autoVerifyOnMerge?:boolean;autoCloseLinkedReports?:boolean;reason?:string})=>request<{repositoryId:string;policy:VerificationPolicy}>(`/repositories/${id(r)}/verification-policy`,"PUT",body),
    updateWorkspaceVerificationPolicy:(w:string,body:{autoVerifyOnMerge?:boolean;autoCloseLinkedReports?:boolean;reason?:string})=>request<{workspaceId:string;policy:VerificationPolicy;updatedRepositories:number}>(`/workspaces/${id(w)}/verification-policy`,"PUT",body),
    repositoryVerificationSummary:(r:string)=>request<{repositoryId:string;summary:VerificationComparisonSummary&{pendingVerifications:number;failedVerifications:number;blockedVerifications:number;lastVerifiedAt:string|null}}>(`/repositories/${id(r)}/verification-summary`),
    findingVerification:(f:string)=>request<{verification:FixVerificationRecord}>(`/findings/${id(f)}/verification`),
    verifyFix:(f:string,body:{forceRetry?:boolean;closeLinkedReport?:boolean}={})=>request<{enqueued:boolean;deduplicated:boolean;verificationScanId:string|null;message:string;verification:FixVerificationRecord}>(`/findings/${id(f)}/verify-fix`,"POST",body),
    refreshFixVerification:(f:string,body:{syncPullRequest?:boolean}={})=>request<{verification:FixVerificationRecord}>(`/findings/${id(f)}/verification/refresh`,"POST",body),
    verificationReportDocument:(f:string)=>request<{report:VerificationReportDocument}>(`/findings/${id(f)}/verification/report`),
    findingReportDocument:(f:string)=>request<{report:DeveloperRemediationReport}>(`/findings/${id(f)}/report`),
    findingHistory:(f:string,page=1)=>request<FindingHistory>(`/findings/${id(f)}/history?page=${page}`),
    rules:(r:string)=>request<{rules:Rule[]}>(`/repositories/${id(r)}/rules`),
    updateRules:(r:string,rules:Record<string,boolean>,reason:string)=>request(`/repositories/${id(r)}/rules`,"PUT",{rules,reason}),
    compareScans:(r:string,from="",to="",page=1)=>request<Comparison>(`/repositories/${id(r)}/compare?${new URLSearchParams({...from&&{from},...to&&{to},page:String(page)})}`),
    reportContext:(r:string)=>request<{findingId:string|null;issueId:string|null;assignees:{userId:string;user:{name:string|null;email:string}}[]}>(`/reports/${id(r)}/finding-context`),
    reportTriage:(r:string,assigneeId:string|null,resolutionNotes:string)=>request<Report>(`/reports/${id(r)}/triage`,"PATCH",{assigneeId,resolutionNotes}),
  };
}
export type Api = ReturnType<typeof client>;
export interface FindingOverview {
  repositoryTotal:number; totalFindings:number; uniqueIssues:number; fixedIssues:number; suppressed:number;
  limited:boolean; unavailableRepositories:number; coverageComplete:boolean; notice:string;
  classifications:{value:string;total:number}[]; confidence:{value:string;total:number}[]; severity:{value:string;total:number}[];
  verificationOverview?:{verifiedDetectorFixes:number;persistingFindings:number;newFindings:number;regressedFindings:number;inconclusiveFindings:number;pendingVerifications:number;failedVerifications:number;blockedVerifications:number};
  repositories:{repositoryId:string;projectId:string;name:string;scanId:string|null;status:string;commitSha:string|null;findings:number|null;filesInspected:number|null;filesEligible:number|null;coverageComplete:boolean;warnings?:string[];diagnostics?:CoverageDiagnostics|null;verificationSummary?:VerificationComparisonSummary&{pendingVerifications:number;failedVerifications:number;blockedVerifications:number;lastVerifiedAt:string|null}}[];
}
export function label(value: string) {
  return value.toLowerCase().replaceAll("_", " ");
}
export function message(error: unknown) {
  return error instanceof Error
    ? error.message
    : "Something went wrong. Try again.";
}
export function filterReports(
  rows: Report[],
  query: string,
  status: string,
  severity: string,
  project: string,
) {
  const text = query.trim().toLowerCase();
  const reference = text.replace(/^#/, "");
  return rows.filter(
    (r) =>
      (r.title.toLowerCase().includes(text) ||
        (reference.length > 0 && r.id.toLowerCase().includes(reference))) &&
      (!status || r.status === status) &&
      (!severity || r.severity === severity) &&
      (!project || r.projectId === project),
  );
}
