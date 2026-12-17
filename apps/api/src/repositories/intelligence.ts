import type { Prisma } from "../generated/prisma/client.js";
import { fingerprint } from "./detection.js";
import { maskSecrets, type Finding } from "./analysis.js";
import { buildRootCauseAnalysis, parseOsvContext } from "./analysis-engine.js";
import { remediationFor } from "./remediation.js";
import { RULES } from "./rules.js";
import { extractDetectorConfig, isSuppressedIssue } from "./verification.js";

type Tx=Prisma.TransactionClient;

const SEVERITY_RANK: Record<string, number> = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
const CONFIDENCE_RANK: Record<string, number> = { LOW: 0, MEDIUM: 1, HIGH: 2 };
const QUALITY_RANK: Record<string, number> = {
  TEST_FIXTURE_ASSIGNMENT: 0,
  PATTERN: 1,
  ASSIGNMENT: 2,
  AST_JSX: 3,
  AST_ASSIGNMENT: 4,
  AST_CALL: 5,
  URL_CREDENTIAL: 6,
  HIGH_ENTROPY: 7,
  ADVISORY_MATCH: 8,
  EXPLICIT_CONFIGURATION: 9,
  AST_IMPORT_RESOLVED: 10,
  CREDENTIAL_FORMAT: 11,
};

export function decorateFinding(row:any) {
  const issue=row.issue?{...row.issue,filePath:typeof row.issue.filePath==="string"?maskSecrets(row.issue.filePath):row.issue.filePath}:row.issue;
  return {...row,issue,filePath:typeof row.filePath==="string"?maskSecrets(row.filePath):row.filePath,classification:issue?.classification??row.classification,classificationReason:issue?.classificationReason??row.classificationReason,
    reportId:row.reportId??issue?.reportId??null,suppressed:!!issue?.suppressed&&(!issue.suppressionExpiresAt||new Date(issue.suppressionExpiresAt)>new Date())};
}
export function normalizeFindings(findings:Finding[]) {
  const unique=new Map<string,Finding>();
  for(const f of findings) {
    const identity=f.ruleId==="OSV-DEPENDENCY"?f.title:"legacy-location:"+f.startLine;
    const key=f.fingerprint??fingerprint(f,identity),old=unique.get(key);
    if(old) {
      old.occurrences=(old.occurrences??1)+(f.occurrences??1);
      if((SEVERITY_RANK[f.severity]??0)>(SEVERITY_RANK[old.severity]??0)) old.severity=f.severity;
      if((CONFIDENCE_RANK[f.confidence]??0)>(CONFIDENCE_RANK[old.confidence]??0)) old.confidence=f.confidence;
      if((QUALITY_RANK[f.evidenceQuality??""]??0)>(QUALITY_RANK[old.evidenceQuality??""]??0)) {
        old.evidenceQuality=f.evidenceQuality;
        old.classificationReason=f.classificationReason??old.classificationReason;
      }
      if(f.startLine>0 && (old.startLine<=0 || f.startLine<old.startLine)) old.startLine=f.startLine;
      if(f.endLine>old.endLine) old.endLine=f.endLine;
      old.references=[...new Set([...(old.references??[]),...(f.references??[])])];
    } else {
      unique.set(key,{...f,fingerprint:key,category:f.category??(f.ruleId==="OSV-DEPENDENCY"?"DEPENDENCY":"SECURITY"),classification:f.classification??"NEEDS_REVIEW",classificationReason:f.classificationReason??"Exact advisory match; reachability and impact require review.",evidenceQuality:f.evidenceQuality??"ADVISORY_MATCH",occurrences:f.occurrences??1});
    }
  }
  return [...unique.values()];
}
export async function ensureIssue(tx:Tx,row:any,scan:any,adoptLegacy=false) {
  if(row.issueId)return tx.findingIssue.findUniqueOrThrow({where:{id:row.issueId}});
  const key=row.fingerprint??fingerprint(row,row.ruleId==="OSV-DEPENDENCY"?row.title:"legacy-location:"+row.startLine);
  let issue=await tx.findingIssue.findUnique({where:{repositoryId_fingerprint:{repositoryId:scan.repositoryId,fingerprint:key}}});
  let legacy:any[]=[];
  if(!issue&&adoptLegacy) {
    legacy=await tx.scanFinding.findMany({where:{ruleId:row.ruleId,filePath:row.filePath,scan:{repositoryId:scan.repositoryId,scannerVersion:"1.0.0"},...(row.ruleId==="OSV-DEPENDENCY"&&{title:row.title})},include:{scan:true},orderBy:{createdAt:"asc"},take:2000});
    const counts=new Map<string,number>();for(const f of legacy)counts.set(f.scanId,(counts.get(f.scanId)??0)+1);
    if([...counts.values()].some(n=>n>1))legacy=[]; // Preserve ambiguous legacy occurrences separately.
    const existing=[...new Set(legacy.map(f=>f.issueId).filter(Boolean))];
    if(existing.length===1)issue=await tx.findingIssue.findUnique({where:{id:existing[0] as string}});
  }
  const first=legacy[0];
  if(!issue)issue=await tx.findingIssue.upsert({where:{repositoryId_fingerprint:{repositoryId:scan.repositoryId,fingerprint:key}},update:{},create:{repositoryId:scan.repositoryId,fingerprint:key,ruleId:row.ruleId,filePath:row.filePath,firstScanId:first?.scanId??scan.id,lastScanId:scan.id,firstCommit:first?.scan?.commitSha??scan.commitSha??"unknown",lastCommit:scan.commitSha??"unknown",firstSeenAt:first?.createdAt??scan.createdAt,classification:row.classification??"NEEDS_REVIEW",classificationReason:row.classificationReason??"Contextual review required.",reportId:legacy.find(f=>f.reportId)?.reportId??row.reportId??null}});
  if(legacy.length)await tx.scanFinding.updateMany({where:{id:{in:legacy.map(f=>f.id)},issueId:null},data:{issueId:issue.id}});
  if(row.id)await tx.scanFinding.update({where:{id:row.id},data:{issueId:issue.id,fingerprint:row.fingerprint??key}});
  return issue;
}
export function comparableFile(previous:any,current:any,path:string,ruleId?:string) {
  if(!(previous.status==="COMPLETED"&&current.status==="COMPLETED"&&previous.scannerVersion===current.scannerVersion&&
    Array.isArray(previous.enabledRules)&&previous.enabledRules.length>0&&JSON.stringify([...previous.enabledRules].sort())===JSON.stringify([...current.enabledRules??[]].sort())&&
    previous.commitSha!==current.commitSha&&!!previous.commitSha&&!!current.commitSha&&
    (current.coverageComplete===true||current.inspectedPaths?.includes(path)))) {
    return false;
  }
  const prevSem=extractDetectorConfig(previous).ruleSemantics;
  const currSem=extractDetectorConfig(current).ruleSemantics;
  if(ruleId && prevSem[ruleId] && currSem[ruleId] && prevSem[ruleId]!==currSem[ruleId]) {
    return false;
  }
  if(!ruleId && Object.keys(prevSem).length>0 && Object.keys(currSem).length>0) {
    for(const r of current.enabledRules??[]) {
      if(prevSem[r] && currSem[r] && prevSem[r]!==currSem[r]) return false;
    }
  }
  const currDiag=(current.githubStatus as any)?.coverageDiagnostics;
  if(ruleId==="OSV-DEPENDENCY" && currDiag?.vulnerabilityLookup && (!currDiag.vulnerabilityLookup.enabled || !currDiag.vulnerabilityLookup.complete)) {
    return false;
  }
  const failedPaths:string[]=(current.githubStatus as any)?.dependencySnapshot?.failedFilePaths??[];
  if(ruleId==="OSV-DEPENDENCY" && failedPaths.includes(path)) {
    return false;
  }
  return true;
}
export function compareScans(previous:any,current:any,oldFindings:any[],newFindings:any[]) {
  const key=(f:any)=>f.issueId??f.fingerprint??`${f.ruleId}:${f.filePath}:${f.startLine}`;
  const old=new Map(oldFindings.map(f=>[key(f),f])),next=new Map(newFindings.map(f=>[key(f),f]));
  const changes:any[]=[];
  for(const [id,f] of next){const before=old.get(id);changes.push({findingId:f.id,issueId:f.issueId,ruleId:f.ruleId,filePath:f.filePath,title:f.title,classification:f.classification,suppressed:Boolean(f.suppressed),state:before?"PERSISTING":f.changeType==="REGRESSED"?"REGRESSED":"NEW",severity:f.severity,confidence:f.confidence,severityChanged:!!before&&before.severity!==f.severity,confidenceChanged:!!before&&before.confidence!==f.confidence});}
  let excludedNonFixResolved=0;
  for(const [id,f] of old)if(!next.has(id)){
    const isExempt=f.classification==="FALSE_POSITIVE"||f.classification==="ACCEPTED_RISK"||Boolean(f.suppressed);
    const comp=comparableFile(previous,current,f.filePath,f.ruleId);
    const state=comp?(isExempt?"UNKNOWN":"RESOLVED"):"UNKNOWN";
    if(comp&&isExempt)excludedNonFixResolved++;
    changes.push({findingId:f.id,issueId:f.issueId,ruleId:f.ruleId,filePath:f.filePath,title:f.title,classification:f.classification,suppressed:Boolean(f.suppressed),state,severity:f.severity,confidence:f.confidence,severityChanged:false,confidenceChanged:false});
  }
  const summary=Object.fromEntries(["NEW","PERSISTING","REGRESSED","RESOLVED","UNKNOWN"].map(s=>[s,changes.filter(c=>c.state===s).length]));
  const verificationSummary={
    originalFindings:oldFindings.length,
    currentFindings:newFindings.length,
    verifiedDetectorFixes:summary.RESOLVED,
    persistingFindings:summary.PERSISTING,
    newFindings:summary.NEW,
    regressedFindings:summary.REGRESSED,
    inconclusiveFindings:Math.max(0,summary.UNKNOWN-excludedNonFixResolved)+(current.coverageComplete?0:0),
  };
  return {previousScanId:previous.id,currentScanId:current.id,previousCommit:previous.commitSha,currentCommit:current.commitSha,fullyComparable:previous.status==="COMPLETED"&&current.status==="COMPLETED"&&previous.coverageComplete&&current.coverageComplete&&previous.scannerVersion===current.scannerVersion&&JSON.stringify(previous.enabledRules)===JSON.stringify(current.enabledRules),coverage:{previous:{inspected:previous.filesInspected,eligible:previous.filesEligible,complete:previous.coverageComplete},current:{inspected:current.filesInspected,eligible:current.filesEligible,complete:current.coverageComplete}},limitations:"Absence is resolved only at a different commit with matching scanner/rules/semantics and inspected file coverage (or a complete eligible tree). Suppressed, accepted-risk, false-positive, failed, changed-rule or uncovered files never count as verified fixes.",summary,verificationSummary,changes};
}
export async function persistIntelligence(tx:Tx,scan:any,findings:Finding[],coverage:{inspectedPaths:string[];enabledRules:string[];coverageComplete:boolean;isVerificationScan?:boolean}) {
  const normalized=normalizeFindings(findings);
  const groups=new Map<string,number>();for(const f of normalized){const k=f.ruleId+":"+f.filePath;groups.set(k,(groups.get(k)??0)+1);}
  for(const f of normalized) {
    const issue=await ensureIssue(tx,f,scan,groups.get(f.ruleId+":"+f.filePath)===1),regressed=!!issue.absentSinceScanId;
    const priorVerify=regressed?await tx.repositoryAudit.findFirst({where:{repositoryId:scan.repositoryId,issueId:issue.id,action:"FIX_VERIFICATION"},orderBy:{createdAt:"desc"}}):null;
    const wasPhase2Fixed=regressed&&issue.classification==="FIXED";
    const wasPhase12Verified=regressed&&(priorVerify?.details as any)?.status==="VERIFIED_DETECTOR_FIX";
    const wasFixed=wasPhase2Fixed||wasPhase12Verified;
    await tx.findingIssue.update({where:{id:issue.id},data:{lastScanId:scan.id,lastCommit:scan.commitSha,lastSeenAt:new Date(),absentSinceScanId:null,...(wasPhase2Fixed&&{classification:"NEEDS_REVIEW",classificationReason:"Finding reappeared after verified detector absence; review the regression."}),...(wasPhase12Verified&&!wasPhase2Fixed&&{classificationReason:"Finding reappeared after verified fix; reopened as regression while preserving classification."})}});
    if(wasFixed&&issue.reportId) {
      const linkedReport=await tx.bugReport.findUnique({where:{id:issue.reportId},select:{id:true,status:true,resolutionNotes:true}});
      if(linkedReport&&(linkedReport.status==="RESOLVED"||linkedReport.status==="CLOSED"||wasPhase2Fixed)) {
        const regressionNote=`[BugSnap Regression ${new Date().toISOString()}] Finding reappeared in scan ${scan.id} at commit ${scan.commitSha ?? "unknown"}; report reopened.`;
        const nextNotes=linkedReport.resolutionNotes?.trim()?`${linkedReport.resolutionNotes.trim()}\n${regressionNote}`.slice(0,8000):regressionNote;
        await tx.bugReport.update({where:{id:issue.reportId},data:{status:"OPEN",resolutionNotes:nextNotes}});
      }
    }
    if(wasFixed) {
      await tx.repositoryAudit.create({data:{repositoryId:scan.repositoryId,issueId:issue.id,action:"FIX_REGRESSED",reason:`Finding reappeared at commit ${scan.commitSha ?? "unknown"} after verified absence.`,details:{scanId:scan.id,commitSha:scan.commitSha,previousAbsentSinceScanId:issue.absentSinceScanId}}});
    }
    await tx.scanFinding.create({data:{...f,scanId:scan.id,issueId:issue.id,changeType:regressed?"REGRESSED":issue.firstScanId===scan.id?"NEW":"PERSISTING"}});
  }
  const absent=await tx.findingIssue.findMany({where:{repositoryId:scan.repositoryId,lastScanId:{not:scan.id},absentSinceScanId:null}});
  const observed=await tx.repositoryScan.findMany({where:{id:{in:[...new Set(absent.map(i=>i.lastScanId))]}}});
  const byId=new Map(observed.map(s=>[s.id,s]));
  const wfAudits=absent.length?await tx.repositoryAudit.findMany({where:{repositoryId:scan.repositoryId,issueId:{in:absent.map(i=>i.id)},action:{in:["GITHUB_FIX_WORKFLOW","GITHUB_PR_STATUS"]}},select:{issueId:true}}):[];
  const hasPrWorkflow=new Set(wfAudits.map(a=>a.issueId).filter(Boolean));
  if(!coverage.isVerificationScan) {
    for(const issue of absent) {
      if(isSuppressedIssue(issue)||issue.classification==="FALSE_POSITIVE"||issue.classification==="ACCEPTED_RISK") continue;
      if(hasPrWorkflow.has(issue.id)) continue; // Managed through Phase 12 fix verification.
      const prev=byId.get(issue.lastScanId);
      if(!prev) continue;
      if(prev.createdAt && scan.createdAt && new Date(prev.createdAt).getTime()>new Date(scan.createdAt).getTime()) continue;
      if(coverage.enabledRules.includes(issue.ruleId)&&comparableFile(prev,{...scan,...coverage,status:"COMPLETED"},issue.filePath,issue.ruleId)) {
        const fixed=issue.classification==="CONFIRMED";
        await tx.findingIssue.update({where:{id:issue.id},data:{absentSinceScanId:scan.id,...(fixed&&{classification:"FIXED",classificationReason:`Reviewed finding absent in covered file at commit ${scan.commitSha}; scanner ${scan.scannerVersion}.`})}});
        await tx.repositoryAudit.create({data:{repositoryId:scan.repositoryId,issueId:issue.id,action:"VERIFIED_ABSENCE",reason:"Matching scanner/rules and a different commit with adequate file coverage.",details:{scanId:scan.id,commitSha:scan.commitSha}}});
        if(fixed&&issue.reportId)await tx.bugReport.update({where:{id:issue.reportId},data:{status:"RESOLVED"}});
      }
    }
  }
  return normalized.length;
}
export function safeReason(value:unknown) {return typeof value==="string"?maskSecrets(value.trim()).slice(0,2000):"";}

export type LifecycleStage =
  | "DETECTED"
  | "NEEDS_REVIEW"
  | "CONFIRMED"
  | "FALSE_POSITIVE"
  | "ACCEPTED_RISK"
  | "FIX_RECOMMENDED"
  | "PATCH_PROPOSED"
  | "DEVELOPER_APPROVED"
  | "VERIFICATION_PENDING"
  | "VERIFIED_DETECTOR_FIX"
  | "VERIFICATION_INCONCLUSIVE"
  | "VERIFICATION_FAILED"
  | "VERIFICATION_BLOCKED"
  | "PERSISTING_FINDING"
  | "REGRESSED_FINDING";

export interface FindingLifecycle {
  stage: LifecycleStage;
  activeStates: LifecycleStage[];
  classification: string;
  changeType: string;
  verificationStatus: "NOT_STARTED" | "PENDING_RESCAN" | "VERIFIED_ABSENCE" | "REGRESSED" | "INCONCLUSIVE" | "FAILED" | "BLOCKED";
  remediationDecision: string | null;
  patchProposalApproved: boolean;
  requiresRescanAtNewCommit: boolean;
  summary: string;
}

export function computeFindingLifecycle(
  row: {
    classification: string;
    changeType?: string;
    suppressed?: boolean;
    issue?: { absentSinceScanId?: string | null; suppressed?: boolean } | null;
  },
  audits: Array<{ action: string; reason?: string; details?: unknown; createdAt?: Date | string }> = [],
): FindingLifecycle {
  const activeStates: LifecycleStage[] = ["DETECTED", "FIX_RECOMMENDED"];
  const changeType = row.changeType ?? "NEW";
  const classification = row.classification ?? "NEEDS_REVIEW";

  if (classification === "NEEDS_REVIEW") activeStates.push("NEEDS_REVIEW");
  else if (classification === "CONFIRMED") activeStates.push("CONFIRMED");
  else if (classification === "FALSE_POSITIVE") activeStates.push("FALSE_POSITIVE");
  else if (classification === "ACCEPTED_RISK") activeStates.push("ACCEPTED_RISK");
  else if (classification === "FIXED") activeStates.push("VERIFIED_DETECTOR_FIX");

  if (changeType === "PERSISTING") activeStates.push("PERSISTING_FINDING");
  if (changeType === "REGRESSED") activeStates.push("REGRESSED_FINDING");

  const sortedAudits = [...audits].sort((a, b) => {
    const ta = a.createdAt ? new Date(a.createdAt).getTime() : 0;
    const tb = b.createdAt ? new Date(b.createdAt).getTime() : 0;
    return tb - ta;
  });

  const latestRemediation = sortedAudits.find((a) =>
    ["REMEDIATION_ACCEPTED", "REMEDIATION_REJECTED", "REMEDIATION_FIX_REQUESTED", "PATCH_APPROVED", "PATCH_PROPOSED"].includes(
      a.action,
    ),
  );
  const latestApproval = sortedAudits.find((a) => a.action === "PATCH_APPROVED");
  const latestInvalidation = sortedAudits.find((a) => a.action === "PATCH_APPROVAL_INVALIDATED");
  const approvalInvalidated = Boolean(
    latestApproval &&
      latestInvalidation &&
      (latestInvalidation.createdAt ? new Date(latestInvalidation.createdAt).getTime() : 0) >=
        (latestApproval.createdAt ? new Date(latestApproval.createdAt).getTime() : 0),
  );

  const hasPatchProposal = sortedAudits.some(
    (a) => a.action === "PATCH_PROPOSED" || a.action === "REGENERATED_PATCH_PROPOSED" || a.action === "PATCH_APPROVED",
  );
  const patchProposalApproved = Boolean(latestApproval && !approvalInvalidated);

  const latestGithubWf = sortedAudits.find(
    (a) => a.action === "GITHUB_FIX_WORKFLOW" || a.action === "GITHUB_PR_STATUS",
  );
  const githubDetails =
    latestGithubWf?.details && typeof latestGithubWf.details === "object" && !Array.isArray(latestGithubWf.details)
      ? (latestGithubWf.details as Record<string, unknown>)
      : null;
  const githubPrMerged = Boolean(githubDetails && (githubDetails.merged === true || githubDetails.prStatus === "MERGED"));

  const latestVerification = sortedAudits.find((a) => a.action === "FIX_VERIFICATION");
  const verificationDetails =
    latestVerification?.details && typeof latestVerification.details === "object" && !Array.isArray(latestVerification.details)
      ? (latestVerification.details as Record<string, unknown>)
      : null;
  const latestVerificationStatus =
    typeof verificationDetails?.status === "string" ? verificationDetails.status : null;
  const latestVerificationReq = sortedAudits.find((a) => a.action === "FIX_VERIFICATION_REQUESTED");
  const verificationReqNewer = Boolean(
    latestVerificationReq &&
      (!latestVerification ||
        new Date(latestVerificationReq.createdAt ?? 0).getTime() > new Date(latestVerification.createdAt ?? 0).getTime()),
  );
  const latestRegressionAudit = sortedAudits.find((a) => a.action === "FIX_REGRESSED");
  const regressionNewerThanVerification = Boolean(
    latestRegressionAudit &&
      (!latestVerification ||
        new Date(latestRegressionAudit.createdAt ?? 0).getTime() >= new Date(latestVerification.createdAt ?? 0).getTime()),
  );

  const verifiedByPhase12 =
    Boolean(row.issue?.absentSinceScanId) &&
    latestVerificationStatus === "VERIFIED_DETECTOR_FIX" &&
    !regressionNewerThanVerification &&
    !verificationReqNewer &&
    classification !== "FALSE_POSITIVE" &&
    classification !== "ACCEPTED_RISK" &&
    !row.suppressed;

  if (hasPatchProposal) activeStates.push("PATCH_PROPOSED");
  if (patchProposalApproved || latestRemediation?.action === "REMEDIATION_ACCEPTED") {
    activeStates.push("DEVELOPER_APPROVED");
  }
  if (verifiedByPhase12) {
    activeStates.push("VERIFIED_DETECTOR_FIX");
  } else if (
    latestRemediation?.action === "REMEDIATION_FIX_REQUESTED" ||
    verificationReqNewer ||
    (githubPrMerged && classification !== "FIXED" && latestVerificationStatus !== "VERIFICATION_FAILED" && latestVerificationStatus !== "VERIFICATION_BLOCKED")
  ) {
    activeStates.push("VERIFICATION_PENDING");
  }

  let verificationStatus: FindingLifecycle["verificationStatus"] = "NOT_STARTED";
  if (classification === "FIXED" || verifiedByPhase12) verificationStatus = "VERIFIED_ABSENCE";
  else if (changeType === "REGRESSED" || regressionNewerThanVerification || latestVerificationStatus === "FINDING_REGRESSED") verificationStatus = "REGRESSED";
  else if (verificationReqNewer) verificationStatus = "PENDING_RESCAN";
  else if (latestVerificationStatus === "VERIFICATION_INCONCLUSIVE") verificationStatus = "INCONCLUSIVE";
  else if (latestVerificationStatus === "VERIFICATION_FAILED") verificationStatus = "FAILED";
  else if (latestVerificationStatus === "VERIFICATION_BLOCKED") verificationStatus = "BLOCKED";
  else if (latestRemediation?.action === "REMEDIATION_FIX_REQUESTED" || githubPrMerged) {
    verificationStatus = "PENDING_RESCAN";
  }

  let stage: LifecycleStage = "DETECTED";
  let summary = "Scanner detected a potential issue; human review is required.";

  if (classification === "FALSE_POSITIVE") {
    stage = "FALSE_POSITIVE";
    summary = "Marked false positive after human review.";
  } else if (classification === "ACCEPTED_RISK") {
    stage = "ACCEPTED_RISK";
    summary = "Accepted risk recorded with justification.";
  } else if (changeType === "REGRESSED" || regressionNewerThanVerification || latestVerificationStatus === "FINDING_REGRESSED") {
    stage = "REGRESSED_FINDING";
    summary = "Finding reappeared after prior verified absence; requires fresh review.";
  } else if (classification === "FIXED" || verifiedByPhase12) {
    stage = "VERIFIED_DETECTOR_FIX";
    summary = "Verified detector absence in a comparable rescan at the merged commit.";
  } else if (verificationReqNewer) {
    stage = "VERIFICATION_PENDING";
    summary = "Verification scan requested or running for merged commit.";
  } else if (latestVerificationStatus === "FINDING_PERSISTS") {
    stage = "PERSISTING_FINDING";
    summary = latestVerification?.reason || "Finding persists in verification scan at merged commit.";
  } else if (latestVerificationStatus === "VERIFICATION_INCONCLUSIVE") {
    stage = "VERIFICATION_INCONCLUSIVE";
    summary = latestVerification?.reason || "Verification scan was inconclusive due to coverage or comparability limitations.";
  } else if (latestVerificationStatus === "VERIFICATION_FAILED") {
    stage = "VERIFICATION_FAILED";
    summary = latestVerification?.reason || "Verification scan failed; retry verification once resolved.";
  } else if (latestVerificationStatus === "VERIFICATION_BLOCKED") {
    stage = "VERIFICATION_BLOCKED";
    summary = latestVerification?.reason || "Verification is blocked by policy, branch mismatch, or missing merge commit.";
  } else if (githubPrMerged) {
    stage = "VERIFICATION_PENDING";
    summary = "Fix merged — verification pending. Run a comparable repository scan at the merged commit to verify detector absence.";
  } else if (latestRemediation?.action === "REMEDIATION_FIX_REQUESTED") {
    stage = "VERIFICATION_PENDING";
    summary = "Fix requested for verification; awaiting comparable rescan on a different commit.";
  } else if (patchProposalApproved || latestRemediation?.action === "REMEDIATION_ACCEPTED") {
    stage = "DEVELOPER_APPROVED";
    summary = "Remediation or patch proposal approved by developer; not yet verified via rescan.";
  } else if (hasPatchProposal) {
    stage = "PATCH_PROPOSED";
    summary = "Patch proposal generated; awaiting developer review and approval.";
  } else if (classification === "CONFIRMED") {
    stage = "CONFIRMED";
    summary = "Confirmed by developer review; remediation recommended.";
  } else if (changeType === "PERSISTING") {
    stage = "PERSISTING_FINDING";
    summary = "Persisting finding observed across multiple scans.";
  } else {
    stage = "NEEDS_REVIEW";
    summary = "Needs developer review to confirm applicability and remediation plan.";
  }

  return {
    stage,
    activeStates: [...new Set(activeStates)],
    classification,
    changeType,
    verificationStatus,
    remediationDecision: latestRemediation?.action ?? null,
    patchProposalApproved,
    requiresRescanAtNewCommit: classification !== "FALSE_POSITIVE" && classification !== "FIXED" && !verifiedByPhase12,
    summary,
  };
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

export function buildReviewBreakdown(rows: any[]): ReviewBreakdown {
  const potentialFindings = rows.filter((f) => f.classification === "NEEDS_REVIEW").length;
  const suspectedFalsePositives = rows.filter(
    (f) => f.classification === "NEEDS_REVIEW" && f.confidence === "LOW",
  ).length;
  const confirmedVulnerabilities = rows.filter((f) => f.classification === "CONFIRMED").length;
  const developerReviewedFalsePositives = rows.filter((f) => f.classification === "FALSE_POSITIVE").length;
  const acceptedRisk = rows.filter((f) => f.classification === "ACCEPTED_RISK").length;
  const verifiedDetectorFixes = rows.filter(
    (f) =>
      !f.suppressed &&
      f.classification !== "FALSE_POSITIVE" &&
      f.classification !== "ACCEPTED_RISK" &&
      (f.classification === "FIXED" || Boolean(f.issue?.absentSinceScanId)),
  ).length;
  const uniqueIssues = new Set(rows.map((f) => f.issueId ?? f.fingerprint ?? f.id)).size;
  const totalOccurrences = rows.reduce((sum, f) => sum + (Number(f.occurrences) || 1), 0);
  return {
    potentialFindings,
    confirmedVulnerabilities,
    suspectedFalsePositives,
    developerReviewedFalsePositives,
    acceptedRisk,
    verifiedDetectorFixes,
    uniqueIssues,
    totalOccurrences,
    duplicateOccurrences: Math.max(0, totalOccurrences - rows.length),
  };
}

export interface FindingGroupItem {
  id: string;
  issueId: string | null;
  fingerprint: string | null;
  ruleId: string;
  title: string;
  category: string;
  severity: string;
  confidence: string;
  classification: string;
  status: string;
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
  highestSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  uniqueFindings: number;
  affectedLocations: number;
  totalOccurrences: number;
  classificationSummary: Array<{ value: string; count: number }>;
  confidenceSummary: Array<{ value: string; count: number }>;
  dependencyContext?: FindingGroupDependencyContext;
  findings: FindingGroupItem[];
}

function directoryOf(filePath: string): string {
  const idx = filePath.lastIndexOf("/");
  return idx >= 0 ? filePath.slice(0, idx) || "." : ".";
}

export function buildFindingGroups(rows: any[], repositoryName: string, sourceCommitSha?: string | null): FindingGroup[] {
  const byKey = new Map<string, any[]>();
  const advisoriesByPkgDir = new Map<string, Set<string>>();

  for (const row of rows) {
    const category = row.category ?? "SECURITY";
    let key = `${category}:${row.ruleId}`;
    if (row.ruleId === "OSV-DEPENDENCY") {
      const ctx = parseOsvContext(row);
      if (ctx?.packageName && ctx.advisoryId) {
        const contextDir = directoryOf(row.filePath ?? "");
        const pkgDirKey = `${ctx.ecosystem ?? "unknown"}:${ctx.packageName}:${ctx.currentVersion ?? "unknown"}:${contextDir}`;
        key = `DEPENDENCY:${ctx.ecosystem ?? "unknown"}:${ctx.packageName}:${ctx.currentVersion ?? "unknown"}:${ctx.advisoryId}:${contextDir}`;
        const set = advisoriesByPkgDir.get(pkgDirKey) ?? new Set<string>();
        set.add(ctx.advisoryId);
        advisoriesByPkgDir.set(pkgDirKey, set);
      }
    }
    const list = byKey.get(key);
    if (list) list.push(row);
    else byKey.set(key, [row]);
  }

  const countBy = (list: any[], field: string) =>
    Object.entries(
      list.reduce((acc: Record<string, number>, item: any) => {
        const k = String(item[field] ?? "UNKNOWN");
        acc[k] = (acc[k] ?? 0) + 1;
        return acc;
      }, {}),
    ).map(([value, count]) => ({ value, count }));

  const groups: FindingGroup[] = [];
  for (const [groupKey, list] of byKey.entries()) {
    const first = list[0];
    const rule = RULES.find((r) => r.id === first.ruleId);
    const highestSeverity = list.reduce(
      (best, cur) => ((SEVERITY_RANK[cur.severity] ?? 0) > (SEVERITY_RANK[best] ?? 0) ? cur.severity : best),
      first.severity,
    ) as FindingGroup["highestSeverity"];
    const affectedLocations = new Set(list.map((f) => `${f.filePath}:${f.startLine}`)).size;
    const totalOccurrences = list.reduce((sum, f) => sum + (Number(f.occurrences) || 1), 0);

    let dependencyContext: FindingGroupDependencyContext | undefined;
    let ruleTitle = rule?.title ?? first.title;
    if (groupKey.startsWith("DEPENDENCY:")) {
      const ctx = parseOsvContext(first);
      if (ctx?.packageName) {
        const contextDir = directoryOf(first.filePath ?? "");
        const pkgDirKey = `${ctx.ecosystem ?? "unknown"}:${ctx.packageName}:${ctx.currentVersion ?? "unknown"}:${contextDir}`;
        const siblingAdvisoryIds = [...(advisoriesByPkgDir.get(pkgDirKey) ?? [])].sort();
        dependencyContext = {
          ecosystem: ctx.ecosystem,
          packageName: ctx.packageName,
          currentVersion: ctx.currentVersion,
          advisoryId: ctx.advisoryId,
          contextDir,
          siblingAdvisoryIds,
        };
        ruleTitle = `${ctx.packageName}${ctx.currentVersion ? `@${ctx.currentVersion}` : ""}${ctx.advisoryId ? ` · ${ctx.advisoryId}` : ""}`;
      }
    }

    const items: FindingGroupItem[] = list.map((f) => {
      const rc = buildRootCauseAnalysis(f, { repositoryName, sourceCommitSha });
      const rem = remediationFor(f);
      return {
        id: f.id,
        issueId: f.issueId ?? null,
        fingerprint: f.fingerprint ?? null,
        ruleId: f.ruleId,
        title: f.title,
        category: f.category ?? "SECURITY",
        severity: f.severity,
        confidence: f.confidence,
        classification: f.classification,
        status: f.status,
        filePath: f.filePath,
        startLine: f.startLine,
        endLine: f.endLine,
        evidence: f.evidence,
        occurrences: Number(f.occurrences) || 1,
        suppressed: Boolean(f.suppressed),
        rootCauseSummary: rc.probableRootCause,
        recommendedFixSummary: rem.recommendedSolution,
      };
    });

    groups.push({
      groupKey,
      repositoryName,
      category: first.category ?? "SECURITY",
      ruleId: first.ruleId,
      ruleTitle,
      highestSeverity,
      uniqueFindings: list.length,
      affectedLocations,
      totalOccurrences,
      classificationSummary: countBy(list, "classification"),
      confidenceSummary: countBy(list, "confidence"),
      ...(dependencyContext ? { dependencyContext } : {}),
      findings: items,
    });
  }

  groups.sort(
    (a, b) =>
      (SEVERITY_RANK[b.highestSeverity] ?? 0) - (SEVERITY_RANK[a.highestSeverity] ?? 0) ||
      b.uniqueFindings - a.uniqueFindings ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.groupKey.localeCompare(b.groupKey),
  );
  return groups;
}
