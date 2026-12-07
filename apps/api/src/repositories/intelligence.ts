import type { Prisma } from "../generated/prisma/client.js";
import { fingerprint } from "./detection.js";
import { maskSecrets, type Finding } from "./analysis.js";
type Tx=Prisma.TransactionClient;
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
    if(old)old.occurrences=(old.occurrences??1)+(f.occurrences??1);
    else unique.set(key,{...f,fingerprint:key,category:f.category??(f.ruleId==="OSV-DEPENDENCY"?"DEPENDENCY":"SECURITY"),classification:f.classification??"NEEDS_REVIEW",classificationReason:f.classificationReason??"Exact advisory match; reachability and impact require review.",evidenceQuality:f.evidenceQuality??"ADVISORY_MATCH",occurrences:f.occurrences??1});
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
export function comparableFile(previous:any,current:any,path:string) {
  return previous.status==="COMPLETED"&&current.status==="COMPLETED"&&previous.scannerVersion===current.scannerVersion&&
    Array.isArray(previous.enabledRules)&&previous.enabledRules.length>0&&JSON.stringify([...previous.enabledRules].sort())===JSON.stringify([...current.enabledRules??[]].sort())&&
    previous.commitSha!==current.commitSha&&!!previous.commitSha&&!!current.commitSha&&
    (current.coverageComplete===true||current.inspectedPaths?.includes(path));
}
export function compareScans(previous:any,current:any,oldFindings:any[],newFindings:any[]) {
  const key=(f:any)=>f.issueId??f.fingerprint??`${f.ruleId}:${f.filePath}:${f.startLine}`;
  const old=new Map(oldFindings.map(f=>[key(f),f])),next=new Map(newFindings.map(f=>[key(f),f]));
  const changes:any[]=[];
  for(const [id,f] of next){const before=old.get(id);changes.push({findingId:f.id,issueId:f.issueId,ruleId:f.ruleId,filePath:f.filePath,title:f.title,state:before?"PERSISTING":f.changeType==="REGRESSED"?"REGRESSED":"NEW",severity:f.severity,confidence:f.confidence,severityChanged:!!before&&before.severity!==f.severity,confidenceChanged:!!before&&before.confidence!==f.confidence});}
  for(const [id,f] of old)if(!next.has(id))changes.push({findingId:f.id,issueId:f.issueId,ruleId:f.ruleId,filePath:f.filePath,title:f.title,state:comparableFile(previous,current,f.filePath)?"RESOLVED":"UNKNOWN",severity:f.severity,confidence:f.confidence,severityChanged:false,confidenceChanged:false});
  const summary=Object.fromEntries(["NEW","PERSISTING","REGRESSED","RESOLVED","UNKNOWN"].map(s=>[s,changes.filter(c=>c.state===s).length]));
  return {previousScanId:previous.id,currentScanId:current.id,previousCommit:previous.commitSha,currentCommit:current.commitSha,fullyComparable:previous.status==="COMPLETED"&&current.status==="COMPLETED"&&previous.coverageComplete&&current.coverageComplete&&previous.scannerVersion===current.scannerVersion&&JSON.stringify(previous.enabledRules)===JSON.stringify(current.enabledRules),coverage:{previous:{inspected:previous.filesInspected,eligible:previous.filesEligible,complete:previous.coverageComplete},current:{inspected:current.filesInspected,eligible:current.filesEligible,complete:current.coverageComplete}},limitations:"Absence is resolved only at a different commit with matching scanner/rules and inspected file coverage (or a complete eligible tree). Failed, historical, changed-rule or uncovered files stay UNKNOWN. Detector absence does not establish general repository security.",summary,changes};
}
export async function persistIntelligence(tx:Tx,scan:any,findings:Finding[],coverage:{inspectedPaths:string[];enabledRules:string[];coverageComplete:boolean}) {
  const normalized=normalizeFindings(findings);
  const groups=new Map<string,number>();for(const f of normalized){const k=f.ruleId+":"+f.filePath;groups.set(k,(groups.get(k)??0)+1);}
  for(const f of normalized) {
    const issue=await ensureIssue(tx,f,scan,groups.get(f.ruleId+":"+f.filePath)===1),regressed=!!issue.absentSinceScanId;
    const wasFixed=regressed&&issue.classification==="FIXED";
    await tx.findingIssue.update({where:{id:issue.id},data:{lastScanId:scan.id,lastCommit:scan.commitSha,lastSeenAt:new Date(),absentSinceScanId:null,...(wasFixed&&{classification:"NEEDS_REVIEW",classificationReason:"Finding reappeared after verified detector absence; review the regression."})}});
    if(wasFixed&&issue.reportId)await tx.bugReport.update({where:{id:issue.reportId},data:{status:"OPEN"}});
    await tx.scanFinding.create({data:{...f,scanId:scan.id,issueId:issue.id,changeType:regressed?"REGRESSED":issue.firstScanId===scan.id?"NEW":"PERSISTING"}});
  }
  const absent=await tx.findingIssue.findMany({where:{repositoryId:scan.repositoryId,lastScanId:{not:scan.id},absentSinceScanId:null}});
  const observed=await tx.repositoryScan.findMany({where:{id:{in:[...new Set(absent.map(i=>i.lastScanId))]}}});
  const byId=new Map(observed.map(s=>[s.id,s]));
  {
    for(const issue of absent)if(byId.has(issue.lastScanId)&&coverage.enabledRules.includes(issue.ruleId)&&comparableFile(byId.get(issue.lastScanId),{...scan,...coverage,status:"COMPLETED"},issue.filePath)) {
      const fixed=issue.classification==="CONFIRMED";
      await tx.findingIssue.update({where:{id:issue.id},data:{absentSinceScanId:scan.id,...(fixed&&{classification:"FIXED",classificationReason:`Reviewed finding absent in covered file at commit ${scan.commitSha}; scanner ${scan.scannerVersion}.`})}});
      await tx.repositoryAudit.create({data:{repositoryId:scan.repositoryId,issueId:issue.id,action:"VERIFIED_ABSENCE",reason:"Matching scanner/rules and a different commit with adequate file coverage.",details:{scanId:scan.id,commitSha:scan.commitSha}}});
      if(fixed&&issue.reportId)await tx.bugReport.update({where:{id:issue.reportId},data:{status:"RESOLVED"}});
    }
  }
  return normalized.length;
}
export function safeReason(value:unknown) {return typeof value==="string"?maskSecrets(value.trim()).slice(0,2000):"";}
