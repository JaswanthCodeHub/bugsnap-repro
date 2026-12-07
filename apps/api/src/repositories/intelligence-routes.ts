import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { PrismaClient } from "../generated/prisma/client.js";
import { RULES, enabledRuleIds } from "./rules.js";
import { classifications } from "./detection.js";
import { compareScans, decorateFinding, ensureIssue, safeReason } from "./intelligence.js";
import { explainSafely, type ExplanationProvider } from "./explanations.js";
import { RepositoryError } from "./github.js";
import { maskSecrets } from "./analysis.js";
export function intelligenceRoutes(app:FastifyInstance,db:PrismaClient,authenticate:(req:FastifyRequest,reply:FastifyReply)=>Promise<void>,access:(projectId:string,userId:string,manage?:boolean)=>Promise<any>,repository:(id:string,userId:string,manage?:boolean)=>Promise<any>,finding:(id:string,userId:string,manage?:boolean)=>Promise<any>,provider?:ExplanationProvider) {
  const auth={onRequest:authenticate};
  app.get<{Params:{workspaceId:string}}>("/workspaces/:workspaceId/finding-overview",auth,async req=>{
    if(!await db.membership.findFirst({where:{workspaceId:req.params.workspaceId,userId:req.user.sub}}))throw new RepositoryError("Workspace not found or access denied.",404);
    const where={project:{workspaceId:req.params.workspaceId}};
    const [repositories,repositoryTotal,fixedIssues]=await Promise.all([
      db.repository.findMany({where,take:100,orderBy:{createdAt:"desc"},include:{scans:{orderBy:{createdAt:"desc"},take:1,include:{findings:{include:{issue:true},take:2000}}}}}),
      db.repository.count({where}),db.findingIssue.count({where:{repository:where,classification:"FIXED"}})]);
    const rows=repositories.flatMap(repo=>repo.scans[0]?.status==="COMPLETED"?repo.scans[0].findings.map(decorateFinding):[]);
    const count=(field:string)=>Object.entries(rows.reduce((acc:Record<string,number>,row:any)=>{acc[row[field]]=(acc[row[field]]??0)+1;return acc;},{})).map(([value,total])=>({value,total}));
    const snapshots=repositories.map(repo=>{const scan=repo.scans[0];return {repositoryId:repo.id,projectId:repo.projectId,name:`${repo.owner}/${repo.name}`,scanId:scan?.id??null,status:scan?.status??"NOT_SCANNED",commitSha:scan?.commitSha??null,findings:scan?.status==="COMPLETED"?scan.findings.length:null,filesInspected:scan?.filesInspected??null,filesEligible:scan?.filesEligible??null,coverageComplete:scan?.coverageComplete??false};});
    return {repositoryTotal,repositories:snapshots,limited:repositoryTotal>repositories.length,totalFindings:rows.length,uniqueIssues:new Set(rows.map(f=>f.issueId??f.fingerprint??f.id)).size,fixedIssues,suppressed:rows.filter(f=>f.suppressed).length,classifications:count("classification"),confidence:count("confidence"),severity:count("severity"),unavailableRepositories:snapshots.filter(r=>r.status!=="COMPLETED").length,coverageComplete:repositoryTotal>0&&repositoryTotal===repositories.length&&snapshots.every(r=>r.status==="COMPLETED"&&r.coverageComplete),notice:"Counts describe latest completed snapshots only when the latest scan succeeded. Failed, pending and unscanned repositories have unavailable counts; partial scans do not establish repository security."};
  });
  const reason=(value:unknown)=>{if(typeof value!=="string"||value.trim().length<5||value.length>2000)throw new RepositoryError("Provide a review reason containing 5–2000 characters.");return safeReason(value);};
  app.get<{Params:{repositoryId:string}}>("/repositories/:repositoryId/rules",auth,async req=>{
    const repo=await repository(req.params.repositoryId,req.user.sub);const enabled=enabledRuleIds(repo.ruleOverrides);
    return {rules:RULES.map(({before,after,...rule})=>({...rule,enabled:enabled.includes(rule.id)}))};
  });
  app.put<{Params:{repositoryId:string};Body:{rules:Record<string,boolean>;reason:string}}>("/repositories/:repositoryId/rules",auth,async req=>{
    const repo=await repository(req.params.repositoryId,req.user.sub,true),note=reason(req.body?.reason),rules=req.body?.rules;
    if(!rules||typeof rules!=="object"||Array.isArray(rules)||Object.entries(rules).some(([id,v])=>typeof v!=="boolean"||!RULES.some(r=>r.id===id&&r.configurable)))throw new RepositoryError("Only configurable registered rules accept boolean overrides. Credential checks remain enabled.");
    return db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${repo.id}))`;
      const current=await tx.repository.findUniqueOrThrow({where:{id:repo.id}});
      const next={...(current.ruleOverrides as Record<string,boolean>??{}),...rules};
      await tx.repository.update({where:{id:repo.id},data:{ruleOverrides:next}});
      await tx.repositoryAudit.create({data:{repositoryId:repo.id,actorId:req.user.sub,action:"RULE_CONFIG",reason:note,details:next}});
      return {enabledRules:enabledRuleIds(next),message:"Rule changes apply to future scans and are visible in coverage metadata."};
    });
  });
  app.post<{Params:{findingId:string};Body:{classification:string;reason:string}}>("/findings/:findingId/review",auth,async req=>{
    const row=await finding(req.params.findingId,req.user.sub,true),note=reason(req.body.reason);
    if(req.body.classification==="FIXED")throw new RepositoryError("FIXED requires verified absence in a comparable rescan at a different commit.",409);
    if(!classifications.includes(req.body.classification as any))throw new RepositoryError("Invalid classification.");
    return db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${row.scan.repositoryId}))`;
      const issue=await ensureIssue(tx,row,row.scan);
      await tx.findingIssue.update({where:{id:issue.id},data:{classification:req.body.classification as any,classificationReason:note}});
      await tx.repositoryAudit.create({data:{repositoryId:row.scan.repositoryId,issueId:issue.id,actorId:req.user.sub,action:"CLASSIFY",reason:note,details:{from:issue.classification,to:req.body.classification,findingId:row.id}}});
      return decorateFinding(await tx.scanFinding.findUniqueOrThrow({where:{id:row.id},include:{issue:true}}));
    });
  });
  app.post<{Params:{findingId:string};Body:{suppressed:boolean;reason:string;expiresAt?:string}}>("/findings/:findingId/suppression",auth,async req=>{
    const row=await finding(req.params.findingId,req.user.sub,true),note=reason(req.body.reason);
    const expiry=req.body.expiresAt?new Date(req.body.expiresAt):null;
    if(typeof req.body.suppressed!=="boolean"||expiry&&(!Number.isFinite(expiry.getTime())||expiry.getTime()<=Date.now()||expiry.getTime()>Date.now()+366*86400_000))throw new RepositoryError("Use a boolean suppression state and an optional future expiry within one year.");
    return db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${row.scan.repositoryId}))`;
      const issue=await ensureIssue(tx,row,row.scan);
      await tx.findingIssue.update({where:{id:issue.id},data:{suppressed:req.body.suppressed,suppressionReason:req.body.suppressed?note:null,suppressedBy:req.body.suppressed?req.user.sub:null,suppressedAt:req.body.suppressed?new Date():null,suppressionExpiresAt:req.body.suppressed?expiry:null}});
      await tx.repositoryAudit.create({data:{repositoryId:row.scan.repositoryId,issueId:issue.id,actorId:req.user.sub,action:req.body.suppressed?"SUPPRESS":"UNSUPPRESS",reason:note,details:{expiresAt:expiry?.toISOString()??null}}});return {message:"Suppression review recorded; history and findings retained."};
    });
  });
  app.post<{Params:{findingId:string};Body:{decision:string;reason:string}}>("/findings/:findingId/remediation/review",auth,async req=>{
    const row=await finding(req.params.findingId,req.user.sub,true),note=reason(req.body.reason);
    if(!["ACCEPTED","REJECTED","FIX_REQUESTED"].includes(req.body.decision))throw new RepositoryError("Invalid remediation review decision.");
    return db.$transaction(async tx=>{await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${row.scan.repositoryId}))`;const issue=await ensureIssue(tx,row,row.scan);await tx.repositoryAudit.create({data:{repositoryId:row.scan.repositoryId,issueId:issue.id,actorId:req.user.sub,action:`REMEDIATION_${req.body.decision}`,reason:note}});return {message:req.body.decision==="FIX_REQUESTED"?"Fix recorded for verification. Run a comparable scan of a different commit; classification is not marked FIXED yet.":"Remediation review recorded. No repository changes made."};});
  });
  const explanationCache=new Map<string,{expires:number;result:Awaited<ReturnType<typeof explainSafely>>}>();
  const pending=new Map<string,Promise<Awaited<ReturnType<typeof explainSafely>>>>();
  app.post<{Params:{findingId:string}}>("/findings/:findingId/explanation",{...auth,config:{rateLimit:{hook:"preHandler",max:10,timeWindow:"1 minute",keyGenerator:req=>req.user.sub}}},async req=>{
    const row=decorateFinding(await finding(req.params.findingId,req.user.sub));
    const key=`${row.id}:${row.classification}`;const cached=explanationCache.get(key);
    if(cached&&cached.expires>Date.now())return cached.result;
    if(pending.has(key))return pending.get(key);
    if(pending.size>=2)throw new RepositoryError("AI explanation service is busy. Try again shortly.",503);
    const task=explainSafely(provider,row);pending.set(key,task);
    try{const result=await task;if(result.available){if(explanationCache.size>=100)explanationCache.delete(explanationCache.keys().next().value!);explanationCache.set(key,{expires:Date.now()+300_000,result});}return result;}finally{pending.delete(key);}
  });
  app.get<{Params:{findingId:string};Querystring:{page?:string}}>("/findings/:findingId/history",auth,async req=>{
    const row=await finding(req.params.findingId,req.user.sub),page=Number(req.query.page??1);
    if(!Number.isInteger(page)||page<1||page>10000)throw new RepositoryError("Invalid history page.");
    const where=row.issueId?{issueId:row.issueId}:{id:row.id};
    const [occurrences,audits,total,auditTotal]=await Promise.all([
      db.scanFinding.findMany({where,orderBy:{createdAt:"desc"},skip:(page-1)*25,take:25,select:{id:true,scanId:true,filePath:true,startLine:true,severity:true,confidence:true,createdAt:true,scan:{select:{commitSha:true,scannerVersion:true,status:true}}}}),
      db.repositoryAudit.findMany({where:{repositoryId:row.scan.repositoryId,...(row.issueId?{issueId:row.issueId}:{id:"no-legacy-audit"})},orderBy:{createdAt:"desc"},skip:(page-1)*25,take:25}),db.scanFinding.count({where}),
      row.issueId?db.repositoryAudit.count({where:{issueId:row.issueId}}):Promise.resolve(0)]);
    return {occurrences,audits,total,auditTotal,page,pageSize:25};
  });
  app.get<{Params:{repositoryId:string};Querystring:{from?:string;to?:string;page?:string}}>("/repositories/:repositoryId/compare",auth,async req=>{
    const repo=await repository(req.params.repositoryId,req.user.sub),page=Number(req.query.page??1);
    if(!Number.isInteger(page)||page<1||page>10000)throw new RepositoryError("Invalid comparison page.");
    const recent=await db.repositoryScan.findMany({where:{repositoryId:repo.id},orderBy:{createdAt:"desc"},take:2});
    const from=req.query.from??recent[1]?.id,to=req.query.to??recent[0]?.id;
    if(!from||!to)return {available:false,reason:"Run at least two scans to compare history."};
    const [older,newer]=await Promise.all([db.repositoryScan.findFirst({where:{id:from,repositoryId:repo.id}}),db.repositoryScan.findFirst({where:{id:to,repositoryId:repo.id}})]);
    if(!older||!newer)throw new RepositoryError("Scan not found in this repository.",404);
    if(older.id===newer.id||older.createdAt>newer.createdAt)throw new RepositoryError("Select an earlier and a later scan.");
    const [oldRows,newRows]=await Promise.all([db.scanFinding.findMany({where:{scanId:older.id},take:2000}),db.scanFinding.findMany({where:{scanId:newer.id},take:2000})]);
    const comparison=compareScans(older,newer,oldRows,newRows);
    return {available:true,...comparison,total:comparison.changes.length,page,pageSize:25,changes:comparison.changes.slice((page-1)*25,page*25)};
  });
  app.get<{Params:{reportId:string}}>("/reports/:reportId/finding-context",auth,async req=>{
    const report=await db.bugReport.findUnique({where:{id:req.params.reportId},include:{finding:true,issue:true}});
    if(!report)throw new RepositoryError("Report not found.",404);const project=await access(report.projectId,req.user.sub);
    const latest=report.issue?await db.scanFinding.findFirst({where:{issueId:report.issue.id},orderBy:{createdAt:"desc"}}):report.finding;
    const memberships=await db.membership.findMany({where:{workspaceId:project.workspaceId},select:{userId:true,user:{select:{name:true,email:true}}}});
    return {findingId:latest?.id??null,issueId:report.issue?.id??report.finding?.issueId??null,assignees:memberships};
  });
  app.patch<{Params:{reportId:string};Body:{assigneeId?:string|null;resolutionNotes?:string}}>("/reports/:reportId/triage",auth,async req=>{
    const report=await db.bugReport.findUnique({where:{id:req.params.reportId}});if(!report)throw new RepositoryError("Report not found.",404);
    const project=await access(report.projectId,req.user.sub,true),{assigneeId,resolutionNotes}=req.body;
    if(assigneeId!==undefined&&assigneeId!==null&&typeof assigneeId!=="string"||resolutionNotes!==undefined&&(typeof resolutionNotes!=="string"||resolutionNotes.length>4000))throw new RepositoryError("Invalid assignee or resolution notes.");
    if(assigneeId&&!await db.membership.findFirst({where:{workspaceId:project.workspaceId,userId:assigneeId}}))throw new RepositoryError("Assignee must belong to this workspace.",400);
    return db.bugReport.update({where:{id:report.id},data:{...(assigneeId!==undefined&&{assigneeId:assigneeId||null}),...(resolutionNotes!==undefined&&{resolutionNotes:maskSecrets(resolutionNotes.trim()).slice(0,4000)})}});
  });
}
