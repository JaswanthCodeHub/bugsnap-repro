import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { PrismaClient, Prisma } from "../generated/prisma/client.js";
import { scanConfig, type ScanConfig } from "./config.js";
import { GithubService, parseGithubUrl, RepositoryError } from "./github.js";
import { DependencyScanner } from "./dependencies.js";
import { maskSecrets } from "./analysis.js";
import { ScanWorker } from "./worker.js";
import { configuredExplanationProvider, type ExplanationProvider } from "./explanations.js";
import { intelligenceRoutes } from "./intelligence-routes.js";
import { decorateFinding, ensureIssue } from "./intelligence.js";
import { remediationFor } from "./remediation.js";
import { RULES } from "./rules.js";
export type RepositoryOptions = {github?:GithubService; dependencies?:DependencyScanner; limits?:ScanConfig; explanationProvider?:ExplanationProvider};
export function repositoryRoutes(app:FastifyInstance,db:PrismaClient,authenticate:(req:FastifyRequest,reply:FastifyReply)=>Promise<void>,options:RepositoryOptions={}) {
  const limits=options.limits??scanConfig(), github=options.github??new GithubService();
  const provider=options.explanationProvider??configuredExplanationProvider();
  const worker=new ScanWorker(db,github,options.dependencies??new DependencyScanner(),limits);
  app.addHook("onReady",async()=>{worker.start();});
  app.addHook("onClose",async()=>{await worker.close();});
  const auth={onRequest:authenticate};
  async function access(projectId:string,userId:string,manage=false) {
    const project=await db.project.findFirst({where:{id:projectId,workspace:{memberships:{some:{userId,...(manage&&{role:{in:["OWNER","ADMIN"] as ("OWNER"|"ADMIN")[]}})}}}}});
    if(!project)throw new RepositoryError("Project not found or access denied.",404);
    return project;
  }
  async function repository(id:string,userId:string,manage=false) {
    const repo=await db.repository.findUnique({where:{id}});
    if(!repo)throw new RepositoryError("Repository not found.",404);
    await access(repo.projectId,userId,manage);return repo;
  }
  async function scan(id:string,userId:string) {
    const value=await db.repositoryScan.findUnique({where:{id},include:{repository:true}});
    if(!value)throw new RepositoryError("Scan not found.",404);
    await access(value.repository.projectId,userId);return value;
  }
  async function finding(id:string,userId:string,manage=false) {
    const value=await db.scanFinding.findUnique({where:{id},include:{issue:true,scan:{include:{repository:true}}}});
    if(!value)throw new RepositoryError("Finding not found.",404);
    await access(value.scan.repository.projectId,userId,manage);return value;
  }
  intelligenceRoutes(app,db,authenticate,access,repository,finding,provider);
  app.post<{Params:{projectId:string};Body:{url:unknown}}>("/projects/:projectId/repositories",{...auth,config:{rateLimit:{max:10,timeWindow:"1 minute"}}},async(req,reply)=>{
    const project=await access(req.params.projectId,req.user.sub,true);
    const parsed=parseGithubUrl(req.body.url);
    const raw=await github.metadata(parsed);
    const meta={...raw,description:raw.description?maskSecrets(raw.description):null,language:raw.language?maskSecrets(raw.language):null};
    const repo=await db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${project.workspaceId}))`;
      if(await tx.repository.count({where:{project:{workspaceId:project.workspaceId}}})>=limits.maxRepositories)throw new RepositoryError("Workspace repository limit reached.",409);
      return tx.repository.create({data:{...meta,projectId:project.id}});
    });
    return reply.code(201).send(repo);
  });
  app.get<{Params:{projectId:string}}>("/projects/:projectId/repositories",auth,async req=>{
    await access(req.params.projectId,req.user.sub);
    return {repositories:await db.repository.findMany({where:{projectId:req.params.projectId},orderBy:{createdAt:"desc"},include:{scans:{orderBy:{createdAt:"desc"},take:1}}})};
  });
  app.get<{Params:{repositoryId:string}}>("/repositories/:repositoryId",auth,req=>repository(req.params.repositoryId,req.user.sub));
  app.delete<{Params:{repositoryId:string}}>("/repositories/:repositoryId",auth,async req=>{
    const repo=await repository(req.params.repositoryId,req.user.sub,true);
    const project=await access(repo.projectId,req.user.sub,true);
    await db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${project.workspaceId}))`;
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(936481)`;
      if(await tx.repositoryScan.count({where:{repositoryId:repo.id,status:{in:["QUEUED","RUNNING"]}}}))throw new RepositoryError("Wait for the active scan before disconnecting.",409);
      await tx.repository.delete({where:{id:repo.id}});
    });return {message:"Repository disconnected. Scan history removed; converted reports retained."};
  });
  app.post<{Params:{repositoryId:string}}>("/repositories/:repositoryId/scans",{...auth,config:{rateLimit:{hook:"preHandler",max:5,timeWindow:"1 minute",keyGenerator:req=>req.user.sub}}},async(req,reply)=>{
    const repo=await repository(req.params.repositoryId,req.user.sub,true);
    const project=await access(repo.projectId,req.user.sub,true);
    const created=await db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${project.workspaceId}))`;
      if(await tx.repositoryScan.count({where:{repositoryId:repo.id,status:{in:["QUEUED","RUNNING"]}}}))throw new RepositoryError("A scan is already queued or running.",409);
      const month=new Date();month.setUTCDate(1);month.setUTCHours(0,0,0,0);
      if(await tx.repositoryScan.count({where:{repository:{project:{workspaceId:project.workspaceId}},createdAt:{gte:month}}})>=limits.monthlyScans)throw new RepositoryError("Workspace monthly scan limit reached.",429);
      return tx.repositoryScan.create({data:{repositoryId:repo.id}});
    });
    worker.kick();return reply.code(202).send(created);
  });
  const pagination=(query:{page?:string;pageSize?:string})=>{
    const page=Number(query.page??1),pageSize=Number(query.pageSize??25);
    if(!Number.isInteger(page)||page<1||page>10000||!Number.isInteger(pageSize)||pageSize<1||pageSize>100)throw new RepositoryError("Invalid pagination.");
    return {page,pageSize,skip:(page-1)*pageSize};
  };
  app.get<{Params:{repositoryId:string};Querystring:{page?:string;pageSize?:string}}>("/repositories/:repositoryId/scans",auth,async req=>{
    await repository(req.params.repositoryId,req.user.sub);const {page,pageSize,skip}=pagination(req.query);
    const where={repositoryId:req.params.repositoryId};
    const [scans,total]=await Promise.all([db.repositoryScan.findMany({where,orderBy:{createdAt:"desc"},skip,take:pageSize}),db.repositoryScan.count({where})]);return {scans,total,page,pageSize};
  });
  app.get<{Params:{scanId:string}}>("/scans/:scanId",auth,req=>scan(req.params.scanId,req.user.sub));
  app.get<{Params:{scanId:string};Querystring:{page?:string;pageSize?:string;severity?:string;status?:string;q?:string;sort?:string;classification?:string;confidence?:string;filePath?:string;ruleId?:string;suppressed?:string}}>("/scans/:scanId/findings",auth,async req=>{
    await scan(req.params.scanId,req.user.sub);const {page,pageSize,skip}=pagination(req.query);
    const {severity,status,q,sort}=req.query;
    if(q!==undefined && typeof q!=="string")throw new RepositoryError("Invalid findings query.");
    if(severity&&!(["LOW","MEDIUM","HIGH","CRITICAL"]).includes(severity) || status&&!(["OPEN","RESOLVED","DISMISSED","REPORTED"]).includes(status) || q&&q.length>200 || sort&&!(["severity","file"]).includes(sort))throw new RepositoryError("Invalid findings filter.");
    const extra=req.query;
    if(Object.values(extra).some(v=>typeof v!=="string")||extra.classification&&!["CONFIRMED","FALSE_POSITIVE","NEEDS_REVIEW","ACCEPTED_RISK","FIXED"].includes(extra.classification)||extra.confidence&&!["HIGH","MEDIUM","LOW"].includes(extra.confidence)||extra.ruleId&&!RULES.some(r=>r.id===extra.ruleId)||extra.filePath&&extra.filePath.length>400||extra.suppressed&&!["true","false"].includes(extra.suppressed))throw new RepositoryError("Invalid finding intelligence filter.");
    const rows=(await db.scanFinding.findMany({where:{scanId:req.params.scanId},include:{issue:true},take:2000})).map(decorateFinding);
    const counts=(key:string)=>Object.entries(rows.reduce((a:any,f:any)=>{a[f[key]]=(a[f[key]]??0)+1;return a;},{})).map(([value,count])=>({value,count}));
    const summary=counts("severity").map(row=>({severity:row.value,_count:row.count}));
    const selected=rows.filter(f=>(!severity||f.severity===severity)&&(!status||f.status===status)&&(!q||`${f.title} ${f.filePath}`.toLowerCase().includes(q.toLowerCase()))&&(!extra.classification||f.classification===extra.classification)&&(!extra.confidence||f.confidence===extra.confidence)&&(!extra.ruleId||f.ruleId===extra.ruleId)&&(!extra.filePath||f.filePath.includes(extra.filePath))&&(!extra.suppressed||f.suppressed===(extra.suppressed==="true")));
    const rank:Record<string,number>={LOW:0,MEDIUM:1,HIGH:2,CRITICAL:3};selected.sort((a,b)=>sort==="file"?a.filePath.localeCompare(b.filePath)||a.startLine-b.startLine:rank[b.severity]-rank[a.severity]||a.id.localeCompare(b.id));
    return {findings:selected.slice(skip,skip+pageSize),total:selected.length,page,pageSize,summary,analytics:{total:rows.length,classifications:counts("classification"),confidence:counts("confidence"),categories:counts("category"),suppressed:rows.filter(f=>f.suppressed).length}};
  });
  app.get<{Params:{findingId:string}}>("/findings/:findingId",auth,async req=>{const row=decorateFinding(await finding(req.params.findingId,req.user.sub));return {...row,remediation:remediationFor(row),ai:{available:!!provider,reason:provider?"Optional AI explanation is available on request; generated advice is not verified evidence.":"No AI provider configured. Rule explanations and remediation are available."}};});
  app.patch<{Params:{findingId:string};Body:{status:string}}>("/findings/:findingId/status",auth,async req=>{
    const row=await finding(req.params.findingId,req.user.sub,true);
    if(!["OPEN","RESOLVED","DISMISSED"].includes(req.body.status))throw new RepositoryError("Choose OPEN, RESOLVED or DISMISSED.");
    return db.scanFinding.update({where:{id:row.id},data:{status:req.body.status as "OPEN"|"RESOLVED"|"DISMISSED"}});
  });
  app.post<{Params:{findingId:string};Body:{reviewed?:boolean}}>("/findings/:findingId/create-report",auth,async(req,reply)=>{
    const row=await finding(req.params.findingId,req.user.sub);
    const result=await db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${row.scan.repositoryId}))`;
      const current=await tx.scanFinding.findUniqueOrThrow({where:{id:row.id}});
      const issue=await ensureIssue(tx,current,row.scan);
      if(current.reportId||issue.reportId)return {report:await tx.bugReport.findUniqueOrThrow({where:{id:current.reportId??issue.reportId!}}),created:false};
      if(req.body.reviewed!==true)throw new RepositoryError("Review this finding and explicitly confirm report creation.",400);
      if(issue.classification==="FALSE_POSITIVE"||issue.classification==="FIXED")throw new RepositoryError("This classification does not require a new Bug Report.",409);
      const {repository:repo}=row.scan;
      const pageUrl=`${repo.url}/blob/${row.scan.commitSha}/${row.filePath.split("/").map(encodeURIComponent).join("/")}#L${row.startLine}`;
      const report=await tx.bugReport.create({data:{projectId:repo.projectId,title:row.title,severity:row.severity,pageUrl,
        description:[row.description,`Repository: ${repo.owner}/${repo.name}\nURL: ${repo.url}\nBranch: ${repo.branch}\nCommit: ${row.scan.commitSha}\nScan: ${row.scan.id}\nFinding: ${row.id}\nIssue: ${issue.id}\nFile: ${row.filePath}:${row.startLine}-${row.endLine}\nRule: ${row.ruleId}\nSeverity: ${row.severity}\nConfidence: ${row.confidence}\nClassification: ${issue.classification}\nReviewed by: ${req.user.sub}`,row.evidence,`Suggested fix: ${row.suggestedFix}`,"Verify a reviewed manual change through focused tests and a comparable rescan. This report does not independently confirm exploitability."].join("\n\n")}});
      await tx.findingIssue.update({where:{id:issue.id},data:{reportId:report.id}});
      await tx.repositoryAudit.create({data:{repositoryId:repo.id,issueId:issue.id,actorId:req.user.sub,action:"CREATE_REPORT",reason:"User explicitly reviewed this potential finding and requested tracking.",details:{reportId:report.id,findingId:row.id}}});
      await tx.scanFinding.update({where:{id:row.id},data:{reportId:report.id,status:"REPORTED"}});
      return {report,created:true};
    });return reply.code(result.created?201:200).send(result.report);
  });
}
