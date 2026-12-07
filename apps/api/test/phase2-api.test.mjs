import {randomBytes,randomUUID} from "node:crypto";
import {buildApp} from "../src/app.ts";
import {createPrisma} from "../src/lib/prisma.ts";
import {testDatabaseUrl} from "./database-url.mjs";
import {GithubService} from "../src/repositories/github.ts";
import {scanConfig} from "../src/repositories/config.ts";
import {persistIntelligence} from "../src/repositories/intelligence.ts";
import {analyzeSource,SCANNER_VERSION} from "../src/repositories/analysis.ts";
import {enabledRuleIds} from "../src/repositories/rules.ts";
const db=createPrisma(testDatabaseUrl()),run=randomUUID(),users=[];
let owner,member,outsider,workspace,project,repo,first,second,third,fourth,finding,report;
let version=1,source="eval(input);",ip=0;
const sha=n=>n.toString(16).padStart(40,"0");
const github=new GithubService(async url=>{
 if(url.includes('/commits/'))return Response.json({sha:sha(version)});
 if(url.includes('/git/trees/'))return Response.json({truncated:false,tree:[{path:"src/index.js",type:"blob",mode:"100644",size:source.length,sha:sha(version*2+20)},{path:".env.example",type:"blob",mode:"100644",size:18,sha:sha(version*2+21)}]});
 if(url.includes('/git/blobs/'))return Response.json({encoding:"base64",content:Buffer.from(url.endsWith(sha(version*2+20))?source:"PASSWORD=CHANGE_ME").toString('base64')});
 return Response.json({private:false,default_branch:"main",description:"Phase 2 fixture",language:"JavaScript"});
},"");
const provider={explain:async f=>({summary:"Potential issue",issue:"Dynamic evaluation",detection:f.evidence,impact:"Untrusted data could be evaluated if reachable.",fix:"Replace dynamic evaluation.",verification:"Inspect source and run focused tests.",scenario:"Conditional on untrusted input reaching this call.",uncertainty:"No source or data flow was supplied."})};
const app=buildApp(db,randomBytes(32).toString('hex'),undefined,{github,limits:{...scanConfig(),maxFiles:3},explanationProvider:provider});
async function request(method,url,status,payload,actor=owner){const response=await app.inject({method,url,payload,headers:actor?{authorization:`Bearer ${actor.accessToken}`}:{},remoteAddress:`198.51.100.${++ip%250+1}`});expect(response.statusCode,`${method} ${url}: ${response.body}`).toBe(status);return response.json();}
async function scan(){let row=await request('POST',`/repositories/${repo.id}/scans`,202,{});for(let i=0;i<250;i++){row=await request('GET',`/scans/${row.id}`,200);if(['COMPLETED','FAILED'].includes(row.status))break;await new Promise(r=>setTimeout(r,20));}expect(row.status,row.error).toBe('COMPLETED');return row;}
beforeAll(async()=>{
 expect(await db.$queryRaw`SELECT current_database() AS db,current_user AS role`).toEqual([{db:'bugsnap_test',role:'bugsnap_test'}]);
 for(const name of ['owner','member','outsider'])users.push(await request('POST','/auth/register',201,{email:`phase2-${name}-${run}@example.test`,password:randomBytes(18).toString('hex')},null));
 [owner,member,outsider]=users;({workspace}=await request('POST','/workspaces',201,{name:'Intelligence fixture',slug:run}));
 await request('POST',`/workspaces/${workspace.id}/members`,201,{email:member.user.email});
 project=await request('POST','/projects',201,{workspaceId:workspace.id,name:'Intelligence',slug:'intelligence'});
 repo=await request('POST',`/projects/${project.id}/repositories`,201,{url:'https://github.com/phase2/fixture'});
});
afterAll(async()=>{try{await app.close();}finally{const cleanup=createPrisma(testDatabaseUrl());try{await cleanup.workspace.deleteMany({where:{createdById:{in:users.map(u=>u.user.id)}}});await cleanup.user.deleteMany({where:{id:{in:users.map(u=>u.user.id)}}});}finally{await cleanup.$disconnect();}}});
it('scans placeholders without exposing values and persists contextual finding intelligence',async()=>{
 first=await scan();expect(first).toMatchObject({totalFindings:1,placeholderCount:1,coverageComplete:true,scannerVersion:SCANNER_VERSION});
 expect(first.inspectedPaths).toEqual(expect.arrayContaining(['src/index.js','.env.example']));
 const rows=await request('GET',`/scans/${first.id}/findings`,200);finding=rows.findings[0];expect(finding).toMatchObject({classification:'NEEDS_REVIEW',category:'INJECTION',evidenceQuality:'AST_CALL'});expect(finding.issueId).toBeTruthy();expect(rows.analytics.total).toBe(1);
});
it('returns safe remediation and genuine provider advice without changing classification',async()=>{
 const detail=await request('GET',`/findings/${finding.id}`,200);expect(detail.remediation).toMatchObject({applicablePatch:false,sourceContextAvailable:false});
 const ai=await request('POST',`/findings/${finding.id}/explanation`,200,{});expect(ai).toMatchObject({available:true,generated:true,verified:false});
 expect((await request('GET',`/findings/${finding.id}`,200)).classification).toBe('NEEDS_REVIEW');
});
it('protects intelligence, rule and history routes with workspace authorization',async()=>{
 for(const path of [`/findings/${finding.id}`,`/findings/${finding.id}/history`,`/repositories/${repo.id}/rules`,`/repositories/${repo.id}/compare`])await request('GET',path,404,undefined,outsider);
 await request('POST',`/findings/${finding.id}/review`,404,{classification:'CONFIRMED',reason:'Reviewed inputs'},member);
 await request('POST',`/findings/${finding.id}/explanation`,404,{},outsider);
});
it('requires a review reason and prevents manual unverified FIXED classification',async()=>{
 await request('POST',`/findings/${finding.id}/review`,400,{classification:'FALSE_POSITIVE',reason:'x'});
 await request('POST',`/findings/${finding.id}/review`,409,{classification:'FIXED',reason:'I edited the source'});
 await request('POST',`/findings/${finding.id}/review`,200,{classification:'FALSE_POSITIVE',reason:'Reviewed fixture input; example-only path.'});
 const filtered=await request('GET',`/scans/${first.id}/findings?classification=FALSE_POSITIVE&confidence=MEDIUM&ruleId=JS-DYNAMIC-EVAL&filePath=src/`,200);expect(filtered.total).toBe(1);
 await request('POST',`/findings/${finding.id}/create-report`,409,{reviewed:true});
});
it('records reversible suppression with actor, reason and optional expiry',async()=>{
 await request('POST',`/findings/${finding.id}/suppression`,400,{suppressed:true,reason:'Reviewed fixture',expiresAt:'invalid'});
 await request('POST',`/findings/${finding.id}/suppression`,200,{suppressed:true,reason:'Known fixture; review next week',expiresAt:new Date(Date.now()+86400_000).toISOString()});
 expect((await request('GET',`/findings/${finding.id}`,200)).suppressed).toBe(true);
 await request('POST',`/findings/${finding.id}/suppression`,200,{suppressed:false,reason:'Reopen this fixture for review'});
 expect((await request('GET',`/findings/${finding.id}`,200)).suppressed).toBe(false);
 const history=await request('GET',`/findings/${finding.id}/history`,200);expect(history.audits.some(a=>a.action==='SUPPRESS'&&a.actorId===owner.user.id)).toBe(true);
});
it('records remediation decisions without changing a repository or asserting a fix',async()=>{
 const result=await request('POST',`/findings/${finding.id}/remediation/review`,200,{decision:'FIX_REQUESTED',reason:'Applied a change manually; requires a rescan'});expect(result.message).toContain('not marked FIXED');
 await request('POST',`/findings/${finding.id}/remediation/review`,200,{decision:'REJECTED',reason:'Illustrative replacement does not preserve behavior'});
 expect((await request('GET',`/findings/${finding.id}`,200)).classification).toBe('FALSE_POSITIVE');
});
it('creates reviewed reports with canonical identity, metadata, assignment and reverse links',async()=>{
 await request('POST',`/findings/${finding.id}/review`,200,{classification:'CONFIRMED',reason:'Human reviewed the controlled fixture and input flow'});
 await request('POST',`/findings/${finding.id}/create-report`,400,{});
 report=await request('POST',`/findings/${finding.id}/create-report`,201,{reviewed:true});
 expect(report.description).toContain(`Scan: ${first.id}`);expect(report.description).toContain('Classification: CONFIRMED');expect(report.description).toContain(finding.issueId);
 expect((await request('POST',`/findings/${finding.id}/create-report`,200,{reviewed:true})).id).toBe(report.id);
 const context=await request('GET',`/reports/${report.id}/finding-context`,200);expect(context.findingId).toBe(finding.id);
 await request('PATCH',`/reports/${report.id}/triage`,400,{assigneeId:outsider.user.id});
 await request('PATCH',`/reports/${report.id}/triage`,404,{assigneeId:member.user.id},member);
 await request('PATCH',`/reports/${report.id}/triage`,200,{assigneeId:member.user.id,resolutionNotes:'Reproduced against the fixture.'});
 expect(await request('GET',`/reports/${report.id}`,200)).toMatchObject({assigneeId:member.user.id,resolutionNotes:'Reproduced against the fixture.'});
});
it('keeps an issue and its report across line movement and repeated scans',async()=>{
 version=2;source='\n\n// moved\neval(input);';second=await scan();const rows=await request('GET',`/scans/${second.id}/findings`,200),current=rows.findings[0];
 expect(current).toMatchObject({issueId:finding.issueId,fingerprint:finding.fingerprint,reportId:report.id,classification:'CONFIRMED'});
 expect((await request('POST',`/findings/${current.id}/create-report`,200,{reviewed:true})).id).toBe(report.id);
 expect((await request('GET',`/findings/${current.id}/history`,200)).total).toBe(2);
 const comparison=await request('GET',`/repositories/${repo.id}/compare?from=${first.id}&to=${second.id}`,200);expect(comparison.summary.PERSISTING).toBe(1);
});
it('verifies detector absence at a different covered commit and resolves its reviewed report',async()=>{
 version=3;source='const safe = true;';third=await scan();expect(third.totalFindings).toBe(0);
 expect(await request('GET',`/findings/${finding.id}`,200)).toMatchObject({classification:'FIXED'});
 expect((await request('GET',`/reports/${report.id}`,200)).status).toBe('RESOLVED');
 const comparison=await request('GET',`/repositories/${repo.id}/compare?from=${second.id}&to=${third.id}`,200);expect(comparison.summary.RESOLVED).toBe(1);
});
it('tracks regression, preserves the original report and requires new review',async()=>{
 version=4;source='eval(input);';fourth=await scan();const current=(await request('GET',`/scans/${fourth.id}/findings`,200)).findings[0];
 expect(current).toMatchObject({issueId:finding.issueId,changeType:'REGRESSED',reportId:report.id,classification:'NEEDS_REVIEW'});expect((await request('GET',`/reports/${report.id}`,200)).status).toBe('OPEN');
 expect((await request('GET',`/repositories/${repo.id}/compare?from=${third.id}&to=${fourth.id}`,200)).summary.REGRESSED).toBe(1);
});
it('does not resolve findings when a completed partial scan did not cover their file',async()=>{
 const partial=await db.repositoryScan.create({data:{repositoryId:repo.id,status:'COMPLETED',commitSha:sha(8),scannerVersion:SCANNER_VERSION,coverageComplete:false,enabledRules:enabledRuleIds({}),filesEligible:10,filesInspected:0}});
 await db.$transaction(tx=>persistIntelligence(tx,partial,[],{coverageComplete:false,enabledRules:enabledRuleIds({}),inspectedPaths:[]}));
 expect((await request('GET',`/findings/${finding.id}`,200)).classification).toBe('NEEDS_REVIEW');
 const comparison=await request('GET',`/repositories/${repo.id}/compare?from=${fourth.id}&to=${partial.id}`,200);expect(comparison.summary).toMatchObject({RESOLVED:0,UNKNOWN:1});
});
it('audits explicit rule overrides, keeps credential checks and makes changed-rule absence unknown',async()=>{
 await request('PUT',`/repositories/${repo.id}/rules`,400,{rules:{'SECRET-CREDENTIAL':false},reason:'Must not disable credential checks'});
 await request('PUT',`/repositories/${repo.id}/rules`,404,{rules:{'JS-DYNAMIC-EVAL':false},reason:'Reviewed override'},member);
 await request('PUT',`/repositories/${repo.id}/rules`,200,{rules:{'JS-DYNAMIC-EVAL':false},reason:'Temporarily disable the reviewed dynamic-call detector'});
 version=5;const changed=await scan();expect(changed.totalFindings).toBe(0);expect(changed.warnings.join(' ')).toContain('Explicit rule overrides');
 expect((await request('GET',`/findings/${finding.id}`,200)).classification).toBe('NEEDS_REVIEW');
 expect((await request('GET',`/repositories/${repo.id}/compare?from=${fourth.id}&to=${changed.id}`,200)).summary.UNKNOWN).toBe(1);
});
it('adopts unambiguous legacy history without deleting a finding or duplicating its existing report',async()=>{
 const oldReport=await db.bugReport.create({data:{projectId:project.id,title:'Legacy reviewed issue',description:'Retain this report',pageUrl:'https://example.test/source'}});
 const legacyScan=await db.repositoryScan.create({data:{repositoryId:repo.id,status:'COMPLETED',commitSha:sha(20),scannerVersion:'1.0.0'}});
 const base={...analyzeSource('legacy.js','eval(input)')[0]};delete base.fingerprint;
 const legacy=await db.scanFinding.create({data:{...base,scanId:legacyScan.id,reportId:oldReport.id}});
 const newer=await db.repositoryScan.create({data:{repositoryId:repo.id,status:'COMPLETED',commitSha:sha(21),scannerVersion:SCANNER_VERSION}});
 await db.$transaction(tx=>persistIntelligence(tx,newer,analyzeSource('legacy.js','\neval(input)'),{coverageComplete:false,enabledRules:enabledRuleIds({}),inspectedPaths:['legacy.js']}));
 expect(await db.scanFinding.findUnique({where:{id:legacy.id}})).not.toBeNull();
 const current=await db.scanFinding.findFirst({where:{scanId:newer.id}});expect((await request('POST',`/findings/${current.id}/create-report`,200,{reviewed:true})).id).toBe(oldReport.id);
});
it('returns authorized latest-scan overview counts without double-counting repeated occurrences',async()=>{
 const overview=await request('GET',`/workspaces/${workspace.id}/finding-overview`,200);
 expect(overview.repositoryTotal).toBe(1);expect(overview.totalFindings).toBe(1);expect(overview.uniqueIssues).toBe(1);expect(overview.repositories[0].findings).toBe(1);
 await request('GET',`/workspaces/${workspace.id}/finding-overview`,404,undefined,outsider);
});
it('represents failed latest scans as unavailable rather than a clean zero-finding result',async()=>{
 await db.repositoryScan.create({data:{repositoryId:repo.id,status:'FAILED',commitSha:sha(50),error:'Controlled test failure'}});
 const overview=await request('GET',`/workspaces/${workspace.id}/finding-overview`,200);
 expect(overview.unavailableRepositories).toBe(1);expect(overview.repositories[0].findings).toBeNull();expect(overview.coverageComplete).toBe(false);expect(overview.notice).toContain('unavailable');
});
