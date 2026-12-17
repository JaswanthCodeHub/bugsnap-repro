import { createHash, randomBytes, randomUUID } from "node:crypto";
import { buildApp } from "../src/app.ts";
import { createPrisma } from "../src/lib/prisma.ts";
import { testDatabaseUrl } from "./database-url.mjs";
import { parseGithubUrl, eligiblePath, GithubService, boundedJson } from "../src/repositories/github.ts";
import { analyzeSource, dependencies, maskSecrets } from "../src/repositories/analysis.ts";
import { DependencyScanner } from "../src/repositories/dependencies.ts";
import { scanConfig } from "../src/repositories/config.ts";
import { validExplanation } from "../src/repositories/explanations.ts";

const commit="a".repeat(40),blob="b".repeat(40),run=randomUUID();
const credential="ghp_"+"z".repeat(36);
const source=`const password = "real-looking-password";\neval(input);\nelement.innerHTML = input;\nconst token = "${credential}";`;
let failure=false,requests=0,scanGate,networkFailure=false;
const github=new GithubService(async (url,options)=>{
  expect(url.startsWith("https://api.github.com/repos/")).toBe(true);
  expect(options.redirect).toBe("error");requests++;
  if(networkFailure) throw new Error(credential);
  if(failure)return Response.json({message:credential},{status:403});
  if(url.includes("/git/trees/")) return Response.json({truncated:false,tree:[
    {path:"src/index.ts",type:"blob",mode:"100644",size:Buffer.byteLength(source),sha:blob},
    {path:"node_modules/skip.js",type:"blob",mode:"100644",size:10,sha:blob},
    {path:"src/link.js",type:"blob",mode:"120000",size:10,sha:blob},
    {path:"huge.js",type:"blob",mode:"100644",size:9000000,sha:blob}
  ]});
  if(url.includes("/git/blobs/")){if(scanGate)await scanGate;return Response.json({encoding:"base64",content:Buffer.from(source).toString("base64")});}
  if(url.includes("/commits/"))return Response.json({sha:commit});
  return Response.json({private:false,visibility:"public",default_branch:"main",description:"QA fixture",language:"TypeScript"});
},"not-a-real-token");
const prisma=createPrisma(testDatabaseUrl());
let app;
let user,outsider,member,project,workspace,repo,scan,findings;
const accounts=[];
let address=0;
async function request(method,url,status,actor=user,payload,extra={}) {
  const response=await app.inject({method,url,payload,remoteAddress:`192.0.2.${++address}`,headers:actor?{authorization:`Bearer ${actor.accessToken}`}:{},...extra});
  expect(response.statusCode,`${method} ${url}: ${response.body}`).toBe(status);
  expect(response.body).not.toContain(credential);
  return response.json();
}
afterAll(async()=>{
  if(app) await app.close().catch(()=>{});
  if (accounts.length) {
    const cleanup=createPrisma(testDatabaseUrl());
    try {
      await cleanup.workspace.deleteMany({where:{createdById:{in:accounts.map(a=>a.user.id)}}});
      await cleanup.user.deleteMany({where:{id:{in:accounts.map(a=>a.user.id)}}});
    } finally { await cleanup.$disconnect(); }
  }
});

describe("core repository worker and routes",()=>{
beforeAll(async()=>{
  app=buildApp(prisma,randomBytes(32).toString("hex"),undefined,{github,limits:{...scanConfig(),maxFiles:3}});
  const [identity]=await prisma.$queryRaw`SELECT current_database() AS db, current_user AS role`;
  expect(identity).toEqual({db:"bugsnap_test",role:"bugsnap_test"});
  for(const label of ["owner","outsider","member"]) {
    const actor=await request("POST","/auth/register",201,null,{email:`repo-${label}-${run}@example.test`,password:randomBytes(16).toString("hex")});
    accounts.push(actor);if(label==="owner")user=actor;else if(label==="outsider")outsider=actor;else member=actor;
  }
  ({workspace}=await request("POST","/workspaces",201,user,{name:"Repository QA",slug:run}));
  await request("POST",`/workspaces/${workspace.id}/members`,201,user,{email:member.user.email});
  project=await request("POST","/projects",201,user,{workspaceId:workspace.id,name:"Analyzer",slug:"analyzer"});
});
afterAll(async()=>{
  if(app) { await app.close(); app=undefined; }
});

it.each(["https://github.com/org/repo","https://github.com/org/repo.git/","https://github.com/org/repo/tree/main"])("parses a public GitHub URL %s",url=>{expect(parseGithubUrl(url)).toMatchObject({owner:"org",name:"repo"});});
it.each(["http://github.com/a/b","https://evil.test/a/b","https://github.com.evil.test/a/b","https://user:pass@github.com/a/b","https://github.com/a/b?token=secret","https://github.com/a/b/tree/a/b","https://github.com/a/%2e%2e/b","https://github.com/a/b#hash","file:///etc/passwd","https://github.com/a/b/extra"])("rejects unsafe GitHub URL %s",url=>expect(()=>parseGithubUrl(url)).toThrow());
it.each(["node_modules/x.js","dist/a.ts","a/../x.js","/x.js","src\\x.js","image.png","generated/x.js","src/x.min.js"])("excludes unsupported or unsafe files %s",path=>expect(eligiblePath(path)).toBe(false));
it("allows supported source and manifests",()=>{for(const p of ["src/a.ts","package-lock.json","requirements.txt",".env.production"])expect(eligiblePath(p)).toBe(true);});
it("finds actual deterministic patterns and omits all source evidence",()=>{
  const rows=analyzeSource("a.ts",source);expect(rows.map(r=>r.ruleId)).toContain("JS-DYNAMIC-EVAL");
  expect(rows.map(r=>r.ruleId)).toContain("SECRET-CREDENTIAL");
  expect(JSON.stringify(rows)).not.toContain(credential);expect(JSON.stringify(rows)).not.toContain("real-looking-password");
  expect(rows.find(r=>r.ruleId==="JS-DYNAMIC-EVAL").startLine).toBe(2);
  expect(analyzeSource("a.ts",source,1)).toHaveLength(1);
});
it("masks recognized credentials and ignores comment-only dynamic execution",()=>{
  expect(maskSecrets(`const password = 'real-looking-password'; ${credential}`)).not.toContain(credential);
  expect(maskSecrets("postgres://user:pw@host")).toBe("postgres://[REDACTED]@host");
  expect(analyzeSource("a.js","// eval(input)\nconst okay = 1;")).toEqual([]);
});
it("detects unquoted environment credentials without retaining their values",()=>{
  const secret="private-local-fixture-value";
  for(const source of [`PASSWORD=${secret}`,`DATABASE_PASSWORD=${secret}`,`export API_KEY=${secret}`]) {
    const rows=analyzeSource(".env.production",source);
    expect(rows.some(row=>row.ruleId==="SECRET-CREDENTIAL")).toBe(true);
    expect(JSON.stringify(rows)).not.toContain(secret);
    expect(maskSecrets(source)).not.toContain(secret);
  }
  expect(analyzeSource(".env.example","PASSWORD=${DATABASE_PASSWORD}")).toEqual([]);
});
it("parses only exact supported dependency versions",()=>{
  expect(dependencies("package.json",JSON.stringify({dependencies:{safe:"^1.0.0",exact:"1.2.3",tag:"latest"}}))).toEqual([{name:"exact",version:"1.2.3",ecosystem:"npm"}]);
  expect(dependencies("package-lock.json",JSON.stringify({packages:{"node_modules/exact":{version:"1.2.3"}}}))).toHaveLength(1);
  expect(dependencies("requirements.txt","requests==2.0.0\nflask>=1.0\n-e git://evil")).toEqual([{name:"requests",version:"2.0.0",ecosystem:"PyPI"}]);
  expect(dependencies("package.json","broken")).toEqual([]);
});
it("normalizes OSV IDs without inventing severity or fixed versions",async()=>{
  const scanner=new DependencyScanner(async(url,options)=>{
    expect(url).toBe("https://api.osv.dev/v1/querybatch");expect(JSON.parse(options.body).queries[0].version).toBe("1.2.3");
    return Response.json({results:[{vulns:[{id:"GHSA-1234-5678-9999"},{id:"GHSA-35jh-r3h4-6jhm"},{id:"https://untrusted.test/advisory"}]}]});
  });
  const rows=await scanner.scan("package.json",[{name:"exact",version:"1.2.3",ecosystem:"npm"}],new AbortController().signal);
  expect(rows).toHaveLength(2);
  expect(rows[1].references).toEqual(["https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"]);
  expect(rows[0].evidence).toContain("Severity is unknown");expect(rows[0].suggestedFix).toContain("verified safe version");
});
it("bounds streamed upstream responses even without Content-Length",async()=>{await expect(boundedJson(new Response('"'+"x".repeat(40)+'"'),10)).rejects.toThrow("safety limit");});
it("does not trust GitHub error text",async()=>{
  const service=new GithubService(async()=>Response.json({message:credential},{status:404}));
  await expect(service.get("/repos/a/b")).rejects.toThrow("Public repository or branch not found");
});
it("validates the optional AI provider contract",()=>{expect(validExplanation({issue:"x"})).toBe(false);expect(validExplanation({issue:"x",detection:"x",impact:"x",fix:"x",verification:"x"})).toBe(true);});
it("authenticates repository routes before body validation",async()=>{await request("POST",`/projects/${project.id}/repositories`,401,null);});
it("checks workspace permissions before contacting GitHub",async()=>{
  const before=requests;
  await request("POST",`/projects/${project.id}/repositories`,404,outsider,{url:"https://github.com/a/b"});
  await request("POST",`/projects/${project.id}/repositories`,404,member,{url:"https://github.com/a/b"});expect(requests).toBe(before);
});
it("connects a public repository and lists only project scoped connections",async()=>{
  repo=await request("POST",`/projects/${project.id}/repositories`,201,user,{url:"https://github.com/org/repo"});expect(repo.commitSha).toBe(commit);
  expect((await request("GET",`/projects/${project.id}/repositories`,200,member)).repositories[0].id).toBe(repo.id);
  await request("GET",`/repositories/${repo.id}`,404,outsider);
  await request("POST",`/projects/${project.id}/repositories`,409,user,{url:"https://github.com/org/repo"});
});
it("preserves safe upstream gateway errors without exposing transport details",async()=>{
  networkFailure=true;
  try {
    const result=await request("POST",`/projects/${project.id}/repositories`,502,user,{url:"https://github.com/org/unavailable"});
    expect(result.error).toBe("GitHub is unavailable or the request timed out. Try again later.");
    expect(JSON.stringify(result)).not.toContain(credential);
  } finally { networkFailure=false; }
});
it("queues a scan, rejects duplicates and persists masked findings",async()=>{
  let release;
  scanGate=new Promise(resolve=>{release=resolve;});
  scan=await request("POST",`/repositories/${repo.id}/scans`,202,user,{});expect(scan.status).toBe("QUEUED");
  try {await request("POST",`/repositories/${repo.id}/scans`,409,user,{});}finally{release();scanGate=undefined;}
  for(let i=0;i<200;i++) {scan=await request("GET",`/scans/${scan.id}`,200);if(["COMPLETED","FAILED"].includes(scan.status))break;await new Promise(r=>setTimeout(r,25));}
  expect(scan.status,scan.error).toBe("COMPLETED");expect(scan.filesInspected).toBe(1);expect(scan.totalFindings).toBeGreaterThan(0);
  findings=await request("GET",`/scans/${scan.id}/findings`,200);expect(findings.total).toBe(scan.totalFindings);
  expect(JSON.stringify(findings)).not.toContain("real-looking-password");expect(scan.warnings.join(" ")).toContain("per-file byte limit");
});
it("isolates all scan and finding endpoints",async()=>{
  const id=findings.findings[0].id;
  for(const url of [`/repositories/${repo.id}/scans`,`/scans/${scan.id}`,`/scans/${scan.id}/findings`,`/findings/${id}`])await request("GET",url,404,outsider);
  await request("PATCH",`/findings/${id}/status`,404,member,{status:"RESOLVED"});
  await request("POST",`/findings/${id}/create-report`,404,outsider,{});
  await request("POST",`/repositories/${repo.id}/scans`,404,member,{});
});
it("filters and paginates persisted findings with explicit AI availability",async()=>{
  const result=await request("GET",`/scans/${scan.id}/findings?severity=HIGH&pageSize=1`,200);expect(result.findings).toHaveLength(1);expect(result.total).toBeGreaterThan(1);
  await request("GET",`/scans/${scan.id}/findings?pageSize=1000`,400);
  await request("GET",`/scans/${scan.id}/findings?severity=UNKNOWN`,400);
  const row=await request("GET",`/findings/${result.findings[0].id}`,200);expect(row.ai.available).toBe(false);
});
it("converts selected findings idempotently and preserves the commit and rule",async()=>{
  const f=findings.findings[0];
  const rawResponses=await Promise.all([
    app.inject({method:"POST",url:`/findings/${f.id}/create-report`,payload:{reviewed:true},remoteAddress:`192.0.2.${++address}`,headers:{authorization:`Bearer ${member.accessToken}`}}),
    app.inject({method:"POST",url:`/findings/${f.id}/create-report`,payload:{reviewed:true},remoteAddress:`192.0.2.${++address}`,headers:{authorization:`Bearer ${user.accessToken}`}}),
  ]);
  for(const res of rawResponses) expect(res.body).not.toContain(credential);
  expect(rawResponses.map(r=>r.statusCode).sort((a,b)=>a-b)).toEqual([200,201]);
  const reports=rawResponses.map(r=>r.json());
  expect(reports[0].id).toBe(reports[1].id);expect(reports[0].description).toContain(commit);expect(reports[0].description).toContain(f.ruleId);
  expect((await request("GET",`/findings/${f.id}`,200)).status).toBe("REPORTED");
  expect((await request("PATCH",`/findings/${f.id}/status`,200,user,{status:"RESOLVED"})).status).toBe("RESOLVED");
});
it("sanitizes failed scans and allows manual rescanning",async()=>{
  failure=true;
  const failed=await request("POST",`/repositories/${repo.id}/scans`,202,user,{});
  let state;
  for(let i=0;i<200;i++){state=await request("GET",`/scans/${failed.id}`,200);if(state.status==="FAILED")break;await new Promise(r=>setTimeout(r,25));}
  expect(state.status).toBe("FAILED");expect(state.error).toContain("GitHub rate limit");failure=false;
});
it("enforces scan start rate limits by signed-in user",async()=>{
  // Earlier starts share this account's rate bucket regardless of client IP.
  let limited=false;
  for(let i=0;i<6;i++) {const response=await app.inject({method:"POST",url:`/repositories/${repo.id}/scans`,payload:{},headers:{authorization:`Bearer ${user.accessToken}`},remoteAddress:`198.51.100.${i}`});if(response.statusCode===429)limited=true;}
  expect(limited).toBe(true);
});
});

it("validates bounded configurable scanner defaults for multi-hundred-file repositories",()=>{
  const prevMaxFiles=process.env.SCAN_MAX_FILES;
  try {
    delete process.env.SCAN_MAX_FILES;
    expect(scanConfig()).toMatchObject({maxFiles:500,maxFileBytes:256_000,maxTotalBytes:10_000_000,timeoutMs:180_000});
    process.env.SCAN_MAX_FILES="750";
    expect(scanConfig().maxFiles).toBe(750);
    process.env.SCAN_MAX_FILES="0";
    expect(()=>scanConfig()).toThrow("Invalid SCAN_MAX_FILES");
    process.env.SCAN_MAX_FILES="1001";
    expect(()=>scanConfig()).toThrow("Invalid SCAN_MAX_FILES");
  } finally {
    if(prevMaxFiles===undefined) delete process.env.SCAN_MAX_FILES;
    else process.env.SCAN_MAX_FILES=prevMaxFiles;
  }
});

it("scans repositories exceeding 100 eligible files completely under default limits and respects configured bounds",async()=>{
  const safeContent="export const ok = 1;\n";
  const vulnContent="eval(userInput);\n";
  const safeSha="1".repeat(40), vulnSha="2".repeat(40), largeCommit="3".repeat(40);
  const tree400=Array.from({length:400},(_,idx)=>({
    path:`src/module-${String(idx).padStart(3,"0")}.ts`,
    type:"blob",
    mode:"100644",
    size:idx===350?Buffer.byteLength(vulnContent):Buffer.byteLength(safeContent),
    sha:idx===350?vulnSha:safeSha,
  }));
  const largeGithub=new GithubService(async url=>{
    if(url.includes("/git/trees/")) return Response.json({truncated:false,tree:tree400});
    if(url.includes("/git/blobs/")) {
      const content=url.endsWith(vulnSha)?vulnContent:safeContent;
      return Response.json({encoding:"base64",content:Buffer.from(content).toString("base64")});
    }
    if(url.includes("/commits/")) return Response.json({sha:largeCommit});
    return Response.json({private:false,visibility:"public",default_branch:"main",description:"400-file fixture",language:"TypeScript"});
  },"");

  const defaultDb=createPrisma(testDatabaseUrl());
  const defaultApp=buildApp(defaultDb,randomBytes(32).toString("hex"),undefined,{github:largeGithub});
  let largeUser, largeWorkspace;
  try {
    const reg=await defaultApp.inject({method:"POST",url:"/auth/register",remoteAddress:"192.0.2.210",payload:{email:`large-owner-${run}@example.test`,password:randomBytes(16).toString("hex")}});
    expect(reg.statusCode).toBe(201);
    largeUser=reg.json();
    const wsRes=await defaultApp.inject({method:"POST",url:"/workspaces",remoteAddress:"192.0.2.211",headers:{authorization:`Bearer ${largeUser.accessToken}`},payload:{name:"Large Repo QA",slug:`large-${run}`}});
    expect(wsRes.statusCode).toBe(201);
    largeWorkspace=wsRes.json().workspace;
    const projRes=await defaultApp.inject({method:"POST",url:"/projects",remoteAddress:"192.0.2.212",headers:{authorization:`Bearer ${largeUser.accessToken}`},payload:{workspaceId:largeWorkspace.id,name:"Large Project",slug:"large-project"}});
    expect(projRes.statusCode).toBe(201);
    const largeProject=projRes.json();
    const repoRes=await defaultApp.inject({method:"POST",url:`/projects/${largeProject.id}/repositories`,remoteAddress:"192.0.2.213",headers:{authorization:`Bearer ${largeUser.accessToken}`},payload:{url:"https://github.com/org/skillbridge-fixture"}});
    expect(repoRes.statusCode).toBe(201);
    const largeRepo=repoRes.json();
    const startRes=await defaultApp.inject({method:"POST",url:`/repositories/${largeRepo.id}/scans`,remoteAddress:"192.0.2.214",headers:{authorization:`Bearer ${largeUser.accessToken}`},payload:{}});
    expect(startRes.statusCode).toBe(202);
    let completed=startRes.json();
    for(let i=0;i<300;i++) {
      const poll=await defaultApp.inject({method:"GET",url:`/scans/${completed.id}`,remoteAddress:"192.0.2.215",headers:{authorization:`Bearer ${largeUser.accessToken}`}});
      completed=poll.json();
      if(["COMPLETED","FAILED"].includes(completed.status)) break;
      await new Promise(r=>setTimeout(r,20));
    }
    expect(completed.status,completed.error).toBe("COMPLETED");
    expect(completed.filesEligible).toBe(400);
    expect(completed.filesInspected).toBe(400);
    expect(completed.coverageComplete).toBe(true);
    expect(completed.warnings.join(" ")).not.toContain("File count limit reached");
    expect(completed.warnings.join(" ")).not.toContain("Total byte limit reached");
    const foundRes=await defaultApp.inject({method:"GET",url:`/scans/${completed.id}/findings`,remoteAddress:"192.0.2.216",headers:{authorization:`Bearer ${largeUser.accessToken}`}});
    expect(foundRes.json().findings.some(f=>f.filePath==="src/module-350.ts")).toBe(true);
    const overviewRes=await defaultApp.inject({method:"GET",url:`/workspaces/${largeWorkspace.id}/finding-overview`,remoteAddress:"192.0.2.217",headers:{authorization:`Bearer ${largeUser.accessToken}`}});
    expect(overviewRes.json()).toMatchObject({coverageComplete:true,unavailableRepositories:0});
    expect(overviewRes.json().repositories[0]).toMatchObject({filesInspected:400,filesEligible:400,coverageComplete:true});
  } finally {
    await defaultApp.close();
    if(largeUser) {
      const cleanup=createPrisma(testDatabaseUrl());
      try {
        if(largeWorkspace) await cleanup.workspace.deleteMany({where:{id:largeWorkspace.id}});
        await cleanup.user.deleteMany({where:{id:largeUser.user.id}});
      } finally { await cleanup.$disconnect(); }
    }
  }

  // Verify bounded maxFiles & maxTotalBytes still enforce partial coverage when exceeded.
  const boundedDb=createPrisma(testDatabaseUrl());
  const boundedApp=buildApp(boundedDb,randomBytes(32).toString("hex"),undefined,{github:largeGithub,limits:{...scanConfig(),maxFiles:105,maxTotalBytes:10_000_000}});
  let boundedUser, boundedWorkspace;
  try {
    const reg=await boundedApp.inject({method:"POST",url:"/auth/register",remoteAddress:"192.0.2.220",payload:{email:`bounded-owner-${run}@example.test`,password:randomBytes(16).toString("hex")}});
    boundedUser=reg.json();
    boundedWorkspace=await boundedApp.inject({method:"POST",url:"/workspaces",remoteAddress:"192.0.2.221",headers:{authorization:`Bearer ${boundedUser.accessToken}`},payload:{name:"Bounded QA",slug:`bounded-${run}`}}).then(r=>r.json().workspace);
    const proj=await boundedApp.inject({method:"POST",url:"/projects",remoteAddress:"192.0.2.222",headers:{authorization:`Bearer ${boundedUser.accessToken}`},payload:{workspaceId:boundedWorkspace.id,name:"Bounded Project",slug:"bounded-project"}}).then(r=>r.json());
    const boundedRepo=await boundedApp.inject({method:"POST",url:`/projects/${proj.id}/repositories`,remoteAddress:"192.0.2.223",headers:{authorization:`Bearer ${boundedUser.accessToken}`},payload:{url:"https://github.com/org/bounded-fixture"}}).then(r=>r.json());
    let scanRow=await boundedApp.inject({method:"POST",url:`/repositories/${boundedRepo.id}/scans`,remoteAddress:"192.0.2.224",headers:{authorization:`Bearer ${boundedUser.accessToken}`},payload:{}}).then(r=>r.json());
    for(let i=0;i<200;i++) {
      scanRow=await boundedApp.inject({method:"GET",url:`/scans/${scanRow.id}`,remoteAddress:"192.0.2.225",headers:{authorization:`Bearer ${boundedUser.accessToken}`}}).then(r=>r.json());
      if(["COMPLETED","FAILED"].includes(scanRow.status)) break;
      await new Promise(r=>setTimeout(r,20));
    }
    expect(scanRow.status).toBe("COMPLETED");
    expect(scanRow.filesEligible).toBe(400);
    expect(scanRow.filesInspected).toBe(105);
    expect(scanRow.coverageComplete).toBe(false);
    expect(scanRow.warnings.join(" ")).toContain("File count limit reached; scan coverage is partial.");
  } finally {
    await boundedApp.close();
    if(boundedUser) {
      const cleanup=createPrisma(testDatabaseUrl());
      try {
        if(boundedWorkspace) await cleanup.workspace.deleteMany({where:{id:boundedWorkspace.id}});
        await cleanup.user.deleteMany({where:{id:boundedUser.user.id}});
      } finally { await cleanup.$disconnect(); }
    }
  }

  // Verify total byte limit enforcement when a >100-file repo exceeds maxTotalBytes.
  const byteDb=createPrisma(testDatabaseUrl());
  const byteApp=buildApp(byteDb,randomBytes(32).toString("hex"),undefined,{github:largeGithub,limits:{...scanConfig(),maxFiles:500,maxTotalBytes:200}});
  let byteUser, byteWorkspace;
  try {
    byteUser=await byteApp.inject({method:"POST",url:"/auth/register",remoteAddress:"192.0.2.230",payload:{email:`byte-owner-${run}@example.test`,password:randomBytes(16).toString("hex")}}).then(r=>r.json());
    byteWorkspace=await byteApp.inject({method:"POST",url:"/workspaces",remoteAddress:"192.0.2.231",headers:{authorization:`Bearer ${byteUser.accessToken}`},payload:{name:"Byte Bounded QA",slug:`byte-${run}`}}).then(r=>r.json().workspace);
    const proj=await byteApp.inject({method:"POST",url:"/projects",remoteAddress:"192.0.2.232",headers:{authorization:`Bearer ${byteUser.accessToken}`},payload:{workspaceId:byteWorkspace.id,name:"Byte Project",slug:"byte-project"}}).then(r=>r.json());
    const byteRepo=await byteApp.inject({method:"POST",url:`/projects/${proj.id}/repositories`,remoteAddress:"192.0.2.233",headers:{authorization:`Bearer ${byteUser.accessToken}`},payload:{url:"https://github.com/org/byte-fixture"}}).then(r=>r.json());
    let byteScan=await byteApp.inject({method:"POST",url:`/repositories/${byteRepo.id}/scans`,remoteAddress:"192.0.2.234",headers:{authorization:`Bearer ${byteUser.accessToken}`},payload:{}}).then(r=>r.json());
    for(let i=0;i<200;i++) {
      byteScan=await byteApp.inject({method:"GET",url:`/scans/${byteScan.id}`,remoteAddress:"192.0.2.235",headers:{authorization:`Bearer ${byteUser.accessToken}`}}).then(r=>r.json());
      if(["COMPLETED","FAILED"].includes(byteScan.status)) break;
      await new Promise(r=>setTimeout(r,20));
    }
    expect(byteScan.status).toBe("COMPLETED");
    expect(byteScan.filesEligible).toBe(400);
    expect(byteScan.filesInspected).toBeLessThan(400);
    expect(byteScan.totalBytes).toBeLessThanOrEqual(200);
    expect(byteScan.coverageComplete).toBe(false);
    expect(byteScan.warnings.join(" ")).toContain("Total byte limit reached; scan coverage is partial.");
  } finally {
    await byteApp.close();
    if(byteUser) {
      const cleanup=createPrisma(testDatabaseUrl());
      try {
        if(byteWorkspace) await cleanup.workspace.deleteMany({where:{id:byteWorkspace.id}});
        await cleanup.user.deleteMany({where:{id:byteUser.user.id}});
      } finally { await cleanup.$disconnect(); }
    }
  }
});

it("resolves lockfile-backed npm ranges completely and reports accurate diagnostics when Python ranges or OSV lookups remain partial",async()=>{
  const pkgExactWithLock=JSON.stringify({name:"ba-fixture",dependencies:{linkedom:"^0.18.12"}});
  const lock150Packages=Object.fromEntries([
    ["", {name:"ba-fixture"}],
    ["node_modules/linkedom",{version:"0.18.12"}],
    ...Array.from({length:120},(_,i)=>[`node_modules/dep-${i}`,{version:`1.0.${i}`}]),
  ]);
  const lockJson=JSON.stringify({lockfileVersion:3,packages:lock150Packages},null,2);
  const pyExact="fastapi==0.162.0\nuvicorn[standard]==0.35.0\n";
  const pyPartial="fastapi==0.159.1\ncertifi>=2026.10.19\n";
  const pnpmLock="lockfileVersion: '9.0'\npackages:\n  '@scope/ui@1.2.3':\n    resolution: {integrity: sha512-x}\n";

  const shaFor=(tag)=>createHash("sha1").update(tag).digest("hex");
  const filesByRepo={
    "org/ba-complete":{
      "package.json":pkgExactWithLock,
      "package-lock.json":lockJson,
      "server/requirements.txt":pyExact,
      "pnpm-lock.yaml":pnpmLock,
    },
    "org/sb-partial":{
      "package.json":pkgExactWithLock,
      "package-lock.json":lockJson,
      "services/ai/requirements.txt":pyPartial,
      "src/app.ts":"export const ready = true;\n",
    },
  };

  let failOsv=false;
  const diagGithub=new GithubService(async url=>{
    const repoKey=url.includes("/org/ba-complete/")?"org/ba-complete":"org/sb-partial";
    const map=filesByRepo[repoKey];
    if(url.includes("/git/trees/")) {
      return Response.json({
        truncated:false,
        tree:Object.entries(map).map(([path,content])=>({path,type:"blob",mode:"100644",size:Buffer.byteLength(content),sha:shaFor(`${repoKey}:${path}`)})),
      });
    }
    if(url.includes("/git/blobs/")) {
      const sha=url.split("/").at(-1);
      const match=Object.entries(map).find(([path])=>shaFor(`${repoKey}:${path}`)===sha);
      return Response.json({encoding:"base64",content:Buffer.from(match?.[1]??"").toString("base64")});
    }
    if(url.includes("/commits/")) return Response.json({sha:"d".repeat(40)});
    return Response.json({private:false,visibility:"public",default_branch:"main",description:"Diagnostics fixture",language:"TypeScript"});
  },"");
  const diagOsv=new DependencyScanner(async (_url,init)=>{
    if(failOsv) return new Response("osv down",{status:503});
    const body=JSON.parse(String(init?.body));
    return Response.json({results:body.queries.map((q)=>q.package.name==="linkedom"?{vulns:[{id:"GHSA-2222-3333-4444"}]}:{vulns:[]})});
  },0);

  const diagDb=createPrisma(testDatabaseUrl());
  const diagApp=buildApp(diagDb,randomBytes(32).toString("hex"),undefined,{github:diagGithub,dependencies:diagOsv});
  let diagUser, diagWs;
  try {
    diagUser=await diagApp.inject({method:"POST",url:"/auth/register",remoteAddress:"192.0.2.240",payload:{email:`diag-owner-${run}@example.test`,password:randomBytes(16).toString("hex")}}).then(r=>r.json());
    diagWs=await diagApp.inject({method:"POST",url:"/workspaces",remoteAddress:"192.0.2.241",headers:{authorization:`Bearer ${diagUser.accessToken}`},payload:{name:"Diag QA",slug:`diag-${run}`}}).then(r=>r.json().workspace);
    const proj=await diagApp.inject({method:"POST",url:"/projects",remoteAddress:"192.0.2.242",headers:{authorization:`Bearer ${diagUser.accessToken}`},payload:{workspaceId:diagWs.id,name:"Diag Project",slug:"diag-project"}}).then(r=>r.json());

    // 1. Lockfile-backed repo resolves all ranges and achieves genuine complete coverage.
    const baRepo=await diagApp.inject({method:"POST",url:`/projects/${proj.id}/repositories`,remoteAddress:"192.0.2.243",headers:{authorization:`Bearer ${diagUser.accessToken}`},payload:{url:"https://github.com/org/ba-complete"}}).then(r=>r.json());
    let baScan=await diagApp.inject({method:"POST",url:`/repositories/${baRepo.id}/scans`,remoteAddress:"192.0.2.244",headers:{authorization:`Bearer ${diagUser.accessToken}`},payload:{}}).then(r=>r.json());
    for(let i=0;i<200;i++){
      baScan=await diagApp.inject({method:"GET",url:`/scans/${baScan.id}`,remoteAddress:"192.0.2.245",headers:{authorization:`Bearer ${diagUser.accessToken}`}}).then(r=>r.json());
      if(["COMPLETED","FAILED"].includes(baScan.status)) break;
      await new Promise(r=>setTimeout(r,20));
    }
    expect(baScan.status).toBe("COMPLETED");
    expect(baScan.filesInspected).toBe(4);
    expect(baScan.filesEligible).toBe(4);
    expect(baScan.coverageComplete,JSON.stringify({warnings:baScan.warnings,diagnostics:baScan.diagnostics})).toBe(true);
    expect(baScan.totalFindings).toBeGreaterThanOrEqual(2); // linkedom advisory on both package.json and package-lock.json
    expect(baScan.diagnostics).toMatchObject({
      fileInspection:{eligible:4,inspected:4,complete:true},
      staticAnalysis:{complete:true},
      dependencyAnalysis:{supportedManifests:4,unresolvedDependencies:0,complete:true},
      vulnerabilityLookup:{enabled:true,failedPackages:0,complete:true},
      overall:{complete:true,reasons:[]},
    });
    expect(baScan.diagnostics.dependencyAnalysis.resolvedPackages).toBeGreaterThan(120);

    // 2. Repo with 100% file inspection but unresolved Python range keeps coverageComplete=false with accurate diagnostics.
    const sbRepo=await diagApp.inject({method:"POST",url:`/projects/${proj.id}/repositories`,remoteAddress:"192.0.2.246",headers:{authorization:`Bearer ${diagUser.accessToken}`},payload:{url:"https://github.com/org/sb-partial"}}).then(r=>r.json());
    let sbScan=await diagApp.inject({method:"POST",url:`/repositories/${sbRepo.id}/scans`,remoteAddress:"192.0.2.247",headers:{authorization:`Bearer ${diagUser.accessToken}`},payload:{}}).then(r=>r.json());
    for(let i=0;i<200;i++){
      sbScan=await diagApp.inject({method:"GET",url:`/scans/${sbScan.id}`,remoteAddress:"192.0.2.248",headers:{authorization:`Bearer ${diagUser.accessToken}`}}).then(r=>r.json());
      if(["COMPLETED","FAILED"].includes(sbScan.status)) break;
      await new Promise(r=>setTimeout(r,20));
    }
    expect(sbScan.status).toBe("COMPLETED");
    expect(sbScan.filesInspected).toBe(4);
    expect(sbScan.filesEligible).toBe(4);
    expect(sbScan.coverageComplete).toBe(false);
    expect(sbScan.diagnostics).toMatchObject({
      fileInspection:{complete:true},
      dependencyAnalysis:{unresolvedDependencies:1,complete:false},
      vulnerabilityLookup:{complete:true},
      overall:{complete:false},
    });
    expect(sbScan.diagnostics.overall.reasons.map(r=>r.code)).toContain("UNRESOLVED_DEPENDENCY_RANGES");
    expect(sbScan.diagnostics.dependencyAnalysis.unresolvedSamples[0]).toMatchObject({filePath:"services/ai/requirements.txt",name:"certifi"});

    const overview=await diagApp.inject({method:"GET",url:`/workspaces/${diagWs.id}/finding-overview`,remoteAddress:"192.0.2.249",headers:{authorization:`Bearer ${diagUser.accessToken}`}}).then(r=>r.json());
    expect(overview.coverageComplete).toBe(false);
    expect(overview.repositories.find(r=>r.name==="org/ba-complete")?.diagnostics?.overall.complete).toBe(true);
    expect(overview.repositories.find(r=>r.name==="org/sb-partial")?.diagnostics?.dependencyAnalysis.unresolvedDependencies).toBe(1);

    // 3. OSV lookup failure sets vulnerabilityLookup.complete=false and coverageComplete=false.
    failOsv=true;
    let osvFailScan=await diagApp.inject({method:"POST",url:`/repositories/${baRepo.id}/scans`,remoteAddress:"192.0.2.250",headers:{authorization:`Bearer ${diagUser.accessToken}`},payload:{}}).then(r=>r.json());
    for(let i=0;i<200;i++){
      osvFailScan=await diagApp.inject({method:"GET",url:`/scans/${osvFailScan.id}`,remoteAddress:"192.0.2.251",headers:{authorization:`Bearer ${diagUser.accessToken}`}}).then(r=>r.json());
      if(["COMPLETED","FAILED"].includes(osvFailScan.status)) break;
      await new Promise(r=>setTimeout(r,20));
    }
    expect(osvFailScan.status).toBe("COMPLETED");
    expect(osvFailScan.coverageComplete).toBe(false);
    expect(osvFailScan.diagnostics.vulnerabilityLookup.complete).toBe(false);
    expect(osvFailScan.diagnostics.vulnerabilityLookup.failedPackages).toBeGreaterThan(0);
    expect(osvFailScan.diagnostics.overall.reasons.map(r=>r.code)).toContain("OSV_LOOKUP_FAILED");
  } finally {
    await diagApp.close();
    if(diagUser) {
      const cleanup=createPrisma(testDatabaseUrl());
      try {
        if(diagWs) await cleanup.workspace.deleteMany({where:{id:diagWs.id}});
        await cleanup.user.deleteMany({where:{id:diagUser.user.id}});
      } finally { await cleanup.$disconnect(); }
    }
  }
});
