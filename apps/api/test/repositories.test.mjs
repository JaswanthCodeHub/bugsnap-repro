import { randomBytes, randomUUID } from "node:crypto";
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
const app=buildApp(prisma,randomBytes(32).toString("hex"),undefined,{github,limits:{...scanConfig(),maxFiles:3}});
let user,outsider,member,project,workspace,repo,scan,findings;
const accounts=[];
let address=0;
async function request(method,url,status,actor=user,payload,extra={}) {
  const response=await app.inject({method,url,payload,remoteAddress:`192.0.2.${++address}`,headers:actor?{authorization:`Bearer ${actor.accessToken}`}:{},...extra});
  expect(response.statusCode,`${method} ${url}: ${response.body}`).toBe(status);
  expect(response.body).not.toContain(credential);
  return response.json();
}
beforeAll(async()=>{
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
  try {await app.close();} finally {
    if (accounts.length) {
      const cleanup=createPrisma(testDatabaseUrl());
      try {
        await cleanup.workspace.deleteMany({where:{createdById:{in:accounts.map(a=>a.user.id)}}});
        await cleanup.user.deleteMany({where:{id:{in:accounts.map(a=>a.user.id)}}});
      } finally { await cleanup.$disconnect(); }
    }
  }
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
  const reports=await Promise.all([request("POST",`/findings/${f.id}/create-report`,201,member,{reviewed:true}),request("POST",`/findings/${f.id}/create-report`,200,user,{reviewed:true})]);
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
