import { isUtf8 } from "node:buffer";
import type { PrismaClient } from "../generated/prisma/client.js";
import { analyzeFile, dependencies, dependencyCoverage, maskSecrets, SCANNER_VERSION, type Finding } from "./analysis.js";
import { enabledRuleIds, RULES } from "./rules.js";
import { persistIntelligence } from "./intelligence.js";
import { GithubService, eligiblePath, RepositoryError } from "./github.js";
import { DependencyScanner } from "./dependencies.js";
import type { ScanConfig } from "./config.js";

export class ScanWorker {
  private tasks = new Map<string, {controller:AbortController; promise:Promise<void>}>();
  private pumping?: Promise<void>;
  private closed = false;
  private timer?: ReturnType<typeof setInterval>;
  constructor(private db:PrismaClient, private github:GithubService, private osv:DependencyScanner, private limits:ScanConfig) {}
  start() {
    this.timer=setInterval(()=>this.kick(),2000); this.timer.unref(); this.kick();
  }
  kick() {
    if(this.closed || this.pumping) return;
    this.pumping=this.pump().catch(()=>{ /* DB failure: retry persisted queue on the next tick. Never log repository content. */ }).finally(()=>{this.pumping=undefined;});
  }
  private async pump() {
    // Expired leases are marked failed after a crash. Completed source is never retained.
    await this.db.repositoryScan.updateMany({where:{status:"RUNNING",startedAt:{lt:new Date(Date.now()-this.limits.timeoutMs-60_000)}},data:{status:"FAILED",error:"Scan worker stopped or exceeded its lease. Start another scan.",completedAt:new Date()}});
    while(!this.closed && this.tasks.size<this.limits.concurrency) {
      const scan=await this.db.$transaction(async tx=>{
        // Serialize claims across application instances. All instances must use the same concurrency setting.
        await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(936481)`;
        if(await tx.repositoryScan.count({where:{status:"RUNNING"}})>=this.limits.concurrency) return null;
        const queued=await tx.repositoryScan.findFirst({where:{status:"QUEUED"},orderBy:{createdAt:"asc"}});
        if(!queued) return null;
        return tx.repositoryScan.update({where:{id:queued.id},data:{status:"RUNNING",startedAt:new Date(),scannerVersion:SCANNER_VERSION},include:{repository:true}});
      });
      if(!scan) return;
      const controller=new AbortController();
      const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(this.limits.timeoutMs)]);
      const promise=this.execute(scan,signal).catch(async error=>{
        await this.db.repositoryScan.updateMany({where:{id:scan.id,status:"RUNNING"},data:{status:this.closed?"CANCELLED":"FAILED",completedAt:new Date(),
          error:error instanceof RepositoryError?error.message:signal.aborted?"Scan timed out or was cancelled.":"Scan failed safely. Try again later."}}).catch(()=>{});
      }).finally(()=>{this.tasks.delete(scan.id);queueMicrotask(()=>this.kick());});
      this.tasks.set(scan.id,{controller,promise});
    }
  }
  private async execute(scan:{id:string;createdAt:Date;scannerVersion:string;repository:{id:string;owner:string;name:string;branch:string;url:string;ruleOverrides?:unknown}},signal:AbortSignal) {
    const repo=scan.repository;
    const metadata=await this.github.metadata({...repo},signal);
    const base=this.github.base(repo.owner,repo.name);
    const enabledRules=enabledRuleIds(repo.ruleOverrides);
    await this.db.repositoryScan.update({where:{id:scan.id},data:{commitSha:metadata.commitSha,enabledRules}});
    const tree=await this.github.get(`${base}/git/trees/${metadata.commitSha}?recursive=1`,signal,4_000_000);
    if(!Array.isArray(tree.tree)) throw new RepositoryError("Invalid GitHub tree response.",502);
    const warnings=new Set<string>();
    if(enabledRules.length<RULES.length)warnings.add(`Explicit rule overrides: ${RULES.filter(r=>!enabledRules.includes(r.id)).map(r=>r.id).join(", ")} disabled for this scan.`);
    if(tree.truncated) warnings.add("GitHub truncated the file tree; this scan has incomplete coverage.");
    const sensitivePaths=tree.tree.filter((f:any)=>eligiblePath(f.path)&&maskSecrets(f.path)!==f.path).length;
    if(sensitivePaths)warnings.add("Credential-bearing source paths were excluded to avoid persisting secrets; coverage is incomplete.");
    const files=tree.tree.filter((f:any)=>f.type==="blob" && ["100644","100755"].includes(f.mode) && eligiblePath(f.path) && maskSecrets(f.path)===f.path && Number.isSafeInteger(f.size) && f.size>=0 && f.size<=this.limits.maxFileBytes && /^[a-f\d]{40}$/i.test(f.sha));
    const excluded=tree.tree.filter((f:any)=>eligiblePath(f.path)&&f.size>this.limits.maxFileBytes).length;
    if(excluded) warnings.add(`${excluded} supported files exceed the per-file byte limit.`);
    files.sort((a:any,b:any)=>Number(!/(package(?:-lock)?\.json|requirements\.txt)$/.test(a.path))-Number(!/(package(?:-lock)?\.json|requirements\.txt)$/.test(b.path)) || a.path.localeCompare(b.path));
    if(files.length>this.limits.maxFiles) warnings.add("File count limit reached; scan coverage is partial.");
    await this.db.repositoryScan.update({where:{id:scan.id},data:{filesEligible:files.length}});
    let totalBytes=0, inspected=0,dependencyRequests=0;
    let placeholderCount=0;
    const inspectedPaths:string[]=[];
    const findings:Finding[]=[];
    for(const file of files.slice(0,this.limits.maxFiles)) {
      signal.throwIfAborted();
      if(totalBytes+file.size>this.limits.maxTotalBytes) {warnings.add("Total byte limit reached; scan coverage is partial.");break;}
      if(findings.length>=this.limits.maxFindings) {warnings.add("Finding limit reached; scan coverage is partial.");break;}
      const remaining=this.limits.maxTotalBytes-totalBytes;
      const blob=await this.github.get(`${base}/git/blobs/${file.sha}`,signal,Math.ceil(Math.min(this.limits.maxFileBytes,remaining)*1.5)+5000);
      if(blob.encoding!=="base64" || typeof blob.content!=="string" || !/^[A-Za-z\d+/=\r\n]*$/.test(blob.content)) {warnings.add("Unsupported file encoding skipped.");continue;}
      const bytes=Buffer.from(blob.content,"base64");
      if(bytes.length>this.limits.maxFileBytes || totalBytes+bytes.length>this.limits.maxTotalBytes) {warnings.add("Downloaded file exceeds byte limits; scan stopped with partial coverage.");break;}
      totalBytes+=bytes.length;
      if(bytes.includes(0)||!isUtf8(bytes)) {warnings.add("Binary or non-UTF-8 files skipped.");continue;}
      const source=bytes.toString("utf8"); inspected++;
      const analysis=analyzeFile(file.path,source,this.limits.maxFindings-findings.length,enabledRules);
      placeholderCount+=analysis.placeholders.length;
      findings.push(...analysis.findings);
      let fileComplete=findings.length<this.limits.maxFindings&&!analysis.incomplete;
      if(analysis.incomplete)warnings.add("Oversized source lines limited contextual credential analysis; coverage is incomplete.");
      const packages=dependencies(file.path,source);
      if(enabledRules.includes("OSV-DEPENDENCY")&&!dependencyCoverage(file.path,source)){warnings.add("Invalid, unsupported or non-exact dependency declarations limit advisory coverage.");fileComplete=false;}
      if(packages.length&&enabledRules.includes("OSV-DEPENDENCY")) {
        if(dependencyRequests>=5) {warnings.add("Dependency request limit reached; coverage is partial.");fileComplete=false;}
        else {
          dependencyRequests++;
          try {findings.push(...(await this.osv.scan(file.path,packages,signal)).slice(0,this.limits.maxFindings-findings.length));}
          catch {warnings.add("OSV lookup unavailable; dependency coverage is incomplete.");fileComplete=false;}
        }
      }
      if(/(?:pnpm-lock\.yaml|yarn\.lock|pyproject\.toml)$/.test(file.path)) {warnings.add("This lockfile/manifest format is not parsed for vulnerabilities in scanner 2.0; coverage is incomplete.");fileComplete=false;}
      if(fileComplete&&findings.length<this.limits.maxFindings)inspectedPaths.push(file.path);
      await this.db.repositoryScan.update({where:{id:scan.id},data:{filesInspected:inspected,totalBytes,inspectedPaths,placeholderCount}});
    }
    signal.throwIfAborted();
    warnings.add("Pattern-based analysis can miss issues and produce false positives. Only exact supported dependency versions are checked; no build or tests were executed.");
    if(placeholderCount)warnings.add(`${placeholderCount} known placeholder/environment assignments excluded from credential findings; values were not retained.`);
    const coverageComplete=!tree.truncated&&!excluded&&!sensitivePaths&&inspectedPaths.length===files.length;
    await this.db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${repo.id}))`;
      // Guard finalization against a lease expiry or cancellation while processing.
      const changed=await tx.repositoryScan.updateMany({where:{id:scan.id,status:"RUNNING"},data:{status:"COMPLETED",completedAt:new Date(),warnings:[...warnings],coverageComplete,enabledRules,inspectedPaths,placeholderCount}});
      if(!changed.count) return;
      const totalFindings=await persistIntelligence(tx,{...scan,commitSha:metadata.commitSha,repositoryId:repo.id},findings,{coverageComplete,enabledRules,inspectedPaths});
      await tx.repositoryScan.update({where:{id:scan.id},data:{totalFindings}});
      await tx.repository.update({where:{id:repo.id},data:{commitSha:metadata.commitSha,defaultBranch:metadata.defaultBranch}});
    },{timeout:30_000});
  }
  async close() {
    this.closed=true;if(this.timer)clearInterval(this.timer);
    await this.pumping;
    for(const task of this.tasks.values())task.controller.abort();
    await Promise.allSettled([...this.tasks.values()].map(t=>t.promise));
  }
}
