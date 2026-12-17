import { isUtf8 } from "node:buffer";
import type { Prisma, PrismaClient } from "../generated/prisma/client.js";
import { analyzeFile, maskSecrets, SCANNER_VERSION, type Finding } from "./analysis.js";
import { enabledRuleIds, getRuleSemanticsMap, RULES } from "./rules.js";
import { persistIntelligence } from "./intelligence.js";
import { GithubService, eligiblePath, RepositoryError } from "./github.js";
import { DependencyScanner, type DependencyScanSummary } from "./dependencies.js";
import { OsvAdvisoryClient } from "./osv-advisories.js";
import {
  classifyDependencyFile,
  parseDependencyFile,
  resolveRepositoryDependencies,
  type ParsedDependencyFile,
} from "./lockfiles.js";
import type { CoverageDiagnostics, CoverageReason } from "./diagnostics.js";
import type { ScanConfig } from "./config.js";
import {
  extractVerificationContext,
  finalizeVerificationForScan,
  prefetchAdvisoryForFinding,
  recordVerificationScanFailure,
  type ScanDependencySnapshot,
  type VerificationContext,
} from "./verification.js";

export class ScanWorker {
  private tasks = new Map<string, {controller:AbortController; promise:Promise<void>}>();
  private pumping?: Promise<void>;
  private closed = false;
  private timer?: ReturnType<typeof setInterval>;
  constructor(
    private db:PrismaClient,
    private github:GithubService,
    private osv:DependencyScanner,
    private limits:ScanConfig,
    private advisories:OsvAdvisoryClient = new OsvAdvisoryClient(),
  ) {}
  start() {
    this.timer=setInterval(()=>this.kick(),2000); this.timer.unref(); this.kick();
  }
  kick() {
    if(this.closed || this.pumping) return;
    this.pumping=this.pump().catch(()=>{ /* DB failure: retry persisted queue on the next tick. Never log repository content. */ }).finally(()=>{this.pumping=undefined;});
  }
  private async pump() {
    // Expired leases are marked failed after a crash. Completed source is never retained.
    const leaseCutoff=new Date(Date.now()-this.limits.timeoutMs-60_000);
    const expiredScans=await this.db.repositoryScan.findMany({where:{status:"RUNNING",startedAt:{lt:leaseCutoff}},select:{id:true,githubStatus:true}});
    if(expiredScans.length>0) {
      const leaseMsg="Scan worker stopped or exceeded its lease. Start another scan.";
      await this.db.repositoryScan.updateMany({where:{id:{in:expiredScans.map(s=>s.id)},status:"RUNNING"},data:{status:"FAILED",error:leaseMsg,completedAt:new Date()}});
      for(const exp of expiredScans) {
        if(extractVerificationContext(exp)) {
          await recordVerificationScanFailure({db:this.db,scanId:exp.id,errorMessage:leaseMsg}).catch(()=>{});
        }
      }
    }
    while(!this.closed && this.tasks.size<this.limits.concurrency) {
      const scan=await this.db.$transaction(async tx=>{
        // Serialize claims across application instances. All instances must use the same concurrency setting.
        await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(936481)`;
        const active=await tx.repositoryScan.findMany({where:{status:"RUNNING"},select:{repositoryId:true}});
        if(active.length>=this.limits.concurrency) return null;
        const activeRepoIds=active.map(r=>r.repositoryId);
        const queued=await tx.repositoryScan.findFirst({
          where:{status:"QUEUED",...(activeRepoIds.length?{repositoryId:{notIn:activeRepoIds}}:{})},
          orderBy:[{createdAt:"asc"},{id:"asc"}],
        });
        if(!queued) return null;
        return tx.repositoryScan.update({where:{id:queued.id},data:{status:"RUNNING",startedAt:new Date(),scannerVersion:SCANNER_VERSION},include:{repository:true}});
      });
      if(!scan) return;
      const controller=new AbortController();
      const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(this.limits.timeoutMs)]);
      const promise=this.execute(scan,signal).catch(async error=>{
        const msg=error instanceof RepositoryError?error.message:signal.aborted?"Scan timed out or was cancelled.":"Scan failed safely. Try again later.";
        await this.db.repositoryScan.updateMany({where:{id:scan.id,status:"RUNNING"},data:{status:this.closed?"CANCELLED":"FAILED",completedAt:new Date(),error:msg}}).catch(()=>{});
        if(!this.closed && extractVerificationContext(scan)) {
          await recordVerificationScanFailure({db:this.db,scanId:scan.id,errorMessage:msg}).catch(()=>{});
        }
      }).finally(()=>{this.tasks.delete(scan.id);queueMicrotask(()=>this.kick());});
      this.tasks.set(scan.id,{controller,promise});
    }
  }
  private async execute(scan:{id:string;createdAt:Date;scannerVersion:string;commitSha?:string|null;githubStatus?:unknown;repository:{id:string;owner:string;name:string;branch:string;url:string;ruleOverrides?:unknown}},signal:AbortSignal) {
    const repo=scan.repository;
    const verificationCtx=extractVerificationContext(scan);
    const metadata=await this.github.metadata({...repo},signal);
    const targetCommitSha=verificationCtx?.pinnedCommitSha??metadata.commitSha;
    const branchHeadSha=metadata.commitSha;
    const branchAdvanced=Boolean(verificationCtx && targetCommitSha.toLowerCase()!==branchHeadSha.toLowerCase());
    const base=this.github.base(repo.owner,repo.name);
    const enabledRules=enabledRuleIds(repo.ruleOverrides);
    const disabledRules=RULES.filter(r=>!enabledRules.includes(r.id)).map(r=>r.id);
    await this.db.repositoryScan.update({where:{id:scan.id},data:{commitSha:targetCommitSha,enabledRules}});
    const tree=await this.github.get(`${base}/git/trees/${targetCommitSha}?recursive=1`,signal,4_000_000);
    if(!Array.isArray(tree.tree)) throw new RepositoryError("Invalid GitHub tree response.",502);
    const warnings=new Set<string>();
    if(disabledRules.length>0)warnings.add(`Explicit rule overrides: ${disabledRules.join(", ")} disabled for this scan.`);
    if(tree.truncated) warnings.add("GitHub truncated the file tree; this scan has incomplete coverage.");
    const sensitivePaths=tree.tree.filter((f:any)=>eligiblePath(f.path)&&maskSecrets(f.path)!==f.path).length;
    if(sensitivePaths)warnings.add("Credential-bearing source paths were excluded to avoid persisting secrets; coverage is incomplete.");
    const files=tree.tree.filter((f:any)=>f.type==="blob" && ["100644","100755"].includes(f.mode) && eligiblePath(f.path) && maskSecrets(f.path)===f.path && Number.isSafeInteger(f.size) && f.size>=0 && f.size<=this.limits.maxFileBytes && /^[a-f\d]{40}$/i.test(f.sha));
    const oversizedFileEntries=tree.tree.filter((f:any)=>eligiblePath(f.path)&&f.size>this.limits.maxFileBytes);
    const excluded=oversizedFileEntries.length;
    if(excluded) warnings.add(`${excluded} supported files exceed the per-file byte limit.`);
    files.sort((a:any,b:any)=>Number(classifyDependencyFile(a.path)===null)-Number(classifyDependencyFile(b.path)===null) || a.path.localeCompare(b.path));
    const truncatedByFileLimit=files.length>this.limits.maxFiles;
    if(truncatedByFileLimit) warnings.add("File count limit reached; scan coverage is partial.");
    await this.db.repositoryScan.update({where:{id:scan.id},data:{filesEligible:files.length}});
    let totalBytes=0, inspected=0, placeholderCount=0, binaryOrEncodingSkipped=0, oversizedLineFiles=0;
    let truncatedByByteLimit=false, truncatedByFindingLimit=false;
    const staticCandidatePaths:string[]=[];
    const oversizedLinePaths:string[]=[];
    const parsedDepFiles:ParsedDependencyFile[]=[];
    const findings:Finding[]=[];
    const selectedFiles=files.slice(0,this.limits.maxFiles);
    const BLOB_CONCURRENCY=5;
    let stopReason=false;
    for(let i=0;i<selectedFiles.length && !stopReason;i+=BLOB_CONCURRENCY) {
      signal.throwIfAborted();
      if(totalBytes>=this.limits.maxTotalBytes) {warnings.add("Total byte limit reached; scan coverage is partial.");truncatedByByteLimit=true;break;}
      if(findings.length>=this.limits.maxFindings) {warnings.add("Finding limit reached; scan coverage is partial.");truncatedByFindingLimit=true;break;}
      const batch: any[]=[];
      let projectedBytes=totalBytes;
      for(const candidate of selectedFiles.slice(i,i+BLOB_CONCURRENCY)) {
        if(projectedBytes+candidate.size>this.limits.maxTotalBytes) {warnings.add("Total byte limit reached; scan coverage is partial.");truncatedByByteLimit=true;stopReason=true;break;}
        projectedBytes+=candidate.size;
        batch.push(candidate);
      }
      if(!batch.length) break;
      const remainingBeforeBatch=this.limits.maxTotalBytes-totalBytes;
      const blobs=await Promise.all(batch.map((file:any)=>this.github.get(`${base}/git/blobs/${file.sha}`,signal,Math.ceil(Math.min(this.limits.maxFileBytes,remainingBeforeBatch)*1.5)+5000)));
      for(let j=0;j<batch.length;j++) {
        signal.throwIfAborted();
        if(findings.length>=this.limits.maxFindings) {warnings.add("Finding limit reached; scan coverage is partial.");truncatedByFindingLimit=true;stopReason=true;break;}
        const file=batch[j], blob=blobs[j];
        if(blob.encoding!=="base64" || typeof blob.content!=="string" || !/^[A-Za-z\d+/=\r\n]*$/.test(blob.content)) {
          warnings.add("Unsupported file encoding skipped.");
          binaryOrEncodingSkipped++;
          continue;
        }
        const bytes=Buffer.from(blob.content,"base64");
        if(bytes.length>this.limits.maxFileBytes || totalBytes+bytes.length>this.limits.maxTotalBytes) {
          warnings.add("Downloaded file exceeds byte limits; scan stopped with partial coverage.");
          truncatedByByteLimit=true;
          stopReason=true;
          break;
        }
        totalBytes+=bytes.length;
        if(bytes.includes(0)||!isUtf8(bytes)) {
          warnings.add("Binary or non-UTF-8 files skipped.");
          binaryOrEncodingSkipped++;
          continue;
        }
        const source=bytes.toString("utf8"); inspected++;
        const analysis=analyzeFile(file.path,source,this.limits.maxFindings-findings.length,enabledRules);
        placeholderCount+=analysis.placeholders.length;
        findings.push(...analysis.findings);
        if(analysis.incomplete) {
          warnings.add("Oversized source lines limited contextual credential analysis; coverage is incomplete.");
          oversizedLineFiles++;
          if(oversizedLinePaths.length<20) oversizedLinePaths.push(maskSecrets(file.path));
        }
        if(findings.length>=this.limits.maxFindings) truncatedByFindingLimit=true;
        if(!analysis.incomplete && findings.length<this.limits.maxFindings) {
          staticCandidatePaths.push(file.path);
        }
        const parsedDep=parseDependencyFile(file.path,source);
        if(parsedDep) parsedDepFiles.push(parsedDep);
      }
      await this.db.repositoryScan.update({where:{id:scan.id},data:{filesInspected:inspected,totalBytes,placeholderCount}});
    }
    if(findings.length>=this.limits.maxFindings) {
      warnings.add("Finding limit reached; scan coverage is partial.");
      truncatedByFindingLimit=true;
    }

    const osvEnabled=enabledRules.includes("OSV-DEPENDENCY");
    const depResolution=resolveRepositoryDependencies(parsedDepFiles,{maxPackages:this.limits.maxDependencyPackages});
    let osvSummary:DependencyScanSummary={
      findings:[],queriedPackages:0,succeededPackages:0,failedPackages:0,failedFilePaths:[],
      requestsAttempted:0,requestsSucceeded:0,requestsFailed:0,rateLimited:false,timedOut:false,truncated:false
    };
    if(osvEnabled && depResolution.resolvedEntries.length>0) {
      osvSummary=await this.osv.scanMany(depResolution.resolvedEntries,signal,{maxRequests:this.limits.maxOsvRequests});
      if(osvSummary.findings.length>0) {
        const room=Math.max(0,this.limits.maxFindings-findings.length);
        findings.push(...osvSummary.findings.slice(0,room));
        if(findings.length>=this.limits.maxFindings) {
          warnings.add("Finding limit reached; scan coverage is partial.");
          truncatedByFindingLimit=true;
        }
      }
    }

    if(osvEnabled) {
      if(depResolution.unsupportedManifests>0) warnings.add("Unsupported dependency lockfile or manifest format limits advisory coverage.");
      if(depResolution.malformedManifests>0 || depResolution.unresolvedDependencies.length>0) warnings.add("Invalid, unsupported or non-exact dependency declarations limit advisory coverage.");
      if(depResolution.truncatedByPackageLimit) warnings.add("Dependency package limit reached; coverage is partial.");
      if(osvSummary.truncated) warnings.add("Dependency request limit reached; coverage is partial.");
      if(osvSummary.requestsFailed>0) {
        warnings.add(osvSummary.rateLimited ? "OSV rate limit reached; dependency coverage is incomplete." : "OSV lookup unavailable; dependency coverage is incomplete.");
      }
    }

    const failedOsvPathSet=new Set(osvEnabled ? osvSummary.failedFilePaths : []);
    const incompleteDepPathSet=osvEnabled ? depResolution.incompleteFiles : new Set<string>();
    const inspectedPaths=staticCandidatePaths.filter(p=>!incompleteDepPathSet.has(p) && !failedOsvPathSet.has(p));

    signal.throwIfAborted();
    warnings.add("Pattern-based analysis can miss issues and produce false positives. Only exact or lockfile-resolved dependency versions are checked; no build or tests were executed.");
    if(placeholderCount)warnings.add(`${placeholderCount} known placeholder/environment assignments excluded from credential findings; values were not retained.`);

    const fileInspectionComplete=!tree.truncated && !excluded && !sensitivePaths && !truncatedByFileLimit && !truncatedByByteLimit && binaryOrEncodingSkipped===0 && inspected===files.length;
    const staticAnalysisComplete=oversizedLineFiles===0 && !truncatedByFindingLimit;
    const dependencyAnalysisComplete=!osvEnabled || (depResolution.unsupportedManifests===0 && depResolution.malformedManifests===0 && depResolution.unresolvedDependencies.length===0 && !depResolution.truncatedByPackageLimit);
    const vulnerabilityLookupComplete=!osvEnabled || (osvSummary.failedPackages===0 && osvSummary.requestsFailed===0 && !osvSummary.truncated);
    const coverageComplete=fileInspectionComplete && staticAnalysisComplete && dependencyAnalysisComplete && vulnerabilityLookupComplete && inspectedPaths.length===files.length;

    const reasons:CoverageReason[]=[];
    if(tree.truncated) reasons.push({code:"TREE_TRUNCATED",category:"FILE_INSPECTION",message:"GitHub truncated the repository tree response."});
    if(excluded>0) reasons.push({code:"OVERSIZED_FILES",category:"FILE_INSPECTION",message:`${excluded} supported file${excluded===1?"":"s"} exceeded the per-file byte limit.`});
    if(sensitivePaths>0) reasons.push({code:"SENSITIVE_PATHS_EXCLUDED",category:"FILE_INSPECTION",message:`${sensitivePaths} credential-bearing path${sensitivePaths===1?"":"s"} excluded.`});
    if(truncatedByFileLimit) reasons.push({code:"FILE_LIMIT_REACHED",category:"FILE_INSPECTION",message:`Repository exceeded the ${this.limits.maxFiles}-file inspection limit.`});
    if(truncatedByByteLimit) reasons.push({code:"BYTE_LIMIT_REACHED",category:"FILE_INSPECTION",message:"Scan reached the total byte limit."});
    if(binaryOrEncodingSkipped>0) reasons.push({code:"BINARY_OR_ENCODING_SKIPPED",category:"FILE_INSPECTION",message:`${binaryOrEncodingSkipped} binary or non-UTF-8 file${binaryOrEncodingSkipped===1?"":"s"} skipped.`});
    if(oversizedLineFiles>0) reasons.push({code:"OVERSIZED_SOURCE_LINES",category:"STATIC_ANALYSIS",message:`${oversizedLineFiles} file${oversizedLineFiles===1?"":"s"} contained lines exceeding 4,096 characters.`});
    if(truncatedByFindingLimit) reasons.push({code:"FINDING_LIMIT_REACHED",category:"STATIC_ANALYSIS",message:`Scan reached the ${this.limits.maxFindings}-finding cap.`});
    if(osvEnabled && depResolution.unsupportedManifests>0) reasons.push({code:"UNSUPPORTED_DEPENDENCY_MANIFEST",category:"DEPENDENCY_ANALYSIS",message:`${depResolution.unsupportedManifests} unsupported manifest or lockfile format${depResolution.unsupportedManifests===1?"":"s"} found.`});
    if(osvEnabled && depResolution.malformedManifests>0) reasons.push({code:"MALFORMED_DEPENDENCY_MANIFEST",category:"DEPENDENCY_ANALYSIS",message:`${depResolution.malformedManifests} malformed dependency file${depResolution.malformedManifests===1?"":"s"} could not be parsed.`});
    if(osvEnabled && depResolution.unresolvedDependencies.length>0) reasons.push({code:"UNRESOLVED_DEPENDENCY_RANGES",category:"DEPENDENCY_ANALYSIS",message:`${depResolution.unresolvedDependencies.length} dependency declaration${depResolution.unresolvedDependencies.length===1?"":"s"} lack exact or lockfile-resolved versions.`});
    if(osvEnabled && depResolution.truncatedByPackageLimit) reasons.push({code:"DEPENDENCY_PACKAGE_LIMIT_REACHED",category:"DEPENDENCY_ANALYSIS",message:"Resolved dependency count exceeded the per-scan package limit."});
    if(osvEnabled && osvSummary.truncated) reasons.push({code:"OSV_REQUEST_LIMIT_REACHED",category:"VULNERABILITY_LOOKUP",message:"OSV batch lookup limit was reached before all resolved packages were checked."});
    if(osvEnabled && osvSummary.rateLimited) reasons.push({code:"OSV_RATE_LIMITED",category:"VULNERABILITY_LOOKUP",message:"OSV API rate limit prevented checking all resolved packages."});
    else if(osvEnabled && osvSummary.timedOut) reasons.push({code:"OSV_TIMEOUT",category:"VULNERABILITY_LOOKUP",message:"OSV API request timed out for one or more dependency batches."});
    else if(osvEnabled && osvSummary.requestsFailed>0) reasons.push({code:"OSV_LOOKUP_FAILED",category:"VULNERABILITY_LOOKUP",message:`OSV lookup failed for ${osvSummary.failedPackages} resolved package${osvSummary.failedPackages===1?"":"s"}.`});

    const diagnostics:CoverageDiagnostics={
      fileInspection:{
        eligible:files.length,
        inspected,
        skipped:Math.max(0,files.length-inspected)+excluded+sensitivePaths,
        oversizedFiles:excluded,
        oversizedSamples:oversizedFileEntries.slice(0,20).map((f:any)=>({filePath:maskSecrets(String(f.path)),sizeBytes:Number(f.size)})),
        maxFileBytes:this.limits.maxFileBytes,
        sensitiveExcluded:sensitivePaths,
        binaryOrEncodingSkipped,
        truncatedByTreeLimit:Boolean(tree.truncated),
        truncatedByFileLimit,
        truncatedByByteLimit,
        complete:fileInspectionComplete,
      },
      staticAnalysis:{
        complete:staticAnalysisComplete,
        oversizedLineFiles,
        oversizedLinePaths,
        truncatedByFindingLimit,
        disabledRules,
      },
      dependencyAnalysis:{
        supportedManifests:depResolution.supportedManifests,
        unsupportedManifests:depResolution.unsupportedManifests,
        malformedManifests:depResolution.malformedManifests,
        resolvedPackages:depResolution.uniqueResolvedCount,
        unresolvedDependencies:depResolution.unresolvedDependencies.length,
        workspaceLinks:depResolution.workspaceLinks,
        manifestPaths:depResolution.manifestPaths.slice(0,50).map(maskSecrets),
        unsupportedPaths:depResolution.unsupportedPaths.slice(0,50).map(maskSecrets),
        unresolvedSamples:depResolution.unresolvedDependencies.slice(0,20).map(u=>({...u,filePath:maskSecrets(u.filePath),spec:maskSecrets(u.spec)})),
        truncatedByPackageLimit:depResolution.truncatedByPackageLimit,
        complete:dependencyAnalysisComplete,
      },
      vulnerabilityLookup:{
        enabled:osvEnabled,
        queriedPackages:osvSummary.queriedPackages,
        succeededPackages:osvSummary.succeededPackages,
        failedPackages:osvSummary.failedPackages,
        requestsAttempted:osvSummary.requestsAttempted,
        requestsSucceeded:osvSummary.requestsSucceeded,
        requestsFailed:osvSummary.requestsFailed,
        truncatedByRequestLimit:osvSummary.truncated,
        rateLimited:osvSummary.rateLimited,
        timedOut:osvSummary.timedOut,
        complete:vulnerabilityLookupComplete,
      },
      overall:{
        complete:coverageComplete,
        reasons,
      },
    };

    const declaredByFile=new Map<string,{filePath:string;ecosystem:"npm"|"PyPI";packages:Record<string,string>}>();
    for(const decl of depResolution.declaredSnapshots) {
      const safePath=maskSecrets(decl.filePath);
      const key=`${decl.ecosystem}:${safePath}`;
      const bucket=declaredByFile.get(key)??{filePath:safePath,ecosystem:decl.ecosystem,packages:{}};
      if(Object.keys(bucket.packages).length<1000) bucket.packages[decl.name]=decl.spec;
      declaredByFile.set(key,bucket);
    }

    const dependencySnapshot:ScanDependencySnapshot={
      resolved:depResolution.resolvedEntries.slice(0,this.limits.maxDependencyPackages).map(e=>e.dependency),
      lockfileSnapshots:depResolution.lockfileSnapshots.map(ls=>({
        filePath:maskSecrets(ls.filePath),
        ecosystem:ls.kind==="package-lock.json"||ls.kind==="pnpm-lock.yaml"||ls.kind==="yarn.lock"?"npm":"PyPI",
        packages:ls.packages,
      })),
      declaredSnapshots:[...declaredByFile.values()],
      manifestLockfileMismatches:depResolution.manifestLockfileMismatches,
      failedFilePaths:(osvEnabled?osvSummary.failedFilePaths:[]).map(maskSecrets),
    };

    const updatedVerificationCtx:VerificationContext|undefined=verificationCtx
      ? {...verificationCtx,branchHeadSha,branchAdvanced}
      : undefined;

    const nextGithubStatus:Record<string,unknown>={
      coverageDiagnostics:diagnostics,
      detectorConfig:{
        scannerVersion:SCANNER_VERSION,
        enabledRules,
        disabledRules,
        ruleSemantics:getRuleSemanticsMap(),
      },
      treeSummary:{
        totalEntries:tree.tree.length,
        truncated:Boolean(tree.truncated),
        oversizedPaths:oversizedFileEntries.slice(0,50).map((f:any)=>maskSecrets(String(f.path))),
        allTreePathsSample:tree.tree.filter((f:any)=>f.type==="blob").slice(0,2000).map((f:any)=>maskSecrets(String(f.path))),
      },
      dependencySnapshot,
      ...(updatedVerificationCtx?{verificationContext:updatedVerificationCtx}:{}),
    };

    let advisoryCache=new Map<string,any>();
    if(updatedVerificationCtx?.findingId) {
      const targetRow=await this.db.scanFinding.findUnique({where:{id:updatedVerificationCtx.findingId},select:{ruleId:true,title:true,evidence:true,references:true,description:true,filePath:true}});
      if(targetRow) advisoryCache=await prefetchAdvisoryForFinding(targetRow,this.advisories,signal);
    }

    await this.db.$transaction(async tx=>{
      await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtext(${repo.id}))`;
      // Guard finalization against a lease expiry or cancellation while processing.
      const changed=await tx.repositoryScan.updateMany({where:{id:scan.id,status:"RUNNING"},data:{status:"COMPLETED",completedAt:new Date(),warnings:[...warnings],coverageComplete,enabledRules,inspectedPaths,placeholderCount,githubStatus:nextGithubStatus as unknown as Prisma.InputJsonValue}});
      if(!changed.count) return;
      const totalFindings=await persistIntelligence(tx,{...scan,commitSha:targetCommitSha,repositoryId:repo.id,githubStatus:nextGithubStatus},findings,{coverageComplete,enabledRules,inspectedPaths,isVerificationScan:Boolean(updatedVerificationCtx)});
      const completedScan=await tx.repositoryScan.update({where:{id:scan.id},data:{totalFindings}});
      await finalizeVerificationForScan({tx,scan:completedScan,advisoryCache});
      await tx.repository.update({where:{id:repo.id},data:{commitSha:branchHeadSha,defaultBranch:metadata.defaultBranch}});
    },{timeout:30_000});
  }
  async close() {
    this.closed=true;if(this.timer)clearInterval(this.timer);
    await this.pumping;
    for(const task of this.tasks.values())task.controller.abort();
    await Promise.allSettled([...this.tasks.values()].map(t=>t.promise));
  }
}
