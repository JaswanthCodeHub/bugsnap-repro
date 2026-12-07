import { boundedJson, type Fetcher } from "./github.js";
import type { Dependency, Finding } from "./analysis.js";
export class DependencyScanner {
  constructor(private fetcher: Fetcher = fetch) {}
  async scan(filePath:string, packages:Dependency[], signal:AbortSignal):Promise<Finding[]> {
    if (!packages.length) return [];
    const response = await this.fetcher("https://api.osv.dev/v1/querybatch", {
      method:"POST",redirect:"error",signal:AbortSignal.any([signal,AbortSignal.timeout(10_000)]),
      headers:{"Content-Type":"application/json"},body:JSON.stringify({queries:packages.map(p=>({package:{name:p.name,ecosystem:p.ecosystem},version:p.version}))})
    });
    if (!response.ok) { await response.body?.cancel(); throw new Error("OSV unavailable"); }
    const data = await boundedJson(response,1_000_000);
    if (!Array.isArray(data.results) || data.results.length !== packages.length) throw new Error("Invalid OSV response");
    const findings: Finding[]=[];
    for(let i=0;i<packages.length;i++) {
      for(const v of (data.results[i]?.vulns ?? []).slice(0,10)) {
        if(typeof v.id!=="string" || !/^[A-Z\d-]{1,100}$/i.test(v.id)) continue;
        const p=packages[i];
        findings.push({ruleId:"OSV-DEPENDENCY", title:`${v.id}: ${p.name}`.slice(0,200),description:`OSV reports ${p.name}@${p.version} (${p.ecosystem}) as affected. Severity and fixed versions have not been resolved; review the linked advisory.`,
          severity:"MEDIUM",confidence:"HIGH",filePath,startLine:1,endLine:1,evidence:`Package ${p.name}, exact version ${p.version}, advisory ${v.id}. Severity is unknown; MEDIUM is a triage default.`,
          suggestedFix:"Review the advisory for affected and fixed versions, upgrade to a verified safe version, and rerun your tests.",references:[`https://osv.dev/vulnerability/${v.id}`]});
      }
    }
    return findings;
  }
}
