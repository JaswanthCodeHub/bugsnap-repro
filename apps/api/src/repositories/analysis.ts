import { detectFile } from "./detection.js";
import type { Classification } from "./detection.js";
export type Finding = {
  fingerprint?:string; category?:string; classification?:Classification; classificationReason?:string; evidenceQuality?:string; occurrences?:number;
  ruleId: string; title: string; description: string; severity: "LOW"|"MEDIUM"|"HIGH"|"CRITICAL";
  confidence: "LOW"|"MEDIUM"|"HIGH"; filePath: string; startLine: number; endLine: number;
  evidence: string; suggestedFix: string; references: string[];
};
export const SCANNER_VERSION = "2.0.0";
const secretPattern = /(?:\b(?:gh[pousr]_[A-Za-z\d]{20,255}|github_pat_[A-Za-z\d_]{20,255}|AKIA[A-Z\d]{16})\b|\bsk-[A-Za-z\d_-]{20,255}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g;
const assignment = /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*(["'`])([^"'`\r\n]{6,500})\1/gi;
const envAssignment = /^\s*(?:export\s+)?(?:[A-Z\d_]*_)?(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_TOKEN|CLIENT_SECRET)\s*=\s*([^\s"'`#][^\r\n#]{5,499})/i;
export function maskSecrets(text: string) {
  // Evidence is deliberately omitted: even an unrecognized credential must not be persisted.
  return text.replace(secretPattern,"[REDACTED]").replace(assignment, "credential = [REDACTED]")
    .replace(/\b(?:[A-Z\d_]*_)?(?:TOKEN|PRIVATE_KEY)\s*[=:]\s*[^\s,;]+/gi,"credential = [REDACTED]")
    .replace(/^\s*(?:export\s+)?(?:[A-Z\d_]*_)?(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_TOKEN|CLIENT_SECRET)\s*=\s*[^\r\n]+/gim, "credential = [REDACTED]")
    .replace(/([a-z][a-z\d+.-]*:\/\/)[^\s/@]+:[^\s/@]+@/gi,"$1[REDACTED]@");
}
export function analyzeSource(filePath: string, source: string, maxFindings = 100): Finding[] {
  return detectFile(filePath,source,maxFindings).findings;
}
export const analyzeFile=detectFile;

export function dependencyCoverage(filePath:string,source:string) {
  const exact=/^\d+\.\d+\.\d+(?:-[a-z\d.-]+)?$/i;
  try {
    if(/(^|\/)package(?:-lock)?\.json$/.test(filePath)) {
      const json=JSON.parse(source);
      if(!json||typeof json!=="object"||Array.isArray(json))return false;
      if(/package-lock\.json$/.test(filePath)) {
        if(!json.packages||typeof json.packages!=="object"||Array.isArray(json.packages))return false;
        const entries=Object.entries(json.packages).filter(([key])=>key.includes("node_modules/"));
        return entries.length<=100&&entries.every(([,value])=>!!value&&typeof value==="object"&&exact.test((value as {version?:string}).version??""));
      }
      if(Object.keys(json.optionalDependencies??{}).length||Object.keys(json.peerDependencies??{}).length)return false;
      const sections=[json.dependencies??{},json.devDependencies??{}];
      if(sections.some(s=>!s||typeof s!=="object"||Array.isArray(s)))return false;
      const entries=Object.entries({...sections[0],...sections[1]});
      return entries.length<=100&&entries.every(([,version])=>typeof version==="string"&&exact.test(version));
    }
    if(/(^|\/)requirements\.txt$/.test(filePath)) {
      const lines=source.split(/\r?\n/).map(s=>s.trim()).filter(s=>s&&!s.startsWith("#"));
      return lines.length<=100&&lines.every(s=>/^[a-z\d_.-]+==\d+(?:\.\d+){1,3}(?:[a-z\d.]+)?\s*(?:#.*)?$/i.test(s));
    }
    return true;
  } catch {return false;}
}

export type Dependency = {name:string; version:string; ecosystem:"npm"|"PyPI"};
export function dependencies(filePath:string,source:string): Dependency[] {
  const result: Dependency[] = [];
  const add = (name:unknown,version:unknown,ecosystem:Dependency["ecosystem"]) => {
    if (typeof name !== "string" || name.length>200 || !/^(?:@[a-z\d_.-]+\/)?[a-z\d_.-]+$/i.test(name) || typeof version !== "string") return;
    const exact = ecosystem === "npm" ? /^\d+\.\d+\.\d+(?:-[a-z\d.-]+)?$/i : /^\d+(?:\.\d+){1,3}(?:[a-z\d.]+)?$/i;
    if (exact.test(version)) result.push({name,version,ecosystem});
  };
  try {
    if (/(^|\/)package-lock\.json$/.test(filePath)) {
      const json = JSON.parse(source);
      for (const [key, value] of Object.entries(json.packages ?? {}) as [string,any][]) {
        if (!key || !key.includes("node_modules/")) continue;
        add(value.name ?? key.split("node_modules/").at(-1),value.version,"npm");
      }
    } else if (/(^|\/)package\.json$/.test(filePath)) {
      const json = JSON.parse(source);
      for (const [name,version] of Object.entries({...json.dependencies,...json.devDependencies})) add(name,version,"npm");
    } else if (/(^|\/)requirements\.txt$/.test(filePath)) {
      for (const line of source.split(/\r?\n/)) { const match=line.match(/^\s*([a-z\d_.-]+)==([a-z\d.]+)\s*(?:#.*)?$/i); if(match) add(match[1],match[2],"PyPI"); }
    }
  } catch { /* Invalid manifests are reported by orchestration as unsupported/incomplete coverage. */ }
  return [...new Map(result.map(d=>[`${d.ecosystem}:${d.name}:${d.version}`,d])).values()].slice(0,100);
}
