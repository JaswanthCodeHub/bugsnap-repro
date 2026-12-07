import { RULES } from "./rules.js";
import type { Finding } from "./analysis.js";
export function safeSuggestedCode(code:string) {
  return code.length<=4000&&!/\b(?:eval|exec|execSync|Function)\s*\(|shell\s*[:=]\s*(?:true|True)|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|\b(?:ghp_|github_pat_|sk-)[A-Za-z\d_]{15,}|\brm\s+-rf|DROP\s+DATABASE|migrate\s+reset|reset\s+--hard|docker\s+.+down\s+.+-v/i.test(code);
}
export function validRemediationDiff(diff:string,path:string) {
  return path.length<=400&&!/[\r\n\x00-\x1f\\]/.test(path)&&!path.startsWith("/")&&!path.split("/").includes("..")&&diff.length<=12_000&&diff.startsWith(`--- a/${path}\n+++ b/${path}\n@@ `)&&diff.split("\n").filter(l=>l.startsWith("--- ")||l.startsWith("+++ ")).length===2;
}
export function remediationFor(f:Finding) {
  const rule=RULES.find(r=>r.id===f.ruleId),before=rule?.before??"// Context unavailable",after=rule?.after??"// Review the finding and obtain source context before editing.";
  // These are registry examples, never reconstructed or invented repository source.
  const diff=[`--- a/${f.filePath}`,`+++ b/${f.filePath}`,`@@ -1,${before.split("\n").length} +1,${after.split("\n").length} @@`,...before.split("\n").map(l=>"-"+l),...after.split("\n").map(l=>"+"+l)].join("\n");
  if(!validRemediationDiff(diff,f.filePath))throw Error("Unsafe remediation location");
  return {kind:"ILLUSTRATIVE_EXAMPLE",applicablePatch:false,sourceContextAvailable:false,summary:rule?.fix??f.suggestedFix,filePath:f.filePath,startLine:f.startLine,endLine:f.endLine,beforeExample:before,afterExample:after,diff,
    explanation:"Illustrative rule example; the before/after text is not your repository source. Do not apply this as a patch. Inspect the pinned source location and adapt the change manually.",
    securityImplications:"Review input trust, credential exposure and security behavior before making the change. No repository files are modified.",
    verificationSteps:["Inspect the exact commit and source location.","Apply a reviewed change manually and run focused security and regression tests.","Push through your normal review process, then rescan a different commit with matching rules and adequate file coverage."],
    regressionRisks:["Replacing dynamic behavior can change accepted inputs.","HTML-to-text, process execution and TLS changes can affect existing integrations."],
    remainingUncertainty:"Source context and data flow are unavailable to this preview; no fix or test result is verified."};
}
