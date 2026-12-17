export const RULES = [
  {id:"SECRET-CREDENTIAL",category:"CREDENTIAL",title:"Potential hardcoded credential",description:"Credential formats, assignments and entropy are evaluated in context; validity is not tested.",severity:"HIGH",enabled:true,configurable:false,documentation:"https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",fix:"Rotate a real exposed credential and move it to a server-side secret manager. Placeholder values do not require rotation.",before:"const apiKey = '<credential omitted>';",after:"const apiKey = process.env.SERVICE_API_KEY;\nif (!apiKey) throw new Error('Missing server configuration');"},
  {id:"JS-DYNAMIC-EVAL",category:"INJECTION",title:"Dynamic code execution",description:"JavaScript AST call or constructor for eval/Function; no data-flow proof.",severity:"HIGH",enabled:true,configurable:true,documentation:"https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval",fix:"Replace dynamic execution with explicit parsing and allowlisted operations. Verify that untrusted input cannot reach this call.",before:"const value = eval(untrustedInput);",after:"const value = JSON.parse(untrustedInput);\n// Validate the parsed value against the expected schema."},
  {id:"JS-HTML-SINK",category:"XSS",title:"Potential unsafe HTML rendering",description:"Dynamic innerHTML assignment or React dangerouslySetInnerHTML; sanitization requires review.",severity:"MEDIUM",enabled:true,configurable:true,documentation:"https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML",fix:"Use textContent for plain text; if HTML is required, use a reviewed sanitizer and test malicious payloads.",before:"element.innerHTML = untrustedInput;",after:"element.textContent = untrustedInput;"},
  {id:"JS-SHELL-EXEC",category:"INJECTION",title:"Shell execution requires input review",description:"AST-resolved node:child_process exec/execSync calls; RegExp.exec is excluded.",severity:"HIGH",enabled:true,configurable:true,documentation:"https://nodejs.org/api/child_process.html",fix:"Use execFile/spawn with a fixed executable, separate validated arguments and shell disabled.",before:"exec('tool ' + untrustedInput);",after:"execFile('/trusted/path/to/tool', [validatedArgument]);\n// Validate input and confirm the executable path before use."},
  {id:"PY-SHELL-TRUE",category:"INJECTION",title:"Python shell execution enabled",description:"Pattern for shell=True outside comments; arguments and trust boundaries require review.",severity:"HIGH",enabled:true,configurable:true,documentation:"https://docs.python.org/3/library/subprocess.html#security-considerations",fix:"Use subprocess with an argument list and shell=False; validate every argument.",before:"subprocess.run(command, shell=True)",after:"subprocess.run(['/trusted/tool', validated_argument], shell=False, check=True)"},
  {id:"TLS-VERIFY-DISABLED",category:"CONFIGURATION",title:"TLS certificate verification disabled",description:"Explicit disabled certificate verification; deployment context requires review.",severity:"HIGH",enabled:true,configurable:true,documentation:"https://nodejs.org/api/tls.html",fix:"Enable certificate verification and configure an appropriate trusted CA.",before:"const options = { rejectUnauthorized: false };",after:"const options = { rejectUnauthorized: true };"},
  {id:"OSV-DEPENDENCY",category:"DEPENDENCY",title:"Affected dependency version",description:"Exact version appears in OSV advisory metadata. Reachability, exploitability and severity need review.",severity:"MEDIUM",enabled:true,configurable:true,documentation:"https://osv.dev/",fix:"Review the advisory, select a verified unaffected version, upgrade and run compatibility/security tests.",before:"// Affected exact dependency version",after:"// Install a version verified against the advisory; do not invent a fixed version."},
] as const;
export const RULE_SEMANTICS_VERSIONS: Record<string, string> = {
  "SECRET-CREDENTIAL": "2.0.0",
  "JS-DYNAMIC-EVAL": "2.0.0",
  "JS-HTML-SINK": "2.0.0",
  "JS-SHELL-EXEC": "2.0.0",
  "PY-SHELL-TRUE": "2.0.0",
  "TLS-VERIFY-DISABLED": "2.0.0",
  "OSV-DEPENDENCY": "2.0.0",
};

export function getRuleSemanticsMap(overrides?: Record<string, string>): Record<string, string> {
  return { ...RULE_SEMANTICS_VERSIONS, ...(overrides ?? {}) };
}

export function enabledRuleIds(overrides:unknown):string[] {
  const settings=overrides&&typeof overrides==="object"&&!Array.isArray(overrides)?overrides as Record<string,unknown>:{};
  return RULES.filter(r=>!r.configurable||settings[r.id]!==false).map(r=>r.id);
}
