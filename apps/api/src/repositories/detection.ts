import ts from "typescript";
import { createHash } from "node:crypto";
import { RULES } from "./rules.js";
import type { Finding } from "./analysis.js";
export const classifications=["CONFIRMED","FALSE_POSITIVE","NEEDS_REVIEW","ACCEPTED_RISK","FIXED"] as const;
export type Classification=typeof classifications[number];
const credential=/\b(?:gh[pousr]_[A-Za-z\d]{20,255}|github_pat_[A-Za-z\d_]{20,255}|AKIA[A-Z\d]{16}|sk-[A-Za-z\d_-]{20,255})\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/;
const sensitiveName=/(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|database[_-]?url)/i;
export function placeholder(value:string,template=false) {
  const v=value.trim();
  if(!v||/^(?:\$\{[^}]+\}|process\.env(?:\.[\w]+|\[['"][\w]+['"]\])|<[^>]+>)$/.test(v))return true;
  if(v.length>=24&&entropy(v)>=4&&/[a-z]/.test(v)&&/[A-Z]/.test(v)&&/\d/.test(v))return false;
  if(/^(?:your(?:[_ -]|$)|change[_-]?me|replace[_-]|insert[_-]|example(?:[_-]|$)|sample(?:[_-]|$)|dummy(?:[_-]|$)|test(?:[_-]|$)|todo(?:[_-]|$)|placeholder|redacted|x{4,}|\*{4,})/i.test(v))return true;
  return template&&/^(?:password|secret|username|local_dev_password|dev_password|development|postgres|admin|root|not-a-real-token)$/i.test(v);
}
export function entropy(value:string) {
  const count=new Map<string,number>();for(const c of value)count.set(c,(count.get(c)??0)+1);
  return [...count.values()].reduce((sum,n)=>sum-n/value.length*Math.log2(n/value.length),0);
}
export function fingerprint(f:Pick<Finding,"ruleId"|"filePath">,identity="single") {
  // Only rule/path and a non-secret structural identity enter this hash.
  const scrub=(value:string)=>value.replace(new RegExp(credential.source,"g"),"[credential]");
  return createHash("sha256").update(JSON.stringify(["2",f.ruleId,scrub(f.filePath),scrub(identity)])).digest("hex");
}
export function detectFile(filePath:string,source:string,maxFindings=100,enabled=RULES.map(r=>r.id) as string[]) {
  const findings:Finding[]=[],placeholders:{line:number;reason:string}[]=[];
  const template=/(?:^|\/)(?:\.env(?:\.[\w-]+)*\.(?:example|sample|template)|\.env\.(?:example|sample|template))$|(?:^|\/)(?:examples?|samples?)\//i.test(filePath);
  const add=(ruleId:string,line:number,identity:string,quality="PATTERN",confidence:Finding["confidence"]="MEDIUM")=>{
    if(!enabled.includes(ruleId))return;const rule=RULES.find(r=>r.id===ruleId)!;
    const key=fingerprint({ruleId,filePath},identity),duplicate=findings.find(f=>f.fingerprint===key);
    if(duplicate){duplicate.occurrences=(duplicate.occurrences??1)+1;return;}
    if(findings.length>=maxFindings)return;
    findings.push({ruleId,filePath,fingerprint:key,occurrences:1,title:rule.title,description:rule.description,severity:rule.severity,confidence,category:rule.category,classification:"NEEDS_REVIEW",classificationReason:quality==="CREDENTIAL_FORMAT"?"Recognized credential format; authenticity and exposure impact have not been verified.":quality==="HIGH_ENTROPY"?"A credential assignment contains a high-entropy value; review whether it is a real secret.":"A supported structural pattern matched; exploitability and input provenance require contextual review.",evidenceQuality:quality,startLine:line,endLine:line,evidence:`Rule ${ruleId} matched at line ${line}. Values and source context omitted to protect credentials.`,suggestedFix:rule.fix,references:[]});
  };
  const lines=source.split(/\r?\n/);
  const incomplete=lines.some(line=>line.length>4096);
  for(let i=0;i<lines.length;i++) {
    const line=lines[i],known=credential.test(line),assignmentLine=line.slice(0,8192);
    const assignment=assignmentLine.match(/(?:^\s*(?:export\s+)?|\b(?:const|let|var)\s+|["']?)([A-Za-z_$][\w$-]{0,127})["']?\s*[:=]\s*(["'`])([^"'`\r\n]{0,4096})\2/)??assignmentLine.match(/^\s*(?:export\s+)?([A-Z][A-Z\d_]{0,127})\s*=\s*()([^\r\n#]{0,4096}?)(?:\s*#.*)?$/);
    const name=assignment?.[1]??"credential",value=assignment?.[3]?.trim();
    if(known){add("SECRET-CREDENTIAL",i+1,`binding:${assignment&&sensitiveName.test(name)?name:"credential"}`,"CREDENTIAL_FORMAT","HIGH");}
    else if(value!==undefined&&sensitiveName.test(name)) {
      if(placeholder(value,template)){placeholders.push({line:i+1,reason:"Known placeholder or environment reference; no exposed credential established."});}
      else if(value.length>=6 && !/^\s*(?:\/\/|#|\*)/.test(line)) {
        let candidate=value;
        if(/^[a-z][a-z\d+.-]*:\/\//i.test(value)){try{const url=new URL(value);candidate=decodeURIComponent(url.password);if(placeholder(candidate,template)){placeholders.push({line:i+1,reason:"Placeholder URL credential; value omitted."});continue;}}catch{}}
        if(candidate.length>=6)add("SECRET-CREDENTIAL",i+1,`binding:${name}`,candidate.length>=20&&entropy(candidate)>=3.5?"HIGH_ENTROPY":"ASSIGNMENT",template?"LOW":"MEDIUM");
      }
    }
    if(/^\s*(?:\/\/|#|\*)/.test(line))continue;
    if(/\.py$/i.test(filePath)&&/\bshell\s*=\s*True\b/.test(line))add("PY-SHELL-TRUE",i+1,"shell:true");
    if(/\.py$|(?:^|\/)\.env(?:\.[\w-]+)*$|\.env$/i.test(filePath)&&/NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|verify\s*=\s*False/.test(line))add("TLS-VERIFY-DISABLED",i+1,"tls:false","EXPLICIT_CONFIGURATION","HIGH");
  }
  if(/\.[cm]?[jt]sx?$/i.test(filePath)) {
    const kind=/\.tsx$/i.test(filePath)?ts.ScriptKind.TSX:/\.jsx$/i.test(filePath)?ts.ScriptKind.JSX:/\.[cm]?ts$/i.test(filePath)?ts.ScriptKind.TS:ts.ScriptKind.JS;
    const tree=ts.createSourceFile(filePath,source,ts.ScriptTarget.Latest,true,kind);
    const functions=new Set<string>(),namespaces=new Set<string>();
    const child=(n:ts.Node|undefined)=>!!n&&ts.isStringLiteral(n)&&["child_process","node:child_process"].includes(n.text);
    for(const stmt of tree.statements) {
      if(ts.isImportDeclaration(stmt)&&child(stmt.moduleSpecifier)){const b=stmt.importClause?.namedBindings;if(b&&ts.isNamedImports(b))for(const e of b.elements)if(["exec","execSync"].includes(e.propertyName?.text??e.name.text))functions.add(e.name.text);if(b&&ts.isNamespaceImport(b))namespaces.add(b.name.text);if(stmt.importClause?.name)namespaces.add(stmt.importClause.name.text);}
      if(ts.isVariableStatement(stmt))for(const d of stmt.declarationList.declarations)if(d.initializer&&ts.isCallExpression(d.initializer)&&ts.isIdentifier(d.initializer.expression)&&d.initializer.expression.text==="require"&&child(d.initializer.arguments[0])){if(ts.isIdentifier(d.name))namespaces.add(d.name.text);if(ts.isObjectBindingPattern(d.name))for(const e of d.name.elements)if(ts.isIdentifier(e.name)&&["exec","execSync"].includes(e.propertyName?.getText(tree)??e.name.text))functions.add(e.name.text);}
    }
    const symbol=(text:string)=>credential.test(text)?"credential":text.replace(/[^\w$]/g,"").slice(0,80);
    const shape=(node:ts.Node|undefined,depth=0):string=>{
      if(!node)return "none";if(depth>3)return String(node.kind);
      if(ts.isIdentifier(node))return symbol(node.text);
      if(ts.isStringLiteralLike(node)||ts.isNumericLiteral(node)||ts.isNoSubstitutionTemplateLiteral(node))return `literal:${node.kind}`;
      if(ts.isPropertyAccessExpression(node))return `${shape(node.expression,depth+1)}.${symbol(node.name.text)}`;
      const children:ts.Node[]=[];ts.forEachChild(node,n=>{if(children.length<6)children.push(n);});
      return `${node.kind}(${children.map(n=>shape(n,depth+1)).join(",")})`;
    };
    const scope=(node:ts.Node)=>{let p=node.parent;while(p){if((ts.isFunctionDeclaration(p)||ts.isMethodDeclaration(p)||ts.isFunctionExpression(p))&&p.name&&ts.isIdentifier(p.name))return symbol(p.name.text);if(ts.isArrowFunction(p)&&ts.isVariableDeclaration(p.parent)&&ts.isIdentifier(p.parent.name))return symbol(p.parent.name.text);p=p.parent;}return "module";};
    const visit=(node:ts.Node)=>{
      const line=tree.getLineAndCharacterOfPosition(node.getStart(tree)).line+1;
      if(ts.isCallExpression(node)||ts.isNewExpression(node)) {
        const callee=node.expression;
        if(ts.isIdentifier(callee)&&["eval","Function"].includes(callee.text))add("JS-DYNAMIC-EVAL",line,`scope:${scope(node)}:dynamic:${shape(node.arguments?.[0])}`,"AST_CALL");
        if(ts.isIdentifier(callee)&&functions.has(callee.text)||ts.isPropertyAccessExpression(callee)&&ts.isIdentifier(callee.expression)&&namespaces.has(callee.expression.text)&&["exec","execSync"].includes(callee.name.text))add("JS-SHELL-EXEC",line,`scope:${scope(node)}:shell:${shape(node.arguments?.[0])}`,"AST_IMPORT_RESOLVED","HIGH");
      }
      if(ts.isBinaryExpression(node)&&node.operatorToken.kind===ts.SyntaxKind.EqualsToken&&ts.isPropertyAccessExpression(node.left)&&node.left.name.text==="innerHTML"&&(!ts.isStringLiteralLike(node.right)||/<(?:script|iframe)|\bon\w+\s*=|javascript:/i.test(node.right.text)))add("JS-HTML-SINK",line,`scope:${scope(node)}:html:${shape(node.left)}:${shape(node.right)}`,"AST_ASSIGNMENT");
      if(ts.isPropertyAssignment(node)&&node.name.getText(tree).replace(/["']/g,"")==="rejectUnauthorized"&&node.initializer.kind===ts.SyntaxKind.FalseKeyword)add("TLS-VERIFY-DISABLED",line,"tls:false","AST_CONFIGURATION","HIGH");
      if(ts.isBinaryExpression(node)&&node.operatorToken.kind===ts.SyntaxKind.EqualsToken&&node.left.getText(tree)==="process.env.NODE_TLS_REJECT_UNAUTHORIZED"&&ts.isStringLiteralLike(node.right)&&node.right.text==="0")add("TLS-VERIFY-DISABLED",line,"tls:false","AST_CONFIGURATION","HIGH");
      if(ts.isJsxAttribute(node)&&node.name.getText(tree)==="dangerouslySetInnerHTML")add("JS-HTML-SINK",line,`scope:${scope(node)}:react-html`,"AST_JSX");
      ts.forEachChild(node,visit);
    };
    visit(tree);
  }
  return {findings,placeholders,incomplete};
}
