import { useEffect, useRef, useState } from "react";
import type { Api, Project, Repository, RepositoryScan } from "./api";
import { classifications, message, severities, validGithubUrl } from "./api";
import { FindingIntelligence, RuleManagement, ScanComparison } from "./Intelligence";
import { Badge, Empty, Form, field, Loading, Modal, PanelTitle, useLoad } from "./ui";

type Mode="GitHub Repositories"|"Repository Scanner"|"Scan History"|"Findings";
export function RepositoryHub({api,projects,manage,mode,changed}:{api:Api;projects:Project[];manage:boolean;mode:Mode;changed:(text:string)=>void}) {
  const [projectId,setProject]=useState(projects[0]?.id??"");
  const project=projects.find(p=>p.id===projectId)??projects[0];
  if(!project)return <Empty><h3>Create a project to connect a repository</h3><p>A workspace owner or admin can add a project.</p></Empty>;
  return <>
    <label>Project<select aria-label="Repository project" value={project.id} onChange={e=>setProject(e.target.value)}>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select></label>
    <ProjectRepositories key={project.id} {...{api,manage,mode,changed}} projectId={project.id}/>
  </>;
}
function ProjectRepositories({api,manage,mode,changed,projectId}:{api:Api;manage:boolean;mode:Mode;changed:(text:string)=>void;projectId:string}) {
  const [tick,refresh]=useState(0),[selected,select]=useState("");
  const {data,error}=useLoad(()=>api.repositories(projectId),[api,projectId,tick],true);
  const repos=data?.repositories??[],repo=repos.find(r=>r.id===selected)??repos[0];
  function updated(text:string) {refresh(n=>n+1);changed(text);}
  return <div className="repository-stack">
    {mode==="GitHub Repositories" && <section className="card"><PanelTitle icon="project">Connect a public GitHub repository</PanelTitle>
      <p className="muted">Analyze source without executing repository code. Private repositories require a future GitHub App integration.</p>
      {manage ? <Form action="Connect repository" submit={async d=>{
        const url=field(d,"repositoryUrl");if(!validGithubUrl(url))throw Error("Enter a valid HTTPS github.com owner/repository URL.");
        const result=await api.connectRepository(projectId,url);select(result.id);updated("Repository connected.");
      }}><label>GitHub repository URL<input type="url" name="repositoryUrl" required maxLength={1000} placeholder="https://github.com/owner/repository"/></label></Form> : <p>Workspace owners and admins can connect repositories and start scans.</p>}
    </section>}
    {error?<p role="alert">{error} <button onClick={()=>refresh(n=>n+1)}>Retry repositories</button></p>:!data?<Loading/>:!repos.length?<Empty><h3>No connected repositories</h3><p>Open GitHub Repositories to connect a public repository to this project.</p></Empty>:<>
      <label>Connected repository<select aria-label="Connected repository" value={repo.id} onChange={e=>select(e.target.value)}>{repos.map(r=><option key={r.id} value={r.id}>{r.owner}/{r.name} ({r.branch})</option>)}</select></label>
      <RepositoryContent key={repo.id} {...{api,repo,manage,mode}} changed={updated}/>
    </>}
  </div>;
}
function RepositoryContent({api,repo,manage,mode,changed}:{api:Api;repo:Repository;manage:boolean;mode:Mode;changed:(text:string)=>void}) {
  const [tick,refresh]=useState(0),[scanId,setScan]=useState(""),[historyPage,setHistoryPage]=useState(1);
  const [disconnect,setDisconnect]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState("");
  const history=useLoad(()=>api.scans(repo.id,historyPage),[api,repo.id,tick,historyPage],true);
  const selected=scanId||history.data?.scans[0]?.id||"";
  const current=useLoad(async()=>selected?api.scan(selected):undefined,[api,selected,tick],true);
  const wasActive=useRef(false);
  const active=current.data && ["QUEUED","RUNNING"].includes(current.data.status);
  useEffect(()=>{
    if(wasActive.current&&current.data?.status==="COMPLETED")changed("Repository scan completed.");
    wasActive.current=!!active;
  },[active,current.data?.status]);
  useEffect(()=>{if(!active)return;const timer=setInterval(()=>refresh(n=>n+1),1500);return()=>clearInterval(timer);},[active]);
  async function start() {
    if(busy)return;setBusy(true);setError("");
    try {const scan=await api.startScan(repo.id);setScan(scan.id);refresh(n=>n+1);}
    catch(e){setError(message(e));}finally{setBusy(false);}
  }
  return <>
    <section className="card"><PanelTitle icon="project" end={<Badge value={repo.status}/>}>{repo.owner}/{repo.name}</PanelTitle>
      {repo.description&&<p>{repo.description}</p>}
      <dl className="properties"><div><dt>Branch</dt><dd>{repo.branch}</dd></div><div><dt>Latest known commit</dt><dd><code>{repo.commitSha.slice(0,12)}</code></dd></div><div><dt>Language</dt><dd>{repo.language??"Unknown"}</dd></div><div><dt>Visibility</dt><dd>{repo.visibility}</dd></div></dl>
      <div className="actions"><a href={repo.url} target="_blank" rel="noreferrer">Open on GitHub</a>{manage&&<button className="primary" disabled={busy||!!active} onClick={()=>void start()}>{busy?"Queueing…":active?"Scan in progress":"Start scan"}</button>}{manage&&mode==="GitHub Repositories"&&<button disabled={!!active} onClick={()=>setDisconnect(true)}>Disconnect repository</button>}</div>
      {error&&<p role="alert">{error}</p>}
    </section>
    {history.error&&<p role="alert">{history.error} <button onClick={()=>refresh(n=>n+1)}>Retry scans</button></p>}
    {mode==="GitHub Repositories"&&<RuleManagement {...{api,manage}} repositoryId={repo.id}/>}
    {mode==="Scan History"&&history.data&&<ScanComparison api={api} repositoryId={repo.id} scans={history.data.scans}/>}
    {mode==="Scan History"&&history.data&&<section className="card"><PanelTitle icon="clock">Scan history</PanelTitle>
      {history.data.scans.map(s=><button className="scan-history-row" aria-pressed={s.id===selected} key={s.id} onClick={()=>setScan(s.id)}><span>{new Date(s.createdAt).toLocaleString()}</span><Badge value={s.status}/><code>{s.commitSha?.slice(0,12)??"Pending"}</code><span>{s.totalFindings} findings</span></button>)}
      <div className="actions"><button disabled={historyPage===1} onClick={()=>setHistoryPage(p=>p-1)}>Previous scans</button><span>Page {historyPage}</span><button disabled={historyPage*25>=history.data.total} onClick={()=>setHistoryPage(p=>p+1)}>Next scans</button></div>
    </section>}
    {selected ? current.error?<p role="alert">{current.error} <button onClick={()=>refresh(n=>n+1)}>Retry scan</button></p>:current.data?.id===selected?<ScanResults key={selected} api={api} scan={current.data} manage={manage} refresh={()=>refresh(n=>n+1)} changed={changed}/>:<Loading/>:<p className="muted">No scans yet. Start a scan to inspect this repository.</p>}
    {disconnect&&<Modal title="Disconnect repository" close={()=>setDisconnect(false)}><p>This removes the connection, scans and findings. Bug reports already created from findings are retained.</p><Form action="Confirm disconnect" submit={async()=>{await api.disconnectRepository(repo.id);changed("Repository disconnected.");}}><label><input type="checkbox" required/> I understand scan history will be removed.</label></Form></Modal>}
  </>;
}
function ScanResults({api,scan,manage,refresh,changed}:{api:Api;scan:RepositoryScan;manage:boolean;refresh:()=>void;changed:(text:string)=>void}) {
  const [revision,reload]=useState(0);
  const [classification,setClassification]=useState(""),[confidence,setConfidence]=useState(""),[ruleId,setRuleId]=useState(""),[filePath,setFilePath]=useState("");
  const [severity,setSeverity]=useState(""),[status,setStatus]=useState(""),[query,setQuery]=useState(""),[sort,setSort]=useState("severity"),[page,setPage]=useState(1),[finding,setFinding]=useState("");
  const [search,setSearch]=useState("");
  useEffect(()=>{const t=setTimeout(()=>{setQuery(search);setPage(1);},250);return()=>clearTimeout(t);},[search]);
  const result=useLoad(()=>api.findings(scan.id,{severity,status,q:query,sort,page:String(page),classification,confidence,ruleId,filePath}),[api,scan.id,scan.status,scan.totalFindings,severity,status,query,sort,page,revision,classification,confidence,ruleId,filePath]);
  return <>
    <section className="card"><PanelTitle icon="activity" end={<Badge value={scan.status}/>}>Repository scan</PanelTitle>
      <p role="status">{scan.status==="QUEUED"?"Waiting for a scan worker.":scan.status==="RUNNING"?`Inspecting source files: ${scan.filesInspected} of ${scan.filesEligible} eligible files.`:`${scan.filesInspected} files inspected · ${scan.totalFindings} findings`}</p>
      <dl className="properties"><div><dt>Commit</dt><dd><code>{scan.commitSha??"Pending"}</code></dd></div><div><dt>Started</dt><dd>{scan.startedAt?new Date(scan.startedAt).toLocaleString():"Pending"}</dd></div><div><dt>Completed</dt><dd>{scan.completedAt?new Date(scan.completedAt).toLocaleString():"Pending"}</dd></div><div><dt>Scanner version</dt><dd>{scan.scannerVersion}</dd></div></dl>
      {scan.error&&<p role="alert">{scan.error}</p>}
      {!!scan.placeholderCount&&<p>{scan.placeholderCount} known placeholder/environment assignments excluded from credential findings.</p>}
      {scan.status==="COMPLETED"&&!scan.coverageComplete&&<p role="alert">Coverage is partial or unavailable for this historical scan. Missing findings do not establish a verified fix.</p>}
      {scan.warnings.length>0&&<details><summary>Coverage and scanner limitations</summary><ul>{scan.warnings.map(w=><li key={w}>{w}</li>)}</ul></details>}
    </section>
    {scan.status==="COMPLETED"&&<section className="card"><PanelTitle icon="shield">Scan findings</PanelTitle>
      {result.data?.analytics&&<><div className="severity-summary" aria-label="Finding classifications">{classifications.map(c=><span key={c}>{c.replaceAll("_"," ")}: {result.data!.analytics!.classifications.find(x=>x.value===c)?.count??0}</span>)}</div><div className="severity-summary" aria-label="Confidence analytics">{["HIGH","MEDIUM","LOW"].map(c=><span key={c}>{c} confidence: {result.data!.analytics!.confidence.find(x=>x.value===c)?.count??0}</span>)}</div></>}
      <div className="severity-summary">{[...severities].reverse().map(s=><span key={s}><Badge value={s}/> {result.data?.summary.find(row=>row.severity===s)?._count??0}</span>)}</div>
      <div className="finding-filters"><label>Search findings<input type="search" aria-label="Search findings" maxLength={200} value={search} onChange={e=>setSearch(e.target.value)}/></label>
        <label>Classification<select aria-label="Finding classification" value={classification} onChange={e=>{setClassification(e.target.value);setPage(1);}}><option value="">All classifications</option>{classifications.map(c=><option key={c} value={c}>{c.replaceAll("_"," ")}</option>)}</select></label>
        <label>Confidence<select aria-label="Finding confidence" value={confidence} onChange={e=>{setConfidence(e.target.value);setPage(1);}}><option value="">All confidence levels</option>{["HIGH","MEDIUM","LOW"].map(c=><option key={c}>{c}</option>)}</select></label>
        <label>File path<input aria-label="Finding file path" maxLength={400} value={filePath} onChange={e=>{setFilePath(e.target.value);setPage(1);}}/></label>
        <label>Detection rule<select aria-label="Finding rule" value={ruleId} onChange={e=>{setRuleId(e.target.value);setPage(1);}}><option value="">All rules</option>{["SECRET-CREDENTIAL","JS-DYNAMIC-EVAL","JS-HTML-SINK","JS-SHELL-EXEC","PY-SHELL-TRUE","TLS-VERIFY-DISABLED","OSV-DEPENDENCY"].map(r=><option key={r}>{r}</option>)}</select></label>
        <label>Severity<select aria-label="Finding severity" value={severity} onChange={e=>{setSeverity(e.target.value);setPage(1);}}><option value="">All severities</option>{severities.map(s=><option key={s}>{s}</option>)}</select></label>
        <label>Status<select aria-label="Finding status" value={status} onChange={e=>{setStatus(e.target.value);setPage(1);}}><option value="">All statuses</option>{["OPEN","RESOLVED","DISMISSED","REPORTED"].map(s=><option key={s}>{s}</option>)}</select></label>
        <label>Sort<select value={sort} onChange={e=>{setSort(e.target.value);setPage(1);}}><option value="severity">Severity</option><option value="file">File</option></select></label>
      </div>
      {result.error?<p role="alert">{result.error} <button onClick={()=>reload(n=>n+1)}>Retry findings</button></p>:!result.data?<Loading/>:<><div className="table-wrap"><table><thead><tr><th>Finding</th><th>Severity</th><th>Location</th><th>Confidence</th><th>Status</th></tr></thead><tbody>{result.data.findings.map(f=><tr key={f.id}><td><button className="text-button" onClick={()=>setFinding(f.id)}>{f.title}</button><small>{f.ruleId}</small></td><td><Badge value={f.severity}/></td><td>{f.filePath}:{f.startLine}</td><td>{f.confidence}</td><td><Badge value={f.status}/></td></tr>)}</tbody></table></div>
        {!result.data.findings.length&&<p>No matching findings. This does not prove the repository is free from issues.</p>}
        <div className="actions"><button disabled={page===1} onClick={()=>setPage(p=>p-1)}>Previous findings</button><span>{result.data.total} results · Page {page}</span><button disabled={page*25>=result.data.total} onClick={()=>setPage(p=>p+1)}>Next findings</button></div></>}
    </section>}
    {finding&&<Modal title="Finding details" variant="drawer" close={()=>setFinding("")}><FindingDetail {...{api,manage}} id={finding} reviewed={()=>{reload(n=>n+1);refresh();}} done={text=>{setFinding("");reload(n=>n+1);refresh();changed(text);}}/></Modal>}
  </>;
}
export function FindingDetail({api,id,manage,done,reviewed}:{api:Api;id:string;manage:boolean;done:(text:string)=>void;reviewed?:()=>void}) {
  const [revision,refresh]=useState(0),[linkedReport,setLinkedReport]=useState<{title:string;description:string;status:string}>(),[reportError,setReportError]=useState("");
  const {data:f,error}=useLoad(()=>api.finding(id),[api,id,revision],true);
  if(error)return <p role="alert">{error}</p>;if(!f)return <Loading/>;
  return <div className="finding-detail"><h3>{f.title}</h3><Badge value={f.severity}/><p>{f.description}</p>
    <dl className="properties"><div><dt>Rule</dt><dd>{f.ruleId}</dd></div><div><dt>Confidence</dt><dd>{f.confidence}</dd></div><div><dt>Location</dt><dd>{f.filePath}:{f.startLine}-{f.endLine}</dd></div></dl>
    <h4>Detection evidence</h4><pre>{f.evidence}</pre><h4>Suggested remediation</h4><p>{f.suggestedFix}</p><p className="muted">{f.ai.reason}</p>
    <FindingIntelligence {...{api,f,manage}} updated={()=>{refresh(n=>n+1);reviewed?.();}}/>
    {f.references.filter(url=>url.startsWith("https://osv.dev/vulnerability/")).map(url=><p key={url}><a href={url} target="_blank" rel="noreferrer">View vulnerability advisory</a></p>)}
    {manage&&<Form action="Update finding status" submit={async d=>{await api.findingStatus(id,field(d,"resolutionStatus"));done("Finding status updated.");}}><label>Resolution status<select name="resolutionStatus" defaultValue={f.status==="REPORTED"?"OPEN":f.status}><option>OPEN</option><option>RESOLVED</option><option>DISMISSED</option></select></label></Form>}
    {f.reportId?<><p>Linked Bug Report: <code>{f.reportId}</code>.</p><button onClick={async()=>{try{setLinkedReport(await api.report(f.reportId!));}catch(e){setReportError(message(e));}}}>Open linked Bug Report</button>{reportError&&<p role="alert">{reportError}</p>}{linkedReport&&<section><h4>{linkedReport.title}</h4><Badge value={linkedReport.status}/><p className="preserve-lines">{linkedReport.description}</p></section>}</>:f.classification==="FALSE_POSITIVE"||f.classification==="FIXED"?<p>This classification does not require a new Bug Report.</p>:<Form action="Create Bug Report" submit={async()=>{await api.findingReport(id);done("Bug report created from finding.");}}><label><input type="checkbox" required/> I reviewed this potential finding and want to track it as a bug report.</label></Form>}
  </div>;
}
