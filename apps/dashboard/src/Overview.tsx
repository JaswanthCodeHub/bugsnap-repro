import type { CSSProperties } from "react";
import { useState } from "react";
import type { Api, Project, Report } from "./api";
import { classifications, statuses, severities, label } from "./api";
import { Badge, Empty, Loading, PanelTitle, useLoad } from "./ui";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";
import { ReportTable } from "./Reports";

interface Props {
  api:Api; workspaceId:string;
  rows: Report[]; projects: Project[]; manage: boolean;
  open: (id: string) => void; select: (id: string) => void; viewAll: () => void;
}
export default function Overview({api,workspaceId,rows, projects, manage, open, select, viewAll}: Props) {
  const [revision,refresh]=useState(0);
  const findings=useLoad(()=>api.findingOverview(workspaceId),[api,workspaceId,revision]);
  const count = (key: "status" | "severity", value: string) => rows.filter(r => r[key] === value).length;
  const metrics: {title: string; value: number; icon: IconName; tone: string}[] = [
    {title:"Total reports", value:rows.length, icon:"bug", tone:"violet"},
    {title:"Open reports", value:count("status","OPEN"), icon:"open", tone:"blue"},
    {title:"Critical reports", value:count("severity","CRITICAL"), icon:"critical", tone:"rose"},
    {title:"Total projects", value:projects.length, icon:"project", tone:"mint"}
  ];
  const legend = [...severities].reverse().map(value => ({value, n:count("severity", value)}));
  let offset = 0;
  const segments = legend.filter(item => item.n > 0).map(({value,n}) => {
    const start = offset;
    offset += n / rows.length * 100;
    return `var(--${value}) ${start}% ${offset}%`;
  });
  return <>
    <div className="stats">{metrics.map(m => <article className={"metric "+m.tone} key={m.title}>
      <div><span>{m.title}</span><strong>{m.value}</strong></div><span className="metric-icon"><Icon name={m.icon} size={20}/></span>
    </article>)}</div>
    {!projects.length && <div className="setup-strip"><span className="tile"><Icon name="project"/></span><div><h3>Start with a project</h3><p>{manage ? "Choose New project above, then add your first bug report." : "Ask a workspace owner or admin to create a project so you can file your first report."}</p></div></div>}
    <section className="card"><PanelTitle icon="shield" end={<button onClick={()=>refresh(n=>n+1)}>Refresh finding overview</button>}>Repository finding overview</PanelTitle>
      {findings.error?<p role="alert">{findings.error}</p>:!findings.data?<Loading/>:<>
        <p>{findings.data.notice}</p>
        <div className="severity-summary"><span>Latest-scan findings: {findings.data.totalFindings}</span><span>Unique current issues: {findings.data.uniqueIssues}</span><span>Verified detector fixes: {findings.data.fixedIssues}</span><span>Suppressed: {findings.data.suppressed}</span></div>
        <div className="severity-summary">{classifications.filter(c=>c!=="FIXED").map(c=><span key={c}>{label(c)}: {findings.data!.classifications.find(x=>x.value===c)?.total??0}</span>)}</div>
        <div className="severity-summary">{severities.map(s=><span key={s}>{label(s)} severity: {findings.data!.severity.find(x=>x.value===s)?.total??0}</span>)}</div>
        <div className="severity-summary">{["HIGH","MEDIUM","LOW"].map(c=><span key={c}>{label(c)} confidence: {findings.data!.confidence.find(x=>x.value===c)?.total??0}</span>)}</div>
        {!!findings.data.unavailableRepositories&&<p role="alert">{findings.data.unavailableRepositories} repositories have pending, failed or missing scans; their current finding counts are unavailable.</p>}
        {!findings.data.coverageComplete&&findings.data.repositoryTotal>0&&<p role="alert">Coverage is partial or unknown. These totals are not a security guarantee.</p>}
        {findings.data.limited&&<p>Overview is limited to the latest 100 repository connections.</p>}
        {!findings.data.repositoryTotal?<p>Connect a public repository and run a scan to populate finding analytics.</p>:<ul>{findings.data.repositories.map(r=><li key={r.repositoryId}><strong>{r.name}</strong> <Badge value={r.status}/> · {r.findings===null?"Finding count unavailable":`${r.findings} findings · ${r.filesInspected}/${r.filesEligible} eligible files inspected`}</li>)}</ul>}
      </>}
    </section>
    <div className="analytics">
      <section className="card"><PanelTitle icon="chart">Severity distribution</PanelTitle>
        <div className="severity-chart"><div className="donut" aria-hidden="true" style={{background:segments.length ? `conic-gradient(${segments.join(", ")})` : "var(--track)"}}><div><strong>{rows.length}</strong><small>Reports</small></div></div>
        <ul className="legend">{legend.map(({value,n}) => <li key={value}><i style={{background:`var(--${value})`}}/>{label(value)}<strong>{n}</strong></li>)}</ul></div>
      </section>
      <section className="card"><PanelTitle icon="activity">Status distribution</PanelTitle>
        <div className="bars">{statuses.map(value => {const n = count("status", value); return <div className="distribution" key={value}>
          <span>{label(value)}</span><div className="track" aria-hidden="true"><i style={{"--fill": n / Math.max(rows.length,1) * 100 + "%", "--tone":`var(--${value})`} as CSSProperties}/></div><strong>{n}</strong>
        </div>;})}</div>
      </section>
    </div>
    <section className="card table-card"><PanelTitle icon="clock" end={<button className="text-button" onClick={viewAll}>View all <Icon name="arrow" size={15}/></button>}>Recent reports</PanelTitle>
      <ReportTable rows={rows.slice(0,5)} projects={projects} open={open}/>
    </section>
    <section className="card"><PanelTitle icon="project">Project activity</PanelTitle>
      {projects.length ? projects.map(p => {
        const entries = rows.filter(r => r.projectId === p.id);
        return <button className="activity-row" key={p.id} onClick={() => select(p.id)}><span className="tile"><Icon name="project"/></span>
          <span className="grow"><strong>{p.name}</strong><small>{entries[0] ? "Latest report · "+new Date(entries[0].createdAt).toLocaleDateString() : "No reports yet"}</small></span>
          <span className="count">{entries.length} {entries.length === 1 ? "report" : "reports"}</span><Icon name="arrow" size={16}/></button>;
      }) : <Empty>Project activity will appear here after your first project is created.</Empty>}
    </section>
  </>;
}
