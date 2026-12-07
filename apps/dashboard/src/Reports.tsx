import { useState } from "react";
import type { ReactNode } from "react";
import type { Api, Project, Report, Status, Severity } from "./api";
import { filterReports, statuses, severities, label } from "./api";
import { Badge, Empty, Form, Modal, SearchBox, field, Loading, useLoad } from "./ui";
import { FindingDetail } from "./Repositories";

import { Icon } from "./Icon";

export function Options({ values }: { values: readonly string[] }) {
  return values.map((v) => (
    <option key={v} value={v}>
      {label(v)}
    </option>
  ));
}
const reportDate = new Intl.DateTimeFormat(undefined, {
  year: "numeric", month: "short", day: "numeric",
});
const pageSize = 15;

export function ReportTable({ rows, projects, open, actions = false, empty }: {
  rows: Report[];
  projects: Project[];
  open: (id: string) => void;
  actions?: boolean;
  empty?: ReactNode;
}) {
  if (!rows.length) return <Empty><h3>No reports to display.</h3>{empty ?? <p>New reports will appear here as your team files them.</p>}</Empty>;
  const names = new Map(projects.map(project => [project.id, project.name]));
  return (
    <div className="scroll">
      <table aria-label="Bug reports" className="issue-table">
        <thead><tr>
          {["Report", "Project", "Severity", "Status", "Browser / OS", "Created", ...(actions ? ["Actions"] : [])].map(column =>
            <th key={column} scope="col">{column}</th>
          )}
        </tr></thead>
        <tbody>{rows.map(r => (
          <tr key={r.id}>
            <td className="issue-title">
              <button className="row-link" onClick={() => open(r.id)}>{r.title}</button>
              <small className="issue-ref" title={r.id}>#{r.id.slice(-8)}</small>
            </td>
            <td data-label="Project" className="issue-project">{names.get(r.projectId)}</td>
            <td data-label="Severity"><Badge value={r.severity}/></td>
            <td data-label="Status"><Badge value={r.status}/></td>
            <td data-label="Environment">
              <span>{r.browserName || r.operatingSystem || "Not recorded"}</span>
              {r.browserName && r.operatingSystem && <small>{r.operatingSystem}</small>}
            </td>
            <td data-label="Created"><time dateTime={r.createdAt}>{reportDate.format(new Date(r.createdAt))}</time></td>
            {actions && <td className="issue-action"><button className="view-report" aria-label={"View details for " + r.title} onClick={() => open(r.id)}><span>View</span><Icon name="arrow" size={16}/></button></td>}
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}
export function Reports({
  rows,
  projects,
  open,
  project,
  setProject,
  createFirst,
}: {
  rows: Report[];
  projects: Project[];
  open: (id: string) => void;
  project: string;
  setProject: (id: string) => void;
  createFirst?: () => void;
}) {
  const [query, q] = useState(""),
    [status, s] = useState(""),
    [severity, v] = useState("");
  const [sort, setSort] = useState("newest");
  const [requestedPage, setPage] = useState(1);
  const filtered = filterReports(rows, query, status, severity, project);
  if (sort === "oldest") filtered.reverse();
  if (sort === "severity") filtered.sort((a, b) => severities.indexOf(b.severity) - severities.indexOf(a.severity));
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const page = Math.min(requestedPage, pages);
  const start = (page - 1) * pageSize;
  const [showFilters, setShowFilters] = useState(false);
  const filterCount = [project, status, severity].filter(Boolean).length;
  const hasFilters = Boolean(query || status || severity || project);
  return (
    <section className="card table-card report-queue">
      <div className="filters">
        <SearchBox label="Search reports" value={query} change={value => {q(value); setPage(1);}}/>
        <button className="filter-toggle" aria-controls="report-filters" aria-expanded={showFilters} onClick={() => setShowFilters(!showFilters)}>
          <Icon name="settings" size={16}/> Filters{filterCount > 0 && <span className="count">{filterCount}</span>}
        </button>
        <div className="filter-options" id="report-filters" data-expanded={showFilters}>
        <select
          aria-label="Filter by project"
          value={project}
          onChange={(e) => {setProject(e.target.value); setPage(1);}}
        >
          <option value="">All projects</option>
          {projects.map((i) => (
            <option key={i.id} value={i.id}>
              {i.name}
            </option>
          ))}
        </select>
        <select
          aria-label="Filter by status"
          value={status}
          onChange={(e) => {s(e.target.value); setPage(1);}}
        >
          <option value="">All statuses</option>
          <Options values={statuses} />
        </select>
        <select
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => {v(e.target.value); setPage(1);}}
        >
          <option value="">All severities</option>
          <Options values={severities} />
        </select>
        </div>
      </div>
      <div className="result-line">
        <div className="result-controls">
          <span aria-live="polite">{filtered.length} {hasFilters && "of " + rows.length + " "}{(hasFilters ? rows.length : filtered.length) === 1 ? "report" : "reports"}</span>
          {hasFilters && <button className="text-button" onClick={() => {q(""); s(""); v(""); setProject(""); setPage(1);}}>Clear filters</button>}
        </div>
        <select aria-label="Sort reports" value={sort} onChange={e => {setSort(e.target.value); setPage(1);}}>
          <option value="newest">Newest first</option>
          <option value="oldest">Oldest first</option>
          <option value="severity">Highest severity</option>
        </select>
      </div>
      <ReportTable
        actions
        empty={hasFilters ? <p>Try a different search or clear the filters above.</p> : <>
          <p>{projects.length ? "Capture an issue and its environment to start triage." : "Reports belong to projects. Start with a project in this workspace."}</p>
          {createFirst && <button onClick={createFirst}>{projects.length ? "Create first report" : "Create first project"}</button>}
        </>}
        rows={filtered.slice(start, start + pageSize)}
        projects={projects}
        open={open}
      />
      {pages > 1 && <div className="pagination" role="group" aria-label="Report pages">
        <span aria-live="polite">{start + 1}–{Math.min(start + pageSize, filtered.length)} of {filtered.length}</span>
        <div className="result-controls">
          <button disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
          <button disabled={page === pages} onClick={() => setPage(page + 1)}>Next</button>
        </div>
      </div>}
    </section>
  );
}
export function NewReport({
  api,
  projects,
  initial,
  done,
}: {
  api: Api;
  projects: Project[];
  initial: string;
  done: () => void;
}) {
  return (
    <Form
      action="Create report"
      submit={async (d) => {
        const pageUrl = field(d, "pageUrl");
        if (!/^https?:$/.test(new URL(pageUrl).protocol))
          throw Error("Enter an HTTP or HTTPS page URL.");
        const dim = (key: string) =>
          field(d, key) ? Number(field(d, key)) : undefined;
        await api.create(field(d, "project"), {
          title: field(d, "title"),
          description: field(d, "description"),
          pageUrl,
          severity: field(d, "severity") as Severity,
          browserName: field(d, "browserName") || undefined,
          browserVersion: field(d, "browserVersion") || undefined,
          operatingSystem: field(d, "operatingSystem") || undefined,
          viewportWidth: dim("viewportWidth"),
          viewportHeight: dim("viewportHeight"),
        });
        done();
      }}
    >
      <label>
        Project
        <select name="project" defaultValue={initial || projects[0]?.id} required>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      </label>
      <label>
        Title
        <input name="title" required maxLength={200} />
      </label>
      <label>
        Description
        <textarea name="description" required maxLength={20000} />
      </label>
      <label>
        Page URL
        <input name="pageUrl" type="url" required placeholder="https://" />
      </label>
      <label>
        Severity
        <select name="severity" defaultValue="MEDIUM">
          <Options values={severities} />
        </select>
      </label>
      <details>
        <summary>Browser and viewport details</summary>
        <div className="fields">
          {[
            ["browserName", "Browser"],
            ["browserVersion", "Browser version"],
            ["operatingSystem", "Operating system"],
          ].map(([k, t]) => (
            <label key={k}>
              {t}
              <input name={k} maxLength={256} />
            </label>
          ))}
          {["Width", "Height"].map((t) => (
            <label key={t}>
              Viewport {t.toLowerCase()}
              <input
                type="number"
                name={"viewport" + t}
                min={0}
                max={2147483647}
              />
            </label>
          ))}
        </div>
      </details>
    </Form>
  );
}
export function ReportDetail({
  api,
  id,
  projects,
  manage,
  done,
}: {
  api: Api;
  id: string;
  projects: Project[];
  manage: boolean;
  done: (msg: string) => void;
}) {
  const [tick, retry] = useState(0),
    [confirm, setConfirm] = useState(false),
    [copy, setCopy] = useState("");
  const { data: r, error } = useLoad(() => api.report(id), [api, id, tick]);
  const context=useLoad(()=>api.reportContext(id),[api,id,tick]);
  const [linkedFinding,setLinkedFinding]=useState("");
  return (
    <section className="detail">
      {error ? (
        <p role="alert">
          {error} <button onClick={() => retry(tick + 1)}>Retry</button>
        </p>
      ) : !r ? (
        <Loading />
      ) : (
        <>
          <div className="detail-project"><Icon name="project" size={16}/>
            {projects.find((p) => p.id === r.projectId)?.name}
            <span className="issue-ref">#{r.id.slice(-8)}</span>
          </div>
          <h2>{r.title}</h2>
          <Badge value={r.status} /> <Badge value={r.severity} />
          <p className="description">{r.description}</p>
          {context.data?.findingId&&!manage&&<button onClick={()=>setLinkedFinding(context.data!.findingId!)}>Open original finding</button>}
          {linkedFinding&&!manage&&<Modal title="Original finding" close={()=>setLinkedFinding("")}><FindingDetail api={api} id={linkedFinding} manage={manage} done={text=>{setLinkedFinding("");done(text);}}/></Modal>}
          <dl className="properties">
            {[
              ["Page URL", r.pageUrl],
              [
                "Browser",
                [r.browserName, r.browserVersion].filter(Boolean).join(" "),
              ],
              ["Operating system", r.operatingSystem],
              [
                "Viewport",
                r.viewportWidth == null && r.viewportHeight == null ? null :
                  [r.viewportWidth ?? "?", r.viewportHeight ?? "?"].join(" × "),
              ],
              ["Created", new Date(r.createdAt).toLocaleString()],
              ["Updated", new Date(r.updatedAt).toLocaleString()],
            ].map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{k === "Page URL" && v && /^https?:\/\//i.test(v)
                  ? <a href={v} target="_blank" rel="noopener noreferrer">{v}</a>
                  : v || "Not recorded"}</dd>
              </div>
            ))}
          </dl>
          <button
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(r.id);
                setCopy("Report ID copied.");
              } catch {
                setCopy("Report ID: " + r.id);
              }
            }}
          >
            <Icon name="copy" size={16}/>Copy report ID
          </button>{" "}
          <span role="status">{copy}</span>
          {manage && (
            <>
              <hr />
              <h3>Triage report</h3>
              {context.data?.findingId&&<button onClick={()=>setLinkedFinding(context.data!.findingId!)}>Open original finding</button>}
              {linkedFinding&&<Modal title="Original finding" close={()=>setLinkedFinding("")}><FindingDetail api={api} id={linkedFinding} manage={manage} done={text=>{setLinkedFinding("");retry(n=>n+1);done(text);}}/></Modal>}
              <Form
                action="Save changes"
                submit={async (d) => {
                  await api.update(id, {
                    status: field(d, "status") as Status,
                    severity: field(d, "severity") as Severity,
                  });
                  done("Report updated.");
                }}
              >
                <div className="fields">
                  <label>
                    Status
                    <select name="status" defaultValue={r.status}>
                      <Options values={statuses} />
                    </select>
                  </label>
                  <label>
                    Severity
                    <select name="severity" defaultValue={r.severity}>
                      <Options values={severities} />
                    </select>
                  </label>
                </div>
              </Form>
              <details><summary>Assignment and resolution notes</summary><Form action="Save report assignment" submit={async d=>{await api.reportTriage(id,field(d,"reportAssignee")||null,field(d,"resolutionNotes"));retry(n=>n+1);done("Report assignment saved.");}}><label>Assign team member<select key={`${r.assigneeId??""}:${context.data ? "loaded" : "loading"}`} name="reportAssignee" defaultValue={r.assigneeId??""}><option value="">Unassigned</option>{context.data?.assignees.map(m=><option key={m.userId} value={m.userId}>{m.user.name??m.user.email}</option>)}</select></label><label>Resolution notes<textarea name="resolutionNotes" defaultValue={r.resolutionNotes??""} maxLength={4000}/></label></Form></details>
              <details className="edit-report">
                <summary>Edit report content</summary>
                <Form action="Save report content" submit={async d => {
                  await api.update(id, {
                    title: field(d, "title"),
                    description: field(d, "description"),
                    pageUrl: field(d, "pageUrl"),
                  });
                  done("Report updated.");
                }}>
                  <label>Title<input name="title" defaultValue={r.title} required maxLength={200}/></label>
                  <label>Description<textarea name="description" defaultValue={r.description} required maxLength={20000}/></label>
                  <label>Page URL<input type="url" name="pageUrl" defaultValue={r.pageUrl} required/></label>
                </Form>
              </details>
              <hr />
              {confirm ? (
                <div className="delete-confirmation">
                  <p className="danger" role="alert">Delete this report permanently?</p>
                  <Form
                    action="Confirm deletion"
                    submit={async () => {
                      await api.remove(id);
                      done("Report deleted.");
                    }}
                  >
                    <button type="button" onClick={() => setConfirm(false)}>
                      Cancel
                    </button>
                  </Form>
                </div>
              ) : (
                <button className="danger" onClick={() => setConfirm(true)}>
                  Delete report
                </button>
              )}
            </>
          )}
        </>
      )}
    </section>
  );
}
