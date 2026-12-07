import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { Api, User, Workspace } from "./api";
import { Avatar, Badge, Loading, Modal, PanelTitle, useLoad } from "./ui";
import { Icon } from "./Icon";
import { Navigation } from "./Navigation";
import type { Page } from "./Navigation";
import { NamedForm, Projects, Team } from "./Management";
import { NewReport, ReportDetail, Reports } from "./Reports";
import Overview from "./Overview";
import { RepositoryHub } from "./Repositories";

type Action = "workspace" | "project" | "report" | null;

function PageHead({title, subtitle, children}: {title: string; subtitle: string; children?: ReactNode}) {
  return <div className="page-head"><div><h1>{title}</h1><p>{subtitle}</p></div><div className="actions">{children}</div></div>;
}
function Settings({user, w, deadline, logout}: {user: User; w?: Workspace; deadline: number; logout: () => void}) {
  return <>
    <PageHead title="Settings" subtitle="Your account, workspace access, and current session."/>
    <div className="settings-grid"><section className="card"><PanelTitle icon="user">Account profile</PanelTitle>
      <div className="identity"><Avatar name={user.name || user.email}/><div><h3>{user.name || user.email}</h3><small>{user.email}</small></div></div>
      <dl className="properties"><div><dt>Full name</dt><dd>{user.name || "Not provided"}</dd></div><div><dt>Email address</dt><dd>{user.email}</dd></div></dl>
    </section><section className="card"><PanelTitle icon="shield">Workspace access</PanelTitle>
      <dl className="properties"><div><dt>Active workspace</dt><dd>{w?.name || "None selected"}</dd></div><div><dt>Current role</dt><dd>{w ? <Badge value={w.role}/> : "No workspace"}</dd></div><div><dt>Session expires</dt><dd>{new Date(deadline).toLocaleString()}</dd></div></dl>
      <button onClick={logout}><Icon name="logout"/>Sign out</button>
    </section></div>
  </>;
}
export default function Dashboard({api, user, deadline, logout, theme, toggleTheme}: {
  api: Api; user: User; deadline: number; logout: () => void; theme: "dark" | "light"; toggleTheme: () => void;
}) {
  const [page, setPage] = useState<Page>("Overview");
  const [active, setActive] = useState("");
  const [wsTick, reloadSpaces] = useState(0);
  const [action, setAction] = useState<Action>(null);
  const [note, setNote] = useState("");
  const [report, setReport] = useState("");
  const [project, setProject] = useState("");
  const {data, error} = useLoad(() => api.workspaces(), [api, wsTick]);
  const workspaces = data?.workspaces ?? [];
  const w = workspaces.find(item => item.id === active) ?? workspaces[0];
  useEffect(() => {
    document.scrollingElement?.scrollTo?.(0, 0);
    document.title = page + " · BugSnap";
    return () => { document.title = "BugSnap Repro"; };
  }, [page, w?.id]);
  function navigate(next: Page) {
    setPage(next); setReport(""); setProject(""); setAction(null); setNote("");
  }
  function switchTo(id: string) {
    navigate(page); setActive(id);
  }
  useEffect(() => {
    if (!note) return;
    const timer = setTimeout(() => setNote(""), 5500);
    return () => clearTimeout(timer);
  }, [note]);
  const newWorkspace = <button className="primary" onClick={() => setAction("workspace")}>+ New workspace</button>;
  return <div className="layout">
    <a className="skip-link" href="#workspace-content">Skip to content</a>
    <Navigation {...{page,user,workspace:w,workspaces,navigate,switchTo,logout,theme,toggleTheme}}/>
    <main id="workspace-content" tabIndex={-1} className="content"><div className="page">
      {error ? <p role="alert">{error} <button onClick={() => reloadSpaces(n => n+1)}>Retry</button></p>
       : !data ? <Loading/> : !w && page === "Settings" ? <Settings {...{user,w,deadline,logout}}/>
       : !w ? <><PageHead title={page === "Overview" ? "Workspace overview" : page} subtitle={`Welcome, ${user.name || user.email}.`}/>
          <div className="onboarding"><span className="onboard-mark"><Icon name="workspace" size={32}/></span><h2>Create your first workspace</h2><p>Keep your team's projects, members, and bug reports together.</p>{newWorkspace}</div></>
       : <WorkspaceContent key={w.id} {...{api,w,user,workspaces,page,action,setAction,switchTo,report,project,setProject,newWorkspace,deadline,logout}}
           open={setReport} close={() => setReport("")} notify={setNote}
           select={id => {navigate("Bug Reports"); setProject(id);}}/>}
    </div></main>
    {note && <div className="toast" role="status"><Icon name="check"/>{note}<button className="icon-button" aria-label="Dismiss message" onClick={() => setNote("")}><Icon name="close" size={16}/></button></div>}
    {action === "workspace" && <Modal title="New workspace" close={() => setAction(null)}><NamedForm kind="workspace" api={api} w="" done={id => {
      navigate("Workspaces"); setActive(id); reloadSpaces(n=>n+1); setNote("Workspace created.");
    }}/></Modal>}
  </div>;
}
interface ContentProps {
  api: Api; w: Workspace; user: User; workspaces: Workspace[]; page: Page; action: Action;
  setAction: (action: Action) => void; switchTo: (id: string) => void;
  report: string; project: string; setProject: (id: string) => void; open: (id: string) => void; close: () => void;
  deadline: number; logout: () => void;
  notify: (text: string) => void; select: (id: string) => void; newWorkspace: ReactNode;
}
function WorkspaceContent({api,w,user,workspaces,page,action,setAction,switchTo,report,project,setProject,open,close,notify,select,newWorkspace,deadline,logout}: ContentProps) {
  const [tick, refresh] = useState(0);
  const lastRequest = useRef(0);
  const {data,error} = useLoad(async () => {
    lastRequest.current = Date.now();
    const [{projects}, {members}, {reports: rows}] = await Promise.all([
      api.projects(w.id), api.members(w.id), api.workspaceReports(w.id)
    ]);
    return {projects, members, rows};
  }, [api,w.id,tick], true);
  useEffect(() => {
    function refreshIfStale() {
      if (Date.now() - lastRequest.current >= 60000) refresh(n => n + 1);
    }
    refreshIfStale();
    window.addEventListener("focus", refreshIfStale);
    return () => window.removeEventListener("focus", refreshIfStale);
  }, [page]);
  if (page === "Settings") return <Settings {...{user,w,deadline,logout}}/>;
  if (error) return <p role="alert">{error} <button onClick={() => refresh(n=>n+1)}>Retry</button></p>;
  if (!data) return <Loading/>;
  const {projects,members,rows} = data;
  const manage = w.role === "OWNER" || w.role === "ADMIN";
  function done(text: string) {setAction(null); close(); notify(text); refresh(n=>n+1);}
  const repositoryPage = page === "GitHub Repositories" || page === "Repository Scanner" || page === "Scan History" || page === "Findings";
  const subtitle = repositoryPage ? "Connect public repositories, inspect potential issues and track selected findings." : {Overview: `Welcome back, ${user.name || user.email}. Here's what's happening in ${w.name}.`, Workspaces: "Switch workspaces and manage the people who have access.", Projects: `Projects and report activity in ${w.name}.`, "Bug Reports": `Triage and investigate reports in ${w.name}.`, Settings: ""}[page];
  return <>
    <PageHead title={page === "Overview" ? "Workspace overview" : page} subtitle={subtitle}>
      {page === "Workspaces" ? newWorkspace : <>
        {manage && (page !== "Bug Reports" || !projects.length) && <button className={page === "Projects" || !projects.length ? "primary" : ""} onClick={() => setAction("project")}>+ New project</button>}
        {!!projects.length && page !== "Projects" && <button className="primary" onClick={() => setAction("report")}>+ New report</button>}
      </>}
    </PageHead>
    {page === "Overview" && <Overview {...{api,rows,projects,open,select,manage}} workspaceId={w.id} viewAll={()=>select("")}/>}
    {repositoryPage && <RepositoryHub {...{api,projects,manage}} mode={page} changed={text=>{notify(text);refresh(n=>n+1);}}/>}
    {page === "Workspaces" && <Team {...{api,w,members,all:workspaces,switchTo,done}}/>}
    {page === "Projects" && <Projects {...{api,w,projects,rows,select,manage,done}} createProject={() => setAction("project")}/>}
    {page === "Bug Reports" && <Reports {...{rows,projects,open,project,setProject}}
      createFirst={projects.length ? () => setAction("report") : manage ? () => setAction("project") : undefined}/>}
    {action === "project" && manage && <Modal title="New project" close={() => setAction(null)}><NamedForm kind="project" api={api} w={w.id} done={()=>done("Project created.")}/></Modal>}
    {action === "report" && <Modal title="New bug report" close={() => setAction(null)}><NewReport api={api} projects={projects} initial={project} done={()=>done("Report created.")}/></Modal>}
    {report && <Modal title="Report details" variant="drawer" close={close}><ReportDetail key={report} {...{api,id:report,projects,manage,done}}/></Modal>}
  </>;
}
