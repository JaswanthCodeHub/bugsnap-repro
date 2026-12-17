import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { Api, User, Workspace } from "./api";
import { Avatar, Badge, Callout, ErrorState, Loading, Modal, PanelTitle, useLoad } from "./ui";
import { Icon } from "./Icon";
import { Navigation } from "./Navigation";
import type { Page } from "./Navigation";
import { NamedForm, Projects, Team } from "./Management";
import { NewReport, ReportDetail, Reports } from "./Reports";
import Overview from "./Overview";
import { RepositoryHub } from "./Repositories";

type Action = "workspace" | "project" | "report" | null;

function PageHead({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle: string;
  children?: ReactNode;
}) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        <p>{subtitle}</p>
      </div>
      <div className="actions">{children}</div>
    </div>
  );
}

const roleSummary: Record<Workspace["role"], string> = {
  OWNER: "Full workspace control including member role changes, projects, repositories, scans, and report triage.",
  ADMIN: "Manage projects, repositories, scans, finding reviews, and bug report triage.",
  MEMBER: "View workspace repositories and findings, file bug reports, and convert reviewed findings.",
};

function Settings({
  user,
  w,
  deadline,
  logout,
  theme,
  toggleTheme,
}: {
  user: User;
  w?: Workspace;
  deadline: number;
  logout: () => void;
  theme: "dark" | "light";
  toggleTheme: () => void;
}) {
  return (
    <>
      <PageHead
        title="Settings"
        subtitle="Account profile, interface appearance, workspace access, and active session details."
      />
      <div className="settings-stack">
        <div className="settings-grid">
          <section className="card">
            <PanelTitle icon="user">Account profile</PanelTitle>
            <div className="identity">
              <Avatar name={user.name || user.email} />
              <div>
                <h3>{user.name || user.email}</h3>
                <small>{user.email}</small>
              </div>
            </div>
            <dl className="properties">
              <div>
                <dt>Full name</dt>
                <dd>{user.name || "Not provided"}</dd>
              </div>
              <div>
                <dt>Email address</dt>
                <dd>{user.email}</dd>
              </div>
              <div>
                <dt>Account ID</dt>
                <dd>
                  <code className="slug-chip">{user.id}</code>
                </dd>
              </div>
            </dl>
          </section>

          <section className="card">
            <PanelTitle icon={theme === "dark" ? "moon" : "sun"}>
              Appearance
            </PanelTitle>
            <p className="muted settings-lead">
              Choose how BugSnap renders in this browser. Your preference is saved locally.
            </p>
            <div className="theme-switcher" role="group" aria-label="Color theme">
              <button
                type="button"
                className={"theme-option" + (theme === "dark" ? " active" : "")}
                aria-pressed={theme === "dark"}
                onClick={() => {
                  if (theme !== "dark") toggleTheme();
                }}
              >
                <span className="theme-swatch theme-swatch-dark" aria-hidden="true">
                  <Icon name="moon" size={16} />
                </span>
                <span>
                  <strong>Dark</strong>
                  <small>Obsidian workspace with purple accents</small>
                </span>
                {theme === "dark" && <Icon name="check" size={16} />}
              </button>
              <button
                type="button"
                className={"theme-option" + (theme === "light" ? " active" : "")}
                aria-pressed={theme === "light"}
                onClick={() => {
                  if (theme !== "light") toggleTheme();
                }}
              >
                <span className="theme-swatch theme-swatch-light" aria-hidden="true">
                  <Icon name="sun" size={16} />
                </span>
                <span>
                  <strong>Light</strong>
                  <small>High-contrast daylight surface</small>
                </span>
                {theme === "light" && <Icon name="check" size={16} />}
              </button>
            </div>
          </section>
        </div>

        <section className="card">
          <PanelTitle icon="shield">Workspace access &amp; session</PanelTitle>
          <dl className="properties">
            <div>
              <dt>Active workspace</dt>
              <dd>
                {w ? (
                  <span className="inline-meta">
                    <strong>{w.name}</strong>
                    <code className="slug-chip">/{w.slug}</code>
                  </span>
                ) : (
                  "None selected"
                )}
              </dd>
            </div>
            <div>
              <dt>Current role</dt>
              <dd>{w ? <Badge value={w.role} /> : "No workspace"}</dd>
            </div>
            {w && (
              <div>
                <dt>Permissions</dt>
                <dd className="muted">{roleSummary[w.role]}</dd>
              </div>
            )}
            <div>
              <dt>Session expires</dt>
              <dd>{new Date(deadline).toLocaleString()}</dd>
            </div>
          </dl>
          <Callout tone="info" icon="lock">
            Your session is stored in an HttpOnly cookie with CSRF protection and clears automatically on expiry or sign out.
          </Callout>
          <div className="settings-actions">
            <button type="button" className="danger" onClick={logout}>
              <Icon name="logout" size={16} />
              Sign out
            </button>
          </div>
        </section>
      </div>
    </>
  );
}

export default function Dashboard({
  api,
  user,
  deadline,
  logout,
  theme,
  toggleTheme,
}: {
  api: Api;
  user: User;
  deadline: number;
  logout: () => void;
  theme: "dark" | "light";
  toggleTheme: () => void;
}) {
  const [page, setPage] = useState<Page>("Overview");
  const [active, setActive] = useState("");
  const [wsTick, reloadSpaces] = useState(0);
  const [action, setAction] = useState<Action>(null);
  const [note, setNote] = useState("");
  const [report, setReport] = useState("");
  const [project, setProject] = useState("");
  const [repoTarget, setRepoTarget] = useState<{
    projectId: string;
    repositoryId: string;
    scanId?: string;
    compareFrom?: string;
    compareTo?: string;
  } | null>(null);
  const { data, error } = useLoad(() => api.workspaces(), [api, wsTick]);
  const workspaces = data?.workspaces ?? [];
  const w = workspaces.find((item) => item.id === active) ?? workspaces[0];

  useEffect(() => {
    document.scrollingElement?.scrollTo?.(0, 0);
    document.title = page + " · BugSnap";
    return () => {
      document.title = "BugSnap Repro";
    };
  }, [page, w?.id]);

  function navigate(next: Page) {
    setPage(next);
    setReport("");
    setProject("");
    setRepoTarget(null);
    setAction(null);
    setNote("");
  }

  function openScan(
    projectId: string,
    repositoryId: string,
    options?: {
      scanId?: string;
      mode?: "Repository Scanner" | "Scan History";
      compareFrom?: string;
      compareTo?: string;
    },
  ) {
    navigate(options?.mode ?? "Repository Scanner");
    setRepoTarget({
      projectId,
      repositoryId,
      ...(options?.scanId ? { scanId: options.scanId } : {}),
      ...(options?.compareFrom ? { compareFrom: options.compareFrom } : {}),
      ...(options?.compareTo ? { compareTo: options.compareTo } : {}),
    });
  }

  function switchTo(id: string) {
    navigate(page);
    setActive(id);
  }

  useEffect(() => {
    if (!note) return;
    const timer = setTimeout(() => setNote(""), 5500);
    return () => clearTimeout(timer);
  }, [note]);

  const newWorkspace = (
    <button
      type="button"
      className="primary"
      onClick={() => setAction("workspace")}
    >
      + New workspace
    </button>
  );

  return (
    <div className="layout">
      <a className="skip-link" href="#workspace-content">
        Skip to content
      </a>
      <Navigation
        {...{
          page,
          user,
          workspace: w,
          workspaces,
          navigate,
          switchTo,
          logout,
          theme,
          toggleTheme,
        }}
      />
      <main id="workspace-content" tabIndex={-1} className="content">
        <div className="page">
          {error ? (
            <ErrorState
              title="Unable to load workspaces"
              error={error}
              onRetry={() => reloadSpaces((n) => n + 1)}
            />
          ) : !data ? (
            <Loading />
          ) : !w && page === "Settings" ? (
            <Settings {...{ user, w, deadline, logout, theme, toggleTheme }} />
          ) : !w ? (
            <>
              <PageHead
                title={page === "Overview" ? "Workspace overview" : page}
                subtitle={`Welcome, ${user.name || user.email}.`}
              />
              <div className="onboarding">
                <span className="onboard-mark">
                  <Icon name="workspace" size={28} />
                </span>
                <h2>Create your first workspace</h2>
                <p>
                  Organize your team&apos;s projects, connected GitHub repositories,
                  security scans, and bug reports in one place.
                </p>
                {newWorkspace}
              </div>
            </>
          ) : (
            <WorkspaceContent
              key={w.id}
              {...{
                api,
                w,
                user,
                workspaces,
                page,
                action,
                setAction,
                switchTo,
                report,
                project,
                setProject,
                repoTarget,
                openScan,
                newWorkspace,
                deadline,
                logout,
                theme,
                toggleTheme,
              }}
              open={setReport}
              close={() => setReport("")}
              notify={setNote}
              select={(id) => {
                navigate("Bug Reports");
                setProject(id);
              }}
            />
          )}
        </div>
      </main>
      {note && (
        <div className="toast" role="status">
          <Icon name="check" size={16} />
          <span>{note}</span>
          <button
            type="button"
            className="icon-button"
            aria-label="Dismiss message"
            onClick={() => setNote("")}
          >
            <Icon name="close" size={15} />
          </button>
        </div>
      )}
      {action === "workspace" && (
        <Modal title="New workspace" close={() => setAction(null)}>
          <NamedForm
            kind="workspace"
            api={api}
            w=""
            done={(id) => {
              navigate("Workspaces");
              setActive(id);
              reloadSpaces((n) => n + 1);
              setNote("Workspace created.");
            }}
          />
        </Modal>
      )}
    </div>
  );
}

interface ContentProps {
  api: Api;
  w: Workspace;
  user: User;
  workspaces: Workspace[];
  page: Page;
  action: Action;
  setAction: (action: Action) => void;
  switchTo: (id: string) => void;
  report: string;
  project: string;
  setProject: (id: string) => void;
  repoTarget: {
    projectId: string;
    repositoryId: string;
    scanId?: string;
    compareFrom?: string;
    compareTo?: string;
  } | null;
  openScan: (
    projectId: string,
    repositoryId: string,
    options?: {
      scanId?: string;
      mode?: "Repository Scanner" | "Scan History";
      compareFrom?: string;
      compareTo?: string;
    },
  ) => void;
  open: (id: string) => void;
  close: () => void;
  deadline: number;
  logout: () => void;
  theme: "dark" | "light";
  toggleTheme: () => void;
  notify: (text: string) => void;
  select: (id: string) => void;
  newWorkspace: ReactNode;
}

function WorkspaceContent({
  api,
  w,
  user,
  workspaces,
  page,
  action,
  setAction,
  switchTo,
  report,
  project,
  setProject,
  repoTarget,
  openScan,
  open,
  close,
  notify,
  select,
  newWorkspace,
  deadline,
  logout,
  theme,
  toggleTheme,
}: ContentProps) {
  const [tick, refresh] = useState(0);
  const [linkedFinding, setLinkedFinding] = useState("");
  const lastRequest = useRef(0);
  useEffect(() => {
    setLinkedFinding("");
  }, [report]);
  const { data, error } = useLoad(
    async () => {
      lastRequest.current = Date.now();
      const [{ projects }, { members }, { reports: rows }] = await Promise.all([
        api.projects(w.id),
        api.members(w.id),
        api.workspaceReports(w.id),
      ]);
      return { projects, members, rows };
    },
    [api, w.id, tick],
    true,
  );

  useEffect(() => {
    function refreshIfStale() {
      if (Date.now() - lastRequest.current >= 60000) refresh((n) => n + 1);
    }
    refreshIfStale();
    window.addEventListener("focus", refreshIfStale);
    return () => window.removeEventListener("focus", refreshIfStale);
  }, [page]);

  if (page === "Settings") {
    return <Settings {...{ user, w, deadline, logout, theme, toggleTheme }} />;
  }
  if (error) {
    return (
      <ErrorState
        title="Unable to load workspace data"
        error={error}
        onRetry={() => refresh((n) => n + 1)}
      />
    );
  }
  if (!data) return <Loading />;

  const { projects, members, rows } = data;
  const manage = w.role === "OWNER" || w.role === "ADMIN";
  function done(text: string) {
    setAction(null);
    close();
    notify(text);
    refresh((n) => n + 1);
  }

  const repositoryPage =
    page === "GitHub Repositories" ||
    page === "Repository Scanner" ||
    page === "Scan History" ||
    page === "Findings";

  const subtitles: Record<Page, string> = {
    Overview: `Security posture and bug report activity across ${w.name}.`,
    Workspaces: "Switch workspaces and manage team membership and access roles.",
    Projects: `Organize repositories and bug reports in ${w.name}.`,
    "GitHub Repositories": "Connect public repositories and configure deterministic scanner rules.",
    "Repository Scanner": "Trigger scans, monitor progress, and review coverage limits.",
    "Scan History": "Inspect historical snapshots and compare findings across commits.",
    Findings: "Review potential security issues, suppressions, remediation guidance, and report links.",
    "Bug Reports": `Triage and investigate manual and converted bug reports in ${w.name}.`,
    Settings: "",
  };

  return (
    <>
      <PageHead
        title={page === "Overview" ? "Workspace overview" : page}
        subtitle={subtitles[page]}
      >
        {page === "Workspaces" ? (
          newWorkspace
        ) : repositoryPage ? (
          manage &&
          !projects.length && (
            <button
              type="button"
              className="primary"
              onClick={() => setAction("project")}
            >
              + New project
            </button>
          )
        ) : (
          <>
            {manage && (page !== "Bug Reports" || !projects.length) && (
              <button
                type="button"
                className={
                  page === "Projects" || !projects.length ? "primary" : ""
                }
                onClick={() => setAction("project")}
              >
                + New project
              </button>
            )}
            {!!projects.length && page !== "Projects" && (
              <button
                type="button"
                className="primary"
                onClick={() => setAction("report")}
              >
                + New report
              </button>
            )}
          </>
        )}
      </PageHead>

      {page === "Overview" && (
        <Overview
          {...{ api, rows, projects, open, select, manage, openScan }}
          workspaceId={w.id}
          viewAll={() => select("")}
        />
      )}
      {repositoryPage && (
        <RepositoryHub
          {...{ api, projects, manage }}
          mode={page}
          initialSelection={repoTarget}
          openScanner={openScan}
          changed={(text) => {
            notify(text);
            refresh((n) => n + 1);
          }}
        />
      )}
      {page === "Workspaces" && (
        <Team {...{ api, w, members, all: workspaces, switchTo, done }} />
      )}
      {page === "Projects" && (
        <Projects
          {...{ api, w, projects, rows, select, manage, done }}
          createProject={() => setAction("project")}
        />
      )}
      {page === "Bug Reports" && (
        <Reports
          {...{ rows, projects, members, open, project, setProject }}
          createFirst={
            projects.length
              ? () => setAction("report")
              : manage
                ? () => setAction("project")
                : undefined
          }
        />
      )}

      {action === "project" && manage && (
        <Modal title="New project" close={() => setAction(null)}>
          <NamedForm
            kind="project"
            api={api}
            w={w.id}
            done={() => done("Project created.")}
          />
        </Modal>
      )}
      {action === "report" && (
        <Modal title="New bug report" close={() => setAction(null)}>
          <NewReport
            api={api}
            projects={projects}
            initial={project}
            done={() => done("Report created.")}
          />
        </Modal>
      )}
      {report && (
        <Modal
          title={linkedFinding ? "Original finding" : "Report details"}
          variant="drawer"
          size="lg"
          close={() => {
            if (linkedFinding) setLinkedFinding("");
            else close();
          }}
        >
          <ReportDetail
            key={report}
            {...{ api, id: report, projects, manage, done }}
            openScanner={openScan}
            linkedFinding={linkedFinding}
            setLinkedFinding={setLinkedFinding}
          />
        </Modal>
      )}
    </>
  );
}
