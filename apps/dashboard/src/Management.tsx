import { useState } from "react";
import type { Api, Workspace, Member, Role, Project, Report } from "./api";
import {
  Avatar,
  Badge,
  Callout,
  Empty,
  Form,
  field,
  Modal,
  PanelTitle,
  SearchBox,
} from "./ui";
import { Icon } from "./Icon";

export function NamedForm({
  kind,
  api,
  w,
  done,
  project,
}: {
  kind: "workspace" | "project";
  api: Api;
  w: string;
  done: (id: string) => void;
  project?: Project;
}) {
  const workspace = kind === "workspace";
  return (
    <Form
      action={project ? "Save project" : "Create " + kind}
      submit={async (d) => {
        const name = field(d, "name");
        const slug = field(d, "slug");
        if (!name) throw Error("Enter a name.");
        if (workspace) {
          done((await api.workspace(name, slug)).workspace.id);
        } else {
          const description = field(d, "description");
          const saved = project
            ? await api.editProject(project.id, { name, slug, description })
            : await api.project(w, name, slug, description);
          done(saved.id);
        }
      }}
    >
      <label>
        Name
        <input
          name="name"
          required
          maxLength={workspace ? 100 : 120}
          placeholder={workspace ? "Acme Security" : "Core Web App"}
          defaultValue={project?.name}
        />
      </label>
      <label>
        Slug
        <input
          name="slug"
          required
          pattern="[a-z0-9]+(-[a-z0-9]+)*"
          maxLength={120}
          defaultValue={project?.slug}
          placeholder={workspace ? "my-team" : "my-project"}
          title="Use lowercase letters, numbers, and single hyphens between words."
        />
        <small className="field-hint">
          Lowercase letters, numbers, and single hyphens between words.
        </small>
      </label>
      {!workspace && (
        <label>
          Description
          <textarea
            name="description"
            maxLength={20000}
            placeholder="Scope, target repository, or triage notes for this project…"
            defaultValue={project?.description ?? ""}
          />
        </label>
      )}
    </Form>
  );
}

export function Team({
  api,
  w,
  members,
  all,
  switchTo,
  done,
}: {
  api: Api;
  w: Workspace;
  members: Member[];
  all: Workspace[];
  switchTo: (id: string) => void;
  done: (s: string) => void;
}) {
  const [adding, setAdding] = useState(false);

  return (
    <>
      <section aria-labelledby="workspaces-heading">
        <div className="section-head">
          <h2 id="workspaces-heading" className="section-title">
            Your workspaces <span className="count">{all.length}</span>
          </h2>
        </div>
        <div className="workspace-grid">
          {all.map((item) => {
            const active = item.id === w.id;
            return (
              <button
                key={item.id}
                type="button"
                className={"workspace-card" + (active ? " selected" : "")}
                aria-pressed={active}
                onClick={() => switchTo(item.id)}
              >
                <span className="workspace-top">
                  <span className="tile">
                    <Icon name="workspace" />
                  </span>
                  {active && (
                    <span className="active-label">
                      <Icon name="check" size={14} />
                      Active
                    </span>
                  )}
                </span>
                <strong>{item.name}</strong>
                <small className="slug-chip">/{item.slug}</small>
                <span className="workspace-footer">
                  <Badge value={item.role} />
                  {active && (
                    <small>
                      {members.length}{" "}
                      {members.length === 1 ? "member" : "members"}
                    </small>
                  )}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="card">
        <PanelTitle
          icon="team"
          end={
            <div className="actions">
              <span className="count">
                {members.length} {members.length === 1 ? "member" : "members"}
              </span>
              {w.role !== "MEMBER" && (
                <button
                  type="button"
                  className="primary"
                  onClick={() => setAdding(true)}
                >
                  + Add member
                </button>
              )}
            </div>
          }
        >
          Workspace members
        </PanelTitle>

        {w.role === "MEMBER" && (
          <Callout tone="info" icon="info">
            Workspace owners and admins can invite registered users and manage member roles.
          </Callout>
        )}

        {!members.length ? (
          <Empty icon="team">
            <h3>No members listed</h3>
            <p>Invite a registered BugSnap user to collaborate in {w.name}.</p>
          </Empty>
        ) : (
          <div className="member-list">
            {members.map((m) => (
              <div className="member-row" key={m.userId}>
                <Avatar name={m.user.name || m.user.email} />
                <div className="grow">
                  <strong>{m.user.name || m.user.email}</strong>
                  <small>{m.user.email}</small>
                </div>
                <Badge value={m.role} />
                {w.role === "OWNER" && m.role !== "OWNER" && (
                  <Form
                    key={`${m.userId}:${m.role}`}
                    action="Update role"
                    submit={async (d) => {
                      await api.role(w.id, m.userId, field(d, "role") as Role);
                      done("Member role updated.");
                    }}
                  >
                    <select
                      aria-label={"Role for " + m.user.email}
                      name="role"
                      defaultValue={m.role}
                    >
                      <option>MEMBER</option>
                      <option>ADMIN</option>
                    </select>
                  </Form>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {adding && w.role !== "MEMBER" && (
        <Modal
          title="Add a registered member"
          close={() => setAdding(false)}
        >
          <p className="muted">
            Enter the email of an existing BugSnap account to grant access to{" "}
            <strong>{w.name}</strong>.
          </p>
          <Form
            action="Add member"
            submit={async (d) => {
              await api.invite(
                w.id,
                field(d, "email"),
                field(d, "role") as Role,
              );
              setAdding(false);
              done("Member added.");
            }}
          >
            <label>
              Email address
              <input
                required
                type="email"
                name="email"
                autoComplete="off"
                placeholder="teammate@company.com"
              />
            </label>
            <label>
              Role
              <select name="role">
                <option>MEMBER</option>
                {w.role === "OWNER" && <option>ADMIN</option>}
              </select>
              <small className="field-hint">
                Admins can manage projects, repositories, and triage; members can file reports and view findings.
              </small>
            </label>
          </Form>
        </Modal>
      )}
    </>
  );
}

export function Projects({
  api,
  w,
  projects,
  rows,
  select,
  manage,
  createProject,
  done,
}: {
  api: Api;
  w: Workspace;
  projects: Project[];
  rows: Report[];
  select: (id: string) => void;
  manage: boolean;
  createProject: () => void;
  done: (text: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<Project>();
  const filtered = projects.filter((p) =>
    [p.name, p.slug, p.description]
      .join(" ")
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  const counts = new Map<string, number>();
  for (const row of rows) {
    counts.set(row.projectId, (counts.get(row.projectId) ?? 0) + 1);
  }

  return (
    <>
      <div className="project-toolbar">
        <SearchBox label="Search projects" value={query} change={setQuery} />
        <span className="count">
          {filtered.length} {filtered.length === 1 ? "project" : "projects"}
        </span>
      </div>

      <div className="project-grid">
        {filtered.map((p) => {
          const n = counts.get(p.id) ?? 0;
          return (
            <article className="card project" key={p.id}>
              <div className="project-heading">
                <span className="tile">
                  <Icon name="project" size={20} />
                </span>
                <div>
                  <h2>{p.name}</h2>
                  <small className="slug-chip">/{p.slug}</small>
                </div>
                {manage && (
                  <button
                    type="button"
                    className="icon-button"
                    aria-label={"Edit " + p.name}
                    title="Edit project"
                    onClick={() => setEditing(p)}
                  >
                    <Icon name="settings" size={16} />
                  </button>
                )}
              </div>
              <p className={p.description ? "project-desc" : "project-desc muted"}>
                {p.description || "No description provided."}
              </p>
              <div className="project-footer">
                <span>
                  <Icon name="bug" size={15} />
                  {n} {n === 1 ? "report" : "reports"}
                </span>
                <button
                  type="button"
                  className="text-button"
                  onClick={() => select(p.id)}
                >
                  View reports <Icon name="arrow" size={15} />
                </button>
              </div>
            </article>
          );
        })}
      </div>

      {!filtered.length && (
        <Empty
          icon="project"
          action={
            query ? (
              <button type="button" onClick={() => setQuery("")}>
                Clear search
              </button>
            ) : (
              manage && (
                <button type="button" className="primary" onClick={createProject}>
                  Create first project
                </button>
              )
            )
          }
        >
          <h3>{query ? "No matching projects" : "No projects yet"}</h3>
          <p>
            {query
              ? "Try another name, slug, or description."
              : manage
                ? "Group repositories, security scans, and bug reports inside a project."
                : "A workspace owner or admin can create the first project."}
          </p>
        </Empty>
      )}

      {manage && editing && (
        <Modal title="Edit project" close={() => setEditing(undefined)}>
          <NamedForm
            kind="project"
            api={api}
            w={w.id}
            project={editing}
            done={() => {
              setEditing(undefined);
              done("Project updated.");
            }}
          />
        </Modal>
      )}
    </>
  );
}
