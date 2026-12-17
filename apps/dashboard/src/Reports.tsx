import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { Api, Member, Project, Report, Status, Severity } from "./api";
import { filterReports, statuses, severities, label } from "./api";
import {
  Badge,
  Empty,
  ErrorState,
  Form,
  Loading,
  SearchBox,
  field,
  useLoad,
} from "./ui";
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
  year: "numeric",
  month: "short",
  day: "numeric",
});
const pageSize = 15;

export function ReportTable({
  rows,
  projects,
  members,
  open,
  actions = false,
  empty,
}: {
  rows: Report[];
  projects: Project[];
  members?: Member[];
  open: (id: string) => void;
  actions?: boolean;
  empty?: ReactNode;
}) {
  if (!rows.length) {
    return (
      <Empty icon="bug">
        <h3>No reports to display.</h3>
        {empty ?? <p>New reports will appear here as your team files them.</p>}
      </Empty>
    );
  }
  const names = new Map(projects.map((p) => [p.id, p.name]));
  const assignees = new Map(
    (members ?? []).map((m) => [m.userId, m.user.name || m.user.email]),
  );

  return (
    <div className="scroll">
      <table aria-label="Bug reports" className="issue-table">
        <thead>
          <tr>
            {[
              "Report",
              "Project",
              "Severity",
              "Status",
              "Browser / OS",
              "Created",
              ...(actions ? ["Actions"] : []),
            ].map((column) => (
              <th key={column} scope="col">
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const assignee = r.assigneeId
              ? assignees.get(r.assigneeId)
              : undefined;
            const viewport =
              r.viewportWidth != null && r.viewportHeight != null
                ? `${r.viewportWidth}×${r.viewportHeight}`
                : "";
            return (
              <tr key={r.id}>
                <td className="issue-title">
                  <button
                    type="button"
                    className="row-link"
                    onClick={() => open(r.id)}
                  >
                    {r.title}
                  </button>
                  <div className="issue-sub">
                    <small className="issue-ref" title={r.id}>
                      #{r.id.slice(-8)}
                    </small>
                    {assignee && (
                      <small className="issue-assignee" title={`Assigned to ${assignee}`}>
                        · {assignee}
                      </small>
                    )}
                  </div>
                </td>
                <td data-label="Project" className="issue-project">
                  {names.get(r.projectId)}
                </td>
                <td data-label="Severity">
                  <Badge value={r.severity} />
                </td>
                <td data-label="Status">
                  <Badge value={r.status} />
                </td>
                <td data-label="Environment">
                  <span>
                    {r.browserName || r.operatingSystem || "Not recorded"}
                  </span>
                  {(r.browserName && r.operatingSystem) || viewport ? (
                    <small>
                      {[
                        r.browserName && r.operatingSystem
                          ? r.operatingSystem
                          : "",
                        viewport,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </small>
                  ) : null}
                </td>
                <td data-label="Created">
                  <time dateTime={r.createdAt}>
                    {reportDate.format(new Date(r.createdAt))}
                  </time>
                </td>
                {actions && (
                  <td className="issue-action">
                    <button
                      type="button"
                      className="view-report"
                      aria-label={"View details for " + r.title}
                      onClick={() => open(r.id)}
                    >
                      <span>View</span>
                      <Icon name="arrow" size={15} />
                    </button>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function Reports({
  rows,
  projects,
  members,
  open,
  project,
  setProject,
  createFirst,
}: {
  rows: Report[];
  projects: Project[];
  members?: Member[];
  open: (id: string) => void;
  project: string;
  setProject: (id: string) => void;
  createFirst?: () => void;
}) {
  const [query, q] = useState("");
  const [status, s] = useState("");
  const [severity, v] = useState("");
  const [sort, setSort] = useState("newest");
  const [requestedPage, setPage] = useState(1);
  const [showFilters, setShowFilters] = useState(false);

  const filtered = filterReports(rows, query, status, severity, project);
  if (sort === "oldest") filtered.reverse();
  if (sort === "severity") {
    filtered.sort(
      (a, b) =>
        severities.indexOf(b.severity) - severities.indexOf(a.severity),
    );
  }
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const page = Math.min(requestedPage, pages);
  const start = (page - 1) * pageSize;

  const filterCount = [project, status, severity].filter(Boolean).length;
  const hasFilters = Boolean(query || status || severity || project);
  const projectName = projects.find((p) => p.id === project)?.name;

  function clearAll() {
    q("");
    s("");
    v("");
    setProject("");
    setPage(1);
  }

  return (
    <section className="card table-card report-queue">
      <div className="filters">
        <SearchBox
          label="Search reports"
          value={query}
          change={(value) => {
            q(value);
            setPage(1);
          }}
        />
        <button
          type="button"
          className="filter-toggle"
          aria-controls="report-filters"
          aria-expanded={showFilters}
          onClick={() => setShowFilters(!showFilters)}
        >
          <Icon name="filter" size={15} /> Filters
          {filterCount > 0 && <span className="count">{filterCount}</span>}
        </button>
        <div
          className="filter-options"
          id="report-filters"
          data-expanded={showFilters}
        >
          <select
            aria-label="Filter by project"
            value={project}
            onChange={(e) => {
              setProject(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All projects</option>
            {projects.map((i) => (
              <option key={i.id} value={i.id}>
                {i.name}
              </option>
            ))}
          </select>
          <select
            className="cap-select"
            aria-label="Filter by status"
            value={status}
            onChange={(e) => {
              s(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All statuses</option>
            <Options values={statuses} />
          </select>
          <select
            className="cap-select"
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => {
              v(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All severities</option>
            <Options values={severities} />
          </select>
        </div>
      </div>

      <div className="result-line">
        <div className="result-controls">
          <span aria-live="polite" className="result-summary">
            {filtered.length}{" "}
            {hasFilters && "of " + rows.length + " "}
            {(hasFilters ? rows.length : filtered.length) === 1
              ? "report"
              : "reports"}
          </span>
          {projectName && (
            <span className="filter-chip">
              Project: {projectName}
              <button
                type="button"
                aria-label="Clear project filter"
                onClick={() => {
                  setProject("");
                  setPage(1);
                }}
              >
                <Icon name="close" size={12} />
              </button>
            </span>
          )}
          {status && (
            <span className="filter-chip">
              Status: {label(status)}
              <button
                type="button"
                aria-label="Clear status filter"
                onClick={() => {
                  s("");
                  setPage(1);
                }}
              >
                <Icon name="close" size={12} />
              </button>
            </span>
          )}
          {severity && (
            <span className="filter-chip">
              Severity: {label(severity)}
              <button
                type="button"
                aria-label="Clear severity filter"
                onClick={() => {
                  v("");
                  setPage(1);
                }}
              >
                <Icon name="close" size={12} />
              </button>
            </span>
          )}
          {hasFilters && (
            <button type="button" className="text-button" onClick={clearAll}>
              Clear filters
            </button>
          )}
        </div>
        <select
          aria-label="Sort reports"
          value={sort}
          onChange={(e) => {
            setSort(e.target.value);
            setPage(1);
          }}
        >
          <option value="newest">Newest first</option>
          <option value="oldest">Oldest first</option>
          <option value="severity">Highest severity</option>
        </select>
      </div>

      <ReportTable
        actions
        members={members}
        empty={
          hasFilters ? (
            <>
              <p>Try a different search term or clear the active filters.</p>
              <button type="button" onClick={clearAll}>
                Clear filters
              </button>
            </>
          ) : (
            <>
              <p>
                {projects.length
                  ? "Capture an issue and its environment to start triage."
                  : "Reports belong to projects. Start with a project in this workspace."}
              </p>
              {createFirst && (
                <button
                  type="button"
                  className="primary"
                  onClick={createFirst}
                >
                  {projects.length ? "Create first report" : "Create first project"}
                </button>
              )}
            </>
          )
        }
        rows={filtered.slice(start, start + pageSize)}
        projects={projects}
        open={open}
      />

      {pages > 1 && (
        <div className="pagination" role="group" aria-label="Report pages">
          <span aria-live="polite">
            {start + 1}–{Math.min(start + pageSize, filtered.length)} of{" "}
            {filtered.length} · Page {page} of {pages}
          </span>
          <div className="result-controls">
            <button
              type="button"
              disabled={page === 1}
              onClick={() => setPage(page - 1)}
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page === pages}
              onClick={() => setPage(page + 1)}
            >
              Next
            </button>
          </div>
        </div>
      )}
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
        if (!/^https?:$/.test(new URL(pageUrl).protocol)) {
          throw Error("Enter an HTTP or HTTPS page URL.");
        }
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
      <div className="fields">
        <label>
          Project
          <select
            name="project"
            defaultValue={initial || projects[0]?.id}
            required
          >
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Severity
          <select className="cap-select" name="severity" defaultValue="MEDIUM">
            <Options values={severities} />
          </select>
        </label>
      </div>
      <label>
        Title
        <input
          name="title"
          required
          maxLength={200}
          placeholder="Concise summary of the bug or regression"
        />
      </label>
      <label>
        Description
        <textarea
          name="description"
          required
          maxLength={20000}
          placeholder="Steps to reproduce, expected behavior, and observed outcome…"
        />
      </label>
      <label>
        Page URL
        <input
          name="pageUrl"
          type="url"
          required
          placeholder="https://app.example.com/path"
        />
        <small className="field-hint">
          Must be an HTTP or HTTPS URL where the issue occurred.
        </small>
      </label>
      <details>
        <summary>Browser and viewport details</summary>
        <div className="fields">
          {[
            ["browserName", "Browser", "Chrome, Firefox, Safari"],
            ["browserVersion", "Browser version", "e.g. 131.0"],
            ["operatingSystem", "Operating system", "macOS, Windows, Linux"],
          ].map(([k, t, placeholder]) => (
            <label key={k}>
              {t}
              <input name={k} maxLength={256} placeholder={placeholder} />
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
                placeholder={t === "Width" ? "1440" : "900"}
              />
            </label>
          ))}
        </div>
      </details>
    </Form>
  );
}

function ReportContextSection({
  manage,
  context,
  onOpenFinding,
  findingTriggerRef,
  onRetry,
  loadingText,
  errorTitle,
  children,
}: {
  manage: boolean;
  context: { data?: { findingId: string | null }; error?: string };
  onOpenFinding: (id: string) => void;
  findingTriggerRef: React.RefObject<HTMLButtonElement | null>;
  onRetry: () => void;
  loadingText: string;
  errorTitle: string;
  children?: ReactNode;
}) {
  if (context.error) {
    return (
      <ErrorState
        title={errorTitle}
        error={context.error}
        onRetry={onRetry}
        retryLabel="Retry context"
      />
    );
  }
  if (!context.data) {
    return (
      <div className="context-loading-inline" role="status" aria-live="polite">
        <span className="context-dot" aria-hidden="true" />
        <span>{loadingText}</span>
      </div>
    );
  }
  return (
    <>
      {context.data.findingId && (
        <div className="linked-finding-banner">
          <div className="linked-finding-copy">
            <Icon name="shield" size={16} />
            <div>
              <strong>Linked repository finding</strong>
              <small>
                {manage
                  ? "Converted from a reviewed code security scan finding."
                  : "View original scan evidence and remediation guidance."}
              </small>
            </div>
          </div>
          <button
            ref={findingTriggerRef}
            type="button"
            onClick={() => onOpenFinding(context.data!.findingId!)}
          >
            Open original finding
          </button>
        </div>
      )}
      {children}
    </>
  );
}

export function ReportDetail({
  api,
  id,
  projects,
  manage,
  done,
  openScanner,
  linkedFinding: controlledFinding,
  setLinkedFinding: setControlledFinding,
}: {
  api: Api;
  id: string;
  projects: Project[];
  manage: boolean;
  done: (msg: string) => void;
  openScanner?: (
    projectId: string,
    repositoryId: string,
    options?: {
      scanId?: string;
      mode?: "Repository Scanner" | "Scan History";
      compareFrom?: string;
      compareTo?: string;
    },
  ) => void;
  linkedFinding?: string;
  setLinkedFinding?: (id: string) => void;
}) {
  const [tick, retry] = useState(0);
  const [contextTick, retryContext] = useState(0);
  const [confirm, setConfirm] = useState(false);
  const [copy, setCopy] = useState("");
  const [internalFinding, setInternalFinding] = useState("");
  const findingTriggerRef = useRef<HTMLButtonElement | null>(null);
  const backToReportRef = useRef<HTMLButtonElement | null>(null);
  const wasViewingFinding = useRef(false);

  const activeFinding = controlledFinding ?? internalFinding;
  const setFinding = setControlledFinding ?? setInternalFinding;

  useEffect(() => {
    if (activeFinding && !wasViewingFinding.current) {
      backToReportRef.current?.focus();
    } else if (wasViewingFinding.current && !activeFinding) {
      findingTriggerRef.current?.focus();
    }
    wasViewingFinding.current = Boolean(activeFinding);
  }, [activeFinding]);

  const { data: r, error } = useLoad(() => api.report(id), [api, id, tick]);
  const context = useLoad(
    () => api.reportContext(id),
    [api, id, tick, contextTick],
  );

  return (
    <section className="detail">
      {activeFinding && (
        <div className="inline-finding-view">
          <div className="inline-back-bar">
            <button
              ref={backToReportRef}
              type="button"
              className="back-to-report"
              onClick={() => setFinding("")}
            >
              <Icon name="arrow" size={15} className="icon-flip" />
              Back to report
            </button>
            <span className="muted">Linked security finding</span>
          </div>
          <FindingDetail
            api={api}
            id={activeFinding}
            manage={manage}
            openScanner={openScanner}
            done={(text) => {
              setFinding("");
              if (manage) retry((n) => n + 1);
              done(text);
            }}
          />
        </div>
      )}

      <div hidden={Boolean(activeFinding)}>
        {error ? (
          <ErrorState
            title="Unable to load report"
            error={error}
            onRetry={() => retry((n) => n + 1)}
          />
        ) : !r ? (
          <Loading label="Loading report details…" />
        ) : (
          <>
            <div className="detail-header-card">
              <div className="detail-project">
                <Icon name="project" size={15} />
                <span>
                  {projects.find((p) => p.id === r.projectId)?.name}
                </span>
                <span className="issue-ref">#{r.id.slice(-8)}</span>
              </div>
              <h2>{r.title}</h2>
              <div className="detail-badges">
                <Badge value={r.status} />
                <Badge value={r.severity} />
                <button
                  type="button"
                  className="copy-id-btn"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(r.id);
                      setCopy("Report ID copied.");
                    } catch {
                      setCopy("Report ID: " + r.id);
                    }
                  }}
                >
                  <Icon name="copy" size={14} />
                  Copy report ID
                </button>
              </div>
              {copy && (
                <p className="copy-status" role="status">
                  {copy}
                </p>
              )}
            </div>

            <div className="detail-section">
              <h3 className="detail-section-title">Description</h3>
              <p className="description">{r.description}</p>
            </div>

            {!manage && (
              <ReportContextSection
                manage={manage}
                context={context}
                onOpenFinding={setFinding}
                findingTriggerRef={findingTriggerRef}
                onRetry={() => retryContext((n) => n + 1)}
                loadingText="Loading linked finding context…"
                errorTitle="Unable to load linked finding"
              />
            )}

            <div className="detail-section">
              <h3 className="detail-section-title">Environment &amp; timeline</h3>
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
                    r.viewportWidth == null && r.viewportHeight == null
                      ? null
                      : [r.viewportWidth ?? "?", r.viewportHeight ?? "?"].join(
                          " × ",
                        ),
                  ],
                  ["Created", new Date(r.createdAt).toLocaleString()],
                  ["Updated", new Date(r.updatedAt).toLocaleString()],
                ].map(([k, v]) => (
                  <div key={k}>
                    <dt>{k}</dt>
                    <dd>
                      {k === "Page URL" && v && /^https?:\/\//i.test(v) ? (
                        <a href={v} target="_blank" rel="noopener noreferrer">
                          {v}
                        </a>
                      ) : (
                        v || "Not recorded"
                      )}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>

            {manage && (
              <>
                <hr />
                <div className="detail-section">
                  <h3>Triage report</h3>
                  <Form
                    key={`${r.id}:${r.status}:${r.severity}:${r.updatedAt}`}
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
                        <select className="cap-select" name="status" defaultValue={r.status}>
                          <Options values={statuses} />
                        </select>
                      </label>
                      <label>
                        Severity
                        <select className="cap-select" name="severity" defaultValue={r.severity}>
                          <Options values={severities} />
                        </select>
                      </label>
                    </div>
                  </Form>
                </div>

                <ReportContextSection
                  manage={manage}
                  context={context}
                  onOpenFinding={setFinding}
                  findingTriggerRef={findingTriggerRef}
                  onRetry={() => retryContext((n) => n + 1)}
                  loadingText="Loading assignment options and linked finding…"
                  errorTitle="Unable to load assignment options"
                >
                  <details className="detail-disclosure">
                    <summary>Assignment and resolution notes</summary>
                    <Form
                      key={`${r.id}:${r.assigneeId ?? ""}:${r.updatedAt}:${contextTick}`}
                      action="Save report assignment"
                      submit={async (d) => {
                        await api.reportTriage(
                          id,
                          field(d, "reportAssignee") || null,
                          field(d, "resolutionNotes"),
                        );
                        retry((n) => n + 1);
                        done("Report assignment saved.");
                      }}
                    >
                      <label>
                        Assign team member
                        <select
                          name="reportAssignee"
                          defaultValue={r.assigneeId ?? ""}
                        >
                          <option value="">Unassigned</option>
                          {r.assigneeId &&
                            !context.data?.assignees.some(
                              (m) => m.userId === r.assigneeId,
                            ) && (
                              <option value={r.assigneeId}>
                                Unavailable member ({r.assigneeId.slice(-8)})
                              </option>
                            )}
                          {context.data?.assignees.map((m) => (
                            <option key={m.userId} value={m.userId}>
                              {m.user.name ?? m.user.email}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Resolution notes
                        <textarea
                          name="resolutionNotes"
                          defaultValue={r.resolutionNotes ?? ""}
                          maxLength={4000}
                          placeholder="Verification findings, reproduction notes, or resolution rationale…"
                        />
                      </label>
                    </Form>
                  </details>
                </ReportContextSection>

                <details className="edit-report detail-disclosure">
                  <summary>Edit report content</summary>
                  <Form
                    key={`${r.id}:edit:${r.updatedAt}`}
                    action="Save report content"
                    submit={async (d) => {
                      await api.update(id, {
                        title: field(d, "title"),
                        description: field(d, "description"),
                        pageUrl: field(d, "pageUrl"),
                      });
                      done("Report updated.");
                    }}
                  >
                    <label>
                      Title
                      <input
                        name="title"
                        defaultValue={r.title}
                        required
                        maxLength={200}
                      />
                    </label>
                    <label>
                      Description
                      <textarea
                        name="description"
                        defaultValue={r.description}
                        required
                        maxLength={20000}
                      />
                    </label>
                    <label>
                      Page URL
                      <input
                        type="url"
                        name="pageUrl"
                        defaultValue={r.pageUrl}
                        required
                      />
                    </label>
                  </Form>
                </details>

                <hr />
                {confirm ? (
                  <div className="delete-confirmation">
                    <p className="danger" role="alert">
                      Delete this report permanently?
                    </p>
                    <Form
                      action="Confirm deletion"
                      submit={async () => {
                        await api.remove(id);
                        done("Report deleted.");
                      }}
                    >
                      <button
                        type="button"
                        onClick={() => setConfirm(false)}
                      >
                        Cancel
                      </button>
                    </Form>
                  </div>
                ) : (
                  <div className="danger-zone">
                    <div>
                      <strong>Delete bug report</strong>
                      <small>
                        Permanently removes this report from the workspace.
                      </small>
                    </div>
                    <button
                      type="button"
                      className="danger"
                      onClick={() => setConfirm(true)}
                    >
                      <Icon name="trash" size={15} />
                      Delete report
                    </button>
                  </div>
                )}
              </>
            )}
          </>
        )}
      </div>
    </section>
  );
}
