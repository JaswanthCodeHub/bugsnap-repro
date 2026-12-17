import { useEffect, useRef, useState } from "react";
import type { Api, AiResult, DeveloperRemediationReport, Project, Repository, RepositoryScan, VerificationPolicy } from "./api";
import { classifications, label, message, severities, validGithubUrl } from "./api";

export type OpenScannerFn = (
  projectId: string,
  repositoryId: string,
  options?: {
    scanId?: string;
    mode?: "Repository Scanner" | "Scan History";
    compareFrom?: string;
    compareTo?: string;
  },
) => void;
import {
  FindingAssessment,
  FindingAuditHistory,
  FindingRootCausePanel,
  FindingTriagePanel,
  RuleManagement,
  ScanComparison,
} from "./Intelligence";
import {
  Badge,
  Callout,
  CodeBlock,
  Empty,
  ErrorState,
  Form,
  Loading,
  Modal,
  PanelTitle,
  ProgressBar,
  Tabs,
  field,
  useLoad,
} from "./ui";
import { Icon } from "./Icon";

type Mode =
  | "GitHub Repositories"
  | "Repository Scanner"
  | "Scan History"
  | "Findings";

const ruleIds = [
  "SECRET-CREDENTIAL",
  "JS-DYNAMIC-EVAL",
  "JS-HTML-SINK",
  "JS-SHELL-EXEC",
  "PY-SHELL-TRUE",
  "TLS-VERIFY-DISABLED",
  "OSV-DEPENDENCY",
] as const;

function formatBytes(bytes: number) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDuration(startedAt: string | null, completedAt: string | null) {
  if (!startedAt) return "Pending";
  if (!completedAt) return "In progress";
  const ms = new Date(completedAt).getTime() - new Date(startedAt).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "Unavailable";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function RepositoryHub({
  api,
  projects,
  manage,
  mode,
  initialSelection,
  openScanner,
  changed,
}: {
  api: Api;
  projects: Project[];
  manage: boolean;
  mode: Mode;
  initialSelection?: {
    projectId: string;
    repositoryId: string;
    scanId?: string;
    compareFrom?: string;
    compareTo?: string;
  } | null;
  openScanner?: OpenScannerFn;
  changed: (text: string) => void;
}) {
  const [projectId, setProject] = useState(
    initialSelection?.projectId || projects[0]?.id || "",
  );
  useEffect(() => {
    if (initialSelection?.projectId) setProject(initialSelection.projectId);
  }, [initialSelection?.projectId]);
  const project = projects.find((p) => p.id === projectId) ?? projects[0];
  if (!project) {
    return (
      <Empty icon="project">
        <h3>Create a project to connect a repository</h3>
        <p>A workspace owner or admin can add a project.</p>
      </Empty>
    );
  }
  return (
    <div className="security-workspace">
      <ProjectRepositories
        key={project.id}
        {...{ api, manage, mode, changed, projects, openScanner }}
        initialRepositoryId={initialSelection?.repositoryId}
        initialScanId={initialSelection?.scanId}
        initialCompareFrom={initialSelection?.compareFrom}
        initialCompareTo={initialSelection?.compareTo}
        project={project}
        setProject={setProject}
      />
    </div>
  );
}

function ProjectRepositories({
  api,
  manage,
  mode,
  changed,
  project,
  projects,
  initialRepositoryId,
  initialScanId,
  initialCompareFrom,
  initialCompareTo,
  openScanner,
  setProject,
}: {
  api: Api;
  manage: boolean;
  mode: Mode;
  changed: (text: string) => void;
  project: Project;
  projects: Project[];
  initialRepositoryId?: string;
  initialScanId?: string;
  initialCompareFrom?: string;
  initialCompareTo?: string;
  openScanner?: OpenScannerFn;
  setProject: (id: string) => void;
}) {
  const [tick, refresh] = useState(0);
  const [selected, select] = useState(initialRepositoryId ?? "");
  useEffect(() => {
    if (initialRepositoryId) select(initialRepositoryId);
  }, [initialRepositoryId]);
  const { data, error } = useLoad(
    () => api.repositories(project.id),
    [api, project.id, tick],
    true,
  );
  const repos = data?.repositories ?? [];
  const repo = repos.find((r) => r.id === selected) ?? repos[0];

  function updated(text: string) {
    refresh((n) => n + 1);
    changed(text);
  }

  return (
    <div className="repository-stack">
      <div className="card repo-selector-bar">
        <div className="repo-selectors">
          <label>
            Project
            <select
              aria-label="Repository project"
              value={project.id}
              onChange={(e) => setProject(e.target.value)}
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          {repos.length > 0 && repo && (
            <label>
              Connected repository
              <select
                aria-label="Connected repository"
                value={repo.id}
                onChange={(e) => select(e.target.value)}
              >
                {repos.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.owner}/{r.name} ({r.branch})
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>
        {(repo || manage) && (
          <div className="repo-selector-actions">
            {repo && (
              <div className="repo-selector-meta">
                <Badge value={repo.status} size="sm" />
                <code className="slug-chip" title={repo.commitSha}>
                  {repo.commitSha.slice(0, 10)}
                </code>
                <a
                  className="external-repo-link"
                  href={repo.url}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  <span>Open on GitHub</span>
                  <Icon name="external" size={14} />
                </a>
              </div>
            )}
          </div>
        )}
      </div>

      {mode === "GitHub Repositories" && (
        <section className="card">
          <PanelTitle icon="repo">Connect a public GitHub repository</PanelTitle>
          <p className="muted repo-connect-note">
            Analyze source without executing repository code. Private
            repositories require a future GitHub App integration.
          </p>
          {manage ? (
            <Form
              action="Connect repository"
              submit={async (d) => {
                const url = field(d, "repositoryUrl");
                if (!validGithubUrl(url)) {
                  throw Error(
                    "Enter a valid HTTPS github.com owner/repository URL.",
                  );
                }
                const result = await api.connectRepository(project.id, url);
                select(result.id);
                updated("Repository connected.");
              }}
            >
              <label>
                GitHub repository URL
                <input
                  type="url"
                  name="repositoryUrl"
                  required
                  maxLength={1000}
                  placeholder="https://github.com/owner/repository"
                />
              </label>
            </Form>
          ) : (
            <Callout tone="info" icon="info">
              Workspace owners and admins can connect repositories and start
              scans.
            </Callout>
          )}
        </section>
      )}

      {error ? (
        <ErrorState
          title="Unable to load connected repositories"
          error={error}
          onRetry={() => refresh((n) => n + 1)}
          retryLabel="Retry repositories"
        />
      ) : !data ? (
        <Loading label="Loading connected repositories…" />
      ) : !repos.length ? (
        <Empty icon="repo">
          <h3>No connected repositories</h3>
          <p>
            Open GitHub Repositories to connect a public repository to this
            project.
          </p>
        </Empty>
      ) : (
        <RepositoryContent
          key={repo.id}
          {...{ api, repo, repos, select, manage, mode, openScanner, initialScanId, initialCompareFrom, initialCompareTo }}
          changed={updated}
        />
      )}
    </div>
  );
}

function RepositoryContent({
  api,
  repo,
  repos,
  select,
  manage,
  mode,
  openScanner,
  initialScanId,
  initialCompareFrom,
  initialCompareTo,
  changed,
}: {
  api: Api;
  repo: Repository;
  repos: Repository[];
  select: (id: string) => void;
  manage: boolean;
  mode: Mode;
  openScanner?: OpenScannerFn;
  initialScanId?: string;
  initialCompareFrom?: string;
  initialCompareTo?: string;
  changed: (text: string) => void;
}) {
  const [tick, refresh] = useState(0);
  const [scanId, setScan] = useState(initialScanId ?? "");
  const [historyPage, setHistoryPage] = useState(1);
  const [disconnect, setDisconnect] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [policyNotice, setPolicyNotice] = useState("");
  const [policyTick, refreshPolicy] = useState(0);
  const policyQuery = useLoad<{ repositoryId: string; policy: VerificationPolicy }>(
    () => api.verificationPolicy(repo.id),
    [api, repo.id, policyTick],
    true,
  );
  useEffect(() => {
    if (initialScanId) setScan(initialScanId);
  }, [initialScanId]);

  const history = useLoad(
    () => api.scans(repo.id, historyPage),
    [api, repo.id, tick, historyPage],
    true,
  );
  const preferredScanId =
    (mode === "Findings"
      ? history.data?.scans.find((s) => s.status === "COMPLETED")?.id
      : undefined) ??
    history.data?.scans[0]?.id ??
    "";
  useEffect(() => {
    if (!scanId && preferredScanId) {
      setScan(preferredScanId);
    }
  }, [scanId, preferredScanId]);
  const selected = scanId || preferredScanId;
  const current = useLoad(
    async () => (selected ? api.scan(selected) : undefined),
    [api, selected, tick],
    true,
  );
  const loadedCurrent = current.data?.id === selected ? current.data : undefined;
  const wasActive = useRef<{ id: string; active: boolean } | null>(null);
  const active = Boolean(
    loadedCurrent && ["QUEUED", "RUNNING"].includes(loadedCurrent.status),
  );

  useEffect(() => {
    const prev = wasActive.current;
    if (
      prev &&
      loadedCurrent &&
      prev.id === loadedCurrent.id &&
      prev.active &&
      loadedCurrent.status === "COMPLETED"
    ) {
      changed("Repository scan completed.");
    }
    wasActive.current = loadedCurrent
      ? { id: loadedCurrent.id, active }
      : null;
  }, [active, loadedCurrent?.id, loadedCurrent?.status]);

  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => refresh((n) => n + 1), 1500);
    return () => clearInterval(timer);
  }, [active]);

  async function start() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const scan = await api.startScan(repo.id);
      setScan(scan.id);
      refresh((n) => n + 1);
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {mode === "GitHub Repositories" && (
        <>
          <section className="card">
            <PanelTitle
              icon="repo"
              end={
                <div className="actions">
                  <Badge value={repo.status} />
                  {manage && (
                    <button
                      type="button"
                      className="primary"
                      disabled={busy || !!active}
                      onClick={() => void start()}
                    >
                      <Icon name="scan" size={15} />
                      {busy
                        ? "Queueing…"
                        : active
                          ? "Scan in progress"
                          : "Start scan"}
                    </button>
                  )}
                  {manage && (
                    <button
                      type="button"
                      className="danger"
                      disabled={!!active}
                      onClick={() => setDisconnect(true)}
                    >
                      Disconnect repository
                    </button>
                  )}
                </div>
              }
            >
              {repo.owner}/{repo.name}
            </PanelTitle>
            {repo.description && (
              <p className="repo-description">{repo.description}</p>
            )}
            <dl className="properties repo-properties">
              <div>
                <dt>Branch</dt>
                <dd>{repo.branch}</dd>
              </div>
              <div>
                <dt>Latest known commit</dt>
                <dd>
                  <code className="slug-chip">
                    {repo.commitSha.slice(0, 12)}
                  </code>
                </dd>
              </div>
              <div>
                <dt>Language</dt>
                <dd>{repo.language ?? "Unknown"}</dd>
              </div>
              <div>
                <dt>Visibility</dt>
                <dd>{repo.visibility}</dd>
              </div>
            </dl>
            {error && <ErrorState title="Scan request failed" error={error} />}
          </section>

          {repos.length > 1 && (
            <section className="card">
              <PanelTitle icon="workspace">
                Project repositories ({repos.length})
              </PanelTitle>
              <div className="connected-repo-grid">
                {repos.map((item) => {
                  const isSelected = item.id === repo.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className={
                        "workspace-card" + (isSelected ? " selected" : "")
                      }
                      aria-pressed={isSelected}
                      onClick={() => select(item.id)}
                    >
                      <span className="workspace-top">
                        <span className="tile">
                          <Icon name="repo" size={17} />
                        </span>
                        {isSelected && (
                          <span className="active-label">
                            <Icon name="check" size={14} />
                            Selected
                          </span>
                        )}
                      </span>
                      <strong>
                        {item.owner}/{item.name}
                      </strong>
                      <small className="slug-chip">{item.branch}</small>
                      <span className="workspace-footer">
                        <Badge value={item.status} size="sm" />
                        <small>{item.language ?? "Unknown"}</small>
                      </span>
                    </button>
                  );
                })}
              </div>
            </section>
          )}

          <RuleManagement {...{ api, manage }} repositoryId={repo.id} />

          <section className="card verification-policy-card" aria-label="Post-merge verification and closure policy">
            <PanelTitle
              icon="shield"
              end={
                policyQuery.data?.policy && (
                  <span className={`diag-pill ${policyQuery.data.policy.autoVerifyOnMerge ? "ok" : "warn"}`}>
                    {policyQuery.data.policy.autoVerifyOnMerge ? "Auto-verify enabled" : "Manual verify"}
                  </span>
                )
              }
            >
              Fix verification &amp; issue closure policy
            </PanelTitle>
            {policyNotice && <Callout tone="success" icon="check">{policyNotice}</Callout>}
            {policyQuery.data?.policy ? (
              <>
                <p className="muted">
                  Configure post-merge verification scan scheduling and whether linked BugSnap bug reports close automatically once all associated findings are verified fixed. Pull requests are never auto-merged.
                </p>
                {manage ? (
                  <Form
                    key={`${repo.id}:${policyQuery.data.policy.updatedAt ?? "default"}`}
                    action="Save verification policy"
                    submit={async (d) => {
                      await api.updateVerificationPolicy(repo.id, {
                        autoVerifyOnMerge: d.get("autoVerifyOnMerge") === "on",
                        autoCloseLinkedReports: d.get("autoCloseLinkedReports") === "on",
                        reason: "Updated from GitHub Repositories verification policy controls.",
                      });
                      refreshPolicy((n) => n + 1);
                      setPolicyNotice("Verification policy saved for repository.");
                    }}
                  >
                    <div className="policy-grid">
                      <label className="checkbox-inline">
                        <input
                          type="checkbox"
                          name="autoVerifyOnMerge"
                          defaultChecked={policyQuery.data.policy.autoVerifyOnMerge}
                        />
                        <span>Automatically queue commit-pinned verification scan when fix pull request merges</span>
                      </label>
                      <label className="checkbox-inline">
                        <input
                          type="checkbox"
                          name="autoCloseLinkedReports"
                          defaultChecked={policyQuery.data.policy.autoCloseLinkedReports}
                        />
                        <span>Automatically close linked bug reports when all associated findings are verified fixed</span>
                      </label>
                    </div>
                  </Form>
                ) : (
                  <div className="policy-grid">
                    <label className="checkbox-inline">
                      <input type="checkbox" checked={policyQuery.data.policy.autoVerifyOnMerge} disabled readOnly />
                      <span>Automatically queue commit-pinned verification scan when fix pull request merges</span>
                    </label>
                    <label className="checkbox-inline">
                      <input type="checkbox" checked={policyQuery.data.policy.autoCloseLinkedReports} disabled readOnly />
                      <span>Automatically close linked bug reports when all associated findings are verified fixed</span>
                    </label>
                  </div>
                )}
              </>
            ) : (
              <Loading label="Loading verification policy…" />
            )}
          </section>
        </>
      )}

      {mode === "Repository Scanner" && (
        <section className="card">
          <PanelTitle
            icon="scan"
            end={
              <div className="actions">
                <Badge value={repo.status} />
                {manage && (
                  <button
                    type="button"
                    className="primary"
                    disabled={busy || !!active}
                    onClick={() => void start()}
                  >
                    <Icon name="scan" size={15} />
                    {busy
                      ? "Queueing…"
                      : active
                        ? "Scan in progress"
                        : "Start scan"}
                  </button>
                )}
              </div>
            }
          >
            {repo.owner}/{repo.name}
          </PanelTitle>
          {repo.description && (
            <p className="repo-description">{repo.description}</p>
          )}
          <div className="finding-meta-chips">
            <span className="meta-chip">
              Branch: <strong>{repo.branch}</strong>
            </span>
            <span className="meta-chip">
              Commit: <code>{repo.commitSha.slice(0, 12)}</code>
            </span>
            <span className="meta-chip">
              Language: <strong>{repo.language ?? "Unknown"}</strong>
            </span>
          </div>
          {error && <ErrorState title="Scan request failed" error={error} />}
        </section>
      )}

      {mode === "Findings" && (
        <>
          <section className="card findings-context-strip compact-strip">
            <div className="findings-context-main">
              <div className="findings-context-title">
                <Icon name="repo" size={15} />
                <strong>
                  {repo.owner}/{repo.name}
                </strong>
                <code className="slug-chip">{repo.branch}</code>
                {loadedCurrent?.commitSha && (
                  <code className="slug-chip" title={loadedCurrent.commitSha}>
                    {loadedCurrent.commitSha.slice(0, 12)}
                  </code>
                )}
                {loadedCurrent && <Badge value={loadedCurrent.status} size="sm" />}
                <span className="strip-note">
                  Static patterns, credentials &amp; OSV dependencies · detector matches require review.
                </span>
              </div>
            </div>
            {manage && (
              <button
                type="button"
                className="compact-btn"
                disabled={busy || active}
                onClick={() => void start()}
              >
                <Icon name="scan" size={14} />
                {busy
                  ? "Queueing…"
                  : active
                    ? "Scan in progress"
                    : "Start scan"}
              </button>
            )}
          </section>
          {error && <ErrorState title="Scan request failed" error={error} />}
        </>
      )}

      {history.error && (
        <ErrorState
          title="Unable to load scan history"
          error={history.error}
          onRetry={() => refresh((n) => n + 1)}
          retryLabel="Retry scans"
        />
      )}

      {mode === "Scan History" && (
        <>
          <section className="card findings-context-strip">
            <div className="findings-context-main">
              <div className="findings-context-title">
                <Icon name="repo" size={16} />
                <strong>
                  {repo.owner}/{repo.name}
                </strong>
                <code className="slug-chip">{repo.branch}</code>
                <Badge value={repo.status} size="sm" />
              </div>
              <p className="muted">
                Inspect previous scan snapshots and compare findings across
                commits.
              </p>
            </div>
            {manage && (
              <button
                type="button"
                className="primary"
                disabled={busy || active}
                onClick={() => void start()}
              >
                <Icon name="scan" size={15} />
                {busy
                  ? "Queueing…"
                  : active
                    ? "Scan in progress"
                    : "Start scan"}
              </button>
            )}
          </section>
          {error && <ErrorState title="Scan request failed" error={error} />}

          {history.data && (
            <ScanComparison
              api={api}
              repositoryId={repo.id}
              scans={history.data.scans}
              initialFrom={initialCompareFrom}
              initialTo={initialCompareTo}
            />
          )}

          {history.data && (
            <section className="card">
              <PanelTitle
                icon="clock"
                end={
                  <span className="count">
                    {history.data.total}{" "}
                    {history.data.total === 1 ? "scan" : "scans"}
                  </span>
                }
              >
                Scan history
              </PanelTitle>
              {!history.data.scans.length ? (
                <Empty icon="clock">
                  <h3>No scans recorded</h3>
                  <p>Start a scan to capture the first snapshot for {repo.owner}/{repo.name}.</p>
                </Empty>
              ) : (
                <>
                  <div className="scan-history-list">
                    {history.data.scans.map((s) => (
                      <button
                        type="button"
                        className="scan-history-row"
                        aria-pressed={s.id === selected}
                        key={s.id}
                        onClick={() => setScan(s.id)}
                      >
                        <div className="scan-history-primary">
                          <strong>
                            {new Date(s.createdAt).toLocaleString()}
                          </strong>
                          <Badge value={s.status} size="sm" />
                          {s.verificationContext?.prNumber && (
                            <span className="diag-pill accent">PR #{s.verificationContext.prNumber} verify</span>
                          )}
                        </div>
                        <div className="scan-history-meta">
                          <code className="slug-chip">
                            {s.commitSha?.slice(0, 12) ?? "Pending"}
                          </code>
                          <span>
                            {s.filesInspected}/{s.filesEligible} files
                          </span>
                          <span className="count">
                            {s.totalFindings} findings
                          </span>
                        </div>
                      </button>
                    ))}
                  </div>
                  <div className="pagination">
                    <span>
                      Page {historyPage} · {history.data.total} total scans
                    </span>
                    <div className="result-controls">
                      <button
                        type="button"
                        disabled={historyPage === 1}
                        onClick={() => setHistoryPage((p) => p - 1)}
                      >
                        Previous scans
                      </button>
                      <button
                        type="button"
                        disabled={historyPage * 25 >= history.data.total}
                        onClick={() => setHistoryPage((p) => p + 1)}
                      >
                        Next scans
                      </button>
                    </div>
                  </div>
                </>
              )}
            </section>
          )}
        </>
      )}

      {selected ? (
        current.error ? (
          <ErrorState
            title="Unable to load scan details"
            error={current.error}
            onRetry={() => refresh((n) => n + 1)}
            retryLabel="Retry scan"
          />
        ) : current.data?.id === selected ? (
          <ScanResults
            key={selected}
            api={api}
            scan={current.data}
            manage={manage}
            mode={mode}
            openScanner={openScanner}
            refresh={() => refresh((n) => n + 1)}
            changed={changed}
          />
        ) : (
          <Loading label="Loading scan details…" />
        )
      ) : mode !== "Scan History" || !history.data || history.data.scans.length > 0 ? (
        <Empty icon="scan">
          <h3>No scans yet</h3>
          <p>No scans yet. Start a scan to inspect this repository.</p>
        </Empty>
      ) : null}

      {disconnect && (
        <Modal title="Disconnect repository" close={() => setDisconnect(false)}>
          <Callout tone="warning" icon="warning">
            This removes the connection, scans and findings. Bug reports already
            created from findings are retained.
          </Callout>
          <Form
            action="Confirm disconnect"
            submit={async () => {
              await api.disconnectRepository(repo.id);
              setDisconnect(false);
              changed("Repository disconnected.");
            }}
          >
            <label className="checkbox-inline">
              <input type="checkbox" required />
              <span>I understand scan history will be removed.</span>
            </label>
          </Form>
        </Modal>
      )}
    </>
  );
}

function ScanOperationsPanel({ scan }: { scan: RepositoryScan }) {
  const isQueued = scan.status === "QUEUED";
  const isRunning = scan.status === "RUNNING";
  const isActive = isQueued || isRunning;
  const hasReliableProgress =
    scan.filesEligible > 0 && scan.filesInspected <= scan.filesEligible;

  return (
    <section className="card">
      <PanelTitle icon="activity" end={<Badge value={scan.status} />}>
        Repository scan
      </PanelTitle>
      <p role="status" className="scan-status-copy">
        {isQueued
          ? "Waiting for a scan worker."
          : isRunning
            ? `Inspecting source files: ${scan.filesInspected} of ${scan.filesEligible} eligible files.`
            : `${scan.filesInspected} files inspected · ${scan.totalFindings} findings`}
      </p>

      {(isActive || hasReliableProgress) && (
        <div className="scan-progress-wrap">
          <ProgressBar
            value={scan.filesInspected}
            max={Math.max(scan.filesEligible, 1)}
            indeterminate={isQueued || (isRunning && !hasReliableProgress)}
            tone={
              scan.status === "FAILED"
                ? "danger"
                : scan.status === "COMPLETED" && !scan.coverageComplete
                  ? "warning"
                  : scan.status === "COMPLETED"
                    ? "success"
                    : "accent"
            }
            label={
              isQueued
                ? "Queued for execution"
                : hasReliableProgress
                  ? `${scan.filesInspected} of ${scan.filesEligible} eligible files inspected`
                  : "Scanning repository tree"
            }
            showValue={hasReliableProgress && !isQueued}
          />
        </div>
      )}

      <div className="stats scan-stats-grid">
        <article className="metric violet">
          <div>
            <span>Files inspected</span>
            <strong>{scan.filesInspected}</strong>
          </div>
          <span className="metric-icon">
            <Icon name="scan" size={18} />
          </span>
        </article>
        <article className="metric blue">
          <div>
            <span>Eligible files</span>
            <strong>{scan.filesEligible}</strong>
          </div>
          <span className="metric-icon">
            <Icon name="repo" size={18} />
          </span>
        </article>
        <article className="metric rose">
          <div>
            <span>Total findings</span>
            <strong>{scan.totalFindings}</strong>
          </div>
          <span className="metric-icon">
            <Icon name="shield" size={18} />
          </span>
        </article>
        <article className="metric mint">
          <div>
            <span>Duration</span>
            <strong className="duration-metric">
              {formatDuration(scan.startedAt, scan.completedAt)}
            </strong>
          </div>
          <span className="metric-icon">
            <Icon name="clock" size={18} />
          </span>
        </article>
      </div>

      <dl className="properties scan-meta-grid">
        <div>
          <dt>Commit</dt>
          <dd>
            <code className="slug-chip" title={scan.commitSha ?? undefined}>
              {scan.commitSha ? scan.commitSha.slice(0, 12) : "Pending"}
            </code>
          </dd>
        </div>
        <div>
          <dt>Scanner version</dt>
          <dd>{scan.scannerVersion}</dd>
        </div>
        <div>
          <dt>Started</dt>
          <dd>
            {scan.startedAt
              ? new Date(scan.startedAt).toLocaleString()
              : "Pending"}
          </dd>
        </div>
        <div>
          <dt>Completed</dt>
          <dd>
            {scan.completedAt
              ? new Date(scan.completedAt).toLocaleString()
              : "Pending"}
          </dd>
        </div>
        <div>
          <dt>Bytes analyzed</dt>
          <dd>{formatBytes(scan.totalBytes)}</dd>
        </div>
        {scan.enabledRules && scan.enabledRules.length > 0 && (
          <div className="scan-meta-wide">
            <dt>Enabled rules</dt>
            <dd className="finding-meta-chips">
              {scan.enabledRules.map((rule) => (
                <code className="slug-chip" key={rule}>
                  {rule}
                </code>
              ))}
            </dd>
          </div>
        )}
      </dl>

      {scan.error && (
        <Callout tone="danger" icon="critical" title="Scan failed">
          {scan.error}
        </Callout>
      )}
      {!!scan.placeholderCount && (
        <Callout tone="info" icon="info">
          {scan.placeholderCount} known placeholder/environment assignments
          excluded from credential findings.
        </Callout>
      )}
      {scan.status === "COMPLETED" && !scan.coverageComplete && (
        <Callout tone="warning" icon="warning" title="Partial coverage">
          <p>
            {scan.diagnostics?.fileInspection.complete
              ? `All ${scan.filesEligible} eligible files were inspected, but dependency analysis, vulnerability lookup, or static line checks remain incomplete. Missing findings do not establish a verified fix or security guarantee.`
              : "Coverage is partial or unavailable for this scan. Missing findings do not establish a verified fix or security guarantee."}
          </p>
          {!!scan.diagnostics?.overall.reasons.length && (
            <ul className="coverage-reason-list" aria-label="Scan coverage limitations">
              {scan.diagnostics.overall.reasons.map((reason) => (
                <li key={reason.code}>
                  <code className="slug-chip">{reason.code}</code>{" "}
                  <span>{reason.message}</span>
                </li>
              ))}
            </ul>
          )}
        </Callout>
      )}
      {scan.status === "COMPLETED" && scan.diagnostics && (
        <div className="coverage-diagnostics-grid" aria-label="Coverage diagnostics">
          <div className="coverage-diag-card">
            <div className="coverage-diag-head">
              <strong>File inspection</strong>
              <span className={scan.diagnostics.fileInspection.complete ? "diag-pill ok" : "diag-pill warn"}>
                {scan.diagnostics.fileInspection.complete ? "Complete" : "Incomplete"}
              </span>
            </div>
            <p>
              {scan.diagnostics.fileInspection.inspected}/{scan.diagnostics.fileInspection.eligible} eligible files
              {scan.diagnostics.fileInspection.skipped > 0
                ? ` · ${scan.diagnostics.fileInspection.skipped} skipped`
                : ""}
            </p>
          </div>
          <div className="coverage-diag-card">
            <div className="coverage-diag-head">
              <strong>Static analysis</strong>
              <span className={scan.diagnostics.staticAnalysis.complete ? "diag-pill ok" : "diag-pill warn"}>
                {scan.diagnostics.staticAnalysis.complete ? "Complete" : "Incomplete"}
              </span>
            </div>
            <p>
              {scan.diagnostics.staticAnalysis.oversizedLineFiles > 0
                ? `${scan.diagnostics.staticAnalysis.oversizedLineFiles} oversized-line files`
                : "All inspected files within line limits"}
              {scan.diagnostics.staticAnalysis.disabledRules.length > 0
                ? ` · ${scan.diagnostics.staticAnalysis.disabledRules.length} disabled rule(s)`
                : ""}
            </p>
          </div>
          <div className="coverage-diag-card">
            <div className="coverage-diag-head">
              <strong>Dependency analysis</strong>
              <span className={scan.diagnostics.dependencyAnalysis.complete ? "diag-pill ok" : "diag-pill warn"}>
                {scan.diagnostics.dependencyAnalysis.complete ? "Complete" : "Incomplete"}
              </span>
            </div>
            <p>
              {scan.diagnostics.dependencyAnalysis.supportedManifests} manifest(s) ·{" "}
              {scan.diagnostics.dependencyAnalysis.resolvedPackages} resolved ·{" "}
              {scan.diagnostics.dependencyAnalysis.unresolvedDependencies} unresolved
              {scan.diagnostics.dependencyAnalysis.unsupportedManifests > 0
                ? ` · ${scan.diagnostics.dependencyAnalysis.unsupportedManifests} unsupported`
                : ""}
            </p>
          </div>
          <div className="coverage-diag-card">
            <div className="coverage-diag-head">
              <strong>Vulnerability lookup (OSV)</strong>
              <span
                className={
                  !scan.diagnostics.vulnerabilityLookup.enabled
                    ? "diag-pill"
                    : scan.diagnostics.vulnerabilityLookup.complete
                      ? "diag-pill ok"
                      : "diag-pill warn"
                }
              >
                {!scan.diagnostics.vulnerabilityLookup.enabled
                  ? "Disabled"
                  : scan.diagnostics.vulnerabilityLookup.complete
                    ? "Complete"
                    : "Incomplete"}
              </span>
            </div>
            <p>
              {scan.diagnostics.vulnerabilityLookup.succeededPackages}/
              {scan.diagnostics.vulnerabilityLookup.queriedPackages} checked
              {scan.diagnostics.vulnerabilityLookup.failedPackages > 0
                ? ` · ${scan.diagnostics.vulnerabilityLookup.failedPackages} failed`
                : ""}
            </p>
          </div>
        </div>
      )}
      {!!scan.diagnostics?.dependencyAnalysis.unresolvedSamples.length && (
        <details className="detail-disclosure">
          <summary>
            Unresolved dependency declarations ({scan.diagnostics.dependencyAnalysis.unresolvedDependencies})
          </summary>
          <ul className="warning-list">
            {scan.diagnostics.dependencyAnalysis.unresolvedSamples.map((item, idx) => (
              <li key={`${item.filePath}:${item.name}:${idx}`}>
                <code className="slug-chip">{item.filePath}</code>{" "}
                <strong>{item.name}</strong> ({item.spec}) — {item.reason}
              </li>
            ))}
          </ul>
        </details>
      )}
      {!!scan.coverageRemediation?.length && (
        <details className="detail-disclosure">
          <summary>
            Coverage limitation remediation ({scan.coverageRemediation.length})
          </summary>
          <div className="coverage-remediation-list">
            {scan.coverageRemediation.map((guide) => (
              <div key={guide.code} className="remediation-list-card">
                <div className="finding-subhead">
                  <strong>{guide.title}</strong>
                  <code className="slug-chip">{guide.code}</code>
                </div>
                <p className="muted">{guide.whyLimited}</p>
                {guide.affectedItems.length > 0 && (
                  <ul>
                    {guide.affectedItems.slice(0, 6).map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                )}
                <h5>Recommended actions</h5>
                <ol>
                  {guide.recommendedActions.map((act) => (
                    <li key={act}>{act}</li>
                  ))}
                </ol>
                {guide.scannerConfigOptions.length > 0 && (
                  <p className="muted">
                    <strong>Scanner options:</strong> {guide.scannerConfigOptions.join(" ")}
                  </p>
                )}
              </div>
            ))}
          </div>
        </details>
      )}
      {scan.warnings.length > 0 && (
        <details className="detail-disclosure">
          <summary>
            Coverage and scanner limitations ({scan.warnings.length})
          </summary>
          <ul className="warning-list">
            {scan.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

function ScanResults({
  api,
  scan,
  manage,
  mode,
  openScanner,
  refresh,
  changed,
}: {
  api: Api;
  scan: RepositoryScan;
  manage: boolean;
  mode: Mode;
  openScanner?: OpenScannerFn;
  refresh: () => void;
  changed: (text: string) => void;
}) {
  return (
    <>
      {(mode !== "Findings" || scan.status !== "COMPLETED") && (
        <ScanOperationsPanel scan={scan} />
      )}

      {mode === "Findings" &&
        scan.status === "COMPLETED" &&
        !scan.coverageComplete && (
          <Callout tone="warning" icon="warning" title="Partial scan coverage">
            <p>
              {scan.diagnostics?.fileInspection.complete
                ? `All ${scan.filesEligible} eligible files were inspected, while dependency analysis, vulnerability lookup, or static line checks remain partial. Missing findings do not establish a verified fix or prove the repository is free from issues.`
                : "Coverage is partial or unavailable for this scan. Missing findings do not establish a verified fix or prove the repository is free from issues."}
            </p>
            {!!scan.diagnostics?.overall.reasons.length && (
              <ul className="coverage-reason-list">
                {scan.diagnostics.overall.reasons.slice(0, 4).map((reason) => (
                  <li key={reason.code}>
                    <code className="slug-chip">{reason.code}</code>{" "}
                    <span>{reason.message}</span>
                  </li>
                ))}
              </ul>
            )}
          </Callout>
        )}

      {scan.status === "COMPLETED" && (
        <CompletedScanFindings
          api={api}
          scan={scan}
          manage={manage}
          openScanner={openScanner}
          refresh={refresh}
          changed={changed}
        />
      )}
    </>
  );
}

function CompletedScanFindings({
  api,
  scan,
  manage,
  openScanner,
  refresh,
  changed,
}: {
  api: Api;
  scan: RepositoryScan;
  manage: boolean;
  openScanner?: OpenScannerFn;
  refresh: () => void;
  changed: (text: string) => void;
}) {
  const [revision, reload] = useState(0);
  const [classification, setClassification] = useState("");
  const [confidence, setConfidence] = useState("");
  const [ruleId, setRuleId] = useState("");
  const [filePathInput, setFilePathInput] = useState("");
  const [filePath, setFilePath] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState("severity");
  const [page, setPage] = useState(1);
  const [groupPage, setGroupPage] = useState(1);
  const [viewMode, setViewMode] = useState<"individual" | "grouped">("individual");
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [finding, setFinding] = useState("");
  const [search, setSearch] = useState("");

  function toggleGroup(key: string) {
    setExpandedGroups((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  useEffect(() => {
    if (search === query) return;
    const t = setTimeout(() => {
      setQuery(search);
      setPage(1);
    }, 250);
    return () => clearTimeout(t);
  }, [search, query]);

  useEffect(() => {
    if (filePathInput === filePath) return;
    const t = setTimeout(() => {
      setFilePath(filePathInput);
      setPage(1);
    }, 250);
    return () => clearTimeout(t);
  }, [filePathInput, filePath]);

  const result = useLoad(
    () =>
      api.findings(scan.id, {
        severity,
        status,
        q: query,
        sort,
        page: String(page),
        groupPage: String(groupPage),
        classification,
        confidence,
        ruleId,
        filePath,
      }),
    [
      api,
      scan.id,
      scan.status,
      scan.totalFindings,
      severity,
      status,
      query,
      sort,
      page,
      groupPage,
      revision,
      classification,
      confidence,
      ruleId,
      filePath,
    ],
    true,
  );

  const hasFilters = Boolean(
    search ||
      classification ||
      confidence ||
      ruleId ||
      filePathInput ||
      severity ||
      status,
  );

  function clearFilters() {
    setSearch("");
    setQuery("");
    setClassification("");
    setConfidence("");
    setRuleId("");
    setFilePathInput("");
    setFilePath("");
    setSeverity("");
    setStatus("");
    setPage(1);
    setGroupPage(1);
  }

  return (
    <>
        <section className="card">
          <PanelTitle
            icon="shield"
            end={
              <div className="actions">
                <div className="view-toggle" role="group" aria-label="Findings view mode">
                  <button
                    type="button"
                    aria-pressed={viewMode === "individual"}
                    onClick={() => setViewMode("individual")}
                  >
                    Individual findings
                  </button>
                  <button
                    type="button"
                    aria-pressed={viewMode === "grouped"}
                    onClick={() => setViewMode("grouped")}
                  >
                    Grouped by rule
                  </button>
                </div>
                {result.data && (
                  <span className="count">{result.data.total} matching</span>
                )}
              </div>
            }
          >
            Scan findings
          </PanelTitle>

          <div className="findings-analytics-grid">
            <div className="findings-summary-row" aria-label="Severity and classification summary">
              <div className="severity-summary" aria-label="Severity breakdown">
                {[...severities].reverse().map((s) => {
                  const active = severity === s;
                  const count =
                    result.data?.summary.find((row) => row.severity === s)
                      ?._count ?? 0;
                  return (
                    <button
                      key={s}
                      type="button"
                      className="summary-pill"
                      aria-pressed={active}
                      title={`Filter by ${label(s)} severity`}
                      onClick={() => {
                        setSeverity(active ? "" : s);
                        setPage(1);
                      }}
                    >
                      <Badge value={s} size="sm" />
                      <strong>{count}</strong>
                    </button>
                  );
                })}
              </div>

              {result.data?.analytics && (
                <>
                  <span className="summary-divider" aria-hidden="true" />
                  <div
                    className="severity-summary"
                    aria-label="Finding classifications"
                  >
                    {classifications.map((c) => {
                      const active = classification === c;
                      const count =
                        result.data!.analytics!.classifications.find(
                          (x) => x.value === c,
                        )?.count ?? 0;
                      return (
                        <button
                          key={c}
                          type="button"
                          className="summary-pill"
                          aria-pressed={active}
                          title={`Filter by ${label(c)}`}
                          onClick={() => {
                            setClassification(active ? "" : c);
                            setPage(1);
                          }}
                        >
                          <Badge value={c} size="sm" />
                          <strong>{count}</strong>
                        </button>
                      );
                    })}
                    {result.data.analytics.suppressed > 0 && (
                      <span className="summary-pill">
                        <Icon name="lock" size={12} />
                        <span>Suppressed</span>
                        <strong>{result.data.analytics.suppressed}</strong>
                      </span>
                    )}
                  </div>
                </>
              )}
            </div>

            {result.data?.analytics && (
              <div className="findings-breakdown-strip">
                {result.data.analytics.reviewBreakdown && (
                  <div className="findings-breakdown-cells" aria-label="Intelligent review breakdown">
                    <div className="breakdown-cell">
                      <span>Potential findings:</span>
                      <strong>{result.data.analytics.reviewBreakdown.potentialFindings}</strong>
                    </div>
                    <div className="breakdown-cell">
                      <span>Confirmed vulnerabilities:</span>
                      <strong>{result.data.analytics.reviewBreakdown.confirmedVulnerabilities}</strong>
                    </div>
                    <div className="breakdown-cell">
                      <span>Suspected false positives (low confidence):</span>
                      <strong>{result.data.analytics.reviewBreakdown.suspectedFalsePositives}</strong>
                    </div>
                    <div className="breakdown-cell">
                      <span>Developer-reviewed false positives:</span>
                      <strong>{result.data.analytics.reviewBreakdown.developerReviewedFalsePositives}</strong>
                    </div>
                    <div className="breakdown-cell">
                      <span>Duplicate occurrences merged:</span>
                      <strong>{result.data.analytics.reviewBreakdown.duplicateOccurrences}</strong>
                    </div>
                    <div className="breakdown-cell">
                      <span>Verified detector fixes:</span>
                      <strong>{result.data.analytics.reviewBreakdown.verifiedDetectorFixes}</strong>
                    </div>
                  </div>
                )}
                <div className="confidence-inline-row" aria-label="Confidence analytics">
                  {["HIGH", "MEDIUM", "LOW"].map((c) => (
                    <span key={c} className="confidence-inline-item">
                      {c} confidence:{" "}
                      <strong>
                        {result.data!.analytics!.confidence.find(
                          (x) => x.value === c,
                        )?.count ?? 0}
                      </strong>
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="finding-filters">
            <label>
              Search findings
              <input
                type="search"
                aria-label="Search findings"
                maxLength={200}
                placeholder="Rule, title, or file path…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <label>
              Classification
              <select
                className="cap-select"
                aria-label="Finding classification"
                value={classification}
                onChange={(e) => {
                  setClassification(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">All classifications</option>
                {classifications.map((c) => (
                  <option key={c} value={c}>
                    {c.replaceAll("_", " ")}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Confidence
              <select
                aria-label="Finding confidence"
                value={confidence}
                onChange={(e) => {
                  setConfidence(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">All confidence levels</option>
                {["HIGH", "MEDIUM", "LOW"].map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </label>
            <label>
              File path
              <input
                aria-label="Finding file path"
                maxLength={400}
                placeholder="src/…"
                value={filePathInput}
                onChange={(e) => setFilePathInput(e.target.value)}
              />
            </label>
            <label>
              Detection rule
              <select
                aria-label="Finding rule"
                value={ruleId}
                onChange={(e) => {
                  setRuleId(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">All rules</option>
                {ruleIds.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
            </label>
            <label>
              Severity
              <select
                className="cap-select"
                aria-label="Finding severity"
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">All severities</option>
                {severities.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
            <label>
              Status
              <select
                className="cap-select"
                aria-label="Finding status"
                value={status}
                onChange={(e) => {
                  setStatus(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">All statuses</option>
                {["OPEN", "RESOLVED", "DISMISSED", "REPORTED"].map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
            <label>
              Sort
              <select
                aria-label="Sort findings"
                value={sort}
                onChange={(e) => {
                  setSort(e.target.value);
                  setPage(1);
                }}
              >
                <option value="severity">Severity</option>
                <option value="file">File</option>
              </select>
            </label>
          </div>

          {hasFilters && (
            <div className="result-line findings-active-bar">
              <div className="result-controls">
                {classification && (
                  <span className="filter-chip">
                    {label(classification)}
                  </span>
                )}
                {confidence && (
                  <span className="filter-chip">{confidence} confidence</span>
                )}
                {ruleId && <span className="filter-chip">{ruleId}</span>}
                {filePathInput && (
                  <span className="filter-chip">{filePathInput}</span>
                )}
                {severity && <span className="filter-chip">{label(severity)}</span>}
                {status && <span className="filter-chip">{label(status)}</span>}
              </div>
              <button
                type="button"
                className="text-button"
                onClick={clearFilters}
              >
                Clear filters
              </button>
            </div>
          )}

          {result.error ? (
            <ErrorState
              title="Unable to load scan findings"
              error={result.error}
              onRetry={() => reload((n) => n + 1)}
              retryLabel="Retry findings"
            />
          ) : !result.data ? (
            <Loading label="Loading scan findings…" />
          ) : viewMode === "grouped" ? (
            <>
              {result.data.groups && result.data.groups.length > 0 ? (
                <div className="grouped-findings-list" aria-label="Grouped repository findings">
                  {result.data.groups.map((group) => {
                    const isExpanded = Boolean(expandedGroups[group.groupKey]);
                    return (
                      <section key={group.groupKey} className="finding-group-card">
                        <div className="finding-group-head">
                          <div className="finding-group-title">
                            <Badge value={group.highestSeverity} />
                            <strong>{group.ruleTitle}</strong>
                            <code className="slug-chip">{group.ruleId}</code>
                            <span className="meta-chip">{group.category}</span>
                            <span className="meta-chip">{group.repositoryName}</span>
                          </div>
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            onClick={() => toggleGroup(group.groupKey)}
                          >
                            {isExpanded ? "Collapse group" : "Expand group"} ({group.uniqueFindings})
                          </button>
                        </div>

                        <div className="finding-meta-chips">
                          {group.dependencyContext && (
                            <>
                              {group.dependencyContext.ecosystem && (
                                <span className="meta-chip">
                                  Ecosystem: <strong>{group.dependencyContext.ecosystem}</strong>
                                </span>
                              )}
                              {group.dependencyContext.packageName && (
                                <span className="meta-chip">
                                  Package: <strong>{group.dependencyContext.packageName}{group.dependencyContext.currentVersion ? `@${group.dependencyContext.currentVersion}` : ""}</strong>
                                </span>
                              )}
                              <span className="meta-chip">
                                Context: <strong>{group.dependencyContext.contextDir}</strong>
                              </span>
                            </>
                          )}
                          <span className="meta-chip">
                            Unique findings: <strong>{group.uniqueFindings}</strong>
                          </span>
                          <span className="meta-chip">
                            Affected locations: <strong>{group.affectedLocations}</strong>
                          </span>
                          <span className="meta-chip">
                            Total occurrences: <strong>{group.totalOccurrences}</strong>
                          </span>
                          {group.classificationSummary.map((c) => (
                            <span key={c.value} className="meta-chip">
                              {label(c.value)}: <strong>{c.count}</strong>
                            </span>
                          ))}
                          {group.confidenceSummary.map((c) => (
                            <span key={c.value} className="meta-chip">
                              {c.value} confidence: <strong>{c.count}</strong>
                            </span>
                          ))}
                        </div>
                        {group.dependencyContext && group.dependencyContext.siblingAdvisoryIds.length > 1 && (
                          <p className="muted">
                            Concurrent advisories in same package/context:{" "}
                            {group.dependencyContext.siblingAdvisoryIds.join(", ")}
                          </p>
                        )}

                        {isExpanded && (
                          <div className="finding-group-items">
                            {group.findings.map((item) => (
                              <article key={item.id} className="finding-group-item">
                                <div className="finding-group-item-head">
                                  <button
                                    type="button"
                                    className="row-link"
                                    onClick={() => setFinding(item.id)}
                                  >
                                    {item.title}
                                  </button>
                                  <div className="actions">
                                    <Badge value={item.severity} size="sm" />
                                    <Badge value={item.classification} size="sm" />
                                    <Badge value={item.status} size="sm" />
                                    <span className="meta-chip">{item.confidence}</span>
                                    {item.occurrences > 1 && (
                                      <span className="meta-chip">{item.occurrences} occurrences</span>
                                    )}
                                  </div>
                                </div>
                                <p className="finding-group-loc">
                                  <code className="slug-chip">
                                    {item.filePath}:{item.startLine}-{item.endLine}
                                  </code>
                                </p>
                                <p className="muted">
                                  <strong>Evidence:</strong> {item.evidence}
                                </p>
                                <p className="muted">
                                  <strong>Root cause:</strong> {item.rootCauseSummary}
                                </p>
                                <p className="muted">
                                  <strong>Recommended fix:</strong> {item.recommendedFixSummary}
                                </p>
                              </article>
                            ))}
                          </div>
                        )}
                      </section>
                    );
                  })}
                </div>
              ) : (
                <Empty icon="shield">
                  <h3>No matching findings.</h3>
                  <p>
                    No matching findings. This does not prove the repository is
                    free from issues.
                  </p>
                  {hasFilters && (
                    <button type="button" onClick={clearFilters}>
                      Clear filters
                    </button>
                  )}
                </Empty>
              )}

              <div className="pagination">
                <span>
                  {result.data.totalGroups ?? 0} groups · {result.data.total} unique findings · Page {groupPage}
                </span>
                <div className="result-controls">
                  <button
                    type="button"
                    disabled={groupPage === 1}
                    onClick={() => setGroupPage((p) => p - 1)}
                  >
                    Previous groups
                  </button>
                  <button
                    type="button"
                    disabled={groupPage * 25 >= (result.data.totalGroups ?? 0)}
                    onClick={() => setGroupPage((p) => p + 1)}
                  >
                    Next groups
                  </button>
                </div>
              </div>
            </>
          ) : (
            <>
              {result.data.findings.length > 0 ? (
                <div className="table-wrap">
                  <table
                    aria-label="Repository scan findings"
                    className="findings-table"
                  >
                    <thead>
                      <tr>
                        <th scope="col">Finding</th>
                        <th scope="col">Severity</th>
                        <th scope="col">Classification</th>
                        <th scope="col">Location</th>
                        <th scope="col">Confidence</th>
                        <th scope="col">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.data.findings.map((f) => (
                        <tr key={f.id}>
                          <td className="issue-title">
                            <button
                              type="button"
                              className="row-link"
                              onClick={() => setFinding(f.id)}
                            >
                              {f.title}
                            </button>
                            <div className="issue-sub">
                              <small className="issue-ref">{f.ruleId}</small>
                              {f.occurrences && f.occurrences > 1 && (
                                <small className="issue-assignee">
                                  · {f.occurrences} occurrences
                                </small>
                              )}
                              {f.suppressed && (
                                <span className="mandatory-pill">
                                  <Icon name="lock" size={11} />
                                  Suppressed
                                </span>
                              )}
                            </div>
                          </td>
                          <td data-label="Severity">
                            <Badge value={f.severity} />
                          </td>
                          <td data-label="Classification">
                            <Badge value={f.classification} size="sm" />
                          </td>
                          <td data-label="Location">
                            <code className="slug-chip">
                              {f.filePath}:{f.startLine}
                            </code>
                          </td>
                          <td data-label="Confidence">{f.confidence}</td>
                          <td data-label="Status">
                            <Badge value={f.status} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty icon="shield">
                  <h3>No matching findings.</h3>
                  <p>
                    No matching findings. This does not prove the repository is
                    free from issues.
                  </p>
                  {hasFilters && (
                    <button type="button" onClick={clearFilters}>
                      Clear filters
                    </button>
                  )}
                </Empty>
              )}

              <div className="pagination">
                <span>
                  {result.data.total} results · Page {page}
                </span>
                <div className="result-controls">
                  <button
                    type="button"
                    disabled={page === 1}
                    onClick={() => setPage((p) => p - 1)}
                  >
                    Previous findings
                  </button>
                  <button
                    type="button"
                    disabled={page * 25 >= result.data.total}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next findings
                  </button>
                </div>
              </div>
            </>
          )}
      </section>

      {finding && (
        <Modal
          title="Finding details"
          variant="drawer"
          size="lg"
          close={() => setFinding("")}
        >
          <FindingDetail
            key={finding}
            {...{ api, manage, openScanner }}
            id={finding}
            reviewed={() => {
              reload((n) => n + 1);
              refresh();
            }}
            done={(text) => {
              setFinding("");
              reload((n) => n + 1);
              refresh();
              changed(text);
            }}
          />
        </Modal>
      )}
    </>
  );
}

export function FindingDetail({
  api,
  id,
  manage,
  done,
  reviewed,
  openScanner,
}: {
  api: Api;
  id: string;
  manage: boolean;
  done: (text: string) => void;
  reviewed?: () => void;
  openScanner?: OpenScannerFn;
}) {
  const [revision, refresh] = useState(0);
  const [linkedReport, setLinkedReport] = useState<{
    title: string;
    description: string;
    status: string;
  }>();
  const [reportError, setReportError] = useState("");
  const [ai, setAi] = useState<AiResult>();
  const [aiBusy, setAiBusy] = useState(false);
  const [aiFailure, setAiFailure] = useState("");
  const [exportReport, setExportReport] = useState<DeveloperRemediationReport | null>(null);
  const [exportBusy, setExportBusy] = useState(false);
  const [exportNotice, setExportNotice] = useState("");
  const { data: f, error } = useLoad(
    () => api.finding(id),
    [api, id, revision],
    true,
  );

  if (error) {
    return (
      <ErrorState
        title="Unable to load finding details"
        error={error}
        onRetry={() => refresh((n) => n + 1)}
      />
    );
  }
  if (!f) return <Loading label="Loading finding details…" />;

  function handleUpdated() {
    refresh((n) => n + 1);
    reviewed?.();
  }

  async function generateAi(force = false) {
    setAiBusy(true);
    setAiFailure("");
    try {
      setAi(await api.explainFinding(f!.id, force));
    } catch (e) {
      setAiFailure(message(e));
    } finally {
      setAiBusy(false);
    }
  }

  async function loadDeveloperReport() {
    setExportBusy(true);
    setExportNotice("");
    try {
      const res = await api.findingReportDocument(f!.id);
      setExportReport(res.report);
      return res.report;
    } catch (e) {
      setExportNotice(message(e));
      return null;
    } finally {
      setExportBusy(false);
    }
  }

  async function copyDeveloperReport() {
    const doc = exportReport ?? (await loadDeveloperReport());
    if (!doc) return;
    try {
      await navigator.clipboard.writeText(doc.markdown);
      setExportNotice("Remediation report Markdown copied.");
    } catch {
      setExportNotice("Report preview loaded below; copy manually.");
    }
  }

  async function downloadDeveloperReport() {
    const doc = exportReport ?? (await loadDeveloperReport());
    if (!doc) return;
    try {
      const blob = new Blob([doc.markdown], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = doc.filename;
      a.click();
      URL.revokeObjectURL(url);
      setExportNotice(`Downloaded ${doc.filename}.`);
    } catch {
      setExportNotice("Unable to download report in this browser environment.");
    }
  }

  const osvLinks = f.references.filter((url) =>
    url.startsWith("https://osv.dev/vulnerability/"),
  );
  const adv = f.advisory;
  const primaryAdv = adv?.primaryAdvisory ?? adv?.advisories?.[0] ?? null;
  const depCtx = f.dependencyContext ?? null;
  const isOsv = f.ruleId === "OSV-DEPENDENCY";

  const quickTargetLabel = isOsv ? "Affected dependency" : "Source location";
  const quickTargetValue = isOsv
    ? `${adv?.packageName ?? "Dependency"}${adv?.currentVersion ? `@${adv.currentVersion}` : ""}`
    : `${f.filePath}:${f.startLine}-${f.endLine}`;
  const quickFixLabel = isOsv ? "Candidate fixed version" : "Recommended action";
  const quickFixValue = isOsv
    ? adv?.candidateFixedVersion
      ? `${adv.candidateFixedVersion} (advisory candidate)`
      : "Manual advisory review required"
    : f.remediation?.recommendedSolution ?? f.suggestedFix;
  const quickSeverityLabel = isOsv ? "Advisory severity" : "Severity & confidence";
  const quickSeverityValue = isOsv
    ? primaryAdv?.severity && primaryAdv.severity.level !== "UNKNOWN"
      ? `${primaryAdv.severity.level}${typeof primaryAdv.severity.cvssScore === "number" ? ` (CVSS ${primaryAdv.severity.cvssScore.toFixed(1)})` : ""}`
      : `${f.severity} (upstream CVSS unavailable)`
    : `${f.severity} · ${f.confidence} confidence`;
  const quickNextLabel = "Next step";
  const quickNextValue = depCtx?.recommendedCommand
    ? `Run ${depCtx.recommendedCommand} & rescan`
    : isOsv
      ? "Review advisory & validate in Fix & Verification tab"
      : "Inspect Root Cause & generate patch proposal";

  const headerDescription =
    isOsv && primaryAdv?.status === "RESOLVED"
      ? `OSV advisory ${primaryAdv.advisoryId} resolved for ${adv?.packageName ?? "dependency"}@${adv?.currentVersion ?? "unknown"} (${adv?.ecosystem ?? "package"})${primaryAdv.summary ? `: ${primaryAdv.summary}` : "."}`
      : f.description;

  const overviewTab = (
    <div className="finding-tab-body">
      <FindingAssessment f={f} />

      {(f.repository || f.scanSummary?.commitSha) && (
        <div className="finding-meta-chips">
          {f.repository && (
            <span className="meta-chip">
              Repository: <strong>{f.repository.owner}/{f.repository.name}</strong>{" "}
              <code className="slug-chip">{f.repository.branch}</code>
            </span>
          )}
          {f.scanSummary?.commitSha && (
            <span className="meta-chip">
              Commit: <code className="slug-chip">{f.scanSummary.commitSha.slice(0, 10)}</code>
            </span>
          )}
          <span className="meta-chip">
            Location: <code className="slug-chip">{f.filePath}:{f.startLine}-{f.endLine}</code>
          </span>
        </div>
      )}

      {isOsv && (adv || depCtx) && (
        <div className="detail-section advisory-resolution-card">
          <div className="finding-subhead">
            <h4>OSV advisory &amp; dependency resolution</h4>
            {primaryAdv && (
              <span className="meta-chip">
                <code>{primaryAdv.advisoryId}</code> · {label(primaryAdv.status)}
              </span>
            )}
            {depCtx?.dependencyKind && (
              <span className="meta-chip">
                {label(depCtx.dependencyKind)} dependency
              </span>
            )}
          </div>

          {primaryAdv?.isWithdrawn && (
            <Callout tone="warning" icon="warning" title="Withdrawn advisory">
              Advisory {primaryAdv.advisoryId} was marked withdrawn on {primaryAdv.withdrawn}. Confirm applicability before modifying dependencies.
            </Callout>
          )}

          {primaryAdv?.summary && <p><strong>{primaryAdv.summary}</strong></p>}
          {adv?.compatibilityNote && <p className="muted">{adv.compatibilityNote}</p>}

          <div className="finding-meta-chips">
            {primaryAdv && (
              <span className="meta-chip">
                Published fixed versions:{" "}
                <strong>{primaryAdv.fixedVersions.length > 0 ? primaryAdv.fixedVersions.join(", ") : "None published"}</strong>
              </span>
            )}
            {depCtx?.manifestPath && (
              <span className="meta-chip">
                Manifest: <code className="slug-chip">{depCtx.manifestPath}</code>
              </span>
            )}
            {depCtx?.lockfilePath && (
              <span className="meta-chip">
                Lockfile: <code className="slug-chip">{depCtx.lockfilePath}</code>
              </span>
            )}
            {adv?.withdrawnAdvisoryIds && adv.withdrawnAdvisoryIds.length > 0 && (
              <span className="meta-chip">
                Withdrawn: <strong>{adv.withdrawnAdvisoryIds.join(", ")}</strong>
              </span>
            )}
          </div>

          {depCtx?.recommendedCommand && (
            <div className="command-copy-row">
              <code>{depCtx.recommendedCommand}</code>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(depCtx.recommendedCommand!);
                    setExportNotice("Package-manager update command copied.");
                  } catch {
                    setExportNotice("Copy the package-manager command above manually.");
                  }
                }}
              >
                <Icon name="copy" size={14} />
                Copy command
              </button>
            </div>
          )}
        </div>
      )}

      <div className="detail-section">
        <h4>Detection evidence</h4>
        <CodeBlock
          code={f.evidence}
          label={`${f.filePath}:${f.startLine}-${f.endLine}`}
          language={f.ruleId}
        />
      </div>

      <FindingRootCausePanel
        f={f}
        ai={ai}
        busy={aiBusy}
        onGenerate={(force) => void generateAi(force)}
        onCopyNotice={setExportNotice}
      />

      <div className="detail-section">
        <h4>Suggested remediation</h4>
        <p>{f.suggestedFix}</p>
        <p className="muted">{f.ai.reason}</p>
        {f.ai.configurationError && (
          <p className="muted">{f.ai.configurationError}</p>
        )}
      </div>

      <div className="detail-section export-report-box">
        <div className="finding-subhead">
          <h4>Developer remediation report &amp; actions</h4>
        </div>
        <div className="actions">
          <button
            type="button"
            disabled={exportBusy}
            onClick={() => void copyDeveloperReport()}
          >
            <Icon name="copy" size={14} />
            {exportBusy ? "Generating report…" : "Export remediation report"}
          </button>
          <button
            type="button"
            disabled={exportBusy}
            onClick={() => void downloadDeveloperReport()}
          >
            <Icon name="download" size={14} />
            Download Markdown
          </button>
          {f.repository && openScanner && (
            <button
              type="button"
              onClick={() => {
                done("Navigated to repository scanner.");
                openScanner(f.repository!.projectId, f.repository!.id);
              }}
            >
              <Icon name="scan" size={14} />
              Navigate to repository scanner
            </button>
          )}
        </div>
        {exportNotice && (
          <p className="copy-status" role="status">
            {exportNotice}
          </p>
        )}
        {exportReport && (
          <CodeBlock
            code={exportReport.markdown}
            label={`Shareable Markdown report (${exportReport.filename})`}
            language="markdown"
          />
        )}
      </div>

      {osvLinks.length > 0 && (
        <div className="detail-section">
          <h4>Vulnerability advisories</h4>
          <ul className="advisory-links">
            {osvLinks.map((url) => (
              <li key={url}>
                <a href={url} target="_blank" rel="noopener noreferrer">
                  View vulnerability advisory
                  <Icon name="external" size={13} />
                </a>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="detail-section finding-report-link">
        {f.reportId ? (
          <div className="linked-finding-banner">
            <div className="linked-finding-copy">
              <Icon name="bug" size={16} />
              <div>
                <strong>
                  Linked Bug Report: <code>{f.reportId}</code>.
                </strong>
                <small>
                  Tracked separately in Bug Reports for engineering resolution.
                </small>
              </div>
            </div>
            <button
              type="button"
              onClick={async () => {
                setReportError("");
                try {
                  setLinkedReport(await api.report(f.reportId!));
                } catch (e) {
                  setReportError(message(e));
                }
              }}
            >
              Open linked Bug Report
            </button>
            {reportError && (
              <ErrorState
                title="Unable to load linked Bug Report"
                error={reportError}
              />
            )}
            {linkedReport && (
              <section className="linked-report-preview">
                <div className="finding-subhead">
                  <h4>{linkedReport.title}</h4>
                  <Badge value={linkedReport.status} size="sm" />
                </div>
                <p className="preserve-lines">{linkedReport.description}</p>
              </section>
            )}
          </div>
        ) : f.classification === "FALSE_POSITIVE" ||
          f.classification === "FIXED" ? (
          <Callout tone="info" icon="info">
            This classification does not require a new Bug Report.
          </Callout>
        ) : (
          <div className="convert-report-box">
            <Form
              action="Create Bug Report"
              submit={async () => {
                await api.findingReport(id);
                done("Bug report created from finding.");
              }}
            >
              <label className="checkbox-inline">
                <input type="checkbox" required />
                <span>
                  I reviewed this potential finding and want to track it as a
                  bug report.
                </span>
              </label>
            </Form>
          </div>
        )}
      </div>
    </div>
  );

  const triageTab = (
    <FindingTriagePanel
      api={api}
      f={f}
      manage={manage}
      updated={handleUpdated}
      onOpenScanner={
        f.repository && openScanner
          ? () => {
              done("Navigated to repository scanner for post-merge verification.");
              openScanner(f.repository!.projectId, f.repository!.id);
            }
          : undefined
      }
      onViewScan={
        f.repository && openScanner
          ? (targetScanId: string) => {
              done("Opening verification scan.");
              openScanner(f.repository!.projectId, f.repository!.id, {
                scanId: targetScanId,
                mode: "Repository Scanner",
              });
            }
          : undefined
      }
      onCompareScans={
        f.repository && openScanner
          ? (fromId: string, toId: string) => {
              done("Opening scan comparison.");
              openScanner(f.repository!.projectId, f.repository!.id, {
                scanId: toId,
                mode: "Scan History",
                compareFrom: fromId,
                compareTo: toId,
              });
            }
          : undefined
      }
      aiState={{
        ai,
        busy: aiBusy,
        failure: aiFailure,
        generateAi,
      }}
      statusForm={
        manage && (
          <div className="detail-section">
            <Form
              key={`${f.id}:status:${f.status}`}
              action="Update finding status"
              submit={async (d) => {
                await api.findingStatus(id, field(d, "resolutionStatus"));
                done("Finding status updated.");
              }}
            >
              <label>
                Resolution status
                <select
                  name="resolutionStatus"
                  defaultValue={f.status === "REPORTED" ? "OPEN" : f.status}
                >
                  <option>OPEN</option>
                  <option>RESOLVED</option>
                  <option>DISMISSED</option>
                </select>
              </label>
            </Form>
          </div>
        )
      }
    />
  );

  const historyTab = (
    <FindingAuditHistory api={api} f={f} revision={revision} />
  );

  return (
    <div className="finding-detail">
      <div className="detail-header-card">
        <div className="detail-project">
          <Icon name="shield" size={15} />
          <code className="slug-chip">{f.ruleId}</code>
          <span className="issue-ref">
            {f.filePath}:{f.startLine}
          </span>
        </div>
        <h3>{f.title}</h3>
        <div className="detail-badges">
          <Badge value={f.severity} />
          <Badge value={f.classification} />
          <Badge value={f.status} />
          {f.suppressed && (
            <span className="mandatory-pill">
              <Icon name="lock" size={12} />
              Suppressed
            </span>
          )}
        </div>
        <p className="finding-summary-desc">{headerDescription}</p>
        <div className="finding-quick-strip" aria-label="Finding quick summary">
          <div className="quick-stat">
            <span>{quickTargetLabel}</span>
            <strong>{quickTargetValue}</strong>
          </div>
          <div className="quick-stat">
            <span>{quickFixLabel}</span>
            <strong>{quickFixValue}</strong>
          </div>
          <div className="quick-stat">
            <span>{quickSeverityLabel}</span>
            <strong>{quickSeverityValue}</strong>
          </div>
          <div className="quick-stat">
            <span>{quickNextLabel}</span>
            <strong>{quickNextValue}</strong>
          </div>
        </div>
      </div>

      <Tabs
        key={id}
        keepMounted
        ariaLabel="Finding detail sections"
        items={[
          {
            id: "overview",
            label: "Overview & Root Cause",
            icon: "shield",
            content: overviewTab,
          },
          {
            id: "triage",
            label: "Fix & Verification",
            icon: "terminal",
            content: triageTab,
          },
          {
            id: "history",
            label: "History & Audit",
            icon: "history",
            content: historyTab,
          },
        ]}
      />
    </div>
  );
}
