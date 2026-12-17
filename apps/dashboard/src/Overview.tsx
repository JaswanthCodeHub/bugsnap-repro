import type { CSSProperties } from "react";
import { useState } from "react";
import type { Api, FindingOverview, Project, Report } from "./api";
import { classifications, statuses, severities, label } from "./api";
import {
  Badge,
  Callout,
  Empty,
  ErrorState,
  Loading,
  PanelTitle,
  ProgressBar,
  useLoad,
} from "./ui";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";
import { ReportTable } from "./Reports";

interface Props {
  api: Api;
  workspaceId: string;
  rows: Report[];
  projects: Project[];
  manage: boolean;
  open: (id: string) => void;
  select: (id: string) => void;
  openScan?: (projectId: string, repositoryId: string) => void;
  viewAll: () => void;
}

function DistributionBars({
  title,
  icon,
  items,
  total,
  emptyText,
}: {
  title: string;
  icon: IconName;
  items: { key: string; label: string; count: number; tone: string }[];
  total: number;
  emptyText: string;
}) {
  return (
    <div className="dist-panel">
      <div className="dist-head">
        <Icon name={icon} size={15} />
        <h3>{title}</h3>
        <span className="count">{total}</span>
      </div>
      {total === 0 ? (
        <p className="muted dist-empty">{emptyText}</p>
      ) : (
        <div className="bars">
          {items.map((item) => (
            <div className="distribution" key={item.key}>
              <span>{item.label}</span>
              <div className="track" aria-hidden="true">
                <i
                  style={
                    {
                      "--fill": `${(item.count / Math.max(total, 1)) * 100}%`,
                      "--tone": item.tone,
                    } as CSSProperties
                  }
                />
              </div>
              <strong>{item.count}</strong>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function SecurityOverviewBody({
  data,
  openScan,
}: {
  data: FindingOverview;
  openScan?: (
    projectId: string,
    repositoryId: string,
    options?: { scanId?: string; mode?: "Repository Scanner" | "Scan History"; compareFrom?: string; compareTo?: string },
  ) => void;
}) {
  const sevCount = (s: string) =>
    data.severity.find((x) => x.value === s)?.total ?? 0;
  const classCount = (c: string) =>
    data.classifications.find((x) => x.value === c)?.total ?? 0;
  const confCount = (c: string) =>
    data.confidence.find((x) => x.value === c)?.total ?? 0;

  const securityMetrics: {
    label: string;
    value: number;
    icon: IconName;
    tone: string;
  }[] = [
    {
      label: "Latest-scan findings",
      value: data.totalFindings,
      icon: "shield",
      tone: "violet",
    },
    {
      label: "Unique current issues",
      value: data.uniqueIssues,
      icon: "scan",
      tone: "blue",
    },
    {
      label: "Verified detector fixes",
      value: data.fixedIssues,
      icon: "check",
      tone: "mint",
    },
    {
      label: "Suppressed",
      value: data.suppressed,
      icon: "lock",
      tone: "amber",
    },
  ];

  const partialOrUnknown = !data.coverageComplete && data.repositoryTotal > 0;
  const completedRepos = data.repositories.filter((r) => r.status === "COMPLETED");
  const allFilesInspected =
    completedRepos.length > 0 &&
    data.unavailableRepositories === 0 &&
    completedRepos.every(
      (r) =>
        r.filesEligible !== null &&
        r.filesInspected !== null &&
        r.filesInspected === r.filesEligible &&
        (r.diagnostics ? r.diagnostics.fileInspection.complete : true),
    );
  const aggregatedReasons = new Map<string, { code: string; message: string }>();
  for (const repo of data.repositories) {
    for (const reason of repo.diagnostics?.overall.reasons ?? []) {
      if (!aggregatedReasons.has(reason.code)) {
        aggregatedReasons.set(reason.code, { code: reason.code, message: reason.message });
      }
    }
  }
  const reasonList = [...aggregatedReasons.values()];

  return (
    <>
      <div className="callout-compact-wrap">
        <Callout
          tone={partialOrUnknown ? "warning" : "info"}
          title={
            partialOrUnknown
              ? "Partial or unknown scan coverage"
              : "Latest completed snapshot scope"
          }
          icon={partialOrUnknown ? "warning" : "info"}
        >
          <p>{data.notice}</p>
          {!!data.unavailableRepositories && (
            <p className="callout-detail">
              {data.unavailableRepositories}{" "}
              {data.unavailableRepositories === 1
                ? "repository has a pending, failed or missing scan; its current finding count is unavailable."
                : "repositories have pending, failed or missing scans; their current finding counts are unavailable."}
            </p>
          )}
          {partialOrUnknown && (
            <p className="callout-detail">
              {allFilesInspected
                ? "File inspection reached 100% of eligible files, while dependency analysis, vulnerability lookup, or static line checks remain partial. These totals are not a security guarantee."
                : "Coverage is partial or unknown. These totals are not a security guarantee."}
            </p>
          )}
          {partialOrUnknown && reasonList.length > 0 && (
            <ul className="coverage-reason-chips" aria-label="Workspace coverage limitations">
              {reasonList.slice(0, 6).map((reason) => (
                <li key={reason.code} title={reason.message}>
                  <code className="slug-chip">{reason.code}</code>
                  <span>{reason.message}</span>
                </li>
              ))}
            </ul>
          )}
          {data.limited && (
            <p className="callout-detail">
              Overview is limited to the latest 100 repository connections.
            </p>
          )}
        </Callout>
      </div>

      <div className="stats security-stats">
        {securityMetrics.map((m) => (
          <article className={"metric " + m.tone} key={m.label}>
            <div>
              <span>
                {m.label}
                <span className="sr-only">: </span>
              </span>
              <strong>{m.value}</strong>
            </div>
            <span className="metric-icon">
              <Icon name={m.icon} size={17} />
            </span>
          </article>
        ))}
      </div>

      {data.verificationOverview && (
        <div className="verification-telemetry" aria-label="Workspace fix verification summary">
          <span className="verification-telemetry-label">Lifecycle</span>
          <span className="summary-pill">
            <Badge value="VERIFIED_DETECTOR_FIX" size="sm" />
            <strong>{data.verificationOverview.verifiedDetectorFixes}</strong>
          </span>
          <span className="summary-pill">
            <Badge value="PERSISTING" size="sm" />
            <strong>{data.verificationOverview.persistingFindings}</strong>
          </span>
          <span className="summary-pill">
            <Badge value="NEW" size="sm" />
            <strong>{data.verificationOverview.newFindings}</strong>
          </span>
          <span className="summary-pill">
            <Badge value="REGRESSED" size="sm" />
            <strong>{data.verificationOverview.regressedFindings}</strong>
          </span>
          <span className="summary-pill">
            <Badge value="VERIFICATION_INCONCLUSIVE" size="sm" />
            <strong>{data.verificationOverview.inconclusiveFindings}</strong>
          </span>
          {data.verificationOverview.pendingVerifications > 0 && (
            <span className="summary-pill">
              <Badge value="VERIFICATION_PENDING" size="sm" />
              <strong>{data.verificationOverview.pendingVerifications}</strong>
            </span>
          )}
          {data.verificationOverview.failedVerifications > 0 && (
            <span className="summary-pill">
              <Badge value="VERIFICATION_FAILED" size="sm" />
              <strong>{data.verificationOverview.failedVerifications}</strong>
            </span>
          )}
        </div>
      )}

      {data.repositoryTotal > 0 && (
        <div className="security-dist-grid">
          <DistributionBars
            title="Finding severity"
            icon="critical"
            total={data.totalFindings}
            emptyText="No active findings in completed latest scans."
            items={[...severities].reverse().map((s) => ({
              key: s,
              label: label(s),
              count: sevCount(s),
              tone: `var(--${s})`,
            }))}
          />
          <DistributionBars
            title="Classification"
            icon="shield"
            total={data.totalFindings}
            emptyText="No classified findings in completed latest scans."
            items={classifications
              .filter((c) => c !== "FIXED")
              .map((c) => ({
                key: c,
                label: label(c),
                count: classCount(c),
                tone: `var(--${c})`,
              }))}
          />
          <DistributionBars
            title="Evidence confidence"
            icon="activity"
            total={data.totalFindings}
            emptyText="No confidence distribution available yet."
            items={["HIGH", "MEDIUM", "LOW"].map((c) => ({
              key: c,
              label: label(c),
              count: confCount(c),
              tone:
                c === "HIGH"
                  ? "var(--CRITICAL)"
                  : c === "MEDIUM"
                    ? "var(--MEDIUM)"
                    : "var(--LOW)",
            }))}
          />
        </div>
      )}

      {!data.repositoryTotal ? (
        <Empty icon="repo">
          <h3>No connected repositories yet</h3>
          <p>
            Connect a public repository and run a scan to populate finding
            analytics.
          </p>
        </Empty>
      ) : (
        <div className="repo-coverage-block">
          <div className="dist-head">
            <Icon name="repo" size={15} />
            <h3>Connected repository coverage</h3>
            <span className="count">{data.repositoryTotal}</span>
          </div>
          <div className="scroll">
            <table aria-label="Connected repository scan coverage" className="coverage-table">
              <thead>
                <tr>
                  <th scope="col">Repository</th>
                  <th scope="col">Latest scan</th>
                  <th scope="col">Findings</th>
                  <th scope="col">Eligible file coverage</th>
                </tr>
              </thead>
              <tbody>
                {data.repositories.map((r) => {
                  const hasCoverage =
                    r.filesInspected !== null && r.filesEligible !== null;
                  return (
                    <tr key={r.repositoryId}>
                      <td>
                        <div className="repo-cell-main">
                          <strong className="repo-name">{r.name}</strong>
                          {r.commitSha && (
                            <code className="slug-chip">
                              {r.commitSha.slice(0, 10)}
                            </code>
                          )}
                          {openScan && (
                            <button
                              type="button"
                              className="text-button repo-scan-link"
                              onClick={() => openScan(r.projectId, r.repositoryId)}
                            >
                              Scan details <Icon name="arrow" size={13} />
                            </button>
                          )}
                        </div>
                      </td>
                      <td>
                        <Badge value={r.status} size="sm" />
                      </td>
                      <td className="num-cell">
                        {r.findings === null ? (
                          <span className="muted">Unavailable</span>
                        ) : (
                          <strong>{r.findings}</strong>
                        )}
                      </td>
                      <td className="coverage-cell">
                        {hasCoverage ? (
                          <div className="coverage-meter">
                            <ProgressBar
                              value={r.filesInspected!}
                              max={Math.max(r.filesEligible!, 1)}
                              ariaLabel={`${r.name} file coverage`}
                              tone={r.coverageComplete ? "success" : "warning"}
                              showValue={false}
                            />
                            <small>
                              {r.filesInspected}/{r.filesEligible} files inspected
                              {!r.coverageComplete ? " · Partial" : ""}
                            </small>
                            {r.diagnostics ? (
                              <small className="coverage-subdetail">
                                Deps: {r.diagnostics.dependencyAnalysis.resolvedPackages} resolved
                                {r.diagnostics.dependencyAnalysis.unresolvedDependencies > 0
                                  ? ` · ${r.diagnostics.dependencyAnalysis.unresolvedDependencies} unresolved`
                                  : ""}
                                {r.diagnostics.vulnerabilityLookup.failedPackages > 0
                                  ? ` · ${r.diagnostics.vulnerabilityLookup.failedPackages} OSV failed`
                                  : ""}
                                {!r.coverageComplete && r.diagnostics.overall.reasons.length > 0
                                  ? ` · ${r.diagnostics.overall.reasons.slice(0, 2).map((x) => x.code).join(", ")}`
                                  : ""}
                              </small>
                            ) : !r.coverageComplete && r.warnings?.length ? (
                              <small className="coverage-subdetail">
                                {r.warnings.find((w) => !w.startsWith("Pattern-based analysis")) ?? r.warnings[0]}
                              </small>
                            ) : null}
                          </div>
                        ) : (
                          <span className="muted">Coverage unavailable</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}

export default function Overview({
  api,
  workspaceId,
  rows,
  projects,
  manage,
  open,
  select,
  openScan,
  viewAll,
}: Props) {
  const [revision, refresh] = useState(0);
  const findings = useLoad(
    () => api.findingOverview(workspaceId),
    [api, workspaceId, revision],
  );
  const count = (key: "status" | "severity", value: string) =>
    rows.filter((r) => r[key] === value).length;

  const metrics: {
    title: string;
    value: number;
    icon: IconName;
    tone: string;
  }[] = [
    { title: "Total reports", value: rows.length, icon: "bug", tone: "violet" },
    {
      title: "Open reports",
      value: count("status", "OPEN"),
      icon: "open",
      tone: "blue",
    },
    {
      title: "Critical reports",
      value: count("severity", "CRITICAL"),
      icon: "critical",
      tone: "rose",
    },
    {
      title: "Total projects",
      value: projects.length,
      icon: "project",
      tone: "mint",
    },
  ];

  const legend = [...severities]
    .reverse()
    .map((value) => ({ value, n: count("severity", value) }));
  let offset = 0;
  const segments = legend
    .filter((item) => item.n > 0)
    .map(({ value, n }) => {
      const start = offset;
      offset += (n / Math.max(rows.length, 1)) * 100;
      return `var(--${value}) ${start}% ${offset}%`;
    });

  return (
    <div className="overview-stack">
      {!projects.length && (
        <Callout tone="info" title="Start with a project" icon="project">
          {manage
            ? "Choose + New project above to organize connected repositories and file your first bug report."
            : "Ask a workspace owner or admin to create a project so you can connect repositories or file reports."}
        </Callout>
      )}

      {/* Band 1: Code Security & Repository Finding Overview */}
      <section className="card" aria-labelledby="security-overview-heading">
        <PanelTitle
          icon="shield"
          end={
            <button
              type="button"
              onClick={() => refresh((n) => n + 1)}
            >
              <Icon name="refresh" size={15} />
              Refresh finding overview
            </button>
          }
        >
          <span id="security-overview-heading">Repository finding overview</span>
        </PanelTitle>
        {findings.error ? (
          <ErrorState
            title="Unable to load repository finding overview"
            error={findings.error}
            onRetry={() => refresh((n) => n + 1)}
          />
        ) : !findings.data ? (
          <Loading label="Loading repository finding overview…" />
        ) : (
          <SecurityOverviewBody data={findings.data} openScan={openScan} />
        )}
      </section>

      {/* Band 2: Manual & Converted Bug Report Analytics */}
      <div className="overview-section-head">
        <div className="overview-section-title">
          <Icon name="bug" size={17} />
          <h2>Bug report analytics</h2>
        </div>
        <span className="muted">
          Manual reports and explicitly converted findings
        </span>
      </div>

      <div className="stats">
        {metrics.map((m) => (
          <article className={"metric " + m.tone} key={m.title}>
            <div>
              <span>{m.title}</span>
              <strong>{m.value}</strong>
            </div>
            <span className="metric-icon">
              <Icon name={m.icon} size={19} />
            </span>
          </article>
        ))}
      </div>

      <div className="analytics">
        <section className="card">
          <PanelTitle icon="chart">Severity distribution</PanelTitle>
          {rows.length === 0 ? (
            <Empty icon="chart">
              <h3>No reports recorded</h3>
              <p>Severity breakdown will appear once reports are filed.</p>
            </Empty>
          ) : (
            <div className="severity-chart">
              <div
                className="donut"
                role="img"
                aria-label={`Report severity distribution across ${rows.length} reports`}
                style={{
                  background: segments.length
                    ? `conic-gradient(${segments.join(", ")})`
                    : "var(--track)",
                }}
              >
                <div>
                  <strong>{rows.length}</strong>
                  <small>Reports</small>
                </div>
              </div>
              <ul className="legend">
                {legend.map(({ value, n }) => (
                  <li key={value}>
                    <i style={{ background: `var(--${value})` }} />
                    {label(value)}
                    <strong>{n}</strong>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        <section className="card">
          <PanelTitle icon="activity">Status distribution</PanelTitle>
          {rows.length === 0 ? (
            <Empty icon="activity">
              <h3>No status activity</h3>
              <p>Open, in-progress, resolved, and closed counts appear here.</p>
            </Empty>
          ) : (
            <div className="bars">
              {statuses.map((value) => {
                const n = count("status", value);
                return (
                  <div className="distribution" key={value}>
                    <span>{label(value)}</span>
                    <div className="track" aria-hidden="true">
                      <i
                        style={
                          {
                            "--fill": `${(n / Math.max(rows.length, 1)) * 100}%`,
                            "--tone": `var(--${value})`,
                          } as CSSProperties
                        }
                      />
                    </div>
                    <strong>{n}</strong>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      <div className="overview-bottom">
        <section className="card table-card">
          <PanelTitle
            icon="clock"
            end={
              <button
                type="button"
                className="text-button"
                onClick={viewAll}
              >
                View all <Icon name="arrow" size={15} />
              </button>
            }
          >
            Recent reports
          </PanelTitle>
          <ReportTable rows={rows.slice(0, 5)} projects={projects} open={open} />
        </section>

        <section className="card">
          <PanelTitle icon="project">Project activity</PanelTitle>
          {projects.length ? (
            <div className="activity-list">
              {projects.map((p) => {
                const entries = rows.filter((r) => r.projectId === p.id);
                return (
                  <button
                    type="button"
                    className="activity-row"
                    key={p.id}
                    onClick={() => select(p.id)}
                  >
                    <span className="tile">
                      <Icon name="project" size={17} />
                    </span>
                    <span className="grow">
                      <strong>{p.name}</strong>
                      <small>
                        {entries[0]
                          ? "Latest report · " +
                            new Date(entries[0].createdAt).toLocaleDateString()
                          : "No reports yet"}
                      </small>
                    </span>
                    <span className="count">
                      {entries.length}{" "}
                      {entries.length === 1 ? "report" : "reports"}
                    </span>
                    <Icon name="arrow" size={15} />
                  </button>
                );
              })}
            </div>
          ) : (
            <Empty icon="project">
              Project activity will appear here after your first project is
              created.
            </Empty>
          )}
        </section>
      </div>
    </div>
  );
}
