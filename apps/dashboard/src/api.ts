export const statuses = ["OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"] as const;
export const severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;
export type Status = (typeof statuses)[number];
export type Severity = (typeof severities)[number];
export const classifications=["CONFIRMED","FALSE_POSITIVE","NEEDS_REVIEW","ACCEPTED_RISK","FIXED"] as const;
export type Classification=typeof classifications[number];
export type Role = "MEMBER" | "ADMIN" | "OWNER";
export interface User {
  id: string;
  email: string;
  name: string | null;
}
export interface Workspace {
  id: string;
  name: string;
  slug: string;
  role: Role;
}
export interface Member {
  userId: string;
  role: Role;
  user: User;
}
export interface Project {
  id: string;
  name: string;
  slug: string;
  description: string | null;
}
export interface Report {
  assigneeId?:string|null; resolutionNotes?:string|null;
  id: string;
  projectId: string;
  title: string;
  description: string;
  pageUrl: string;
  severity: Severity;
  status: Status;
  createdAt: string;
  updatedAt: string;
  browserName: string | null;
  browserVersion: string | null;
  operatingSystem: string | null;
  viewportWidth: number | null;
  viewportHeight: number | null;
}
export interface ReportInput {
  title: string;
  description: string;
  pageUrl: string;
  severity: Severity;
  browserName?: string;
  browserVersion?: string;
  operatingSystem?: string;
  viewportWidth?: number;
  viewportHeight?: number;
}
export interface Repository {
  id:string; projectId:string; owner:string; name:string; url:string; branch:string;
  defaultBranch:string; description:string|null; language:string|null; commitSha:string; visibility:string; status:string;
}
export interface RepositoryScan {
  inspectedPaths?:string[]; enabledRules?:string[]; coverageComplete?:boolean; placeholderCount?:number;
  id:string; repositoryId:string; status:"QUEUED"|"RUNNING"|"COMPLETED"|"FAILED"|"CANCELLED";
  commitSha:string|null; createdAt:string; startedAt:string|null; completedAt:string|null;
  filesInspected:number; filesEligible:number; totalBytes:number; totalFindings:number;
  warnings:string[]; error:string|null; scannerVersion:string;
}
export interface ScanFinding {
  fingerprint?:string|null; category?:string; classification:Classification; classificationReason:string; evidenceQuality?:string; occurrences?:number; suppressed?:boolean;
  issue?:{id:string;firstCommit:string;lastCommit:string;firstSeenAt:string;lastSeenAt:string;suppressionReason:string|null;suppressionExpiresAt:string|null;absentSinceScanId:string|null}|null;
  id:string; scanId:string; ruleId:string; title:string; description:string; severity:Severity;
  confidence:string; filePath:string; startLine:number; endLine:number; evidence:string; suggestedFix:string;
  references:string[]; status:"OPEN"|"RESOLVED"|"DISMISSED"|"REPORTED"; reportId:string|null;
}
export interface FindingsResult {
  analytics?:{total:number;classifications:{value:string;count:number}[];confidence:{value:string;count:number}[];categories:{value:string;count:number}[];suppressed:number};
  findings:ScanFinding[]; total:number; page:number; pageSize:number; summary:{severity:Severity;_count:number}[];
}
export interface Remediation {
  kind:string;applicablePatch:boolean;sourceContextAvailable:boolean;summary:string;explanation:string;beforeExample:string;afterExample:string;diff:string;securityImplications:string;verificationSteps:string[];regressionRisks:string[];remainingUncertainty:string;
}
export interface AiResult {available:boolean;reason:string;generated?:boolean;verified?:boolean;explanation?:{issue:string;detection:string;impact:string;fix:string;verification:string;summary?:string;scenario?:string;uncertainty?:string;correctedCode?:string};}
export interface FindingDetailData extends ScanFinding {remediation:Remediation;ai:{available:boolean;reason:string};}
export interface FindingHistory {occurrences:{id:string;scanId:string;startLine:number;severity:string;confidence:string;scan:{commitSha:string;scannerVersion:string;status:string}}[];audits:{id:string;action:string;reason:string;createdAt:string;actorId:string|null}[];total:number;auditTotal:number;page:number;pageSize:number;}
export interface Rule {id:string;category:string;title:string;description:string;severity:string;enabled:boolean;configurable:boolean;documentation:string;}
export interface Comparison {available:boolean;reason?:string;fullyComparable?:boolean;previousCommit?:string;currentCommit?:string;limitations?:string;summary?:Record<string,number>;coverage?:{previous:{inspected:number;eligible:number;complete:boolean};current:{inspected:number;eligible:number;complete:boolean}};changes?:{findingId:string;ruleId:string;title:string;filePath:string;state:string;severityChanged:boolean;confidenceChanged:boolean}[];total?:number;page?:number;}
export function validGithubUrl(value:string) {
  if (value.length>1000 || /[%\\\s]/.test(value)) return false;
  try {
    const url=new URL(value);
    return url.protocol==="https:" && url.host==="github.com" && !url.username && !url.password && !url.search && !url.hash &&
      /^\/[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?\/[a-z\d_.-]{1,100}(?:\/tree\/[a-z\d_.-]{1,100})?\/?$/i.test(url.pathname) && !url.pathname.includes("/../");
  } catch { return false; }
}
export function client(token = "", expired = () => {}) {
  async function request<T>(
    url: string,
    method = "GET",
    body?: object,
  ): Promise<T> {
    let response: Response;
    try {
      response = await fetch("/api" + url, {
        method,
        cache: "no-store",
        redirect: "error",
        headers: {
          ...(body && { "Content-Type": "application/json" }),
          ...(token && { Authorization: "Bearer " + token }),
        },
        body: body && JSON.stringify(body),
      });
    } catch {
      throw Error("Cannot reach the API. Check your connection and try again.");
    }
    if (response.status === 401 && token) expired();
    const data = await response.json().catch(() => null);
    if (!response.ok)
      throw Error(
        typeof data?.error === "string"
          ? data.error
          : "Request failed (" + response.status + ").",
      );
    if (!data || typeof data !== "object")
      throw Error("The API returned an unreadable response.");
    return data as T;
  }
  const id = encodeURIComponent;
  return {
    findingOverview:(w:string)=>request<FindingOverview>(`/workspaces/${id(w)}/finding-overview`),
    auth: (
      mode: "login" | "register",
      body: { email: string; password: string; name?: string },
    ) =>
      request<{ accessToken: string; expiresIn: number }>(
        "/auth/" + mode,
        "POST",
        body,
      ),
    me: () => request<{ user: User }>("/auth/me"),
    workspaces: () => request<{ workspaces: Workspace[] }>("/workspaces"),
    workspace: (name: string, slug: string) =>
      request<{ workspace: Workspace }>("/workspaces", "POST", { name, slug }),
    members: (w: string) =>
      request<{ members: Member[] }>("/workspaces/" + id(w) + "/members"),
    invite: (w: string, email: string, role: Role) =>
      request("/workspaces/" + id(w) + "/members", "POST", { email, role }),
    role: (w: string, u: string, role: Role) =>
      request("/workspaces/" + id(w) + "/members/" + id(u) + "/role", "PATCH", {
        role,
      }),
    projects: (w: string) =>
      request<{ projects: Project[] }>("/projects?workspaceId=" + id(w)),
    project: (
      workspaceId: string,
      name: string,
      slug: string,
      description: string,
    ) =>
      request<Project>("/projects", "POST", {
        workspaceId,
        name,
        slug,
        description,
      }),
    reports: (p: string) =>
      request<{ reports: Report[] }>("/projects/" + id(p) + "/reports"),
    workspaceReports: (w: string) =>
      request<{ reports: Report[] }>("/workspaces/" + id(w) + "/reports"),
    editProject: (p: string, details: Pick<Project, "name" | "slug"> & { description: string }) =>
      request<Project>("/projects/" + id(p), "PATCH", details),
    create: (p: string, body: ReportInput) =>
      request<Report>("/projects/" + id(p) + "/reports", "POST", body),
    report: (r: string) => request<Report>("/reports/" + id(r)),
    update: (r: string, fields: Partial<Pick<Report, "status" | "severity" | "title" | "description" | "pageUrl">>) =>
      request<Report>("/reports/" + id(r), "PATCH", fields),
    remove: (r: string) => request("/reports/" + id(r), "DELETE"),
    repositories:(p:string)=>request<{repositories:Repository[]}>(`/projects/${id(p)}/repositories`),
    connectRepository:(p:string,url:string)=>request<Repository>(`/projects/${id(p)}/repositories`,"POST",{url}),
    disconnectRepository:(r:string)=>request(`/repositories/${id(r)}`,"DELETE"),
    startScan:(r:string)=>request<RepositoryScan>(`/repositories/${id(r)}/scans`,"POST",{}),
    scans:(r:string,page=1)=>request<{scans:RepositoryScan[];total:number}>(`/repositories/${id(r)}/scans?page=${page}`),
    scan:(s:string)=>request<RepositoryScan>(`/scans/${id(s)}`),
    findings:(s:string,filters:Record<string,string>)=>request<FindingsResult>(`/scans/${id(s)}/findings?${new URLSearchParams(filters)}`),
    finding:(f:string)=>request<FindingDetailData>(`/findings/${id(f)}`),
    findingStatus:(f:string,status:string)=>request<ScanFinding>(`/findings/${id(f)}/status`,"PATCH",{status}),
    findingReport:(f:string)=>request<Report>(`/findings/${id(f)}/create-report`,"POST",{reviewed:true}),
    reviewFinding:(f:string,classification:string,reason:string)=>request(`/findings/${id(f)}/review`,"POST",{classification,reason}),
    suppressFinding:(f:string,suppressed:boolean,reason:string,expiresAt?:string)=>request(`/findings/${id(f)}/suppression`,"POST",{suppressed,reason,...(expiresAt&&{expiresAt})}),
    reviewRemediation:(f:string,decision:string,reason:string)=>request<{message:string}>(`/findings/${id(f)}/remediation/review`,"POST",{decision,reason}),
    explainFinding:(f:string)=>request<AiResult>(`/findings/${id(f)}/explanation`,"POST",{}),
    findingHistory:(f:string,page=1)=>request<FindingHistory>(`/findings/${id(f)}/history?page=${page}`),
    rules:(r:string)=>request<{rules:Rule[]}>(`/repositories/${id(r)}/rules`),
    updateRules:(r:string,rules:Record<string,boolean>,reason:string)=>request(`/repositories/${id(r)}/rules`,"PUT",{rules,reason}),
    compareScans:(r:string,from="",to="",page=1)=>request<Comparison>(`/repositories/${id(r)}/compare?${new URLSearchParams({...from&&{from},...to&&{to},page:String(page)})}`),
    reportContext:(r:string)=>request<{findingId:string|null;issueId:string|null;assignees:{userId:string;user:{name:string|null;email:string}}[]}>(`/reports/${id(r)}/finding-context`),
    reportTriage:(r:string,assigneeId:string|null,resolutionNotes:string)=>request<Report>(`/reports/${id(r)}/triage`,"PATCH",{assigneeId,resolutionNotes}),
  };
}
export type Api = ReturnType<typeof client>;
export interface FindingOverview {
  repositoryTotal:number; totalFindings:number; uniqueIssues:number; fixedIssues:number; suppressed:number;
  limited:boolean; unavailableRepositories:number; coverageComplete:boolean; notice:string;
  classifications:{value:string;total:number}[]; confidence:{value:string;total:number}[]; severity:{value:string;total:number}[];
  repositories:{repositoryId:string;projectId:string;name:string;scanId:string|null;status:string;commitSha:string|null;findings:number|null;filesInspected:number|null;filesEligible:number|null;coverageComplete:boolean}[];
}
export function label(value: string) {
  return value.toLowerCase().replaceAll("_", " ");
}
export function message(error: unknown) {
  return error instanceof Error
    ? error.message
    : "Something went wrong. Try again.";
}
export function filterReports(
  rows: Report[],
  query: string,
  status: string,
  severity: string,
  project: string,
) {
  const text = query.trim().toLowerCase();
  const reference = text.replace(/^#/, "");
  return rows.filter(
    (r) =>
      (r.title.toLowerCase().includes(text) ||
        (reference.length > 0 && r.id.toLowerCase().includes(reference))) &&
      (!status || r.status === status) &&
      (!severity || r.severity === severity) &&
      (!project || r.projectId === project),
  );
}
