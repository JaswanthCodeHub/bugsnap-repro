import { isUtf8 } from "node:buffer";
import { createSign } from "node:crypto";
import { maskSecrets } from "./analysis.js";

export class RepositoryError extends Error {
  constructor(message: string, public statusCode = 400, public code?: string) { super(message); }
}
export type Fetcher = typeof fetch;

export type GitHubAccessStatus =
  | "AUTHORIZED_WRITE"
  | "READ_ONLY"
  | "INSUFFICIENT_PERMISSIONS"
  | "EXPIRED_OR_INVALID_CREDENTIALS"
  | "PROTECTED_BRANCH_RESTRICTED"
  | "RATE_LIMITED"
  | "UNAVAILABLE";

export interface GitHubWriteCapability {
  status: GitHubAccessStatus;
  canWrite: boolean;
  authMode: "GITHUB_APP" | "TOKEN" | "PUBLIC_UNAUTHENTICATED";
  bugsnapAuthorized?: boolean;
  baseBranch: string;
  baseBranchProtected: boolean;
  currentHeadSha: string | null;
  permissions: {
    pull: boolean;
    push: boolean;
    pullRequests: boolean;
  };
  leastPrivilegeNote: string;
  reason: string;
  checkedAt: string;
}

export interface GithubAppConfig {
  appId: string;
  privateKeyPem: string;
}

export function configuredGithubApp(): GithubAppConfig | undefined {
  const appId = process.env.GITHUB_APP_ID?.trim();
  const rawPem = process.env.GITHUB_APP_PRIVATE_KEY?.trim();
  const rawB64 = process.env.GITHUB_APP_PRIVATE_KEY_BASE64?.trim();
  const pem = rawPem
    ? rawPem.replace(/\\n/g, "\n")
    : rawB64
      ? Buffer.from(rawB64, "base64").toString("utf8")
      : "";
  if (!appId || !/^\d{1,20}$/.test(appId) || !pem.includes("PRIVATE KEY")) return undefined;
  return { appId, privateKeyPem: pem };
}

function repoAllowedByEnv(owner: string, name: string): boolean {
  const raw = process.env.GITHUB_ALLOWED_REPOSITORIES?.trim();
  if (!raw) return true;
  const full = `${owner.toLowerCase()}/${name.toLowerCase()}`;
  const patterns = raw
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (patterns.length === 0) return true;
  return patterns.some((p) => {
    if (p === full) return true;
    if (p.endsWith("/*")) return full.startsWith(p.slice(0, -1));
    return false;
  });
}
export function parseGithubUrl(input: unknown) {
  if (typeof input !== "string" || input.length > 1000 || /[%\\\s]/.test(input) || /(?:^|\/)\.{1,2}(?:\/|$)/.test(input)) throw new RepositoryError("Enter an HTTPS github.com owner/repository URL.");
  let url: URL;
  try { url = new URL(input); } catch { throw new RepositoryError("Invalid GitHub URL."); }
  if (url.protocol !== "https:" || url.host !== "github.com" || url.username || url.password || url.search || url.hash) throw new RepositoryError("Only public HTTPS github.com repository URLs are supported.");
  const parts = url.pathname.replace(/\/$/, "").split("/").slice(1);
  const [owner, rawName, tree, branch] = parts;
  const name = rawName?.replace(/\.git$/, "");
  if (!owner || !name || !/^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/i.test(owner) || owner.includes("--") ||
      !/^[a-z\d_.-]{1,100}$/i.test(name) || [".",".."].includes(name) ||
      (parts.length !== 2 && !(parts.length === 4 && tree === "tree" && /^[a-z\d_.-]{1,100}$/i.test(branch) && !branch.includes("..") && !branch.endsWith(".lock")))) {
    throw new RepositoryError("Use owner/repository or owner/repository/tree/branch. For branches containing slashes, connect the default branch.");
  }
  return {owner: owner.toLowerCase(), name: name.toLowerCase(), branch, url: `https://github.com/${owner.toLowerCase()}/${name.toLowerCase()}`};
}

// Stream and bound responses even if Content-Length is missing or misleading.
export async function boundedJson(response: Response, maxBytes: number) {
  if (Number(response.headers.get("content-length")) > maxBytes) {
    await response.body?.cancel(); throw new RepositoryError("Upstream response exceeds the safety limit.", 502);
  }
  const reader = response.body?.getReader();
  if (!reader) throw new RepositoryError("Empty upstream response.", 502);
  const chunks: Uint8Array[] = []; let size = 0;
  try {
    while (true) {
      const {done, value} = await reader.read(); if (done) break;
      size += value.byteLength;
      if (size > maxBytes) { await reader.cancel(); throw new RepositoryError("Upstream response exceeds the safety limit.", 502); }
      chunks.push(value);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch (error) {
    if (error instanceof RepositoryError) throw error;
    throw new RepositoryError("Invalid upstream response.", 502);
  } finally { reader.releaseLock(); }
}

export class GithubService {
  private installationTokenCache = new Map<string, { token: string; expiresAt: number }>();
  private appConfig?: GithubAppConfig;

  constructor(
    private fetcher: Fetcher = fetch,
    private token?: string,
    githubApp?: GithubAppConfig,
  ) {
    if (token === undefined) {
      this.token = process.env.GITHUB_TOKEN;
      this.appConfig = githubApp ?? configuredGithubApp();
    } else {
      this.token = token;
      this.appConfig = githubApp;
    }
  }

  hasWriteCredentials(): boolean {
    return Boolean(this.appConfig || this.token?.trim());
  }

  scrubSecret(text: string): string {
    let safe = maskSecrets(String(text ?? ""));
    const raw = this.token?.trim();
    if (raw && raw.length >= 4) {
      safe = safe.split(raw).join("[REDACTED]");
    }
    for (const cached of this.installationTokenCache.values()) {
      if (cached.token.length >= 4) {
        safe = safe.split(cached.token).join("[REDACTED]");
      }
    }
    return safe;
  }

  private createAppJwt(): string {
    if (!this.appConfig) {
      throw new RepositoryError("GitHub App credentials are not configured.", 403, "READ_ONLY");
    }
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({ iat: now - 30, exp: now + 540, iss: this.appConfig.appId }),
    ).toString("base64url");
    const signingInput = `${header}.${payload}`;
    const signer = createSign("RSA-SHA256");
    signer.update(signingInput);
    const signature = signer.sign(this.appConfig.privateKeyPem).toString("base64url");
    return `${signingInput}.${signature}`;
  }

  private async requestRaw(
    method: "GET" | "POST" | "PATCH",
    path: string,
    options: {
      token?: string;
      body?: unknown;
      signal?: AbortSignal;
      maxBytes?: number;
      allowStatuses?: number[];
    } = {},
  ): Promise<{
    ok: boolean;
    status: number;
    headers: Headers;
    data: any;
  }> {
    const timeout = AbortSignal.timeout(10_000);
    const combinedSignal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
    const authToken = options.token !== undefined ? options.token.trim() : this.token?.trim();
    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "BugSnap-Repro",
      ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
      ...(options.body !== undefined ? { "Content-Type": "application/json" } : {}),
    };

    let response: Response;
    try {
      response = await this.fetcher(`https://api.github.com${path}`, {
        method,
        redirect: "error",
        signal: combinedSignal,
        headers,
        ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
      });
    } catch {
      throw new RepositoryError(
        "GitHub is unavailable or the request timed out. Try again later.",
        502,
        "UNAVAILABLE",
      );
    }

    const maxBytes = options.maxBytes ?? 2_000_000;
    const allowed = options.allowStatuses ?? [];
    if (!response.ok && !allowed.includes(response.status)) {
      const rateRemaining = response.headers.get("x-ratelimit-remaining");
      const retryAfter = response.headers.get("retry-after");
      let errMessage = "";
      try {
        const errPayload = await boundedJson(response, 32_000);
        if (typeof errPayload?.message === "string") errMessage = errPayload.message;
      } catch {
        await response.body?.cancel().catch(() => {});
      }

      if (response.status === 401) {
        throw new RepositoryError(
          "GitHub credentials are invalid or expired.",
          401,
          "EXPIRED_OR_INVALID_CREDENTIALS",
        );
      }
      if (response.status === 429 || (response.status === 403 && (rateRemaining === "0" || retryAfter))) {
        throw new RepositoryError(
          "GitHub API rate limit reached. Wait briefly and retry without recreating branches or commits.",
          429,
          "RATE_LIMITED",
        );
      }
      if (
        (response.status === 403 || response.status === 422) &&
        /protected branch|rule violation|repository rule|branch protection|locked/i.test(errMessage)
      ) {
        throw new RepositoryError(
          "GitHub protected branch or repository ruleset blocked this operation.",
          403,
          "PROTECTED_BRANCH_RESTRICTED",
        );
      }
      if (response.status === 403) {
        throw new RepositoryError(
          "GitHub credentials lack sufficient permissions for this repository operation.",
          403,
          "INSUFFICIENT_PERMISSIONS",
        );
      }
      if (response.status === 404) {
        throw new RepositoryError("Repository resource or branch not found on GitHub.", 404, "NOT_FOUND");
      }
      if (response.status === 422) {
        throw new RepositoryError(
          "GitHub rejected the request due to branch reference or pull request state conflict.",
          409,
          "GITHUB_CONFLICT",
        );
      }
      throw new RepositoryError("GitHub request failed. Try again later.", 502, "UNAVAILABLE");
    }

    let data: any = null;
    if (response.status !== 204) {
      if (response.ok) {
        data = await boundedJson(response, maxBytes);
      } else {
        try {
          data = await boundedJson(response, 32_000);
        } catch {
          await response.body?.cancel().catch(() => {});
          data = null;
        }
      }
    }

    return { ok: response.ok, status: response.status, headers: response.headers, data };
  }

  async resolveWriteToken(
    owner: string,
    name: string,
    signal?: AbortSignal,
  ): Promise<{ token: string; authMode: "GITHUB_APP" | "TOKEN" }> {
    if (this.appConfig) {
      const repoKey = `${owner.toLowerCase()}/${name.toLowerCase()}`;
      const cached = this.installationTokenCache.get(repoKey);
      if (cached && cached.expiresAt > Date.now() + 60_000) {
        return { token: cached.token, authMode: "GITHUB_APP" };
      }

      const appJwt = this.createAppJwt();
      const base = this.base(owner, name);
      const inst = await this.requestRaw("GET", `${base}/installation`, {
        token: appJwt,
        signal,
        allowStatuses: [401, 403, 404],
      });
      if (inst.status === 401) {
        throw new RepositoryError("GitHub App credentials are invalid or expired.", 401, "EXPIRED_OR_INVALID_CREDENTIALS");
      }
      if (inst.status === 404 || inst.status === 403 || !inst.ok || !inst.data?.id) {
        throw new RepositoryError("GitHub App is not installed or authorized on this repository.", 403, "INSUFFICIENT_PERMISSIONS");
      }

      const tokenRes = await this.requestRaw("POST", `/app/installations/${encodeURIComponent(String(inst.data.id))}/access_tokens`, {
        token: appJwt,
        signal,
        body: {
          repositories: [name],
          permissions: {
            contents: "write",
            pull_requests: "write",
          },
        },
        allowStatuses: [401, 403, 404, 422],
      });
      if (tokenRes.status === 401) {
        throw new RepositoryError("GitHub App authorization failed.", 401, "EXPIRED_OR_INVALID_CREDENTIALS");
      }
      if (!tokenRes.ok || typeof tokenRes.data?.token !== "string") {
        throw new RepositoryError("GitHub App lacks repository contents/pull_requests write permission.", 403, "INSUFFICIENT_PERMISSIONS");
      }
      const expiresAt = tokenRes.data.expires_at ? Date.parse(tokenRes.data.expires_at) : Date.now() + 30 * 60_000;
      if (this.installationTokenCache.size >= 50) {
        this.installationTokenCache.delete(this.installationTokenCache.keys().next().value!);
      }
      this.installationTokenCache.set(repoKey, { token: tokenRes.data.token, expiresAt });
      return { token: tokenRes.data.token, authMode: "GITHUB_APP" };
    }

    const pat = this.token?.trim();
    if (!pat) {
      throw new RepositoryError(
        "No GitHub write credentials are configured; repository access is read-only.",
        403,
        "READ_ONLY",
      );
    }
    return { token: pat, authMode: "TOKEN" };
  }

  async checkWriteAccess(
    owner: string,
    name: string,
    baseBranch: string,
    signal?: AbortSignal,
  ): Promise<GitHubWriteCapability> {
    const checkedAt = new Date().toISOString();
    const baseFail = (
      status: GitHubAccessStatus,
      reason: string,
      extra: Partial<GitHubWriteCapability> = {},
    ): GitHubWriteCapability => ({
      status,
      canWrite: false,
      authMode: this.appConfig ? "GITHUB_APP" : this.token?.trim() ? "TOKEN" : "PUBLIC_UNAUTHENTICATED",
      baseBranch,
      baseBranchProtected: false,
      currentHeadSha: null,
      permissions: { pull: true, push: false, pullRequests: false },
      leastPrivilegeNote:
        "Prefer a repository-scoped GitHub App or fine-grained token with Contents (Read & write) and Pull requests (Read & write) only.",
      reason,
      checkedAt,
      ...extra,
    });

    if (!repoAllowedByEnv(owner, name)) {
      return baseFail(
        "INSUFFICIENT_PERMISSIONS",
        "Repository is outside the configured GITHUB_ALLOWED_REPOSITORIES server allowlist.",
      );
    }

    if (!this.hasWriteCredentials()) {
      return baseFail(
        "READ_ONLY",
        "No server-side GitHub write credentials are configured; repository access is read-only.",
        { authMode: "PUBLIC_UNAUTHENTICATED" },
      );
    }

    let resolved: { token: string; authMode: "GITHUB_APP" | "TOKEN" };
    try {
      resolved = await this.resolveWriteToken(owner, name, signal);
    } catch (err) {
      if (err instanceof RepositoryError) {
        const mappedStatus: GitHubAccessStatus =
          err.code === "EXPIRED_OR_INVALID_CREDENTIALS"
            ? "EXPIRED_OR_INVALID_CREDENTIALS"
            : err.code === "RATE_LIMITED"
              ? "RATE_LIMITED"
              : err.code === "READ_ONLY"
                ? "READ_ONLY"
                : err.code === "UNAVAILABLE"
                  ? "UNAVAILABLE"
                  : "INSUFFICIENT_PERMISSIONS";
        return baseFail(mappedStatus, err.message);
      }
      return baseFail("UNAVAILABLE", "Unable to verify GitHub write credentials.");
    }

    const base = this.base(owner, name);
    let repoRes;
    try {
      repoRes = await this.requestRaw("GET", base, {
        token: resolved.token,
        signal,
        allowStatuses: [401, 403, 404, 429],
      });
    } catch (err) {
      return baseFail(
        err instanceof RepositoryError && err.code === "RATE_LIMITED" ? "RATE_LIMITED" : "UNAVAILABLE",
        err instanceof RepositoryError ? err.message : "GitHub is unavailable.",
        { authMode: resolved.authMode },
      );
    }

    if (repoRes.status === 401) {
      return baseFail(
        "EXPIRED_OR_INVALID_CREDENTIALS",
        "GitHub credentials are expired, revoked, or invalid.",
        { authMode: resolved.authMode, permissions: { pull: false, push: false, pullRequests: false } },
      );
    }
    if (
      repoRes.status === 429 ||
      (repoRes.status === 403 && repoRes.headers.get("x-ratelimit-remaining") === "0")
    ) {
      return baseFail("RATE_LIMITED", "GitHub API rate limit reached; try again later.", {
        authMode: resolved.authMode,
      });
    }
    if (repoRes.status === 403 || repoRes.status === 404 || !repoRes.ok || !repoRes.data) {
      return baseFail(
        "INSUFFICIENT_PERMISSIONS",
        "GitHub credentials cannot access or modify this repository.",
        { authMode: resolved.authMode, permissions: { pull: false, push: false, pullRequests: false } },
      );
    }

    const repoData = repoRes.data;
    if (repoData.archived === true || repoData.disabled === true) {
      return baseFail("READ_ONLY", "Repository is archived or disabled on GitHub.", {
        authMode: resolved.authMode,
      });
    }

    const perms = repoData.permissions;
    const hasPull = perms && typeof perms === "object" ? Boolean(perms.pull ?? true) : true;
    const hasPush =
      perms && typeof perms === "object"
        ? Boolean(perms.push || perms.maintain || perms.admin)
        : resolved.authMode === "GITHUB_APP";

    if (!hasPush) {
      return baseFail(
        "READ_ONLY",
        "GitHub credentials have read-only access to this repository; write (push) permission is required.",
        { authMode: resolved.authMode, permissions: { pull: hasPull, push: false, pullRequests: false } },
      );
    }

    const oauthScopesHeader = repoRes.headers.get("x-oauth-scopes");
    let leastPrivilegeNote =
      resolved.authMode === "GITHUB_APP"
        ? "Authorized via repository-scoped GitHub App token (contents: write, pull_requests: write)."
        : "Authorized via server token. Use a fine-grained token scoped only to this repository (Contents: write, Pull requests: write).";

    if (oauthScopesHeader !== null) {
      const scopes = oauthScopesHeader
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const isPrivate = repoData.private === true || repoData.visibility === "private";
      const hasRepoScope = isPrivate ? scopes.includes("repo") : scopes.includes("repo") || scopes.includes("public_repo");
      if (!hasRepoScope) {
        return baseFail(
          "INSUFFICIENT_PERMISSIONS",
          "GitHub token lacks repository write scope (repo or public_repo).",
          { authMode: resolved.authMode, permissions: { pull: hasPull, push: false, pullRequests: false } },
        );
      }
      const broadScopes = scopes.filter((s) => ["admin:org", "delete_repo", "admin:enterprise", "admin:gpg_key"].includes(s));
      if (broadScopes.length > 0) {
        leastPrivilegeNote =
          "Warning: configured classic token has broad account scopes; replace with a repository-scoped GitHub App or fine-grained token (Contents & Pull requests only).";
      }
    }

    // Verify pull requests capability
    const pullsRes = await this.requestRaw("GET", `${base}/pulls?state=open&per_page=1`, {
      token: resolved.token,
      signal,
      allowStatuses: [401, 403, 404, 429],
    });
    if (pullsRes.status === 401) {
      return baseFail("EXPIRED_OR_INVALID_CREDENTIALS", "GitHub credentials are expired or invalid.", {
        authMode: resolved.authMode,
      });
    }
    if (pullsRes.status === 429) {
      return baseFail("RATE_LIMITED", "GitHub rate limit reached while checking pull request permissions.", {
        authMode: resolved.authMode,
      });
    }
    if (pullsRes.status === 403 || !pullsRes.ok) {
      return baseFail(
        "INSUFFICIENT_PERMISSIONS",
        "GitHub credentials lack Pull Requests permission for this repository.",
        { authMode: resolved.authMode, permissions: { pull: hasPull, push: hasPush, pullRequests: false } },
      );
    }

    // Verify base branch & protected branch restrictions
    const branchRes = await this.requestRaw("GET", `${base}/branches/${encodeURIComponent(baseBranch)}`, {
      token: resolved.token,
      signal,
      allowStatuses: [401, 403, 404, 429],
    });
    if (branchRes.status === 401) {
      return baseFail("EXPIRED_OR_INVALID_CREDENTIALS", "GitHub credentials are expired or invalid.", {
        authMode: resolved.authMode,
      });
    }
    if (branchRes.status === 429) {
      return baseFail("RATE_LIMITED", "GitHub rate limit reached while checking target branch.", {
        authMode: resolved.authMode,
      });
    }
    if (branchRes.status === 403) {
      return baseFail("INSUFFICIENT_PERMISSIONS", "GitHub credentials lack repository contents permission for the target branch.", {
        authMode: resolved.authMode,
      });
    }
    if (branchRes.status === 404 || !branchRes.ok || !branchRes.data) {
      return baseFail("PROTECTED_BRANCH_RESTRICTED", `Target base branch '${baseBranch}' is missing or inaccessible.`, {
        authMode: resolved.authMode,
      });
    }

    const baseBranchProtected = Boolean(branchRes.data.protected);
    const currentHeadSha = typeof branchRes.data.commit?.sha === "string" ? branchRes.data.commit.sha : null;

    if (baseBranchProtected) {
      const protRes = await this.requestRaw(
        "GET",
        `${base}/branches/${encodeURIComponent(baseBranch)}/protection`,
        { token: resolved.token, signal, allowStatuses: [200, 403, 404] },
      );
      if (protRes.ok && protRes.data?.lock_branch?.enabled === true) {
        return baseFail(
          "PROTECTED_BRANCH_RESTRICTED",
          `Base branch '${baseBranch}' is locked by branch protection and does not accept pull request changes.`,
          {
            authMode: resolved.authMode,
            baseBranchProtected: true,
            currentHeadSha,
            permissions: { pull: hasPull, push: hasPush, pullRequests: true },
          },
        );
      }
      const rulesRes = await this.requestRaw(
        "GET",
        `${base}/rules/branches/${encodeURIComponent(baseBranch)}`,
        { token: resolved.token, signal, allowStatuses: [200, 403, 404] },
      );
      if (
        rulesRes.ok &&
        Array.isArray(rulesRes.data) &&
        rulesRes.data.some((r: any) => r?.type === "lock_branch" || r?.blocked === true)
      ) {
        return baseFail(
          "PROTECTED_BRANCH_RESTRICTED",
          `Repository branch rules restrict pull requests or writes targeting '${baseBranch}'.`,
          {
            authMode: resolved.authMode,
            baseBranchProtected: true,
            currentHeadSha,
            permissions: { pull: hasPull, push: hasPush, pullRequests: true },
          },
        );
      }
    }

    return {
      status: "AUTHORIZED_WRITE",
      canWrite: true,
      authMode: resolved.authMode,
      baseBranch,
      baseBranchProtected,
      currentHeadSha,
      permissions: { pull: hasPull, push: hasPush, pullRequests: true },
      leastPrivilegeNote,
      reason: baseBranchProtected
        ? `Authorized repository write access via pull requests. Direct writes to protected branch '${baseBranch}' remain blocked.`
        : `Authorized repository write access via dedicated fix branch and pull request targeting '${baseBranch}'.`,
      checkedAt,
    };
  }

  async getBranchHead(
    owner: string,
    name: string,
    branch: string,
    token?: string,
    signal?: AbortSignal,
  ): Promise<{ commitSha: string; treeSha: string; protected: boolean }> {
    const base = this.base(owner, name);
    const res = await this.requestRaw("GET", `${base}/branches/${encodeURIComponent(branch)}`, { token, signal });
    const commitSha = res.data?.commit?.sha;
    if (typeof commitSha !== "string" || !/^[a-f\d]{40}$/i.test(commitSha)) {
      throw new RepositoryError("Invalid GitHub branch commit SHA.", 502, "UNAVAILABLE");
    }
    let treeSha = res.data?.commit?.commit?.tree?.sha;
    if (typeof treeSha !== "string" || !/^[a-f\d]{40}$/i.test(treeSha)) {
      const commitObj = await this.requestRaw("GET", `${base}/git/commits/${commitSha}`, { token, signal });
      treeSha = commitObj.data?.tree?.sha;
    }
    if (typeof treeSha !== "string" || !/^[a-f\d]{40}$/i.test(treeSha)) {
      throw new RepositoryError("Invalid GitHub commit tree metadata.", 502, "UNAVAILABLE");
    }
    return {
      commitSha,
      treeSha,
      protected: Boolean(res.data?.protected),
    };
  }

  async getBranchRef(
    owner: string,
    name: string,
    branch: string,
    token?: string,
    signal?: AbortSignal,
  ): Promise<{ exists: boolean; sha?: string }> {
    const base = this.base(owner, name);
    const encodedRef = branch.split("/").map(encodeURIComponent).join("/");
    const res = await this.requestRaw("GET", `${base}/git/ref/heads/${encodedRef}`, {
      token,
      signal,
      allowStatuses: [404],
    });
    if (res.status === 404) return { exists: false };
    const sha = res.data?.object?.sha;
    if (typeof sha !== "string" || !/^[a-f\d]{40}$/i.test(sha)) {
      throw new RepositoryError("Invalid GitHub branch ref metadata.", 502, "UNAVAILABLE");
    }
    return { exists: true, sha };
  }

  async getCommitDetails(
    owner: string,
    name: string,
    sha: string,
    token?: string,
    signal?: AbortSignal,
  ): Promise<{ sha: string; treeSha: string; message: string; parents: string[] }> {
    if (!/^[a-f\d]{40}$/i.test(sha)) {
      throw new RepositoryError("Invalid commit SHA.", 400);
    }
    const base = this.base(owner, name);
    const res = await this.requestRaw("GET", `${base}/git/commits/${sha}`, { token, signal });
    const treeSha = res.data?.tree?.sha;
    if (typeof treeSha !== "string" || !/^[a-f\d]{40}$/i.test(treeSha)) {
      throw new RepositoryError("Invalid GitHub commit tree metadata.", 502, "UNAVAILABLE");
    }
    const parents = Array.isArray(res.data?.parents)
      ? res.data.parents.map((p: any) => p?.sha).filter((s: unknown): s is string => typeof s === "string")
      : [];
    return {
      sha,
      treeSha,
      message: typeof res.data?.message === "string" ? res.data.message : "",
      parents,
    };
  }

  async createBranch(
    owner: string,
    name: string,
    fixBranch: string,
    baseCommitSha: string,
    token: string,
    signal?: AbortSignal,
  ): Promise<{ ref: string; sha: string }> {
    const base = this.base(owner, name);
    const res = await this.requestRaw("POST", `${base}/git/refs`, {
      token,
      signal,
      body: { ref: `refs/heads/${fixBranch}`, sha: baseCommitSha },
    });
    const sha = res.data?.object?.sha ?? baseCommitSha;
    return { ref: `refs/heads/${fixBranch}`, sha };
  }

  async createBlob(
    owner: string,
    name: string,
    utf8Content: string,
    token: string,
    signal?: AbortSignal,
  ): Promise<{ sha: string }> {
    const base = this.base(owner, name);
    const res = await this.requestRaw("POST", `${base}/git/blobs`, {
      token,
      signal,
      body: {
        content: Buffer.from(utf8Content, "utf8").toString("base64"),
        encoding: "base64",
      },
    });
    if (typeof res.data?.sha !== "string" || !/^[a-f\d]{40}$/i.test(res.data.sha)) {
      throw new RepositoryError("GitHub blob creation returned invalid metadata.", 502, "UNAVAILABLE");
    }
    return { sha: res.data.sha };
  }

  async createTree(
    owner: string,
    name: string,
    baseTreeSha: string,
    entries: Array<{ path: string; mode: string; sha: string }>,
    token: string,
    signal?: AbortSignal,
  ): Promise<{ sha: string }> {
    const base = this.base(owner, name);
    const res = await this.requestRaw("POST", `${base}/git/trees`, {
      token,
      signal,
      body: {
        base_tree: baseTreeSha,
        tree: entries.map((e) => ({
          path: e.path,
          mode: e.mode,
          type: "blob",
          sha: e.sha,
        })),
      },
    });
    if (typeof res.data?.sha !== "string" || !/^[a-f\d]{40}$/i.test(res.data.sha)) {
      throw new RepositoryError("GitHub tree creation returned invalid metadata.", 502, "UNAVAILABLE");
    }
    return { sha: res.data.sha };
  }

  async createCommit(
    owner: string,
    name: string,
    params: { message: string; treeSha: string; parentSha: string },
    token: string,
    signal?: AbortSignal,
  ): Promise<{ sha: string; htmlUrl?: string }> {
    const base = this.base(owner, name);
    const res = await this.requestRaw("POST", `${base}/git/commits`, {
      token,
      signal,
      body: {
        message: this.scrubSecret(params.message),
        tree: params.treeSha,
        parents: [params.parentSha],
      },
    });
    if (typeof res.data?.sha !== "string" || !/^[a-f\d]{40}$/i.test(res.data.sha)) {
      throw new RepositoryError("GitHub commit creation returned invalid metadata.", 502, "UNAVAILABLE");
    }
    return {
      sha: res.data.sha,
      htmlUrl: typeof res.data?.html_url === "string" ? res.data.html_url : undefined,
    };
  }

  async updateBranchRef(
    owner: string,
    name: string,
    fixBranch: string,
    newCommitSha: string,
    token: string,
    signal?: AbortSignal,
  ): Promise<{ sha: string }> {
    const base = this.base(owner, name);
    const encodedRef = fixBranch.split("/").map(encodeURIComponent).join("/");
    const res = await this.requestRaw("PATCH", `${base}/git/refs/heads/${encodedRef}`, {
      token,
      signal,
      body: { sha: newCommitSha, force: false },
    });
    const sha = res.data?.object?.sha ?? newCommitSha;
    return { sha };
  }

  async findPullRequestForBranch(
    owner: string,
    name: string,
    fixBranch: string,
    baseBranch: string,
    token?: string,
    signal?: AbortSignal,
  ): Promise<{
    number: number;
    url: string;
    state: "open" | "closed";
    merged: boolean;
    mergedAt: string | null;
    mergeCommitSha: string | null;
    createdAt: string;
    updatedAt: string;
  } | null> {
    const base = this.base(owner, name);
    const head = `${owner}:${fixBranch}`;
    const res = await this.requestRaw(
      "GET",
      `${base}/pulls?head=${encodeURIComponent(head)}&base=${encodeURIComponent(baseBranch)}&state=all&per_page=10`,
      { token, signal },
    );
    if (!Array.isArray(res.data) || res.data.length === 0) return null;
    const chosen =
      res.data.find((p: any) => p?.state === "open") ??
      res.data.find((p: any) => Boolean(p?.merged_at)) ??
      res.data[0];
    if (!chosen || typeof chosen.number !== "number" || typeof chosen.html_url !== "string") return null;
    const mergedAt = typeof chosen.merged_at === "string" ? chosen.merged_at : null;
    const merged = Boolean(chosen.merged || mergedAt);
    return {
      number: chosen.number,
      url: chosen.html_url,
      state: chosen.state === "closed" ? "closed" : "open",
      merged,
      mergedAt,
      mergeCommitSha: typeof chosen.merge_commit_sha === "string" ? chosen.merge_commit_sha : null,
      createdAt: typeof chosen.created_at === "string" ? chosen.created_at : new Date().toISOString(),
      updatedAt: typeof chosen.updated_at === "string" ? chosen.updated_at : new Date().toISOString(),
    };
  }

  async createPullRequest(
    owner: string,
    name: string,
    params: { title: string; body: string; head: string; base: string },
    token: string,
    signal?: AbortSignal,
  ): Promise<{
    number: number;
    url: string;
    state: "open" | "closed";
    merged: boolean;
    mergedAt: string | null;
    mergeCommitSha: string | null;
    createdAt: string;
    updatedAt: string;
  }> {
    const base = this.base(owner, name);
    const res = await this.requestRaw("POST", `${base}/pulls`, {
      token,
      signal,
      body: {
        title: this.scrubSecret(params.title).slice(0, 200),
        body: this.scrubSecret(params.body).slice(0, 60_000),
        head: params.head,
        base: params.base,
        maintainer_can_modify: true,
      },
    });
    const d = res.data;
    if (typeof d?.number !== "number" || typeof d?.html_url !== "string" || !d.html_url.startsWith("https://github.com/")) {
      throw new RepositoryError("GitHub pull request creation returned invalid metadata.", 502, "UNAVAILABLE");
    }
    const mergedAt = typeof d.merged_at === "string" ? d.merged_at : null;
    return {
      number: d.number,
      url: d.html_url,
      state: d.state === "closed" ? "closed" : "open",
      merged: Boolean(d.merged || mergedAt),
      mergedAt,
      mergeCommitSha: typeof d.merge_commit_sha === "string" ? d.merge_commit_sha : null,
      createdAt: typeof d.created_at === "string" ? d.created_at : new Date().toISOString(),
      updatedAt: typeof d.updated_at === "string" ? d.updated_at : new Date().toISOString(),
    };
  }

  async getPullRequest(
    owner: string,
    name: string,
    prNumber: number,
    token?: string,
    signal?: AbortSignal,
  ): Promise<{
    number: number;
    url: string;
    state: "open" | "closed";
    merged: boolean;
    mergedAt: string | null;
    mergeCommitSha: string | null;
    headRef: string | null;
    headSha: string | null;
    baseRef: string | null;
    createdAt: string;
    updatedAt: string;
  }> {
    if (!Number.isInteger(prNumber) || prNumber < 1) {
      throw new RepositoryError("Invalid pull request number.", 400);
    }
    const base = this.base(owner, name);
    const res = await this.requestRaw("GET", `${base}/pulls/${prNumber}`, { token, signal });
    const d = res.data;
    if (typeof d?.number !== "number" || typeof d?.html_url !== "string") {
      throw new RepositoryError("GitHub pull request status returned invalid metadata.", 502, "UNAVAILABLE");
    }
    const mergedAt = typeof d.merged_at === "string" ? d.merged_at : null;
    return {
      number: d.number,
      url: d.html_url,
      state: d.state === "closed" ? "closed" : "open",
      merged: Boolean(d.merged || mergedAt),
      mergedAt,
      mergeCommitSha: typeof d.merge_commit_sha === "string" ? d.merge_commit_sha : null,
      headRef: typeof d.head?.ref === "string" ? d.head.ref : null,
      headSha: typeof d.head?.sha === "string" ? d.head.sha : null,
      baseRef: typeof d.base?.ref === "string" ? d.base.ref : null,
      createdAt: typeof d.created_at === "string" ? d.created_at : new Date().toISOString(),
      updatedAt: typeof d.updated_at === "string" ? d.updated_at : new Date().toISOString(),
    };
  }

  async get(path: string, signal?: AbortSignal, maxBytes = 2_000_000): Promise<any> {
    const timeout = AbortSignal.timeout(10_000);
    let response: Response;
    try {
      response = await this.fetcher(`https://api.github.com${path}`, {
        redirect: "error", signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        headers: {Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "BugSnap-Repro", ...(this.token && {Authorization: `Bearer ${this.token}`})}
      });
    } catch { throw new RepositoryError("GitHub is unavailable or the request timed out. Try again later.", 502); }
    if (!response.ok) {
      await response.body?.cancel();
      if (response.status === 404) throw new RepositoryError("Public repository or branch not found.", 404);
      if ([403,429].includes(response.status)) throw new RepositoryError("GitHub rate limit or access restriction. Try again later.", 429);
      throw new RepositoryError("GitHub request failed. Try again later.", 502);
    }
    return boundedJson(response, maxBytes);
  }
  base(owner: string, name: string) { return `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`; }
  async metadata(input: ReturnType<typeof parseGithubUrl>, signal?: AbortSignal) {
    const base = this.base(input.owner,input.name);
    const data = await this.get(base,signal);
    if (data.private !== false || data.visibility === "private" || typeof data.default_branch !== "string") throw new RepositoryError("Only public repositories are supported.");
    const branch = input.branch ?? data.default_branch;
    if (!branch || branch.length > 255) throw new RepositoryError("Invalid repository branch.", 502);
    const commit = await this.get(`${base}/commits/${encodeURIComponent(branch)}`,signal);
    if (!/^[a-f\d]{40}$/i.test(commit.sha)) throw new RepositoryError("Invalid GitHub commit metadata.", 502);
    return {owner: input.owner,name: input.name,url: input.url,branch,defaultBranch: data.default_branch,
      description: typeof data.description === "string" ? data.description.slice(0,2000) : null,
      language: typeof data.language === "string" ? data.language.slice(0,80) : null,visibility: "public",commitSha: commit.sha};
  }

  async fetchTreeAtCommit(
    owner: string,
    name: string,
    commitSha: string,
    signal?: AbortSignal,
  ): Promise<{ ok: true; tree: Array<{ path: string; type: string; mode: string; size: number; sha: string }> } | { ok: false; reason: string }> {
    if (!/^[a-f\d]{40}$/i.test(commitSha)) {
      return { ok: false, reason: "Invalid or missing pinned commit SHA." };
    }
    try {
      const base = this.base(owner, name);
      const data = await this.get(`${base}/git/trees/${commitSha}?recursive=1`, signal, 4_000_000);
      if (!Array.isArray(data.tree)) {
        return { ok: false, reason: "Invalid repository tree response." };
      }
      return { ok: true, tree: data.tree };
    } catch {
      return { ok: false, reason: "Unable to retrieve repository file tree from GitHub." };
    }
  }

  async fetchFileAtCommit(
    owner: string,
    name: string,
    commitSha: string,
    filePath: string,
    maxBytes = 256_000,
    signal?: AbortSignal,
    preloadedTree?: Array<{ path: string; type: string; mode: string; size: number; sha: string }>,
  ): Promise<
    | { ok: true; content: string; blobSha: string; mode: string }
    | { ok: false; code: "UNSAFE_PATH" | "INVALID_COMMIT" | "FILE_NOT_FOUND" | "FILE_TOO_LARGE" | "BINARY_OR_ENCODING" | "UPSTREAM_UNAVAILABLE"; reason: string }
  > {
    if (!/^[a-f\d]{40}$/i.test(commitSha)) {
      return { ok: false, code: "INVALID_COMMIT", reason: "Invalid or missing pinned commit SHA." };
    }
    if (!eligiblePath(filePath)) {
      return { ok: false, code: "UNSAFE_PATH", reason: "Target file path is unsafe or outside supported repository scope." };
    }
    const base = this.base(owner, name);
    let treeEntries = preloadedTree;
    if (!treeEntries) {
      let tree: any;
      try {
        tree = await this.get(`${base}/git/trees/${commitSha}?recursive=1`, signal, 4_000_000);
      } catch {
        return { ok: false, code: "UPSTREAM_UNAVAILABLE", reason: "Unable to retrieve repository tree at the pinned commit." };
      }
      if (!Array.isArray(tree.tree)) {
        return { ok: false, code: "UPSTREAM_UNAVAILABLE", reason: "Invalid repository tree response." };
      }
      treeEntries = tree.tree;
    }
    const entry = treeEntries!.find(
      (f: any) => f.path === filePath && f.type === "blob" && ["100644", "100755"].includes(f.mode),
    );
    if (!entry || typeof entry.sha !== "string" || !/^[a-f\d]{40}$/i.test(entry.sha)) {
      return { ok: false, code: "FILE_NOT_FOUND", reason: "Target file was not found at the pinned commit." };
    }
    if (!Number.isSafeInteger(entry.size) || entry.size < 0 || entry.size > maxBytes) {
      return { ok: false, code: "FILE_TOO_LARGE", reason: `Target file exceeds the ${maxBytes}-byte bounded source limit.` };
    }
    let blob: any;
    try {
      blob = await this.get(
        `${base}/git/blobs/${entry.sha}`,
        signal,
        Math.ceil(maxBytes * 1.5) + 5000,
      );
    } catch {
      return { ok: false, code: "UPSTREAM_UNAVAILABLE", reason: "Unable to retrieve file contents from GitHub at the pinned commit." };
    }
    if (blob.encoding !== "base64" || typeof blob.content !== "string" || !/^[A-Za-z\d+/=\r\n]*$/.test(blob.content)) {
      return { ok: false, code: "BINARY_OR_ENCODING", reason: "Target file encoding is not supported." };
    }
    const bytes = Buffer.from(blob.content, "base64");
    if (bytes.length > maxBytes || bytes.includes(0) || !isUtf8(bytes)) {
      return { ok: false, code: "BINARY_OR_ENCODING", reason: "Target file is binary, non-UTF-8, or exceeds bounded byte limit." };
    }
    return { ok: true, content: bytes.toString("utf8"), blobSha: entry.sha, mode: entry.mode };
  }
}

const excluded = /(^|\/)(node_modules|vendor|dist|build|\.git|coverage|generated|__generated__|\.next)(\/|$)/i;
const supported = /\.(?:[cm]?[jt]sx?|py|php|rb|go|java|json|ya?ml|toml|env|pem|key)$/i;
const manifestOrLockfile = /(^|\/)(?:requirements(?:[-_.][a-z\d_-]+)?\.txt|yarn\.lock|poetry\.lock|uv\.lock|Pipfile(?:\.lock)?|\.env(?:\.[a-z\d_-]+)?|Dockerfile)$/i;
export function eligiblePath(path: unknown): path is string {
  return typeof path === "string" && path.length <= 400 && !path.startsWith("/") && !/[\\\x00-\x1f\x7f]/.test(path) &&
    !path.split("/").some(p => ["..",".",""].includes(p)) && !excluded.test(path) && !/\.(min|generated)\./i.test(path) &&
    (supported.test(path) || manifestOrLockfile.test(path));
}
