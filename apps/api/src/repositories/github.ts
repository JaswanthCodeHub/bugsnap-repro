export class RepositoryError extends Error {
  constructor(message: string, public statusCode = 400) { super(message); }
}
export type Fetcher = typeof fetch;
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
  constructor(private fetcher: Fetcher = fetch, private token = process.env.GITHUB_TOKEN) {}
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
}

const excluded = /(^|\/)(node_modules|vendor|dist|build|\.git|coverage|generated|__generated__|\.next)(\/|$)/i;
const supported = /\.(?:[cm]?[jt]sx?|py|php|rb|go|java|json|ya?ml|toml|env|pem|key)$/i;
export function eligiblePath(path: unknown): path is string {
  return typeof path === "string" && path.length <= 400 && !path.startsWith("/") && !/[\\\x00-\x1f\x7f]/.test(path) &&
    !path.split("/").some(p => ["..",".",""].includes(p)) && !excluded.test(path) && !/\.(min|generated)\./i.test(path) &&
    (supported.test(path) || /(^|\/)(requirements\.txt|\.env(?:\.[a-z\d_-]+)?|Dockerfile)$/i.test(path));
}
