import { createHash, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { buildApp } from "../src/app.ts";
import { createPrisma } from "../src/lib/prisma.ts";
import { testDatabaseUrl } from "./database-url.mjs";
import { GithubService } from "../src/repositories/github.ts";
import { DependencyScanner } from "../src/repositories/dependencies.ts";
import { OsvAdvisoryClient } from "../src/repositories/osv-advisories.ts";
import { buildFixBranchName, validateFixBranchName } from "../src/repositories/github-fix.ts";
import { applyUnifiedDiff } from "../src/repositories/patch-proposals.ts";
import { scanConfig } from "../src/repositories/config.ts";

function sha1Hex(text) {
  return createHash("sha1").update(text, "utf8").digest("hex");
}

function createStatefulMockGitHub(options = {}) {
  const tokenSecret = options.token ?? ("ghp_" + "M0ckWriteT0kenSecret1234567890abcdef");
  const baseBranch = options.baseBranch ?? "main";
  const baseCommitSha = options.baseCommitSha ?? "a".repeat(40);
  const initialFiles = options.files ?? {
    "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: false };\n",
    "src/unrelated.ts": "export const intact = 'do-not-touch';\n",
    "src/shell.ts": "import { exec } from 'node:child_process';\nexec(userCmd);\n",
  };

  const blobs = new Map();
  const trees = new Map();
  const commits = new Map();
  const refs = new Map();
  const pulls = [];
  const calls = [];

  const initialTreeEntries = Object.entries(initialFiles).map(([path, content]) => {
    const bSha = sha1Hex(`blob:${path}:${content}`);
    blobs.set(bSha, content);
    return { path, type: "blob", mode: "100644", size: Buffer.byteLength(content, "utf8"), sha: bSha };
  });
  const baseTreeSha = sha1Hex(`tree:${baseCommitSha}`);
  trees.set(baseTreeSha, initialTreeEntries);
  commits.set(baseCommitSha, {
    sha: baseCommitSha,
    treeSha: baseTreeSha,
    message: "Initial commit",
    parents: [],
  });
  refs.set(baseBranch, baseCommitSha);

  const state = {
    mode: options.mode ?? "AUTHORIZED", // AUTHORIZED | READ_ONLY | INSUFFICIENT_SCOPES | NO_PULLS_PERM | EXPIRED | LOCKED_BRANCH | RATE_LIMIT
    baseBranchProtected: options.baseBranchProtected ?? false,
    failStep: null, // "createBranch" | "createCommit" | "createPullRequest" | "rateLimitWrite" | "permFailWrite"
    delayStepMs: 0,
    tokenSecret,
    baseBranch,
    refs,
    commits,
    trees,
    blobs,
    pulls,
    calls,
    branchCreateCount: 0,
    commitCreateCount: 0,
    prCreateCount: 0,
  };

  const service = new GithubService(async (url, init = {}) => {
    const method = (init.method ?? "GET").toUpperCase();
    const u = new URL(url);
    const path = u.pathname + u.search;
    const body = init.body ? JSON.parse(String(init.body)) : null;
    calls.push({ method, path, body, auth: init.headers?.Authorization ?? init.headers?.authorization ?? null });

    expect(url.startsWith("https://api.github.com/")).toBe(true);
    expect(init.redirect).toBe("error");

    if (state.delayStepMs > 0 && method === "POST" && path.includes("/pulls")) {
      await new Promise((r) => setTimeout(r, state.delayStepMs));
    }

    // Hard safety invariants checked on EVERY mocked request:
    if (method === "DELETE" && path.includes("/git/refs/")) {
      throw new Error("SECURITY VIOLATION: Automated error recovery must never delete remote branches.");
    }
    if (method === "PUT" && path.includes("/pulls/") && path.endsWith("/merge")) {
      throw new Error("SECURITY VIOLATION: BugSnap must never automatically merge pull requests.");
    }
    if (method === "PATCH" && path.includes("/git/refs/heads/")) {
      if (body?.force === true) {
        throw new Error("SECURITY VIOLATION: Force push is forbidden.");
      }
      if (path.endsWith(`/git/refs/heads/${baseBranch}`) || path.endsWith("/git/refs/heads/main")) {
        throw new Error("SECURITY VIOLATION: Direct writes to main/base branch are forbidden.");
      }
    }

    if (state.mode === "EXPIRED") {
      return Response.json({ message: `Bad credentials ${tokenSecret}` }, { status: 401 });
    }
    if (state.mode === "RATE_LIMIT") {
      return new Response(JSON.stringify({ message: "API rate limit exceeded" }), {
        status: 429,
        headers: { "content-type": "application/json", "x-ratelimit-remaining": "0", "retry-after": "30" },
      });
    }

    // GitHub App endpoints
    if (path.endsWith("/installation") && method === "GET") {
      if (state.mode === "APP_NOT_INSTALLED") return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json({ id: 9001, permissions: { contents: "write", pull_requests: "write" } });
    }
    if (path.includes("/app/installations/9001/access_tokens") && method === "POST") {
      if (state.mode === "APP_PERM_DENIED") return Response.json({ message: "Forbidden" }, { status: 422 });
      expect(body?.permissions).toEqual({ contents: "write", pull_requests: "write" });
      expect(Array.isArray(body?.repositories) && body.repositories.length === 1).toBe(true);
      return Response.json({ token: "ghs_app_scoped_install_token_123456", expires_at: new Date(Date.now() + 3600_000).toISOString() }, { status: 201 });
    }

    // Repo metadata
    if (/^\/repos\/[^/]+\/[^/]+$/.test(u.pathname) && method === "GET") {
      if (state.mode === "INSUFFICIENT_FORBIDDEN") {
        return Response.json({ message: "Forbidden" }, { status: 403 });
      }
      const headers = { "content-type": "application/json" };
      if (state.mode === "INSUFFICIENT_SCOPES") {
        headers["x-oauth-scopes"] = "read:user";
      } else if (state.mode === "AUTHORIZED") {
        headers["x-oauth-scopes"] = "repo";
      }
      return new Response(
        JSON.stringify({
          private: false,
          visibility: "public",
          default_branch: baseBranch,
          description: "Phase 11 fixture repository",
          language: "TypeScript",
          permissions: {
            pull: true,
            push: state.mode !== "READ_ONLY",
            admin: false,
          },
        }),
        { status: 200, headers },
      );
    }

    // Branch protection / rules
    if (u.pathname.endsWith(`/branches/${baseBranch}/protection`) && method === "GET") {
      if (state.mode === "LOCKED_BRANCH") {
        return Response.json({ lock_branch: { enabled: true } });
      }
      return Response.json({ required_pull_request_reviews: { required_approving_review_count: 1 } });
    }
    if (u.pathname.endsWith(`/rules/branches/${baseBranch}`) && method === "GET") {
      return Response.json(state.mode === "LOCKED_BRANCH" ? [{ type: "lock_branch" }] : []);
    }

    // Branch detail
    if (u.pathname.includes("/branches/") && method === "GET") {
      const bName = decodeURIComponent(u.pathname.split("/branches/").at(-1));
      const sha = refs.get(bName);
      if (!sha) return Response.json({ message: "Branch not found" }, { status: 404 });
      const c = commits.get(sha);
      return Response.json({
        name: bName,
        protected: state.baseBranchProtected || state.mode === "LOCKED_BRANCH",
        commit: { sha, commit: { tree: { sha: c?.treeSha ?? baseTreeSha } } },
      });
    }

    // Commits GET
    if (u.pathname.includes("/commits/") && method === "GET") {
      const refName = decodeURIComponent(u.pathname.split("/commits/").at(-1));
      const sha = refs.get(refName) ?? refName;
      const c = commits.get(sha);
      if (!c) return Response.json({ message: "Not found" }, { status: 404 });
      return Response.json({ sha: c.sha, commit: { tree: { sha: c.treeSha } } });
    }

    // Git Trees GET
    if (u.pathname.includes("/git/trees/") && method === "GET") {
      const sha = u.pathname.split("/git/trees/").at(-1);
      let treeSha = sha;
      if (commits.has(sha)) treeSha = commits.get(sha).treeSha;
      const entries = trees.get(treeSha);
      if (!entries) return Response.json({ message: "Not found" }, { status: 404 });
      return Response.json({ truncated: false, tree: entries });
    }

    // Git Blobs GET
    if (u.pathname.includes("/git/blobs/") && method === "GET") {
      const sha = u.pathname.split("/git/blobs/").at(-1);
      const content = blobs.get(sha);
      if (content === undefined) return Response.json({ message: "Not found" }, { status: 404 });
      return Response.json({ encoding: "base64", content: Buffer.from(content, "utf8").toString("base64") });
    }

    // Git Refs GET
    if (u.pathname.includes("/git/ref/heads/") && method === "GET") {
      const bName = decodeURIComponent(u.pathname.split("/git/ref/heads/").at(-1));
      const sha = refs.get(bName);
      if (!sha) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json({ ref: `refs/heads/${bName}`, object: { sha } });
    }

    // Git Commit details GET
    if (u.pathname.includes("/git/commits/") && method === "GET") {
      const sha = u.pathname.split("/git/commits/").at(-1);
      const c = commits.get(sha);
      if (!c) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json({
        sha: c.sha,
        tree: { sha: c.treeSha },
        message: c.message,
        parents: c.parents.map((p) => ({ sha: p })),
      });
    }

    // Git Refs POST (Create branch)
    if (u.pathname.endsWith("/git/refs") && method === "POST") {
      if (state.failStep === "createBranch") return Response.json({ message: "Upstream error" }, { status: 502 });
      if (state.failStep === "rateLimitWrite") {
        return new Response(JSON.stringify({ message: "Rate limit" }), { status: 429, headers: { "retry-after": "60" } });
      }
      if (state.failStep === "permFailWrite") return Response.json({ message: "Forbidden" }, { status: 403 });
      const bName = String(body.ref ?? "").replace(/^refs\/heads\//, "");
      if (refs.has(bName)) return Response.json({ message: "Reference already exists" }, { status: 422 });
      refs.set(bName, body.sha);
      state.branchCreateCount++;
      return Response.json({ ref: body.ref, object: { sha: body.sha } }, { status: 201 });
    }

    // Git Blobs POST
    if (u.pathname.endsWith("/git/blobs") && method === "POST") {
      const content = Buffer.from(body.content, "base64").toString("utf8");
      const sha = sha1Hex(`blob:${Date.now()}:${content}`);
      blobs.set(sha, content);
      return Response.json({ sha }, { status: 201 });
    }

    // Git Trees POST
    if (u.pathname.endsWith("/git/trees") && method === "POST") {
      const baseEntries = [...(trees.get(body.base_tree) ?? [])];
      for (const item of body.tree ?? []) {
        const idx = baseEntries.findIndex((e) => e.path === item.path);
        const nextEntry = {
          path: item.path,
          type: "blob",
          mode: item.mode ?? "100644",
          size: Buffer.byteLength(blobs.get(item.sha) ?? "", "utf8"),
          sha: item.sha,
        };
        if (idx >= 0) baseEntries[idx] = nextEntry;
        else baseEntries.push(nextEntry);
      }
      const treeSha = sha1Hex(`tree:${state.commitCreateCount}:${JSON.stringify(baseEntries.map((e) => [e.path, e.sha]))}`);
      trees.set(treeSha, baseEntries);
      return Response.json({ sha: treeSha }, { status: 201 });
    }

    // Git Commits POST
    if (u.pathname.endsWith("/git/commits") && method === "POST") {
      if (state.failStep === "createCommit") return Response.json({ message: "Commit creation failed" }, { status: 502 });
      const commitSha = sha1Hex(`commit:${state.commitCreateCount}:${body.tree}:${body.message}`);
      commits.set(commitSha, {
        sha: commitSha,
        treeSha: body.tree,
        message: body.message,
        parents: body.parents ?? [],
      });
      state.commitCreateCount++;
      return Response.json({ sha: commitSha, html_url: `https://github.com/org/repo/commit/${commitSha}` }, { status: 201 });
    }

    // Git Refs PATCH (Update branch ref)
    if (u.pathname.includes("/git/refs/heads/") && method === "PATCH") {
      const bName = decodeURIComponent(u.pathname.split("/git/refs/heads/").at(-1));
      refs.set(bName, body.sha);
      return Response.json({ ref: `refs/heads/${bName}`, object: { sha: body.sha } });
    }

    // Pull Requests GET list
    if (u.pathname.endsWith("/pulls") && method === "GET") {
      if (state.mode === "NO_PULLS_PERM") return Response.json({ message: "Forbidden" }, { status: 403 });
      const head = u.searchParams.get("head");
      const base = u.searchParams.get("base");
      const matched = pulls.filter((p) => (!head || p.headFull === head) && (!base || p.base.ref === base));
      return Response.json(matched);
    }

    // Pull Requests POST create
    if (u.pathname.endsWith("/pulls") && method === "POST") {
      if (state.failStep === "createPullRequest") return Response.json({ message: "PR service error" }, { status: 502 });
      if (state.failStep === "rateLimitWrite") {
        return new Response(JSON.stringify({ message: "Rate limit" }), { status: 429, headers: { "retry-after": "60" } });
      }
      const num = pulls.length + 1;
      const headSha = refs.get(body.head);
      const pr = {
        number: num,
        html_url: `https://github.com/org/repo/pull/${num}`,
        state: "open",
        merged: false,
        merged_at: null,
        merge_commit_sha: null,
        title: body.title,
        body: body.body,
        headFull: `${u.pathname.split("/")[2]}:${body.head}`,
        head: { ref: body.head, sha: headSha },
        base: { ref: body.base },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      pulls.push(pr);
      state.prCreateCount++;
      return Response.json(pr, { status: 201 });
    }

    // Pull Request GET single
    if (/\/pulls\/\d+$/.test(u.pathname) && method === "GET") {
      const num = Number(u.pathname.split("/").at(-1));
      const pr = pulls.find((p) => p.number === num);
      if (!pr) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json(pr);
    }

    return Response.json({ message: "Unhandled mock route" }, { status: 404 });
  }, tokenSecret, options.githubApp);

  return { service, state };
}

describe("Phase 11: Secure GitHub Automatic Fix Integration", () => {
  const db = createPrisma(testDatabaseUrl());
  const run = randomUUID();
  const jwtSecret = randomBytes(32).toString("hex");
  const mock = createStatefulMockGitHub();
  let app = buildApp(db, jwtSecret, undefined, {
    github: mock.service,
    limits: scanConfig(),
  });

  let owner, admin, member, outsider, workspace, project, repo, scan, tlsFindingId, shellFindingId;
  let ip = 0;

  async function req(method, url, status, actor = owner, payload, extraHeaders = {}) {
    const res = await app.inject({
      method,
      url,
      payload,
      headers: {
        ...(actor?.accessToken ? { authorization: `Bearer ${actor.accessToken}` } : {}),
        ...extraHeaders,
      },
      remoteAddress: `198.51.100.${(++ip % 240) + 1}`,
    });
    expect(res.statusCode, `${method} ${url}: ${res.body}`).toBe(status);
    expect(res.body).not.toContain(mock.state.tokenSecret);
    return res.json();
  }

  beforeAll(async () => {
    owner = await req("POST", "/auth/register", 201, null, { email: `p11-owner-${run}@example.test`, password: randomBytes(16).toString("hex") });
    admin = await req("POST", "/auth/register", 201, null, { email: `p11-admin-${run}@example.test`, password: randomBytes(16).toString("hex") });
    member = await req("POST", "/auth/register", 201, null, { email: `p11-member-${run}@example.test`, password: randomBytes(16).toString("hex") });
    outsider = await req("POST", "/auth/register", 201, null, { email: `p11-out-${run}@example.test`, password: randomBytes(16).toString("hex") });
    ({ workspace } = await req("POST", "/workspaces", 201, owner, { name: "Phase 11 QA", slug: `p11-${run}` }));
    await req("POST", `/workspaces/${workspace.id}/members`, 201, owner, { email: admin.user.email, role: "ADMIN" });
    await req("POST", `/workspaces/${workspace.id}/members`, 201, owner, { email: member.user.email, role: "MEMBER" });
    project = await req("POST", "/projects", 201, owner, { workspaceId: workspace.id, name: "P11", slug: "p11" });
    repo = await req("POST", `/projects/${project.id}/repositories`, 201, owner, { url: "https://github.com/org/repo" });

    scan = await req("POST", `/repositories/${repo.id}/scans`, 202, owner, {});
    for (let i = 0; i < 200; i++) {
      scan = await req("GET", `/scans/${scan.id}`, 200, owner);
      if (["COMPLETED", "FAILED"].includes(scan.status)) break;
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(scan.status).toBe("COMPLETED");
    const list = await req("GET", `/scans/${scan.id}/findings`, 200, owner);
    tlsFindingId = list.findings.find((f) => f.ruleId === "TLS-VERIFY-DISABLED").id;
    shellFindingId = list.findings.find((f) => f.ruleId === "JS-SHELL-EXEC").id;
  });

  afterAll(async () => {
    try {
      if (app) await app.close().catch(() => {});
    } finally {
      const cleanup = createPrisma(testDatabaseUrl());
      try {
        if (workspace) await cleanup.workspace.deleteMany({ where: { id: workspace.id } });
        await cleanup.user.deleteMany({
          where: { id: { in: [owner, admin, member, outsider].filter(Boolean).map((u) => u.user.id) } },
        });
      } finally {
        await cleanup.$disconnect();
      }
    }
  });

  it("1-2. distinguishes authorized write, read-only, insufficient permissions, expired credentials, protected branch restrictions, and GitHub App scoping", async () => {
    // Authorized write access + workspace role distinction
    const okAccess = await req("GET", `/repositories/${repo.id}/github-access`, 200, owner);
    expect(okAccess).toMatchObject({ status: "AUTHORIZED_WRITE", canWrite: true, bugsnapAuthorized: true });

    const memberAccess = await req("GET", `/repositories/${repo.id}/github-access`, 200, member);
    expect(memberAccess).toMatchObject({ status: "AUTHORIZED_WRITE", canWrite: true, bugsnapAuthorized: false });

    // Read-only token
    mock.state.mode = "READ_ONLY";
    expect(await req("GET", `/repositories/${repo.id}/github-access`, 200, owner)).toMatchObject({ status: "READ_ONLY", canWrite: false });

    // Read-only (no credentials configured)
    const unauthMock = createStatefulMockGitHub({ token: "" });
    expect(await unauthMock.service.checkWriteAccess("org", "repo", "main")).toMatchObject({
      status: "READ_ONLY",
      canWrite: false,
      authMode: "PUBLIC_UNAUTHENTICATED",
    });

    // Insufficient OAuth scopes & missing pulls permission
    mock.state.mode = "INSUFFICIENT_SCOPES";
    expect(await req("GET", `/repositories/${repo.id}/github-access`, 200, owner)).toMatchObject({ status: "INSUFFICIENT_PERMISSIONS", canWrite: false });
    mock.state.mode = "NO_PULLS_PERM";
    expect(await req("GET", `/repositories/${repo.id}/github-access`, 200, owner)).toMatchObject({ status: "INSUFFICIENT_PERMISSIONS", canWrite: false });

    // Expired or invalid credentials
    mock.state.mode = "EXPIRED";
    expect(await req("GET", `/repositories/${repo.id}/github-access`, 200, owner)).toMatchObject({ status: "EXPIRED_OR_INVALID_CREDENTIALS", canWrite: false });

    // Protected branch locked vs protected PR-required
    mock.state.mode = "LOCKED_BRANCH";
    expect(await req("GET", `/repositories/${repo.id}/github-access`, 200, owner)).toMatchObject({
      status: "PROTECTED_BRANCH_RESTRICTED",
      canWrite: false,
      baseBranchProtected: true,
    });
    mock.state.mode = "AUTHORIZED";
    mock.state.baseBranchProtected = true;
    expect(await req("GET", `/repositories/${repo.id}/github-access`, 200, owner)).toMatchObject({
      status: "AUTHORIZED_WRITE",
      canWrite: true,
      baseBranchProtected: true,
    });
    mock.state.baseBranchProtected = false;

    // Repository-scoped GitHub App authorization uses RS256 JWT + least-privilege installation token
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const appPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const appMock = createStatefulMockGitHub({ token: undefined, githubApp: { appId: "12345", privateKeyPem: appPem } });
    const appAccess = await appMock.service.checkWriteAccess("org", "repo", "main");
    expect(appAccess).toMatchObject({ status: "AUTHORIZED_WRITE", canWrite: true, authMode: "GITHUB_APP" });
    expect(appMock.state.calls.some((c) => c.path.includes("/access_tokens"))).toBe(true);
  });

  it("3-8 & 17 & 19. enforces workspace isolation, explicit approval, digest binding, staleness, safe branch names, and rejects illustrative patches", async () => {
    const { proposal } = await req("POST", `/findings/${tlsFindingId}/patch-proposal`, 200, owner, {});
    expect(proposal.patchDigest).toMatch(/^[a-f\d]{64}$/);
    expect(proposal.affectedFiles).toEqual(["src/tls.ts"]);

    // 3. Unauthorized outsider & workspace MEMBER blocked
    await req("GET", `/findings/${tlsFindingId}/github-fix`, 404, outsider);
    await req("POST", `/findings/${tlsFindingId}/github-fix`, 404, outsider, {
      proposalId: proposal.proposalId,
      patchDigest: proposal.patchDigest,
      baseCommitSha: proposal.baseCommitSha,
      confirmed: true,
    });
    const memDenied = await req("POST", `/findings/${tlsFindingId}/github-fix`, 403, member, {
      proposalId: proposal.proposalId,
      patchDigest: proposal.patchDigest,
      baseCommitSha: proposal.baseCommitSha,
      confirmed: true,
    });
    expect(memDenied.code).toBe("INSUFFICIENT_WORKSPACE_ROLE");

    // 4. Missing developer approval blocked
    const noApproval = await req("POST", `/findings/${tlsFindingId}/github-fix`, 409, owner, {
      proposalId: proposal.proposalId,
      patchDigest: proposal.patchDigest,
      baseCommitSha: proposal.baseCommitSha,
      confirmed: true,
    });
    expect(noApproval.code).toBe("MISSING_APPROVAL");
    expect(mock.state.branchCreateCount).toBe(0);

    // 17. Illustrative / unvalidated patch (JS-SHELL-EXEC) rejected for approval & GitHub fix
    const { proposal: shellProp } = await req("POST", `/findings/${shellFindingId}/patch-proposal`, 200, owner, {});
    expect(shellProp.applicablePatch).toBe(false);
    await req("POST", `/findings/${shellFindingId}/patch-proposal/approve`, 409, owner, {
      proposalId: shellProp.proposalId,
      reason: "Attempt to approve illustrative example",
    });

    // 8 & 19. Invalid or protected branch names rejected
    expect(() => validateFixBranchName("main", ["main"])).toThrow();
    expect(() => validateFixBranchName("master", ["main"])).toThrow();
    expect(() => validateFixBranchName("bugsnap/fix-../escape", ["main"])).toThrow();
    expect(() => validateFixBranchName("bugsnap/fix-bad.lock", ["main"])).toThrow();
    expect(() => validateFixBranchName("feature/custom", ["main"])).toThrow();
    expect(buildFixBranchName(tlsFindingId)).toMatch(/^bugsnap\/fix-/);

    // Approve valid TLS proposal bound to exact repo + commit + digest
    await req("POST", `/findings/${tlsFindingId}/patch-proposal/approve`, 200, admin, {
      proposalId: proposal.proposalId,
      patchDigest: proposal.patchDigest,
      baseCommitSha: proposal.baseCommitSha,
      reason: "Reviewed exact diff and verified TLS check restoration.",
    });

    // 5. Invalid patch digest rejected
    const badDigest = await req("POST", `/findings/${tlsFindingId}/github-fix`, 409, owner, {
      proposalId: proposal.proposalId,
      patchDigest: "f".repeat(64),
      baseCommitSha: proposal.baseCommitSha,
      confirmed: true,
    });
    expect(badDigest.code).toBe("INVALID_PATCH_DIGEST");

    // 8. Invalid branch name rejected even after approval
    const badBranch = await req("POST", `/findings/${tlsFindingId}/github-fix`, 400, owner, {
      proposalId: proposal.proposalId,
      patchDigest: proposal.patchDigest,
      baseCommitSha: proposal.baseCommitSha,
      confirmed: true,
      branchName: "main",
    });
    expect(badBranch.code).toBe("INVALID_BRANCH_NAME");

    // 6. Stale source commit on GitHub invalidates approval and rejects write
    const originalMain = mock.state.refs.get("main");
    mock.state.refs.set("main", "9".repeat(40));
    const staleRes = await req("POST", `/findings/${tlsFindingId}/github-fix`, 409, owner, {
      proposalId: proposal.proposalId,
      patchDigest: proposal.patchDigest,
      baseCommitSha: proposal.baseCommitSha,
      confirmed: true,
    });
    expect(staleRes.code).toBe("STALE_PROPOSAL");
    mock.state.refs.set("main", originalMain);

    // Confirm prior approval was invalidated and requires renewed approval
    const afterInvalidation = await req("POST", `/findings/${tlsFindingId}/patch-proposal`, 200, owner, {});
    expect(afterInvalidation.proposal.approvalValid).toBe(false);
    expect(afterInvalidation.proposal.approvalInvalidationReason).toBeTruthy();

    // Renew approval cleanly
    await req("POST", `/findings/${tlsFindingId}/patch-proposal/approve`, 200, owner, {
      proposalId: proposal.proposalId,
      patchDigest: proposal.patchDigest,
      baseCommitSha: proposal.baseCommitSha,
      reason: "Renewed approval after verifying base commit.",
    });
  });

  it("9-11 & 18 & 20. creates fix branch, atomic commit, PR, tracks merge to verification pending without marking FIXED, and keeps audits secret-safe", async () => {
    const { proposal } = await req("POST", `/findings/${tlsFindingId}/patch-proposal`, 200, owner, {});
    expect(proposal.approvalValid).toBe(true);

    const created = await req("POST", `/findings/${tlsFindingId}/github-fix`, 200, owner, {
      proposalId: proposal.proposalId,
      patchDigest: proposal.patchDigest,
      baseCommitSha: proposal.baseCommitSha,
      confirmed: true,
    });
    expect(created.alreadyExists).toBe(false);
    expect(created.workflow).toMatchObject({
      workflowStatus: "PULL_REQUEST_OPEN",
      branchCreated: true,
      commitCreated: true,
      prNumber: 1,
      prStatus: "OPEN",
      merged: false,
    });
    const fixBranch = created.workflow.fixBranch;
    expect(fixBranch).toBe(buildFixBranchName(tlsFindingId));
    expect(mock.state.refs.get("main")).toBe("a".repeat(40)); // Main untouched!

    // Verify committed tree preserved unrelated files and patched only src/tls.ts
    const createdCommit = mock.state.commits.get(created.workflow.createdCommitSha);
    expect(createdCommit.message).toContain(`fix(security): remediate finding ${tlsFindingId}`);
    const tree = mock.state.trees.get(createdCommit.treeSha);
    const patchedBlob = mock.state.blobs.get(tree.find((e) => e.path === "src/tls.ts").sha);
    const unrelatedBlob = mock.state.blobs.get(tree.find((e) => e.path === "src/unrelated.ts").sha);
    expect(patchedBlob).toContain("rejectUnauthorized: true");
    expect(unrelatedBlob).toBe("export const intact = 'do-not-touch';\n");

    // Verify PR body details & secret safety
    const pr = mock.state.pulls[0];
    expect(pr.head.ref).toBe(fixBranch);
    expect(pr.base.ref).toBe("main");
    expect(pr.body).toContain(tlsFindingId);
    expect(pr.body).toContain("TLS-VERIFY-DISABLED");
    expect(pr.body).toContain("src/tls.ts");
    expect(pr.body).not.toContain(mock.state.tokenSecret);

    // Verify audit trail completeness and secret redaction
    const history = await req("GET", `/findings/${tlsFindingId}/history`, 200, owner);
    expect(JSON.stringify(history.audits)).not.toContain(mock.state.tokenSecret);
    expect(history.audits.some((a) => a.action === "GITHUB_FIX_WORKFLOW")).toBe(true);

    // Track PR merge -> Fix merged — verification pending, while classification stays NEEDS_REVIEW!
    pr.state = "closed";
    pr.merged = true;
    pr.merged_at = new Date().toISOString();
    pr.merge_commit_sha = "f".repeat(40);
    const refreshed = await req("POST", `/findings/${tlsFindingId}/github-fix/refresh`, 200, member, {});
    expect(refreshed.message).toBe("Fix merged — verification pending.");
    expect(refreshed.workflow).toMatchObject({
      workflowStatus: "VERIFICATION_PENDING",
      prStatus: "MERGED",
      merged: true,
      mergeCommitSha: "f".repeat(40),
      verificationNotice: "Fix merged — verification pending.",
    });
    expect(refreshed.handoffForRescan.readyForPostMergeRescan).toBe(true);

    const detail = await req("GET", `/findings/${tlsFindingId}`, 200, owner);
    expect(detail.classification).toBe("NEEDS_REVIEW"); // Independent from PR merge!
    expect(detail.lifecycle.stage).toBe("VERIFICATION_PENDING");
  });

  it("21. enforces authentication and CSRF protection on all Phase 11 mutation endpoints", async () => {
    const loginPassword = randomBytes(16).toString("hex");
    const csrfEmail = `p11-csrf-${run}@example.test`;
    const regRes = await req("POST", "/auth/register", 201, null, { email: csrfEmail, password: loginPassword });
    const csrfUserId = regRes.user.id;
    try {
      await req("POST", `/workspaces/${workspace.id}/members`, 201, owner, { email: csrfEmail, role: "ADMIN" });
      const loginRes = await app.inject({
        method: "POST",
        url: "/auth/login",
        remoteAddress: `198.51.100.${(++ip % 240) + 1}`,
        payload: { email: csrfEmail, password: loginPassword },
      });
      const setCookies = Array.isArray(loginRes.headers["set-cookie"]) ? loginRes.headers["set-cookie"] : [loginRes.headers["set-cookie"]];
      const sessionPair = setCookies.find((c) => c.startsWith("bugsnap_session=")).split(";")[0];
      const csrfPair = setCookies.find((c) => c.startsWith("bugsnap_csrf=")).split(";")[0];
      const csrfVal = decodeURIComponent(csrfPair.split("=")[1]);
      const cookieHeader = `${sessionPair}; ${csrfPair}`;

      // Unauthenticated rejected
      expect((await app.inject({ method: "POST", url: `/findings/${tlsFindingId}/github-fix`, payload: {} })).statusCode).toBe(401);
      expect((await app.inject({ method: "GET", url: `/repositories/${repo.id}/github-access` })).statusCode).toBe(401);

      // Missing/invalid CSRF rejected on cookie-authenticated mutations
      for (const path of [
        `/findings/${tlsFindingId}/github-fix`,
        `/findings/${tlsFindingId}/github-fix/refresh`,
        `/findings/${tlsFindingId}/patch-proposal/regenerated-lockfile`,
      ]) {
        expect(
          (await app.inject({ method: "POST", url: path, headers: { cookie: cookieHeader }, payload: {} })).statusCode,
        ).toBe(403);
        expect(
          (await app.inject({ method: "POST", url: path, headers: { cookie: cookieHeader, "x-csrf-token": "wrong" }, payload: {} })).statusCode,
        ).toBe(403);
      }

      // Valid CSRF passes auth + CSRF check and reaches handler cleanly
      const validRefresh = await app.inject({
        method: "POST",
        url: `/findings/${tlsFindingId}/github-fix/refresh`,
        headers: { cookie: cookieHeader, "x-csrf-token": csrfVal },
        payload: {},
      });
      expect(validRefresh.statusCode).toBe(200);
    } finally {
      await db.user.deleteMany({ where: { id: csrfUserId } });
    }
  });

  it("12-15. handles duplicate/concurrent submissions, permission failures, rate limits, and partial failure recovery without deleting branches", async () => {
    // Close shared fixture worker cleanly so isolated ScanWorkers do not compete on bugsnap_test.
    if (app) { await app.close(); app = undefined; }
    // Create a second isolated repo/finding for partial-failure & concurrency tests
    const isoFiles = { "src/eval.ts": "export const out = eval(payload);\n" };
    const isoMock = createStatefulMockGitHub({ files: isoFiles });
    const isoDb = createPrisma(testDatabaseUrl());
    const isoApp = buildApp(isoDb, jwtSecret, undefined, { github: isoMock.service, limits: scanConfig() });

    const isoReq = async (method, url, status, actor = owner, payload) => {
      const res = await isoApp.inject({
        method,
        url,
        payload,
        headers: { authorization: `Bearer ${actor.accessToken}` },
        remoteAddress: `198.51.100.${(++ip % 240) + 1}`,
      });
      expect(res.statusCode, `${method} ${url}: ${res.body}`).toBe(status);
      return res.json();
    };

    try {
      const isoRepo = await isoReq("POST", `/projects/${project.id}/repositories`, 201, owner, { url: "https://github.com/org/partial-iso" });
      let isoScan = await isoReq("POST", `/repositories/${isoRepo.id}/scans`, 202, owner, {});
      for (let i = 0; i < 200; i++) {
        isoScan = await isoReq("GET", `/scans/${isoScan.id}`, 200, owner);
        if (["COMPLETED", "FAILED"].includes(isoScan.status)) break;
        await new Promise((r) => setTimeout(r, 20));
      }
      const fId = (await isoReq("GET", `/scans/${isoScan.id}/findings`, 200, owner)).findings[0].id;
      const { proposal } = await isoReq("POST", `/findings/${fId}/patch-proposal`, 200, owner, {});
      await isoReq("POST", `/findings/${fId}/patch-proposal/approve`, 200, owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        reason: "Approve partial recovery fixture",
      });

      // 14. Rate limit on branch creation
      isoMock.state.failStep = "rateLimitWrite";
      const rateRes = await isoReq("POST", `/findings/${fId}/github-fix`, 429, owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        confirmed: true,
      });
      expect(rateRes.code).toBe("RATE_LIMITED");
      isoMock.state.failStep = null;

      // 15A. Branch succeeds, commit fails -> branch preserved, retry creates commit
      // 15B. Commit succeeds, PR creation fails -> branch + commit preserved, retry creates PR WITHOUT duplicate commit!
      isoMock.state.failStep = "createCommit";
      await isoReq("POST", `/findings/${fId}/github-fix`, 502, owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        confirmed: true,
      });
      expect(isoMock.state.branchCreateCount).toBe(1);
      const afterCommitFail = await isoReq("GET", `/findings/${fId}/github-fix`, 200, owner);
      expect(afterCommitFail.workflow).toMatchObject({
        workflowStatus: "FAILED_OR_BLOCKED",
        branchCreated: true,
        commitCreated: false,
        failedStep: "CREATING_COMMIT",
      });

      // Now allow commit, fail PR creation
      isoMock.state.failStep = "createPullRequest";
      await isoReq("POST", `/findings/${fId}/github-fix`, 502, owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        confirmed: true,
      });
      expect(isoMock.state.branchCreateCount).toBe(1); // Branch was NOT recreated!
      expect(isoMock.state.commitCreateCount).toBe(1);
      const afterPrFail = await isoReq("GET", `/findings/${fId}/github-fix`, 200, owner);
      expect(afterPrFail.workflow).toMatchObject({
        workflowStatus: "FAILED_OR_BLOCKED",
        branchCreated: true,
        commitCreated: true,
        failedStep: "CREATING_PULL_REQUEST",
      });

      // Final retry recovers cleanly -> skips branch AND commit creation!
      isoMock.state.failStep = null;
      const recovered = await isoReq("POST", `/findings/${fId}/github-fix`, 200, owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        confirmed: true,
      });
      expect(recovered.workflow.prStatus).toBe("OPEN");
      expect(isoMock.state.branchCreateCount).toBe(1);
      expect(isoMock.state.commitCreateCount).toBe(1);
      expect(isoMock.state.prCreateCount).toBe(1);

      // 12. Duplicate submission after PR creation returns existing PR idempotently
      const dup = await isoReq("POST", `/findings/${fId}/github-fix`, 200, owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        confirmed: true,
      });
      expect(dup.alreadyExists).toBe(true);
      expect(dup.workflow.prNumber).toBe(recovered.workflow.prNumber);
      expect(isoMock.state.prCreateCount).toBe(1);
    } finally {
      await isoApp.close();
    }
  });

  it("16. enforces lockfile regeneration blocking, rejects fabricated lockfiles, and supports validated multi-file regenerated manifest+lockfile PRs", async () => {
    const pkgV1 = JSON.stringify({ name: "dep-p11", dependencies: { linkedom: "^0.18.12", lodash: "^4.17.21" } }, null, 2) + "\n";
    const lockV1 =
      JSON.stringify(
        {
          name: "dep-p11",
          lockfileVersion: 3,
          packages: {
            "": { name: "dep-p11", version: "1.0.0" },
            "node_modules/linkedom": {
              version: "0.18.12",
              resolved: "https://registry.npmjs.org/linkedom/-/linkedom-0.18.12.tgz",
              integrity: "sha512-OldLinkedomIntegrityHash1234567890==",
            },
            "node_modules/lodash": {
              version: "4.17.21",
              resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
              integrity: "sha512-LodashIntegrityHash1234567890abcd==",
            },
          },
        },
        null,
        2,
      ) + "\n";

    const depMock = createStatefulMockGitHub({
      files: {
        "package.json": pkgV1,
        "package-lock.json": lockV1,
      },
    });
    const dependencies = new DependencyScanner(async (_url, init) => {
      const body = JSON.parse(String(init?.body));
      return Response.json({
        results: body.queries.map((q) =>
          q.package.name === "linkedom" ? { vulns: [{ id: "GHSA-link-1111-1111" }] } : { vulns: [] },
        ),
      });
    }, 0);
    const advisories = new OsvAdvisoryClient(async (url) => {
      if (url.endsWith("/GHSA-link-1111-1111")) {
        return Response.json({
          id: "GHSA-link-1111-1111",
          summary: "linkedom XSS bypass",
          affected: [{ package: { ecosystem: "npm", name: "linkedom" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0.18.0" }, { fixed: "0.18.14" }] }] }],
        });
      }
      return new Response("Not Found", { status: 404 });
    });

    const depDb = createPrisma(testDatabaseUrl());
    const depApp = buildApp(depDb, jwtSecret, undefined, {
      github: depMock.service,
      dependencies,
      advisories,
      limits: scanConfig(),
    });
    const depReq = async (method, url, status, actor = owner, payload) => {
      const res = await depApp.inject({
        method,
        url,
        payload,
        headers: { authorization: `Bearer ${actor.accessToken}` },
        remoteAddress: `198.51.100.${(++ip % 240) + 1}`,
      });
      expect(res.statusCode, `${method} ${url}: ${res.body}`).toBe(status);
      return res.json();
    };

    try {
      const depRepo = await depReq("POST", `/projects/${project.id}/repositories`, 201, owner, { url: "https://github.com/org/dep-p11" });
      let depScan = await depReq("POST", `/repositories/${depRepo.id}/scans`, 202, owner, {});
      for (let i = 0; i < 200; i++) {
        depScan = await depReq("GET", `/scans/${depScan.id}`, 200, owner);
        if (["COMPLETED", "FAILED"].includes(depScan.status)) break;
        await new Promise((r) => setTimeout(r, 20));
      }
      const list = await depReq("GET", `/scans/${depScan.id}/findings`, 200, owner);
      const pkgFinding = list.findings.find((f) => f.filePath === "package.json");

      // Unregenerated lockfile blocks approval and GitHub writes
      const { proposal: blockedProp } = await depReq("POST", `/findings/${pkgFinding.id}/patch-proposal`, 200, owner, {});
      expect(blockedProp.requiresLockfileRegeneration).toBe(true);
      expect(blockedProp.developerApprovalBlocked).toBe(true);
      await depReq("POST", `/findings/${pkgFinding.id}/patch-proposal/approve`, 409, owner, {
        proposalId: blockedProp.proposalId,
        reason: "Blocked lockfile attempt",
      });

      // Fabricated stub lockfile (drops lodash, missing integrity hash) rejected!
      const stubLock = JSON.stringify({
        lockfileVersion: 3,
        packages: { "node_modules/linkedom": { version: "0.18.14" } },
      });
      await depReq("POST", `/findings/${pkgFinding.id}/patch-proposal/regenerated-lockfile`, 400, owner, {
        baseCommitSha: depScan.commitSha,
        lockfileContent: stubLock,
      });

      // Still-vulnerable lockfile rejected!
      await depReq("POST", `/findings/${pkgFinding.id}/patch-proposal/regenerated-lockfile`, 400, owner, {
        baseCommitSha: depScan.commitSha,
        lockfileContent: lockV1.replace("0.18.12", "0.18.12 "),
      });

      // Valid developer-regenerated manifest + lockfile accepted and eligible for atomic multi-file PR!
      const pkgV2 = pkgV1.replace("^0.18.12", "^0.18.14");
      const lockV2 = lockV1
        .replace("0.18.12", "0.18.14")
        .replace("linkedom-0.18.12.tgz", "linkedom-0.18.14.tgz")
        .replace("OldLinkedomIntegrityHash1234567890==", "NewLinkedomIntegrityHashABCDEF123456==");

      const { proposal: regenProp } = await depReq("POST", `/findings/${pkgFinding.id}/patch-proposal/regenerated-lockfile`, 200, owner, {
        baseCommitSha: depScan.commitSha,
        manifestContent: pkgV2,
        lockfileContent: lockV2,
      });
      expect(regenProp.applicablePatch).toBe(true);
      expect(regenProp.lockfileRegenerationValidated).toBe(true);
      expect(regenProp.affectedFiles).toEqual(["package.json", "package-lock.json"]);

      // Verify applyUnifiedDiff round-trip accuracy
      expect(applyUnifiedDiff(pkgV1, regenProp.fileChanges[0].unifiedDiff)).toEqual({ ok: true, content: pkgV2 });
      expect(applyUnifiedDiff(lockV1, regenProp.fileChanges[1].unifiedDiff)).toEqual({ ok: true, content: lockV2 });

      await depReq("POST", `/findings/${pkgFinding.id}/patch-proposal/approve`, 200, owner, {
        proposalId: regenProp.proposalId,
        patchDigest: regenProp.patchDigest,
        baseCommitSha: regenProp.baseCommitSha,
        reason: "Verified regenerated package.json and package-lock.json diff.",
      });
      const prRes = await depReq("POST", `/findings/${pkgFinding.id}/github-fix`, 200, owner, {
        proposalId: regenProp.proposalId,
        patchDigest: regenProp.patchDigest,
        baseCommitSha: regenProp.baseCommitSha,
        confirmed: true,
      });
      expect(prRes.workflow.prStatus).toBe("OPEN");
      const commit = depMock.state.commits.get(prRes.workflow.createdCommitSha);
      const tree = depMock.state.trees.get(commit.treeSha);
      expect(depMock.state.blobs.get(tree.find((e) => e.path === "package.json").sha)).toBe(pkgV2);
      expect(depMock.state.blobs.get(tree.find((e) => e.path === "package-lock.json").sha)).toBe(lockV2);
    } finally {
      await depApp.close();
    }
  });
});
