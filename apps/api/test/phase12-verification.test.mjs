import { createHash, randomBytes, randomUUID } from "node:crypto";
import { buildApp } from "../src/app.ts";
import { createPrisma } from "../src/lib/prisma.ts";
import { testDatabaseUrl } from "./database-url.mjs";
import { GithubService } from "../src/repositories/github.ts";
import { DependencyScanner } from "../src/repositories/dependencies.ts";
import { OsvAdvisoryClient } from "../src/repositories/osv-advisories.ts";
import { scanConfig } from "../src/repositories/config.ts";
import { applyUnifiedDiff } from "../src/repositories/patch-proposals.ts";

function sha1Hex(text) {
  return createHash("sha1").update(text, "utf8").digest("hex");
}

function createPhase12MockGitHub(options = {}) {
  const tokenSecret = options.token ?? ("ghp_" + "P12M0ckWriteT0kenSecret1234567890");
  const baseBranch = options.baseBranch ?? "main";
  const baseCommitSha = options.baseCommitSha ?? "1".repeat(40);
  const initialFiles = options.files ?? {
    "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: false };\n",
    "src/other.ts": "export const healthy = true;\n",
  };

  const blobs = new Map();
  const trees = new Map();
  const commits = new Map();
  const refs = new Map();
  const pulls = [];
  const calls = [];

  function registerCommit(commitSha, filesMap, parents = [], opts = {}) {
    const entries = Object.entries(filesMap).map(([path, content]) => {
      const bSha = sha1Hex(`blob:${commitSha}:${path}:${content}`);
      blobs.set(bSha, content);
      return { path, type: "blob", mode: "100644", size: Buffer.byteLength(content, "utf8"), sha: bSha };
    });
    const tSha = sha1Hex(`tree:${commitSha}:${entries.map((e) => `${e.path}:${e.sha}`).join("|")}`);
    trees.set(tSha, { truncated: Boolean(opts.truncated), entries });
    commits.set(commitSha, {
      sha: commitSha,
      treeSha: tSha,
      message: opts.message ?? `Commit ${commitSha.slice(0, 8)}`,
      parents,
    });
    return { commitSha, treeSha: tSha, entries };
  }

  registerCommit(baseCommitSha, initialFiles, [], { message: "Initial commit" });
  refs.set(baseBranch, baseCommitSha);

  const state = {
    mode: "AUTHORIZED",
    failCommitTree: new Set(),
    tokenSecret,
    baseBranch,
    refs,
    commits,
    trees,
    blobs,
    pulls,
    calls,
    registerCommit,
  };

  const service = new GithubService(async (url, init = {}) => {
    const method = (init.method ?? "GET").toUpperCase();
    const u = new URL(url);
    const path = u.pathname + u.search;
    const body = init.body ? JSON.parse(String(init.body)) : null;
    calls.push({ method, path, body });

    if (method === "DELETE" && path.includes("/git/refs/")) {
      throw new Error("SECURITY VIOLATION: Must never delete remote branches.");
    }
    if (method === "PUT" && path.includes("/pulls/") && path.endsWith("/merge")) {
      throw new Error("SECURITY VIOLATION: Must never auto-merge pull requests.");
    }
    if (method === "PATCH" && (path.endsWith(`/git/refs/heads/${baseBranch}`) || path.endsWith("/git/refs/heads/main"))) {
      throw new Error("SECURITY VIOLATION: Must never push directly to main.");
    }

    if (state.mode === "EXPIRED") {
      return Response.json({ message: `Bad credentials ${tokenSecret}` }, { status: 401 });
    }

    if (/^\/repos\/[^/]+\/[^/]+$/.test(u.pathname) && method === "GET") {
      return new Response(
        JSON.stringify({
          private: false,
          visibility: "public",
          default_branch: baseBranch,
          description: "Phase 12 mock repository",
          language: "TypeScript",
          permissions: { pull: true, push: true, admin: false },
        }),
        { status: 200, headers: { "content-type": "application/json", "x-oauth-scopes": "repo" } },
      );
    }

    if (u.pathname.endsWith(`/branches/${baseBranch}/protection`) && method === "GET") {
      return Response.json({ required_pull_request_reviews: { required_approving_review_count: 1 } });
    }
    if (u.pathname.endsWith(`/rules/branches/${baseBranch}`) && method === "GET") {
      return Response.json([]);
    }
    if (u.pathname.includes("/branches/") && method === "GET") {
      const bName = decodeURIComponent(u.pathname.split("/branches/").at(-1));
      const sha = refs.get(bName);
      if (!sha) return Response.json({ message: "Not Found" }, { status: 404 });
      const c = commits.get(sha);
      return Response.json({ name: bName, protected: false, commit: { sha, commit: { tree: { sha: c?.treeSha } } } });
    }
    if (u.pathname.includes("/commits/") && method === "GET") {
      const refName = decodeURIComponent(u.pathname.split("/commits/").at(-1));
      const sha = refs.get(refName) ?? refName;
      const c = commits.get(sha);
      if (!c) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json({ sha: c.sha, commit: { tree: { sha: c.treeSha } } });
    }
    if (u.pathname.includes("/git/trees/") && method === "GET") {
      const target = u.pathname.split("/git/trees/").at(-1);
      if (state.failCommitTree.has(target)) {
        return Response.json({ message: "Upstream tree error" }, { status: 502 });
      }
      let tSha = target;
      if (commits.has(target)) tSha = commits.get(target).treeSha;
      const t = trees.get(tSha);
      if (!t) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json({ truncated: t.truncated, tree: t.entries });
    }
    if (u.pathname.includes("/git/blobs/") && method === "GET") {
      const sha = u.pathname.split("/git/blobs/").at(-1);
      const content = blobs.get(sha);
      if (content === undefined) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json({ encoding: "base64", content: Buffer.from(content, "utf8").toString("base64") });
    }
    if (u.pathname.includes("/git/ref/heads/") && method === "GET") {
      const bName = decodeURIComponent(u.pathname.split("/git/ref/heads/").at(-1));
      const sha = refs.get(bName);
      if (!sha) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json({ ref: `refs/heads/${bName}`, object: { sha } });
    }
    if (u.pathname.includes("/git/commits/") && method === "GET") {
      const sha = u.pathname.split("/git/commits/").at(-1);
      const c = commits.get(sha);
      if (!c) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json({ sha: c.sha, tree: { sha: c.treeSha }, message: c.message, parents: c.parents.map((p) => ({ sha: p })) });
    }
    if (u.pathname.endsWith("/git/refs") && method === "POST") {
      const bName = String(body.ref ?? "").replace(/^refs\/heads\//, "");
      if (refs.has(bName)) return Response.json({ message: "Reference already exists" }, { status: 422 });
      refs.set(bName, body.sha);
      return Response.json({ ref: body.ref, object: { sha: body.sha } }, { status: 201 });
    }
    if (u.pathname.endsWith("/git/blobs") && method === "POST") {
      const content = Buffer.from(body.content, "base64").toString("utf8");
      const sha = sha1Hex(`blob:${Date.now()}:${Math.random()}:${content}`);
      blobs.set(sha, content);
      return Response.json({ sha }, { status: 201 });
    }
    if (u.pathname.endsWith("/git/trees") && method === "POST") {
      const prev = trees.get(body.base_tree)?.entries ?? [];
      const entries = [...prev];
      for (const item of body.tree ?? []) {
        const idx = entries.findIndex((e) => e.path === item.path);
        const nextEntry = {
          path: item.path,
          type: "blob",
          mode: item.mode ?? "100644",
          size: Buffer.byteLength(blobs.get(item.sha) ?? "", "utf8"),
          sha: item.sha,
        };
        if (idx >= 0) entries[idx] = nextEntry;
        else entries.push(nextEntry);
      }
      const treeSha = sha1Hex(`tree:${Date.now()}:${entries.map((e) => `${e.path}:${e.sha}`).join("|")}`);
      trees.set(treeSha, { truncated: false, entries });
      return Response.json({ sha: treeSha }, { status: 201 });
    }
    if (u.pathname.endsWith("/git/commits") && method === "POST") {
      const commitSha = sha1Hex(`commit:${Date.now()}:${Math.random()}:${body.tree}`);
      commits.set(commitSha, { sha: commitSha, treeSha: body.tree, message: body.message, parents: body.parents ?? [] });
      return Response.json({ sha: commitSha }, { status: 201 });
    }
    if (u.pathname.includes("/git/refs/heads/") && method === "PATCH") {
      const bName = decodeURIComponent(u.pathname.split("/git/refs/heads/").at(-1));
      refs.set(bName, body.sha);
      return Response.json({ ref: `refs/heads/${bName}`, object: { sha: body.sha } });
    }
    if (u.pathname.endsWith("/pulls") && method === "GET") {
      const head = u.searchParams.get("head");
      const base = u.searchParams.get("base");
      return Response.json(pulls.filter((p) => (!head || p.headFull === head) && (!base || p.base.ref === base)));
    }
    if (u.pathname.endsWith("/pulls") && method === "POST") {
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
      return Response.json(pr, { status: 201 });
    }
    if (/\/pulls\/\d+$/.test(u.pathname) && method === "GET") {
      const num = Number(u.pathname.split("/").at(-1));
      const pr = pulls.find((p) => p.number === num);
      if (!pr) return Response.json({ message: "Not Found" }, { status: 404 });
      return Response.json(pr);
    }
    return Response.json({ message: "Unhandled route" }, { status: 404 });
  }, tokenSecret);

  return { service, state };
}

function createPhase12MockOsv(options = {}) {
  const mode = { value: options.mode ?? "OK", extraVulnAtFixed: false };
  const fetcher = async (url, init = {}) => {
    const u = String(url);
    if (u === "https://api.osv.dev/v1/querybatch") {
      if (mode.value === "FAIL_503") {
        return Response.json({ message: "Service unavailable" }, { status: 503 });
      }
      const body = JSON.parse(String(init.body ?? "{}"));
      const results = (body.queries ?? []).map((q) => {
        const name = q?.package?.name;
        const ver = q?.version;
        if (name === "linkedom" && ver === "0.18.12") {
          return { vulns: [{ id: "GHSA-linkedom-01812" }] };
        }
        if (name === "linkedom" && ver === "0.19.0" && mode.extraVulnAtFixed) {
          return { vulns: [{ id: "GHSA-linkedom-new-0190" }] };
        }
        return { vulns: [] };
      });
      return Response.json({ results });
    }
    if (u.startsWith("https://api.osv.dev/v1/vulns/")) {
      const advId = u.split("/").at(-1);
      if (mode.value === "FAIL_VULNS") return Response.json({ message: "Down" }, { status: 503 });
      if (advId === "GHSA-linkedom-01812") {
        return Response.json({
          id: "GHSA-linkedom-01812",
          summary: "Prototype pollution in linkedom",
          database_specific: { severity: "HIGH" },
          affected: [
            {
              package: { ecosystem: "npm", name: "linkedom" },
              ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "0.18.14" }] }],
              versions: ["0.18.12"],
            },
          ],
        });
      }
      if (advId === "GHSA-linkedom-new-0190") {
        return Response.json({
          id: "GHSA-linkedom-new-0190",
          summary: "New advisory in linkedom 0.19.0",
          database_specific: { severity: "MEDIUM" },
          affected: [
            {
              package: { ecosystem: "npm", name: "linkedom" },
              ranges: [{ type: "SEMVER", events: [{ introduced: "0.19.0" }, { fixed: "0.19.2" }] }],
              versions: ["0.19.0"],
            },
          ],
        });
      }
      return Response.json({ message: "Not Found" }, { status: 404 });
    }
    return Response.json({ message: "Unhandled OSV URL" }, { status: 404 });
  };
  return {
    mode,
    scanner: new DependencyScanner(fetcher, 0),
    advisories: new OsvAdvisoryClient(fetcher),
  };
}

async function waitForScan(app, scanId, token, timeoutMs = 10_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await app.inject({
      method: "GET",
      url: `/scans/${scanId}`,
      headers: { authorization: `Bearer ${token}` },
      remoteAddress: "198.51.100.250",
    });
    const scan = res.json();
    if (["COMPLETED", "FAILED", "CANCELLED"].includes(scan.status)) return scan;
    await new Promise((r) => setTimeout(r, 30));
  }
  throw new Error(`Timed out waiting for scan ${scanId}`);
}

async function waitForVerificationScan(app, findingId, token, expectedScanStatuses = ["COMPLETED", "FAILED"], timeoutMs = 10_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await app.inject({
      method: "GET",
      url: `/findings/${findingId}/verification`,
      headers: { authorization: `Bearer ${token}` },
      remoteAddress: "198.51.100.251",
    });
    const data = res.json();
    const st = data.verification?.verificationScan?.status;
    if (st && expectedScanStatuses.includes(st)) return data.verification;
    await new Promise((r) => setTimeout(r, 35));
  }
  throw new Error(`Timed out waiting for verification scan on finding ${findingId}`);
}

describe("Phase 12: Automatic Post-Merge Rescan, Fix Verification & Issue Closure", () => {
  const db = createPrisma(testDatabaseUrl());
  const run = randomUUID();
  const sharedJwtSecret = randomBytes(32).toString("hex");
  const createdWorkspaceIds = [];
  const createdUserIds = [];
  let ip = 10;

  function makeApp(mockGh, mockOsv, limitsOverride, jwtSecret = sharedJwtSecret) {
    return buildApp(db, jwtSecret, undefined, {
      github: mockGh.service,
      dependencies: mockOsv?.scanner ?? new DependencyScanner(async () => Response.json({ results: [] }), 0),
      advisories: mockOsv?.advisories ?? new OsvAdvisoryClient(async () => Response.json({}, { status: 404 })),
      limits: { ...scanConfig(), ...limitsOverride },
    });
  }

  async function req(app, method, url, expectedStatus, actor = null, payload = undefined, headers = {}) {
    const res = await app.inject({
      method,
      url,
      payload,
      headers: {
        ...(actor?.accessToken ? { authorization: `Bearer ${actor.accessToken}` } : {}),
        ...headers,
      },
      remoteAddress: `198.51.100.${(++ip % 220) + 1}`,
    });
    expect(res.statusCode, `${method} ${url} -> ${res.statusCode}: ${res.body}`).toBe(expectedStatus);
    return res.json();
  }

  async function setupWorkspaceAndRepo(app, prefix, ownerHeaders, mockGh) {
    const oEmail = `${prefix}-owner-${run}@example.test`;
    const mEmail = `${prefix}-member-${run}@example.test`;
    const owner = await req(app, "POST", "/auth/register", 201, null, { email: oEmail, password: randomBytes(16).toString("hex") });
    const member = await req(app, "POST", "/auth/register", 201, null, { email: mEmail, password: randomBytes(16).toString("hex") });
    createdUserIds.push(owner.user.id, member.user.id);
    const { workspace } = await req(app, "POST", "/workspaces", 201, owner, { name: `${prefix} WS`, slug: `${prefix}-${run}` });
    createdWorkspaceIds.push(workspace.id);
    await req(app, "POST", `/workspaces/${workspace.id}/members`, 201, owner, { email: mEmail, role: "MEMBER" });
    const project = await req(app, "POST", "/projects", 201, owner, { workspaceId: workspace.id, name: `${prefix} Proj`, slug: "proj" });
    const repo = await req(app, "POST", `/projects/${project.id}/repositories`, 201, owner, { url: "https://github.com/org/repo" });
    const scanInit = await req(app, "POST", `/repositories/${repo.id}/scans`, 202, owner, {});
    const scan = await waitForScan(app, scanInit.id, owner.accessToken);
    expect(scan.status).toBe("COMPLETED");
    const findingsRes = await req(app, "GET", `/scans/${scan.id}/findings`, 200, owner);
    return { owner, member, workspace, project, repo, scan, findings: findingsRes.findings, mockGh };
  }

  afterAll(async () => {
    if (createdWorkspaceIds.length) {
      await db.workspace.deleteMany({ where: { id: { in: createdWorkspaceIds } } });
    }
    if (createdUserIds.length) {
      await db.user.deleteMany({ where: { id: { in: createdUserIds } } });
    }
    await db.$disconnect();
  });

  it("1-6, 15, 16, 20, 21. completes full lifecycle: PR merge handoff -> commit-pinned verification -> preserves classification -> bug report closure rules -> persistence & restart durability", async () => {
    const commit1 = "1".repeat(40);
    const files1 = {
      "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: false };\n",
      "src/keep.ts": "export const ok = true;\n",
    };
    const mockGh = createPhase12MockGitHub({ baseCommitSha: commit1, files: files1 });
    const mockOsv = createPhase12MockOsv();
    const app1 = makeApp(mockGh, mockOsv);

    try {
      const ctx = await setupWorkspaceAndRepo(app1, "p12-e2e", {}, mockGh);
      const finding = ctx.findings.find((f) => f.ruleId === "TLS-VERIFY-DISABLED");
      expect(finding).toBeTruthy();

      // Classify as CONFIRMED (Phase 12 MUST preserve CONFIRMED even after verified fixed!)
      await req(app1, "POST", `/findings/${finding.id}/review`, 200, ctx.owner, {
        classification: "CONFIRMED",
        reason: "Verified reachable TLS bypass in config.",
      });
      const linkedReport = await req(app1, "POST", `/findings/${finding.id}/create-report`, 201, ctx.owner, { reviewed: true });
      expect(linkedReport.status).toBe("OPEN");

      // Disable autoVerify initially to verify manual policy vs auto policy (Test 2)
      await req(app1, "PUT", `/repositories/${ctx.repo.id}/verification-policy`, 200, ctx.owner, {
        autoVerifyOnMerge: false,
        autoCloseLinkedReports: false,
        reason: "Test manual verification mode first",
      });

      // Generate, approve & create GitHub PR
      const { proposal } = await req(app1, "POST", `/findings/${finding.id}/patch-proposal`, 200, ctx.owner, {});
      expect(proposal.applicablePatch).toBe(true);
      await req(app1, "POST", `/findings/${finding.id}/patch-proposal/approve`, 200, ctx.owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        reason: "Reviewed safe TLS patch diff.",
      });
      const prCreated = await req(app1, "POST", `/findings/${finding.id}/github-fix`, 200, ctx.owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        confirmed: true,
      });
      const prNum = prCreated.workflow.prNumber;
      expect(prCreated.workflow.prStatus).toBe("OPEN");

      // Simulate PR merge at commit2 (applying the patched tls.ts) AND move main head later to commit3
      // to verify branch-ahead isolation (Test 4)!
      const applied = applyUnifiedDiff(files1["src/tls.ts"], proposal.unifiedDiff);
      expect(applied.ok).toBe(true);
      const mergeCommitSha = "2".repeat(40);
      mockGh.state.registerCommit(mergeCommitSha, {
        "src/tls.ts": applied.content,
        "src/keep.ts": "export const ok = true;\n",
      }, [commit1], { message: `Merge PR #${prNum}` });
      const laterHeadSha = "3".repeat(40);
      // Even if a later unrelated commit on main broke src/tls.ts again, commit-pinned verification MUST inspect mergeCommitSha!
      mockGh.state.registerCommit(laterHeadSha, {
        "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: false };\n",
        "src/keep.ts": "export const ok = true;\n",
      }, [mergeCommitSha], { message: "Later unrelated revert" });
      mockGh.state.refs.set("main", laterHeadSha);

      const pr = mockGh.state.pulls[0];
      pr.state = "closed";
      pr.merged = true;
      pr.merged_at = new Date().toISOString();
      pr.merge_commit_sha = mergeCommitSha;

      // Sync PR -> manual mode => VERIFICATION_PENDING, no scan auto-enqueued (Test 1 & 2)
      const refreshRes = await req(app1, "POST", `/findings/${finding.id}/github-fix/refresh`, 200, ctx.owner, {});
      expect(refreshRes.workflow.merged).toBe(true);
      expect(refreshRes.workflow.mergeCommitSha).toBe(mergeCommitSha);
      expect(refreshRes.workflow.workflowStatus).toBe("VERIFICATION_PENDING");
      expect(refreshRes.autoVerificationTriggered).toBe(false);
      expect(refreshRes.verificationScanId).toBeNull();

      // Trigger manual Verify Fix -> enqueues commit-pinned scan, deduplicates concurrent calls (Test 3 & 4)
      const [vRes1, vRes2] = await Promise.all([
        app1.inject({
          method: "POST",
          url: `/findings/${finding.id}/verify-fix`,
          headers: { authorization: `Bearer ${ctx.owner.accessToken}` },
          payload: {},
          remoteAddress: "198.51.100.239",
        }),
        app1.inject({
          method: "POST",
          url: `/findings/${finding.id}/verify-fix`,
          headers: { authorization: `Bearer ${ctx.owner.accessToken}` },
          payload: {},
          remoteAddress: "198.51.100.240",
        }),
      ]);
      const vPair = [
        { statusCode: vRes1.statusCode, body: vRes1.json() },
        { statusCode: vRes2.statusCode, body: vRes2.json() },
      ].sort((a, b) => a.statusCode - b.statusCode);
      expect(vPair.map((entry) => entry.statusCode)).toEqual([200, 202]);
      expect(vPair[0].body.deduplicated).toBe(true);
      expect(vPair[0].body.enqueued).toBe(false);
      expect(vPair[1].body.enqueued).toBe(true);
      expect(vPair[0].body.verificationScanId).toBe(vPair[1].body.verificationScanId);

      const verified = await waitForVerificationScan(app1, finding.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(verified.resultStatus).toBe("VERIFIED_DETECTOR_FIX");
      expect(verified.verificationScan.commitSha).toBe(mergeCommitSha);
      expect(verified.verificationScan.branchHeadSha).toBe(laterHeadSha);
      expect(verified.verificationScan.branchAdvanced).toBe(true);
      expect(verified.originalClassification).toBe("CONFIRMED");
      expect(verified.originalFindingStatus, JSON.stringify({
        scan: verified.verificationScan,
        report: verified.linkedReport,
        evidence: verified.verificationEvidence,
        limitations: verified.remainingLimitations,
      })).toBe("RESOLVED");
      // autoCloseLinkedReports=false and no consent -> BugReport moves to RESOLVED (NOT CLOSED!) (Test 15)
      expect(verified.linkedReport.status).toBe("RESOLVED");

      // Check preserved classification on finding endpoint & scan comparison (Test 16 & 21)
      const detailAfter = await req(app1, "GET", `/findings/${finding.id}`, 200, ctx.owner);
      expect(detailAfter.classification).toBe("CONFIRMED");
      expect(detailAfter.status).toBe("RESOLVED");
      expect(detailAfter.lifecycle.stage).toBe("VERIFIED_DETECTOR_FIX");

      const compare = await req(
        app1,
        "GET",
        `/repositories/${ctx.repo.id}/compare?from=${ctx.scan.id}&to=${verified.verificationScan.id}`,
        200,
        ctx.owner,
      );
      expect(compare.verificationSummary).toMatchObject({
        originalFindings: 1,
        currentFindings: 0,
        verifiedDetectorFixes: 1,
        persistingFindings: 0,
        newFindings: 0,
        regressedFindings: 0,
        inconclusiveFindings: 0,
      });

      const vReport = await req(app1, "GET", `/findings/${finding.id}/verification/report`, 200, ctx.owner);
      expect(vReport.report.markdown).toContain("VERIFIED_DETECTOR_FIX");
      expect(vReport.report.markdown).toContain(mergeCommitSha);
      expect(vReport.report.markdown).not.toContain(mockGh.state.tokenSecret);

      // Restart durability (Test 20): close app1 and open app2 against the SAME Postgres database
      await app1.close();
      const app2 = makeApp(mockGh, mockOsv);
      try {
        const afterRestart = await req(app2, "GET", `/findings/${finding.id}/verification`, 200, ctx.owner);
        expect(afterRestart.verification.resultStatus).toBe("VERIFIED_DETECTOR_FIX");
        expect(afterRestart.verification.verificationScan.id).toBe(verified.verificationScan.id);

        // Now test regression (Test 14): run scan at laterHeadSha where TLS bug was reintroduced
        const s3Init = await req(app2, "POST", `/repositories/${ctx.repo.id}/scans`, 202, ctx.owner, {});
        const s3 = await waitForScan(app2, s3Init.id, ctx.owner.accessToken);
        expect(s3.commitSha).toBe(laterHeadSha);

        const afterRegress = await req(app2, "GET", `/findings/${finding.id}/verification`, 200, ctx.owner);
        expect(afterRegress.verification.resultStatus).toBe("FINDING_REGRESSED");
        expect(afterRegress.verification.regressionDetected).toBe(true);
        expect(afterRegress.verification.linkedReport.status).toBe("OPEN");

        const regReport = await req(app2, "GET", `/reports/${linkedReport.id}`, 200, ctx.owner);
        expect(regReport.status).toBe("OPEN");
        expect(regReport.resolutionNotes).toContain("reopened");

        // History retains ALL audits cleanly
        const hist = await req(app2, "GET", `/findings/${finding.id}/history`, 200, ctx.owner);
        const actions = hist.audits.map((a) => a.action);
        expect(actions).toContain("FIX_VERIFICATION");
        expect(actions).toContain("FIX_REGRESSED");
      } finally {
        await app2.close();
      }
    } finally {
      await app1.close().catch(() => {});
    }
  });

  it("2, 6, 7, 8, 9, 15. auto-schedules on merge, detects persisting findings, flags incomplete coverage/deleted files/disabled rules/changed semantics as inconclusive, and honors auto-close consent", async () => {
    const commit1 = "4".repeat(40);
    const mockGh = createPhase12MockGitHub({
      baseCommitSha: commit1,
      files: {
        "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: false };\n",
        "src/cmd.ts": "import { exec } from 'node:child_process';\nexec(req.body.cmd);\n",
      },
    });
    const app = makeApp(mockGh, createPhase12MockOsv());
    try {
      const ctx = await setupWorkspaceAndRepo(app, "p12-inc", {}, mockGh);
      const tlsF = ctx.findings.find((f) => f.ruleId === "TLS-VERIFY-DISABLED");

      // Approve patch WITH closeLinkedReport consent + link BugReport
      const linkedRep = await req(app, "POST", `/findings/${tlsF.id}/create-report`, 201, ctx.owner, { reviewed: true });
      const { proposal } = await req(app, "POST", `/findings/${tlsF.id}/patch-proposal`, 200, ctx.owner, {});
      await req(app, "POST", `/findings/${tlsF.id}/patch-proposal/approve`, 200, ctx.owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        reason: "Approved with report closure consent.",
        closeLinkedReport: true,
      });
      await req(app, "POST", `/findings/${tlsF.id}/github-fix`, 200, ctx.owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        confirmed: true,
      });

      // Scenario A: PR merged WITHOUT fixing tls.ts -> auto-verify runs -> FINDING_PERSISTS (Test 2 & 6)
      const badMergeSha = "5".repeat(40);
      mockGh.state.registerCommit(badMergeSha, {
        "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: false };\n",
        "src/cmd.ts": "import { exec } from 'node:child_process';\nexec(req.body.cmd);\n",
      }, [commit1]);
      mockGh.state.refs.set("main", badMergeSha);
      const pr = mockGh.state.pulls[0];
      pr.state = "closed";
      pr.merged = true;
      pr.merged_at = new Date().toISOString();
      pr.merge_commit_sha = badMergeSha;

      const autoSync = await req(app, "POST", `/findings/${tlsF.id}/github-fix/refresh`, 200, ctx.owner, {});
      expect(autoSync.autoVerificationTriggered).toBe(true);
      expect(autoSync.verificationScanId).toBeTruthy();

      const persistVer = await waitForVerificationScan(app, tlsF.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(persistVer.resultStatus).toBe("FINDING_PERSISTS");
      expect(persistVer.linkedReport.status).toBe("OPEN");

      // Scenario B: Incomplete coverage (truncated tree) at new merge commit -> VERIFICATION_INCONCLUSIVE (Test 7)
      const truncSha = "6".repeat(40);
      mockGh.state.registerCommit(truncSha, {
        "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: true };\n",
        "src/cmd.ts": "export const safe = true;\n",
      }, [badMergeSha], { truncated: true });
      mockGh.state.refs.set("main", truncSha);
      pr.merge_commit_sha = truncSha;
      await req(app, "POST", `/findings/${tlsF.id}/github-fix/refresh`, 200, ctx.owner, {});
      const truncVer = await waitForVerificationScan(app, tlsF.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(truncVer.resultStatus).toBe("VERIFICATION_INCONCLUSIVE");
      expect(truncVer.linkedReport.status).not.toBe("CLOSED");

      // Scenario C: Deleted file -> conservative VERIFICATION_INCONCLUSIVE (Section 6 / Test 7)
      const delSha = "7".repeat(40);
      mockGh.state.registerCommit(delSha, {
        "src/cmd.ts": "export const safe = true;\n",
      }, [truncSha]);
      mockGh.state.refs.set("main", delSha);
      pr.merge_commit_sha = delSha;
      await req(app, "POST", `/findings/${tlsF.id}/github-fix/refresh`, 200, ctx.owner, {});
      const delVer = await waitForVerificationScan(app, tlsF.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(delVer.resultStatus).toBe("VERIFICATION_INCONCLUSIVE");
      expect(delVer.sourceVerification?.fileDeletedOrRenamed).toBe(true);

      // Scenario D: Disabled detector rule -> VERIFICATION_INCONCLUSIVE (Test 8)
      const cleanSha = "8".repeat(40);
      mockGh.state.registerCommit(cleanSha, {
        "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: true };\n",
        "src/cmd.ts": "export const safe = true;\n",
      }, [delSha]);
      mockGh.state.refs.set("main", cleanSha);
      pr.merge_commit_sha = cleanSha;
      await req(app, "PUT", `/repositories/${ctx.repo.id}/rules`, 200, ctx.owner, {
        rules: { "TLS-VERIFY-DISABLED": false },
        reason: "Disable TLS detector to test comparability guard",
      });
      await req(app, "POST", `/findings/${tlsF.id}/github-fix/refresh`, 200, ctx.owner, {});
      const disVer = await waitForVerificationScan(app, tlsF.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(disVer.resultStatus).toBe("VERIFICATION_INCONCLUSIVE");
      expect(disVer.sourceVerification?.detectorEnabled).toBe(false);

      // Scenario E: Re-enable rule and simulate changed detector semantics on original scan -> VERIFICATION_INCONCLUSIVE (Test 9)
      await req(app, "PUT", `/repositories/${ctx.repo.id}/rules`, 200, ctx.owner, {
        rules: { "TLS-VERIFY-DISABLED": true },
        reason: "Re-enable TLS detector",
      });
      await db.repositoryScan.update({
        where: { id: ctx.scan.id },
        data: {
          githubStatus: {
            ...(ctx.scan.githubStatus ?? {}),
            detectorConfig: {
              scannerVersion: "2.0.0",
              enabledRules: ctx.scan.enabledRules,
              disabledRules: [],
              ruleSemantics: { "TLS-VERIFY-DISABLED": "1.0.0" },
            },
          },
        },
      });
      const semSha = "9".repeat(40);
      mockGh.state.registerCommit(semSha, {
        "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: true };\n",
        "src/cmd.ts": "export const safe = true;\n",
      }, [cleanSha]);
      mockGh.state.refs.set("main", semSha);
      pr.merge_commit_sha = semSha;
      await req(app, "POST", `/findings/${tlsF.id}/github-fix/refresh`, 200, ctx.owner, {});
      const semVer = await waitForVerificationScan(app, tlsF.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(semVer.resultStatus).toBe("VERIFICATION_INCONCLUSIVE");
      expect(semVer.sourceVerification?.detectorSemanticsComparable).toBe(false);

      // Restore matching semantics -> clean fix verifies -> closeLinkedReport=true consent auto-closes BugReport! (Test 15)
      await db.repositoryScan.update({
        where: { id: ctx.scan.id },
        data: {
          githubStatus: {
            ...(ctx.scan.githubStatus ?? {}),
            detectorConfig: {
              scannerVersion: "2.0.0",
              enabledRules: ctx.scan.enabledRules,
              disabledRules: [],
              ruleSemantics: { "TLS-VERIFY-DISABLED": "2.0.0" },
            },
          },
        },
      });
      const okSha = "a".repeat(40);
      mockGh.state.registerCommit(okSha, {
        "src/tls.ts": "export const tlsConfig = { rejectUnauthorized: true };\n",
        "src/cmd.ts": "export const safe = true;\n",
      }, [semSha]);
      mockGh.state.refs.set("main", okSha);
      pr.merge_commit_sha = okSha;
      await req(app, "POST", `/findings/${tlsF.id}/github-fix/refresh`, 200, ctx.owner, {});
      const finalVer = await waitForVerificationScan(app, tlsF.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(finalVer.resultStatus).toBe("VERIFIED_DETECTOR_FIX");
      expect(finalVer.linkedReport.status).toBe("CLOSED");
      const fetchedRep = await req(app, "GET", `/reports/${linkedRep.id}`, 200, ctx.owner);
      expect(fetchedRep.status).toBe("CLOSED");
    } finally {
      await app.close();
    }
  });

  it("10, 11, 12, 13. verifies dependency fixes via lockfile resolution, fails on OSV outage, rejects stale vulnerable lockfile despite bumped manifest, and isolates new advisories from report closure", async () => {
    const pkgV1 = JSON.stringify({ name: "dep-app", version: "1.0.0", dependencies: { linkedom: "^0.18.12" } }, null, 2);
    const lockV1 = JSON.stringify({
      name: "dep-app",
      lockfileVersion: 3,
      packages: {
        "": { name: "dep-app", dependencies: { linkedom: "^0.18.12" } },
        "node_modules/linkedom": {
          version: "0.18.12",
          resolved: "https://registry.npmjs.org/linkedom/-/linkedom-0.18.12.tgz",
          integrity: "sha512-OldLinkedomHash==",
        },
      },
    }, null, 2);
    const commit1 = "b".repeat(40);
    const mockGh = createPhase12MockGitHub({
      baseCommitSha: commit1,
      files: { "package.json": pkgV1, "package-lock.json": lockV1 },
    });
    const mockOsv = createPhase12MockOsv();
    const app = makeApp(mockGh, mockOsv);

    try {
      const ctx = await setupWorkspaceAndRepo(app, "p12-dep", {}, mockGh);
      const depFinding = ctx.findings.find((f) => f.ruleId === "OSV-DEPENDENCY");
      expect(depFinding).toBeTruthy();

      const linkedRep = await req(app, "POST", `/findings/${depFinding.id}/create-report`, 201, ctx.owner, { reviewed: true });
      await req(app, "PUT", `/repositories/${ctx.repo.id}/verification-policy`, 200, ctx.owner, {
        autoVerifyOnMerge: true,
        autoCloseLinkedReports: true,
        reason: "Enable auto-verify and auto-close to test new-advisory closure guard",
      });

      const pkgV2 = pkgV1.replace("^0.18.12", "^0.18.14");
      const lockV2 = lockV1
        .replaceAll("0.18.12", "0.18.14")
        .replaceAll("OldLinkedomHash==", "NewLinkedomHash==");

      const { proposal: regenProp } = await req(app, "POST", `/findings/${depFinding.id}/patch-proposal/regenerated-lockfile`, 200, ctx.owner, {
        baseCommitSha: ctx.scan.commitSha,
        manifestContent: pkgV2,
        lockfileContent: lockV2,
      });
      await req(app, "POST", `/findings/${depFinding.id}/patch-proposal/approve`, 200, ctx.owner, {
        proposalId: regenProp.proposalId,
        patchDigest: regenProp.patchDigest,
        baseCommitSha: regenProp.baseCommitSha,
        reason: "Approved dependency upgrade.",
      });
      await req(app, "POST", `/findings/${depFinding.id}/github-fix`, 200, ctx.owner, {
        proposalId: regenProp.proposalId,
        patchDigest: regenProp.patchDigest,
        baseCommitSha: regenProp.baseCommitSha,
        confirmed: true,
      });
      const pr = mockGh.state.pulls[0];

      // Test 12: package.json updated to exact 0.18.14, BUT package-lock.json STILL resolves 0.18.12 -> FINDING_PERSISTS!
      const staleLockSha = "c".repeat(40);
      const pkgExactV2 = JSON.stringify({ name: "dep-app", version: "1.0.0", dependencies: { linkedom: "0.18.14" } }, null, 2);
      mockGh.state.registerCommit(staleLockSha, { "package.json": pkgExactV2, "package-lock.json": lockV1 }, [commit1]);
      mockGh.state.refs.set("main", staleLockSha);
      pr.state = "closed";
      pr.merged = true;
      pr.merged_at = new Date().toISOString();
      pr.merge_commit_sha = staleLockSha;
      await req(app, "POST", `/findings/${depFinding.id}/github-fix/refresh`, 200, ctx.owner, {});
      const mismatchVer = await waitForVerificationScan(app, depFinding.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(mismatchVer.resultStatus).toBe("FINDING_PERSISTS");
      expect(mismatchVer.dependencyVerification?.lockfileConsistent).toBe(false);

      // Test 10: Correct files merged, BUT OSV fails with 503 -> VERIFICATION_INCONCLUSIVE!
      mockOsv.mode.value = "FAIL_503";
      const osvFailSha = "d".repeat(40);
      mockGh.state.registerCommit(osvFailSha, { "package.json": pkgV2, "package-lock.json": lockV2 }, [staleLockSha]);
      mockGh.state.refs.set("main", osvFailSha);
      pr.merge_commit_sha = osvFailSha;
      await req(app, "POST", `/findings/${depFinding.id}/github-fix/refresh`, 200, ctx.owner, {});
      const osvFailVer = await waitForVerificationScan(app, depFinding.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(osvFailVer.resultStatus).toBe("VERIFICATION_INCONCLUSIVE");
      expect(osvFailVer.dependencyVerification?.osvLookupSucceeded).toBe(false);

      // Test 13: Upgrade to 0.19.0 fixes GHSA-linkedom-01812 BUT introduces NEW GHSA-linkedom-new-0190 -> reported separately, blocks auto-close!
      mockOsv.mode.value = "OK";
      mockOsv.mode.extraVulnAtFixed = true;
      const newAdvSha = "e".repeat(40);
      const pkgV3 = pkgV1.replace("^0.18.12", "^0.19.0");
      const lockV3 = lockV1
        .replaceAll("0.18.12", "0.19.0")
        .replaceAll("OldLinkedomHash==", "V3LinkedomHash==");
      mockGh.state.registerCommit(newAdvSha, { "package.json": pkgV3, "package-lock.json": lockV3 }, [osvFailSha]);
      mockGh.state.refs.set("main", newAdvSha);
      pr.merge_commit_sha = newAdvSha;
      await req(app, "POST", `/findings/${depFinding.id}/github-fix/refresh`, 200, ctx.owner, {});
      const newAdvVer = await waitForVerificationScan(app, depFinding.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(newAdvVer.resultStatus).toBe("VERIFIED_DETECTOR_FIX");
      expect(newAdvVer.dependencyVerification?.newlyIntroducedAdvisories.length).toBe(1);
      expect(newAdvVer.dependencyVerification?.newlyIntroducedAdvisories[0].advisoryId).toBe("GHSA-linkedom-new-0190");
      expect(newAdvVer.linkedReport.allLinkedFindingsVerified).toBe(false);
      expect(newAdvVer.linkedReport.status).toBe("RESOLVED");

      // Test 11: Clean upgrade to 0.18.14 with consistent lockfile & OSV clear (and no new advisories on package) -> VERIFIED_DETECTOR_FIX & auto-closes!
      mockOsv.mode.extraVulnAtFixed = false;
      const cleanDepSha = "f".repeat(40);
      mockGh.state.registerCommit(cleanDepSha, { "package.json": pkgV2, "package-lock.json": lockV2 }, [newAdvSha]);
      mockGh.state.refs.set("main", cleanDepSha);
      pr.merge_commit_sha = cleanDepSha;
      await req(app, "POST", `/findings/${depFinding.id}/github-fix/refresh`, 200, ctx.owner, {});
      const cleanDepVer = await waitForVerificationScan(app, depFinding.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(cleanDepVer.resultStatus).toBe("VERIFIED_DETECTOR_FIX");
      expect(cleanDepVer.dependencyVerification?.lockfileConsistent).toBe(true);
      expect(cleanDepVer.dependencyVerification?.verifiedResolvedVersions).toContain("0.18.14");
      expect(cleanDepVer.dependencyVerification?.newlyIntroducedAdvisories.length).toBe(0);
      expect(cleanDepVer.linkedReport.status).toBe("CLOSED");
      const finalRep = await req(app, "GET", `/reports/${linkedRep.id}`, 200, ctx.owner);
      expect(finalRep.status).toBe("CLOSED");
    } finally {
      await app.close();
    }
  });

  it("16, 17, 18, 19. blocks false-positive/suppressed verification, enforces RBAC & workspace isolation, handles missing merge commit & failed scan retries", async () => {
    const commit1 = "0".repeat(39) + "1";
    const mockGh = createPhase12MockGitHub({ baseCommitSha: commit1 });
    const app = makeApp(mockGh, createPhase12MockOsv());
    try {
      const ctx = await setupWorkspaceAndRepo(app, "p12-sec", {}, mockGh);
      const tlsF = ctx.findings.find((f) => f.ruleId === "TLS-VERIFY-DISABLED");

      // Second isolated workspace outsider (Test 18)
      const outsider = await req(app, "POST", "/auth/register", 201, null, {
        email: `p12-outsider-${run}@example.test`,
        password: randomBytes(16).toString("hex"),
      });
      createdUserIds.push(outsider.user.id);
      await req(app, "GET", `/findings/${tlsF.id}/verification`, 404, outsider);
      await req(app, "POST", `/findings/${tlsF.id}/verify-fix`, 404, outsider, {});
      await req(app, "GET", `/repositories/${ctx.repo.id}/verification-policy`, 404, outsider);

      // MEMBER cannot trigger manual verify-fix or edit policy (Test 17)
      await req(app, "PUT", `/repositories/${ctx.repo.id}/verification-policy`, 403, ctx.member, {
        autoVerifyOnMerge: false,
      });
      await req(app, "POST", `/findings/${tlsF.id}/verify-fix`, 403, ctx.member, {});

      // Generate, approve & create PR
      const { proposal } = await req(app, "POST", `/findings/${tlsF.id}/patch-proposal`, 200, ctx.owner, {});
      await req(app, "POST", `/findings/${tlsF.id}/patch-proposal/approve`, 200, ctx.owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        reason: "Approve patch before retry/block checks.",
      });
      await req(app, "POST", `/findings/${tlsF.id}/github-fix`, 200, ctx.owner, {
        proposalId: proposal.proposalId,
        patchDigest: proposal.patchDigest,
        baseCommitSha: proposal.baseCommitSha,
        confirmed: true,
      });

      // Test 19a: PR merged with MISSING merge commit SHA -> VERIFICATION_BLOCKED
      const pr = mockGh.state.pulls[0];
      pr.state = "closed";
      pr.merged = true;
      pr.merged_at = new Date().toISOString();
      pr.merge_commit_sha = null;
      const missingShaRefresh = await req(app, "POST", `/findings/${tlsF.id}/github-fix/refresh`, 200, ctx.owner, {});
      expect(missingShaRefresh.autoVerificationTriggered).toBe(false);
      expect(missingShaRefresh.verification.resultStatus).toBe("VERIFICATION_BLOCKED");

      // Test 19b: PR merge commit causes 502 tree error -> VERIFICATION_FAILED, then Retry succeeds once GitHub recovers!
      const applied = applyUnifiedDiff("export const tlsConfig = { rejectUnauthorized: false };\n", proposal.unifiedDiff);
      const retrySha = "0".repeat(39) + "9";
      mockGh.state.registerCommit(retrySha, { "src/tls.ts": applied.content, "src/other.ts": "export const healthy = true;\n" }, [commit1]);
      mockGh.state.refs.set("main", retrySha);
      mockGh.state.failCommitTree.add(retrySha);
      pr.merge_commit_sha = retrySha;

      await req(app, "POST", `/findings/${tlsF.id}/github-fix/refresh`, 200, ctx.owner, {});
      const failedVer = await waitForVerificationScan(app, tlsF.id, ctx.owner.accessToken, ["FAILED"]);
      expect(failedVer.resultStatus).toBe("VERIFICATION_FAILED");
      expect(failedVer.canRetry).toBe(true);

      // Heal GitHub mock and retry cleanly
      mockGh.state.failCommitTree.delete(retrySha);
      const retryRes = await req(app, "POST", `/findings/${tlsF.id}/verify-fix`, 202, ctx.owner, { forceRetry: true });
      expect(retryRes.enqueued).toBe(true);
      const okAfterRetry = await waitForVerificationScan(app, tlsF.id, ctx.owner.accessToken, ["COMPLETED"]);
      expect(okAfterRetry.resultStatus).toBe("VERIFIED_DETECTOR_FIX");

      // Test 16: Suppressed / FALSE_POSITIVE / ACCEPTED_RISK finding is VERIFICATION_BLOCKED & excluded from verified count
      await req(app, "POST", `/findings/${tlsF.id}/review`, 200, ctx.owner, {
        classification: "FALSE_POSITIVE",
        reason: "Non-production local dev stub.",
      });
      const fpVer = await req(app, "GET", `/findings/${tlsF.id}/verification`, 200, ctx.owner);
      expect(fpVer.verification.resultStatus).toBe("VERIFICATION_BLOCKED");
      const overview = await req(app, "GET", `/workspaces/${ctx.workspace.id}/finding-overview`, 200, ctx.owner);
      expect(overview.fixedIssues).toBe(0);
    } finally {
      await app.close();
    }
  });
});
