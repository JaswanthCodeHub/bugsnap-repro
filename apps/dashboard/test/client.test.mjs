import test from "node:test";
import assert from "node:assert/strict";
import { ApiError, client, filterReports, validGithubUrl } from "../src/api.ts";

test("repository URL validation rejects credentials, foreign hosts and ambiguous branch paths", () => {
  for(const url of ["https://github.com/org/repo", "https://github.com/org/repo/tree/main"]) assert.equal(validGithubUrl(url),true);
  for(const url of ["https://evil.test/org/repo","http://github.com/org/repo","https://token@github.com/org/repo","https://github.com/org/repo/tree/a/b"]) assert.equal(validGithubUrl(url),false);
});

test("repository requests encode IDs, send authentication and use explicit JSON bodies", async () => {
  const original=globalThis.fetch,seen=[];
  globalThis.fetch=async (url,options)=>{seen.push({url,options});return Response.json({id:"scan"},{status:202});};
  try {
    const api=client("access-token");
    await api.startScan("repo/one");
    await api.findingReport("finding/one");
    assert.equal(seen[0].url,"/api/repositories/repo%2Fone/scans");
    assert.equal(seen[0].options.body,"{}");
    assert.equal(seen[1].url,"/api/findings/finding%2Fone/create-report");
    assert.equal(seen[1].options.headers.Authorization,"Bearer access-token");
    assert.deepEqual(JSON.parse(seen[1].options.body),{reviewed:true});
  } finally {globalThis.fetch=original;}
});

test("finding intelligence requests carry review decisions, filters and reasons",async t=>{
  const calls=[];t.mock.method(globalThis,"fetch",async(url,options)=>{calls.push({url,options});return Response.json({message:"ok"});});
  const api=client("session");
  await api.reviewFinding("f/one","FALSE_POSITIVE","Reviewed placeholder configuration.");
  await api.suppressFinding("f/one",true,"Reviewed sample fixture.","2027-01-01T00:00:00Z");
  await api.reviewRemediation("f/one","FIX_REQUESTED","Manually edited source; needs rescan.");
  await api.explainFinding("f/one");await api.findingHistory("f/one",2);
  await api.compareScans("repo/one","old","new",2);
  assert.equal(calls[0].url,"/api/findings/f%2Fone/review");assert.equal(JSON.parse(calls[0].options.body).classification,"FALSE_POSITIVE");
  assert.equal(JSON.parse(calls[1].options.body).suppressed,true);assert.equal(JSON.parse(calls[2].options.body).decision,"FIX_REQUESTED");
  assert.ok(calls[5].url.includes("from=old&to=new&page=2"));assert.ok(calls.every(c=>c.options.headers.Authorization==="Bearer session"));
});
test("rule changes and report assignment use explicit protected API mutations",async t=>{
  const calls=[];t.mock.method(globalThis,"fetch",async(url,options)=>{calls.push({url,options});return Response.json({});});
  const api=client("session");await api.updateRules("repo",{"JS-DYNAMIC-EVAL":false},"Reviewed override.");await api.reportTriage("report","member","Verified with a focused test.");await api.reportContext("report");
  assert.equal(calls[0].options.method,"PUT");assert.equal(calls[1].options.method,"PATCH");assert.equal(JSON.parse(calls[1].options.body).assigneeId,"member");assert.equal(calls[2].url,"/api/reports/report/finding-context");
});
test("finding overview is scoped to the encoded workspace",async t=>{
  const mock=t.mock.method(globalThis,"fetch",async()=>Response.json({repositoryTotal:0,repositories:[]}));
  await client("session").findingOverview("workspace/one");assert.equal(mock.mock.calls[0].arguments[0],"/api/workspaces/workspace%2Fone/finding-overview");
});

test("report filters combine project, search, severity and status", () => {
  const report = {
    id: "report-ac71f29b",
    title: "Save failed",
    severity: "HIGH",
    status: "OPEN",
    projectId: "editor",
  };
  assert.deepEqual(
    filterReports([report], " SAVE ", "OPEN", "HIGH", "editor"),
    [report],
  );
  for (const filters of [
    ["unknown", "", "", ""],
    ["", "CLOSED", "", ""],
    ["", "", "LOW", ""],
    ["", "", "", "other"],
  ])
    assert.deepEqual(filterReports([report], ...filters), []);
});
test("finds a report by its full ID or the reference shown in the table", () => {
  const report = {id: "report-ac71f29b", title: "Save failed", status: "OPEN"};
  for (const query of [report.id, "#AC71F29B", "ac71f29b"]) {
    assert.deepEqual(filterReports([report], query, "OPEN", "", ""), [report]);
  }
  assert.deepEqual(filterReports([report], "#AC71F29B", "CLOSED", "", ""), []);
  assert.deepEqual(filterReports([report], "#", "", "", ""), []);
});
test("protected requests send bearer authorization and decode API errors", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ error: "Workspace access denied" }, { status: 403 }),
  );
  await assert.rejects(
    client("test-session").projects("a b"),
    /Workspace access denied/,
  );
  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(url, "/api/projects?workspaceId=a%20b");
  assert.equal(options.headers.Authorization, "Bearer test-session");
});
test("only an authenticated 401 expires the session", async (t) => {
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({ error: "Unauthorized" }, { status: 401 }),
  );
  let expired = 0;
  const callback = () => expired++;
  await assert.rejects(
    client("", callback).auth("login", {
      email: "x@example.test",
      password: "invalid",
    }),
  );
  await assert.rejects(client("token", callback).me());
  await assert.rejects(client("", callback, true, "csrf-1").me());
  assert.equal(expired, 2);
});
test("cookie-authenticated client sends same-origin credentials, CSRF headers across unsafe methods, and ApiError status", async (t) => {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push({ url, options });
    if (url === "/api/workspaces") return Response.json({ csrfToken: "csrf-rotated", workspaces: [] });
    return Response.json({ message: "ok" });
  });
  const api = client("", () => {}, true, "csrf-secret");
  await api.workspaces();
  await api.updateRules("repo", { "JS-DYNAMIC-EVAL": false }, "Reviewed override.");
  await api.update("rep-1", { status: "RESOLVED" });
  await api.remove("rep-1");
  await api.logout();
  assert.equal(calls[0].options.credentials, "same-origin");
  assert.equal(calls[0].options.headers["X-CSRF-Token"], undefined);
  assert.equal(calls[1].options.method, "PUT");
  assert.equal(calls[1].options.headers["X-CSRF-Token"], "csrf-rotated");
  assert.equal(calls[2].options.method, "PATCH");
  assert.equal(calls[2].options.headers["X-CSRF-Token"], "csrf-rotated");
  assert.equal(calls[3].options.method, "DELETE");
  assert.equal(calls[3].options.headers["X-CSRF-Token"], "csrf-rotated");
  assert.equal(calls[4].url, "/api/auth/logout");
  assert.equal(calls[4].options.credentials, "same-origin");
  assert.equal(calls[4].options.headers["X-CSRF-Token"], "csrf-rotated");
  assert.equal(calls[4].options.headers.Authorization, undefined);
  t.mock.method(globalThis, "fetch", async () => Response.json({ error: "Denied" }, { status: 403 }));
  await assert.rejects(
    client().workspaces(),
    (err) => err instanceof ApiError && err.status === 403 && err.message === "Denied",
  );
});
test("invalid JSON and network failure produce readable errors", async (t) => {
  const fetch = t.mock.method(
    globalThis,
    "fetch",
    async () => new Response("<html>"),
  );
  await assert.rejects(client().workspaces(), /unreadable/);
  fetch.mock.mockImplementation(async () => {
    throw Error("socket closed");
  });
  await assert.rejects(client().workspaces(), /Cannot reach the API/);
});
test("Phase 11 GitHub access, lockfile regeneration, digest-bound approval, PR creation, and status refresh requests", async (t) => {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push({ url, options });
    return Response.json({ ok: true });
  });
  const api = client("", () => {}, true, "csrf-token-123");
  await api.repositoryGithubAccess("r/one");
  await api.githubFixStatus("f/one");
  await api.submitRegeneratedLockfile("f/one", {
    baseCommitSha: "a".repeat(40),
    manifestContent: "{}",
    lockfileContent: "{ \"lockfileVersion\": 3 }",
    advisoryFixedVersion: "0.18.14",
  });
  await api.approvePatchProposal("f/one", "prop-1", "Verified diff", {
    patchDigest: "b".repeat(64),
    baseCommitSha: "a".repeat(40),
  });
  await api.createGitHubPullRequest("f/one", {
    proposalId: "prop-1",
    patchDigest: "b".repeat(64),
    baseCommitSha: "a".repeat(40),
    confirmed: true,
    branchName: "bugsnap/fix-custom",
  });
  await api.refreshGitHubPullRequestStatus("f/one");

  assert.equal(calls.length, 6);
  assert.match(calls[0].url, /\/repositories\/r%2Fone\/github-access$/);
  assert.equal(calls[0].options.method, "GET");
  assert.equal(calls[0].options.headers["X-CSRF-Token"], undefined);
  assert.match(calls[1].url, /\/findings\/f%2Fone\/github-fix$/);
  assert.equal(calls[1].options.method, "GET");
  assert.match(calls[2].url, /\/findings\/f%2Fone\/patch-proposal\/regenerated-lockfile$/);
  assert.equal(calls[2].options.method, "POST");
  assert.equal(calls[2].options.headers["X-CSRF-Token"], "csrf-token-123");
  assert.match(calls[3].url, /\/findings\/f%2Fone\/patch-proposal\/approve$/);
  assert.equal(calls[3].options.headers["X-CSRF-Token"], "csrf-token-123");
  assert.deepEqual(JSON.parse(calls[3].options.body), {
    proposalId: "prop-1",
    reason: "Verified diff",
    patchDigest: "b".repeat(64),
    baseCommitSha: "a".repeat(40),
  });
  assert.match(calls[4].url, /\/findings\/f%2Fone\/github-fix$/);
  assert.equal(calls[4].options.method, "POST");
  assert.equal(calls[4].options.headers["X-CSRF-Token"], "csrf-token-123");
  assert.equal(JSON.parse(calls[4].options.body).confirmed, true);
  assert.match(calls[5].url, /\/findings\/f%2Fone\/github-fix\/refresh$/);
  assert.equal(calls[5].options.method, "POST");
  assert.equal(calls[5].options.headers["X-CSRF-Token"], "csrf-token-123");
});

test("Phase 10 analysis, patch proposal, approval, and developer report requests use encoded protected paths", async (t) => {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push({ url, options });
    return Response.json({ ok: true });
  });
  const api = client("session");
  await api.explainFinding("f/one", true);
  await api.generatePatchProposal("f/one", { baseCommitSha: "abc123" });
  await api.approvePatchProposal("f/one", "prop-1", "Reviewed patch diff.");
  await api.findingReportDocument("f/one");
  assert.equal(calls[0].url, "/api/findings/f%2Fone/explanation");
  assert.deepEqual(JSON.parse(calls[0].options.body), { force: true });
  assert.equal(calls[1].url, "/api/findings/f%2Fone/patch-proposal");
  assert.deepEqual(JSON.parse(calls[1].options.body), { baseCommitSha: "abc123" });
  assert.equal(calls[2].url, "/api/findings/f%2Fone/patch-proposal/approve");
  assert.deepEqual(JSON.parse(calls[2].options.body), { proposalId: "prop-1", reason: "Reviewed patch diff." });
  assert.equal(calls[3].url, "/api/findings/f%2Fone/report");
  assert.equal(calls[3].options.method, "GET");
});

test("Phase 12 fix verification, policy, summary, and verification report endpoints use CSRF and encoded paths", async (t) => {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push({ url, options });
    return Response.json({ ok: true });
  });
  const api = client("", () => {}, true, "csrf-p12");
  await api.verificationPolicy("r/one");
  await api.updateVerificationPolicy("r/one", { autoVerifyOnMerge: false, autoCloseLinkedReports: true, reason: "Policy update" });
  await api.updateWorkspaceVerificationPolicy("w/one", { autoVerifyOnMerge: true, autoCloseLinkedReports: false });
  await api.repositoryVerificationSummary("r/one");
  await api.findingVerification("f/one");
  await api.verifyFix("f/one", { forceRetry: true, closeLinkedReport: true });
  await api.refreshFixVerification("f/one", { syncPullRequest: true });
  await api.verificationReportDocument("f/one");
  await api.refresh();

  assert.equal(calls[0].url, "/api/repositories/r%2Fone/verification-policy");
  assert.equal(calls[0].options.method, "GET");
  assert.equal(calls[1].url, "/api/repositories/r%2Fone/verification-policy");
  assert.equal(calls[1].options.method, "PUT");
  assert.equal(calls[1].options.headers["X-CSRF-Token"], "csrf-p12");
  assert.equal(calls[2].url, "/api/workspaces/w%2Fone/verification-policy");
  assert.equal(calls[2].options.method, "PUT");
  assert.equal(calls[2].options.headers["X-CSRF-Token"], "csrf-p12");
  assert.equal(calls[3].url, "/api/repositories/r%2Fone/verification-summary");
  assert.equal(calls[4].url, "/api/findings/f%2Fone/verification");
  assert.equal(calls[5].url, "/api/findings/f%2Fone/verify-fix");
  assert.equal(calls[5].options.method, "POST");
  assert.deepEqual(JSON.parse(calls[5].options.body), { forceRetry: true, closeLinkedReport: true });
  assert.equal(calls[5].options.headers["X-CSRF-Token"], "csrf-p12");
  assert.equal(calls[6].url, "/api/findings/f%2Fone/verification/refresh");
  assert.equal(calls[6].options.method, "POST");
  assert.equal(calls[7].url, "/api/findings/f%2Fone/verification/report");
  assert.equal(calls[7].options.method, "GET");
  assert.equal(calls[8].url, "/api/auth/refresh");
  assert.equal(calls[8].options.method, "POST");
  assert.equal(calls[8].options.headers["X-CSRF-Token"], "csrf-p12");
});
