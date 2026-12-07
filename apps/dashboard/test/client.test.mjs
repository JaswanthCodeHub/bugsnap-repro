import test from "node:test";
import assert from "node:assert/strict";
import { client, filterReports, validGithubUrl } from "../src/api.ts";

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
  assert.equal(expired, 1);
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
