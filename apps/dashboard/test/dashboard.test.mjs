import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFile } from "node:fs/promises";
import { randomUUID, randomBytes } from "node:crypto";
import { buildApp } from "../../api/dist/app.js";
import { createPrisma } from "../../api/dist/lib/prisma.js";
import { testDatabaseUrl } from "../../api/test/database-url.mjs";
import { GithubService } from "../../api/dist/repositories/github.js";

const { JSDOM } = createRequire(import.meta.url)("jsdom");
test("built React dashboard against Fastify", async (t) => {
  const db = createPrisma(testDatabaseUrl());
  const fixtureSource = "eval(userInput);";
  const github = new GithubService(async url => {
    if (url.includes("/git/trees/")) return Response.json({tree:[{path:"src/index.js",type:"blob",mode:"100644",size:fixtureSource.length,sha:"b".repeat(40)}],truncated:false});
    if (url.includes("/git/blobs/")) return Response.json({encoding:"base64",content:Buffer.from(fixtureSource).toString("base64")});
    if (url.includes("/commits/")) return Response.json({sha:"a".repeat(40)});
    return Response.json({private:false,default_branch:"main",description:"Repository QA fixture",language:"JavaScript"});
  }, "");
  const app = buildApp(db, randomBytes(32).toString("hex"), undefined, {github});
  const key = randomUUID(),
    email = key + "@example.test",
    password = randomBytes(20).toString("hex");
  const dom = new JSDOM('<main id="root"></main>', {
    url: "http://localhost/",
    runScripts: "outside-only",
  });
  const { window } = dom,
    doc = window.document;
  t.after(async () => {
    dom.window.close();
    try {
      const user = await db.user.findUnique({ where: { email } });
      if (user) {
        await db.workspace.deleteMany({ where: { createdById: user.id } });
        await db.user.delete({ where: { id: user.id } });
      }
    } finally {
      await app.close();
    }
  });
  assert.deepEqual(
    await db.$queryRaw`SELECT current_database() AS db, current_user AS role`,
    [{ db: "bugsnap_test", role: "bugsnap_test" }],
  );
  let failFindings = 0;
  let httpAddress=0;
  window.fetch = async (url, options) => {
    assert.ok(url.startsWith("/api/"));
    if (failFindings > 0 && url.includes("/findings?") && new URL(url, "http://localhost").searchParams.get("severity") === "LOW") {
      failFindings--;
      return Response.json({error:"Temporary findings outage"},{status:503});
    }
    const response = await app.inject({
      method: options.method,
      url: url.slice(4),
      headers: options.headers,
      payload: options.body,
      remoteAddress:`192.0.2.${++httpAddress%250+1}`,
    });
    return new Response(response.body, { status: response.statusCode });
  };
  window.HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute("open", "");
  };
  window.HTMLDialogElement.prototype.close = function () {
    this.removeAttribute("open");
  };
  const dist = new URL("../dist/", import.meta.url);
  const html = await readFile(new URL("index.html", dist), "utf8");
  const script = html.match(/src="\/(assets\/[^"]+\.js)"/)[1];
  window.eval(await readFile(new URL(script, dist), "utf8"));
  async function until(find, description) {
    for (let i = 0; i < 500; i++) {
      const value = find();
      if (value) return value;
      await new Promise((r) => setTimeout(r, 15));
    }
    throw Error(
      "Timed out waiting for " +
        description +
        "; " +
        doc.body.textContent.slice(-550),
    );
  }
  const button = (text) =>
    [...doc.querySelectorAll("button")].find(
      (b) =>
        b.textContent.trim() === text ||
        (b.closest("nav") && b.textContent.endsWith(text)),
    );
  const click = async (name) => (await until(() => button(name), name)).click();
  const seen = (text) => until(() => doc.body.textContent.includes(text), text);
  async function set(name, value) {
    const input = await until(
      () => doc.querySelector('[name="' + name + '"]'),
      name,
    );
    input.value = value;
  }
  async function signIn() {
    await set("email", email);
    await set("password", password);
    await click("Sign in");
    await seen("Workspace overview");
  }
  await t.test(
    "signed-out view, login validation and password visibility",
    async () => {
      await seen("Welcome back");
      assert.equal(doc.querySelector("nav"), null);
      assert.equal(doc.querySelector("form").checkValidity(), false);
      await click("Show");
      assert.equal(doc.querySelector("[name=password]").type, "text");
      await click("Hide");
    },
  );
  await t.test(
    "registration validates confirmation and loads the current user",
    async () => {
      await click("Create an account");
      await set("name", "QA Analyst");
      await set("email", email);
      await set("password", password);
      await set("confirm", "mismatch");
      await click("Create account");
      await seen("Passwords must match.");
      await set("confirm", password);
      await click("Create account");
      await seen("Workspace overview");
    },
  );
  await t.test(
    "create workspace, list membership and create project",
    async () => {
      await click("+ New workspace");
      await set("name", "Design QA");
      await set("slug", key);
      await click("Create workspace");
      await seen("Workspace members");
      await seen(email);
      await click("Projects");
      await click("+ New project");
      await set("name", "Web editor");
      await set("slug", "web-editor");
      await set("description", "Editor testing");
      await click("Create project");
      await seen("Editor testing");
    },
  );
  await t.test(
    "create report, search, view detail, change status and severity",
    async () => {
      await click("Bug Reports");
      await click("+ New report");
      await set("title", "Broken save");
      await set("description", "Save fails after edit");
      await set("pageUrl", "https://example.test/editor");
      await click("Create report");
      await until(() => button("Broken save"), "new report");
      const search = doc.querySelector('[aria-label="Search reports"]');
      const change = (value) => {
        Object.getOwnPropertyDescriptor(
          window.HTMLInputElement.prototype,
          "value",
        ).set.call(search, value);
        search.dispatchEvent(new window.Event("input", { bubbles: true }));
      };
      change("absent");
      await seen("No reports to display.");
      change("save");
      await click("Broken save");
      await seen("Save fails after edit");
      await set("status", "RESOLVED");
      await set("severity", "HIGH");
      await click("Save changes");
      await seen("Report updated.");
      await click("Broken save");
      await seen("Save fails after edit");
      assert.equal(doc.querySelector("[name=status]").value, "RESOLVED");
      assert.equal(doc.querySelector("[name=severity]").value, "HIGH");
    },
  );
  await t.test(
    "delete requires confirmation and cancel retains report",
    async () => {
      await click("Delete report");
      await seen("Delete this report permanently?");
      await click("Cancel");
      await click("Delete report");
      await click("Confirm deletion");
      await seen("Report deleted.");
      await seen("No reports to display.");
    },
  );
  await t.test("repository URL validation, connection and scan findings", async () => {
    await click("GitHub Repositories");
    await seen("Connect a public GitHub repository");
    await set("repositoryUrl", "https://example.test/owner/repo");
    await click("Connect repository");
    await seen("Enter a valid HTTPS github.com owner/repository URL.");
    await set("repositoryUrl", "https://github.com/qa/fixture");
    await click("Connect repository");
    await seen("Repository QA fixture");
    await click("Start scan");
    await seen("Scan findings");
    await click("Dynamic code execution");
    await seen("JS-DYNAMIC-EVAL");
    await seen("No AI provider configured");
    assert.ok(doc.querySelector("dialog").textContent.includes("src/index.js:1-1"));
  });
  await t.test("classification review, suppression audit and remediation preview use real APIs",async()=>{
    assert.ok(doc.querySelector('[aria-label="Suggested remediation diff"]'));
    await seen("Illustrative rule example");
    const summary=text=>[...doc.querySelectorAll('dialog summary')].find(s=>s.textContent===text);
    summary("Review classification").click();
    await set("classification","FALSE_POSITIVE");await set("reviewReason","Reviewed the controlled fixture; example-only context.");await click("Save finding review");
    await until(()=>[...doc.querySelectorAll('dialog .badge')].some(b=>b.textContent.includes('false positive')),"false-positive classification");
    assert.equal(button("Create Bug Report"),undefined);
    await set("classification","CONFIRMED");await set("reviewReason","Reviewed the fixture and input flow for this test.");await click("Save finding review");
    await until(()=>[...doc.querySelectorAll('dialog .badge')].some(b=>b.textContent==='confirmed'),"confirmed classification");
    summary("Finding suppression").click();await set("suppressionReason","Known fixture; suppressed for review.");await click("Suppress reviewed finding");await seen("Suppressed:");
    await set("suppressionReason","Restore the reviewed fixture finding.");await click("Unsuppress finding");await until(()=>!doc.querySelector('dialog').textContent.includes('Suppressed:'),"unsuppressed finding");
    await set("remediationDecision","REJECTED");await set("remediationReason","The illustrative change requires manual adaptation.");await click("Record remediation decision");await seen("Remediation review recorded.");
    await seen("Observation and review history");
  });
  await t.test("reviewed finding creates a report and scan history remains accessible", async () => {
    const review=doc.querySelector('dialog input[type="checkbox"]');
    assert.ok(review);review.click();
    await click("Create Bug Report");
    await seen("Bug report created from finding.");
    await click("Bug Reports");
    await click("Dynamic code execution");
    await seen("Commit: " + "a".repeat(40));
    doc.querySelector('[aria-label="Close dialog"]').click();
    await click("Scan History");
    await seen("Scan history");
    await seen("1 findings");
    assert.ok(doc.querySelector(".scan-history-row"));
  });
  await t.test("report assignment, resolution notes and finding cross-navigation persist",async()=>{
    await click("Bug Reports");await click("Dynamic code execution");await seen("Open original finding");await click("Open original finding");await seen("Remediation preview");
    const dialogs=[...doc.querySelectorAll('dialog[open]')];dialogs.at(-1).querySelector('[aria-label="Close dialog"]').click();
    const detail=[...doc.querySelectorAll('summary')].find(s=>s.textContent==='Assignment and resolution notes');detail.click();
    const actor=await db.user.findUnique({where:{email}});await set("reportAssignee",actor.id);await set("resolutionNotes","Reviewed and assigned for focused verification.");await click("Save report assignment");await seen("Report assignment saved.");
    await click("Dynamic code execution");await seen("Assignment and resolution notes");
    assert.equal(doc.querySelector('[name="reportAssignee"]').value,actor.id);assert.equal(doc.querySelector('[name="resolutionNotes"]').value,"Reviewed and assigned for focused verification.");
    doc.querySelector('[aria-label="Close dialog"]').click();
  });
  await t.test("classification and confidence filters are backed by finding analytics",async()=>{
    await click("Findings");
    const change=async(label,value)=>{const select=await until(()=>doc.querySelector(`[aria-label="${label}"]`),label);select.value=value;select.dispatchEvent(new window.Event("change",{bubbles:true}));};
    await change("Finding classification","FALSE_POSITIVE");await seen("No matching findings.");
    await change("Finding classification","CONFIRMED");await until(()=>button("Dynamic code execution"),"confirmed row");
    await change("Finding confidence","LOW");await seen("No matching findings.");await change("Finding confidence","MEDIUM");await until(()=>button("Dynamic code execution"),"medium confidence row");
    await change("Finding classification","");await change("Finding confidence","");
  });
  await t.test("severity filtering, error retry and finding resolution persist through the API", async () => {
    await click("Findings");
    const changeSeverity = async value => {
      const select=await until(()=>doc.querySelector('[aria-label="Finding severity"]'),"finding severity filter");
      assert.ok(select); select.value=value;
      select.dispatchEvent(new window.Event("change",{bubbles:true}));
    };
    failFindings=1; await changeSeverity("LOW");
    await seen("Temporary findings outage");
    await click("Retry findings");
    await seen("No matching findings.");
    await changeSeverity("HIGH");
    await click("Dynamic code execution");
    await seen("Suggested remediation");
    await set("resolutionStatus","RESOLVED");
    await click("Update finding status");
    await seen("Finding status updated.");
    await until(()=>[...doc.querySelectorAll("tbody tr")].some(row=>row.textContent.includes("Dynamic code execution")&&row.textContent.includes("resolved")),"resolved finding row");
  });
  await t.test("scan comparison and explicit rule settings are connected",async()=>{
    await click("Scan History");await seen("Scan comparison");await click("Start scan");
    await until(()=>doc.body.textContent.includes('persisting: 1'),"persisting scan comparison");
    await click("GitHub Repositories");await seen("Scanner rule management");
    [...doc.querySelectorAll('summary')].find(s=>s.textContent==='Scanner rule management').click();
    const checkbox=await until(()=>doc.querySelector('[name="rule-JS-DYNAMIC-EVAL"]'),"dynamic rule setting");checkbox.click();await set("ruleReason","Explicit rule override for this controlled test.");await click("Save scanner rule settings");
    const actor=await db.user.findUnique({where:{email}});let repository;
    for(let i=0;i<100;i++){repository=await db.repository.findFirst({where:{owner:'qa',name:'fixture',project:{workspace:{createdById:actor.id}}}});if(repository?.ruleOverrides?.['JS-DYNAMIC-EVAL']===false)break;await new Promise(r=>setTimeout(r,20));}
    assert.equal(repository.ruleOverrides['JS-DYNAMIC-EVAL'],false);
  });
  await t.test("workspace overview displays real latest-scan finding analytics",async()=>{
    await click("Overview");await seen("Repository finding overview");await seen("Latest-scan findings: 1");await seen("Unique current issues: 1");await seen("qa/fixture");
    await click("Refresh finding overview");await seen("Latest-scan findings: 1");
  });
  await t.test(
    "logout protects dashboard and existing user can log back in",
    async () => {
      await click("Sign out");
      await seen("Welcome back");
      assert.equal(doc.querySelector("nav"), null);
      await signIn();
      await seen("Design QA");
      await click("Sign out");
      await seen("Welcome back");
    },
  );
});
