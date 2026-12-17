import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFile } from "node:fs/promises";
import { randomUUID, randomBytes } from "node:crypto";
import { buildApp } from "../../api/dist/app.js";
import { createPrisma } from "../../api/dist/lib/prisma.js";
import { testDatabaseUrl } from "../../api/test/database-url.mjs";
import { GithubService } from "../../api/dist/repositories/github.js";
import { DependencyScanner } from "../../api/dist/repositories/dependencies.js";
import { OsvAdvisoryClient } from "../../api/dist/repositories/osv-advisories.js";

const { JSDOM } = createRequire(import.meta.url)("jsdom");
test("built React dashboard against Fastify", async (t) => {
  const db = createPrisma(testDatabaseUrl());
  const fixtureSource = "eval(userInput);";
  const safeSource = "export const ok = true;\n";
  const rangedManifest = JSON.stringify({ name: "partial-fixture", dependencies: { pkg: "^1.0.0" } });
  const depManifest = JSON.stringify({ name: "dep-fixture", dependencies: { linkedom: "^0.18.12" } }, null, 2);
  const depLock = JSON.stringify(
    {
      lockfileVersion: 3,
      packages: {
        "": { name: "dep-fixture", version: "1.0.0" },
        "node_modules/linkedom": { version: "0.18.12" },
      },
    },
    null,
    2,
  );
  const largeTree = Array.from({ length: 150 }, (_, idx) => ({
    path: `src/file-${String(idx).padStart(3, "0")}.js`,
    type: "blob",
    mode: "100644",
    size: idx === 140 ? fixtureSource.length : safeSource.length,
    sha: idx === 140 ? "b".repeat(40) : "c".repeat(40),
  }));
  const partialTree = [
    { path: "package.json", type: "blob", mode: "100644", size: rangedManifest.length, sha: "d".repeat(40) },
    ...Array.from({ length: 119 }, (_, idx) => ({
      path: `src/mod-${String(idx).padStart(3, "0")}.js`,
      type: "blob",
      mode: "100644",
      size: safeSource.length,
      sha: "c".repeat(40),
    })),
  ];
  const depTree = [
    { path: "package.json", type: "blob", mode: "100644", size: depManifest.length, sha: "e".repeat(40) },
    { path: "package-lock.json", type: "blob", mode: "100644", size: depLock.length, sha: "f".repeat(40) },
  ];
  const github = new GithubService(async url => {
    if (url.includes("/git/trees/")) {
      if (url.includes("/qa/large-repo/")) return Response.json({ tree: largeTree, truncated: false });
      if (url.includes("/qa/partial-repo/")) return Response.json({ tree: partialTree, truncated: false });
      if (url.includes("/qa/dep-repo/")) return Response.json({ tree: depTree, truncated: false });
      return Response.json({tree:[{path:"src/index.js",type:"blob",mode:"100644",size:fixtureSource.length,sha:"b".repeat(40)}],truncated:false});
    }
    if (url.includes("/git/blobs/")) {
      const content = url.endsWith("c".repeat(40))
        ? safeSource
        : url.endsWith("d".repeat(40))
          ? rangedManifest
          : url.endsWith("e".repeat(40))
            ? depManifest
            : url.endsWith("f".repeat(40))
              ? depLock
              : fixtureSource;
      return Response.json({encoding:"base64",content:Buffer.from(content).toString("base64")});
    }
    if (url.includes("/commits/")) return Response.json({sha:"a".repeat(40)});
    return Response.json({private:false,default_branch:"main",description:"Repository QA fixture",language:"JavaScript"});
  }, "");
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
        summary: "linkedom XSS sanitization bypass",
        severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N" }],
        affected: [{ package: { ecosystem: "npm", name: "linkedom" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0.18.0" }, { fixed: "0.18.14" }] }] }],
      });
    }
    return new Response("Not Found", { status: 404 });
  });
  const app = buildApp(db, randomBytes(32).toString("hex"), undefined, { github, dependencies, advisories });
  const key = randomUUID(),
    email = key + "@example.test",
    password = randomBytes(20).toString("hex");
  let dom;
  let window;
  let doc;
  const cookieJar = new Map();
  let failFindings = 0;
  let failReportContext = 0;
  let delayReportContext = null;
  let delayAuthMe = null;
  let delayLogout = null;
  let forceUnauthorizedAfterMe = false;
  let httpAddress = 0;
  const dist = new URL("../dist/", import.meta.url);
  const html = await readFile(new URL("index.html", dist), "utf8");
  const scriptPath = html.match(/src="\/(assets\/[^"]+\.js)"/)[1];
  const bundleCode = await readFile(new URL(scriptPath, dist), "utf8");

  function syncReadableCookies(targetDoc) {
    for (const [name, entry] of cookieJar.entries()) {
      if (!entry.httpOnly) {
        targetDoc.cookie = `${name}=${encodeURIComponent(entry.value)}; Path=/`;
      }
    }
  }

  function mountFreshBrowser() {
    if (dom) dom.window.close();
    dom = new JSDOM('<main id="root"></main>', {
      url: "http://localhost/",
      runScripts: "outside-only",
    });
    window = dom.window;
    doc = window.document;
    syncReadableCookies(doc);
    window.HTMLDialogElement.prototype.showModal = function () {
      this.setAttribute("open", "");
    };
    window.HTMLDialogElement.prototype.close = function () {
      this.removeAttribute("open");
    };
    window.fetch = async (url, options = {}) => {
      assert.ok(url.startsWith("/api/"));
      if (url === "/api/auth/me" && delayAuthMe) {
        await delayAuthMe;
      }
      if (url === "/api/auth/logout" && delayLogout) {
        await delayLogout;
      }
      if (forceUnauthorizedAfterMe && url !== "/api/auth/me" && url !== "/api/auth/logout" && url !== "/api/auth/login") {
        return Response.json({ error: "Missing or invalid access token" }, { status: 401 });
      }
      if (failFindings > 0 && url.includes("/findings?") && new URL(url, "http://localhost").searchParams.get("severity") === "LOW") {
        failFindings--;
        return Response.json({error:"Temporary findings outage"},{status:503});
      }
      if (url.includes("/finding-context")) {
        if (delayReportContext) await delayReportContext;
        if (failReportContext > 0) {
          failReportContext--;
          return Response.json({error:"Report context temporarily unavailable"},{status:503});
        }
      }
      const cookieHeader = [...cookieJar.entries()].map(([k, v]) => `${k}=${encodeURIComponent(v.value)}`).join("; ");
      const reqHeaders = { ...(options.headers || {}) };
      if (cookieHeader && options.credentials !== "omit") {
        reqHeaders.cookie = cookieHeader;
      }
      const response = await app.inject({
        method: options.method,
        url: url.slice(4),
        headers: reqHeaders,
        payload: options.body,
        remoteAddress:`192.0.2.${++httpAddress%250+1}`,
      });
      const rawSetCookies = response.headers["set-cookie"];
      const setCookies = Array.isArray(rawSetCookies) ? rawSetCookies : rawSetCookies ? [rawSetCookies] : [];
      for (const rawCookie of setCookies) {
        const parts = rawCookie.split(";").map((s) => s.trim());
        const eq = parts[0].indexOf("=");
        if (eq <= 0) continue;
        const name = parts[0].slice(0, eq);
        const value = decodeURIComponent(parts[0].slice(eq + 1));
        const isHttpOnly = parts.some((p) => p.toLowerCase() === "httponly");
        const isCleared = parts.some((p) => p.toLowerCase() === "max-age=0");
        if (isCleared) {
          cookieJar.delete(name);
          if (!isHttpOnly) doc.cookie = `${name}=; Max-Age=0; Path=/`;
        } else {
          cookieJar.set(name, { value, httpOnly: isHttpOnly });
          if (!isHttpOnly) doc.cookie = `${name}=${encodeURIComponent(value)}; Path=/`;
        }
      }
      return new Response(response.body, { status: response.statusCode });
    };
    window.eval(bundleCode);
  }

  mountFreshBrowser();

  t.after(async () => {
    dom?.window.close();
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
    const tabs=[...doc.querySelectorAll('dialog [role="tab"]')];
    assert.equal(tabs.length,3);
    assert.equal(tabs[0].getAttribute('aria-selected'),'true');
    tabs[0].dispatchEvent(new window.KeyboardEvent("keydown",{key:"ArrowRight",bubbles:true}));
    await until(()=>tabs[1].getAttribute('aria-selected')==='true',"keyboard tab switch");
    tabs[1].dispatchEvent(new window.KeyboardEvent("keydown",{key:"Home",bubbles:true}));
    await until(()=>tabs[0].getAttribute('aria-selected')==='true',"keyboard home tab");
    tabs[1].click();
    await until(()=>tabs[1].getAttribute('aria-selected')==='true',"triage tab");
    assert.ok(doc.querySelector('[aria-label="Suggested remediation diff"]'));
    await seen("Illustrative rule example");
    const summary=text=>[...doc.querySelectorAll('dialog summary')].find(s=>s.textContent===text);
    summary("Review classification").click();
    await set("classification","FALSE_POSITIVE");await set("reviewReason","Reviewed the controlled fixture; example-only context.");await click("Save finding review");
    await until(()=>[...doc.querySelectorAll('dialog .badge')].some(b=>b.textContent.includes('false positive')),"false-positive classification");
    assert.equal(button("Create Bug Report"),undefined);
    await set("classification","ACCEPTED_RISK");await set("reviewReason","Reviewed fixture risk acceptance path.");await click("Save finding review");
    await until(()=>[...doc.querySelectorAll('dialog .badge')].some(b=>b.textContent.includes('accepted risk')),"accepted-risk classification");
    await set("classification","CONFIRMED");await set("reviewReason","Reviewed the fixture and input flow for this test.");await click("Save finding review");
    await until(()=>[...doc.querySelectorAll('dialog .badge')].some(b=>b.textContent==='confirmed'),"confirmed classification");
    summary("Finding suppression").click();await set("suppressionReason","Known fixture; suppressed for review.");await click("Suppress reviewed finding");await seen("Suppressed:");
    await set("suppressionReason","Restore the reviewed fixture finding.");await click("Unsuppress finding");await until(()=>!doc.querySelector('dialog').textContent.includes('Suppressed:'),"unsuppressed finding");
    await set("remediationDecision","REJECTED");await set("remediationReason","The illustrative change requires manual adaptation.");await click("Record remediation decision");await seen("Remediation review recorded.");
    tabs[2].click();
    await until(()=>tabs[2].getAttribute('aria-selected')==='true',"history tab");
    await seen("Observation and review history");
    tabs[0].click();
    await until(()=>tabs[0].getAttribute('aria-selected')==='true',"overview tab");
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
    await until(()=>doc.activeElement?.textContent?.includes("Back to report"),"inline finding focus");
    const dialogs=[...doc.querySelectorAll('dialog[open]')];assert.equal(dialogs.length,1);dialogs.at(-1).querySelector('[aria-label="Close dialog"]').click();
    await until(()=>doc.activeElement?.textContent?.includes("Open original finding"),"restored trigger focus");
    const detail=[...doc.querySelectorAll('summary')].find(s=>s.textContent==='Assignment and resolution notes');detail.click();
    const actor=await db.user.findUnique({where:{email}});await set("reportAssignee",actor.id);await set("resolutionNotes","Reviewed and assigned for focused verification.");await click("Save report assignment");await seen("Report assignment saved.");
    await click("Dynamic code execution");await seen("Assignment and resolution notes");
    assert.equal(doc.querySelector('[name="reportAssignee"]').value,actor.id);assert.equal(doc.querySelector('[name="resolutionNotes"]').value,"Reviewed and assigned for focused verification.");
    doc.querySelector('[aria-label="Close dialog"]').click();
  });
  await t.test("delayed or failed report context preserves assignment and supports retry",async()=>{
    const actor=await db.user.findUnique({where:{email}});
    let releaseContext;
    delayReportContext=new Promise(resolve=>{releaseContext=resolve;});
    await click("Dynamic code execution");
    await seen("Loading assignment options and linked finding…");
    assert.equal(doc.querySelector('[name="reportAssignee"]'),null);
    releaseContext();
    delayReportContext=null;
    await seen("Assignment and resolution notes");
    await seen("Open original finding");
    assert.equal(doc.querySelector('[name="reportAssignee"]').value,actor.id);
    assert.equal(doc.querySelector('[name="resolutionNotes"]').value,"Reviewed and assigned for focused verification.");
    doc.querySelector('[aria-label="Close dialog"]').click();
    failReportContext=1;
    await click("Dynamic code execution");
    await seen("Report context temporarily unavailable");
    assert.equal(doc.querySelector('[name="reportAssignee"]'),null);
    await click("Retry context");
    await seen("Assignment and resolution notes");
    assert.equal(doc.querySelector('[name="reportAssignee"]').value,actor.id);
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
    const secretRule=await until(()=>doc.querySelector('[name="rule-SECRET-CREDENTIAL"]'),"mandatory credential rule");
    assert.equal(secretRule.disabled,true);
    await seen("Mandatory");
    const checkbox=await until(()=>doc.querySelector('[name="rule-JS-DYNAMIC-EVAL"]'),"dynamic rule setting");checkbox.click();await set("ruleReason","Explicit rule override for this controlled test.");await click("Save scanner rule settings");
    await seen("Rule changes saved for future scans and recorded in the audit trail.");
    const actor=await db.user.findUnique({where:{email}});let repository;
    for(let i=0;i<100;i++){repository=await db.repository.findFirst({where:{owner:'qa',name:'fixture',project:{workspace:{createdById:actor.id}}}});if(repository?.ruleOverrides?.['JS-DYNAMIC-EVAL']===false)break;await new Promise(r=>setTimeout(r,20));}
    assert.equal(repository.ruleOverrides['JS-DYNAMIC-EVAL'],false);
  });
  await t.test("repository scanner view isolates scan operations and progress",async()=>{
    await click("Repository Scanner");
    await seen("Eligible files");
    await seen("Duration");
    assert.ok(doc.querySelector('[role="progressbar"]'));
    assert.equal(doc.body.textContent.includes("Connect a public GitHub repository"),false);
    assert.equal(doc.body.textContent.includes("Scan comparison"),false);
  });
  await t.test("workspace overview displays real latest-scan finding analytics",async()=>{
    await click("Overview");await seen("Repository finding overview");await seen("Latest-scan findings: 1");await seen("Unique current issues: 1");await seen("qa/fixture");
    assert.ok(doc.querySelector('[role="progressbar"][aria-label="qa/fixture file coverage"]'));
    await click("Refresh finding overview");await seen("Latest-scan findings: 1");
  });
  await t.test("repositories exceeding 100 eligible files complete coverage and manage partial-coverage warnings honestly", async () => {
    const css = await readFile(new URL("../src/styles.css", import.meta.url), "utf8");
    assert.equal(css.includes(".danger, [role=\"alert\"] {"), false);
    assert.ok(css.includes(".callout-warning { --tone: var(--warning); color: var(--secondary); }"));
    assert.ok(css.includes(".callout-warning .callout-title { color: var(--warning); }"));

    await click("GitHub Repositories");
    await set("repositoryUrl", "https://github.com/qa/large-repo");
    await click("Connect repository");
    await until(() => [...doc.querySelectorAll(".panel-head h2")].some(h => h.textContent.includes("qa/large-repo")), "connected large-repo");
    await click("Start scan");
    await seen("150 files inspected");
    assert.equal(doc.body.textContent.includes("Partial coverage"), false);

    await click("Overview");
    await seen("150/150 files inspected");
    await seen("Latest completed snapshot scope");
    assert.equal(doc.body.textContent.includes("Partial or unknown scan coverage"), false);

    await click("GitHub Repositories");
    await set("repositoryUrl", "https://github.com/qa/partial-repo");
    await click("Connect repository");
    await until(() => [...doc.querySelectorAll(".panel-head h2")].some(h => h.textContent.includes("qa/partial-repo")), "connected partial-repo");
    await click("Start scan");
    await seen("120 files inspected");
    await seen("Partial coverage");
    await seen("All 120 eligible files were inspected");
    await seen("UNRESOLVED_DEPENDENCY_RANGES");
    await seen("Unresolved dependency declarations (1)");
    assert.ok(doc.querySelector('[aria-label="Coverage diagnostics"]'));
    assert.ok(doc.querySelector(".callout.callout-warning"));

    await click("Overview");
    await seen("120/120 files inspected · Partial");
    await seen("Partial or unknown scan coverage");
    await seen("File inspection reached 100% of eligible files");
    await seen("UNRESOLVED_DEPENDENCY_RANGES");
    assert.ok(doc.querySelector(".callout.callout-warning"));
    assert.equal(doc.querySelector(".callout.callout-danger"), null);

    // Clicking Scan details navigates directly to Repository Scanner for that repo.
    const partialRow = [...doc.querySelectorAll(".coverage-table tbody tr")].find((r) =>
      r.textContent.includes("qa/partial-repo"),
    );
    assert.ok(partialRow);
    partialRow.querySelector("button.repo-scan-link").click();
    await seen("Repository Scanner");
    await seen("Unresolved dependency declarations (1)");
    const covRemSummary = [...doc.querySelectorAll("summary")].find((s) =>
      s.textContent.includes("Coverage limitation remediation"),
    );
    assert.ok(covRemSummary);
    covRemSummary.click();
    await seen("Generate and commit a deterministic lockfile");
  });
  await t.test(
    "Phase 10 finding details UI renders root cause, patch proposals, verification, developer report export, scanner navigation, and theme switching",
    async () => {
      await click("Findings");
      const repoSelect = await until(
        () => doc.querySelector('[aria-label="Connected repository"]'),
        "connected repository selector",
      );
      const fixtureOpt = [...repoSelect.options].find((o) => o.textContent.includes("qa/fixture"));
      assert.ok(fixtureOpt);
      repoSelect.value = fixtureOpt.value;
      repoSelect.dispatchEvent(new window.Event("change", { bubbles: true }));
      await seen("Potential findings:");

      // Verify Grouped Findings view toggle, group counts, and expand/collapse controls
      await click("Grouped by rule");
      await seen("Expand group (1)");
      await seen("Unique findings: 1");
      await seen("Affected locations: 1");
      await click("Expand group (1)");
      await seen("Collapse group (1)");
      await seen("src/index.js:1-1");
      await click("Individual findings");

      await click("Dynamic code execution");
      await seen("Root Cause");
      await seen("Confirmed evidence");
      await seen("Detector-based inference");
      await seen("Unknown information");
      const genBtn = button("Generate analysis");
      assert.ok(genBtn && !genBtn.disabled, "Generate analysis should remain enabled when external AI is unconfigured");
      genBtn.click();
      await seen("Deterministic analysis refreshed");
      const aiSetupSummary = [...doc.querySelectorAll("dialog summary")].find((s) =>
        s.textContent.includes("Configure AI provider"),
      );
      assert.ok(aiSetupSummary);
      aiSetupSummary.click();
      await seen("GROQ_API_KEY");
      await click("Export remediation report");
      await seen("Shareable Markdown report");

      const tabs = [...doc.querySelectorAll('dialog [role="tab"]')];
      tabs[1].click();
      await until(() => tabs[1].getAttribute("aria-selected") === "true", "fix & verification tab");
      await seen("Step-by-step implementation instructions");
      await seen("Recommended regression tests");
      await seen("Manual & rescan verification steps");
      const copyPatchBefore = button("Copy applicable patch");
      assert.ok(copyPatchBefore && copyPatchBefore.disabled, "Copy applicable patch should be disabled without validated patch");
      await click("Generate patch proposal");
      await seen("context validated patch proposal");
      await seen("Context-validated patch proposal diff");
      assert.ok(doc.querySelector('[aria-label="Context-validated patch proposal diff"]').textContent.includes("JSON.parse"));
      assert.equal(button("Copy applicable patch").disabled, false);

      tabs[0].click();
      await until(() => tabs[0].getAttribute("aria-selected") === "true", "overview tab");
      await click("Navigate to repository scanner");
      await seen("Repository Scanner");
      assert.equal(doc.querySelector("dialog[open]"), null);

      // Test grouped dependency findings, full OSV resolution, auto-candidate fix, and lockfile patch guard in UI
      await click("GitHub Repositories");
      await seen("Connect a public GitHub repository");
      await set("repositoryUrl", "https://github.com/qa/dep-repo");
      await click("Connect repository");
      await seen("qa/dep-repo");
      await click("Repository Scanner");
      const scanRepoSelect = await until(() => doc.querySelector('[aria-label="Connected repository"]'), "scanner repo selector");
      const depScanOpt = [...scanRepoSelect.options].find((o) => o.textContent.includes("qa/dep-repo"));
      assert.ok(depScanOpt);
      scanRepoSelect.value = depScanOpt.value;
      scanRepoSelect.dispatchEvent(new window.Event("change", { bubbles: true }));
      await until(() => doc.querySelector(".panel-head")?.textContent?.includes("qa/dep-repo"), "selected dep-repo in scanner");
      await click("Start scan");
      await seen("linkedom");
      await click("Findings");
      const depSelect = await until(() => doc.querySelector('[aria-label="Connected repository"]'), "repo selector");
      const depOpt = [...depSelect.options].find((o) => o.textContent.includes("qa/dep-repo"));
      assert.ok(depOpt);
      depSelect.value = depOpt.value;
      depSelect.dispatchEvent(new window.Event("change", { bubbles: true }));
      await seen("GHSA-link-1111-1111: linkedom");
      await click("Grouped by rule");
      await seen("linkedom@0.18.12");
      await seen("Expand group (2)");
      await click("Expand group (2)");
      await click("GHSA-link-1111-1111: linkedom");
      await seen("OSV advisory & dependency resolution");
      assert.ok(doc.querySelector("dialog .finding-summary-desc").textContent.includes("OSV advisory GHSA-link-1111-1111 resolved"));
      assert.equal(doc.querySelector("dialog .finding-summary-desc").textContent.includes("have not been resolved"), false);
      await seen("0.18.14");
      await seen("npm install linkedom@0.18.14");
      const depTabs = [...doc.querySelectorAll('dialog [role="tab"]')];
      depTabs[1].click();
      await until(() => depTabs[1].getAttribute("aria-selected") === "true", "dep fix tab");
      await seen("Override advisory candidate version");
      await click("Generate patch proposal");
      await seen("Lockfile regeneration required (automatic patch approval blocked)");
      assert.equal(button("Copy applicable patch").disabled, true);
      assert.equal(button("Approve patch proposal"), undefined);
      doc.querySelector('[aria-label="Close dialog"]').click();

      await click("Settings");
      await seen("Appearance");
      await click("LightHigh-contrast daylight surface");
      assert.equal(doc.documentElement.dataset.theme, "light");
      await click("DarkObsidian workspace with purple accents");
      assert.equal(doc.documentElement.dataset.theme, "dark");
    },
  );
  await t.test(
    "logout protects dashboard, browser refresh restores HttpOnly session without login flash, and expired/revoked sessions log out cleanly",
    async () => {
      assert.equal(cookieJar.has("bugsnap_session"), true);
      assert.equal(doc.cookie.includes("bugsnap_session"), false);
      assert.equal(window.localStorage.getItem("bugsnap.token"), null);

      // Simulate browser refresh while /auth/me is in flight: shows restoration loading state, never login flash.
      let releaseMe;
      delayAuthMe = new Promise((resolve) => {
        releaseMe = resolve;
      });
      mountFreshBrowser();
      await seen("Verifying your session…");
      assert.equal(doc.body.textContent.includes("Welcome back"), false);
      releaseMe();
      delayAuthMe = null;
      await seen("Workspace overview");
      await seen("Design QA");

      // Manual logout clears cookies and revokes session across refreshes.
      await click("Sign out");
      await seen("Welcome back");
      await seen("Signed out.");
      assert.equal(doc.querySelector("nav"), null);
      assert.equal(cookieJar.has("bugsnap_session"), false);

      // Refreshing after logout lands cleanly on sign-in without false expiration notice.
      mountFreshBrowser();
      await seen("Welcome back");
      assert.equal(doc.body.textContent.includes("Session expired"), false);

      // Sign back in, then trigger concurrent 401s across parallel Dashboard fetches on refresh.
      await signIn();
      await seen("Design QA");
      forceUnauthorizedAfterMe = true;
      mountFreshBrowser();
      await seen("Welcome back");
      await seen("Session expired. Sign in again.");
      forceUnauthorizedAfterMe = false;
      await until(() => !cookieJar.has("bugsnap_session"), "session cookie cleared after expiration");
      assert.equal(cookieJar.has("bugsnap_session"), false);

      // Race condition: expire's background logout is delayed while user immediately signs back in.
      await signIn();
      await seen("Design QA");
      let releaseDelayedLogout;
      delayLogout = new Promise((resolve) => {
        releaseDelayedLogout = resolve;
      });
      forceUnauthorizedAfterMe = true;
      mountFreshBrowser();
      await seen("Welcome back");
      await seen("Session expired. Sign in again.");
      forceUnauthorizedAfterMe = false;
      await set("email", email);
      await set("password", password);
      await click("Sign in");
      // Old logout resolves after user submitted sign-in; fresh login must wait and keep its session cookie.
      await new Promise((r) => setTimeout(r, 30));
      releaseDelayedLogout();
      delayLogout = null;
      await seen("Workspace overview");
      assert.equal(cookieJar.has("bugsnap_session"), true);

      // Expired JWT cookie on refresh returns 401, clears stale cookie, and shows sign-in cleanly.
      const expiredJwt = app.jwt.sign({ sub: "user-expired", iat: 1 });
      cookieJar.set("bugsnap_session", { value: expiredJwt, httpOnly: true });
      mountFreshBrowser();
      await seen("Welcome back");
      assert.equal(cookieJar.has("bugsnap_session"), false);
      assert.equal(doc.querySelector("nav"), null);

      // Invalid/tampered session cookie on refresh returns 401 and clears stale cookie.
      cookieJar.set("bugsnap_session", { value: "tampered.invalid.jwt", httpOnly: true });
      mountFreshBrowser();
      await seen("Welcome back");
      assert.equal(cookieJar.has("bugsnap_session"), false);

      // Workspace permissions & unauthorized API protection after browser refresh.
      const memberEmail = `member-${key}@example.test`;
      const memberReg = await app.inject({
        method: "POST",
        url: "/auth/register",
        remoteAddress: `192.0.2.${++httpAddress % 250 + 1}`,
        payload: { email: memberEmail, password, name: "Workspace Member" },
      });
      assert.equal(memberReg.statusCode, 201);
      const ownerUser = await db.user.findUnique({ where: { email } });
      const ownedWs = await db.workspace.findFirst({ where: { createdById: ownerUser.id } });
      await app.inject({
        method: "POST",
        url: `/workspaces/${ownedWs.id}/members`,
        remoteAddress: `192.0.2.${++httpAddress % 250 + 1}`,
        headers: {
          authorization: `Bearer ${(await app.inject({ method: "POST", url: "/auth/login", remoteAddress: `192.0.2.${++httpAddress % 250 + 1}`, payload: { email, password } })).json().accessToken}`,
        },
        payload: { email: memberEmail, role: "MEMBER" },
      });
      await set("email", memberEmail);
      await set("password", password);
      await click("Sign in");
      await seen("Workspace overview");
      mountFreshBrowser();
      await seen("Workspace overview");
      await seen("Design QA");
      // Member role badge is preserved across refresh and cannot create projects in the workspace.
      await click("Workspaces");
      await seen("member");
      const memberForbidden = await app.inject({
        method: "POST",
        url: "/projects",
        remoteAddress: `192.0.2.${++httpAddress % 250 + 1}`,
        headers: {
          cookie: `bugsnap_session=${encodeURIComponent(cookieJar.get("bugsnap_session").value)}; bugsnap_csrf=${encodeURIComponent(cookieJar.get("bugsnap_csrf").value)}`,
          "x-csrf-token": cookieJar.get("bugsnap_csrf").value,
        },
        payload: { workspaceId: ownedWs.id, name: "Denied", slug: "denied" },
      });
      assert.equal(memberForbidden.statusCode, 403);

      // Revoked session on server logs out cleanly on next browser refresh.
      const activeCookie = `bugsnap_session=${encodeURIComponent(cookieJar.get("bugsnap_session").value)}; bugsnap_csrf=${encodeURIComponent(cookieJar.get("bugsnap_csrf").value)}`;
      await app.inject({
        method: "POST",
        url: "/auth/logout",
        remoteAddress: `192.0.2.${++httpAddress % 250 + 1}`,
        headers: { cookie: activeCookie, "x-csrf-token": cookieJar.get("bugsnap_csrf").value },
        payload: {},
      });
      mountFreshBrowser();
      await seen("Welcome back");
      assert.equal(cookieJar.has("bugsnap_session"), false);
      assert.equal((await app.inject({ method: "GET", url: "/workspaces" })).statusCode, 401);

      await db.user.delete({ where: { email: memberEmail } });
    },
  );
});

test("Phase 11 GitHub fix UI: authorization, approval modal, PR workflow, recovery, merge notice, and lockfile regeneration", async (t) => {
  const db = createPrisma(testDatabaseUrl());
  const run = randomUUID();
  const ownerEmail = `p11-ui-owner-${run}@example.test`;
  const memberEmail = `p11-ui-member-${run}@example.test`;
  const password = randomBytes(16).toString("hex");
  const baseCommitSha = "a".repeat(40);
  const codeSource = "export const tls = { rejectUnauthorized: false };\n";
  const keepSource = "export const keep = 1;\n";
  const depManifest = JSON.stringify({ name: "p11-dep-ui", dependencies: { linkedom: "^0.18.12", lodash: "^4.17.21" } }, null, 2) + "\n";
  const depLock = JSON.stringify({
    name: "p11-dep-ui",
    lockfileVersion: 3,
    packages: {
      "": { name: "p11-dep-ui", version: "1.0.0" },
      "node_modules/linkedom": {
        version: "0.18.12",
        resolved: "https://registry.npmjs.org/linkedom/-/linkedom-0.18.12.tgz",
        integrity: "sha512-OldLinkedomHash==",
      },
      "node_modules/lodash": {
        version: "4.17.21",
        resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        integrity: "sha512-LodashHash==",
      },
    },
  }, null, 2) + "\n";

  const sha1 = (s) => {
    let h = 0;
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
    return h.toString(16).padStart(40, "0");
  };

  const repoStates = {
    "qa/p11-code": {
      refs: new Map([["main", baseCommitSha]]),
      commits: new Map(),
      trees: new Map(),
      blobs: new Map(),
      pulls: [],
      branchCreateCount: 0,
      commitCreateCount: 0,
      prCreateCount: 0,
    },
    "qa/p11-dep": {
      refs: new Map([["main", baseCommitSha]]),
      commits: new Map(),
      trees: new Map(),
      blobs: new Map(),
      pulls: [],
      branchCreateCount: 0,
      commitCreateCount: 0,
      prCreateCount: 0,
    },
  };

  const seedRepo = (key, files) => {
    const rs = repoStates[key];
    const entries = Object.entries(files).map(([path, content]) => {
      const bSha = sha1(`${key}:blob:${path}:${content}`);
      rs.blobs.set(bSha, content);
      return { path, type: "blob", mode: "100644", size: Buffer.byteLength(content, "utf8"), sha: bSha };
    });
    const tSha = sha1(`${key}:tree:${baseCommitSha}`);
    rs.trees.set(tSha, entries);
    rs.commits.set(baseCommitSha, { sha: baseCommitSha, treeSha: tSha, message: "Initial commit", parents: [] });
  };
  seedRepo("qa/p11-code", { "src/tls.ts": codeSource, "src/keep.ts": keepSource });
  seedRepo("qa/p11-dep", { "package.json": depManifest, "package-lock.json": depLock });

  const mockCtrl = { mode: "READ_ONLY", failStep: null };
  const github = new GithubService(async (url, init = {}) => {
    const method = (init.method ?? "GET").toUpperCase();
    const u = new URL(url);
    const repoMatch = u.pathname.match(/^\/repos\/([^/]+\/[^/]+)/);
    const rs = repoMatch ? repoStates[repoMatch[1]] : null;
    const body = init.body ? JSON.parse(String(init.body)) : null;
    if (!rs) return Response.json({ message: "Not Found" }, { status: 404 });

    if (method === "DELETE" && u.pathname.includes("/git/refs/")) {
      throw new Error("Remote branch deletion must never occur during recovery.");
    }
    if (/^\/repos\/[^/]+\/[^/]+$/.test(u.pathname) && method === "GET") {
      return Response.json(
        {
          private: false,
          default_branch: "main",
          description: "Phase 11 UI repo",
          language: "TypeScript",
          permissions: mockCtrl.mode === "AUTHORIZED" ? { pull: true, push: true, admin: false } : { pull: true, push: false, admin: false },
        },
        {
          headers: {
            "x-oauth-scopes": mockCtrl.mode === "AUTHORIZED" ? "repo" : "public_repo",
          },
        },
      );
    }
    if (u.pathname.includes("/branches/") && u.pathname.endsWith("/protection")) {
      return Response.json({ message: "Branch not protected" }, { status: 404 });
    }
    if (/\/branches\/[^/]+$/.test(u.pathname) && method === "GET") {
      const branch = decodeURIComponent(u.pathname.split("/").at(-1));
      const sha = rs.refs.get(branch);
      return sha
        ? Response.json({ name: branch, protected: false, commit: { sha } })
        : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.includes("/git/commits/") && method === "GET") {
      const sha = u.pathname.split("/").at(-1);
      const c = rs.commits.get(sha);
      return c ? Response.json({ sha: c.sha, tree: { sha: c.treeSha }, message: c.message }) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.includes("/commits/") && !u.pathname.includes("/git/") && method === "GET") {
      const sha = rs.refs.get("main") ?? baseCommitSha;
      return Response.json({ sha });
    }
    if (u.pathname.includes("/git/trees/") && method === "GET") {
      const sha = u.pathname.split("/").at(-1);
      const c = rs.commits.get(sha);
      const entries = rs.trees.get(c ? c.treeSha : sha);
      return entries ? Response.json({ truncated: false, tree: entries }) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.includes("/git/blobs/") && method === "GET") {
      const sha = u.pathname.split("/").at(-1);
      const content = rs.blobs.get(sha);
      return content !== undefined
        ? Response.json({ encoding: "base64", content: Buffer.from(content, "utf8").toString("base64") })
        : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.includes("/git/blobs") && method === "POST") {
      const raw = body.encoding === "base64" ? Buffer.from(body.content, "base64").toString("utf8") : String(body.content);
      const sha = sha1(`blob:new:${rs.blobs.size}:${raw}`);
      rs.blobs.set(sha, raw);
      return Response.json({ sha }, { status: 201 });
    }
    if (u.pathname.includes("/git/trees") && method === "POST") {
      const baseEntries = body.base_tree ? (rs.trees.get(body.base_tree) ?? []) : [];
      const next = new Map(baseEntries.map((e) => [e.path, { ...e }]));
      for (const item of body.tree) {
        next.set(item.path, { path: item.path, type: item.type ?? "blob", mode: item.mode ?? "100644", size: 100, sha: item.sha });
      }
      const entries = [...next.values()];
      const sha = sha1(`tree:new:${rs.trees.size}:${JSON.stringify(entries.map((e) => [e.path, e.sha]))}`);
      rs.trees.set(sha, entries);
      return Response.json({ sha }, { status: 201 });
    }
    if (u.pathname.includes("/git/commits") && method === "POST") {
      if (mockCtrl.failStep === "createCommit") return Response.json({ message: "Injected commit failure" }, { status: 500 });
      rs.commitCreateCount++;
      const sha = sha1(`commit:new:${rs.commitCreateCount}:${body.tree}`);
      rs.commits.set(sha, { sha, treeSha: body.tree, message: body.message, parents: body.parents });
      return Response.json({ sha }, { status: 201 });
    }
    if (u.pathname.includes("/git/ref/heads/") && method === "GET") {
      const branch = decodeURIComponent(u.pathname.split("/git/ref/heads/")[1]);
      const sha = rs.refs.get(branch);
      return sha ? Response.json({ ref: `refs/heads/${branch}`, object: { sha, type: "commit" } }) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.endsWith("/git/refs") && method === "POST") {
      const branch = String(body.ref).replace(/^refs\/heads\//, "");
      if (rs.refs.has(branch)) return Response.json({ message: "Reference already exists" }, { status: 422 });
      rs.branchCreateCount++;
      rs.refs.set(branch, body.sha);
      return Response.json({ ref: body.ref, object: { sha: body.sha, type: "commit" } }, { status: 201 });
    }
    if (u.pathname.includes("/git/refs/heads/") && method === "PATCH") {
      assert.notEqual(body.force, true);
      const branch = decodeURIComponent(u.pathname.split("/git/refs/heads/")[1]);
      assert.notEqual(branch, "main");
      rs.refs.set(branch, body.sha);
      return Response.json({ ref: `refs/heads/${branch}`, object: { sha: body.sha, type: "commit" } });
    }
    if (u.pathname.endsWith("/pulls") && method === "GET") {
      const head = u.searchParams.get("head") ?? "";
      const headBranch = head.includes(":") ? head.split(":")[1] : head;
      return Response.json(rs.pulls.filter((p) => (!headBranch || p.head.ref === headBranch) && (!u.searchParams.get("state") || u.searchParams.get("state") === "all" || p.state === u.searchParams.get("state"))));
    }
    if (u.pathname.endsWith("/pulls") && method === "POST") {
      rs.prCreateCount++;
      const num = rs.pulls.length + 1;
      const pr = {
        number: num,
        html_url: `https://github.com/${repoMatch[1]}/pull/${num}`,
        state: "open",
        merged: false,
        merged_at: null,
        merge_commit_sha: null,
        created_at: new Date().toISOString(),
        title: body.title,
        body: body.body,
        head: { ref: body.head, sha: rs.refs.get(body.head) },
        base: { ref: body.base },
      };
      rs.pulls.push(pr);
      return Response.json(pr, { status: 201 });
    }
    if (/\/pulls\/\d+$/.test(u.pathname) && method === "GET") {
      const num = Number(u.pathname.split("/").at(-1));
      const pr = rs.pulls.find((p) => p.number === num);
      return pr ? Response.json(pr) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    return Response.json({ message: "Not Found" }, { status: 404 });
  }, "ghp_ui_mock_token_1234567890abcdef");

  const dependencies = new DependencyScanner(async (_url, init) => {
    const body = JSON.parse(String(init?.body));
    return Response.json({
      results: body.queries.map((q) => (q.package.name === "linkedom" ? { vulns: [{ id: "GHSA-link-1111-1111" }] } : { vulns: [] })),
    });
  }, 0);
  const advisories = new OsvAdvisoryClient(async (url) => {
    if (url.endsWith("/GHSA-link-1111-1111")) {
      return Response.json({
        id: "GHSA-link-1111-1111",
        summary: "linkedom XSS bypass",
        severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N" }],
        affected: [{ package: { ecosystem: "npm", name: "linkedom" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0.18.0" }, { fixed: "0.18.14" }] }] }],
      });
    }
    return new Response("Not Found", { status: 404 });
  });

  const app = buildApp(db, randomBytes(32).toString("hex"), undefined, { github, dependencies, advisories });
  let dom;
  let window;
  let doc;
  const cookieJar = new Map();
  let httpAddress = 0;

  const dist = new URL("../dist/", import.meta.url);
  const html = await readFile(new URL("index.html", dist), "utf8");
  const scriptPath = html.match(/src="\/(assets\/[^"]+\.js)"/)[1];
  const bundleCode = await readFile(new URL(scriptPath, dist), "utf8");

  function mountBrowser() {
    if (dom) dom.window.close();
    dom = new JSDOM('<main id="root"></main>', { url: "http://localhost/", runScripts: "outside-only" });
    window = dom.window;
    doc = window.document;
    for (const [name, entry] of cookieJar.entries()) {
      if (!entry.httpOnly) doc.cookie = `${name}=${encodeURIComponent(entry.value)}; Path=/`;
    }
    window.HTMLDialogElement.prototype.showModal = function () {
      this.setAttribute("open", "");
    };
    window.HTMLDialogElement.prototype.close = function () {
      this.removeAttribute("open");
    };
    window.fetch = async (url, options = {}) => {
      assert.ok(url.startsWith("/api/"));
      const cookieHeader = [...cookieJar.entries()].map(([k, v]) => `${k}=${encodeURIComponent(v.value)}`).join("; ");
      const reqHeaders = { ...(options.headers || {}) };
      if (cookieHeader && options.credentials !== "omit") reqHeaders.cookie = cookieHeader;
      const response = await app.inject({
        method: options.method,
        url: url.slice(4),
        headers: reqHeaders,
        payload: options.body,
        remoteAddress: `198.51.100.${(++httpAddress % 240) + 1}`,
      });
      const rawSetCookies = response.headers["set-cookie"];
      const setCookies = Array.isArray(rawSetCookies) ? rawSetCookies : rawSetCookies ? [rawSetCookies] : [];
      for (const rawCookie of setCookies) {
        const parts = rawCookie.split(";").map((s) => s.trim());
        const eq = parts[0].indexOf("=");
        if (eq <= 0) continue;
        const name = parts[0].slice(0, eq);
        const value = decodeURIComponent(parts[0].slice(eq + 1));
        const isHttpOnly = parts.some((p) => p.toLowerCase() === "httponly");
        const isCleared = parts.some((p) => p.toLowerCase() === "max-age=0");
        if (isCleared) {
          cookieJar.delete(name);
          if (!isHttpOnly) doc.cookie = `${name}=; Max-Age=0; Path=/`;
        } else {
          cookieJar.set(name, { value, httpOnly: isHttpOnly });
          if (!isHttpOnly) doc.cookie = `${name}=${encodeURIComponent(value)}; Path=/`;
        }
      }
      return new Response(response.body, { status: response.statusCode });
    };
    window.eval(bundleCode);
  }

  t.after(async () => {
    dom?.window.close();
    try {
      const ownerUser = await db.user.findUnique({ where: { email: ownerEmail } });
      if (ownerUser) await db.workspace.deleteMany({ where: { createdById: ownerUser.id } });
      await db.user.deleteMany({ where: { email: { in: [ownerEmail, memberEmail] } } });
    } finally {
      await app.close();
      await db.$disconnect();
    }
  });

  async function until(fn, labelText) {
    for (let i = 0; i < 160; i++) {
      const value = fn();
      if (value) return value;
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error(
      "Timed out waiting for: " +
        labelText +
        "\nDialogs: " +
        [...doc.querySelectorAll("dialog")]
          .map((d, idx) => `[${idx}:${d.hasAttribute("open")}] ` + d.textContent.slice(0, 400) + " ... " + d.textContent.slice(-600))
          .join("\n---\n"),
    );
  }
  const seen = (text) => until(() => doc.body.textContent.includes(text), text);
  const button = (text) => [...doc.querySelectorAll("button")].find((b) => b.textContent.trim().includes(text));
  const click = async (text) => {
    const b = await until(() => {
      const el = button(text);
      return el && !el.disabled ? el : null;
    }, "button:" + text);
    const form = b.closest("form");
    if (form && b.type === "submit") {
      if (!form.checkValidity()) {
        throw new Error(
          `Invalid form when clicking '${text}'; checkboxes=${[...form.querySelectorAll("input[type=checkbox]")].map((c) => c.checked)} totalCbs=${doc.querySelectorAll(".checkbox-inline input[type=checkbox]").length} formHtml=${form.innerHTML.slice(0, 400)}`,
        );
      }
      form.dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
    } else {
      b.click();
    }
  };
  const set = async (name, value) => {
    const input = await until(() => doc.querySelector(`[name="${name}"]`), `input:${name}`);
    const proto = input.tagName === "TEXTAREA" ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) {
      setter.call(input, value);
      input.dispatchEvent(new window.Event("input", { bubbles: true }));
      input.dispatchEvent(new window.Event("change", { bubbles: true }));
    } else {
      input.value = value;
    }
  };

  mountBrowser();
  await seen("Welcome back");
  await click("Create an account");
  await set("name", "P11 Owner");
  await set("email", ownerEmail);
  await set("password", password);
  await set("confirm", password);
  await click("Create account");
  await seen("Workspace overview");

  await click("+ New workspace");
  await set("name", "Phase 11 UI WS");
  await set("slug", `p11-ui-${run}`);
  await click("Create workspace");
  await seen("Workspace members");

  await click("Projects");
  await click("+ New project");
  await set("name", "P11 UI Project");
  await set("slug", "p11-ui-proj");
  await set("description", "Phase 11 UI testing");
  await click("Create project");
  await seen("Phase 11 UI testing");

  const ownerAuthHeaders = () => ({
    cookie: `bugsnap_session=${encodeURIComponent(cookieJar.get("bugsnap_session").value)}; bugsnap_csrf=${encodeURIComponent(cookieJar.get("bugsnap_csrf").value)}`,
    "x-csrf-token": cookieJar.get("bugsnap_csrf").value,
  });

  // Connect and scan code repo + dep repo
  await click("GitHub Repositories");
  await seen("Connect a public GitHub repository");
  await set("repositoryUrl", "https://github.com/qa/p11-code");
  await click("Connect repository");
  await seen("qa/p11-code");

  await click("Repository Scanner");
  const selectRepoInView = async (repoFullName) => {
    const sel = await until(() => doc.querySelector('[aria-label="Connected repository"]'), `select:${repoFullName}`);
    const opt = [...sel.options].find((o) => o.textContent.includes(repoFullName));
    assert.ok(opt, `Missing option ${repoFullName}`);
    sel.value = opt.value;
    sel.dispatchEvent(new window.Event("change", { bubbles: true }));
    await until(() => doc.body.textContent.includes(repoFullName), `active:${repoFullName}`);
  };
  await selectRepoInView("qa/p11-code");
  await click("Start scan");
  await seen("src/tls.ts");

  await click("GitHub Repositories");
  await set("repositoryUrl", "https://github.com/qa/p11-dep");
  await click("Connect repository");
  await seen("qa/p11-dep");

  await click("Repository Scanner");
  await selectRepoInView("qa/p11-dep");
  await click("Start scan");
  await seen("linkedom");

  // Register & add workspace member
  await app.inject({
    method: "POST",
    url: "/auth/register",
    remoteAddress: `198.51.100.${(++httpAddress % 240) + 1}`,
    payload: { email: memberEmail, password, name: "P11 Member" },
  });
  const ownerUser = await db.user.findUnique({ where: { email: ownerEmail } });
  const ws = await db.workspace.findFirst({ where: { createdById: ownerUser.id } });
  const addMemRes = await app.inject({
    method: "POST",
    url: `/workspaces/${ws.id}/members`,
    remoteAddress: `198.51.100.${(++httpAddress % 240) + 1}`,
    headers: ownerAuthHeaders(),
    payload: { email: memberEmail, role: "MEMBER" },
  });
  assert.equal(addMemRes.statusCode, 201);

  const openFindingFixTab = async (repoName, searchSubstr) => {
    await click("Findings");
    await selectRepoInView(repoName);
    await seen(searchSubstr);
    const rowBtn = await until(
      () => [...doc.querySelectorAll("button")].find((b) => b.textContent.toLowerCase().includes(searchSubstr.toLowerCase())),
      `finding:${searchSubstr}`,
    );
    rowBtn.click();
    const tabs = await until(() => {
      const els = [...doc.querySelectorAll('dialog [role="tab"]')];
      return els.length >= 2 ? els : null;
    }, "finding modal tabs");
    tabs[1].click();
    await until(() => tabs[1].getAttribute("aria-selected") === "true", "fix & verification tab");
  };

  // Switch to Findings -> inspect code finding under READ_ONLY mode
  await openFindingFixTab("qa/p11-code", "tls");
  await seen("Read-only repository access");
  await click("Generate patch proposal");
  await seen("context validated patch proposal");
  await seen("Review proposed changes before approval or GitHub submission");
  await seen("qa/p11-code");
  await set("patchApprovalReason", "Verified TLS patch diff in UI.");
  await click("Approve patch proposal");
  await seen("Developer approved — bound to commit & patch digest");
  const blockedBtn = await until(() => button("Create GitHub pull request"), "Create PR button");
  assert.equal(blockedBtn.disabled, true);

  // Grant AUTHORIZED write access, remount to refresh status, test partial failure & retry recovery
  mockCtrl.mode = "AUTHORIZED";
  mockCtrl.failStep = "createCommit";
  mountBrowser();
  await seen("Workspace overview");
  await openFindingFixTab("qa/p11-code", "tls");
  await seen("Authorized repository write access");
  const checkConfirmBox = async (label = "confirm checkbox") => {
    const getCb = () => button("Confirm & create pull request")?.closest("form")?.querySelector("input[type=checkbox]");
    const cb = await until(getCb, label);
    cb.click();
    if (!cb.checked) {
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "checked")?.set;
      if (setter) setter.call(cb, true);
      cb.checked = true;
      cb.dispatchEvent(new window.Event("change", { bubbles: true }));
    }
    await until(() => getCb()?.checked === true, `${label}:checked`);
  };

  await click("Create GitHub pull request");
  await seen("Confirm GitHub pull request creation");
  await checkConfirmBox("confirm checkbox 1");
  await click("Confirm & create pull request");
  await seen("Failed or blocked");
  await seen("Retry GitHub pull request");
  assert.equal(
    repoStates["qa/p11-code"].branchCreateCount,
    1,
    doc.querySelector(".github-fix-card")?.textContent ?? doc.body.textContent.slice(-1000),
  );

  // Retry succeeds cleanly without recreating branch
  mockCtrl.failStep = null;
  await click("Retry GitHub pull request");
  await seen("Confirm GitHub pull request creation");
  await checkConfirmBox("confirm checkbox 2");
  await click("Confirm & create pull request");
  await seen("Pull request open");
  await seen("Open pull request");
  assert.equal(
    repoStates["qa/p11-code"].branchCreateCount,
    1,
    doc.querySelector(".github-fix-card")?.textContent ?? doc.body.textContent.slice(-1000),
  );
  assert.equal(repoStates["qa/p11-code"].commitCreateCount, 1);
  assert.equal(repoStates["qa/p11-code"].prCreateCount, 1);
  assert.equal(repoStates["qa/p11-code"].refs.get("main"), baseCommitSha);

  // Merge PR remotely -> refresh status -> displays verification pending notice without marking FIXED
  const pr = repoStates["qa/p11-code"].pulls[0];
  pr.state = "closed";
  pr.merged = true;
  pr.merged_at = new Date().toISOString();
  pr.merge_commit_sha = "f".repeat(40);
  await click("Refresh pull request status");
  await seen("Fix merged — verification pending.");
  await seen("Pull request merged");
  await seen("Open repository scanner for verification");
  await seen("Finding classification: needs review");
  doc.querySelector('[aria-label="Close dialog"]')?.click();

  // Switch to dependency finding -> lockfile regeneration safety + validated multi-file PR
  await openFindingFixTab("qa/p11-dep", "linkedom");
  await click("Generate patch proposal");
  await seen("Lockfile regeneration required (automatic patch approval blocked)");
  assert.equal(button("Approve patch proposal"), undefined);

  const regenDisclosure = [...doc.querySelectorAll("summary")].find((s) => s.textContent.includes("Submit developer-regenerated"))?.closest("details");
  assert.ok(regenDisclosure, "Expected regenerated lockfile disclosure");
  regenDisclosure.open = true;
  const pkgV2 = depManifest.replace("^0.18.12", "^0.18.14");
  const lockV2 = depLock
    .replace("0.18.12", "0.18.14")
    .replace("linkedom-0.18.12.tgz", "linkedom-0.18.14.tgz")
    .replace("OldLinkedomHash==", "NewLinkedomHash==");
  await set("lockfileContent", lockV2);
  await set("manifestContent", pkgV2);
  await click("Validate regenerated lockfile");
  await seen("context validated patch proposal");
  await seen("package-lock.json");

  await set("patchApprovalReason", "Verified regenerated manifest and lockfile diff.");
  await click("Approve patch proposal");
  await seen("Developer approved — bound to commit & patch digest");
  await click("Create GitHub pull request");
  await seen("Confirm GitHub pull request creation");
  await checkConfirmBox("confirm checkbox 3");
  await click("Confirm & create pull request");
  await seen("Pull request open");
  assert.equal(repoStates["qa/p11-dep"].prCreateCount, 1);

  // Member read-only UI check: cannot approve or create PRs
  cookieJar.clear();
  mountBrowser();
  await seen("Welcome back");
  await set("email", memberEmail);
  await set("password", password);
  await click("Sign in");
  await seen("Workspace overview");
  await openFindingFixTab("qa/p11-code", "tls");
  await seen("Workspace Owner or Admin required");
  assert.equal(button("Create GitHub pull request"), undefined);
  await seen("Fix merged — verification pending.");
});

test("Phase 12 post-merge verification UI: policy, manual Verify Fix, failed retry, verified report, scan comparison, and regression reopening", async (t) => {
  const db = createPrisma(testDatabaseUrl());
  const run = randomUUID();
  const ownerEmail = `p12-ui-owner-${run}@example.test`;
  const password = randomBytes(16).toString("hex");
  const commit1 = "1".repeat(40);
  const badTlsSource = "export const tls = { rejectUnauthorized: false };\n";
  const goodTlsSource = "export const tls = { rejectUnauthorized: true };\n";

  const sha1 = (s) => {
    let h = 0;
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
    return h.toString(16).padStart(40, "0");
  };

  const rs = {
    refs: new Map([["main", commit1]]),
    commits: new Map(),
    trees: new Map(),
    blobs: new Map(),
    pulls: [],
    failTreeForCommit: new Set(),
  };

  const addCommit = (commitSha, filesMap, parents = []) => {
    const entries = Object.entries(filesMap).map(([path, content]) => {
      const bSha = sha1(`${commitSha}:blob:${path}:${content}`);
      rs.blobs.set(bSha, content);
      return { path, type: "blob", mode: "100644", size: Buffer.byteLength(content, "utf8"), sha: bSha };
    });
    const tSha = sha1(`${commitSha}:tree:${entries.map((e) => `${e.path}:${e.sha}`).join("|")}`);
    rs.trees.set(tSha, entries);
    rs.commits.set(commitSha, { sha: commitSha, treeSha: tSha, message: `Commit ${commitSha.slice(0, 8)}`, parents });
  };
  addCommit(commit1, { "src/tls.ts": badTlsSource, "src/app.ts": "export const ok = true;\n" });

  const github = new GithubService(async (url, init = {}) => {
    const method = (init.method ?? "GET").toUpperCase();
    const u = new URL(url);
    const body = init.body ? JSON.parse(String(init.body)) : null;

    if (/^\/repos\/[^/]+\/[^/]+$/.test(u.pathname) && method === "GET") {
      return Response.json(
        {
          private: false,
          default_branch: "main",
          description: "Phase 12 UI repo",
          language: "TypeScript",
          permissions: { pull: true, push: true, admin: false },
        },
        { headers: { "x-oauth-scopes": "repo" } },
      );
    }
    if (u.pathname.includes("/branches/") && u.pathname.endsWith("/protection")) {
      return Response.json({ message: "Not protected" }, { status: 404 });
    }
    if (/\/branches\/[^/]+$/.test(u.pathname) && method === "GET") {
      const branch = decodeURIComponent(u.pathname.split("/").at(-1));
      const sha = rs.refs.get(branch);
      return sha ? Response.json({ name: branch, protected: false, commit: { sha } }) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.includes("/git/commits/") && method === "GET") {
      const sha = u.pathname.split("/").at(-1);
      const c = rs.commits.get(sha);
      return c ? Response.json({ sha: c.sha, tree: { sha: c.treeSha }, message: c.message }) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.includes("/commits/") && !u.pathname.includes("/git/") && method === "GET") {
      return Response.json({ sha: rs.refs.get("main") ?? commit1 });
    }
    if (u.pathname.includes("/git/trees/") && method === "GET") {
      const sha = u.pathname.split("/").at(-1);
      if (rs.failTreeForCommit.has(sha)) return Response.json({ message: "Tree unavailable" }, { status: 502 });
      const c = rs.commits.get(sha);
      const entries = rs.trees.get(c ? c.treeSha : sha);
      return entries ? Response.json({ truncated: false, tree: entries }) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.includes("/git/blobs/") && method === "GET") {
      const content = rs.blobs.get(u.pathname.split("/").at(-1));
      return content !== undefined
        ? Response.json({ encoding: "base64", content: Buffer.from(content, "utf8").toString("base64") })
        : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.includes("/git/blobs") && method === "POST") {
      const raw = body.encoding === "base64" ? Buffer.from(body.content, "base64").toString("utf8") : String(body.content);
      const sha = sha1(`blob:new:${rs.blobs.size}:${raw}`);
      rs.blobs.set(sha, raw);
      return Response.json({ sha }, { status: 201 });
    }
    if (u.pathname.includes("/git/trees") && method === "POST") {
      const baseEntries = body.base_tree ? (rs.trees.get(body.base_tree) ?? []) : [];
      const next = new Map(baseEntries.map((e) => [e.path, { ...e }]));
      for (const item of body.tree) {
        next.set(item.path, { path: item.path, type: item.type ?? "blob", mode: item.mode ?? "100644", size: 100, sha: item.sha });
      }
      const entries = [...next.values()];
      const sha = sha1(`tree:new:${rs.trees.size}:${JSON.stringify(entries.map((e) => [e.path, e.sha]))}`);
      rs.trees.set(sha, entries);
      return Response.json({ sha }, { status: 201 });
    }
    if (u.pathname.includes("/git/commits") && method === "POST") {
      const sha = sha1(`commit:new:${rs.commits.size}:${body.tree}`);
      rs.commits.set(sha, { sha, treeSha: body.tree, message: body.message, parents: body.parents });
      return Response.json({ sha }, { status: 201 });
    }
    if (u.pathname.includes("/git/ref/heads/") && method === "GET") {
      const branch = decodeURIComponent(u.pathname.split("/git/ref/heads/")[1]);
      const sha = rs.refs.get(branch);
      return sha ? Response.json({ ref: `refs/heads/${branch}`, object: { sha, type: "commit" } }) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    if (u.pathname.endsWith("/git/refs") && method === "POST") {
      const branch = String(body.ref).replace(/^refs\/heads\//, "");
      rs.refs.set(branch, body.sha);
      return Response.json({ ref: body.ref, object: { sha: body.sha, type: "commit" } }, { status: 201 });
    }
    if (u.pathname.includes("/git/refs/heads/") && method === "PATCH") {
      const branch = decodeURIComponent(u.pathname.split("/git/refs/heads/")[1]);
      rs.refs.set(branch, body.sha);
      return Response.json({ ref: `refs/heads/${branch}`, object: { sha: body.sha } });
    }
    if (u.pathname.endsWith("/pulls") && method === "GET") {
      return Response.json([]);
    }
    if (u.pathname.endsWith("/pulls") && method === "POST") {
      const pr = {
        number: rs.pulls.length + 1,
        html_url: `https://github.com/qa/p12-ui/pull/${rs.pulls.length + 1}`,
        state: "open",
        merged: false,
        merged_at: null,
        merge_commit_sha: null,
        created_at: new Date().toISOString(),
        title: body.title,
        body: body.body,
        head: { ref: body.head, sha: rs.refs.get(body.head) },
        base: { ref: body.base },
      };
      rs.pulls.push(pr);
      return Response.json(pr, { status: 201 });
    }
    if (/\/pulls\/\d+$/.test(u.pathname) && method === "GET") {
      const pr = rs.pulls.find((p) => p.number === Number(u.pathname.split("/").at(-1)));
      return pr ? Response.json(pr) : Response.json({ message: "Not Found" }, { status: 404 });
    }
    return Response.json({ message: "Not Found" }, { status: 404 });
  }, "ghp_p12_ui_token_1234567890abcdef");

  const dependencies = new DependencyScanner(async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    return Response.json({ results: (body.queries ?? []).map(() => ({ vulns: [] })) });
  }, 0);
  const advisories = new OsvAdvisoryClient(async () => new Response("Not Found", { status: 404 }));

  const app = buildApp(db, randomBytes(32).toString("hex"), undefined, { github, dependencies, advisories });
  let dom;
  let window;
  let doc;
  const cookieJar = new Map();
  let httpAddress = 0;

  const dist = new URL("../dist/", import.meta.url);
  const html = await readFile(new URL("index.html", dist), "utf8");
  const scriptPath = html.match(/src="\/(assets\/[^"]+\.js)"/)[1];
  const bundleCode = await readFile(new URL(scriptPath, dist), "utf8");

  function mountBrowser() {
    if (dom) dom.window.close();
    dom = new JSDOM('<main id="root"></main>', { url: "http://localhost/", runScripts: "outside-only" });
    window = dom.window;
    doc = window.document;
    for (const [name, entry] of cookieJar.entries()) {
      if (!entry.httpOnly) doc.cookie = `${name}=${encodeURIComponent(entry.value)}; Path=/`;
    }
    window.HTMLDialogElement.prototype.showModal = function () {
      this.setAttribute("open", "");
    };
    window.HTMLDialogElement.prototype.close = function () {
      this.removeAttribute("open");
    };
    window.fetch = async (url, options = {}) => {
      assert.ok(url.startsWith("/api/"));
      const cookieHeader = [...cookieJar.entries()].map(([k, v]) => `${k}=${encodeURIComponent(v.value)}`).join("; ");
      const reqHeaders = { ...(options.headers || {}) };
      if (cookieHeader && options.credentials !== "omit") reqHeaders.cookie = cookieHeader;
      const response = await app.inject({
        method: options.method,
        url: url.slice(4),
        headers: reqHeaders,
        payload: options.body,
        remoteAddress: `198.51.100.${(++httpAddress % 220) + 1}`,
      });
      const rawSetCookies = response.headers["set-cookie"];
      const setCookies = Array.isArray(rawSetCookies) ? rawSetCookies : rawSetCookies ? [rawSetCookies] : [];
      for (const rawCookie of setCookies) {
        const parts = rawCookie.split(";").map((s) => s.trim());
        const eq = parts[0].indexOf("=");
        if (eq <= 0) continue;
        const name = parts[0].slice(0, eq);
        const value = decodeURIComponent(parts[0].slice(eq + 1));
        const isHttpOnly = parts.some((p) => p.toLowerCase() === "httponly");
        const isCleared = parts.some((p) => p.toLowerCase() === "max-age=0");
        if (isCleared) {
          cookieJar.delete(name);
          if (!isHttpOnly) doc.cookie = `${name}=; Max-Age=0; Path=/`;
        } else {
          cookieJar.set(name, { value, httpOnly: isHttpOnly });
          if (!isHttpOnly) doc.cookie = `${name}=${encodeURIComponent(value)}; Path=/`;
        }
      }
      return new Response(response.body, { status: response.statusCode });
    };
    window.eval(bundleCode);
  }

  t.after(async () => {
    dom?.window.close();
    try {
      const ownerUser = await db.user.findUnique({ where: { email: ownerEmail } });
      if (ownerUser) await db.workspace.deleteMany({ where: { createdById: ownerUser.id } });
      await db.user.deleteMany({ where: { email: ownerEmail } });
    } finally {
      await app.close();
      await db.$disconnect();
    }
  });

  async function until(fn, labelText) {
    for (let i = 0; i < 180; i++) {
      const value = fn();
      if (value) return value;
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error(
      "Timed out waiting for: " +
        labelText +
        "\nVerifyCard: " +
        (doc.querySelector(".fix-verification-card")?.textContent ?? "NONE") +
        "\nGithubCard: " +
        (doc.querySelector(".github-fix-card")?.textContent ?? "NONE") +
        "\nBody tail: " +
        doc.body.textContent.slice(-1000),
    );
  }
  const seen = (text) => until(() => doc.body.textContent.includes(text), text);
  const button = (text) => [...doc.querySelectorAll("button")].find((b) => b.textContent.trim().includes(text));
  const click = async (text) => {
    const b = await until(() => {
      const el = button(text);
      return el && !el.disabled ? el : null;
    }, "button:" + text);
    const form = b.closest("form");
    if (form && b.type === "submit") {
      form.dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
    } else {
      b.click();
    }
  };
  const set = async (name, value) => {
    const input = await until(() => doc.querySelector(`[name="${name}"]`), `input:${name}`);
    const proto = input.tagName === "TEXTAREA" ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) {
      setter.call(input, value);
      input.dispatchEvent(new window.Event("input", { bubbles: true }));
      input.dispatchEvent(new window.Event("change", { bubbles: true }));
    } else {
      input.value = value;
    }
  };

  mountBrowser();
  await seen("Welcome back");
  await click("Create an account");
  await set("name", "P12 UI Owner");
  await set("email", ownerEmail);
  await set("password", password);
  await set("confirm", password);
  await click("Create account");
  await seen("Workspace overview");

  await click("+ New workspace");
  await set("name", "Phase 12 UI WS");
  await set("slug", `p12-ui-${run}`);
  await click("Create workspace");
  await seen("Workspace members");

  await click("Projects");
  await click("+ New project");
  await set("name", "P12 UI Project");
  await set("slug", "p12-ui");
  await set("description", "Phase 12 browser UI lifecycle verification");
  await click("Create project");
  await seen("Phase 12 browser UI lifecycle verification");

  await click("GitHub Repositories");
  await set("repositoryUrl", "https://github.com/qa/p12-ui");
  await click("Connect repository");
  await seen("qa/p12-ui");

  // Disable auto-verify and enable auto-close via Policy UI
  await seen("Automatically queue commit-pinned verification scan");
  const toggleCb = async (idx, targetVal) => {
    const getCb = () => doc.querySelectorAll('.verification-policy-card input[type="checkbox"]')[idx];
    const cb = await until(getCb, `policyCb:${idx}`);
    if (cb.checked !== targetVal) {
      cb.click();
      if (cb.checked !== targetVal) {
        const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "checked")?.set;
        if (setter) setter.call(cb, targetVal);
        cb.checked = targetVal;
        cb.dispatchEvent(new window.Event("change", { bubbles: true }));
      }
    }
    await until(() => getCb()?.checked === targetVal, `policyCb:${idx}:${targetVal}`);
  };
  await toggleCb(0, false); // disable autoVerifyOnMerge
  await toggleCb(1, true); // enable autoCloseLinkedReports
  await click("Save verification policy");
  await seen("Verification policy saved for repository.");
  await seen("Manual verify");

  await click("Repository Scanner");
  await click("Start scan");
  await seen("src/tls.ts");

  await click("Findings");
  await seen("tls");
  const rowBtn = await until(
    () => [...doc.querySelectorAll("button")].find((b) => b.textContent.toLowerCase().includes("tls")),
    "finding row",
  );
  rowBtn.click();

  // Convert finding to BugReport first on Overview/Triage tab
  const bugCheck = await until(
    () => doc.querySelector('.convert-report-box input[type="checkbox"]'),
    "bug report review checkbox",
  );
  if (!bugCheck.checked) bugCheck.click();
  await click("Create Bug Report");
  await seen("Bug report created from finding.");

  // Re-open finding -> switch to Fix & Verification tab -> generate -> approve -> create PR
  const rowBtn2 = await until(
    () => [...doc.querySelectorAll("button")].find((b) => b.textContent.toLowerCase().includes("tls")),
    "finding row reopen",
  );
  rowBtn2.click();
  const tabs = await until(() => {
    const els = [...doc.querySelectorAll('dialog [role="tab"]')];
    return els.length >= 2 ? els : null;
  }, "finding modal tabs");
  tabs[1].click();
  await click("Generate patch proposal");
  await seen("context validated patch proposal");
  await set("patchApprovalReason", "Verified fix in Phase 12 UI test.");
  await click("Approve patch proposal");
  await seen("Developer approved — bound to commit & patch digest");
  await click("Create GitHub pull request");
  await seen("Confirm GitHub pull request creation");
  const confirmCb = [...doc.querySelectorAll('dialog input[type="checkbox"]')].find((c) => c.required);
  confirmCb.click();
  await click("Confirm & create pull request");
  await seen("Pull request open");

  // Simulate merge on commit2 that fails tree fetch first -> test manual Verify Fix & Retry Failed Verification
  const mergeSha = "2".repeat(40);
  addCommit(mergeSha, { "src/tls.ts": goodTlsSource, "src/app.ts": "export const ok = true;\n" }, [commit1]);
  rs.failTreeForCommit.add(mergeSha);
  rs.refs.set("main", mergeSha);
  rs.pulls[0].state = "closed";
  rs.pulls[0].merged = true;
  rs.pulls[0].merged_at = new Date().toISOString();
  rs.pulls[0].merge_commit_sha = mergeSha;

  await click("Refresh pull request status");
  await seen("Pull request merged");
  await seen("Verify Fix");

  // Manual Verify Fix triggers scan -> fails -> Retry Failed Verification recovers!
  await click("Verify Fix");
  await seen("Retry Failed Verification");
  rs.failTreeForCommit.delete(mergeSha);
  await click("Retry Failed Verification");
  await seen("Verified detector fix");
  await seen("Finding classification: needs review");
  await until(() => doc.querySelector('.fix-verification-card .badge.CLOSED'), "closed linked bug report badge");

  // View Verification Report modal
  await click("View Verification Report");
  await seen("VERIFIED_DETECTOR_FIX");
  await click("Close report");

  // Navigate to Compare Scans
  await click("Compare Scans");
  await seen("Before and after comparison summary");
  await seen("Verified fixes");

  // Reintroduce regression in new scan and check reopened status
  const regressSha = "3".repeat(40);
  addCommit(regressSha, { "src/tls.ts": badTlsSource, "src/app.ts": "export const ok = true;\n" }, [mergeSha]);
  rs.refs.set("main", regressSha);
  await click("Repository Scanner");
  await click("Start scan");
  await seen("Repository scan completed.");
  await seen("src/tls.ts");
  await click("Findings");
  const rowBtn3 = await until(
    () => [...doc.querySelectorAll("table button")].find((b) => b.textContent.toLowerCase().includes("tls")),
    "regressed finding row",
  );
  rowBtn3.click();
  const tabsReg = await until(() => {
    const els = [...doc.querySelectorAll('dialog [role="tab"]')];
    return els.length >= 2 ? els : null;
  }, "regressed finding tabs");
  tabsReg[1].click();
  await seen("Finding regressed");
  doc.querySelector('[aria-label="Close dialog"]')?.click();
  await click("Bug Reports");
  await until(() => doc.querySelector('table .badge.OPEN'), "reopened OPEN bug report badge");
});
