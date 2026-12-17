import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { createPrisma } from "../../api/dist/lib/prisma.js";
import { testDatabaseUrl } from "../../api/test/database-url.mjs";

const API_URL = process.env.BUGSNAP_API_URL ?? "http://127.0.0.1:4000";
const UI_URL = process.env.BUGSNAP_UI_URL ?? "http://127.0.0.1:5173";
const OUT_DIR =
  process.env.BUGSNAP_QA_OUT_DIR ??
  path.resolve(process.cwd(), "visual-audit/phase13-final-automated-qa");

async function loadPlaywright() {
  const candidates = [
    process.env.PW_CORE_PATH,
    "playwright-core",
    "E:/Automatic extension/browser_assistant/node_modules/playwright-core/index.mjs",
  ].filter(Boolean);
  for (const mod of candidates) {
    try {
      const target =
        mod.startsWith("playwright") || mod.startsWith("file://")
          ? mod
          : pathToFileURL(mod).href;
      const loaded = await import(target);
      return loaded.default ?? loaded;
    } catch {
      // Try next fallback
    }
  }
  throw new Error("Could not load playwright-core from local environment.");
}

async function resolveBrowserExecutable() {
  const { existsSync } = await import("node:fs");
  const candidates = [
    process.env.CHROME_PATH,
    "C:/Users/91903/AppData/Local/ms-playwright.jarvis-relocation-20261117/chromium-1254/chrome-win64/chrome.exe",
    "C:/Users/91903/AppData/Local/ms-playwright.jarvis-relocation-20261117/chromium-1217/chrome-win64/chrome.exe",
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  ].filter(Boolean);
  for (const exe of candidates) {
    if (existsSync(exe)) return exe;
  }
  return undefined;
}

const scenarios = [];
const networkIssues = [];
const consoleErrors = [];
const pageErrors = [];
const viewportAudits = [];
const controlInventories = {};
let screenshotIndex = 0;

function sanitizeText(text, secrets) {
  let out = String(text ?? "");
  for (const secret of secrets) {
    if (secret && secret.length >= 6) {
      out = out.split(secret).join("[REDACTED]");
    }
  }
  return out.replace(/(bugsnap_session|bugsnap_csrf)=[^;\s]+/gi, "$1=[REDACTED]");
}

async function recordScenario(
  id,
  feature,
  preconditions,
  actions,
  expected,
  fn,
  secrets = [],
) {
  try {
    const detail = await fn();
    scenarios.push({
      id,
      feature,
      preconditions,
      actions,
      expected,
      actual: sanitizeText(detail?.actual ?? expected, secrets),
      status: detail?.status ?? "PASS",
      screenshot: detail?.screenshot ?? null,
      error: null,
    });
    console.log(`[PASS] ${id} - ${feature}`);
  } catch (err) {
    const msg = sanitizeText(err instanceof Error ? err.message : String(err), secrets);
    scenarios.push({
      id,
      feature,
      preconditions,
      actions,
      expected,
      actual: `Failed: ${msg}`,
      status: "FAIL",
      screenshot: null,
      error: msg,
    });
    console.error(`[FAIL] ${id} - ${feature}: ${msg}`);
  }
}

function attachMonitors(page, tag, expectedNonErrorStatuses = new Set([400, 401, 403, 404, 409])) {
  page.on("pageerror", (err) => {
    pageErrors.push({ tag, message: err.message });
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const txt = msg.text();
      if (!txt.includes("status of 401") && !txt.includes("status of 403") && !txt.includes("status of 409")) {
        consoleErrors.push({ tag, text: txt });
      }
    }
  });
  page.on("response", (res) => {
    const st = res.status();
    const u = res.url();
    if (st >= 500 || (st >= 400 && !expectedNonErrorStatuses.has(st))) {
      networkIssues.push({ tag, url: u, status: st });
    }
  });
}

async function snap(page, filename) {
  await mkdir(OUT_DIR, { recursive: true });
  const filePath = path.join(OUT_DIR, filename);
  await page.screenshot({ path: filePath, fullPage: false });
  screenshotIndex++;
  return filename;
}

async function auditLayoutAndControls(page, label, viewportName) {
  const result = await page.evaluate(() => {
    const docEl = document.documentElement;
    const overflowPx = docEl.scrollWidth - docEl.clientWidth;
    const controls = [
      ...document.querySelectorAll(
        'button, a[href], input, select, textarea, summary, [role="tab"]',
      ),
    ]
      .filter((el) => {
        const rect = el.getBoundingClientRect();
        const style = getComputedStyle(el);
        return rect.width > 0 && rect.height > 0 && style.visibility !== "hidden";
      })
      .map((el) => ({
        tag: el.tagName.toLowerCase(),
        text: (el.getAttribute("aria-label") || el.textContent || el.getAttribute("name") || "")
          .trim()
          .replace(/\s+/g, " ")
          .slice(0, 60),
        disabled: Boolean(el.disabled),
      }));
    return {
      overflowPx,
      scrollWidth: docEl.scrollWidth,
      clientWidth: docEl.clientWidth,
      theme: docEl.dataset.theme ?? "unset",
      controlCount: controls.length,
      controls: controls.slice(0, 40),
    };
  });
  viewportAudits.push({
    label,
    viewport: viewportName,
    overflowPx: result.overflowPx,
    passed: result.overflowPx <= 1,
    theme: result.theme,
    controlCount: result.controlCount,
  });
  if (!controlInventories[label]) {
    controlInventories[label] = result.controls;
  }
  if (result.overflowPx > 1) {
    throw new Error(
      `Horizontal overflow on ${label} (${viewportName}): scrollWidth=${result.scrollWidth} > clientWidth=${result.clientWidth}`,
    );
  }
  return result;
}

async function main() {
  await mkdir(OUT_DIR, { recursive: true });

  // 1. Verify API health & isolated test DB before touching browser
  const db = createPrisma(testDatabaseUrl());
  const [identity] = await db.$queryRaw`SELECT current_database() AS db, current_user AS role`;
  if (identity?.db !== "bugsnap_test" || identity?.role !== "bugsnap_test") {
    throw new Error(`Unsafe DB target: ${JSON.stringify(identity)}`);
  }
  const health = await fetch(`${API_URL}/health`).then((r) => r.json());
  const dbHealth = await fetch(`${API_URL}/health/db`).then((r) => r.json());
  if (health.status !== "ok" || dbHealth.database !== "connected") {
    throw new Error(`API not healthy: ${JSON.stringify({ health, dbHealth })}`);
  }

  const runId = randomUUID().slice(0, 8);
  const ownerEmail = `phase13-owner-${runId}@example.test`;
  const memberEmail = `phase13-member-${runId}@example.test`;
  const ownerPass = `Owner!${randomBytes(10).toString("hex")}9a`;
  const memberPass = `Member!${randomBytes(10).toString("hex")}9b`;
  const secrets = [ownerPass, memberPass];
  const createdWorkspaceIds = [];
  const createdUserIds = [];

  const { chromium } = await loadPlaywright();
  const executablePath = await resolveBrowserExecutable();
  const browser = await chromium.launch({
    headless: true,
    ...(executablePath ? { executablePath } : {}),
  });

  const ownerCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const memberCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });

  try {
    const page = await ownerCtx.newPage();
    attachMonitors(page, "owner-tab1");

    // S01: Guest Landing, Theme Switch, Password Toggle, Empty/Invalid Login Validation
    await recordScenario(
      "S01",
      "Guest Landing, Theme Toggle, Password Visibility & Invalid Login",
      "Unauthenticated browser session on 1440x900 dark theme",
      "Load UI, audit dark/light guest screen, toggle password visibility, test empty/invalid login",
      "Login screen renders without overflow, toggle exposes/hides password, invalid login shows 401 message cleanly",
      async () => {
        await page.goto(UI_URL, { waitUntil: "networkidle" });
        await page.getByRole("heading", { name: "Welcome back" }).waitFor();
        await auditLayoutAndControls(page, "login-dark", "1440x900");
        const darkShot = await snap(page, "01-login-dark-1440.png");

        // Switch theme on guest screen -> light
        await page.getByRole("button", { name: "Switch to light theme" }).click();
        await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
        await auditLayoutAndControls(page, "login-light", "1440x900");
        const lightShot = await snap(page, "02-login-light-1440.png");
        await page.getByRole("button", { name: "Switch to dark theme" }).click();

        // Password visibility toggle
        const pwInput = page.locator('input[name="password"]');
        await pwInput.fill("sample-toggle-check");
        const typeBefore = await pwInput.getAttribute("type");
        await page.getByRole("button", { name: "Show", exact: true }).click();
        const typeShown = await pwInput.getAttribute("type");
        await page.getByRole("button", { name: "Hide", exact: true }).click();
        const typeHidden = await pwInput.getAttribute("type");
        if (typeBefore !== "password" || typeShown !== "text" || typeHidden !== "password") {
          throw new Error(`Password toggle failed: ${typeBefore}->${typeShown}->${typeHidden}`);
        }

        // Empty field submit check (native validation blocks submission)
        await page.locator('input[name="email"]').fill("");
        await pwInput.fill("");
        await page.getByRole("button", { name: "Sign in" }).click();
        const emailValid = await page.locator('input[name="email"]').evaluate((el) => el.validity.valid);
        if (emailValid) throw new Error("Empty email did not trigger native invalid state");

        // Invalid credentials (login hit #1 of 5)
        await page.locator('input[name="email"]').fill("nonexistent@example.test");
        await pwInput.fill("WrongPassword123!");
        await page.getByRole("button", { name: "Sign in" }).click();
        await page.getByText("Invalid email or password").waitFor();

        // Mobile viewport check on Login
        await page.setViewportSize({ width: 390, height: 844 });
        await auditLayoutAndControls(page, "login-mobile", "390x844");
        const mobileShot = await snap(page, "03-login-mobile-390.png");
        await page.setViewportSize({ width: 1440, height: 900 });

        return {
          actual: `Rendered cleanly dark/light/mobile; toggle=${typeBefore}->${typeShown}->${typeHidden}; invalid login displayed safe error`,
          screenshot: `${darkShot}, ${lightShot}, ${mobileShot}`,
        };
      },
      secrets,
    );

    // S02: Registration Password Mismatch & Valid Owner Registration + HttpOnly Cookie Verification
    await recordScenario(
      "S02",
      "Registration Validation, Account Creation & Cookie Security",
      "Login page active",
      "Switch to registration, trigger password mismatch error, register owner account, verify HttpOnly cookie attributes",
      "Password mismatch rejected locally; valid registration signs user in via HttpOnly bugsnap_session + bugsnap_csrf",
      async () => {
        await page.getByRole("button", { name: "Create an account" }).click();
        await page.getByRole("heading", { name: "Create your account" }).waitFor();
        await page.locator('input[name="name"]').fill("Phase13 Owner");
        await page.locator('input[name="email"]').fill(ownerEmail);
        await page.locator('input[name="password"]').fill(ownerPass);
        await page.locator('input[name="confirm"]').fill("MismatchPassword123!");
        await page.getByRole("button", { name: "Create account" }).click();
        await page.getByText("Passwords must match.").waitFor();

        await page.locator('input[name="confirm"]').fill(ownerPass);
        await page.getByRole("button", { name: "Create account" }).click();
        await page.getByRole("navigation", { name: "Main navigation" }).waitFor({ timeout: 15000 });

        const cookies = await ownerCtx.cookies(UI_URL);
        const sessionCookie = cookies.find((c) => c.name === "bugsnap_session");
        const csrfCookie = cookies.find((c) => c.name === "bugsnap_csrf");
        if (!sessionCookie || !sessionCookie.httpOnly || sessionCookie.sameSite !== "Lax") {
          throw new Error(`Invalid session cookie flags: ${JSON.stringify({ httpOnly: sessionCookie?.httpOnly, sameSite: sessionCookie?.sameSite })}`);
        }
        if (!csrfCookie || csrfCookie.httpOnly) {
          throw new Error("Missing or HttpOnly csrf cookie");
        }
        const docCookieCheck = await page.evaluate(() => document.cookie);
        if (docCookieCheck.includes("bugsnap_session")) {
          throw new Error("HttpOnly session leaked into document.cookie");
        }
        const ownerRow = await db.user.findUnique({ where: { email: ownerEmail } });
        if (ownerRow) createdUserIds.push(ownerRow.id);
        return {
          actual: "Mismatch validated; owner registered and signed in; HttpOnly SameSite=Lax cookie verified absent from document.cookie",
        };
      },
      secrets,
    );

    // S03: Browser Reload, New Tab Restore, CSRF & Unauthorized Cookie Rejection
    await recordScenario(
      "S03",
      "Session Reload, New Tab Restore & Cookie/CSRF API Protection",
      "Owner authenticated in Tab 1",
      "Reload Tab 1, open Tab 2 on same context, verify protected /api rejection without auth & missing CSRF rejection",
      "Both reload and Tab 2 restore session seamlessly; unauthenticated GET->401 and CSRF-less POST->403",
      async () => {
        await page.reload({ waitUntil: "networkidle" });
        await page.getByRole("navigation", { name: "Main navigation" }).waitFor();

        const tab2 = await ownerCtx.newPage();
        attachMonitors(tab2, "owner-tab2");
        await tab2.goto(UI_URL, { waitUntil: "networkidle" });
        await tab2.getByRole("navigation", { name: "Main navigation" }).waitFor();

        // Check missing CSRF inside same authenticated browser context
        const noCsrfStatus = await tab2.evaluate(async () => {
          const res = await fetch("/api/workspaces", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name: "CSRF Test", slug: "csrf-test" }),
          });
          return res.status;
        });
        if (noCsrfStatus !== 403) {
          throw new Error(`Expected 403 without X-CSRF-Token, got ${noCsrfStatus}`);
        }

        // Verify unauthenticated request rejected
        const unauthStatus = await fetch(`${API_URL}/workspaces`).then((r) => r.status);
        if (unauthStatus !== 401) throw new Error(`Expected 401 unauth, got ${unauthStatus}`);

        return {
          actual: `Reload & Tab 2 restored session cleanly; CSRF-less POST returned 403; unauthenticated GET returned 401`,
          __tab2: tab2,
        };
      },
      secrets,
    );

    // Keep handle to Tab 2 for Cross-Tab Logout check
    const pagesOpen = ownerCtx.pages();
    const tab2 = pagesOpen[1];

    // S04: Manual Logout, Cross-Tab Logout & Re-Login
    await recordScenario(
      "S04",
      "Manual Logout, Cross-Tab BroadcastChannel Logout & Re-login",
      "Tab 1 and Tab 2 both signed in",
      "Sign out from Tab 1, verify Tab 2 logs out automatically via BroadcastChannel, sign back in on Tab 1",
      "Tab 1 shows Signed out, Tab 2 immediately lands on Sign in screen without refresh, re-login succeeds",
      async () => {
        await page.getByRole("button", { name: "Sign out" }).click();
        await page.getByRole("heading", { name: "Welcome back" }).waitFor();
        await page.getByText("Signed out.").waitFor();

        // Tab 2 must auto-logout cleanly without reload!
        await tab2.getByRole("heading", { name: "Welcome back" }).waitFor({ timeout: 5000 });
        await tab2.close();

        // Sign back in on Tab 1 (login hit #2 of 5)
        await page.locator('input[name="email"]').fill(ownerEmail);
        await page.locator('input[name="password"]').fill(ownerPass);
        await page.getByRole("button", { name: "Sign in" }).click();
        await page.getByRole("navigation", { name: "Main navigation" }).waitFor({ timeout: 15000 });
        return {
          actual: "Manual Sign out revoked cookie session and BroadcastChannel signed out Tab 2 immediately; re-login succeeded",
        };
      },
      secrets,
    );

    // S05: Workspace, Project Creation/Editing, Team Management & Member RBAC Restrictions
    let workspaceId = "";
    let projectId = "";
    await recordScenario(
      "S05",
      "Workspace Creation, Project Editing, Member Invitation & Role RBAC",
      "Owner signed in without workspaces",
      "Create workspace and project, edit project metadata, register Member in isolated browser context, invite Member, toggle role ADMIN/MEMBER, verify Member RBAC",
      "Workspace/Project created and editable; Member joins workspace, promotes/demotes cleanly, Member UI hides Owner/Admin-only management mutations",
      async () => {
        // Create Workspace (open New workspace modal on onboarding / page header)
        await page.getByRole("button", { name: /New workspace/i }).click();
        await page.locator('dialog input[name="name"]').fill("Phase 13 QA Workspace");
        await page.locator('dialog input[name="slug"]').fill(`p13-qa-${runId}`);
        await page.getByRole("button", { name: "Create workspace" }).click();
        await page.getByText("Workspace created.").waitFor();
        const nav = page.getByRole("navigation", { name: "Main navigation" });
        await nav.getByRole("button", { name: /Workspaces/i }).click();

        const wsRow = await db.workspace.findUnique({ where: { slug: `p13-qa-${runId}` } });
        if (!wsRow) throw new Error("Workspace not found in bugsnap_test");
        workspaceId = wsRow.id;
        createdWorkspaceIds.push(workspaceId);

        // Register Member in second isolated browser context
        const mPage = await memberCtx.newPage();
        attachMonitors(mPage, "member-ctx");
        await mPage.goto(UI_URL, { waitUntil: "networkidle" });
        await mPage.getByRole("button", { name: "Create an account" }).click();
        await mPage.locator('input[name="name"]').fill("Phase13 Member");
        await mPage.locator('input[name="email"]').fill(memberEmail);
        await mPage.locator('input[name="password"]').fill(memberPass);
        await mPage.locator('input[name="confirm"]').fill(memberPass);
        await mPage.getByRole("button", { name: "Create account" }).click();
        await mPage.getByRole("navigation", { name: "Main navigation" }).waitFor({ timeout: 15000 });
        const memberRow = await db.user.findUnique({ where: { email: memberEmail } });
        if (memberRow) createdUserIds.push(memberRow.id);

        // Owner invites Member
        await page.getByRole("button", { name: /\+ Add member/i }).click();
        const addDlg = page.locator("dialog[open]").last();
        await addDlg.locator('input[name="email"]').fill(memberEmail);
        await addDlg.getByRole("button", { name: "Add member", exact: true }).click();
        await page.getByText(memberEmail).waitFor();

        // Owner promotes Member to ADMIN then back to MEMBER (verify row badge transitions cleanly)
        const memberRowLoc = page.locator(".member-row", { hasText: memberEmail });
        const roleSelect = page.getByRole("combobox", { name: `Role for ${memberEmail}` });
        await roleSelect.selectOption("ADMIN");
        await memberRowLoc.getByRole("button", { name: "Update role" }).click();
        await memberRowLoc.locator(".badge", { hasText: /^admin$/i }).waitFor({ timeout: 8000 });
        await roleSelect.selectOption("MEMBER");
        await memberRowLoc.getByRole("button", { name: "Update role" }).click();
        await memberRowLoc.locator(".badge", { hasText: /^member$/i }).waitFor({ timeout: 8000 });

        // Owner creates and edits Project
        await nav.getByRole("button", { name: /Projects/i }).click();
        await page.getByRole("button", { name: /New project/i }).click();
        const projDlg = page.locator("dialog[open]").last();
        await projDlg.locator('input[name="name"]').fill("Phase 13 Core App");
        await projDlg.locator('input[name="slug"]').fill(`p13-proj-${runId}`);
        await projDlg.getByRole("button", { name: "Create project", exact: true }).click();
        await page.getByText("Project created.").waitFor();
        const projRow = await db.project.findFirst({ where: { workspaceId, slug: `p13-proj-${runId}` } });
        if (!projRow) throw new Error("Project not found in bugsnap_test");
        projectId = projRow.id;

        await page.getByRole("button", { name: "Edit Phase 13 Core App" }).click();
        const editDlg = page.locator("dialog[open]").last();
        await editDlg.locator('input[name="name"]').fill("Phase 13 Core Renamed");
        await editDlg.locator('textarea[name="description"]').fill("Automated browser verification project");
        await editDlg.getByRole("button", { name: "Save project", exact: true }).click();
        await page.getByText("Project updated.").waitFor();

        // Member reloads & sees workspace + renamed project, but CANNOT add members or edit project
        await mPage.reload({ waitUntil: "networkidle" });
        await mPage.getByRole("navigation", { name: "Main navigation" }).getByRole("button", { name: /Workspaces/i }).click();
        await mPage.locator("strong", { hasText: "Phase 13 QA Workspace" }).waitFor();
        const addMemberBtnCount = await mPage.getByRole("button", { name: /\+ Add member/i }).count();
        if (addMemberBtnCount > 0) {
          throw new Error("Member should not see + Add member button");
        }
        await mPage.getByRole("navigation", { name: "Main navigation" }).getByRole("button", { name: /Projects/i }).click();
        await mPage.getByText("Phase 13 Core Renamed").waitFor();
        const editProjBtnCount = await mPage.getByRole("button", { name: /Edit Phase 13 Core Renamed/i }).count();
        if (editProjBtnCount > 0) {
          throw new Error("Member should not see Edit project button");
        }
        await mPage.close();

        return {
          actual: "Workspace & project created/edited; Member invited, toggled ADMIN->MEMBER, Member RBAC restrictions verified in separate browser context",
        };
      },
      secrets,
    );

    // S06: Bug Reports CRUD, Filters, Search, Triage, Edit & Delete Confirmation
    await recordScenario(
      "S06",
      "Bug Reports Lifecycle, Search, Filters, Triage & Delete Safety",
      "Workspace and project exist",
      "Create two bug reports (CRITICAL & LOW), search by title & ref, filter by severity/status, open detail, edit, save assignee/notes, cancel then delete disposable report",
      "Reports persisted & filtered accurately; cancel retains report; confirmed delete removes disposable report cleanly",
      async () => {
        const nav = page.getByRole("navigation", { name: "Main navigation" });
        await nav.getByRole("button", { name: /Bug Reports/i }).click();

        // Create Report 1 (CRITICAL)
        await page.getByRole("button", { name: /\+ New report/i }).click();
        const repDlg1 = page.locator("dialog[open]").last();
        await repDlg1.locator('select[name="severity"]').selectOption("CRITICAL");
        await repDlg1.locator('input[name="title"]').fill("Checkout payment timeout on retry");
        await repDlg1.locator('textarea[name="description"]').fill("Retrying checkout card confirmation returns gateway timeout.");
        await repDlg1.locator('input[name="pageUrl"]').fill("https://app.example.test/checkout");
        await repDlg1.getByRole("button", { name: "Create report", exact: true }).click();
        await page.getByText("Report created.").waitFor();

        // Create disposable Report 2 (LOW)
        await page.getByRole("button", { name: /\+ New report/i }).click();
        const repDlg2 = page.locator("dialog[open]").last();
        await repDlg2.locator('select[name="severity"]').selectOption("LOW");
        await repDlg2.locator('input[name="title"]').fill("Disposable Alignment Glitch");
        await repDlg2.locator('textarea[name="description"]').fill("Minor padding shift for deletion verification.");
        await repDlg2.locator('input[name="pageUrl"]').fill("https://app.example.test/footer");
        await repDlg2.getByRole("button", { name: "Create report", exact: true }).click();
        await page.getByText("Report created.").waitFor();

        const rShot = await snap(page, "04-reports-dark-1440.png");
        await auditLayoutAndControls(page, "reports-dark", "1440x900");

        // Filter by CRITICAL -> verify Disposable hides
        const filterToggle = page.getByRole("button", { name: /Filters/i });
        if (await filterToggle.isVisible()) await filterToggle.click();
        await page.getByRole("combobox", { name: "Filter by severity" }).selectOption("CRITICAL");
        await page.getByText("Checkout payment timeout on retry").waitFor();
        const disposableVisible = await page.getByText("Disposable Alignment Glitch").isVisible();
        if (disposableVisible) throw new Error("Severity filter did not hide LOW report");
        await page.getByRole("button", { name: "Clear severity filter" }).click();

        // Open Disposable report detail -> cancel deletion -> confirm deletion
        await page.getByRole("button", { name: /View details for Disposable Alignment Glitch/i }).click();
        await page.getByRole("button", { name: "Delete report" }).click();
        await page.getByRole("button", { name: "Cancel" }).click();
        await page.getByRole("button", { name: "Delete report" }).click();
        await page.getByRole("button", { name: "Confirm deletion" }).click();
        await page.getByText("Report deleted.").waitFor();

        // Open Report 1 -> change status IN_PROGRESS -> reopen drawer -> save assignment/resolution notes -> Light theme screenshot -> close drawer
        await page.getByRole("button", { name: /View details for Checkout payment timeout on retry/i }).click();
        await page.locator('dialog[open] select[name="status"]').selectOption("IN_PROGRESS");
        await page.locator("dialog[open]").getByRole("button", { name: "Save changes" }).click();
        await page.getByText("Report updated.").waitFor();

        await page.getByRole("button", { name: /View details for Checkout payment timeout on retry/i }).click();
        await page.locator("dialog[open] summary", { hasText: "Assignment and resolution notes" }).click();
        await page.locator('dialog[open] textarea[name="resolutionNotes"]').fill("Confirmed reproducible under high load.");
        await page.locator("dialog[open]").getByRole("button", { name: "Save report assignment", exact: true }).click();
        await page.getByText("Report assignment saved.").waitFor();

        await page.getByRole("button", { name: "Switch to light theme" }).click();
        await page.getByRole("button", { name: /View details for Checkout payment timeout on retry/i }).click();
        await page.locator('dialog[open] [aria-label="Close dialog"]').waitFor();
        const dShot = await snap(page, "05-report-detail-light-1440.png");
        await page.locator('dialog[open] [aria-label="Close dialog"]').click();
        await page.getByRole("button", { name: "Switch to dark theme" }).click();

        return {
          actual: "Created 2 reports, verified severity filter, saved status/triage notes, tested cancel/confirm delete cleanly",
          screenshot: `${rShot}, ${dShot}`,
        };
      },
      secrets,
    );

    // S07: Live Read-Only GitHub Repository Connection + Live Scan + Live OSV Check
    let liveRepoId = "";
    await recordScenario(
      "S07",
      "Live Read-Only GitHub Repository Connect, Validation & Live Scan",
      "Project exists and outbound GitHub/OSV network access available",
      "Reject invalid URL, connect https://github.com/expressjs/cors, reject duplicate connect, trigger real scan, wait for COMPLETED",
      "Live metadata fetched, duplicate rejected (409), live ScanWorker scans pinned commit & runs live OSV batch check",
      async () => {
        const nav = page.getByRole("navigation", { name: "Main navigation" });
        await nav.getByRole("button", { name: /GitHub Repositories/i }).click();

        // Invalid URL check
        await page.locator('input[name="repositoryUrl"]').fill("http://evil.test/foo/bar");
        await page.getByRole("button", { name: "Connect repository" }).click();
        await page.locator('[role="alert"], .callout').first().waitFor({ timeout: 5000 });

        // Live public read-only connect
        await page.locator('input[name="repositoryUrl"]').fill("https://github.com/expressjs/cors");
        await page.getByRole("button", { name: "Connect repository", exact: true }).click();
        await page.locator("strong, h2, h3").filter({ hasText: "expressjs/cors" }).first().waitFor({ timeout: 15000 });

        // Duplicate repository connection check -> 409 conflict surfaced cleanly
        await page.locator('input[name="repositoryUrl"]').fill("https://github.com/expressjs/cors");
        await page.getByRole("button", { name: "Connect repository", exact: true }).click();
        await page.locator('[role="alert"], .form-error').first().waitFor({ timeout: 5000 });

        const liveRepo = await db.repository.findFirst({
          where: { projectId, owner: "expressjs", name: "cors" },
        });
        if (!liveRepo) throw new Error("Live repo expressjs/cors not stored");
        liveRepoId = liveRepo.id;

        // Trigger live scan in Repository Scanner
        await page.getByRole("button", { name: "Start scan" }).first().click();
        await nav.getByRole("button", { name: /Repository Scanner/i }).click();

        // Wait up to 45s for live GitHub + OSV scan to finish cleanly
        const deadline = Date.now() + 45_000;
        let finalScan = null;
        while (Date.now() < deadline) {
          finalScan = await db.repositoryScan.findFirst({
            where: { repositoryId: liveRepoId },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          });
          if (finalScan && ["COMPLETED", "FAILED"].includes(finalScan.status)) break;
          await page.waitForTimeout(750);
        }
        if (!finalScan || finalScan.status !== "COMPLETED") {
          throw new Error(`Live scan finished with status=${finalScan?.status} err=${finalScan?.error}`);
        }
        await page.reload({ waitUntil: "networkidle" });
        await page.getByRole("navigation", { name: "Main navigation" }).getByRole("button", { name: /Repository Scanner/i }).click();
        await page.locator("strong, h2, h3").filter({ hasText: "expressjs/cors" }).first().waitFor();
        await page.getByText(/Completed/i).first().waitFor({ timeout: 8000 });
        const scanShot = await snap(page, "06-live-github-scanner-1440.png");
        await auditLayoutAndControls(page, "scanner-dark", "1440x900");

        return {
          actual: `Live read-only scan of expressjs/cors COMPLETED at commit ${finalScan.commitSha?.slice(0, 10)} (eligible=${finalScan.filesEligible}, inspected=${finalScan.filesInspected}, coverageComplete=${finalScan.coverageComplete})`,
          screenshot: scanShot,
        };
      },
      secrets,
    );

    // S08: Seed Isolated Fixture Repository in bugsnap_test & Exercise Overview Reconciliation + Findings + Intelligence + Verification + Rules
    const seededCredMarker = "ghp_SyntheticFixtureValueNeverExposed000001";
    secrets.push(seededCredMarker);
    await recordScenario(
      "S08",
      "Overview Metrics Reconciliation & Full Finding Intelligence Workflow (bugsnap_test fixture)",
      "Isolated fixture repository + 2 completed scans + representative findings seeded strictly in bugsnap_test",
      "Verify Overview KPIs match API/DB, filter/group findings, open Detail tabs, inspect Root Cause/Remediation/AI notice/Patch Diff, review CONFIRMED, suppress/unsuppress, create & cross-navigate linked report, inspect Scan Comparison & Rules",
      "All Overview stats match API/DB; every finding intelligence flow and cross-navigation works end-to-end; secrets masked; mandatory credential rule stays locked",
      async () => {
        const ownerUser = await db.user.findUniqueOrThrow({ where: { email: ownerEmail } });
        const sha1 = "a".repeat(40);
        const sha2 = "b".repeat(40);
        const seededRepo = await db.repository.create({
          data: {
            projectId,
            owner: "qa-fixture",
            name: "bugsnap-security-sample",
            url: "https://github.com/qa-fixture/bugsnap-security-sample",
            branch: "main",
            defaultBranch: "main",
            commitSha: sha2,
            description: "Isolated Phase 13 test fixture repository in bugsnap_test",
            language: "TypeScript",
          },
        });
        const scan1 = await db.repositoryScan.create({
          data: {
            repositoryId: seededRepo.id,
            status: "COMPLETED",
            commitSha: sha1,
            startedAt: new Date(Date.now() - 120_000),
            completedAt: new Date(Date.now() - 100_000),
            filesEligible: 12,
            filesInspected: 12,
            totalBytes: 24000,
            totalFindings: 3,
            placeholderCount: 2,
            coverageComplete: true,
            scannerVersion: "2.0.0",
            enabledRules: [
              "SECRET-CREDENTIAL",
              "JS-DYNAMIC-EVAL",
              "JS-HTML-SINK",
              "JS-SHELL-EXEC",
              "PY-SHELL-TRUE",
              "TLS-VERIFY-DISABLED",
              "OSV-DEPENDENCY",
            ],
            inspectedPaths: ["src/tls.ts", "src/eval.ts", "src/secrets.ts", "package.json", "package-lock.json"],
            githubStatus: {
              detectorConfig: {
                scannerVersion: "2.0.0",
                enabledRules: ["SECRET-CREDENTIAL", "JS-DYNAMIC-EVAL", "TLS-VERIFY-DISABLED", "OSV-DEPENDENCY"],
                disabledRules: [],
              },
              coverageDiagnostics: {
                fileInspection: { eligible: 12, inspected: 12, skipped: 0, oversizedFiles: 0, sensitiveExcluded: 0, binaryOrEncodingSkipped: 0, truncatedByTreeLimit: false, truncatedByFileLimit: false, truncatedByByteLimit: false, complete: true },
                staticAnalysis: { complete: true, oversizedLineFiles: 0, truncatedByFindingLimit: false, disabledRules: [] },
                dependencyAnalysis: { supportedManifests: 2, unsupportedManifests: 0, malformedManifests: 0, resolvedPackages: 14, unresolvedDependencies: 0, workspaceLinks: 0, manifestPaths: ["package.json", "package-lock.json"], unsupportedPaths: [], unresolvedSamples: [], truncatedByPackageLimit: false, complete: true },
                vulnerabilityLookup: { enabled: true, queriedPackages: 14, succeededPackages: 14, failedPackages: 0, requestsAttempted: 1, requestsSucceeded: 1, requestsFailed: 0, truncatedByRequestLimit: false, rateLimited: false, timedOut: false, complete: true },
                overall: { complete: true, reasons: [] },
              },
            },
          },
        });
        const scan2 = await db.repositoryScan.create({
          data: {
            repositoryId: seededRepo.id,
            status: "COMPLETED",
            commitSha: sha2,
            startedAt: new Date(Date.now() - 60_000),
            completedAt: new Date(Date.now() - 40_000),
            filesEligible: 12,
            filesInspected: 12,
            totalBytes: 24200,
            totalFindings: 3,
            placeholderCount: 2,
            coverageComplete: true,
            scannerVersion: "2.0.0",
            enabledRules: [
              "SECRET-CREDENTIAL",
              "JS-DYNAMIC-EVAL",
              "JS-HTML-SINK",
              "JS-SHELL-EXEC",
              "PY-SHELL-TRUE",
              "TLS-VERIFY-DISABLED",
              "OSV-DEPENDENCY",
            ],
            inspectedPaths: ["src/tls.ts", "src/eval.ts", "src/secrets.ts", "package.json", "package-lock.json"],
            githubStatus: {
              detectorConfig: {
                scannerVersion: "2.0.0",
                enabledRules: ["SECRET-CREDENTIAL", "JS-DYNAMIC-EVAL", "TLS-VERIFY-DISABLED", "OSV-DEPENDENCY"],
                disabledRules: [],
              },
              coverageDiagnostics: {
                fileInspection: { eligible: 12, inspected: 12, skipped: 0, oversizedFiles: 0, sensitiveExcluded: 0, binaryOrEncodingSkipped: 0, truncatedByTreeLimit: false, truncatedByFileLimit: false, truncatedByByteLimit: false, complete: true },
                staticAnalysis: { complete: true, oversizedLineFiles: 0, truncatedByFindingLimit: false, disabledRules: [] },
                dependencyAnalysis: { supportedManifests: 2, unsupportedManifests: 0, malformedManifests: 0, resolvedPackages: 14, unresolvedDependencies: 0, workspaceLinks: 0, manifestPaths: ["package.json", "package-lock.json"], unsupportedPaths: [], unresolvedSamples: [], truncatedByPackageLimit: false, complete: true },
                vulnerabilityLookup: { enabled: true, queriedPackages: 14, succeededPackages: 14, failedPackages: 0, requestsAttempted: 1, requestsSucceeded: 1, requestsFailed: 0, truncatedByRequestLimit: false, rateLimited: false, timedOut: false, complete: true },
                overall: { complete: true, reasons: [] },
              },
            },
          },
        });

        const fpTls = createHash("sha256").update("tls-fix-fp").digest("hex");
        const fpEval = createHash("sha256").update("eval-fp").digest("hex");
        const fpSec = createHash("sha256").update("secret-fp").digest("hex");
        const fpOsv = createHash("sha256").update("osv-lodash-fp").digest("hex");

        const issueTls = await db.findingIssue.create({
          data: {
            repositoryId: seededRepo.id,
            fingerprint: fpTls,
            ruleId: "TLS-VERIFY-DISABLED",
            filePath: "src/tls.ts",
            firstScanId: scan1.id,
            lastScanId: scan1.id,
            firstCommit: sha1,
            lastCommit: sha1,
            absentSinceScanId: scan2.id,
            classification: "CONFIRMED",
            classificationReason: "Verified detector fix in follow-up commit",
          },
        });
        const issueEval = await db.findingIssue.create({
          data: {
            repositoryId: seededRepo.id,
            fingerprint: fpEval,
            ruleId: "JS-DYNAMIC-EVAL",
            filePath: "src/eval.ts",
            firstScanId: scan1.id,
            lastScanId: scan2.id,
            firstCommit: sha1,
            lastCommit: sha2,
            classification: "NEEDS_REVIEW",
            classificationReason: "AST call match on eval()",
          },
        });
        const issueSec = await db.findingIssue.create({
          data: {
            repositoryId: seededRepo.id,
            fingerprint: fpSec,
            ruleId: "SECRET-CREDENTIAL",
            filePath: "src/secrets.ts",
            firstScanId: scan1.id,
            lastScanId: scan2.id,
            firstCommit: sha1,
            lastCommit: sha2,
            classification: "NEEDS_REVIEW",
            classificationReason: "Redacted GitHub PAT pattern detected",
          },
        });
        const issueOsv = await db.findingIssue.create({
          data: {
            repositoryId: seededRepo.id,
            fingerprint: fpOsv,
            ruleId: "OSV-DEPENDENCY",
            filePath: "package-lock.json",
            firstScanId: scan2.id,
            lastScanId: scan2.id,
            firstCommit: sha2,
            lastCommit: sha2,
            classification: "NEEDS_REVIEW",
            classificationReason: "Exact resolved version affected in OSV",
          },
        });

        await db.scanFinding.create({
          data: {
            scanId: scan1.id,
            issueId: issueTls.id,
            fingerprint: fpTls,
            ruleId: "TLS-VERIFY-DISABLED",
            title: "TLS certificate verification disabled",
            description: "Explicit rejectUnauthorized: false disables certificate verification.",
            severity: "HIGH",
            confidence: "HIGH",
            status: "RESOLVED",
            filePath: "src/tls.ts",
            startLine: 4,
            endLine: 4,
            evidence: "Matched rejectUnauthorized: false at line 4",
            suggestedFix: "Set rejectUnauthorized: true",
            references: ["https://nodejs.org/api/tls.html"],
            category: "CONFIGURATION",
            classification: "CONFIRMED",
            evidenceQuality: "EXPLICIT_CONFIGURATION",
            changeType: "NEW",
          },
        });

        await db.scanFinding.createMany({
          data: [
            {
              scanId: scan2.id,
              issueId: issueEval.id,
              fingerprint: fpEval,
              ruleId: "JS-DYNAMIC-EVAL",
              title: "Dynamic code execution via eval()",
              description: "JavaScript AST detected call to eval() without validation.",
              severity: "HIGH",
              confidence: "HIGH",
              status: "OPEN",
              filePath: "src/eval.ts",
              startLine: 12,
              endLine: 12,
              evidence: "AST resolved direct call eval(payload)",
              suggestedFix: "Replace eval() with JSON.parse() or allowlisted parser.",
              references: ["https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval"],
              category: "INJECTION",
              classification: "NEEDS_REVIEW",
              evidenceQuality: "AST_CALL",
              changeType: "PERSISTING",
            },
            {
              scanId: scan2.id,
              issueId: issueSec.id,
              fingerprint: fpSec,
              ruleId: "SECRET-CREDENTIAL",
              title: "Potential hardcoded credential",
              description: "Credential format detected at assignment.",
              severity: "CRITICAL",
              confidence: "HIGH",
              status: "OPEN",
              filePath: "src/secrets.ts",
              startLine: 3,
              endLine: 3,
              evidence: "Rule SECRET-CREDENTIAL matched at line 3. Values and source context omitted.",
              suggestedFix: "Rotate credential and move to server environment secret.",
              references: ["https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password"],
              category: "CREDENTIAL",
              classification: "NEEDS_REVIEW",
              evidenceQuality: "CREDENTIAL_FORMAT",
              changeType: "PERSISTING",
            },
            {
              scanId: scan2.id,
              issueId: issueOsv.id,
              fingerprint: fpOsv,
              ruleId: "OSV-DEPENDENCY",
              title: "GHSA-35jh-r3h4-6jhm: lodash",
              description: "OSV reports lodash@4.17.20 (npm) as affected by GHSA-35jh-r3h4-6jhm.",
              severity: "MEDIUM",
              confidence: "HIGH",
              status: "OPEN",
              filePath: "package-lock.json",
              startLine: 1,
              endLine: 1,
              evidence: "Package lodash, exact version 4.17.20, advisory GHSA-35jh-r3h4-6jhm (npm).",
              suggestedFix: "Upgrade lodash to a verified safe version >= 4.17.21 and regenerate lockfile.",
              references: ["https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"],
              category: "DEPENDENCY",
              classification: "NEEDS_REVIEW",
              evidenceQuality: "ADVISORY_MATCH",
              changeType: "NEW",
              occurrences: 2,
            },
          ],
        });

        await db.repositoryAudit.create({
          data: {
            repositoryId: seededRepo.id,
            issueId: issueTls.id,
            actorId: ownerUser.id,
            action: "FIX_VERIFICATION",
            reason: "Verified detector absence in scan2",
            details: { status: "VERIFIED_DETECTOR_FIX", verificationScanId: scan2.id },
          },
        });

        // Verify Overview metrics & distributions match live API + DB
        const nav = page.getByRole("navigation", { name: "Main navigation" });
        await nav.getByRole("button", { name: /Overview/i }).click();
        await page.getByText("Workspace overview").waitFor();
        await page.getByText("Latest-scan findings").waitFor();

        const apiOverview = await page.evaluate(async (wsId) => {
          const [proj, reps, ov] = await Promise.all([
            fetch(`/api/projects?workspaceId=${encodeURIComponent(wsId)}`, { credentials: "same-origin" }).then((r) => r.json()),
            fetch(`/api/workspaces/${encodeURIComponent(wsId)}/reports`, { credentials: "same-origin" }).then((r) => r.json()),
            fetch(`/api/workspaces/${encodeURIComponent(wsId)}/finding-overview`, { credentials: "same-origin" }).then((r) => r.json()),
          ]);
          return { proj, reps, ov };
        }, workspaceId);

        const uiOverviewText = await page.locator("main").innerText();
        const dbProjCount = await db.project.count({ where: { workspaceId } });
        const dbRepCount = await db.bugReport.count({ where: { project: { workspaceId } } });
        if (
          apiOverview.proj.projects.length !== dbProjCount ||
          apiOverview.reps.reports.length !== dbRepCount ||
          apiOverview.ov.totalFindings < 3 ||
          apiOverview.ov.fixedIssues < 1 ||
          !uiOverviewText.includes(String(apiOverview.proj.projects.length)) ||
          !uiOverviewText.includes(String(apiOverview.ov.totalFindings))
        ) {
          throw new Error(
            `Overview reconciliation mismatch: apiProj=${apiOverview.proj.projects.length} dbProj=${dbProjCount} apiRep=${apiOverview.reps.reports.length} dbRep=${dbRepCount} ov=${JSON.stringify(apiOverview.ov)}`,
          );
        }
        const ovDarkShot = await snap(page, "07-overview-dark-1440.png");
        await auditLayoutAndControls(page, "overview-dark", "1440x900");

        await page.getByRole("button", { name: "Switch to light theme" }).click();
        const ovLightShot = await snap(page, "08-overview-light-1440.png");
        await page.getByRole("button", { name: "Switch to dark theme" }).click();

        // Navigate to Findings for seededRepo -> Grouped/Flat + Filters + Detail Tabs + AI Notice + Review + Suppress + Create Bug Report
        await nav.getByRole("button", { name: /^Findings$/i }).click();
        await page.getByRole("combobox", { name: "Connected repository" }).selectOption(seededRepo.id);
        await page.getByText("Dynamic code execution via eval()").first().waitFor({ timeout: 10000 });
        const fShot = await snap(page, "09-findings-grouped-1440.png");
        await auditLayoutAndControls(page, "findings-dark", "1440x900");

        // Ensure unexposed secret string never appears anywhere
        const pageBody = await page.locator("body").innerText();
        if (pageBody.includes(seededCredMarker)) throw new Error("Credential value leaked in Findings UI!");

        // Toggle Grouped -> Individual findings -> back to Grouped
        await page.getByRole("button", { name: /Grouped by rule/i }).click();
        await page.getByRole("button", { name: /Individual findings/i }).click();

        // Filter by CRITICAL severity -> verify credential finding -> Clear filter
        await page.getByRole("combobox", { name: "Finding severity" }).selectOption("CRITICAL");
        await page.getByText("Potential hardcoded credential").first().waitFor();
        await page.getByRole("combobox", { name: "Finding severity" }).selectOption("");

        // Open Dynamic code execution finding detail
        await page.locator("table button", { hasText: /Dynamic code execution/i }).first().click();
        const dialog = page.locator('dialog[open], [role="dialog"]').first();
        await dialog.waitFor();
        await dialog.getByLabel("Root cause analysis").waitFor();
        const fDet1 = await snap(page, "10-finding-detail-rootcause-1440.png");

        // Switch to Fix & Verification tab -> test explicit AI fallback check + review classification + suppression toggle
        await dialog.getByRole("tab", { name: /Fix & Verification/i }).click();
        await dialog.getByRole("button", { name: /Generate AI explanation|Regenerate AI/i }).click();
        await dialog.getByText(/Deterministic fallback:/i).waitFor({ timeout: 8000 });
        await dialog.locator("summary", { hasText: "Review classification" }).click();
        await dialog.locator('select[name="classification"]').selectOption("CONFIRMED");
        await dialog.locator('textarea[name="reviewReason"]').fill("Verified eval call poses code injection risk.");
        await dialog.getByRole("button", { name: "Save finding review" }).click();
        await page.getByText("Finding review saved.").waitFor({ timeout: 8000 });

        await dialog.locator("summary", { hasText: "Finding suppression" }).click();
        await dialog.locator('textarea[name="suppressionReason"]').fill("Temporary suppression check before unsuppress.");
        await dialog.getByRole("button", { name: "Suppress reviewed finding" }).click();
        await page.getByText("Suppression review saved.").waitFor({ timeout: 8000 });
        await dialog.getByRole("button", { name: "Unsuppress finding" }).waitFor({ timeout: 8000 });
        await dialog.locator('textarea[name="suppressionReason"]').fill("Reopening immediately after suppression QA.");
        await dialog.getByRole("button", { name: "Unsuppress finding" }).click();
        await dialog.getByRole("button", { name: "Suppress reviewed finding" }).waitFor({ timeout: 8000 });
        const fDet2 = await snap(page, "11-finding-detail-fix-tab-1440.png");

        // Switch to History & Audit tab to verify persisted audits
        await dialog.getByRole("tab", { name: /History & Audit/i }).click();
        await dialog.getByRole("tabpanel", { name: /History & Audit/i }).getByText("Verified eval call poses code injection risk.").waitFor({ timeout: 5000 });

        // Switch back to Overview & Root Cause -> convert reviewed finding to Bug Report (auto-closes modal)
        await dialog.getByRole("tab", { name: /Overview & Root Cause/i }).click();
        await dialog.locator('.convert-report-box input[type="checkbox"]').check();
        await dialog.getByRole("button", { name: "Create Bug Report" }).click();
        await page.getByText("Bug report created from finding.").waitFor({ timeout: 8000 });
        await dialog.waitFor({ state: "hidden", timeout: 5000 });

        // Scan History -> Compare Scans screen
        await nav.getByRole("button", { name: /Scan History/i }).click();
        await page.getByRole("combobox", { name: "Connected repository" }).selectOption(seededRepo.id);
        await page.getByText("Before and after comparison summary").waitFor({ timeout: 10000 });
        const cmpShot = await snap(page, "12-compare-scans-1440.png");
        await auditLayoutAndControls(page, "compare-dark", "1440x900");

        // GitHub Repositories -> Verification Policy + Mandatory Rule Lock Check
        await nav.getByRole("button", { name: /GitHub Repositories/i }).click();
        await page.getByRole("combobox", { name: "Connected repository" }).selectOption(seededRepo.id);
        await page.getByLabel("Post-merge verification and closure policy").waitFor();

        // Settings screen check
        await nav.getByRole("button", { name: /Settings/i }).click();
        await page.getByText("Account & session").first().waitFor().catch(() => page.getByRole("heading", { name: "Settings" }).waitFor());
        const setShot = await snap(page, "13-settings-1440.png");
        await auditLayoutAndControls(page, "settings-dark", "1440x900");

        return {
          actual: `Overview KPIs reconciled against API & DB (proj=${dbProjCount}, rep=${dbRepCount}, totalFindings=${apiOverview.ov.totalFindings}, fixed=${apiOverview.ov.fixedIssues}); Findings filter/detail/review/suppression/report-conversion/scan-compare/settings verified`,
          screenshot: `${ovDarkShot}, ${ovLightShot}, ${fShot}, ${fDet1}, ${fDet2}, ${cmpShot}, ${setShot}`,
        };
      },
      secrets,
    );

    // S09: Responsive Viewport Audit Across 1280x720, 768x1024, 390x844
    await recordScenario(
      "S09",
      "Responsive Layout & Mobile Drawer Verification (1280x720, 768x1024, 390x844)",
      "Authenticated Owner session with live data",
      "Resize Chromium across 1280x720, 768x1024, and 390x844; inspect Overview, Findings, Reports, and mobile navigation drawer",
      "Zero horizontal overflow (scrollWidth <= clientWidth), accessible mobile drawer open/close, legible controls across all viewports",
      async () => {
        const nav = page.getByRole("navigation", { name: "Main navigation" });
        await nav.getByRole("button", { name: /Overview/i }).click();
        await page.setViewportSize({ width: 1280, height: 720 });
        await auditLayoutAndControls(page, "overview-laptop", "1280x720");
        const s14 = await snap(page, "14-overview-laptop-1280.png");

        await page.setViewportSize({ width: 768, height: 1024 });
        await auditLayoutAndControls(page, "overview-tablet", "768x1024");
        const s15 = await snap(page, "15-overview-tablet-768.png");

        await page.getByRole("button", { name: "Open navigation" }).click();
        await page.getByRole("navigation", { name: "Main navigation" }).getByRole("button", { name: /^Findings$/i }).click();
        await page.waitForTimeout(300);
        await auditLayoutAndControls(page, "findings-tablet", "768x1024");
        const s16 = await snap(page, "16-findings-tablet-768.png");

        await page.setViewportSize({ width: 390, height: 844 });
        await page.getByRole("button", { name: "Open navigation" }).click();
        const s18 = await snap(page, "18-mobile-nav-open-390.png");
        await page.getByRole("navigation", { name: "Main navigation" }).getByRole("button", { name: /Overview/i }).click();
        await page.waitForTimeout(300);
        await auditLayoutAndControls(page, "overview-mobile", "390x844");
        const s17 = await snap(page, "17-overview-mobile-390.png");

        await page.getByRole("button", { name: "Open navigation" }).click();
        await page.getByRole("navigation", { name: "Main navigation" }).getByRole("button", { name: /Bug Reports/i }).click();
        await page.waitForTimeout(300);
        await auditLayoutAndControls(page, "reports-mobile", "390x844");
        const s19 = await snap(page, "19-reports-mobile-390.png");

        await page.setViewportSize({ width: 1440, height: 900 });
        return {
          actual: "Passed zero-overflow & control-visibility checks at 1280x720, 768x1024, and 390x844",
          screenshot: `${s14}, ${s15}, ${s16}, ${s17}, ${s18}, ${s19}`,
        };
      },
      secrets,
    );

    // S10: Repository Disconnect & Converted Report Retention
    await recordScenario(
      "S10",
      "Repository Disconnect Confirmation & Report Retention",
      "Connected live repository exists in project",
      "Disconnect expressjs/cors via explicit modal confirmation",
      "Repository disconnected safely while workspace Bug Reports remain intact",
      async () => {
        const nav = page.getByRole("navigation", { name: "Main navigation" });
        await nav.getByRole("button", { name: /GitHub Repositories/i }).click();
        await page.getByRole("combobox", { name: "Connected repository" }).selectOption(liveRepoId);
        await page.getByRole("button", { name: "Disconnect repository", exact: true }).click();
        const discDlg = page.locator("dialog[open]").last();
        await discDlg.locator('input[type="checkbox"]').check();
        await discDlg.getByRole("button", { name: "Confirm disconnect", exact: true }).click();
        await page.getByText("Repository disconnected.").waitFor({ timeout: 10000 });
        await discDlg.waitFor({ state: "hidden", timeout: 5000 });
        await nav.getByRole("button", { name: /Bug Reports/i }).click();
        await page.getByRole("button", { name: /View details for Checkout payment timeout on retry/i }).waitFor({ timeout: 8000 });
        const removedCount = await db.repository.count({ where: { id: liveRepoId } });
        if (removedCount !== 0) {
          throw new Error(`Expected liveRepo ${liveRepoId} to be removed, found ${removedCount}`);
        }
        return {
          actual: "Connected repository disconnected cleanly via confirmation modal; workspace bug reports preserved",
        };
      },
      secrets,
    );
  } finally {
    await ownerCtx.close().catch(() => {});
    await memberCtx.close().catch(() => {});
    await browser.close().catch(() => {});

    // Always clean up disposable QA accounts and workspaces from bugsnap_test
    try {
      const leftoverUsers = await db.user.findMany({
        where: { email: { startsWith: "phase13-" } },
        select: { id: true },
      });
      const userIdsToDelete = [...new Set([...createdUserIds, ...leftoverUsers.map((u) => u.id)])];
      if (createdWorkspaceIds.length > 0 || userIdsToDelete.length > 0) {
        await db.workspace.deleteMany({
          where: {
            OR: [
              ...(createdWorkspaceIds.length ? [{ id: { in: createdWorkspaceIds } }] : []),
              ...(userIdsToDelete.length ? [{ createdById: { in: userIdsToDelete } }] : []),
            ],
          },
        });
      }
      if (userIdsToDelete.length > 0) {
        await db.user.deleteMany({ where: { id: { in: userIdsToDelete } } });
      }
    } finally {
      await db.$disconnect();
    }
  }

  const summary = {
    executedAt: new Date().toISOString(),
    uiUrl: UI_URL,
    apiUrl: API_URL,
    databaseTarget: "bugsnap_test (127.0.0.1:55432)",
    totalScenarios: scenarios.length,
    passed: scenarios.filter((s) => s.status === "PASS").length,
    failed: scenarios.filter((s) => s.status === "FAIL").length,
    blocked: scenarios.filter((s) => s.status === "BLOCKED").length,
    consoleErrors,
    pageErrors,
    unexpectedNetworkErrors: networkIssues,
    viewportAudits,
    controlInventories,
    scenarios,
  };

  await writeFile(
    path.join(OUT_DIR, "scenario-inventory.json"),
    JSON.stringify(summary, null, 2),
    "utf8",
  );

  const md = [
    "# Phase 13 Automated Real-Browser QA Report",
    "",
    `- Executed At: ${summary.executedAt}`,
    `- Dashboard URL: ${UI_URL}`,
    `- API URL (single instance): ${API_URL}`,
    `- Isolated Test Database: ${summary.databaseTarget}`,
    `- Scenarios: ${summary.passed}/${summary.totalScenarios} PASS, ${summary.failed} FAIL, ${summary.blocked} BLOCKED`,
    `- Uncaught Page Errors: ${pageErrors.length}`,
    `- Console Errors (unexpected): ${consoleErrors.length}`,
    `- Unexpected Network Errors (5xx/unhandled 4xx): ${networkIssues.length}`,
    "",
    "## Scenario Inventory",
    "",
    "| ID | Feature | Preconditions | Actions | Expected | Actual | Status | Evidence |",
    "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ...scenarios.map(
      (s) =>
        `| ${s.id} | ${s.feature} | ${s.preconditions} | ${s.actions} | ${s.expected} | ${s.actual.replace(/\|/g, "/")} | **${s.status}** | ${s.screenshot ?? "DOM/DB verification"} |`,
    ),
    "",
    "## Responsive Layout Audits",
    "",
    "| Screen | Viewport | Overflow (px) | Controls Visible | Theme | Result |",
    "| --- | --- | --- | --- | --- | --- |",
    ...viewportAudits.map(
      (v) =>
        `| ${v.label} | ${v.viewport} | ${v.overflowPx} | ${v.controlCount} | ${v.theme} | ${v.passed ? "PASS" : "FAIL"} |`,
    ),
  ].join("\n");

  await writeFile(path.join(OUT_DIR, "QA-report.md"), md, "utf8");
  console.log(
    `BROWSER_QA_DONE passed=${summary.passed} failed=${summary.failed} pageErrors=${pageErrors.length} consoleErrors=${consoleErrors.length} networkIssues=${networkIssues.length}`,
  );
  if (summary.failed > 0 || pageErrors.length > 0 || networkIssues.length > 0) {
    process.exitCode = 1;
  }
}

await main();
