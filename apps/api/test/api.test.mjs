import { randomBytes, randomUUID } from "node:crypto";
import { takeCoverage } from "node:v8";
import { buildApp } from "../src/app.ts";
import { pruneExpiredRevokedTokens } from "../src/revocation.ts";
import { createPrisma } from "../src/lib/prisma.ts";
import { testDatabaseUrl } from "./database-url.mjs";

const prisma = createPrisma(testDatabaseUrl());
const app = buildApp(prisma, randomBytes(48).toString("hex"));
const run = randomUUID();
const password = randomBytes(24).toString("hex");
const accounts = [];
let owner, admin, member, outsider, workspace, project;
let client = 0;
const reportBody = { title: "Save failed", description: "Save returns an error", pageUrl: "https://example.test/editor" };

async function request(method, url, status, actor, payload, options = {}) {
  const response = await app.inject({
    method, url, payload, remoteAddress: `192.0.2.${++client}`,
    headers: actor ? { authorization: `Bearer ${actor.accessToken}` } : {},
    ...options,
  });
  expect(response.statusCode, `${method} ${url}`).toBe(status);
  if (url.startsWith("/auth/")) expect(response.headers["cache-control"]).toBe("no-store");
  return response.json();
}

async function register(label) {
  const email = `${label}-${run}@example.test`;
  const result = await request("POST", "/auth/register", 201, null, {email: email.toUpperCase(), password});
  accounts.push(result.user.id);
  expect(result.user.email).toBe(email);
  return result;
}

beforeAll(async () => {
  const [db] = await prisma.$queryRaw`SELECT current_database() AS db, current_user AS role`;
  expect(db).toEqual({db: "bugsnap_test", role: "bugsnap_test"});
  owner = await register("owner");
  admin = await register("admin");
  member = await register("member");
  outsider = await register("outsider");
  ({workspace} = await request("POST", "/workspaces", 201, owner, {name: "QA", slug: run}));
  for (const [actor, role] of [[admin, "ADMIN"], [member, "MEMBER"]]) {
    await request("POST", `/workspaces/${workspace.id}/members`, 201, owner, {email: actor.user.email, role});
  }
  project = await request("POST", "/projects", 201, admin, {workspaceId: workspace.id, name: "Editor", slug: "editor"});
});

afterAll(async () => {
  try {
    if (accounts.length) {
      await prisma.workspace.deleteMany({where: {createdById: {in: accounts}}});
      await prisma.user.deleteMany({where: {id: {in: accounts}}});
    }
  } finally {
    await app.close();
    if (process.env.NODE_V8_COVERAGE) takeCoverage();
  }
});

it("refuses missing or unsafe test database settings before connecting", () => {
  const original = process.env.TEST_DATABASE_URL;
  try {
    delete process.env.TEST_DATABASE_URL;
    expect(() => testDatabaseUrl()).toThrow();
    for (const [key, value] of [
      ["pathname", "/bugsnap"], ["username", "postgres"], ["hostname", "example.test"],
      ["port", "5432"], ["search", "?options=invalid"], ["password", ""],
    ]) {
      const candidate = new URL(original);
      candidate[key] = value;
      process.env.TEST_DATABASE_URL = candidate.href;
      expect(() => testDatabaseUrl()).toThrow();
    }
  } finally {
    process.env.TEST_DATABASE_URL = original;
  }
});

it("serves application and database health", async () => {
  expect(await request("GET", "/health", 200)).toMatchObject({status: "ok", service: "bugsnap-api"});
  expect(await request("GET", "/health/db", 200)).toEqual({status: "ok", database: "connected"});
});

it("normalizes registration, hashes with Argon2id and rejects duplicate email", async () => {
  const stored = await prisma.user.findUniqueOrThrow({where: {id: owner.user.id}});
  expect(stored.passwordHash).toMatch(/^\$argon2id\$/);
  expect(owner.user).not.toHaveProperty("passwordHash");
  await request("POST", "/auth/register", 409, null, {email: owner.user.email.toUpperCase(), password});
});

it("logs in and authenticates the signed JWT", async () => {
  const login = await request("POST", "/auth/login", 200, null, {email: member.user.email, password});
  expect(login.user).not.toHaveProperty("passwordHash");
  expect((await request("GET", "/auth/me", 200, login)).user.id).toBe(member.user.id);
});

it("returns the same login error for unknown accounts and wrong passwords", async () => {
  const unknown = await request("POST", "/auth/login", 401, null, {email: "unknown@example.test", password});
  expect(await request("POST", "/auth/login", 401, null, {email: owner.user.email, password: randomUUID()})).toEqual(unknown);
});

it("rejects malformed tokens, expired tokens and missing subjects", async () => {
  for (const accessToken of ["invalid", app.jwt.sign({sub: owner.user.id, iat: 1}), app.jwt.sign({})]) {
    await request("GET", "/auth/me", 401, {accessToken});
  }
});

it.each([
  ["GET", "/auth/me"], ["GET", "/workspaces"], ["POST", "/workspaces"],
  ["GET", "/workspaces/w/members"], ["POST", "/workspaces/w/members"], ["PATCH", "/workspaces/w/members/u/role"],
  ["GET", "/projects"], ["POST", "/projects"], ["POST", "/projects/p/reports"], ["GET", "/projects/p/reports"],
  ["GET", "/reports/r"], ["PATCH", "/reports/r"], ["DELETE", "/reports/r"],
])("requires authentication for %s %s", async (method, url) => { await request(method, url, 401); });

it("enforces the login rate limit for a single address", async () => {
  const options = {remoteAddress: "198.51.100.4"};
  for (let attempt = 0; attempt < 5; attempt++) await request("POST", "/auth/login", 400, null, {}, options);
  await request("POST", "/auth/login", 429, null, {}, options);
});

it("isolates workspace and project listings", async () => {
  expect((await request("GET", "/workspaces", 200, owner)).workspaces).toContainEqual(expect.objectContaining({id: workspace.id, role: "OWNER"}));
  expect((await request("GET", "/workspaces", 200, outsider)).count).toBe(0);
  expect((await request("GET", `/projects?workspaceId=${workspace.id}`, 200, member)).projects).toContainEqual(project);
  await request("GET", `/projects?workspaceId=${workspace.id}`, 403, outsider);
});

it("checks workspace membership and role changes", async () => {
  const path = `/workspaces/${workspace.id}/members`;
  expect((await request("GET", path, 200, member)).count).toBe(3);
  await request("GET", path, 403, outsider);
  await request("POST", path, 403, member, {email: outsider.user.email});
  await request("POST", path, 403, admin, {email: outsider.user.email, role: "ADMIN"});
  await request("POST", path, 409, owner, {email: member.user.email});
  await request("POST", path, 404, admin, {email: "absent@example.test"});
  await request("POST", path, 400, owner, {email: member.user.email, role: "OWNER"});
  await request("PATCH", path + "/" + owner.user.id + "/role", 403, owner, {role: "MEMBER"});
  await request("PATCH", path + "/missing/role", 404, owner, {role: "MEMBER"});
  const target = await register("invite");
  await request("POST", path, 201, admin, {email: target.user.email});
  const change = path + "/" + target.user.id + "/role";
  await request("PATCH", change, 403, admin, {role: "ADMIN"});
  expect((await request("PATCH", change, 200, owner, {role: "ADMIN"})).membership.role).toBe("ADMIN");
});

it("rejects duplicate slugs and restricts project creation", async () => {
  await request("POST", "/workspaces", 409, owner, {name: "Duplicate", slug: run});
  const body = {workspaceId: workspace.id, name: "Duplicate", slug: project.slug};
  await request("POST", "/projects", 409, admin, body);
  await request("POST", "/projects", 403, member, body);
  await request("POST", "/projects", 403, outsider, body);
});

it("edits project metadata with validation and workspace authorization", async () => {
  const path = "/projects/" + project.id;
  for (const actor of [member, outsider]) {
    await request("PATCH", path, 403, actor, {name: "Forbidden"});
  }
  for (const body of [{}, {name: " "}, {slug: "/"}, {description: 5}]) {
    await request("PATCH", path, 400, admin, body);
  }
  const updated = await request("PATCH", path, 200, admin, {
    name: "Edited project", slug: "edited-project", description: "Updated description"
  });
  expect(updated).toMatchObject({id: project.id, workspaceId: workspace.id, name: "Edited project"});
  expect((await request("GET", "/projects?workspaceId=" + workspace.id, 200, member)).projects).toContainEqual(updated);
  await request("PATCH", "/projects/missing", 404, owner, {name: "Missing"});
});

it("lists workspace reports only for members and persists content edits", async () => {
  const report = await request("POST", "/projects/" + project.id + "/reports", 201, member, reportBody);
  const collection = "/workspaces/" + workspace.id + "/reports";
  await request("GET", collection, 403, outsider);
  expect((await request("GET", collection, 200, member)).reports).toContainEqual(report);
  const path = "/reports/" + report.id;
  await request("PATCH", path, 403, member, {title: "Forbidden"});
  for (const fields of [{title: ""}, {description: " "}, {pageUrl: "javascript:alert(1)"}]) {
    await request("PATCH", path, 400, admin, fields);
  }
  const fields = {title: "Updated issue", description: "Updated steps", pageUrl: "https://example.test/updated"};
  await request("PATCH", path, 200, admin, fields);
  expect(await request("GET", path, 200, member)).toMatchObject(fields);
  await request("DELETE", path, 200, owner);
});

it("persists report CRUD and checks access at every step", async () => {
  const collection = `/projects/${project.id}/reports`;
  await request("POST", collection, 403, outsider, reportBody);
  const report = await request("POST", collection, 201, member, reportBody);
  expect(report).toMatchObject({...reportBody, status: "OPEN", severity: "MEDIUM"});
  const path = "/reports/" + report.id;
  expect((await request("GET", collection, 200, member)).reports).toContainEqual(report);
  await request("GET", collection, 403, outsider);
  await request("GET", path, 403, outsider);
  for (const actor of [member, outsider]) {
    await request("PATCH", path, 403, actor, {status: "CLOSED"});
    await request("DELETE", path, 403, actor);
  }
  await request("PATCH", path, 200, admin, {status: "RESOLVED", severity: "HIGH"});
  expect(await request("GET", path, 200, member)).toMatchObject({id: report.id, status: "RESOLVED", severity: "HIGH"});
  await request("DELETE", path, 200, owner);
  await request("GET", path, 404, member);
  await request("PATCH", path, 404, admin, {severity: "HIGH"});
  await request("DELETE", path, 404, owner);
});

it.each([
  {pageUrl: "file:///invalid"}, {title: " "}, {severity: "UNKNOWN"},
  {browserName: {}}, {viewportWidth: -1}, {viewportHeight: 2147483648},
])("rejects invalid report fields %j", async fields => {
  await request("POST", `/projects/${project.id}/reports`, 400, member, {...reportBody, ...fields});
});

it("rejects invalid bodies, credentials, slugs, queries and patch enums", async () => {
  await request("POST", "/auth/register", 400);
  await request("POST", "/auth/register", 400, null, {email: "bad", password});
  await request("POST", "/auth/register", 400, null, {email: member.user.email, password: "short"});
  await request("POST", "/auth/login", 400, null, []);
  await request("POST", "/workspaces", 400, owner, {name: "QA", slug: "/bad"});
  await request("GET", "/projects", 400, owner);
  await request("POST", "/projects", 400, owner, {workspaceId: workspace.id, name: "x", slug: "x", description: 123});
  for (const fields of [{}, {status: "UNKNOWN"}, {severity: "UNKNOWN"}]) await request("PATCH", "/reports/missing", 400, admin, fields);
  await request("GET", "/projects/missing/reports", 404, member);
  await request("POST", "/projects/missing/reports", 404, member, reportBody);
  const malformed = await app.inject({method: "POST", url: "/auth/login", headers: {"content-type": "application/json"}, payload: "{"});
  expect(malformed.statusCode).toBe(400);
  expect(malformed.json()).toEqual({error: "Invalid request"});
});

it("persists sessions via HttpOnly cookies, enforces CSRF on cookie mutations, and revokes on logout", async () => {
  const loginRes = await app.inject({
    method: "POST",
    url: "/auth/login",
    remoteAddress: `192.0.2.${++client}`,
    payload: {email: member.user.email, password},
  });
  expect(loginRes.statusCode).toBe(200);
  expect(loginRes.headers["cache-control"]).toBe("no-store");
  const setCookies = Array.isArray(loginRes.headers["set-cookie"])
    ? loginRes.headers["set-cookie"]
    : [loginRes.headers["set-cookie"]];
  const sessionCookie = setCookies.find((c) => c.startsWith("bugsnap_session="));
  const csrfCookie = setCookies.find((c) => c.startsWith("bugsnap_csrf="));
  expect(sessionCookie).toContain("HttpOnly");
  expect(sessionCookie).toContain("SameSite=Lax");
  expect(sessionCookie).toContain("Path=/");
  expect(csrfCookie).toContain("SameSite=Lax");
  expect(csrfCookie).not.toContain("HttpOnly");

  const sessionPair = sessionCookie.split(";")[0];
  const csrfPair = csrfCookie.split(";")[0];
  const csrfValue = decodeURIComponent(csrfPair.split("=")[1]);
  const cookieHeader = `${sessionPair}; ${csrfPair}`;

  // Restores session via HttpOnly cookie without Authorization header
  const meRes = await app.inject({
    method: "GET",
    url: "/auth/me",
    remoteAddress: `192.0.2.${++client}`,
    headers: {cookie: cookieHeader},
  });
  expect(meRes.statusCode).toBe(200);
  expect(meRes.json().user.id).toBe(member.user.id);
  expect(meRes.json().expiresIn).toBeGreaterThan(0);

  // Rejects expired or malformed cookie sessions and clears stale cookies
  const expiredCookie = `bugsnap_session=${encodeURIComponent(app.jwt.sign({sub: member.user.id, iat: 1}))}; ${csrfPair}`;
  const expiredRes = await app.inject({method: "GET", url: "/auth/me", headers: {cookie: expiredCookie}});
  expect(expiredRes.statusCode).toBe(401);
  const expiredClear = Array.isArray(expiredRes.headers["set-cookie"]) ? expiredRes.headers["set-cookie"] : [expiredRes.headers["set-cookie"]];
  expect(expiredClear.some((c) => c?.startsWith("bugsnap_session=;") && c.includes("Max-Age=0"))).toBe(true);
  const badRes = await app.inject({method: "GET", url: "/auth/me", headers: {cookie: "bugsnap_session=bad-token"}});
  expect(badRes.statusCode).toBe(401);
  const badClear = Array.isArray(badRes.headers["set-cookie"]) ? badRes.headers["set-cookie"] : [badRes.headers["set-cookie"]];
  expect(badClear.some((c) => c?.startsWith("bugsnap_session=;") && c.includes("Max-Age=0"))).toBe(true);

  // Enforces CSRF protection on cookie-authenticated mutations
  const noCsrf = await app.inject({
    method: "POST",
    url: `/projects/${project.id}/reports`,
    headers: {cookie: cookieHeader},
    payload: reportBody,
  });
  expect(noCsrf.statusCode).toBe(403);
  const badCsrf = await app.inject({
    method: "POST",
    url: `/projects/${project.id}/reports`,
    headers: {cookie: cookieHeader, "x-csrf-token": "wrong-token"},
    payload: reportBody,
  });
  expect(badCsrf.statusCode).toBe(403);

  // Preserves workspace authorization with valid cookie + CSRF
  const okMutation = await app.inject({
    method: "POST",
    url: `/projects/${project.id}/reports`,
    headers: {cookie: cookieHeader, "x-csrf-token": csrfValue},
    payload: reportBody,
  });
  expect(okMutation.statusCode).toBe(201);
  const createdReportId = okMutation.json().id;
  // Member cannot create projects in workspace
  const forbiddenProj = await app.inject({
    method: "POST",
    url: "/projects",
    headers: {cookie: cookieHeader, "x-csrf-token": csrfValue},
    payload: {workspaceId: workspace.id, name: "Denied", slug: "denied"},
  });
  expect(forbiddenProj.statusCode).toBe(403);
  // Clean up created report via owner
  await request("DELETE", `/reports/${createdReportId}`, 200, owner);

  // Logout rejects missing CSRF on active cookie session, then revokes and clears on valid CSRF
  expect((await app.inject({method: "POST", url: "/auth/logout", headers: {cookie: cookieHeader}, payload: {}})).statusCode).toBe(403);
  const logoutRes = await app.inject({
    method: "POST",
    url: "/auth/logout",
    headers: {cookie: cookieHeader, "x-csrf-token": csrfValue},
    payload: {},
  });
  expect(logoutRes.statusCode).toBe(200);
  const cleared = Array.isArray(logoutRes.headers["set-cookie"]) ? logoutRes.headers["set-cookie"] : [logoutRes.headers["set-cookie"]];
  expect(cleared.some((c) => c.startsWith("bugsnap_session=;") && c.includes("Max-Age=0"))).toBe(true);

  // Replay of revoked session cookie or accessToken is rejected and clears stale cookie
  const revokedRes = await app.inject({method: "GET", url: "/auth/me", headers: {cookie: cookieHeader}});
  expect(revokedRes.statusCode).toBe(401);
  const revokedClear = Array.isArray(revokedRes.headers["set-cookie"]) ? revokedRes.headers["set-cookie"] : [revokedRes.headers["set-cookie"]];
  expect(revokedClear.some((c) => c?.startsWith("bugsnap_session=;") && c.includes("Max-Age=0"))).toBe(true);
  expect((await app.inject({method: "GET", url: "/auth/me", headers: {authorization: `Bearer ${loginRes.json().accessToken}`}})).statusCode).toBe(401);
});

it("sets Secure cookies under HTTPS/production, enforces CSRF across PATCH/DELETE, revokes superseded sessions, and blocks logout CSRF bypass", async () => {
  const httpsLogin = await app.inject({
    method: "POST",
    url: "/auth/login",
    remoteAddress: `192.0.2.${++client}`,
    headers: {"x-forwarded-proto": "https"},
    payload: {email: owner.user.email, password},
  });
  expect(httpsLogin.statusCode).toBe(200);
  const httpsCookies = Array.isArray(httpsLogin.headers["set-cookie"])
    ? httpsLogin.headers["set-cookie"]
    : [httpsLogin.headers["set-cookie"]];
  const firstSession = httpsCookies.find((c) => c.startsWith("bugsnap_session="));
  const firstCsrf = httpsCookies.find((c) => c.startsWith("bugsnap_csrf="));
  expect(firstSession).toContain("; Secure");
  expect(firstSession).toContain("HttpOnly");
  expect(firstSession).toContain("SameSite=Lax");
  expect(firstCsrf).toContain("; Secure");

  const firstPair = firstSession.split(";")[0];
  const firstCsrfPair = firstCsrf.split(";")[0];
  const firstCsrfVal = decodeURIComponent(firstCsrfPair.split("=")[1]);
  const firstCookieHeader = `${firstPair}; ${firstCsrfPair}`;

  // Create a report, then verify PATCH and DELETE enforce CSRF when cookie-authenticated
  const created = await app.inject({
    method: "POST",
    url: `/projects/${project.id}/reports`,
    headers: {cookie: firstCookieHeader, "x-csrf-token": firstCsrfVal},
    payload: reportBody,
  });
  expect(created.statusCode).toBe(201);
  const reportId = created.json().id;

  expect((await app.inject({
    method: "PATCH",
    url: `/reports/${reportId}`,
    headers: {cookie: firstCookieHeader},
    payload: {status: "RESOLVED"},
  })).statusCode).toBe(403);
  expect((await app.inject({
    method: "PATCH",
    url: `/reports/${reportId}`,
    headers: {cookie: firstCookieHeader, "x-csrf-token": firstCsrfVal},
    payload: {status: "RESOLVED"},
  })).statusCode).toBe(200);
  expect((await app.inject({
    method: "DELETE",
    url: `/reports/${reportId}`,
    headers: {cookie: firstCookieHeader},
  })).statusCode).toBe(403);

  // Sending a bogus Authorization header alongside a valid cookie must not bypass logout CSRF
  expect((await app.inject({
    method: "POST",
    url: "/auth/logout",
    headers: {authorization: "Bearer invalid-token", cookie: firstCookieHeader},
    payload: {},
  })).statusCode).toBe(403);
  expect((await app.inject({method: "GET", url: "/auth/me", headers: {cookie: firstCookieHeader}})).statusCode).toBe(200);

  // Re-authenticating with an active session cookie revokes the superseded session
  const reLogin = await app.inject({
    method: "POST",
    url: "/auth/login",
    remoteAddress: `192.0.2.${++client}`,
    headers: {cookie: firstCookieHeader},
    payload: {email: owner.user.email, password},
  });
  expect(reLogin.statusCode).toBe(200);
  expect((await app.inject({method: "GET", url: "/auth/me", headers: {cookie: firstCookieHeader}})).statusCode).toBe(401);

  const secondCookies = Array.isArray(reLogin.headers["set-cookie"]) ? reLogin.headers["set-cookie"] : [reLogin.headers["set-cookie"]];
  const secondSession = secondCookies.find((c) => c.startsWith("bugsnap_session=")).split(";")[0];
  const secondCsrfPair = secondCookies.find((c) => c.startsWith("bugsnap_csrf=")).split(";")[0];
  const secondCsrfVal = decodeURIComponent(secondCsrfPair.split("=")[1]);
  expect((await app.inject({
    method: "DELETE",
    url: `/reports/${reportId}`,
    headers: {cookie: `${secondSession}; ${secondCsrfPair}`, "x-csrf-token": secondCsrfVal},
  })).statusCode).toBe(200);
});

it("orders project and workspace bug reports deterministically on identical timestamps", async () => {
  const fixedTs = new Date("2026-12-08T12:00:00.000Z");
  const r1 = await prisma.bugReport.create({
    data: { projectId: project.id, title: "Tie First", description: "desc", pageUrl: "https://example.test/1", createdAt: fixedTs },
  });
  const r2 = await prisma.bugReport.create({
    data: { projectId: project.id, title: "Tie Second", description: "desc", pageUrl: "https://example.test/2", createdAt: fixedTs },
  });
  try {
    const expected = [r1.id, r2.id].sort((a, b) => b.localeCompare(a));
    const projRes = await request("GET", `/projects/${project.id}/reports`, 200, owner);
    const wsRes = await request("GET", `/workspaces/${workspace.id}/reports`, 200, owner);
    expect(projRes.reports.filter((r) => r.id === r1.id || r.id === r2.id).map((r) => r.id)).toEqual(expected);
    expect(wsRes.reports.filter((r) => r.id === r1.id || r.id === r2.id).map((r) => r.id)).toEqual(expected);
  } finally {
    await prisma.bugReport.deleteMany({ where: { id: { in: [r1.id, r2.id] } } });
  }
});

it("supports sliding session renewal with CSRF, immediate prior token revocation, and max-lifetime caps", async () => {
  const loginRes = await app.inject({
    method: "POST",
    url: "/auth/login",
    remoteAddress: `192.0.2.${++client}`,
    payload: { email: owner.user.email, password },
  });
  expect(loginRes.statusCode).toBe(200);
  const body = loginRes.json();
  expect(body.maxExpiresIn).toBeGreaterThanOrEqual(body.expiresIn);
  const cookies = Array.isArray(loginRes.headers["set-cookie"]) ? loginRes.headers["set-cookie"] : [loginRes.headers["set-cookie"]];
  const sessionPair = cookies.find((c) => c.startsWith("bugsnap_session=")).split(";")[0];
  const csrfPair = cookies.find((c) => c.startsWith("bugsnap_csrf=")).split(";")[0];
  const csrfVal = decodeURIComponent(csrfPair.split("=")[1]);

  // Cookie-authenticated refresh enforces CSRF
  expect((await app.inject({
    method: "POST",
    url: "/auth/refresh",
    headers: { cookie: `${sessionPair}; ${csrfPair}` },
    payload: {},
  })).statusCode).toBe(403);

  // Valid CSRF refresh rotates cookie + revokes old token
  const refreshRes = await app.inject({
    method: "POST",
    url: "/auth/refresh",
    headers: { cookie: `${sessionPair}; ${csrfPair}`, "x-csrf-token": csrfVal },
    payload: {},
  });
  expect(refreshRes.statusCode).toBe(200);
  const rotated = refreshRes.json();
  expect(rotated.accessToken).not.toBe(body.accessToken);
  expect(rotated.csrfToken).not.toBe(csrfVal);
  expect(rotated.maxExpiresIn).toBeGreaterThan(0);

  // Old session is revoked immediately
  expect((await app.inject({ method: "GET", url: "/auth/me", headers: { authorization: `Bearer ${body.accessToken}` } })).statusCode).toBe(401);
  expect((await app.inject({ method: "GET", url: "/auth/me", headers: { authorization: `Bearer ${rotated.accessToken}` } })).statusCode).toBe(200);

  // Bounded custom SESSION_TTL_SECONDS + SESSION_MAX_LIFETIME_SECONDS blocks renewal near ceiling
  const prevTtl = process.env.SESSION_TTL_SECONDS;
  const prevMax = process.env.SESSION_MAX_LIFETIME_SECONDS;
  process.env.SESSION_TTL_SECONDS = "300";
  process.env.SESSION_MAX_LIFETIME_SECONDS = "900";
  let cappedApp;
  try {
    const cappedDb = createPrisma(testDatabaseUrl());
    cappedApp = buildApp(cappedDb, randomBytes(48).toString("hex"));
    await cappedApp.ready();
    const nearCapToken = cappedApp.jwt.sign(
      { sub: owner.user.id, jti: randomUUID(), absExp: Math.floor(Date.now() / 1000) + 15 },
      { expiresIn: 300 },
    );
    const capRes = await cappedApp.inject({
      method: "POST",
      url: "/auth/refresh",
      headers: { authorization: `Bearer ${nearCapToken}` },
      payload: {},
    });
    expect(capRes.statusCode).toBe(401);
  } finally {
    if (prevTtl === undefined) delete process.env.SESSION_TTL_SECONDS; else process.env.SESSION_TTL_SECONDS = prevTtl;
    if (prevMax === undefined) delete process.env.SESSION_MAX_LIFETIME_SECONDS; else process.env.SESSION_MAX_LIFETIME_SECONDS = prevMax;
    if (cappedApp) await cappedApp.close();
  }
});

it("hides internal details for database and unexpected failures", async () => {
  const health = vi.spyOn(prisma, "$queryRaw").mockRejectedValueOnce(new Error("private detail"));
  try {
    expect(await request("GET", "/health/db", 503)).toEqual({status: "error", database: "unavailable"});
  } finally { health.mockRestore(); }
  const lookup = vi.spyOn(prisma.user, "findUnique").mockRejectedValueOnce(new Error("private detail"));
  try {
    expect(await request("GET", "/auth/me", 500, owner)).toEqual({error: "Internal server error"});
  } finally { lookup.mockRestore(); }
});

it("persists revocation durably across restarts and multiple instances, blocks concurrent refreshes, fails closed on DB outage, and prunes only expired rows", async () => {
  const sharedSecret = randomBytes(48).toString("hex");
  const dbA = createPrisma(testDatabaseUrl());
  const dbB = createPrisma(testDatabaseUrl());
  const appA = buildApp(dbA, sharedSecret);
  const appB = buildApp(dbB, sharedSecret);
  await Promise.all([appA.ready(), appB.ready()]);

  try {
    // 1. Login on instance A -> verify accepted on instance B -> logout on A -> immediately rejected (401) on B & across restart (appC)
    const loginLogout = await appA.inject({
      method: "POST",
      url: "/auth/login",
      remoteAddress: `192.0.2.${++client}`,
      payload: { email: owner.user.email, password },
    });
    expect(loginLogout.statusCode).toBe(200);
    const tokLogout = loginLogout.json().accessToken;
    expect((await appB.inject({ method: "GET", url: "/auth/me", headers: { authorization: `Bearer ${tokLogout}` } })).statusCode).toBe(200);

    expect((await appA.inject({ method: "POST", url: "/auth/logout", headers: { authorization: `Bearer ${tokLogout}` }, payload: {} })).statusCode).toBe(200);
    expect((await appB.inject({ method: "GET", url: "/auth/me", headers: { authorization: `Bearer ${tokLogout}` } })).statusCode).toBe(401);

    // 2. Concurrent refresh exclusivity across A & B: strictly ONE winner (200), remaining losers (401)
    const loginConc = await appA.inject({
      method: "POST",
      url: "/auth/login",
      remoteAddress: `192.0.2.${++client}`,
      payload: { email: owner.user.email, password },
    });
    expect(loginConc.statusCode).toBe(200);
    const origTok = loginConc.json().accessToken;

    const raceResults = await Promise.all([
      appA.inject({ method: "POST", url: "/auth/refresh", headers: { authorization: `Bearer ${origTok}` }, payload: {} }),
      appB.inject({ method: "POST", url: "/auth/refresh", headers: { authorization: `Bearer ${origTok}` }, payload: {} }),
      appA.inject({ method: "POST", url: "/auth/refresh", headers: { authorization: `Bearer ${origTok}` }, payload: {} }),
      appB.inject({ method: "POST", url: "/auth/refresh", headers: { authorization: `Bearer ${origTok}` }, payload: {} }),
      appA.inject({ method: "POST", url: "/auth/refresh", headers: { authorization: `Bearer ${origTok}` }, payload: {} }),
      appB.inject({ method: "POST", url: "/auth/refresh", headers: { authorization: `Bearer ${origTok}` }, payload: {} }),
    ]);
    const winners = raceResults.filter((r) => r.statusCode === 200);
    const losers = raceResults.filter((r) => r.statusCode === 401);
    expect(winners).toHaveLength(1);
    expect(losers).toHaveLength(5);
    const successorTok = winners[0].json().accessToken;
    expect(successorTok).toBeTruthy();

    // Replay original rotated token on fresh instance C (simulating full API restart) -> 401; successor -> 200
    const dbC = createPrisma(testDatabaseUrl());
    const appC = buildApp(dbC, sharedSecret);
    await appC.ready();
    try {
      expect((await appC.inject({ method: "GET", url: "/auth/me", headers: { authorization: `Bearer ${tokLogout}` } })).statusCode).toBe(401);
      expect((await appC.inject({ method: "GET", url: "/auth/me", headers: { authorization: `Bearer ${origTok}` } })).statusCode).toBe(401);
      expect((await appC.inject({ method: "GET", url: "/auth/me", headers: { authorization: `Bearer ${successorTok}` } })).statusCode).toBe(200);
    } finally {
      await appC.close();
    }

    // 3. Fail-closed DB failure handling on revocation store lookup & write
    const freshLogin = await appA.inject({
      method: "POST",
      url: "/auth/login",
      remoteAddress: `192.0.2.${++client}`,
      payload: { email: owner.user.email, password },
    });
    const activeTok = freshLogin.json().accessToken;
    const findSpy = vi.spyOn(dbA.revokedToken, "findUnique").mockRejectedValueOnce(new Error("pg connection lost"));
    try {
      const failAuth = await appA.inject({ method: "GET", url: "/auth/me", headers: { authorization: `Bearer ${activeTok}` } });
      expect(failAuth.statusCode).toBe(503);
      expect(failAuth.json()).toEqual({ error: "Session verification unavailable" });
    } finally {
      findSpy.mockRestore();
    }

    const createFailRefresh = vi.spyOn(dbB.revokedToken, "create").mockRejectedValueOnce(new Error("pg write error"));
    try {
      const failRef = await appB.inject({ method: "POST", url: "/auth/refresh", headers: { authorization: `Bearer ${activeTok}` }, payload: {} });
      expect(failRef.statusCode).toBe(503);
      expect(failRef.json()).toEqual({ error: "Session verification unavailable" });
    } finally {
      createFailRefresh.mockRestore();
    }

    const createFailLogout = vi.spyOn(dbA.revokedToken, "create").mockRejectedValueOnce(new Error("pg write error"));
    try {
      const failLo = await appA.inject({ method: "POST", url: "/auth/logout", headers: { authorization: `Bearer ${activeTok}` }, payload: {} });
      expect(failLo.statusCode).toBe(503);
      expect(failLo.json()).toEqual({ error: "Session revocation unavailable" });
    } finally {
      createFailLogout.mockRestore();
    }

    // 4. Bounded cleanup prunes only expired revocation records
    const now = new Date();
    const expiredPrefix = `prune-exp-${run}`;
    const activePrefix = `prune-act-${run}`;
    for (let i = 0; i < 4; i++) {
      await prisma.revokedToken.create({
        data: { jti: `${expiredPrefix}-${i}`, userId: owner.user.id, expiresAt: new Date(now.getTime() - (i + 1) * 60_000), reason: "logout" },
      });
    }
    for (let i = 0; i < 2; i++) {
      await prisma.revokedToken.create({
        data: { jti: `${activePrefix}-${i}`, userId: owner.user.id, expiresAt: new Date(now.getTime() + 600_000), reason: "logout" },
      });
    }
    const deletedBatch1 = await pruneExpiredRevokedTokens(prisma, { batchSize: 3, now });
    expect(deletedBatch1).toBe(3);
    const deletedBatch2 = await pruneExpiredRevokedTokens(prisma, { batchSize: 50, now });
    expect(deletedBatch2).toBeGreaterThanOrEqual(1);
    const remainingExpired = await prisma.revokedToken.count({ where: { jti: { startsWith: expiredPrefix } } });
    const remainingActive = await prisma.revokedToken.count({ where: { jti: { startsWith: activePrefix } } });
    expect(remainingExpired).toBe(0);
    expect(remainingActive).toBe(2);
    await prisma.revokedToken.deleteMany({ where: { jti: { startsWith: activePrefix } } });
  } finally {
    await Promise.all([appA.close(), appB.close()]);
  }
});
