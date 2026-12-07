import { randomBytes, randomUUID } from "node:crypto";
import { takeCoverage } from "node:v8";
import { buildApp } from "../src/app.ts";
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
