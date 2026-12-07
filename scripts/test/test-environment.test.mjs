import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, copyFileSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, basename, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { randomBytes } from "node:crypto";
import { validateTestDatabaseUrl } from "../../apps/api/test/database-url.mjs";
import { configForPassword, readTestConfig, writeTestConfig, validateContainer } from "../test-db-config.mjs";

function fixture(t, content) {
  const dir = mkdtempSync(join(tmpdir(), "bugsnap-test-env-"));
  // Remove only the uniquely created fixture, never a configured database directory.
  t.after(() => {
    assert.equal(dirname(resolve(dir)), resolve(tmpdir()));
    assert.ok(basename(dir).startsWith("bugsnap-test-env-"));
    rmSync(dir, { recursive: true, force: true });
  });
  const moduleDir = join(dir, "apps", "api", "test");
  mkdirSync(moduleDir, { recursive: true });
  const module = join(moduleDir, "database-url.mjs");
  copyFileSync(new URL("../../apps/api/test/database-url.mjs", import.meta.url), module);
  if (content !== undefined) writeFileSync(join(dir, ".env.test.local"), content);
  return { dir, module };
}
function probe(module, override) {
  const env = { ...process.env };
  delete env.TEST_DATABASE_URL; delete env.BUGSNAP_TEST_PASSWORD; delete env.NODE_OPTIONS;
  if (override !== undefined) env.TEST_DATABASE_URL = override;
  const source = `const m=await import(${JSON.stringify(pathToFileURL(module).href)});try{const u=new URL(m.testDatabaseUrl());console.log(JSON.stringify({host:u.hostname,db:u.pathname,role:u.username,port:u.port,passwordPresent:!!u.password}));}catch(e){console.error(e.message);process.exitCode=1;}`;
  return spawnSync(process.execPath, ["--input-type=module", "-e", source], { env, cwd: tmpdir(), encoding: "utf8" });
}
test("a new process loads root local configuration from an unrelated working directory", t => {
  const config = configForPassword(), f = fixture(t, `BUGSNAP_TEST_PASSWORD=${config.password}\nTEST_DATABASE_URL=${config.url}\n`);
  const result = probe(f.module);
  assert.equal(result.status, 0);
  assert.deepEqual(JSON.parse(result.stdout), { host: "127.0.0.1", db: "/bugsnap_test", role: "bugsnap_test", port: "55432", passwordPresent: true });
  assert.equal(result.stdout.includes(config.password), false);
});
test("explicit CI configuration wins over a stale local file", t => {
  const f = fixture(t, "TEST_DATABASE_URL=not-a-url\n");
  assert.equal(probe(f.module, configForPassword(undefined, "55433").url).status, 0);
});
test("an unsafe explicit URL cannot fall back to a safe local configuration", t => {
  const f = fixture(t, `TEST_DATABASE_URL=${configForPassword().url}\n`);
  const result = probe(f.module, "postgresql://bugsnap_test:fixture@127.0.0.1:5432/bugsnap_test");
  assert.equal(result.status, 1); assert.match(result.stderr, /dedicated port/);
});
test("missing configuration explains the one-time preparation command", t => {
  const result = probe(fixture(t).module);
  assert.equal(result.status, 1); assert.match(result.stderr, /pnpm test:prepare/); assert.match(result.stderr, /\.env.test.local/);
});
test("all original URL safety constraints remain enforced", () => {
  const safe = configForPassword().url;
  assert.throws(() => validateTestDatabaseUrl(safe.replace(/^postgresql:/, "http:")));
  for (const [property, value] of [["hostname", "localhost"], ["hostname", "example.test"], ["username", "bugsnap"], ["pathname", "/bugsnap"], ["port", "5432"], ["port", ""], ["password", ""], ["search", "?schema=public"], ["hash", "#fragment"]]) {
    const url = new URL(safe); url[property] = value;
    assert.throws(() => validateTestDatabaseUrl(url.href));
  }
});
test("URL validation rejects literal and encoded example passwords", () => {
  for (const password of ["REPLACE_WITH_A_GENERATED_LOCAL_PASSWORD", "CHANGE_ME", "placeholder", "%52EPLACE_WITH_PASSWORD"]) {
    assert.throws(() => validateTestDatabaseUrl(`postgresql://bugsnap_test:${password}@127.0.0.1:55432/bugsnap_test`), /placeholder/);
  }
  assert.throws(() => validateTestDatabaseUrl("postgresql://bugsnap_test:%ZZ@127.0.0.1:55432/bugsnap_test"), /encoding/);
});
test("private configuration round trips and rejects mismatched passwords", t => {
  assert.throws(() => configForPassword("REPLACE_WITH_A_GENERATED_LOCAL_PASSWORD"), /placeholder/);
  const f = fixture(t), file = join(f.dir, ".env.test.local"), config = configForPassword();
  writeTestConfig(file, config);
  assert.deepEqual(readTestConfig(file), config);
  const content = readFileSync(file, "utf8");
  writeFileSync(file, content.replace(config.url, configForPassword().url));
  assert.throws(() => readTestConfig(file), /do not match/);
});
function container() {
  return { Config: { Image: "postgres:17-alpine", Env: ["POSTGRES_USER=bugsnap_test", "POSTGRES_DB=bugsnap_test", `POSTGRES_PASSWORD=${randomBytes(24).toString("hex")}`] }, HostConfig: { PortBindings: { "5432/tcp": [{ HostIp: "127.0.0.1", HostPort: "55432" }] } } };
}
test("container recovery accepts only the dedicated loopback test identity", () => {
  const value = container(); assert.equal(new URL(validateContainer(value).url).pathname, "/bugsnap_test");
  for (const mutate of [c => c.Config.Env.push("POSTGRES_DB=bugsnap"), c => c.Config.Env.push("POSTGRES_USER=bugsnap"), c => c.HostConfig.PortBindings["5432/tcp"][0].HostPort = "5432", c => c.HostConfig.PortBindings["5432/tcp"][0].HostIp = "0.0.0.0", c => c.Config.Image = "untrusted:17"]) {
    const changed = structuredClone(value); mutate(changed); assert.throws(() => validateContainer(changed));
  }
});
