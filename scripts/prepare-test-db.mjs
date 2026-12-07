import { fileURLToPath, pathToFileURL } from "node:url";
import { resolve } from "node:path";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { readTestConfig, configForPassword, writeTestConfig, validateContainer } from "./test-db-config.mjs";
import { ensureDockerReady } from "./docker-readiness.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const localFile = resolve(root, ".env.test.local");
const require = createRequire(new URL("../apps/api/package.json", import.meta.url));

// Docker inspect can contain secrets. Capture it in memory; never relay raw output,
// process arguments containing credentials, or upstream exceptions to the terminal.
function docker(args, failure = "Docker command failed.", allowMissing = false, environment = process.env) {
  const result = spawnSync("docker", args, { encoding: "utf8", windowsHide: true, timeout: 100_000, maxBuffer: 4_000_000, env: environment });
  if (result.error || result.status !== 0) {
    if (allowMissing && !result.error && /No such (object|container)/i.test(result.stderr)) return null;
    throw new Error(failure);
  }
  return result.stdout.trim();
}
function inspect(name, allowMissing = false) {
  const output = docker(["inspect", name], "Cannot inspect the dedicated test container. Docker access may be restricted.", allowMissing);
  if (output === null) return null;
  try { return JSON.parse(output)[0]; } catch { throw new Error("Docker returned invalid container metadata."); }
}
async function verifyConnection(config, container) {
  const { Client } = require("pg");
  const client = new Client({ connectionString: config.url, connectionTimeoutMillis: 5000, query_timeout: 5000 });
  try {
    await client.connect();
    const { rows: [identity] } = await client.query("SELECT current_database() AS db, current_user AS role, system_identifier::text AS cluster FROM pg_control_system()");
    const expected = docker(["exec", container.Id, "psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-U", "bugsnap_test", "-d", "bugsnap_test", "-c", "SELECT system_identifier FROM pg_control_system()"], "Cannot verify the test PostgreSQL cluster.");
    if (identity.db !== "bugsnap_test" || identity.role !== "bugsnap_test" || !/^\d+$/.test(expected) || identity.cluster !== expected) {
      throw new Error("Unexpected test database identity.");
    }
  } finally { await client.end().catch(() => {}); }
}
function prisma(action, config) {
  const cli = require.resolve("prisma/build/index.js");
  const result = spawnSync(process.execPath, [cli, ...action, "--config", resolve(root, "prisma.test.config.ts")], {
    cwd: root, env: { ...process.env, TEST_DATABASE_URL: config.url, BUGSNAP_TEST_PASSWORD: config.password },
    encoding: "utf8", windowsHide: true, timeout: 120_000, maxBuffer: 4_000_000
  });
  if (result.error || result.status !== 0) throw new Error(`Test Prisma ${action.join(" ")} failed. Credentials and upstream output were withheld.`);
}

export async function prepareTestDatabase() {
  await ensureDockerReady({ notify: state => {
    if (state === "LAUNCH_REQUESTED") console.log("Docker Desktop normal hidden startup requested; waiting for its Engine.");
    if (state === "ALREADY_RUNNING") console.log("Docker Desktop is already running; waiting for its Engine without launching another instance.");
  } });
  let existing;
  try { existing = readTestConfig(localFile); } catch { existing = null; /* Recover only after verifying the container itself. */ }
  let container = inspect("bugsnap-test-postgres-1", true);
  if (!container) {
    const ids = docker(["ps", "-a", "--filter", "publish=55432", "--format", "{{.ID}}"], "Cannot identify the test-port owner.").split(/\r?\n/).filter(Boolean);
    if (ids.length > 1) throw new Error("Multiple containers claim the test port; refusing to choose a database.");
    if (ids.length) container = inspect(ids[0]);
  }
  let config;
  if (container) {
    config = validateContainer(container);
    if (!container.State?.Running) docker(["start", container.Id], "Cannot start the existing dedicated test container.");
  } else {
    config = existing ?? configForPassword();
    if (new URL(config.url).port !== "55432") throw new Error("test:prepare requires the Compose test binding 127.0.0.1:55432.");
    writeTestConfig(localFile, config);
    docker(["compose", "-p", "bugsnap-test", "--env-file", localFile, "-f", resolve(root, "infra/compose.test.yml"), "up", "-d", "--wait", "--wait-timeout", "90"], "Cannot start the isolated test service. Check Docker image availability and whether port 55432 is occupied.", false, { ...process.env, BUGSNAP_TEST_PASSWORD: config.password, TEST_DATABASE_URL: config.url });
    container = inspect("bugsnap-test-postgres-1");
    validateContainer(container);
  }
  let ready = false;
  for (let i = 0; i < 60; i++) {
    const state = inspect(container.Id);
    if (state.State?.Running && state.State.Health?.Status === "healthy") { ready = true; break; }
    if (!state.State?.Running) throw new Error("The dedicated test container stopped before becoming healthy.");
    await delay(1000);
  }
  if (!ready) throw new Error("The dedicated test container did not become healthy within 60 seconds.");
  try { await verifyConnection(config, container); }
  catch {
    // POSTGRES_PASSWORD is an initialization setting; an existing database may have
    // changed it later. Try the saved credential without changing the database role.
    if (!existing || new URL(existing.url).port !== "55432") throw new Error("Test database authentication/identity verification failed. No database credentials were changed.");
    try { await verifyConnection(existing, container); config = existing; }
    catch { throw new Error("Test database authentication/identity verification failed. No database credentials were changed."); }
  }
  writeTestConfig(localFile, config);
  console.log("Dedicated PostgreSQL test container, TCP identity and cluster verified.");
  prisma(["generate"], config);
  prisma(["migrate", "deploy"], config);
  prisma(["migrate", "status"], config);
  console.log("Test database ready. Root .env.test.local loads automatically in new terminals. Development data was not touched.");
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  prepareTestDatabase().catch(error => { console.error(error instanceof Error ? error.message : "Test database preparation failed safely."); process.exitCode = 1; });
}
