import { readFileSync, writeFileSync, renameSync, unlinkSync, copyFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseEnv } from "node:util";
import { randomBytes } from "node:crypto";
import { validateTestDatabaseUrl } from "../apps/api/test/database-url.mjs";

export function readTestConfig(file) {
  let values;
  try { values = parseEnv(readFileSync(file, "utf8")); }
  catch (error) { if (error.code === "ENOENT") return null; throw new Error("Cannot read the private test configuration."); }
  const url = validateTestDatabaseUrl(values.TEST_DATABASE_URL);
  if (!values.BUGSNAP_TEST_PASSWORD || decodeURIComponent(new URL(url).password) !== values.BUGSNAP_TEST_PASSWORD) {
    throw new Error("The test password and URL do not match. Run pnpm test:prepare to recover the dedicated container configuration.");
  }
  return { password: values.BUGSNAP_TEST_PASSWORD, url };
}

export function configForPassword(password = randomBytes(32).toString("hex"), port = "55432") {
  if (typeof password !== "string" || !password || /[\r\n\x00"'\\]/.test(password) || /^(?:REPLACE_WITH_|CHANGE_ME|placeholder)/i.test(password)) throw new Error("The test password must be a real private value that can be safely serialized, not an example placeholder.");
  const url = validateTestDatabaseUrl(`postgresql://bugsnap_test:${encodeURIComponent(password)}@127.0.0.1:${port}/bugsnap_test`);
  return { password, url };
}

export function writeTestConfig(file, config) {
  if (file instanceof URL) file = fileURLToPath(file);
  const safe = configForPassword(config.password, new URL(validateTestDatabaseUrl(config.url)).port);
  const body = "# Private local test credentials. Never commit this file.\n" +
    `BUGSNAP_TEST_PASSWORD="${safe.password}"\nTEST_DATABASE_URL="${safe.url}"\n`;
  const temporary = `${file}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    writeFileSync(temporary, body, { flag: "wx", mode: 0o600 });
    try { renameSync(temporary, file); }
    catch (error) {
      // Some Windows sandbox/virtualized folders reject rename even within the
      // directory. Retain the validated temporary bytes until copying succeeds.
      if (process.platform !== "win32" || !["UNKNOWN", "EPERM", "EEXIST"].includes(error.code)) throw error;
      copyFileSync(temporary, file);
    }
  } finally { try { unlinkSync(temporary); } catch (error) { if (error.code !== "ENOENT") throw error; } }
}

export function validateContainer(container) {
  const env = Object.fromEntries((container.Config?.Env ?? []).map(value => {
    const i = value.indexOf("="); return [value.slice(0, i), value.slice(i + 1)];
  }));
  const binding = container.HostConfig?.PortBindings?.["5432/tcp"];
  if (!/^postgres:17(?:[-.@]|$)/.test(container.Config?.Image ?? "") || env.POSTGRES_DB !== "bugsnap_test" ||
      env.POSTGRES_USER !== "bugsnap_test" || !Array.isArray(binding) || binding.length !== 1 ||
      binding[0].HostIp !== "127.0.0.1" || binding[0].HostPort !== "55432") {
    throw new Error("Refusing a container that is not the dedicated loopback BugSnap test PostgreSQL 17 service.");
  }
  return configForPassword(env.POSTGRES_PASSWORD);
}
