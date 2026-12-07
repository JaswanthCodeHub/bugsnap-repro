import { loadEnvFile } from "node:process";
import { fileURLToPath } from "node:url";

export const testEnvironmentPath = fileURLToPath(new URL("../../../.env.test.local", import.meta.url));

// Load once at import, independently of the terminal working directory. Explicit CI
// configuration takes precedence; an unsafe explicit URL must never fall back silently.
if (process.env.TEST_DATABASE_URL === undefined) {
  try { loadEnvFile(testEnvironmentPath); }
  catch (error) {
    if (error?.code !== "ENOENT") throw new Error("Cannot read .env.test.local. Run pnpm test:prepare to repair local test configuration.");
  }
}

export function validateTestDatabaseUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Set TEST_DATABASE_URL for the dedicated local BugSnap test database, or run pnpm test:prepare to create root .env.test.local.");
  }
  let password;
  try { password = decodeURIComponent(url.password); }
  catch { throw new Error("The test database URL has invalid password encoding."); }
  if (/^(?:REPLACE_WITH_|CHANGE_ME|CHANGEME|YOUR_TEST_PASSWORD|YOUR_PASSWORD|placeholder)/i.test(password)) {
    throw new Error("Example placeholder passwords cannot be used for the test database. Run pnpm test:prepare.");
  }
  if (url.protocol !== "postgresql:" || url.hostname !== "127.0.0.1" ||
      url.pathname !== "/bugsnap_test" || url.username !== "bugsnap_test" ||
      !url.password || !url.port || url.port === "5432" || url.search || url.hash) {
    throw new Error("Expected the local bugsnap_test database and role on a dedicated port");
  }
  return url.href;
}

export function testDatabaseUrl() {
  return validateTestDatabaseUrl(process.env.TEST_DATABASE_URL);
}
