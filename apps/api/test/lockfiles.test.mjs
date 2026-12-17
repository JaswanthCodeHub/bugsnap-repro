import { describe, it, expect } from "vitest";
import { parseDependencyFile, resolveRepositoryDependencies } from "../src/repositories/lockfiles.ts";
import { DependencyScanner } from "../src/repositories/dependencies.ts";
import { eligiblePath } from "../src/repositories/github.ts";

describe("lockfile and dependency resolution", () => {
  it("marks yarn.lock, poetry.lock, uv.lock, Pipfile.lock and requirements*.txt as eligible paths", () => {
    for (const p of [
      "yarn.lock",
      "apps/web/pnpm-lock.yaml",
      "poetry.lock",
      "uv.lock",
      "Pipfile.lock",
      "server/requirements.lock.txt",
      "requirements-dev.txt",
    ]) {
      expect(eligiblePath(p)).toBe(true);
    }
    expect(eligiblePath("notes.txt")).toBe(false);
    expect(eligiblePath("node_modules/pkg/yarn.lock")).toBe(false);
  });

  it("parses package-lock.json v3 with >100 direct/transitive, scoped, and multiple versions", () => {
    const packages = {
      "": { name: "app", version: "1.0.0" },
      "node_modules/@scope/core": { version: "2.1.0" },
      "node_modules/lodash": { version: "4.17.20" },
      "node_modules/legacy/node_modules/lodash": { version: "4.17.15" },
      "packages/shared": { link: true },
    };
    for (let i = 0; i < 150; i++) {
      packages[`node_modules/pkg-${i}`] = { version: `1.0.${i}` };
    }
    const lock = parseDependencyFile("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages }));
    expect(lock).not.toBeNull();
    expect(lock.malformed).toBe(false);
    expect(lock.unsupported).toBe(false);
    expect(lock.workspaceLinks).toBe(1);
    expect(lock.resolved.length).toBe(153);
    expect(lock.resolved).toEqual(
      expect.arrayContaining([
        { name: "@scope/core", version: "2.1.0", ecosystem: "npm" },
        { name: "lodash", version: "4.17.20", ecosystem: "npm" },
        { name: "lodash", version: "4.17.15", ecosystem: "npm" },
      ]),
    );
  });

  it("parses legacy package-lock.json v1 nested dependencies", () => {
    const lock = parseDependencyFile(
      "package-lock.json",
      JSON.stringify({
        lockfileVersion: 1,
        dependencies: {
          express: {
            version: "4.18.2",
            dependencies: {
              qs: { version: "6.11.0" },
            },
          },
        },
      }),
    );
    expect(lock.malformed).toBe(false);
    expect(lock.resolved).toEqual([
      { name: "express", version: "4.18.2", ecosystem: "npm" },
      { name: "qs", version: "6.11.0", ecosystem: "npm" },
    ]);
  });

  it("parses pnpm-lock.yaml v6 and v9 including scoped packages, peer suffixes, and workspace links", () => {
    const v9 = [
      "lockfileVersion: '9.0'",
      "importers:",
      "  apps/web:",
      "    dependencies:",
      "      '@shared/ui':",
      "        specifier: workspace:*",
      "        version: link:../../packages/ui",
      "packages:",
      "  '@babel/core@7.24.5':",
      "    resolution: {integrity: sha512-abc}",
      "  'react@18.3.1':",
      "    resolution: {integrity: sha512-def}",
      "snapshots:",
      "  'react-dom@18.3.1(react@18.3.1)': {}",
    ].join("\n");
    const parsedV9 = parseDependencyFile("pnpm-lock.yaml", v9);
    expect(parsedV9.unsupported).toBe(false);
    expect(parsedV9.workspaceLinks).toBe(1);
    expect(parsedV9.resolved).toEqual([
      { name: "@babel/core", version: "7.24.5", ecosystem: "npm" },
      { name: "react", version: "18.3.1", ecosystem: "npm" },
    ]);

    const v6 = [
      "lockfileVersion: '6.0'",
      "packages:",
      "  /@scope/pkg@1.2.3(react@18.0.0):",
      "    resolution: {integrity: sha512-xyz}",
    ].join("\n");
    const parsedV6 = parseDependencyFile("pnpm-lock.yaml", v6);
    expect(parsedV6.resolved).toEqual([{ name: "@scope/pkg", version: "1.2.3", ecosystem: "npm" }]);

    const unsupportedV4 = parseDependencyFile("pnpm-lock.yaml", "lockfileVersion: 4.0\npackages:\n  /a/1.0.0: {}");
    expect(unsupportedV4.unsupported).toBe(true);
  });

  it("parses Yarn Classic v1 and Yarn Berry yarn.lock formats", () => {
    const yarnV1 = [
      "# yarn lockfile v1",
      '"@types/node@^20.0.0", "@types/node@^20.1.0":',
      '  version "20.11.5"',
      '  resolved "https://registry.yarnpkg.com/@types/node/-/node-20.11.5.tgz"',
      "",
      "lodash@^4.17.21:",
      '  version "4.17.21"',
      '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"',
    ].join("\n");
    const parsedV1 = parseDependencyFile("yarn.lock", yarnV1);
    expect(parsedV1.malformed).toBe(false);
    expect(parsedV1.resolved).toEqual([
      { name: "@types/node", version: "20.11.5", ecosystem: "npm" },
      { name: "lodash", version: "4.17.21", ecosystem: "npm" },
    ]);

    const yarnBerry = [
      "__metadata:",
      "  version: 8",
      '"@scope/lib@npm:^1.0.0":',
      "  version: 1.4.2",
      '  resolution: "@scope/lib@npm:1.4.2"',
      "",
      '"local-pkg@workspace:packages/local":',
      "  version: 0.0.0-use.local",
      '  resolution: "local-pkg@workspace:packages/local"',
    ].join("\n");
    const parsedBerry = parseDependencyFile("yarn.lock", yarnBerry);
    expect(parsedBerry.workspaceLinks).toBe(1);
    expect(parsedBerry.resolved).toEqual([{ name: "@scope/lib", version: "1.4.2", ecosystem: "npm" }]);
  });

  it("resolves package.json ranges, optionalDependencies, peerDependencies, and workspace refs via lockfile", () => {
    const pkg = parseDependencyFile(
      "apps/web/package.json",
      JSON.stringify({
        name: "web",
        version: "1.0.0",
        dependencies: { react: "^18.2.0", "@org/shared": "workspace:*" },
        optionalDependencies: { fsevents: "^2.3.3" },
        peerDependencies: { typescript: ">=5.0.0" },
      }),
    );
    const shared = parseDependencyFile("packages/shared/package.json", JSON.stringify({ name: "@org/shared", version: "1.0.0" }));
    const rootLock = parseDependencyFile(
      "package-lock.json",
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "node_modules/react": { version: "18.3.1" },
          "node_modules/fsevents": { version: "2.3.3", optional: true },
          "node_modules/typescript": { version: "5.8.2" },
        },
      }),
    );
    const resolution = resolveRepositoryDependencies([pkg, shared, rootLock]);
    expect(resolution.unresolvedDependencies).toEqual([]);
    expect(resolution.incompleteFiles.size).toBe(0);
    expect(resolution.workspaceLinks).toBe(1);
    expect(resolution.uniqueResolvedCount).toBe(3);
  });

  it("flags unresolved npm ranges and non-registry git/file dependencies honestly", () => {
    const pkg = parseDependencyFile(
      "package.json",
      JSON.stringify({
        dependencies: { express: "^5.1.0", custom: "git+https://github.com/org/repo.git" },
      }),
    );
    const resolution = resolveRepositoryDependencies([pkg]);
    expect(resolution.incompleteFiles.has("package.json")).toBe(true);
    expect(resolution.unresolvedDependencies).toHaveLength(2);
  });

  it("parses Python requirements.txt with extras, pyproject.toml, poetry.lock, uv.lock, and Pipfile.lock", () => {
    const req = parseDependencyFile(
      "services/ai/requirements.txt",
      [
        "uvicorn[standard]==0.35.0 # ASGI server",
        "fastapi==0.159.1; python_version >= '3.10'",
        "certifi>=2026.10.19",
      ].join("\n"),
    );
    expect(req.resolved).toEqual([
      { name: "uvicorn", version: "0.35.0", ecosystem: "PyPI" },
      { name: "fastapi", version: "0.159.1", ecosystem: "PyPI" },
    ]);
    expect(req.declaredPy).toEqual([{ name: "certifi", spec: ">=2026.10.19" }]);

    const pyproject = parseDependencyFile(
      "services/py/pyproject.toml",
      ['[project]', 'dependencies = ["requests>=2.31.0", "pydantic==2.9.0"]'].join("\n"),
    );
    const uvLock = parseDependencyFile(
      "services/py/uv.lock",
      ['[[package]]', 'name = "requests"', 'version = "2.32.3"'].join("\n"),
    );
    const resolved = resolveRepositoryDependencies([req, pyproject, uvLock]);
    expect(resolved.incompleteFiles.has("services/py/pyproject.toml")).toBe(false);
    expect(resolved.incompleteFiles.has("services/ai/requirements.txt")).toBe(true);
    expect(resolved.unresolvedDependencies.map((u) => u.name)).toEqual(["certifi"]);

    const pipfileLock = parseDependencyFile(
      "Pipfile.lock",
      JSON.stringify({ default: { django: { version: "==5.1.2" } }, develop: {} }),
    );
    expect(pipfileLock.resolved).toEqual([{ name: "django", version: "5.1.2", ecosystem: "PyPI" }]);

    const poetryLock = parseDependencyFile(
      "poetry.lock",
      ['[[package]]', 'name = "httpx"', 'version = "0.27.2"', '[[package]]', 'name = "local-lib"', 'version = "0.1.0"', 'type = "directory"'].join("\n"),
    );
    expect(poetryLock.resolved).toEqual([{ name: "httpx", version: "0.27.2", ecosystem: "PyPI" }]);
    expect(poetryLock.unresolved).toHaveLength(1);
  });

  it("handles malformed manifests and enforces maxPackages resource bounds", () => {
    const badJson = parseDependencyFile("package-lock.json", "{not-json");
    expect(badJson.malformed).toBe(true);
    const badYarn = parseDependencyFile("yarn.lock", "not-a-valid-header");
    expect(badYarn.malformed).toBe(true);

    const many = Array.from({ length: 10 }, (_, idx) => ({ name: `pkg-${idx}`, version: "1.0.0", ecosystem: "npm" }));
    const res = resolveRepositoryDependencies(
      [{
        filePath: "package-lock.json",
        dir: "",
        kind: "package-lock.json",
        malformed: false,
        unsupported: false,
        truncated: false,
        workspaceLinks: 0,
        resolved: many,
        unresolved: [],
      }],
      { maxPackages: 5 },
    );
    expect(res.truncatedByPackageLimit).toBe(true);
    expect(res.uniqueResolvedCount).toBe(5);
    expect(res.incompleteFiles.has("package-lock.json")).toBe(true);
  });
});

describe("OSV DependencyScanner batching, deduplication, retry and failure accounting", () => {
  it("deduplicates duplicate packages across manifests and maps advisories back to each file", async () => {
    let calls = 0;
    const scanner = new DependencyScanner(async (_url, init) => {
      calls++;
      const body = JSON.parse(String(init?.body));
      expect(body.queries).toHaveLength(2);
      return Response.json({
        results: [{ vulns: [{ id: "GHSA-1111-2222-3333" }] }, { vulns: [] }],
      });
    }, 0);

    const summary = await scanner.scanMany(
      [
        { filePath: "package-lock.json", dependency: { name: "lodash", version: "4.17.20", ecosystem: "npm" } },
        { filePath: "apps/api/package-lock.json", dependency: { name: "lodash", version: "4.17.20", ecosystem: "npm" } },
        { filePath: "server/requirements.txt", dependency: { name: "fastapi", version: "0.159.1", ecosystem: "PyPI" } },
      ],
      new AbortController().signal,
    );
    expect(calls).toBe(1);
    expect(summary.queriedPackages).toBe(2);
    expect(summary.succeededPackages).toBe(2);
    expect(summary.failedPackages).toBe(0);
    expect(summary.findings).toHaveLength(2);
    expect(summary.findings.map((f) => f.filePath).sort()).toEqual(["apps/api/package-lock.json", "package-lock.json"]);
  });

  it("retries transient 429 rate limits and reports partial batch failures without fabricating zero-vuln results", async () => {
    let attempt = 0;
    const scanner = new DependencyScanner(async (_url, init) => {
      attempt++;
      const body = JSON.parse(String(init?.body));
      if (attempt === 1) {
        return new Response("rate limited", { status: 429, headers: { "retry-after": "0" } });
      }
      if (attempt === 2) {
        return Response.json({ results: body.queries.map(() => ({ vulns: [{ id: "GHSA-aaaa-bbbb-cccc" }] })) });
      }
      return new Response("upstream error", { status: 503 });
    }, 1);

    const summary = await scanner.scanMany(
      [
        { filePath: "a/package-lock.json", dependency: { name: "pkg-a", version: "1.0.0", ecosystem: "npm" } },
        { filePath: "b/package-lock.json", dependency: { name: "pkg-b", version: "1.0.0", ecosystem: "npm" } },
      ],
      new AbortController().signal,
      { batchSize: 1, maxRequests: 5, retryDelayMs: 1 },
    );
    expect(summary.requestsSucceeded).toBe(1);
    expect(summary.requestsFailed).toBe(1);
    expect(summary.succeededPackages).toBe(1);
    expect(summary.failedPackages).toBe(1);
    expect(summary.failedFilePaths).toEqual(["b/package-lock.json"]);
    expect(summary.findings).toHaveLength(1);
  });

  it("handles OSV timeouts and request-limit truncation honestly", async () => {
    const timeoutScanner = new DependencyScanner(async () => {
      const err = new Error("timed out");
      err.name = "TimeoutError";
      throw err;
    }, 0);
    const timeoutSummary = await timeoutScanner.scanMany(
      [{ filePath: "package-lock.json", dependency: { name: "react", version: "18.3.1", ecosystem: "npm" } }],
      new AbortController().signal,
      { retryDelayMs: 0 },
    );
    expect(timeoutSummary.timedOut).toBe(true);
    expect(timeoutSummary.failedPackages).toBe(1);
    expect(timeoutSummary.requestsFailed).toBe(1);

    const truncatedScanner = new DependencyScanner(async () => Response.json({ results: [{ vulns: [] }] }), 0);
    const truncatedSummary = await truncatedScanner.scanMany(
      [
        { filePath: "a/package-lock.json", dependency: { name: "pkg-1", version: "1.0.0", ecosystem: "npm" } },
        { filePath: "b/package-lock.json", dependency: { name: "pkg-2", version: "1.0.0", ecosystem: "npm" } },
      ],
      new AbortController().signal,
      { batchSize: 1, maxRequests: 1, retryDelayMs: 0 },
    );
    expect(truncatedSummary.truncated).toBe(true);
    expect(truncatedSummary.succeededPackages).toBe(1);
    expect(truncatedSummary.failedPackages).toBe(1);
    expect(truncatedSummary.failedFilePaths).toEqual(["b/package-lock.json"]);
  });
});
