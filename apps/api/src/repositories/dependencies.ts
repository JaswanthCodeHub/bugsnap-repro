import { setTimeout as delay } from "node:timers/promises";
import { boundedJson, type Fetcher } from "./github.js";
import type { Dependency, Finding } from "./analysis.js";
import { normalizePyName } from "./lockfiles.js";

export interface DependencyScanSummary {
  findings: Finding[];
  queriedPackages: number;
  succeededPackages: number;
  failedPackages: number;
  failedFilePaths: string[];
  requestsAttempted: number;
  requestsSucceeded: number;
  requestsFailed: number;
  rateLimited: boolean;
  timedOut: boolean;
  truncated: boolean;
}

export interface ScanManyOptions {
  maxRequests?: number;
  batchSize?: number;
  retryDelayMs?: number;
}

const TRANSIENT_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 2;

function packageKey(dep: Dependency) {
  const name = dep.ecosystem === "PyPI" ? normalizePyName(dep.name) : dep.name;
  return `${dep.ecosystem}:${name}:${dep.version}`;
}

export class DependencyScanner {
  constructor(private fetcher: Fetcher = fetch, private defaultRetryDelayMs = 250) {}

  private async queryBatchWithRetry(
    batch: Dependency[],
    signal: AbortSignal,
    retryDelayMs: number,
  ): Promise<{ ok: true; results: any[] } | { ok: false; rateLimited: boolean; timedOut: boolean }> {
    let lastRateLimited = false;
    let lastTimedOut = false;

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      signal.throwIfAborted();
      let response: Response;
      const reqTimeout = AbortSignal.timeout(10_000);
      const combined = AbortSignal.any([signal, reqTimeout]);
      try {
        response = await this.fetcher("https://api.osv.dev/v1/querybatch", {
          method: "POST",
          redirect: "error",
          signal: combined,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            queries: batch.map((p) => ({
              package: { name: p.name, ecosystem: p.ecosystem },
              version: p.version,
            })),
          }),
        });
      } catch (err: any) {
        if (signal.aborted) throw err;
        lastTimedOut = reqTimeout.aborted || err?.name === "TimeoutError" || err?.name === "AbortError";
        if (attempt < MAX_RETRIES && retryDelayMs > 0) {
          await delay(retryDelayMs * (attempt + 1), undefined, { signal });
          continue;
        }
        if (attempt < MAX_RETRIES) continue;
        return { ok: false, rateLimited: lastRateLimited, timedOut: lastTimedOut };
      }

      if (!response.ok) {
        const retryAfterRaw = response.headers.get("retry-after");
        await response.body?.cancel();
        if (response.status === 429) lastRateLimited = true;
        if (TRANSIENT_STATUSES.has(response.status) && attempt < MAX_RETRIES) {
          const retryAfterMs = retryAfterRaw && /^\d+$/.test(retryAfterRaw.trim())
            ? Math.min(Number(retryAfterRaw.trim()) * 1000, 2000)
            : retryDelayMs * (attempt + 1);
          if (retryAfterMs > 0) await delay(retryAfterMs, undefined, { signal });
          continue;
        }
        return { ok: false, rateLimited: lastRateLimited, timedOut: lastTimedOut };
      }

      try {
        const data = await boundedJson(response, 2_000_000);
        if (!Array.isArray(data.results) || data.results.length !== batch.length) {
          return { ok: false, rateLimited: lastRateLimited, timedOut: lastTimedOut };
        }
        return { ok: true, results: data.results };
      } catch {
        return { ok: false, rateLimited: lastRateLimited, timedOut: lastTimedOut };
      }
    }
    return { ok: false, rateLimited: lastRateLimited, timedOut: lastTimedOut };
  }

  private buildFindings(filePath: string, dep: Dependency, vulns: any[]): Finding[] {
    const out: Finding[] = [];
    for (const v of (vulns ?? []).slice(0, 10)) {
      if (typeof v?.id !== "string" || !/^[A-Z\d-]{1,100}$/i.test(v.id)) continue;
      out.push({
        ruleId: "OSV-DEPENDENCY",
        title: `${v.id}: ${dep.name}`.slice(0, 200),
        description: `OSV reports ${dep.name}@${dep.version} (${dep.ecosystem}) as affected. Severity and fixed versions have not been resolved; review the linked advisory.`,
        severity: "MEDIUM",
        confidence: "HIGH",
        filePath,
        startLine: 1,
        endLine: 1,
        evidence: `Package ${dep.name}, exact version ${dep.version}, advisory ${v.id}. Severity is unknown; MEDIUM is a triage default.`,
        suggestedFix: "Review the advisory for affected and fixed versions, upgrade to a verified safe version, and rerun your tests.",
        references: [`https://osv.dev/vulnerability/${v.id}`],
      });
    }
    return out;
  }

  async scan(filePath: string, packages: Dependency[], signal: AbortSignal): Promise<Finding[]> {
    if (!packages.length) return [];
    const summary = await this.scanMany(
      packages.map((dependency) => ({ filePath, dependency })),
      signal,
      { maxRequests: 5, batchSize: 100, retryDelayMs: this.defaultRetryDelayMs },
    );
    if (summary.failedPackages > 0 && summary.succeededPackages === 0) {
      throw new Error("OSV unavailable");
    }
    return summary.findings;
  }

  async scanMany(
    entries: Array<{ filePath: string; dependency: Dependency }>,
    signal: AbortSignal,
    options: ScanManyOptions = {},
  ): Promise<DependencyScanSummary> {
    const maxRequests = Math.max(1, options.maxRequests ?? 20);
    const batchSize = Math.max(1, Math.min(options.batchSize ?? 100, 500));
    const retryDelayMs = options.retryDelayMs ?? this.defaultRetryDelayMs;

    const uniqueByKey = new Map<string, { dependency: Dependency; filePaths: Set<string> }>();
    for (const entry of entries) {
      const key = packageKey(entry.dependency);
      const existing = uniqueByKey.get(key);
      if (existing) {
        existing.filePaths.add(entry.filePath);
      } else {
        uniqueByKey.set(key, {
          dependency: entry.dependency,
          filePaths: new Set([entry.filePath]),
        });
      }
    }

    const uniqueItems = [...uniqueByKey.values()];
    const maxQueryable = maxRequests * batchSize;
    const truncated = uniqueItems.length > maxQueryable;
    const selected = uniqueItems.slice(0, maxQueryable);

    const findings: Finding[] = [];
    const failedPaths = new Set<string>();
    let succeededPackages = 0;
    let failedPackages = truncated ? uniqueItems.length - maxQueryable : 0;
    if (truncated) {
      for (const item of uniqueItems.slice(maxQueryable)) {
        for (const p of item.filePaths) failedPaths.add(p);
      }
    }
    let requestsAttempted = 0;
    let requestsSucceeded = 0;
    let requestsFailed = 0;
    let rateLimited = false;
    let timedOut = false;

    for (let i = 0; i < selected.length; i += batchSize) {
      signal.throwIfAborted();
      const chunk = selected.slice(i, i + batchSize);
      requestsAttempted++;
      const outcome = await this.queryBatchWithRetry(
        chunk.map((c) => c.dependency),
        signal,
        retryDelayMs,
      );
      if (!outcome.ok) {
        requestsFailed++;
        failedPackages += chunk.length;
        for (const item of chunk) {
          for (const p of item.filePaths) failedPaths.add(p);
        }
        if (outcome.rateLimited) rateLimited = true;
        if (outcome.timedOut) timedOut = true;
        continue;
      }
      requestsSucceeded++;
      succeededPackages += chunk.length;
      for (let j = 0; j < chunk.length; j++) {
        const vulns = outcome.results[j]?.vulns ?? [];
        if (!vulns.length) continue;
        for (const filePath of chunk[j].filePaths) {
          findings.push(...this.buildFindings(filePath, chunk[j].dependency, vulns));
        }
      }
    }

    return {
      findings,
      queriedPackages: uniqueItems.length,
      succeededPackages,
      failedPackages,
      failedFilePaths: [...failedPaths],
      requestsAttempted,
      requestsSucceeded,
      requestsFailed,
      rateLimited,
      timedOut,
      truncated,
    };
  }
}
