// Usage policy is separate from the analysis engine; billing can replace this later.
function bounded(name: string, fallback: number, maximum: number) {
  const raw = process.env[name]?.trim();
  const value = raw ? Number(raw) : fallback;
  if (!Number.isInteger(value) || value < 1 || value > maximum) throw new Error(`Invalid ${name}`);
  return value;
}
export function scanConfig() {
  return {
    maxFiles: bounded("SCAN_MAX_FILES", 500, 1000),
    maxFileBytes: bounded("SCAN_MAX_FILE_BYTES", 256_000, 1_000_000),
    maxTotalBytes: bounded("SCAN_MAX_TOTAL_BYTES", 10_000_000, 25_000_000),
    maxFindings: bounded("SCAN_MAX_FINDINGS", 500, 2000),
    timeoutMs: bounded("SCAN_TIMEOUT_MS", 180_000, 300_000),
    concurrency: bounded("SCAN_CONCURRENCY", 2, 4),
    maxOsvRequests: bounded("SCAN_MAX_OSV_REQUESTS", 20, 50),
    maxDependencyPackages: bounded("SCAN_MAX_DEPENDENCY_PACKAGES", 2000, 5000),
    maxRepositories: bounded("WORKSPACE_MAX_REPOSITORIES", 10, 1000),
    monthlyScans: bounded("WORKSPACE_MONTHLY_SCANS", 30, 10000),
  };
}
export type ScanConfig = ReturnType<typeof scanConfig>;
