// Usage policy is separate from the analysis engine; billing can replace this later.
function bounded(name: string, fallback: number, maximum: number) {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isInteger(value) || value < 1 || value > maximum) throw new Error(`Invalid ${name}`);
  return value;
}
export function scanConfig() {
  return {
    maxFiles: bounded("SCAN_MAX_FILES", 100, 500),
    maxFileBytes: bounded("SCAN_MAX_FILE_BYTES", 128_000, 1_000_000),
    maxTotalBytes: bounded("SCAN_MAX_TOTAL_BYTES", 2_000_000, 10_000_000),
    maxFindings: bounded("SCAN_MAX_FINDINGS", 500, 2000),
    timeoutMs: bounded("SCAN_TIMEOUT_MS", 120_000, 300_000),
    concurrency: bounded("SCAN_CONCURRENCY", 2, 4),
    maxRepositories: bounded("WORKSPACE_MAX_REPOSITORIES", 10, 1000),
    monthlyScans: bounded("WORKSPACE_MONTHLY_SCANS", 30, 10000),
  };
}
export type ScanConfig = ReturnType<typeof scanConfig>;
