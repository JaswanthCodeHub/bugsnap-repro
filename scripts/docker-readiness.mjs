import { spawnSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";

export class DockerReadinessError extends Error {
  constructor(kind, message) { super(message); this.kind = kind; }
}

// Return a classification, never raw Docker output: it can include private context.
export function classifyDockerProbe(result) {
  if (!result.error && result.status === 0 && /^\d+\.\d+/.test(result.stdout?.trim() ?? "")) return "READY";
  const text = `${result.stderr ?? ""} ${result.error?.code ?? ""}`;
  if (/permission denied|access is denied|access denied|EACCES|EPERM/i.test(text)) return "ACCESS_DENIED";
  if (result.error?.code === "ENOENT") return "CLI_MISSING";
  return "UNAVAILABLE";
}

function probeEngine() {
  return spawnSync("docker", ["info", "--format", "{{.ServerVersion}}"], {
    encoding: "utf8", windowsHide: true, timeout: 5000, maxBuffer: 1_000_000
  });
}

function requestDesktopStart() {
  // Only normal hidden startup, at most once. No elevation, context changes,
  // service changes, WSL operations, reinstalls or Docker cleanup.
  const command = `
$ErrorActionPreference = 'Stop'
$running = Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue
if ($running) { Write-Output 'ALREADY_RUNNING'; exit 0 }
$paths = @((Join-Path $env:ProgramFiles 'Docker\\Docker\\Docker Desktop.exe'), (Join-Path $env:LOCALAPPDATA 'Programs\\Docker\\Docker\\Docker Desktop.exe'))
$exe = $paths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $exe) { Write-Output 'NOT_INSTALLED'; exit 0 }
Start-Process -FilePath $exe -WindowStyle Hidden -ErrorAction Stop
Write-Output 'LAUNCH_REQUESTED'
`;
  const result = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command], {
    encoding: "utf8", windowsHide: true, timeout: 15000, maxBuffer: 100_000
  });
  if (result.error || result.status !== 0) return "LAUNCH_BLOCKED";
  const state = result.stdout.trim();
  return ["ALREADY_RUNNING", "NOT_INSTALLED", "LAUNCH_REQUESTED"].includes(state) ? state : "LAUNCH_BLOCKED";
}

function rejectProbe(kind) {
  if (kind === "ACCESS_DENIED") throw new DockerReadinessError(kind,
    "Docker named-pipe access is denied. Run pnpm test:prepare in a normal Windows terminal with Docker Desktop access. Waiting or launching more Desktop instances will not repair this session's permissions.");
  if (kind === "CLI_MISSING") throw new DockerReadinessError(kind, "Docker CLI was not found. Verify the existing Docker Desktop installation and terminal PATH.");
}

export async function ensureDockerReady({
  probe = probeEngine, launch = requestDesktopStart, platform = process.platform,
  now = Date.now, wait = delay, timeoutMs = 180_000, pollMs = 3000,
  notify = () => {}
} = {}) {
  const deadline = now() + timeoutMs;
  let state = classifyDockerProbe(probe());
  if (state === "READY") { notify("ENGINE_READY"); return { ready: true, desktop: "UNCHANGED" }; }
  rejectProbe(state);
  if (platform !== "win32") throw new DockerReadinessError("UNAVAILABLE", "Docker Engine is not ready. Start its existing service and rerun pnpm test:prepare.");
  const desktop = launch();
  notify(desktop);
  if (desktop === "NOT_INSTALLED") throw new DockerReadinessError(desktop, "Docker Desktop executable was not found in its usual installation locations. No software was installed.");
  if (desktop === "LAUNCH_BLOCKED") throw new DockerReadinessError(desktop, "Normal Docker Desktop startup was blocked. Open Docker Desktop in your Windows session and complete any displayed confirmation, then rerun pnpm test:prepare.");
  while (now() < deadline) {
    state = classifyDockerProbe(probe());
    if (state === "READY") { notify("ENGINE_READY"); return { ready: true, desktop }; }
    rejectProbe(state);
    await wait(Math.min(pollMs, Math.max(0, deadline - now())));
  }
  throw new DockerReadinessError("TIMEOUT", "Docker Engine did not become ready within the startup timeout. Check Docker Desktop's displayed Linux-engine or WSL error; no distributions or data were reset.");
}
