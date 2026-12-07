import test from "node:test";
import assert from "node:assert/strict";
import { ensureDockerReady, classifyDockerProbe } from "../docker-readiness.mjs";

const healthy = { status: 0, stdout: "29.10.1\n", stderr: "" };
const unavailable = { status: 1, stdout: "", stderr: "Cannot connect to the Docker daemon" };
const denied = { status: 1, stdout: "", stderr: "permission denied at a private context" };

test("healthy Engine is reused without a Desktop launch", async () => {
  let launches = 0;
  const result = await ensureDockerReady({ probe: () => healthy, launch: () => { launches++; } });
  assert.equal(result.ready, true); assert.equal(launches, 0);
});
test("permission denial stops immediately instead of repeated startup attempts", async () => {
  let launches = 0, probes = 0;
  await assert.rejects(ensureDockerReady({ probe: () => { probes++; return denied; }, launch: () => { launches++; } }), error => error.kind === "ACCESS_DENIED");
  assert.equal(probes, 1); assert.equal(launches, 0);
});
test("normal Windows Desktop startup is requested once and readiness is checked", async () => {
  let launches = 0, probes = 0, time = 0;
  const result = await ensureDockerReady({ platform: "win32", probe: () => ++probes >= 3 ? healthy : unavailable,
    launch: () => { launches++; return "LAUNCH_REQUESTED"; }, now: () => time, wait: async ms => { time += ms; }, pollMs: 1000 });
  assert.equal(result.ready, true); assert.equal(launches, 1); assert.equal(probes, 3);
});
test("an already running Desktop is not launched again while its Engine starts", async () => {
  let probes = 0;
  const result = await ensureDockerReady({ platform: "win32", probe: () => ++probes === 1 ? unavailable : healthy, launch: () => "ALREADY_RUNNING" });
  assert.equal(result.desktop, "ALREADY_RUNNING"); assert.equal(probes, 2);
});
test("Engine startup wait has a strict bounded timeout", async () => {
  let time = 0, probes = 0, launches = 0;
  await assert.rejects(ensureDockerReady({ platform: "win32", probe: () => { probes++; return unavailable; }, launch: () => { launches++; return "LAUNCH_REQUESTED"; },
    now: () => time, wait: async ms => { time += ms; }, timeoutMs: 4000, pollMs: 1000 }), error => error.kind === "TIMEOUT");
  assert.equal(time, 4000); assert.equal(launches, 1); assert.ok(probes <= 6);
});
test("denial during startup aborts immediately and does not expose raw output", async () => {
  let probes = 0;
  await assert.rejects(ensureDockerReady({ platform: "win32", probe: () => ++probes === 1 ? unavailable : denied, launch: () => "LAUNCH_REQUESTED" }), error => {
    assert.equal(error.message.includes("private context"), false); return error.kind === "ACCESS_DENIED";
  });
  assert.equal(probes, 2);
});
test("missing CLI, absent Desktop and blocked launch receive distinct safe errors", async () => {
  assert.equal(classifyDockerProbe({ error: { code: "ENOENT" } }), "CLI_MISSING");
  for (const state of ["NOT_INSTALLED", "LAUNCH_BLOCKED"]) await assert.rejects(ensureDockerReady({ platform: "win32", probe: () => unavailable, launch: () => state }), error => error.kind === state);
});
