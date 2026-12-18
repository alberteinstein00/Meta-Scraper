import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { execFileSync, spawnSync } from "node:child_process";
import { createDashboard } from "../src/dashboard/server.mjs";
import { createContext } from "../src/core/registry.mjs";
import { sandbox, FAKE } from "./helpers.mjs";

const CLI = new URL("../dist/cli.mjs", import.meta.url).pathname;

async function req(port, pathname, { method = "GET", body, key, host, origin } = {}) {
  const headers = { "content-type": "application/json" };
  if (key) headers["x-metascraper-key"] = key;
  if (origin) headers.origin = origin;
  if (host) headers.host = host;
  const res = await fetch(`http://127.0.0.1:${port}${pathname}`, { method, headers, body: body && JSON.stringify(body) });
  return { status: res.status, body: res.headers.get("content-type")?.includes("json") ? await res.json() : await res.text(), headers: res.headers };
}

test("dashboard: loopback only, locked by default, unlocked with the key", async (t) => {
  const sb = sandbox();
  const ctx = createContext({ project: sb.project, env: sb.env });
  const token = ctx.vault.tokenFor("EMAIL", "maria@gmail.com");
  const dash = createDashboard({ ctx });
  const port = await dash.listen(0);
  t.after(() => (dash.server.close(), sb.cleanup()));
  assert.equal(dash.server.address().address, "127.0.0.1");

  const page = await req(port, "/");
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-security-policy"), /default-src 'none'/);
  assert.doesNotMatch(page.body, /__NONCE__/);

  assert.equal((await req(port, "/api/status")).body.mode, "protect");
  assert.equal((await req(port, "/api/vault")).body[0].token, token);
  assert.equal((await req(port, "/api/vault/reveal", { method: "POST", body: { token } })).status, 403);
  assert.equal((await req(port, "/api/vault/reveal", { method: "POST", body: { token }, key: "wrong".padEnd(48, "x") })).status, 403);
  assert.equal((await req(port, "/api/vault/reveal", { method: "POST", body: { token }, key: dash.key })).body.value, "maria@gmail.com");
  assert.equal((await req(port, "/api/whoami", { key: dash.key })).body.unlocked, true);

  const rebound = await new Promise((resolve) =>
    http.get({ host: "127.0.0.1", port, path: "/api/status", headers: { host: "evil.example" } }, (r) => resolve(r.statusCode)),
  );
  assert.equal(rebound, 421, "DNS rebinding blocked");
  assert.equal((await req(port, "/api/playground", { method: "POST", body: { text: "x" }, origin: "https://evil.example" })).status, 403);

  const pg = await req(port, "/api/playground", { method: "POST", body: { text: "mail maria@gmail.com" } });
  assert.equal(pg.body.redacted, "mail [EMAIL]");

  assert.equal((await req(port, "/api/policy", { method: "PUT", body: { scope: "user", policy: { mode: "off" } } })).status, 403);
  const saved = await req(port, "/api/policy", {
    method: "PUT",
    key: dash.key,
    body: { scope: "project", policy: { mode: "strict", customTerms: ["Globex"], bogus: 1 } },
  });
  assert.equal(saved.body.effective.mode, "strict");
  const written = JSON.parse(fs.readFileSync(path.join(sb.project, ".metascraper/policy.json"), "utf8"));
  assert.deepEqual(written, { mode: "strict", customTerms: ["Globex"] }, "unknown keys dropped");
});

test("CLI: redact a stream, refuse to loosen protection without a terminal", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const out = execFileSync(process.execPath, [CLI, "redact", "-", "--mask"], {
    input: "ping maria@gmail.com from 73.12.44.201",
    env: sb.env,
    cwd: sb.project,
  }).toString();
  assert.equal(out, "ping [EMAIL] from [IP_ADDRESS]");
  const allow = spawnSync(process.execPath, [CLI, "allow", "maria@gmail.com"], { env: sb.env, cwd: sb.project, stdio: "pipe" });
  assert.equal(allow.status, 2);
  assert.match(allow.stderr.toString(), /needs you at a terminal/);
  const mode = spawnSync(process.execPath, [CLI, "mode", "off"], { env: sb.env, cwd: sb.project, stdio: "pipe" });
  assert.equal(mode.status, 2);
  const raise = spawnSync(process.execPath, [CLI, "mode", "strict"], { env: sb.env, cwd: sb.project, stdio: "pipe" });
  assert.equal(raise.status, 0, "raising protection needs no terminal");
});

test("CLI: git-check works as a plain pre-commit hook", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  sb.git("init", "-q");
  sb.write("a.txt", `AWS_ACCESS_KEY_ID=${FAKE.aws}\n`);
  sb.git("add", "a.txt");
  const r = spawnSync(process.execPath, [CLI, "git-check"], { env: sb.env, cwd: sb.project, stdio: "pipe" });
  assert.equal(r.status, 1);
  assert.match(r.stderr.toString(), /a\.txt:1/);
  assert.doesNotMatch(r.stderr.toString(), /AKIA/);
});

test("CLI: inspect never prints values to a non-terminal", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const out = execFileSync(process.execPath, [CLI, "inspect", new URL("./fixtures/gps.jpg", import.meta.url).pathname], { env: sb.env }).toString();
  assert.match(out, /"location"/);
  assert.doesNotMatch(out, /Jane Example|FictionalCam/);
});
