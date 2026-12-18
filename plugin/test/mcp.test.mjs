import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { sandbox, FIXTURES } from "./helpers.mjs";

function client(sb) {
  const proc = spawn(process.execPath, [new URL("../dist/mcp.mjs", import.meta.url).pathname], {
    env: sb.env,
    cwd: sb.project,
    stdio: ["pipe", "pipe", "inherit"],
  });
  let buf = "";
  const waiting = new Map();
  proc.stdout.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buf.slice(0, i));
      buf = buf.slice(i + 1);
      waiting.get(msg.id)?.(msg);
    }
  });
  let id = 0;
  return {
    call(method, params) {
      const n = ++id;
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: n, method, params })}\n`);
      return new Promise((r) => waiting.set(n, r));
    },
    tool: async function (name, args) {
      const res = await this.call("tools/call", { name, arguments: args });
      return res.result;
    },
    close: () => proc.kill(),
  };
}

test("MCP server: handshake, tool list, and agent-safe results", async (t) => {
  const sb = sandbox();
  const c = client(sb);
  t.after(() => (c.close(), sb.cleanup()));
  const init = await c.call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } });
  assert.equal(init.result.protocolVersion, "2025-06-18");
  assert.equal(init.result.serverInfo.name, "metascraper-privacy");
  const { result } = await c.call("tools/list", {});
  const names = result.tools.map((x) => x.name);
  for (const n of ["pii_scan", "pii_redact_file", "pii_restore_file", "media_strip", "privacy_audit", "dashboard_open"]) assert.ok(names.includes(n), n);
  for (const tool of result.tools) assert.ok(tool.annotations && tool.inputSchema.type === "object", tool.name);

  sb.write("users.csv", "id,email,phone\n1,maria.gonzalez@gmail.com,(415) 555-2671\n");
  const scan = await c.tool("pii_scan", { path: "users.csv" });
  assert.equal(scan.structuredContent.total, 2);
  assert.doesNotMatch(JSON.stringify(scan), /gmail|555-2671/, "values never returned");
  assert.equal(scan.structuredContent.findings[0].line, 2);

  const red = await c.tool("pii_redact_file", { path: "users.csv" });
  const redacted = fs.readFileSync(path.join(sb.project, "users.redacted.csv"), "utf8");
  assert.equal(red.structuredContent.replaced, 2);
  assert.doesNotMatch(redacted, /gmail/);

  // Round trip: placeholders in a generated file are restored on disk only.
  sb.write("report.md", redacted);
  const restored = await c.tool("pii_restore_file", { path: "report.md" });
  assert.equal(restored.structuredContent.restored, 2);
  assert.doesNotMatch(JSON.stringify(restored), /gmail/);
  assert.match(fs.readFileSync(path.join(sb.project, "report.md"), "utf8"), /maria\.gonzalez@gmail\.com/);

  fs.copyFileSync(path.join(FIXTURES, "gps.jpg"), path.join(sb.project, "p.jpg"));
  const insp = await c.tool("media_inspect", { path: "p.jpg" });
  assert.ok(insp.structuredContent.sensitive.includes("location"));
  assert.doesNotMatch(JSON.stringify(insp), /37\.77|Jane Example/, "no coordinates or names");
  const stripped = await c.tool("media_strip", { paths: ["p.jpg"] });
  assert.equal(stripped.structuredContent.results[0].verified, true);

  const bad = await c.tool("pii_redact_file", { path: "missing.txt" });
  assert.equal(bad.isError, true);
});
