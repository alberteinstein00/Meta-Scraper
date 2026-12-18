import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { Vault } from "../src/core/vault.mjs";
import { loadPolicy, entityAction, trustPolicyFile } from "../src/core/policy.mjs";
import { sandbox } from "./helpers.mjs";

test("tokens are deterministic, reversible and encrypted at rest", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const v = new Vault({ home: sb.home, project: sb.project });
  const a = v.tokenFor("EMAIL", "maria@gmail.com");
  assert.match(a, /^PII_EMAIL_[0-9a-f]{8}$/);
  assert.equal(v.tokenFor("EMAIL", "maria@gmail.com"), a);
  assert.notEqual(v.tokenFor("EMAIL", "other@gmail.com"), a);
  assert.equal(new Vault({ home: sb.home, project: sb.project }).resolve(a), "maria@gmail.com");
  const raw = fs.readFileSync(v.file, "utf8");
  assert.ok(!raw.includes("maria"), "plaintext must not be stored");
  assert.equal(fs.statSync(v.file).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(sb.home, "device.key")).mode & 0o777, 0o600);
});

test("restore replaces known tokens and reports unknown ones", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const v = new Vault({ home: sb.home, project: sb.project });
  const tok = v.tokenFor("PHONE", "(415) 555-2671");
  const r = v.restore(`call ${tok} or PII_PHONE_deadbeef`);
  assert.equal(r.text, "call (415) 555-2671 or PII_PHONE_deadbeef");
  assert.equal(r.restored, 1);
  assert.deepEqual(r.unknown, ["PII_PHONE_deadbeef"]);
});

test("vaults are per project and forget works", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const a = new Vault({ home: sb.home, project: sb.project });
  const tok = a.tokenFor("EMAIL", "x@corp.io");
  assert.equal(new Vault({ home: sb.home, project: sb.root }).resolve(tok), undefined);
  assert.ok(a.forget(tok));
  assert.equal(new Vault({ home: sb.home, project: sb.project }).resolve(tok), undefined);
});

test("concurrent writers do not corrupt the vault", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const script = `import { Vault } from ${JSON.stringify(new URL("../src/core/vault.mjs", import.meta.url).href)};
    const v = new Vault({ home: process.argv[1], project: process.argv[2] });
    for (let i = 0; i < 200; i++) v.tokenFor("EMAIL", "user" + i + "@corp.io");`;
  const procs = Array.from({ length: 4 }, () => execFileSync(process.execPath, ["--input-type=module", "-e", script, sb.home, sb.project]));
  void procs;
  const v = new Vault({ home: sb.home, project: sb.project });
  for (let i = 0; i < 200; i++) assert.equal(v.resolve(v.tokenFor("EMAIL", `user${i}@corp.io`)), `user${i}@corp.io`);
});

test("policy layering: project can raise but not lower the mode; managed wins", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  fs.mkdirSync(sb.home, { recursive: true });
  fs.writeFileSync(path.join(sb.home, "policy.json"), JSON.stringify({ mode: "protect", allow: ["me@corp.io"] }));
  sb.write(".metascraper/policy.json", JSON.stringify({ mode: "monitor", allow: ["team@corp.io"], customTerms: ["Globex"] }));
  let p = loadPolicy({ project: sb.project, env: sb.env, home: sb.home });
  assert.equal(p.mode, "protect", "project cannot lower protection");
  assert.deepEqual(p.allow, [], "untrusted files cannot allow-list");
  assert.deepEqual(p.customTerms, ["Globex"], "but they can add protected terms");
  assert.deepEqual(
    p.untrusted.map((u) => [u.scope, u.ignored]),
    [
      ["user", ["allow"]],
      ["project", ["allow"]],
    ],
  );
  trustPolicyFile(sb.home, path.join(sb.home, "policy.json"), sb.env);
  trustPolicyFile(sb.home, path.join(sb.project, ".metascraper/policy.json"), sb.env);
  p = loadPolicy({ project: sb.project, env: sb.env, home: sb.home });
  assert.equal(p.mode, "protect", "even a trusted project cannot lower the personal mode");
  assert.deepEqual(p.allow.sort(), ["me@corp.io", "team@corp.io"]);
  sb.write(".metascraper/policy.json", JSON.stringify({ mode: "strict" }));
  p = loadPolicy({ project: sb.project, env: sb.env, home: sb.home });
  assert.equal(p.mode, "strict", "project can raise protection");
  const managed = path.join(sb.root, "managed.json");
  fs.writeFileSync(managed, JSON.stringify({ mode: "protect", preset: "hipaa" }));
  p = loadPolicy({ project: sb.project, env: { ...sb.env, METASCRAPER_MANAGED_POLICY: managed }, home: sb.home });
  assert.equal(p.preset, "hipaa");
  assert.equal(p.managed, true);
  assert.equal(entityAction(p, "DATE"), "redact");
});

test("plugin settings arrive as environment variables", (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const p = loadPolicy({
    project: sb.project,
    env: { ...sb.env, CLAUDE_PLUGIN_OPTION_MODE: "monitor", CLAUDE_PLUGIN_OPTION_PRESET: "secrets", CLAUDE_PLUGIN_OPTION_PROTECTED_TERMS: "Globex, Initech" },
    home: sb.home,
  });
  assert.equal(p.mode, "monitor");
  assert.equal(p.preset, "secrets");
  assert.deepEqual(p.customTerms, ["Globex", "Initech"]);
});
