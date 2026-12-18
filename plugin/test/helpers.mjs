import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

export function sandbox() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "metascraper-test-"));
  const home = path.join(root, "home");
  const project = path.join(root, "project");
  fs.mkdirSync(project, { recursive: true });
  const env = { ...process.env, METASCRAPER_HOME: home, METASCRAPER_MANAGED_POLICY: path.join(root, "no-managed.json"), CLAUDE_PROJECT_DIR: project };
  for (const k of Object.keys(env))
    if (k.startsWith("CLAUDE_PLUGIN_OPTION_") || (k.startsWith("METASCRAPER_") && !["METASCRAPER_HOME", "METASCRAPER_MANAGED_POLICY"].includes(k)))
      delete env[k];
  return {
    root,
    home,
    project,
    env,
    write(rel, content) {
      const file = path.join(project, rel);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, content);
      return file;
    },
    git(...args) {
      return execFileSync("git", args, {
        cwd: project,
        stdio: "pipe",
        env: { ...env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.com", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.com" },
      }).toString();
    },
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

export const FIXTURES = new URL("./fixtures/", import.meta.url).pathname;

// Synthetic credentials in vendor formats. They are assembled at runtime so the
// source never holds a literal that secret scanners (e.g. GitHub push protection)
// would mistake for a real key. None of these is valid anywhere.
export const FAKE = {
  stripe: ["sk", "live", "51HxQ2aBcDeFgHiJkLmNoPqRs"].join("_"),
  github: ["ghp", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"].join("_"),
  aws: "AKIA" + "Z7Q3R5T2V8W1X4Y6",
};
