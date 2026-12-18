// Per-project notes kept on-device (never sent anywhere). Used to remember
// which files had real values restored into them (by a hook, the CLI or the
// MCP server), so a later network command that names one is held for approval.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ensureDir, writeFileAtomic } from "./paths.mjs";

function file(home, project) {
  const id = crypto
    .createHash("sha256")
    .update(path.resolve(String(project || ".")))
    .digest("hex")
    .slice(0, 16);
  return path.join(home, "state", "projects", `${id}.json`);
}

export function readSession(home, project) {
  try {
    return JSON.parse(fs.readFileSync(file(home, project), "utf8"));
  } catch {
    return { restoredFiles: [] };
  }
}

export function noteRestoredFile(home, project, target) {
  const state = readSession(home, project);
  if (!state.restoredFiles.includes(target)) {
    state.restoredFiles = [...state.restoredFiles, target].slice(-500);
    const f = file(home, project);
    ensureDir(path.dirname(f));
    writeFileAtomic(f, JSON.stringify(state));
  }
}
