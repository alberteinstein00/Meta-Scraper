// Per-session notes kept on-device (never sent anywhere). Used to remember which
// files had real values restored into them, so a later network command that
// reads one of those files can be held for approval.
import fs from "node:fs";
import path from "node:path";
import { ensureDir, writeFileAtomic } from "./paths.mjs";

function file(home, session) {
  const id = String(session || "default")
    .replace(/[^A-Za-z0-9_-]/g, "_")
    .slice(0, 80);
  return path.join(home, "state", "sessions", `${id}.json`);
}

export function readSession(home, session) {
  try {
    return JSON.parse(fs.readFileSync(file(home, session), "utf8"));
  } catch {
    return { restoredFiles: [] };
  }
}

export function noteRestoredFile(home, session, target) {
  const state = readSession(home, session);
  if (!state.restoredFiles.includes(target)) {
    state.restoredFiles = [...state.restoredFiles, target].slice(-500);
    const f = file(home, session);
    ensureDir(path.dirname(f));
    writeFileAtomic(f, JSON.stringify(state));
  }
}
