// Where MetaScraper keeps local state. One location shared by every adapter
// (Claude Code hooks, the MCP server, the CLI and git hooks) so tokens created
// in one place can be restored in another. Nothing here ever leaves the device.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

export function homeDir(env = process.env) {
  if (env.METASCRAPER_HOME) return path.resolve(env.METASCRAPER_HOME);
  const home = os.homedir();
  if (process.platform === "darwin") return path.join(home, "Library", "Application Support", "metascraper");
  if (process.platform === "win32") return path.join(env.LOCALAPPDATA || path.join(home, "AppData", "Local"), "metascraper");
  return path.join(env.XDG_DATA_HOME || path.join(home, ".local", "share"), "metascraper");
}

export function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function projectId(dir) {
  return crypto.createHash("sha256").update(path.resolve(dir)).digest("hex").slice(0, 16);
}

/** Atomic write: never leave a half-written file behind. */
export function writeFileAtomic(file, data, mode = 0o600) {
  ensureDir(path.dirname(file));
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, data, { mode });
  fs.renameSync(tmp, file);
}

export function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return fallback;
  }
}
