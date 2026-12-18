// Work out which files a git command is about to publish, so modules can check
// them before they leave the machine. Read-only: never changes the index.
import { execFileSync } from "node:child_process";
import path from "node:path";

function git(cwd, args) {
  try {
    return execFileSync("git", args, { cwd, stdio: ["ignore", "pipe", "ignore"], timeout: 15_000, maxBuffer: 64 * 1024 * 1024 }).toString("utf8");
  } catch {
    return null;
  }
}

const SPLIT = /\s*(?:&&|\|\||;|\n)\s*/;

/** Parse a shell command for git commit/push intents. */
export function gitIntent(command) {
  if (!command || !/\bgit\b/.test(command)) return null;
  const parts = command.split(SPLIT);
  const has = (re) => parts.some((p) => re.test(p));
  // `git` plus global options (-C dir, -c key=val, --git-dir, --work-tree).
  const G = String.raw`\bgit(?:\s+-[Cc]\s+(?:"[^"]*"|'[^']*'|\S+)|\s+--(?:git-dir|work-tree)(?:=|\s+)\S+)*\s+`;
  const commit = has(new RegExp(String.raw`^(?:\S+=\S+\s+)*(?:sudo\s+)?` + G + String.raw`commit\b`));
  const push = has(new RegExp(String.raw`^(?:\S+=\S+\s+)*(?:sudo\s+)?` + G + String.raw`push\b`));
  if (!commit && !push) return null;
  const addsAll =
    has(new RegExp(`${G}(?:add|stage)\\b`)) || has(new RegExp(`${G}commit\\b.*\\s-(?:[a-zA-Z]*a[a-zA-Z]*)\\b`)) || has(new RegExp(`${G}commit\\b.*--all\\b`));
  const dirMatch = /\bgit\s+-C\s+("[^"]+"|'[^']+'|\S+)/.exec(command) || /^\s*cd\s+("[^"]+"|'[^']+'|\S+)\s*&&/.exec(command);
  const dir = dirMatch ? dirMatch[1].replace(/^["']|["']$/g, "") : null;
  return { commit, push, addsAll, dir };
}

export function repoRoot(cwd) {
  const out = git(cwd, ["rev-parse", "--show-toplevel"]);
  return out ? out.trim() : null;
}

/** Files that the intent would publish, as absolute paths. */
export function outgoingFiles(cwd, intent) {
  const root = repoRoot(cwd);
  if (!root) return { root: null, files: [] };
  const names = new Set();
  const add = (out) =>
    out &&
    out
      .split("\0")
      .filter(Boolean)
      .forEach((f) => names.add(f));
  if (intent.commit) {
    add(git(root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]));
    if (intent.addsAll) {
      add(git(root, ["diff", "--name-only", "--diff-filter=ACMR", "-z"]));
      add(git(root, ["ls-files", "--others", "--exclude-standard", "-z"]));
    }
  }
  if (intent.push) {
    const upstream = git(root, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"]);
    if (upstream) add(git(root, ["diff", "--name-only", "--diff-filter=ACMR", "-z", `${upstream.trim()}...HEAD`]));
    else add(git(root, ["log", "--name-only", "--format=", "-z", "--diff-filter=ACMR", "HEAD", "--not", "--remotes"]));
  }
  return { root, files: [...names].map((f) => path.join(root, f)) };
}

/** Added lines (file, line number, text) the intent would publish. */
export function outgoingAdditions(cwd, intent) {
  const root = repoRoot(cwd);
  if (!root) return [];
  const diffs = [];
  if (intent.commit) {
    diffs.push(git(root, ["diff", "--cached", "-U0", "--no-color", "--no-ext-diff"]));
    if (intent.addsAll) diffs.push(git(root, ["diff", "-U0", "--no-color", "--no-ext-diff"]));
  }
  if (intent.push) {
    const upstream = git(root, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"]);
    if (upstream) diffs.push(git(root, ["diff", "-U0", "--no-color", "--no-ext-diff", `${upstream.trim()}...HEAD`]));
    // First push of a branch: everything reachable from HEAD that no remote has.
    else diffs.push(git(root, ["log", "-p", "-U0", "--no-color", "--no-ext-diff", "--format=", "HEAD", "--not", "--remotes"]));
  }
  const additions = [];
  for (const diff of diffs.filter(Boolean)) {
    let file = null;
    let line = 0;
    for (const l of diff.split("\n")) {
      if (l.startsWith("+++ ")) file = l.slice(4).replace(/^b\//, "");
      else if (l.startsWith("@@")) line = +(/\+(\d+)/.exec(l)?.[1] || 0) - 1;
      else if (l.startsWith("+") && file) additions.push({ file, line: ++line, text: l.slice(1) });
      else if (!l.startsWith("-")) line++;
    }
  }
  if (intent.commit && intent.addsAll) {
    const untracked = git(root, ["ls-files", "--others", "--exclude-standard", "-z"]);
    for (const f of (untracked || "").split("\0").filter(Boolean)) additions.push({ file: f, abs: path.join(root, f), untracked: true });
  }
  return additions;
}
