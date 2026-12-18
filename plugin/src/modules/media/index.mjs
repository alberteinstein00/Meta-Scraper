// Media guard: photos and videos don't leak where, when or on what they were
// made.
//
//  tool.before (read)  When the agent opens a photo, it gets a metadata-free
//                      copy, so GPS, serial numbers and names never reach the
//                      model provider with the pixels.
//  tool.before (git)   A commit or push that would publish photos carrying
//                      location, names or device identity is stopped, with
//                      the one command that fixes it.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { inspect, sensitive, MEDIA_EXTENSIONS, CATEGORY_INFO } from "./inspect.mjs";
import { strip, sniff, STRIPPABLE } from "./formats.mjs";
import { gitIntent, outgoingFiles } from "../../core/git.mjs";
import { ensureDir } from "../../core/paths.mjs";

const MAX_GUARD_FILES = 300;
const IMAGE_READ = /\.(jpe?g|png|webp|gif)$/i;

// Clean copies live inside the project (git-ignored) so opening them doesn't
// trigger an "outside the working directory" permission prompt.
function viewCacheDir(ctx) {
  const local = path.join(ctx.project, ".metascraper", ".cache", "views");
  try {
    ensureDir(local);
    const ignore = path.join(ctx.project, ".metascraper", ".cache", ".gitignore");
    if (!fs.existsSync(ignore)) fs.writeFileSync(ignore, "*\n");
    return local;
  } catch {
    return ensureDir(path.join(ctx.home, "cache", "views"));
  }
}

async function cleanCopyForRead(ev, ctx) {
  const file = ev.tool.input?.file_path;
  if (!file || !IMAGE_READ.test(file)) return null;
  let buf;
  try {
    buf = fs.readFileSync(file);
  } catch {
    return null;
  }
  if (!STRIPPABLE.has(sniff(buf))) return null;
  const report = await inspect(buf).catch(() => null);
  if (!report || !sensitive(report).length) return null;
  const media = ctx.policy.media || {};
  const { data } = strip(buf, { keepColorProfile: media.keepColorProfile !== false, keepOrientation: media.keepOrientation !== false });
  const dir = viewCacheDir(ctx);
  const hash = crypto.createHash("sha256").update(data).digest("hex").slice(0, 16);
  const copy = path.join(dir, `${hash}${path.extname(file).toLowerCase()}`);
  if (!fs.existsSync(copy)) fs.writeFileSync(copy, data, { mode: 0o600 });
  const cats = sensitive(report);
  ctx.audit({ module: "media", surface: "read", tool: ev.tool.name, action: "strip-view", categories: cats });
  return {
    input: { ...ev.tool.input, file_path: copy },
    notice: `MetaScraper showed Claude a copy of ${path.basename(file)} without its ${cats.map((c) => CATEGORY_INFO[c].label.toLowerCase()).join(", ")}.`,
  };
}

async function gitMediaGuard(ev, ctx) {
  if (ev.tool.category !== "exec" || ctx.policy.media?.gitGuard === false) return null;
  const intent = gitIntent(String(ev.tool.input?.command || ""));
  if (!intent) return null;
  const cwd = intent.dir ? path.resolve(ev.cwd || ctx.project, intent.dir) : ev.cwd || ctx.project;
  const { root, files } = outgoingFiles(cwd, intent);
  const flagged = [];
  for (const file of files.filter((f) => MEDIA_EXTENSIONS.test(f)).slice(0, MAX_GUARD_FILES)) {
    try {
      const report = await inspect(file);
      const cats = sensitive(report).filter((c) => CATEGORY_INFO[c].risk !== "low");
      if (cats.length) flagged.push({ file: path.relative(root, file), cats });
    } catch {
      /* unreadable or unsupported: not our call to block */
    }
  }
  if (!flagged.length) return null;
  const monitor = ctx.policy.mode === "monitor";
  ctx.audit({ module: "media", surface: "git", action: monitor ? "detect" : "deny", files: flagged.length });
  const list = flagged
    .slice(0, 15)
    .map((f) => `  ${f.file}  (${f.cats.map((c) => CATEGORY_INFO[c].label.toLowerCase()).join(", ")})`)
    .join("\n");
  if (monitor) return { notice: `MetaScraper: ${flagged.length} photo(s) in this ${intent.push ? "push" : "commit"} carry hidden metadata (monitor mode).` };
  const quoted = flagged.map((f) => JSON.stringify(f.file)).join(" ");
  return {
    decision: "deny",
    reason: `MetaScraper stopped this ${intent.push ? "push" : "commit"}: ${flagged.length} photo${flagged.length === 1 ? "" : "s"} would publish hidden metadata.\n${list}${flagged.length > 15 ? `\n  …and ${flagged.length - 15} more` : ""}\nClean them losslessly (pixels untouched), then ${intent.push ? "amend or add a commit and push again" : "commit again"}:\n  metascraper strip ${quoted.length > 300 ? "<files above>" : quoted}`,
  };
}

const media = {
  id: "media",
  name: "Media guard",
  description: "Removes location, device and personal metadata from photos before the agent sees them or they reach a public repository.",
  on: {
    async "tool.before"(ev, ctx) {
      if (ev.tool.category === "read") return cleanCopyForRead(ev, ctx);
      if (ev.tool.category === "exec") return gitMediaGuard(ev, ctx);
      return null;
    },
  },
};

export default media;
