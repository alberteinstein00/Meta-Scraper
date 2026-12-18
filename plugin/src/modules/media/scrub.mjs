// Remove metadata from a file on disk and prove it worked by inspecting the
// result. Writes atomically: a crash never leaves a half-written photo.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import os from "node:os";
import { execFileSync } from "node:child_process";
import { sniff, strip, STRIPPABLE } from "./formats.mjs";
import { inspect, sensitive, hasExiftool } from "./inspect.mjs";

function atomicWrite(file, data) {
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${crypto.randomBytes(4).toString("hex")}.tmp`);
  const mode = fs.existsSync(file) ? fs.statSync(file).mode & 0o777 : null;
  fs.writeFileSync(tmp, data);
  if (mode !== null) fs.chmodSync(tmp, mode); // keep the original's permissions exactly
  fs.renameSync(tmp, file);
}

/**
 * @param {string} file source file
 * @param {{out?: string, keepColorProfile?: boolean, keepOrientation?: boolean}} opts
 *   out defaults to the source (in-place).
 */
export async function scrubFile(file, opts = {}) {
  const out = opts.out || file;
  const buf = fs.readFileSync(file);
  const format = sniff(buf);
  const before = await inspect(buf).catch(() => null);
  let result;
  if (STRIPPABLE.has(format)) {
    const res = strip(buf, opts);
    atomicWrite(out, res.data);
    result = { engine: "builtin", removed: res.removed, bytesBefore: buf.length, bytesAfter: res.data.length };
  } else if (format && hasExiftool()) {
    // HEIC, AVIF, TIFF and video: delegate to ExifTool when installed.
    const tmp = path.join(os.tmpdir(), `metascraper-${crypto.randomBytes(6).toString("hex")}${path.extname(file)}`);
    fs.copyFileSync(file, tmp);
    try {
      const keep = opts.keepOrientation === false ? [] : ["-tagsFromFile", "@", "-Orientation"];
      const icc = opts.keepColorProfile === false ? [] : ["-ICC_Profile"];
      const args = ["-all=", ...(keep.length ? [...keep, ...icc] : []), "-overwrite_original", "-q", tmp];
      execFileSync("exiftool", args, { stdio: "pipe", timeout: 60_000 });
      atomicWrite(out, fs.readFileSync(tmp));
    } finally {
      fs.rmSync(tmp, { force: true });
    }
    result = { engine: "exiftool", removed: ["all"], bytesBefore: buf.length, bytesAfter: fs.statSync(out).size };
  } else {
    const err = new Error(
      format
        ? `${format.toUpperCase()} needs ExifTool for lossless cleaning. Install it (https://exiftool.org) and try again.`
        : "Not a supported image or video file.",
    );
    err.code = "UNSUPPORTED";
    throw err;
  }
  const after = await inspect(fs.readFileSync(out)).catch(() => null);
  const remaining = after ? sensitive(after) : [];
  return {
    file,
    out,
    format,
    ...result,
    before: before ? sensitive(before) : [],
    remaining,
    verified: Boolean(after) && remaining.length === 0,
  };
}
