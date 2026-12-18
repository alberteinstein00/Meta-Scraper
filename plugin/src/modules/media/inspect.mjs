// What does this photo give away? Returns findings grouped into categories a
// person understands (location, device, people, dates...). Values are kept
// separate from names so agent-facing surfaces can report "GPS position
// present" without ever passing the coordinates to a model.
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import exifr from "exifr/dist/full.esm.mjs";
import { sniff, containers } from "./formats.mjs";

export const MEDIA_EXTENSIONS = /\.(jpe?g|png|webp|gif|tiff?|heic|heif|avif|mp4|mov|m4v)$/i;

export const CATEGORY_INFO = {
  location: { label: "Location", risk: "high", hint: "GPS position or place names: can reveal a home or workplace." },
  people: { label: "Names and owners", risk: "high", hint: "Author, owner, copyright or contact details." },
  device: { label: "Device identity", risk: "medium", hint: "Camera or phone model, serial numbers." },
  time: { label: "Dates and times", risk: "medium", hint: "When the photo was taken or edited." },
  text: { label: "Captions and notes", risk: "medium", hint: "Free text such as comments, titles and keywords." },
  software: { label: "Software history", risk: "low", hint: "Editing tools and processing history." },
  hidden: { label: "Hidden extras", risk: "medium", hint: "Embedded previews, extra images or data appended after the image." },
  technical: { label: "Camera settings", risk: "low", hint: "Exposure, lens and other technical settings." },
};

const RULES = [
  [/^GPS|^(latitude|longitude|altitude)$|City|Country|State|Province|Sublocation|Location|^Place/i, "location"],
  [/Artist|Author|Creator|Copyright|Rights|Owner|By-?line|Credit|Contact|Writer|Editor|Person|Source$/i, "people"],
  [/Make|Model|Serial|Lens(Make|Model|Info)?$|HostComputer|BodySerial|CameraID|UniqueCameraModel|DeviceSetting/i, "device"],
  [/Date|Time(?!Zone)|Created|Modified|OffsetTime/i, "time"],
  [/Description|Comment|Caption|Title|Subject|Keywords|Headline|Instructions|Label|Rating|Text/i, "text"],
  [/Software|CreatorTool|History|Processing|Producer|Application/i, "software"],
  [/Thumbnail|Preview|MPF|MakerNote/i, "hidden"],
];

function categorize(tag) {
  for (const [re, cat] of RULES) if (re.test(tag)) return cat;
  return "technical";
}

const STRUCTURAL = new Set([
  "Orientation",
  "ImageWidth",
  "ImageHeight",
  "ExifImageWidth",
  "ExifImageHeight",
  "ColorSpace",
  "BitsPerSample",
  "XResolution",
  "YResolution",
  "ResolutionUnit",
  "YCbCrPositioning",
  "ExifIFDPointer",
  "GPSInfo",
  "GPSIFDPointer",
  "Padding",
  "OffsetSchema",
  "ExifVersion",
  "FlashpixVersion",
  "ComponentsConfiguration",
  "InteropIndex",
  "InteropVersion",
  "ImageUniqueID",
]);

function webpChunk(buf, type) {
  let i = 12;
  while (i + 8 <= buf.length) {
    const size = buf.readUInt32LE(i + 4);
    if (buf.toString("latin1", i, i + 4) === type) return buf.subarray(i + 8, i + 8 + size);
    i += 8 + size + (size & 1);
  }
  return null;
}

function xmpTags(xml) {
  const tags = {};
  for (const m of xml.matchAll(/\b([A-Za-z][\w-]*):([A-Za-z][\w-]*)="([^"]*)"/g)) if (!/^(xmlns|rdf|x)$/.test(m[1])) tags[`xmp:${m[2]}`] = m[3];
  for (const m of xml.matchAll(/<([A-Za-z][\w-]*):([A-Za-z][\w-]*)>([^<]+)</g)) if (!/^(rdf|x)$/.test(m[1])) tags[`xmp:${m[2]}`] = m[3].trim();
  return tags;
}

function display(value) {
  if (value instanceof Date) return value.toISOString();
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return `<${value.length} bytes>`;
  if (Array.isArray(value)) return value.map(display).join(", ");
  if (value && typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export function hasExiftool() {
  try {
    execFileSync("exiftool", ["-ver"], { stdio: "pipe", timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

async function exiftoolTags(file) {
  const out = execFileSync("exiftool", ["-j", "-G1", "-s", "-n", file], { stdio: ["ignore", "pipe", "ignore"], timeout: 20_000, maxBuffer: 32 * 1024 * 1024 });
  const [raw] = JSON.parse(out.toString("utf8"));
  const tags = {};
  for (const [k, val] of Object.entries(raw)) {
    const [group, name] = k.includes(":") ? k.split(":") : ["", k];
    if (["System", "ExifTool", "File", "Composite", "SourceFile"].includes(group) || k === "SourceFile") continue;
    tags[`${group}:${name}`] = val;
  }
  return tags;
}

/**
 * @returns {Promise<{format, findings: Array<{category, tag, group, value}>, categories: Record<string, string[]>, containers: string[]|null, orientation}>}
 */
export async function inspect(fileOrBuffer) {
  const buf = Buffer.isBuffer(fileOrBuffer) ? fileOrBuffer : fs.readFileSync(fileOrBuffer);
  const format = sniff(buf);
  if (!format) throw Object.assign(new Error("Not a supported image or video file"), { code: "UNSUPPORTED" });
  const findings = [];
  let orientation = 1;

  let tags = null;
  let source = buf;
  const extra = {};
  if (format === "webp") {
    // exifr does not read RIFF; hand it the raw EXIF (TIFF) chunk instead.
    const exif = webpChunk(buf, "EXIF");
    source = exif ? (exif.toString("latin1", 0, 6) === "Exif\0\0" ? exif.subarray(6) : exif) : null;
    const xmp = webpChunk(buf, "XMP ");
    if (xmp) Object.assign(extra, xmpTags(xmp.toString("utf8")));
  }
  if (source && ["jpeg", "png", "webp", "gif", "tiff", "heic", "avif"].includes(format)) {
    try {
      orientation = (await exifr.orientation(source)) || 1;
    } catch {
      /* no orientation */
    }
    try {
      const parsed = await exifr.parse(source, {
        tiff: true,
        ifd0: true,
        exif: true,
        gps: true,
        interop: false,
        ifd1: true,
        xmp: true,
        iptc: true,
        icc: false,
        jfif: false,
        ihdr: false,
        makerNote: false,
        userComment: true,
        mergeOutput: false,
        translateValues: true,
        reviveValues: true,
        sanitize: true,
        multiSegment: true,
      });
      if (parsed) {
        tags = {};
        for (const [group, values] of Object.entries(parsed)) {
          if (!values || typeof values !== "object") continue;
          for (const [name, val] of Object.entries(values)) tags[`${group}:${name}`] = val;
        }
      }
    } catch {
      tags = null;
    }
  }
  if (!tags && !Buffer.isBuffer(fileOrBuffer) && !["jpeg", "png", "webp", "gif"].includes(format) && hasExiftool()) tags = await exiftoolTags(fileOrBuffer);
  if (Object.keys(extra).length) tags = { ...(tags || {}), ...extra };

  for (const [id, val] of Object.entries(tags || {})) {
    const [group, name] = id.split(":");
    if (STRUCTURAL.has(name) || (/^(latitude|longitude)$/.test(name) && group !== "gps")) continue;
    if (val === undefined || val === null || val === "") continue;
    findings.push({ category: categorize(name), tag: name, group, value: display(val) });
  }

  // Container-level evidence: catches text chunks, comments and trailers
  // that tag readers skip.
  const boxes = containers(buf, format);
  for (const kind of boxes || []) {
    if (["exif", "xmp", "iptc", "icc", "jfif", "adobe", "IHDR"].includes(kind)) continue;
    const category = ["comment", "tEXt", "zTXt", "iTXt"].includes(kind)
      ? "text"
      : kind === "trailer" || kind === "app"
        ? "hidden"
        : kind === "tIME"
          ? "time"
          : kind === "eXIf" || kind === "EXIF" || kind === "XMP"
            ? null
            : "hidden";
    if (category && !findings.some((f) => f.group === "container" && f.tag === kind)) findings.push({ category, tag: kind, group: "container", value: "" });
  }

  const categories = {};
  for (const f of findings) (categories[f.category] ||= []).push(f.tag);
  return { format, findings, categories, containers: boxes, orientation };
}

export function sensitive(report) {
  return Object.keys(report.categories).filter((c) => c !== "technical");
}
