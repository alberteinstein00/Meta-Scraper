// Lossless, dependency-free metadata removal for the common web formats.
// Pixels are never decoded or re-encoded: only metadata containers are
// dropped, so output is byte-identical image data.
//
// Kept by default: colour profiles (removing them shifts colours) and the
// EXIF orientation flag (removing it rotates photos), re-written as a minimal
// EXIF block that holds nothing else. Everything else descriptive goes,
// including trailing data after the image (e.g. embedded motion-photo video).

export function sniff(buf) {
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "jpeg";
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0x89504e47 && buf.readUInt32BE(4) === 0x0d0a1a0a) return "png";
  if (buf.length >= 12 && buf.toString("latin1", 0, 4) === "RIFF" && buf.toString("latin1", 8, 12) === "WEBP") return "webp";
  if (buf.length >= 6 && /^GIF8[79]a$/.test(buf.toString("latin1", 0, 6))) return "gif";
  if (buf.length >= 4 && (buf.toString("latin1", 0, 4) === "II*\0" || buf.toString("latin1", 0, 4) === "MM\0*")) return "tiff";
  if (buf.length >= 12 && buf.toString("latin1", 4, 8) === "ftyp") {
    const brand = buf.toString("latin1", 8, 12);
    if (/^(heic|heix|hevc|heim|heis|mif1|msf1)$/.test(brand)) return "heic";
    if (/^(avif|avis)$/.test(brand)) return "avif";
    return "mp4";
  }
  return null;
}

export const STRIPPABLE = new Set(["jpeg", "png", "webp", "gif"]);

// ---- EXIF orientation -------------------------------------------------------

export function tiffOrientation(tiff) {
  try {
    const le = tiff.toString("latin1", 0, 2) === "II";
    const u16 = (o) => (le ? tiff.readUInt16LE(o) : tiff.readUInt16BE(o));
    const u32 = (o) => (le ? tiff.readUInt32LE(o) : tiff.readUInt32BE(o));
    const ifd = u32(4);
    const n = u16(ifd);
    for (let i = 0; i < n; i++) {
      const e = ifd + 2 + i * 12;
      if (u16(e) === 0x0112) return u16(e + 8);
    }
  } catch {
    /* malformed EXIF: treat as no orientation */
  }
  return 1;
}

function orientationApp1(orientation) {
  const tiff = Buffer.from([0x4d, 0x4d, 0x00, 0x2a, 0, 0, 0, 8, 0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation, 0, 0, 0, 0, 0, 0, 0, 0]);
  const payload = Buffer.concat([Buffer.from("Exif\0\0", "latin1"), tiff]);
  const head = Buffer.from([0xff, 0xe1, 0, 0]);
  head.writeUInt16BE(payload.length + 2, 2);
  return Buffer.concat([head, payload]);
}

// ---- JPEG -------------------------------------------------------------------

function jpegSegments(buf) {
  const segs = [];
  let i = 2;
  while (i < buf.length) {
    if (buf[i] !== 0xff) throw new Error("Malformed JPEG: expected a marker");
    while (buf[i] === 0xff) i++;
    const marker = buf[i++];
    if (marker === 0xd9) {
      segs.push({ marker, start: i - 2, end: i });
      if (i < buf.length) segs.push({ marker: -1, start: i, end: buf.length, trailer: true });
      return segs;
    }
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      segs.push({ marker, start: i - 2, end: i });
      continue;
    }
    const len = buf.readUInt16BE(i);
    let end = i + len;
    if (end > buf.length) throw new Error("Malformed JPEG: truncated segment");
    if (marker === 0xda) {
      // Entropy-coded data runs until the next real marker.
      while (end < buf.length - 1 && !(buf[end] === 0xff && buf[end + 1] !== 0 && !(buf[end + 1] >= 0xd0 && buf[end + 1] <= 0xd7))) end++;
    }
    segs.push({ marker, start: i - 2, end, data: buf.subarray(i + 2, i + len) });
    i = end;
  }
  throw new Error("Malformed JPEG: missing end of image");
}

function jpegKind(seg) {
  const { marker, data } = seg;
  if (seg.trailer) return "trailer";
  if (marker === 0xfe) return "comment";
  if (marker < 0xe0 || marker > 0xef) return "image";
  const id = data ? data.toString("latin1", 0, Math.min(data.length, 32)) : "";
  if (marker === 0xe0) return id.startsWith("JFIF\0") ? "jfif" : "app";
  if (marker === 0xe1) return id.startsWith("Exif\0") ? "exif" : id.startsWith("http://ns.adobe.com/") ? "xmp" : "app";
  if (marker === 0xe2) return id.startsWith("ICC_PROFILE\0") ? "icc" : "app";
  if (marker === 0xed) return "iptc";
  if (marker === 0xee) return id.startsWith("Adobe") ? "adobe" : "app";
  return "app";
}

export function inspectJpegContainers(buf) {
  return jpegSegments(buf)
    .map((s) => jpegKind(s))
    .filter((k) => k !== "image");
}

function stripJpeg(buf, opts) {
  const segs = jpegSegments(buf);
  const out = [buf.subarray(0, 2)];
  let orientation = 1;
  let insertedAt = -1;
  const removed = new Set();
  for (const s of segs) {
    const kind = jpegKind(s);
    if (kind === "exif") orientation = tiffOrientation(s.data.subarray(6));
    const keep = kind === "image" || kind === "jfif" || kind === "adobe" || (kind === "icc" && opts.keepColorProfile);
    if (keep) {
      out.push(buf.subarray(s.start, s.end));
      if (kind === "jfif") insertedAt = out.length;
    } else removed.add(kind);
  }
  if (opts.keepOrientation && orientation > 1 && orientation <= 8) {
    out.splice(insertedAt > 0 ? insertedAt : 1, 0, orientationApp1(orientation));
  }
  return { data: Buffer.concat(out), removed: [...removed], orientation };
}

// ---- PNG --------------------------------------------------------------------

const PNG_KEEP = new Set([
  "IHDR",
  "PLTE",
  "IDAT",
  "IEND",
  "tRNS",
  "cHRM",
  "gAMA",
  "sBIT",
  "sRGB",
  "cICP",
  "mDCv",
  "cLLI",
  "bKGD",
  "pHYs",
  "acTL",
  "fcTL",
  "fdAT",
]);

function pngChunks(buf) {
  const chunks = [];
  let i = 8;
  while (i + 12 <= buf.length) {
    const len = buf.readUInt32BE(i);
    const type = buf.toString("latin1", i + 4, i + 8);
    const end = i + 12 + len;
    if (end > buf.length) throw new Error("Malformed PNG: truncated chunk");
    chunks.push({ type, start: i, end });
    i = end;
    if (type === "IEND") break;
  }
  if (!chunks.length || chunks.at(-1).type !== "IEND") throw new Error("Malformed PNG: missing IEND");
  if (i < buf.length) chunks.push({ type: "trailer", start: i, end: buf.length });
  return chunks;
}

export function inspectPngContainers(buf) {
  return pngChunks(buf)
    .map((c) => c.type)
    .filter((t) => !PNG_KEEP.has(t) || t === "trailer");
}

function stripPng(buf, opts) {
  const out = [buf.subarray(0, 8)];
  const removed = new Set();
  for (const c of pngChunks(buf)) {
    if (PNG_KEEP.has(c.type) || (c.type === "iCCP" && opts.keepColorProfile)) out.push(buf.subarray(c.start, c.end));
    else removed.add(c.type);
  }
  return { data: Buffer.concat(out), removed: [...removed] };
}

// ---- WebP -------------------------------------------------------------------

const WEBP_KEEP = new Set(["VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF"]);

function webpChunks(buf) {
  const chunks = [];
  const riffEnd = Math.min(buf.length, 8 + buf.readUInt32LE(4));
  let i = 12;
  while (i + 8 <= riffEnd) {
    const type = buf.toString("latin1", i, i + 4);
    const size = buf.readUInt32LE(i + 4);
    const end = i + 8 + size + (size & 1);
    if (end > buf.length) throw new Error("Malformed WebP: truncated chunk");
    chunks.push({ type, start: i, end });
    i = end;
  }
  return chunks;
}

export function inspectWebpContainers(buf) {
  return webpChunks(buf)
    .map((c) => c.type.trim())
    .filter((t) => !WEBP_KEEP.has(t.padEnd(4)));
}

function stripWebp(buf, opts) {
  const parts = [];
  const removed = new Set();
  for (const c of webpChunks(buf)) {
    if (WEBP_KEEP.has(c.type) || (c.type === "ICCP" && opts.keepColorProfile)) {
      let chunk = buf.subarray(c.start, c.end);
      if (c.type === "VP8X") {
        chunk = Buffer.from(chunk);
        chunk[8] &= ~(0x08 | 0x04 | (opts.keepColorProfile ? 0 : 0x20));
      }
      parts.push(chunk);
    } else removed.add(c.type.trim());
  }
  const body = Buffer.concat(parts);
  const head = Buffer.from("RIFF\0\0\0\0WEBP", "latin1");
  head.writeUInt32LE(body.length + 4, 4);
  return { data: Buffer.concat([head, body]), removed: [...removed] };
}

// ---- GIF --------------------------------------------------------------------

function skipSubBlocks(buf, i) {
  while (i < buf.length) {
    const n = buf[i];
    i += 1 + n;
    if (n === 0) return i;
  }
  throw new Error("Malformed GIF: unterminated data");
}

function gifBlocks(buf) {
  const blocks = [];
  let i = 13;
  if (buf[10] & 0x80) i += 3 * (1 << ((buf[10] & 7) + 1));
  blocks.push({ kind: "header", start: 0, end: i });
  while (i < buf.length) {
    const intro = buf[i];
    if (intro === 0x3b) {
      blocks.push({ kind: "trailer-marker", start: i, end: i + 1 });
      if (i + 1 < buf.length) blocks.push({ kind: "trailer", start: i + 1, end: buf.length });
      return blocks;
    }
    if (intro === 0x2c) {
      let j = i + 10;
      if (buf[i + 9] & 0x80) j += 3 * (1 << ((buf[i + 9] & 7) + 1));
      j = skipSubBlocks(buf, j + 1);
      blocks.push({ kind: "image", start: i, end: j });
      i = j;
    } else if (intro === 0x21) {
      const label = buf[i + 1];
      let kind = "extension";
      if (label === 0xfe) kind = "comment";
      else if (label === 0xff) {
        const app = buf.toString("latin1", i + 3, i + 14);
        kind = app === "NETSCAPE2.0" || app === "ANIMEXTS1.0" ? "loop" : app.startsWith("XMP Data") ? "xmp" : "application";
      }
      const j = skipSubBlocks(buf, i + 2);
      blocks.push({ kind, start: i, end: j });
      i = j;
    } else throw new Error("Malformed GIF: unknown block");
  }
  throw new Error("Malformed GIF: missing trailer");
}

export function inspectGifContainers(buf) {
  return gifBlocks(buf)
    .map((b) => b.kind)
    .filter((k) => ["comment", "xmp", "application", "trailer"].includes(k));
}

function stripGif(buf) {
  const out = [];
  const removed = new Set();
  for (const b of gifBlocks(buf)) {
    if (["comment", "xmp", "application", "trailer"].includes(b.kind)) removed.add(b.kind);
    else out.push(buf.subarray(b.start, b.end));
  }
  return { data: Buffer.concat(out), removed: [...removed] };
}

// ---- Public API -------------------------------------------------------------

export function containers(buf, format = sniff(buf)) {
  switch (format) {
    case "jpeg":
      return inspectJpegContainers(buf);
    case "png":
      return inspectPngContainers(buf);
    case "webp":
      return inspectWebpContainers(buf);
    case "gif":
      return inspectGifContainers(buf);
    default:
      return null;
  }
}

export function strip(buf, { keepColorProfile = true, keepOrientation = true } = {}) {
  const format = sniff(buf);
  const opts = { keepColorProfile, keepOrientation };
  switch (format) {
    case "jpeg":
      return { format, ...stripJpeg(buf, opts) };
    case "png":
      return { format, ...stripPng(buf, opts) };
    case "webp":
      return { format, ...stripWebp(buf, opts) };
    case "gif":
      return { format, ...stripGif(buf, opts) };
    default:
      throw Object.assign(new Error(`Lossless stripping is not built in for ${format || "this file type"}`), { code: "UNSUPPORTED" });
  }
}
