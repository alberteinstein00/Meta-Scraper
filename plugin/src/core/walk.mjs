// Shape-preserving transforms over arbitrary tool payloads. Only string leaves
// change; keys, arrays, numbers and nesting stay exactly as they were, so a
// rewritten tool result still matches whatever shape its host expects.
const STRUCTURAL_KEYS = new Set([
  "type",
  "mode",
  "filePath",
  "file_path",
  "path",
  "numLines",
  "startLine",
  "totalLines",
  "numFiles",
  "durationMs",
  "interrupted",
  "isImage",
  "mimeType",
  "encoding",
  "status",
  "agentId",
  "tool_use_id",
  "media_type",
]);
const MAX_STRING = 4 * 1024 * 1024;

function looksBinary(key, value, parent) {
  if (
    value.length > 512 &&
    /^[A-Za-z0-9+/=\r\n]+$/.test(value.slice(0, 512)) &&
    (key === "data" || key === "base64" || parent?.type === "image" || parent?.isImage)
  )
    return true;
  return false;
}

/** Visit every string leaf; `fn(value, key, parent)` returns a replacement or undefined. */
export function mapStrings(value, fn, key = null, parent = null) {
  if (typeof value === "string") {
    if (key && STRUCTURAL_KEYS.has(key)) return value;
    if (value.length > MAX_STRING || looksBinary(key, value, parent)) return value;
    const next = fn(value, key, parent);
    return next === undefined ? value : next;
  }
  if (Array.isArray(value)) return value.map((v) => mapStrings(v, fn, key, parent));
  if (value && typeof value === "object") {
    if (value.isImage === true) return value;
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = mapStrings(v, fn, k, value);
    return out;
  }
  return value;
}

/** Same walk, but every string leaf is visited (used for scanning inputs). */
export function collectStrings(value, out = []) {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, out));
  else if (value && typeof value === "object") Object.values(value).forEach((v) => collectStrings(v, out));
  return out;
}

export function deepMapAll(value, fn) {
  if (typeof value === "string") return fn(value);
  if (Array.isArray(value)) return value.map((v) => deepMapAll(v, fn));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, deepMapAll(v, fn)]));
  return value;
}
