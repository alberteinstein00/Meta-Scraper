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
// Strings longer than this are not scanned (regex cost); callers decide via
// `oversize` what replaces them. Scanning paths withhold them, never pass them.
export const MAX_SCAN = 4 * 1024 * 1024;
const BASE64 = /^(?:data:[\w.+/-]+;base64,)?[A-Za-z0-9+/\r\n]+={0,2}\s*$/;

// Only an image payload (the whole string is base64, under an image/data key)
// is skipped; a base64-looking prefix followed by text is still scanned.
function isImagePayload(key, value, parent) {
  if (value.length <= 512) return false;
  if (!(key === "data" || key === "base64" || parent?.type === "image" || parent?.isImage)) return false;
  return BASE64.test(value);
}

/**
 * Visit every string leaf; `fn(value, key, parent)` returns a replacement or undefined.
 * options.trustShape: skip structural fields of built-in tool results (paths, enums).
 * options.oversize(value): replacement for strings over MAX_SCAN (default: unchanged).
 */
export function mapStrings(value, fn, options = {}, key = null, parent = null) {
  if (typeof options === "string" || options === null) options = {};
  if (typeof value === "string") {
    if (options.trustShape && key && STRUCTURAL_KEYS.has(key)) return value;
    if (isImagePayload(key, value, parent)) return value;
    if (value.length > MAX_SCAN) return options.oversize ? options.oversize(value) : value;
    const next = fn(value, key, parent);
    return next === undefined ? value : next;
  }
  if (Array.isArray(value)) return value.map((v) => mapStrings(v, fn, options, key, parent));
  if (value && typeof value === "object") {
    if (options.trustShape && value.isImage === true && typeof value.stdout === "string" && BASE64.test(value.stdout)) return value;
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = mapStrings(v, fn, options, k, value);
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
