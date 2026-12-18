// Encoded content. A tool result can carry personal data the detector cannot
// see because it is encoded: `base64 customers.txt`, a hex dump, a gzip+base64
// blob, a data: URL. Each candidate run is decoded; if it turns out to be text,
// it is scanned, and when it holds personal data the run is re-encoded with
// placeholders in place (same encoding, so programs reading it still work).
// Compressed payloads that hold personal data are replaced with a notice.
import zlib from "node:zlib";

const B64 = /[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_-]{22,}={0,2}/g;
const HEX = /(?<![0-9A-Fa-f])(?:[0-9a-f]{2}){10,}(?![0-9A-Fa-f])|(?<![0-9A-Fa-f])(?:[0-9A-F]{2}){10,}(?![0-9A-Fa-f])/g;
// Wrapped output (base64 wraps at 76, openssl/PEM at 64, xxd -p at 60).
const B64_BLOCK = /(?:[A-Za-z0-9+/]{40,120}\r?\n){1,}[A-Za-z0-9+/]+={0,2}/g;
const HEX_BLOCK = /(?:[0-9a-fA-F]{40,120}\r?\n){1,}[0-9a-fA-F]+/g;
const MAX_RUNS = 4000;
const MAX_RUN = 2 * 1024 * 1024;

function textual(buf) {
  if (!buf.length) return null;
  const sample = buf.subarray(0, 512);
  let bad = 0;
  for (const b of sample) if (b < 9 || (b > 13 && b < 32) || b === 127) bad++;
  if (bad / sample.length > 0.05) return null;
  const s = buf.toString("utf8");
  if ((s.match(/\uFFFD/g) || []).length > s.length * 0.02) return null;
  return s;
}

function gunzip(buf) {
  if (buf.length < 18 || buf[0] !== 0x1f || buf[1] !== 0x8b) return null;
  try {
    return zlib.gunzipSync(buf, { maxOutputLength: 8 * 1024 * 1024 });
  } catch {
    return null;
  }
}

function decodeB64(run) {
  const url = /[-_]/.test(run);
  const clean = run.replace(/=+$/, "");
  if (clean.length % 4 === 1) return null;
  try {
    return { buf: Buffer.from(clean, url ? "base64url" : "base64"), url, padded: run.endsWith("=") };
  } catch {
    return null;
  }
}

/**
 * scan(text): findings for decoded text; redact(text, findings): replacement.
 * Returns { text, findings } where findings are those found inside encodings.
 */
export function protectEncoded(text, { scan, redact, depth = 2, checkpoint = () => {} }) {
  if (typeof text !== "string" || text.length < 16) return { text, findings: [] };
  const found = [];
  let runs = 0;
  const visit = (decoded) => {
    // Recurse first: base64 inside base64, hex of base64…
    const inner = depth > 1 ? protectEncoded(decoded, { scan, redact, depth: depth - 1, checkpoint }) : { text: decoded, findings: [] };
    const findings = scan(inner.text);
    if (!findings.length && !inner.findings.length) return null;
    found.push(...inner.findings, ...findings);
    return findings.length ? redact(inner.text, findings) : inner.text;
  };

  const replaceRuns = (input, re, decode, encode) =>
    input.replace(re, (run) => {
      if (++runs > MAX_RUNS || run.length > MAX_RUN) return run;
      if (runs % 64 === 0) checkpoint();
      const d = decode(run);
      if (!d) return run;
      const zipped = gunzip(d.buf);
      if (zipped) {
        const s = textual(zipped);
        if (s === null) return run;
        const next = visit(s);
        return next === null ? run : `[MetaScraper removed compressed data containing personal data]`;
      }
      const s = textual(d.buf);
      if (s === null) return run;
      const next = visit(s);
      return next === null ? run : encode(next, d);
    });

  const wrapped = (decode) => (run) => {
    const lines = run.split(/\r?\n/);
    const d = decode(lines.join(""));
    return d && { ...d, width: lines[0].length, eol: run.includes("\r\n") ? "\r\n" : "\n" };
  };
  const rewrap = (enc, d) => (d.width ? enc.match(new RegExp(`.{1,${d.width}}`, "g")).join(d.eol) : enc);
  let out = replaceRuns(text, B64_BLOCK, wrapped(decodeB64), (s, d) => rewrap(Buffer.from(s, "utf8").toString("base64"), d));
  out = replaceRuns(
    out,
    HEX_BLOCK,
    wrapped((run) => (run.length % 2 ? null : { buf: Buffer.from(run, "hex"), upper: run === run.toUpperCase() })),
    (s, d) => rewrap(d.upper ? Buffer.from(s, "utf8").toString("hex").toUpperCase() : Buffer.from(s, "utf8").toString("hex"), d),
  );
  out = replaceRuns(out, B64, decodeB64, (s, d) => {
    const enc = Buffer.from(s, "utf8").toString(d.url ? "base64url" : "base64");
    return d.url && !d.padded ? enc.replace(/=+$/, "") : enc;
  });
  out = replaceRuns(
    out,
    HEX,
    (run) => ({ buf: Buffer.from(run, "hex"), upper: run === run.toUpperCase() }),
    (s, d) => {
      const hex = Buffer.from(s, "utf8").toString("hex");
      return d.upper ? hex.toUpperCase() : hex;
    },
  );
  return { text: out, findings: found };
}
