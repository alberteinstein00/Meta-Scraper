// Known-value matching. The detector finds personal data by shape; this finds
// values the vault already holds, including simple encodings of them (base64 at
// any byte alignment, base64url, hex, URL encoding, reversed). It closes the gap
// where a local command turns a restored value into something the detector
// cannot recognise (e.g. `echo PII_EMAIL_… | base64`) and the result flows back
// to the model or out to a network tool.
//
// Matching is a single left-to-right pass: every variant is indexed by its first
// WINDOW characters, so cost grows with text length, not with vault size.
const WINDOW = 6;
const MIN_VALUE = 4;

function base64Cores(buf) {
  const cores = [];
  for (let k = 0; k < 3; k++) {
    const b64 = Buffer.concat([Buffer.alloc(k), buf]).toString("base64");
    const core = b64.slice(Math.ceil((8 * k) / 6), Math.floor((8 * (k + buf.length)) / 6));
    if (core.length >= WINDOW) {
      cores.push(core);
      const url = core.replace(/\+/g, "-").replace(/\//g, "_");
      if (url !== core) cores.push(url);
    }
  }
  return cores;
}

export function variantsOf(value) {
  const out = new Set([value]);
  if (value.length < MIN_VALUE) return out;
  const buf = Buffer.from(value, "utf8");
  for (const c of base64Cores(buf)) out.add(c);
  const hex = buf.toString("hex");
  out.add(hex);
  out.add(hex.toUpperCase());
  out.add([...value].reverse().join(""));
  const rot13 = value.replace(/[a-z]/gi, (c) => String.fromCharCode(((c.charCodeAt(0) - (c <= "Z" ? 65 : 97) + 13) % 26) + (c <= "Z" ? 65 : 97)));
  if (rot13 !== value) out.add(rot13);
  const enc = encodeURIComponent(value);
  if (enc !== value) out.add(enc);
  return out;
}

/** pairs: [{token, value}] → matcher with find(text) and replace(text). */
export function knownMatcher(pairs) {
  const index = new Map();
  for (const { token, value } of pairs) {
    if (!value || value.length < MIN_VALUE) continue;
    for (const v of variantsOf(value)) {
      if (v.length < MIN_VALUE) continue;
      const head = v.slice(0, Math.min(WINDOW, v.length));
      let list = index.get(head);
      if (!list) index.set(head, (list = []));
      list.push({ v, token });
    }
  }
  const heads = new Set([...index.keys()].map((h) => h.length));
  const lengths = [...heads].sort((a, b) => b - a);

  function find(text) {
    const spans = [];
    if (!index.size || typeof text !== "string") return spans;
    for (let i = 0; i < text.length;) {
      let best = null;
      for (const n of lengths) {
        const list = index.get(text.slice(i, i + n));
        if (!list) continue;
        for (const c of list) if ((!best || c.v.length > best.v.length) && text.startsWith(c.v, i)) best = c;
      }
      if (best) {
        spans.push({ start: i, end: i + best.v.length, token: best.token });
        i += best.v.length;
      } else i++;
    }
    return spans;
  }

  function replace(text) {
    const spans = find(text);
    if (!spans.length) return { text, count: 0 };
    let out = "";
    let last = 0;
    for (const s of spans) {
      out += text.slice(last, s.start) + s.token;
      last = s.end;
    }
    return { text: out + text.slice(last), count: spans.length };
  }

  return { find, replace, size: index.size };
}
