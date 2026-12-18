// The analyzer runs every enabled recognizer over a text, applies validators,
// context and allow-lists, and resolves overlaps. It is synchronous and
// dependency-light so it can run inside a hook on every tool call.
import { RECOGNIZERS, ENTITY_INFO } from "./recognizers.mjs";
import { entityAction, entityThreshold } from "../core/policy.mjs";
import { TOKEN_RE } from "../core/vault.mjs";
import { presidioEngine } from "./engines/presidio.mjs";

const CONTEXT_BOOST = 0.35;
const BEFORE = 80;
const AFTER = 40;

// Values that are public by design: documentation domains, test card numbers
// published by payment processors, and reserved example ranges.
const BUILTIN_ALLOW = [
  /@(?:[\w-]+\.)*example\.(?:com|org|net)$/i,
  /@(?:[\w-]+\.)*(?:test|invalid|localhost|example|local)$/i,
  /^(?:4111111111111111|4242424242424242|4000056655665556|5555555555554444|5200828282828210|5105105105105100|378282246310005|371449635398431|6011111111111117|6011000990139424|3056930009020004|36227206271667|3566002020360505|6200000000000005|4012888888881881|4222222222222)$/,
  /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/,
  /^2001:db8:/i,
  /^AKIAIOSFODNN7EXAMPLE$/,
];

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const INDEXED = new WeakMap();
function withIndices(re) {
  if (re.hasIndices) return re;
  let d = INDEXED.get(re);
  if (!d) INDEXED.set(re, (d = new RegExp(re.source, `${re.flags}d`)));
  return d;
}

function compileUserRegex(spec) {
  if (spec instanceof RegExp) return spec;
  const m = /^\/(.+)\/([a-z]*)$/s.exec(spec);
  if (!m) return null;
  try {
    return new RegExp(m[1], m[2].replace(/[gy]/g, ""));
  } catch {
    return null;
  }
}

export class ScanBudgetError extends Error {
  constructor(ms) {
    super(`scan exceeded its ${Math.round(ms / 1000)} s budget`);
    this.name = "ScanBudgetError";
  }
}

export function createAnalyzer(policy, { budgetMs = 0 } = {}) {
  const recognizers = RECOGNIZERS.filter((r) => entityAction(policy, r.entity) !== "allow").map((r) => ({
    ...r,
    threshold: entityThreshold(policy, r.entity),
    contextWords: (r.context || []).map((w) => new RegExp(`(?:^|[^a-z0-9])${escapeRe(w)}(?:$|[^a-z0-9])`)),
  }));

  // Organisation-specific terms (customer names, codenames, internal hosts).
  const terms = (policy.customTerms || []).map((t) => (typeof t === "string" ? { term: t, entity: "CUSTOM" } : t)).filter((t) => t.term && t.term.length >= 2);
  if (terms.length) {
    const sorted = [...terms].sort((a, b) => b.term.length - a.term.length);
    const byLower = new Map(sorted.map((t) => [t.term.toLowerCase(), t.entity || "CUSTOM"]));
    recognizers.push({
      id: "custom-terms",
      entity: "CUSTOM",
      threshold: 0,
      contextWords: [],
      find(text) {
        const re = new RegExp(`(?<![\\w])(?:${sorted.map((t) => escapeRe(t.term)).join("|")})(?![\\w])`, "gi");
        return [...text.matchAll(re)].map((m) => ({ start: m.index, end: m.index + m[0].length, score: 1, entity: byLower.get(m[0].toLowerCase()) }));
      },
    });
  }

  // Organisation-specific patterns, e.g. employee or case IDs.
  for (const [i, p] of (policy.customPatterns || []).entries()) {
    try {
      recognizers.push({
        id: `custom-pattern-${i}`,
        entity: (p.entity || "CUSTOM").toUpperCase().replace(/[^A-Z0-9_]/g, "_"),
        threshold: 0,
        patterns: [{ re: new RegExp(p.pattern, `${(p.flags || "").replace(/[gy]/g, "")}g`), score: p.score ?? 0.9, group: p.group }],
        contextRequired: Boolean(p.contextRequired),
        contextWords: (p.context || []).map((w) => new RegExp(`(?:^|[^a-z0-9])${escapeRe(w.toLowerCase())}(?:$|[^a-z0-9])`)),
      });
    } catch {
      /* invalid user pattern: ignored, reported by `metascraper doctor` */
    }
  }

  const allowLiteral = new Set();
  const allowRe = [...BUILTIN_ALLOW];
  for (const a of policy.allow || []) {
    const re = compileUserRegex(a);
    if (re) allowRe.push(re);
    else if (typeof a === "string") allowLiteral.add(a.toLowerCase());
  }
  const allowed = (value) => allowLiteral.has(value.toLowerCase()) || allowRe.some((re) => re.test(value));

  const external = [presidioEngine(policy.engines?.presidio)].filter(Boolean);

  // Optional wall-clock budget for one process (the hook). Exceeding it throws,
  // and the hook adapter fails closed: output withheld, prompt held back.
  let deadline = null;
  function checkpoint() {
    if (!budgetMs) return;
    deadline ??= Date.now() + budgetMs;
    if (Date.now() > deadline) throw new ScanBudgetError(budgetMs);
  }

  function analyze(text, { entities, extra = [] } = {}) {
    if (!text || typeof text !== "string") return [];
    const lower = text.toLowerCase();
    // Never re-detect our own tokens or anything inside them.
    const tokens = [...text.matchAll(TOKEN_RE)].map((m) => [m.index, m.index + m[0].length]);
    const inToken = (s, e) => tokens.some(([a, b]) => s < b && e > a);
    const candidates = [];

    const consider = (rec, start, end, score, entity = rec.entity) => {
      if (end <= start || inToken(start, end)) return;
      if (entities && !entities.includes(entity)) return;
      const value = text.slice(start, end);
      const ctx = { before: text.slice(Math.max(0, start - BEFORE), start), after: text.slice(end, end + AFTER) };
      if (rec.validate) {
        const res = rec.validate(value, ctx, text);
        if (res === false) return;
        if (typeof res === "number") score = res;
      }
      if (rec.contextWords.length) {
        const reach = rec.contextWindow || BEFORE;
        const window = lower.slice(Math.max(0, start - reach), start) + " " + lower.slice(end, end + Math.min(AFTER, reach));
        const hasContext = rec.contextWords.some((re) => re.test(window));
        if (rec.contextRequired && !hasContext) return;
        if (hasContext) score = Math.min(1, score + CONTEXT_BOOST);
      } else if (rec.contextRequired) return;
      if (score < rec.threshold) return;
      if (allowed(value)) return;
      candidates.push({ entity, start, end, score: Math.round(score * 100) / 100, recognizer: rec.id });
    };

    for (const rec of recognizers) {
      if (rec.find) {
        checkpoint();
        for (const f of rec.find(text, checkpoint)) consider(rec, f.start, f.end, f.score, f.entity);
        continue;
      }
      checkpoint();
      for (const p of rec.patterns) {
        const re = p.group ? withIndices(p.re) : p.re;
        re.lastIndex = 0;
        for (const m of text.matchAll(re)) {
          let start = m.index;
          let end = start + m[0].length;
          if (p.group) {
            // Exact capture offsets (the `d` flag): the captured text can also
            // appear elsewhere in the match, e.g. a password equal to the host.
            const span = m.indices?.[p.group];
            if (!span) continue;
            [start, end] = span;
          }
          const sub = p.validate ? { ...rec, validate: (val, c, t) => p.validate(val) && (rec.validate ? rec.validate(val, c, t) : true) } : rec;
          consider(sub, start, end, p.score);
        }
      }
    }

    for (const f of extra) {
      if (entityAction(policy, f.entity) === "allow") continue;
      consider({ id: f.recognizer, entity: f.entity, threshold: entityThreshold(policy, f.entity), contextWords: [] }, f.start, f.end, f.score, f.entity);
    }

    // Resolve overlaps: highest confidence first, then the longest span.
    candidates.sort((a, b) => b.score - a.score || b.end - b.start - (a.end - a.start) || a.start - b.start);
    const accepted = [];
    for (const c of candidates) {
      if (!accepted.some((a) => c.start < a.end && c.end > a.start)) accepted.push(c);
    }
    return accepted.sort((a, b) => a.start - b.start);
  }

  /** Built-in recognizers plus any configured local engines. */
  async function analyzeAsync(text, opts = {}) {
    if (!external.length || !text) return analyze(text, opts);
    const extra = [];
    for (const engine of external) extra.push(...(await engine.analyze(text)));
    return analyze(text, { ...opts, extra });
  }

  return { analyze, analyzeAsync, recognizers, engines: external.map((e) => e.id) };
}

/**
 * Replace findings in text. `token` mode stores originals in the vault and is
 * reversible on this device; `mask` mode is one-way.
 */
export function applyRedactions(text, findings, { vault, replacement = "token" } = {}) {
  if (!findings.length) return text;
  let out = "";
  let last = 0;
  for (const f of findings) {
    const value = text.slice(f.start, f.end);
    const label = replacement === "token" && vault ? vault.tokenFor(f.entity, value) : `[${f.entity}]`;
    f.replacement = label;
    out += text.slice(last, f.start) + label;
    last = f.end;
  }
  return out + text.slice(last);
}

export function entityLabel(entity) {
  return ENTITY_INFO[entity]?.label || entity.toLowerCase().replace(/_/g, " ");
}
