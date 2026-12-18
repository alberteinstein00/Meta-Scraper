// Policy: what to detect and what to do about it.
//
// Layers, lowest to highest precedence:
//   built-in defaults < user policy (<home>/policy.json) < plugin settings
//   (CLAUDE_PLUGIN_OPTION_* / METASCRAPER_*) < project policy
//   (.metascraper/policy.json, meant to be committed) < managed policy
//   (/etc/metascraper/policy.json or METASCRAPER_MANAGED_POLICY).
// Between user and project the stricter mode wins, so a repository can raise
// protection but never quietly lower it. A managed policy always wins.
//
// Trust. A policy file can *tighten* protection on its own, but entries that
// loosen it (allow lists, ignored paths, engines, warn-only actions, disabled
// modules, narrower presets) only apply once a person has trusted that exact
// file content: `metascraper trust` in a terminal, or saving from the dashboard.
// The trust record is an HMAC under a key derived from the device key, so a
// cloned repository, or an agent writing the file, cannot grant itself trust.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { homeDir, readJson, writeFileAtomic } from "./paths.mjs";
import { deviceKey, subkey } from "./keys.mjs";

export const MODES = ["off", "monitor", "protect", "strict"];

export const DEFAULTS = Object.freeze({
  mode: "protect",
  preset: "standard",
  threshold: 0.5,
  replacement: "token",
  modules: { pii: { enabled: true }, media: { enabled: true } },
  entities: {},
  allow: [],
  customTerms: [],
  customPatterns: [],
  ignorePaths: [],
  prompt: { action: "block", scanMentionedFiles: true },
  egress: { action: "deny" },
  restoreOnWrite: true,
  engines: { presidio: { url: "", allowRemote: false, timeoutMs: 2500 } },
  media: { gitGuard: true, keepColorProfile: true, keepOrientation: true },
  gitGuard: { secrets: true, protectedValues: true },
  documents: { pdf: "ask" },
});

const CREDENTIALS = ["API_KEY", "AWS_ACCESS_KEY", "PRIVATE_KEY", "JWT", "PASSWORD", "CONNECTION_STRING", "AUTH_TOKEN"];
const FINANCIAL = ["CREDIT_CARD", "IBAN", "US_BANK_ACCOUNT", "ABA_ROUTING", "CRYPTO_WALLET"];

/** Presets only switch entities on or off; explicit `entities` settings win. */
export const PRESETS = {
  standard: { description: "Personal data and credentials. Dates are only flagged when they look like birth dates.", disable: ["DATE"] },
  hipaa: { description: "Standard plus every calendar date and medical identifiers (HIPAA Safe Harbor identifiers).", disable: [] },
  gdpr: {
    description: "Standard, also treating private-network IP and MAC addresses as personal data.",
    disable: ["DATE"],
    lowerThreshold: ["IP_ADDRESS", "MAC_ADDRESS"],
  },
  pci: { description: "Payment and banking data plus credentials only.", only: [...FINANCIAL, ...CREDENTIALS] },
  secrets: { description: "Credentials and keys only, for code that handles no personal data.", only: CREDENTIALS },
};

export const CATEGORIES = { CREDENTIALS, FINANCIAL };

function isObject(v) {
  return v && typeof v === "object" && !Array.isArray(v);
}

export function merge(base, over) {
  if (!isObject(over)) return base;
  const out = { ...base };
  for (const [k, v] of Object.entries(over)) {
    if (v === undefined) continue;
    out[k] = isObject(v) && isObject(base[k]) ? merge(base[k], v) : v;
  }
  return out;
}

function stricter(a, b) {
  return MODES.indexOf(a) >= MODES.indexOf(b) ? a : b;
}

function fromEnv(env) {
  const pick = (...names) => names.map((n) => env[n]).find((v) => v !== undefined && v !== "");
  const out = {};
  const mode = pick("METASCRAPER_MODE", "CLAUDE_PLUGIN_OPTION_MODE");
  if (mode && MODES.includes(mode)) out.mode = mode;
  const preset = pick("METASCRAPER_PRESET", "CLAUDE_PLUGIN_OPTION_PRESET");
  if (preset && PRESETS[preset]) out.preset = preset;
  const replacement = pick("METASCRAPER_REPLACEMENT", "CLAUDE_PLUGIN_OPTION_REPLACEMENT");
  if (replacement === "token" || replacement === "mask") out.replacement = replacement;
  const presidio = pick("METASCRAPER_PRESIDIO_URL", "CLAUDE_PLUGIN_OPTION_PRESIDIO_URL");
  if (presidio) out.engines = { presidio: { url: presidio } };
  const terms = pick("METASCRAPER_TERMS", "CLAUDE_PLUGIN_OPTION_PROTECTED_TERMS");
  if (terms)
    out.customTerms = terms
      .split(/[\n,]/)
      .map((t) => t.trim())
      .filter(Boolean);
  return out;
}

// ---- Trust -----------------------------------------------------------------

const ACTION_RANK = { allow: 0, redact: 1, block: 2, deny: 2 };
const PRESET_COVERAGE = { secrets: 0, pci: 1, standard: 2, gdpr: 3, hipaa: 3 };
const MAX_TERMS = 5000;

function trustStore(home) {
  return path.join(home, "trust.json");
}

function trustMac(home, env, file, content) {
  const key = subkey(deviceKey(home, env), "policy-trust");
  const digest = crypto.createHash("sha256").update(content).digest("hex");
  return crypto
    .createHmac("sha256", key)
    .update(`${path.resolve(file)}\0${digest}`)
    .digest("hex");
}

function readRaw(file) {
  try {
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

export function isTrusted(home, file, env = process.env) {
  const content = readRaw(file);
  if (content === null) return false;
  const rec = readJson(trustStore(home), {})[path.resolve(file)];
  if (typeof rec !== "string") return false;
  try {
    const want = Buffer.from(trustMac(home, env, file, content), "hex");
    const got = Buffer.from(rec, "hex");
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  } catch {
    return false;
  }
}

/** Record that a person trusts the current content of a policy file. Human-only callers. */
export function trustPolicyFile(home, file, env = process.env) {
  const content = readRaw(file);
  const store = readJson(trustStore(home), {});
  if (content === null) delete store[path.resolve(file)];
  else store[path.resolve(file)] = trustMac(home, env, file, content);
  writeFileAtomic(trustStore(home), `${JSON.stringify(store, null, 2)}\n`);
}

// Nested quantifiers such as (a+)+ or (\w*)* can take exponential time; a
// single regex call cannot be interrupted, so such patterns are refused.
export function unsafeRegex(source) {
  return /\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)[+*{]/.test(source) || source.length > 500;
}

/**
 * Merge only what makes protection stricter. Returns the policy and the list of
 * loosening keys that were ignored.
 */
export function mergeTightening(policy, over) {
  const ignored = [];
  if (!isObject(over)) return { policy, ignored };
  const out = structuredClone(policy);
  for (const [k, v] of Object.entries(over)) {
    switch (k) {
      case "mode":
        if (MODES.includes(v)) out.mode = stricter(out.mode, v);
        break;
      case "threshold":
        if (typeof v === "number" && v < out.threshold) out.threshold = v;
        else if (v !== out.threshold) ignored.push(k);
        break;
      case "preset":
        if (PRESETS[v] && PRESET_COVERAGE[v] > PRESET_COVERAGE[out.preset]) out.preset = v;
        else if (v !== out.preset) ignored.push(k);
        break;
      case "customTerms":
        if (Array.isArray(v))
          out.customTerms = [...new Set([...(out.customTerms || []), ...v.filter((t) => typeof t === "string" && t.length <= 200)])].slice(0, MAX_TERMS);
        break;
      case "customPatterns":
        if (Array.isArray(v)) out.customPatterns = [...(out.customPatterns || []), ...v];
        break;
      case "entities":
        if (!isObject(v)) break;
        out.entities = { ...(out.entities || {}) };
        for (const [entity, setting] of Object.entries(v)) {
          const cur = entityAction(out, entity);
          const next = typeof setting === "string" ? setting : setting?.action || cur;
          const curThreshold = entityThreshold(out, entity);
          const nextThreshold = typeof setting === "object" && typeof setting?.threshold === "number" ? setting.threshold : curThreshold;
          if ((ACTION_RANK[next] ?? 1) >= (ACTION_RANK[cur] ?? 1) && nextThreshold <= curThreshold) out.entities[entity] = setting;
          else ignored.push(`entities.${entity}`);
        }
        break;
      case "restoreOnWrite":
        if (v === false) out.restoreOnWrite = false;
        break;
      case "replacement":
        if (v === "mask") out.replacement = "mask";
        break;
      case "documents":
        if (isObject(v) && v.pdf === "deny") out.documents = { ...out.documents, pdf: "deny" };
        else if (JSON.stringify(v) !== JSON.stringify(out.documents)) ignored.push(k);
        break;
      case "prompt":
      case "egress":
      case "gitGuard":
      case "media":
      case "modules":
        // Only the protective value of each switch is accepted.
        if (JSON.stringify(merge(out[k], v)) !== JSON.stringify(merge(out[k], strictSwitches(k, v)))) ignored.push(k);
        out[k] = merge(out[k], strictSwitches(k, v));
        break;
      default:
        // allow, ignorePaths, engines and anything unknown: loosening or
        // outbound, never taken from an untrusted file.
        if (!(Array.isArray(v) && !v.length)) ignored.push(k);
    }
  }
  return { policy: out, ignored };
}

function strictSwitches(k, v) {
  if (!isObject(v)) return {};
  const pick = (obj, allowed) => Object.fromEntries(Object.entries(obj).filter(([key, val]) => allowed(key, val)));
  if (k === "prompt") return pick(v, (key, val) => (key === "action" && val === "block") || (key === "scanMentionedFiles" && val === true));
  if (k === "egress") return pick(v, (key, val) => key === "action" && val === "deny");
  if (k === "gitGuard") return pick(v, (key, val) => ["secrets", "protectedValues"].includes(key) && val === true);
  if (k === "media") return pick(v, (key, val) => key === "gitGuard" && val === true);
  if (k === "modules")
    return Object.fromEntries(
      Object.entries(v)
        .filter(([, m]) => m?.enabled === true)
        .map(([id]) => [id, { enabled: true }]),
    );
  return {};
}

export function projectPolicyFile(project) {
  return path.join(project, ".metascraper", "policy.json");
}

export function loadPolicy({ project = process.cwd(), env = process.env, home = homeDir(env) } = {}) {
  const sources = [];
  const untrusted = [];
  const userFile = path.join(home, "policy.json");
  const projFile = projectPolicyFile(project);
  const user = readJson(userFile, null);
  const settings = fromEnv(env);
  const proj = readJson(projFile, null);
  const trusted = (file) => {
    try {
      return isTrusted(home, file, env);
    } catch {
      return false;
    }
  };
  const managedFile =
    env.METASCRAPER_MANAGED_POLICY || (process.platform === "win32" ? "C:\\ProgramData\\metascraper\\policy.json" : "/etc/metascraper/policy.json");
  const managed = readJson(managedFile, null);

  let policy = structuredClone(DEFAULTS);
  if (user) {
    if (trusted(userFile)) policy = merge(policy, user);
    else {
      const r = mergeTightening(policy, user);
      policy = r.policy;
      if (r.ignored.length) untrusted.push({ scope: "user", file: userFile, ignored: r.ignored });
    }
    sources.push("user");
  }
  if (Object.keys(settings).length) {
    const before = policy;
    policy = merge(policy, settings);
    if (settings.customTerms) policy.customTerms = [...new Set([...(before.customTerms || []), ...settings.customTerms])];
    sources.push("settings");
  }
  const personalMode = policy.mode;
  if (proj) {
    if (trusted(projFile)) {
      const before = policy;
      policy = merge(policy, proj);
      policy.mode = stricter(personalMode, proj.mode || personalMode);
      // Lists are additive across layers, so a project adds terms without
      // discarding the user's own.
      for (const key of ["allow", "customTerms", "customPatterns", "ignorePaths"]) {
        policy[key] = [...new Set([...(before[key] || []), ...(proj[key] || [])])];
      }
    } else {
      const r = mergeTightening(policy, proj);
      policy = r.policy;
      if (r.ignored.length) untrusted.push({ scope: "project", file: projFile, ignored: r.ignored });
    }
    sources.push("project");
  }
  if (managed) ((policy = merge(policy, managed)), sources.push("managed"));
  if (!MODES.includes(policy.mode)) policy.mode = "protect";
  if (!PRESETS[policy.preset]) policy.preset = "standard";
  policy.customPatterns = (policy.customPatterns || []).filter((p) => p && typeof p.pattern === "string" && !unsafeRegex(p.pattern));
  policy.allow = (policy.allow || []).filter((a) => typeof a === "string" && !(a.startsWith("/") && unsafeRegex(a)));
  policy.sources = sources;
  policy.untrusted = untrusted;
  policy.managed = Boolean(managed);
  return policy;
}

/**
 * Action for an entity: "redact" (replace in what the model sees), "block"
 * (refuse the operation outright) or "allow" (ignore).
 */
export function entityAction(policy, entity) {
  const explicit = policy.entities?.[entity];
  if (explicit) return typeof explicit === "string" ? explicit : explicit.action || "redact";
  const preset = PRESETS[policy.preset] || PRESETS.standard;
  if (preset.only && !preset.only.includes(entity)) return "allow";
  if (preset.disable?.includes(entity)) return "allow";
  return "redact";
}

export function entityThreshold(policy, entity) {
  const explicit = policy.entities?.[entity];
  if (explicit && typeof explicit === "object" && typeof explicit.threshold === "number") return explicit.threshold;
  const preset = PRESETS[policy.preset];
  if (preset?.lowerThreshold?.includes(entity)) return Math.min(policy.threshold, 0.25);
  return policy.threshold;
}

export function globToRegExp(glob) {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        re += ".*";
        i++;
        if (glob[i + 1] === "/") i++;
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`(^|/)${re}$`);
}

export function pathIgnored(policy, file, project) {
  if (!file || !policy.ignorePaths?.length) return false;
  const rel = path
    .relative(project || process.cwd(), file)
    .split(path.sep)
    .join("/");
  return policy.ignorePaths.some((g) => globToRegExp(g).test(rel));
}
