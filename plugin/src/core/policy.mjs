// Policy: what to detect and what to do about it.
//
// Layers, lowest to highest precedence:
//   built-in defaults < user policy (<home>/policy.json) < plugin settings
//   (CLAUDE_PLUGIN_OPTION_* / METASCRAPER_*) < project policy
//   (.metascraper/policy.json, meant to be committed) < managed policy
//   (/etc/metascraper/policy.json or METASCRAPER_MANAGED_POLICY).
// Between user and project the stricter mode wins, so a repository can raise
// protection but never quietly lower it. A managed policy always wins.
import path from "node:path";
import { homeDir, readJson } from "./paths.mjs";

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
  gitGuard: { secrets: true },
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

export function projectPolicyFile(project) {
  return path.join(project, ".metascraper", "policy.json");
}

export function loadPolicy({ project = process.cwd(), env = process.env, home = homeDir(env) } = {}) {
  const sources = [];
  const user = readJson(path.join(home, "policy.json"), null);
  const settings = fromEnv(env);
  const proj = readJson(projectPolicyFile(project), null);
  const managedFile =
    env.METASCRAPER_MANAGED_POLICY || (process.platform === "win32" ? "C:\\ProgramData\\metascraper\\policy.json" : "/etc/metascraper/policy.json");
  const managed = readJson(managedFile, null);

  let policy = structuredClone(DEFAULTS);
  if (user) ((policy = merge(policy, user)), sources.push("user"));
  if (Object.keys(settings).length) ((policy = merge(policy, settings)), sources.push("settings"));
  const personalMode = policy.mode;
  if (proj) {
    policy = merge(policy, proj);
    policy.mode = stricter(personalMode, proj.mode || personalMode);
    // Lists are additive across layers, so a project adds terms without
    // discarding the user's own.
    for (const key of ["allow", "customTerms", "customPatterns", "ignorePaths"]) {
      policy[key] = [...new Set([...(user?.[key] || []), ...(settings[key] || []), ...(proj[key] || [])])];
    }
    sources.push("project");
  }
  if (managed) ((policy = merge(policy, managed)), sources.push("managed"));
  if (!MODES.includes(policy.mode)) policy.mode = "protect";
  if (!PRESETS[policy.preset]) policy.preset = "standard";
  policy.sources = sources;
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
