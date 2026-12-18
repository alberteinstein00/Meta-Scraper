// Local audit trail. Records what was protected, never the protected values:
// entity counts, the tool or surface involved, and the decision taken. Suitable
// as evidence for security reviews without itself becoming a PII store.
import fs from "node:fs";
import path from "node:path";
import { ensureDir, projectId } from "./paths.mjs";

export function auditFile(home, date = new Date()) {
  return path.join(home, "audit", `${date.toISOString().slice(0, 7)}.jsonl`);
}

export function record(home, event) {
  try {
    const file = auditFile(home);
    ensureDir(path.dirname(file));
    const entry = {
      ts: new Date().toISOString(),
      ...event,
      project: event.project ? { id: projectId(event.project), name: path.basename(event.project) } : undefined,
    };
    fs.appendFileSync(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
  } catch {
    // Auditing must never break protection.
  }
}

export function readEvents(home, { limit = 500, since } = {}) {
  const dir = path.join(home, "audit");
  let files = [];
  try {
    files = fs
      .readdirSync(dir)
      .filter((f) => f.endsWith(".jsonl"))
      .sort()
      .reverse();
  } catch {
    return [];
  }
  const events = [];
  for (const f of files) {
    const lines = fs.readFileSync(path.join(dir, f), "utf8").trim().split("\n").reverse();
    for (const line of lines) {
      if (!line) continue;
      try {
        const e = JSON.parse(line);
        if (since && e.ts < since) return events;
        events.push(e);
        if (events.length >= limit) return events;
      } catch {
        /* skip torn lines */
      }
    }
  }
  return events;
}

export function countEntities(findings) {
  const counts = {};
  for (const f of findings) counts[f.entity] = (counts[f.entity] || 0) + 1;
  return counts;
}

const LABELS = {
  PERSON: ["name", "names"],
  EMAIL: ["email address", "email addresses"],
  PHONE: ["phone number", "phone numbers"],
  STREET_ADDRESS: ["street address", "street addresses"],
  US_SSN: ["Social Security number", "Social Security numbers"],
  CREDIT_CARD: ["card number", "card numbers"],
  IP_ADDRESS: ["IP address", "IP addresses"],
  DATE_OF_BIRTH: ["date of birth", "dates of birth"],
  API_KEY: ["API key", "API keys"],
  PASSWORD: ["password or secret", "passwords or secrets"],
  PRIVATE_KEY: ["private key", "private keys"],
  AWS_ACCESS_KEY: ["AWS access key", "AWS access keys"],
  AUTH_TOKEN: ["auth token", "auth tokens"],
  JWT: ["JWT", "JWTs"],
  CONNECTION_STRING: ["credential in a URL", "credentials in URLs"],
  COORDINATES: ["GPS position", "GPS positions"],
  CUSTOM: ["protected term", "protected terms"],
};

export function describeCounts(counts) {
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => {
      const [one, many] = LABELS[k] || [k.replace(/_/g, " "), `${k.replace(/_/g, " ")}s`];
      return `${v} ${v === 1 ? one : many}`;
    })
    .join(", ");
}
