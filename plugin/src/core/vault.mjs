// Reversible tokenization vault.
//
// The model only ever sees tokens such as PII_EMAIL_3f9a1c2b. The original value
// is kept on this device, encrypted with AES-256-GCM, in an append-only file per
// project. Tokens are deterministic (HMAC of type + value) so the same value maps
// to the same token across tool calls, sessions and adapters, which keeps the
// model's reasoning coherent ("PII_EMAIL_3f9a1c2b appears in both files").
//
// Append-only JSON lines make concurrent hook processes safe without locks: each
// record is one small write with O_APPEND.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ensureDir, projectId } from "./paths.mjs";
import { deviceKey, subkey } from "./keys.mjs";

export const TOKEN_RE = /\bPII_([A-Z][A-Z0-9_]*?)_([0-9a-f]{8})\b/g;

export function isToken(s) {
  return /^PII_[A-Z][A-Z0-9_]*?_[0-9a-f]{8}$/.test(s);
}

export class Vault {
  constructor({ home, project }) {
    this.home = home;
    this.project = path.resolve(project || process.cwd());
    this.file = path.join(home, "vaults", `${projectId(this.project)}.jsonl`);
    const key = deviceKey(home);
    this.macKey = subkey(key, "token");
    this.encKey = subkey(key, "vault");
    this.entries = null;
  }

  load() {
    if (this.entries) return this.entries;
    this.entries = new Map();
    let text = "";
    try {
      text = fs.readFileSync(this.file, "utf8");
    } catch {
      return this.entries;
    }
    for (const line of text.split("\n")) {
      if (!line) continue;
      try {
        const rec = JSON.parse(line);
        if (rec.forget) this.entries.delete(rec.t);
        else this.entries.set(rec.t, rec);
      } catch {
        // A torn final line from a crash is ignored, never fatal.
      }
    }
    return this.entries;
  }

  tokenFor(entity, value) {
    const digest = crypto.createHmac("sha256", this.macKey).update(`${entity}\0${value}`).digest("hex");
    const token = `PII_${entity}_${digest.slice(0, 8)}`;
    const entries = this.load();
    if (!entries.has(token)) {
      const rec = { t: token, e: entity, c: this.#seal(value), ts: new Date().toISOString() };
      ensureDir(path.dirname(this.file));
      fs.appendFileSync(this.file, `${JSON.stringify(rec)}\n`, { mode: 0o600 });
      entries.set(token, rec);
    }
    return token;
  }

  resolve(token) {
    const rec = this.load().get(token);
    if (!rec) return undefined;
    try {
      return this.#open(rec.c);
    } catch {
      return undefined;
    }
  }

  /** Replace every known token in text with its original value. */
  restore(text) {
    let restored = 0;
    const unknown = new Set();
    const out = text.replace(TOKEN_RE, (match) => {
      const value = this.resolve(match);
      if (value === undefined) {
        unknown.add(match);
        return match;
      }
      restored++;
      return value;
    });
    return { text: out, restored, unknown: [...unknown] };
  }

  list() {
    return [...this.load().values()].map(({ t, e, ts }) => ({ token: t, entity: e, firstSeen: ts }));
  }

  /** Every live token with its decrypted value. On-device only; never logged. */
  pairs() {
    const out = [];
    for (const t of this.load().keys()) {
      const value = this.resolve(t);
      if (value !== undefined) out.push({ token: t, value });
    }
    return out;
  }

  forget(token) {
    if (!this.load().has(token)) return false;
    fs.appendFileSync(this.file, `${JSON.stringify({ t: token, forget: true, ts: new Date().toISOString() })}\n`, { mode: 0o600 });
    this.entries.delete(token);
    return true;
  }

  #seal(value) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.encKey, iv);
    const ct = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString("base64");
  }

  #open(sealed) {
    const buf = Buffer.from(sealed, "base64");
    const decipher = crypto.createDecipheriv("aes-256-gcm", this.encKey, buf.subarray(0, 12));
    decipher.setAuthTag(buf.subarray(12, 28));
    return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString("utf8");
  }
}
