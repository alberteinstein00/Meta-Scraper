// Device key. Generated once with 0600 permissions; never printed, logged or
// sent anywhere. METASCRAPER_KEY (base64, 32 bytes) overrides it for managed
// fleets that provision keys from their own secret store.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ensureDir } from "./paths.mjs";

const cache = new Map();

export function deviceKey(home, env = process.env) {
  if (env.METASCRAPER_KEY) {
    const key = Buffer.from(env.METASCRAPER_KEY, "base64");
    if (key.length !== 32) throw new Error("METASCRAPER_KEY must be 32 bytes, base64 encoded");
    return key;
  }
  if (cache.has(home)) return cache.get(home);
  const file = path.join(ensureDir(home), "device.key");
  let key;
  try {
    key = fs.readFileSync(file);
  } catch {
    const fresh = crypto.randomBytes(32);
    try {
      fs.writeFileSync(file, fresh, { mode: 0o600, flag: "wx" });
      key = fresh;
    } catch {
      key = fs.readFileSync(file); // another process won the race
    }
  }
  if (key.length !== 32) throw new Error(`Corrupt device key at ${file}`);
  cache.set(home, key);
  return key;
}

export function subkey(key, label) {
  return Buffer.from(crypto.hkdfSync("sha256", key, Buffer.alloc(0), `metascraper/${label}`, 32));
}
