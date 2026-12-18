// Checksums and structural rules that turn "looks like" into "is". These are
// what separate a usable detector from a noisy one: a 16-digit order number is
// not a card unless the Luhn check and issuer ranges agree.
import crypto from "node:crypto";
import net from "node:net";

export const digits = (s) => s.replace(/\D/g, "");

export function luhn(num) {
  let sum = 0;
  let dbl = false;
  for (let i = num.length - 1; i >= 0; i--) {
    let d = num.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return num.length > 1 && sum % 10 === 0;
}

const repeated = (d) => /^(\d)\1+$/.test(d);
const sequential = (d) => "01234567890123456789".includes(d) || "98765432109876543210".includes(d);

export function creditCard(raw) {
  const d = digits(raw);
  if (d.length < 13 || d.length > 19 || repeated(d) || !luhn(d)) return false;
  const p2 = +d.slice(0, 2);
  const p4 = +d.slice(0, 4);
  const p6 = +d.slice(0, 6);
  return (
    d[0] === "4" || // Visa
    (p2 >= 51 && p2 <= 55) ||
    (p4 >= 2221 && p4 <= 2720) || // Mastercard
    p2 === 34 ||
    p2 === 37 || // Amex
    p4 === 6011 ||
    p2 === 65 ||
    (p6 >= 622126 && p6 <= 622925) ||
    (+d.slice(0, 3) >= 644 && +d.slice(0, 3) <= 649) || // Discover
    (p4 >= 3528 && p4 <= 3589) || // JCB
    p2 === 36 ||
    p2 === 38 ||
    p2 === 39 ||
    (+d.slice(0, 3) >= 300 && +d.slice(0, 3) <= 305) || // Diners
    p2 === 62 || // UnionPay
    /^(50|5[6-9]|6[0-9])/.test(d) // Maestro and others
  );
}

export function usSsn(raw) {
  const d = digits(raw);
  if (d.length !== 9 || repeated(d) || sequential(d)) return false;
  const area = +d.slice(0, 3);
  const group = +d.slice(3, 5);
  const serial = +d.slice(5);
  if (area === 0 || area === 666 || area >= 900 || group === 0 || serial === 0) return false;
  // Numbers published in advertising and documentation.
  return !["078051120", "219099999", "123456789", "111111111", "457555462"].includes(d);
}

export function usItin(raw) {
  const d = digits(raw);
  if (d.length !== 9 || d[0] !== "9") return false;
  const g = +d.slice(3, 5);
  return (g >= 50 && g <= 65) || (g >= 70 && g <= 88) || (g >= 90 && g <= 92) || (g >= 94 && g <= 99);
}

const IBAN_LENGTHS = {
  AD: 24,
  AE: 23,
  AL: 28,
  AT: 20,
  AZ: 28,
  BA: 20,
  BE: 16,
  BG: 22,
  BH: 22,
  BR: 29,
  BY: 28,
  CH: 21,
  CR: 22,
  CY: 28,
  CZ: 24,
  DE: 22,
  DK: 18,
  DO: 28,
  EE: 20,
  EG: 29,
  ES: 24,
  FI: 18,
  FO: 18,
  FR: 27,
  GB: 22,
  GE: 22,
  GI: 23,
  GL: 18,
  GR: 27,
  GT: 28,
  HR: 21,
  HU: 28,
  IE: 22,
  IL: 23,
  IQ: 23,
  IS: 26,
  IT: 27,
  JO: 30,
  KW: 30,
  KZ: 20,
  LB: 28,
  LC: 32,
  LI: 21,
  LT: 20,
  LU: 20,
  LV: 21,
  MC: 27,
  MD: 24,
  ME: 22,
  MK: 19,
  MR: 27,
  MT: 31,
  MU: 30,
  NL: 18,
  NO: 15,
  PK: 24,
  PL: 28,
  PS: 29,
  PT: 25,
  QA: 29,
  RO: 24,
  RS: 22,
  SA: 24,
  SC: 31,
  SE: 24,
  SI: 19,
  SK: 24,
  SM: 27,
  ST: 25,
  SV: 28,
  TL: 23,
  TN: 24,
  TR: 26,
  UA: 29,
  VA: 22,
  VG: 24,
  XK: 20,
};

export function iban(raw) {
  const s = raw.replace(/[\s-]/g, "").toUpperCase();
  if (IBAN_LENGTHS[s.slice(0, 2)] !== s.length) return false;
  const re = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of re) {
    const v = ch >= "A" ? ch.charCodeAt(0) - 55 : +ch;
    rem = +(String(rem) + v) % 97;
  }
  return rem === 1;
}

export function abaRouting(raw) {
  const d = digits(raw);
  if (d.length !== 9 || repeated(d)) return false;
  const w = [3, 7, 1];
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += +d[i] * w[i % 3];
  return sum % 10 === 0;
}

export function npi(raw) {
  const d = digits(raw);
  return d.length === 10 && /^[12]/.test(d) && luhn(`80840${d}`);
}

export function caSin(raw) {
  const d = digits(raw);
  return d.length === 9 && !/^[08]/.test(d) && !repeated(d) && luhn(d);
}

export function ukNhs(raw) {
  const d = digits(raw);
  if (d.length !== 10 || repeated(d)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += +d[i] * (10 - i);
  const check = 11 - (sum % 11);
  return (check === 11 ? 0 : check) === +d[9] && check !== 10;
}

export function ukNino(raw) {
  const s = raw.replace(/\s/g, "").toUpperCase();
  if (!/^[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]$/.test(s)) return false;
  return !["BG", "GB", "NK", "KN", "TN", "NT", "ZZ"].includes(s.slice(0, 2));
}

// Verhoeff, used by Aadhaar.
const VD = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VP = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
export function verhoeff(num) {
  let c = 0;
  const d = num.split("").reverse();
  for (let i = 0; i < d.length; i++) c = VD[c][VP[i % 8][+d[i]]];
  return c === 0;
}
export function aadhaar(raw) {
  const d = digits(raw);
  return d.length === 12 && /^[2-9]/.test(d) && !repeated(d) && verhoeff(d);
}

export function auTfn(raw) {
  const d = digits(raw);
  if (d.length !== 9 || repeated(d)) return false;
  const w = [1, 4, 3, 7, 5, 8, 6, 9, 10];
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += +d[i] * w[i];
  return sum % 11 === 0;
}

export function sgNric(raw) {
  const s = raw.toUpperCase();
  const w = [2, 7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 7; i++) sum += +s[i + 1] * w[i];
  if ("TG".includes(s[0])) sum += 4;
  if (s[0] === "M") sum += 3;
  const r = sum % 11;
  const table = "STFG".includes(s[0]) ? ("ST".includes(s[0]) ? "JZIHGFEDCBA" : "XWUTRQPNMLK") : "XWUTRQPNJLK";
  return table[r] === s[8];
}

export function esNif(raw) {
  const s = raw.toUpperCase().replace(/[\s-]/g, "");
  const m = /^([XYZ]?)(\d{7,8})([A-Z])$/.exec(s);
  if (!m) return false;
  const n = +`${{ X: "0", Y: "1", Z: "2" }[m[1]] || ""}${m[2]}`;
  return "TRWAGMYFPDXBNJZSQVHLCKE"[n % 23] === m[3];
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function base58check(s) {
  let n = 0n;
  for (const ch of s) {
    const i = B58.indexOf(ch);
    if (i < 0) return false;
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const lead = s.match(/^1*/)[0].length;
  const bytes = Buffer.concat([Buffer.alloc(lead), Buffer.from(hex, "hex")]);
  if (bytes.length < 5) return false;
  const body = bytes.subarray(0, -4);
  const sum = crypto.createHash("sha256").update(crypto.createHash("sha256").update(body).digest()).digest();
  return sum.subarray(0, 4).equals(bytes.subarray(-4));
}

export function ipAddress(raw) {
  return net.isIP(raw) !== 0;
}

export function privateIp(raw) {
  if (net.isIP(raw) === 6) return /^(::1$|fe80:|fc|fd)/i.test(raw);
  const [a, b] = raw.split(".").map(Number);
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || a === 0;
}

export function jwt(raw) {
  try {
    const header = JSON.parse(Buffer.from(raw.split(".")[0], "base64url").toString("utf8"));
    return typeof header === "object" && ("alg" in header || "typ" in header);
  } catch {
    return false;
  }
}

/** Shannon entropy in bits per character. */
export function entropy(s) {
  const freq = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  for (const n of Object.values(freq)) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER =
  /^(?:\$\{?|%\(|\{\{|<|\[|process\.env|os\.environ|env\(|getenv|true$|false$|null$|none$|undefined$|changeme|change_me|example|sample|dummy|placeholder|your[_-]|xxx|\*{3,}|\.{3}|redacted|secret$|password$|test(?:ing)?$|PII_)/i;
export function secretValue(raw) {
  if (raw.length < 8 || PLACEHOLDER.test(raw)) return false;
  if (/^[a-z]+$/i.test(raw) && raw.length < 16) return false; // plain words
  if (/^[a-z_][a-z0-9_]*\(|^[a-z_]+\.[a-z_.]+$/i.test(raw)) return false; // code references
  return entropy(raw) >= 3;
}

export function dateParts(raw) {
  const m = /^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})$/.exec(raw) || /^(\d{1,2})[-/.](\d{1,2})[-/.](\d{2,4})$/.exec(raw);
  if (!m) return true; // textual dates are validated by the pattern itself
  const nums = m.slice(1).map(Number);
  const [a, b, c] = nums;
  if (m[1].length === 4) return b >= 1 && b <= 12 && c >= 1 && c <= 31;
  return ((a >= 1 && a <= 12 && b >= 1 && b <= 31) || (b >= 1 && b <= 12 && a >= 1 && a <= 31)) && (c < 100 || (c >= 1900 && c <= 2100));
}

export function coordinates(raw) {
  const [lat, lon] = raw.split(/[,\s]+/).map(Number);
  return Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && !(lat === 0 && lon === 0);
}
