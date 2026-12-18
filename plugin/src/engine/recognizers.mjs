// Built-in recognizers. The approach follows Microsoft Presidio: a pattern
// proposes a candidate with a base score, a validator (checksum or structural
// rule) confirms or rejects it, and nearby context words raise confidence.
// Entities that are just "N digits" (bank accounts, passports, licences) are
// context-required, so arbitrary numbers in code are not flagged.
import { findNumbers } from "libphonenumber-js/max";
import * as v from "./validators.mjs";
import { FIRST_NAMES, AMBIGUOUS_NAMES, NOT_SURNAMES } from "./names.mjs";

export const ENTITY_INFO = {
  PERSON: { label: "Person name", category: "identity" },
  EMAIL: { label: "Email address", category: "contact" },
  PHONE: { label: "Phone number", category: "contact" },
  STREET_ADDRESS: { label: "Street address", category: "location" },
  POSTCODE: { label: "Postal code", category: "location" },
  COORDINATES: { label: "GPS coordinates", category: "location" },
  DATE_OF_BIRTH: { label: "Date of birth", category: "identity" },
  DATE: { label: "Date", category: "identity" },
  CREDIT_CARD: { label: "Payment card number", category: "financial" },
  IBAN: { label: "IBAN", category: "financial" },
  US_BANK_ACCOUNT: { label: "Bank account number", category: "financial" },
  ABA_ROUTING: { label: "ABA routing number", category: "financial" },
  CRYPTO_WALLET: { label: "Crypto wallet address", category: "financial" },
  US_SSN: { label: "US Social Security number", category: "government_id" },
  US_ITIN: { label: "US ITIN", category: "government_id" },
  US_PASSPORT: { label: "Passport number", category: "government_id" },
  DRIVER_LICENSE: { label: "Driver's licence number", category: "government_id" },
  UK_NINO: { label: "UK National Insurance number", category: "government_id" },
  UK_NHS: { label: "UK NHS number", category: "health" },
  CA_SIN: { label: "Canadian SIN", category: "government_id" },
  IN_AADHAAR: { label: "Aadhaar number", category: "government_id" },
  IN_PAN: { label: "Indian PAN", category: "government_id" },
  AU_TFN: { label: "Australian TFN", category: "government_id" },
  SG_NRIC: { label: "Singapore NRIC/FIN", category: "government_id" },
  ES_NIF: { label: "Spanish NIF/NIE", category: "government_id" },
  MEDICAL_RECORD: { label: "Medical record number", category: "health" },
  US_NPI: { label: "US NPI", category: "health" },
  MEDICARE_MBI: { label: "Medicare beneficiary ID", category: "health" },
  IP_ADDRESS: { label: "IP address", category: "network" },
  MAC_ADDRESS: { label: "MAC address", category: "network" },
  API_KEY: { label: "API key or token", category: "credentials" },
  AWS_ACCESS_KEY: { label: "AWS access key", category: "credentials" },
  PRIVATE_KEY: { label: "Private key", category: "credentials" },
  JWT: { label: "JSON Web Token", category: "credentials" },
  PASSWORD: { label: "Password or secret", category: "credentials" },
  AUTH_TOKEN: { label: "Bearer/session token", category: "credentials" },
  CONNECTION_STRING: { label: "Credentials in a URL", category: "credentials" },
  CUSTOM: { label: "Protected term", category: "custom" },
};

const NUM = (s) => `(?<![\\w.-])${s}(?![\\w-]|\\.\\d)`;
const FILE_TLDS = new Set(
  "png jpg jpeg gif svg webp ico bmp tif tiff heic js mjs cjs ts tsx jsx css scss json md html htm py rb go rs java kt swift php sh yml yaml toml lock txt xml map wasm vue".split(
    " ",
  ),
);
const ROLE_LOCALS = /^(?:git|noreply|no-reply|donotreply|do-not-reply|mailer-daemon|postmaster)$/i;

export const RECOGNIZERS = [
  // ---- Contact -------------------------------------------------------------
  {
    id: "email",
    entity: "EMAIL",
    patterns: [
      { re: /(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-])/g, score: 0.9 },
    ],
    validate: (m, ctx) => {
      const [local, domain] = m.split("@");
      const tld = domain.split(".").pop().toLowerCase();
      if (FILE_TLDS.has(tld) || ROLE_LOCALS.test(local)) return false;
      // user:password@host inside a URL is a credential, not an address.
      return !/:\/\/[^\s/@]*:$/.test(ctx.before);
    },
  },
  {
    id: "phone",
    entity: "PHONE",
    context: ["phone", "tel", "telephone", "mobile", "cell", "call", "fax", "whatsapp", "sms", "contact"],
    find(text, checkpoint = () => {}) {
      const out = [];
      // Chunked so the scan budget is checked regularly; chunks overlap so a
      // number on a boundary is still seen whole.
      const CHUNK = 16384;
      const OVERLAP = 48;
      const seen = new Set();
      for (let base = 0; base < text.length || base === 0; base += CHUNK) {
        checkpoint();
        const part = text.slice(base, base + CHUNK + OVERLAP);
        for (const country of ["US", "GB"]) {
          let found;
          try {
            found = findNumbers(part, { defaultCountry: country, v2: true });
          } catch {
            continue;
          }
          for (const f of found) {
            const start = base + f.startsAt;
            const end = base + f.endsAt;
            if (seen.has(`${start}:${end}`)) continue;
            seen.add(`${start}:${end}`);
            const raw = text.slice(start, end);
            const d = v.digits(raw);
            if (!f.number.isValid() || d.length < 7) continue;
            // Bare digit runs are usually IDs; real phone numbers are formatted.
            const formatted = /[\s().+-]/.test(raw);
            // 555-01xx is reserved for fiction.
            if (/^(?:1)?\d{3}55501\d\d$/.test(d)) continue;
            out.push({ start, end, score: formatted ? 0.6 : 0.3 });
          }
        }
        if (base + CHUNK >= text.length) break;
      }
      return out;
    },
  },

  // ---- Financial -----------------------------------------------------------
  {
    id: "credit-card",
    entity: "CREDIT_CARD",
    context: ["card", "credit", "visa", "mastercard", "amex", "cc", "payment", "pan"],
    patterns: [{ re: new RegExp(NUM("(?:\\d[ -]?){12,18}\\d"), "g"), score: 0.85 }],
    validate: (m) => {
      if (!v.creditCard(m)) return false;
      // Separators must be consistent (4-4-4-4 or none), not random.
      return /^\d+$/.test(m) || /^\d{4}([ -])\d{4}\1\d{4}\1\d{1,7}$/.test(m) || /^\d{4}([ -])\d{6}\1\d{4,5}$/.test(m);
    },
  },
  {
    id: "iban",
    entity: "IBAN",
    context: ["iban", "account", "bank", "transfer"],
    patterns: [{ re: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b/g, score: 0.95 }],
    validate: (m) => v.iban(m),
  },
  {
    id: "aba-routing",
    entity: "ABA_ROUTING",
    contextRequired: true,
    context: ["routing", "aba", "rtn", "transit"],
    patterns: [{ re: new RegExp(NUM("[0-36-8]\\d{8}"), "g"), score: 0.3 }],
    validate: (m) => v.abaRouting(m),
  },
  {
    id: "us-bank-account",
    entity: "US_BANK_ACCOUNT",
    contextRequired: true,
    context: ["account number", "acct", "account no", "checking", "savings", "bank account", "account #"],
    patterns: [{ re: new RegExp(NUM("\\d{8,17}"), "g"), score: 0.2 }],
  },
  {
    id: "crypto-wallet",
    entity: "CRYPTO_WALLET",
    context: ["wallet", "bitcoin", "btc", "ethereum", "eth", "address", "send to", "crypto"],
    patterns: [
      { re: /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/g, score: 0.6, validate: (m) => v.base58check(m) },
      { re: /\bbc1[ac-hj-np-z02-9]{11,71}\b/g, score: 0.6 },
      { re: /\b0x[a-fA-F0-9]{40}\b/g, score: 0.35 },
    ],
  },

  // ---- Government IDs ------------------------------------------------------
  {
    id: "us-ssn",
    entity: "US_SSN",
    context: ["ssn", "social security", "social sec", "ss#", "ss #", "taxpayer"],
    patterns: [
      { re: new RegExp(NUM("\\d{3}-\\d{2}-\\d{4}"), "g"), score: 0.6 },
      { re: new RegExp(NUM("\\d{3} \\d{2} \\d{4}"), "g"), score: 0.4 },
      { re: new RegExp(NUM("\\d{9}"), "g"), score: 0.2 },
    ],
    validate: (m) => v.usSsn(m) && !v.usItin(m),
  },
  {
    id: "us-itin",
    entity: "US_ITIN",
    context: ["itin", "taxpayer", "tax id"],
    patterns: [{ re: new RegExp(NUM("9\\d{2}[- ]?\\d{2}[- ]?\\d{4}"), "g"), score: 0.4 }],
    validate: (m) => v.usItin(m),
  },
  {
    id: "passport",
    entity: "US_PASSPORT",
    contextRequired: true,
    context: ["passport"],
    patterns: [{ re: /\b[A-Z]?\d{8,9}\b|\b[A-Z]{2}\d{7}\b/g, score: 0.2 }],
  },
  {
    id: "driver-license",
    entity: "DRIVER_LICENSE",
    contextRequired: true,
    context: ["driver", "driver's license", "drivers license", "driving licence", "dl#", "dl #", "license number", "licence number"],
    patterns: [{ re: /\b[A-Z]{1,2}\d{5,14}\b|\b\d{7,12}\b/g, score: 0.2 }],
  },
  {
    id: "uk-nino",
    entity: "UK_NINO",
    context: ["national insurance", "nino", "ni number"],
    patterns: [{ re: /\b[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b/g, score: 0.6 }],
    validate: (m) => v.ukNino(m),
  },
  {
    id: "uk-nhs",
    entity: "UK_NHS",
    contextRequired: true,
    context: ["nhs"],
    patterns: [{ re: new RegExp(NUM("\\d{3}[ -]?\\d{3}[ -]?\\d{4}"), "g"), score: 0.4 }],
    validate: (m) => v.ukNhs(m),
  },
  {
    id: "ca-sin",
    entity: "CA_SIN",
    contextRequired: true,
    context: ["sin", "social insurance"],
    patterns: [{ re: new RegExp(NUM("\\d{3}[ -]?\\d{3}[ -]?\\d{3}"), "g"), score: 0.4 }],
    validate: (m) => v.caSin(m),
  },
  {
    id: "in-aadhaar",
    entity: "IN_AADHAAR",
    context: ["aadhaar", "aadhar", "uidai", "uid"],
    patterns: [{ re: new RegExp(NUM("[2-9]\\d{3}[ -]?\\d{4}[ -]?\\d{4}"), "g"), score: 0.4 }],
    validate: (m) => v.aadhaar(m),
  },
  {
    id: "in-pan",
    entity: "IN_PAN",
    context: ["pan", "permanent account", "income tax"],
    patterns: [{ re: /\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b/g, score: 0.5 }],
  },
  {
    id: "au-tfn",
    entity: "AU_TFN",
    contextRequired: true,
    context: ["tfn", "tax file"],
    patterns: [{ re: new RegExp(NUM("\\d{3}[ -]?\\d{3}[ -]?\\d{3}"), "g"), score: 0.4 }],
    validate: (m) => v.auTfn(m),
  },
  {
    id: "sg-nric",
    entity: "SG_NRIC",
    context: ["nric", "fin"],
    patterns: [{ re: /\b[STFGM]\d{7}[A-Z]\b/g, score: 0.7 }],
    validate: (m) => v.sgNric(m),
  },
  {
    id: "es-nif",
    entity: "ES_NIF",
    context: ["nif", "nie", "dni"],
    patterns: [{ re: /\b[XYZ]?\d{7,8}-?[A-Z]\b/g, score: 0.5 }],
    validate: (m) => v.esNif(m),
  },

  // ---- Health --------------------------------------------------------------
  {
    id: "us-npi",
    entity: "US_NPI",
    contextRequired: true,
    context: ["npi", "provider"],
    patterns: [{ re: new RegExp(NUM("[12]\\d{9}"), "g"), score: 0.4 }],
    validate: (m) => v.npi(m),
  },
  {
    id: "medicare-mbi",
    entity: "MEDICARE_MBI",
    context: ["medicare", "mbi", "beneficiary"],
    patterns: [{ re: /\b[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y]{2}\d{2}\b/g, score: 0.5 }],
  },
  {
    id: "medical-record",
    entity: "MEDICAL_RECORD",
    contextRequired: true,
    context: ["mrn", "medical record", "patient id", "patient number", "chart number"],
    patterns: [{ re: /\b[A-Z]{0,3}\d{5,12}\b/g, score: 0.2 }],
  },

  // ---- Identity & location -------------------------------------------------
  {
    id: "date-of-birth",
    entity: "DATE_OF_BIRTH",
    contextRequired: true,
    context: ["dob", "d.o.b", "date of birth", "birth date", "birthdate", "birthday", "born", "birth"],
    patterns: [
      { re: /\b(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4})\b/g, score: 0.3 },
      { re: /\b(?:\d{1,2}\s+)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?\s+(?:\d{1,2}(?:st|nd|rd|th)?,?\s+)?\d{4}\b/g, score: 0.3 },
    ],
    validate: (m) => v.dateParts(m),
  },
  {
    id: "date",
    entity: "DATE",
    patterns: [
      { re: /\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4})\b/g, score: 0.6 },
      {
        re: /\b(?:\d{1,2}\s+)?(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+(?:\d{1,2}(?:st|nd|rd|th)?,?\s+)?\d{4}\b/g,
        score: 0.6,
      },
    ],
    validate: (m) => v.dateParts(m),
  },
  {
    id: "street-address",
    entity: "STREET_ADDRESS",
    context: ["address", "addr", "street", "lives", "residence", "ship to", "billing", "mailing"],
    patterns: [
      {
        re: /\b\d{1,6}[A-Z]?\s+(?:[NSEW]\.?\s+)?(?:[A-Z][A-Za-z0-9'.-]*\s+){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Ter|Circle|Cir|Parkway|Pkwy|Highway|Hwy|Square|Sq|Trail|Trl|Crescent|Close|Row|Walk)\b\.?(?:\s+(?:NE|NW|SE|SW|N|S|E|W)\b\.?)?(?:,?\s+(?:Apt|Apartment|Suite|Ste|Unit|Fl|Floor|#)\.?\s*[A-Za-z0-9-]+)?(?:,\s*[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+){0,2})?(?:,?\s+[A-Z]{2})?(?:\s+\d{5}(?:-\d{4})?)?/g,
        score: 0.7,
      },
      { re: /\b(?:P\.?\s?O\.?\s+Box|Post Office Box)\s+\d{1,8}\b/gi, score: 0.7 },
    ],
  },
  {
    id: "postcode",
    entity: "POSTCODE",
    contextRequired: true,
    context: ["postcode", "post code", "zip", "postal"],
    patterns: [
      { re: /\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b/g, score: 0.4 },
      { re: /\b\d{5}(?:-\d{4})?\b/g, score: 0.2 },
    ],
  },
  {
    id: "coordinates",
    entity: "COORDINATES",
    context: ["lat", "lng", "lon", "latitude", "longitude", "gps", "location", "coords"],
    patterns: [{ re: /(?<![\d.])-?\d{1,2}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}(?![\d.])/g, score: 0.7 }],
    validate: (m) => v.coordinates(m),
  },
  {
    id: "person-honorific",
    entity: "PERSON",
    patterns: [
      { re: /\b(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof|Sir|Dame|Rev)\.?\s+((?:[A-Z][a-z'’-]+|[A-Z]\.)(?:\s+(?:[A-Z][a-z'’-]+|[A-Z]\.)){0,2})/g, score: 0.85, group: 1 },
    ],
    validate: (m) => !NOT_SURNAMES.has(m.toLowerCase()),
  },
  {
    id: "person-labelled",
    entity: "PERSON",
    patterns: [
      {
        re: /\b(?:full[ _-]?name|first[ _-]?name|last[ _-]?name|surname|given[ _-]?name|family[ _-]?name|customer(?:[ _-]?name)?|patient(?:[ _-]?name)?|client[ _-]?name|contact[ _-]?name|employee(?:[ _-]?name)?|cardholder(?:[ _-]?name)?|account[ _-]?holder|recipient|sender|author|owner[ _-]?name|display[ _-]?name|name)["']?\s*[:=]\s*["']?([A-Z][a-zA-Z'’-]+(?: [A-Z][a-zA-Z'’-]+){0,3})/gi,
        score: 0.8,
        group: 1,
      },
    ],
    validate: (m) => {
      const words = m.split(" ");
      if (!words.every((w) => /^[A-Z]/.test(w))) return false;
      if (words.every((w) => NOT_SURNAMES.has(w.toLowerCase()))) return false;
      return !/^(?:True|False|None|Null|String|Number|Object|Array|Boolean|Date|Error|Required|Optional|Unknown|Default|Test|Example|User|Admin|Name)$/.test(
        words[0],
      );
    },
  },
  {
    id: "person-header",
    entity: "PERSON",
    patterns: [
      {
        re: /^(?:From|To|Cc|Bcc|Reply-To|Author|Committer|Signed-off-by|Co-authored-by|Reviewed-by):[ \t]*"?([A-Z][^<>"\n@]{1,60}?)"?[ \t]*</gim,
        score: 0.85,
        group: 1,
      },
    ],
    validate: (m) => !/^(?:GitHub|Claude|noreply|dependabot|renovate)/i.test(m) && /^[A-Z]/.test(m),
  },
  {
    id: "person-salutation",
    entity: "PERSON",
    patterns: [
      {
        re: /\b(?:Dear|Hi|Hello|Hey|Thanks|Thank you|Regards|Sincerely|Cheers|Best|Yours),?\s+([A-Z][a-z'’-]+(?:\s+[A-Z][a-z'’-]+)?)\b/g,
        score: 0.55,
        group: 1,
      },
    ],
    validate: (m) => {
      const first = m.split(/\s+/)[0].toLowerCase();
      return !NOT_SURNAMES.has(first) && !/^(?:team|everyone|all|folks|guys|there|sir|madam|both|again|so|in|for)$/i.test(first);
    },
  },
  {
    id: "person-dictionary",
    entity: "PERSON",
    find(text) {
      const out = [];
      const re = /\b([A-Z][a-z]{1,14})((?:\s+[A-Z]\.)?\s+(?:(?:Mc|Mac|O'|De|Van|Von|La|Le|Di)\s?)?[A-Z][a-z'’]{1,20}(?:-[A-Z][a-z]{1,20})?)\b/g;
      let m;
      while ((m = re.exec(text))) {
        const first = m[1].toLowerCase();
        if (!FIRST_NAMES.has(first) && !AMBIGUOUS_NAMES.has(first)) {
          re.lastIndex = m.index + m[1].length; // let the surname start a new match
          continue;
        }
        const last = m[2].trim().split(/\s+/).pop().toLowerCase();
        if (NOT_SURNAMES.has(last)) continue;
        out.push({ start: m.index, end: m.index + m[0].length, score: AMBIGUOUS_NAMES.has(first) || !FIRST_NAMES.has(first) ? 0.35 : 0.6 });
      }
      return out;
    },
    context: ["name", "patient", "customer", "employee", "contact", "signed", "attn", "cc"],
    contextWindow: 30,
  },

  // ---- Network -------------------------------------------------------------
  {
    id: "ipv4",
    entity: "IP_ADDRESS",
    context: ["ip", "address", "client", "remote", "host", "from", "src", "source", "x-forwarded-for", "login"],
    patterns: [{ re: /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.]|\.\d)/g, score: 0.6 }],
    validate: (m, ctx) => {
      if (/(?:version|ver|v)\s*["':=]*\s*["']?$/i.test(ctx.before)) return false;
      if (/^(?:0\.0\.0\.0|127\.|255\.255\.255\.255)/.test(m)) return false;
      return v.privateIp(m) ? 0.3 : true;
    },
  },
  {
    id: "ipv6",
    entity: "IP_ADDRESS",
    context: ["ip", "ipv6", "address", "client", "remote", "host"],
    patterns: [{ re: /(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}(?::|[0-9a-fA-F]{1,4})(?:(?::[0-9a-fA-F]{1,4}){1,6})?(?![\w:])/g, score: 0.6 }],
    validate: (m) => v.ipAddress(m) && !/^::1?$/.test(m) && (v.privateIp(m) ? 0.3 : true),
  },
  {
    id: "mac",
    entity: "MAC_ADDRESS",
    context: ["mac", "ether", "hwaddr", "device", "bssid"],
    patterns: [{ re: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g, score: 0.45 }],
    validate: (m) => !/^(?:00[:-]){5}00$|^(?:ff[:-]){5}ff$/i.test(m),
  },

  // ---- Credentials ---------------------------------------------------------
  {
    id: "aws-access-key",
    entity: "AWS_ACCESS_KEY",
    patterns: [{ re: /\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AGPA|ANPA|ANVA|APKA)[0-9A-Z]{16}\b/g, score: 0.95 }],
    validate: (m) => !/EXAMPLE$/.test(m),
  },
  {
    id: "private-key",
    entity: "PRIVATE_KEY",
    patterns: [{ re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g, score: 1 }],
  },
  {
    id: "vendor-tokens",
    entity: "API_KEY",
    patterns: [
      { re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/g, score: 0.95 },
      { re: /\bgithub_pat_[A-Za-z0-9_]{60,}\b/g, score: 0.95 },
      { re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, score: 0.95 },
      { re: /\bxox[abeoprs]-[A-Za-z0-9-]{10,}\b/g, score: 0.95 },
      { re: /https:\/\/hooks\.slack\.com\/(?:services|workflows)\/[A-Za-z0-9/_-]{20,}/g, score: 0.95 },
      { re: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{20,}\b/g, score: 0.95 },
      { re: /\bwhsec_[A-Za-z0-9+/]{24,}\b/g, score: 0.9 },
      { re: /\bAIza[0-9A-Za-z_-]{35}\b/g, score: 0.95 },
      { re: /\bya29\.[0-9A-Za-z_-]{20,}\b/g, score: 0.9 },
      { re: /\bsk-ant-[a-z]{3,6}\d{2}-[A-Za-z0-9_-]{40,}\b/g, score: 0.99 },
      { re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}\b/g, score: 0.95 },
      { re: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g, score: 0.99 },
      { re: /\bnpm_[A-Za-z0-9]{36}\b/g, score: 0.95 },
      { re: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b/g, score: 0.99 },
      { re: /\bhf_[A-Za-z0-9]{34,}\b/g, score: 0.9 },
      { re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, score: 0.99 },
      { re: /\b(?:AC|SK)[0-9a-f]{32}\b/g, score: 0.5 },
      { re: /\bdop_v1_[a-f0-9]{64}\b/g, score: 0.95 },
      { re: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, score: 0.95 },
      { re: /\b(?:vercel|vc[pk])_[A-Za-z0-9]{24,}\b/g, score: 0.6 },
      { re: /\bsntrys_[A-Za-z0-9+/=_-]{40,}/g, score: 0.95 },
      { re: /\blin_api_[A-Za-z0-9]{40}\b/g, score: 0.95 },
      { re: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b/g, score: 0.9 },
      { re: /\bdckr_pat_[A-Za-z0-9_-]{27}\b/g, score: 0.95 },
      { re: /\b(?:eyJrIjoi|glc_)[A-Za-z0-9+/=_-]{30,}/g, score: 0.9 },
      { re: /\bAccountKey=[A-Za-z0-9+/=]{60,}/g, score: 0.95 },
    ],
  },
  {
    id: "jwt",
    entity: "JWT",
    patterns: [{ re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, score: 0.9 }],
    validate: (m) => v.jwt(m),
  },
  {
    id: "connection-string",
    entity: "CONNECTION_STRING",
    patterns: [{ re: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@'"]{1,64}:([^\s@/'"]{3,128})@[^\s/'"]+/gi, score: 0.9, group: 1 }],
    validate: (m) => !/^(?:\$\{?|<|\{\{|password$|pass$|PII_|\*+$)/i.test(m),
  },
  {
    id: "bearer",
    entity: "AUTH_TOKEN",
    patterns: [
      { re: /\b(?:authorization|proxy-authorization)\s*[:=]\s*["']?(?:bearer|token|basic)\s+([A-Za-z0-9._~+/=-]{16,})/gi, score: 0.9, group: 1 },
      {
        re: /[?&](?:access_token|refresh_token|id_token|api_key|apikey|auth|token|sig|signature|secret|password|key)=([A-Za-z0-9._~%+/-]{16,})/gi,
        score: 0.8,
        group: 1,
      },
      { re: /\b(?:session|sess|sid|csrf)[_-]?(?:id|token)?\s*[=:]\s*["']?([A-Za-z0-9._%-]{24,})/gi, score: 0.6, group: 1 },
    ],
    validate: (m) => v.secretValue(m),
  },
  {
    id: "assigned-secret",
    entity: "PASSWORD",
    patterns: [
      {
        re: /\b(?:[A-Za-z0-9]{1,24}[_-]){0,4}(?:password|passwd|pwd|passphrase|secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key|encryption[_-]?key|token)(?:[_-][A-Za-z0-9]{1,24}){0,4}["']?\s*(?:[:=]|:=|=>)\s*["'`]?([^\s"'`,;)}\]]{8,200})/gi,
        score: 0.75,
        group: 1,
      },
    ],
    validate: (m) => v.secretValue(m),
  },
];
