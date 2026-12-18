// Optional engine: Microsoft Presidio Analyzer (MIT) running on this machine,
// for transformer/spaCy NER on names, organisations and locations beyond what
// patterns can catch. Start it with:
//   docker run -p 5002:3000 mcr.microsoft.com/presidio-analyzer
// and set the Presidio URL to http://127.0.0.1:5002.
//
// Only loopback addresses are accepted unless the policy explicitly allows a
// remote (e.g. on-premises) analyzer, because sending text to a remote engine
// would defeat the point.
const MAP = {
  PERSON: "PERSON",
  EMAIL_ADDRESS: "EMAIL",
  PHONE_NUMBER: "PHONE",
  LOCATION: "STREET_ADDRESS",
  CREDIT_CARD: "CREDIT_CARD",
  IBAN_CODE: "IBAN",
  US_SSN: "US_SSN",
  US_ITIN: "US_ITIN",
  US_PASSPORT: "US_PASSPORT",
  US_DRIVER_LICENSE: "DRIVER_LICENSE",
  US_BANK_NUMBER: "US_BANK_ACCOUNT",
  IP_ADDRESS: "IP_ADDRESS",
  MEDICAL_LICENSE: "MEDICAL_RECORD",
  UK_NHS: "UK_NHS",
  CRYPTO: "CRYPTO_WALLET",
  DATE_TIME: "DATE",
  NRP: "CUSTOM",
  ORGANIZATION: "CUSTOM",
};

export function isLoopback(url) {
  try {
    const { hostname } = new URL(url);
    return ["127.0.0.1", "localhost", "::1", "[::1]"].includes(hostname) || /^127\./.test(hostname);
  } catch {
    return false;
  }
}

export function presidioEngine(config = {}) {
  if (!config.url) return null;
  if (!config.allowRemote && !isLoopback(config.url)) {
    throw new Error(
      `Refusing to use a non-local Presidio analyzer (${config.url}). Set engines.presidio.allowRemote to true only for an on-premises server you control.`,
    );
  }
  const endpoint = new URL("/analyze", config.url).toString();
  return {
    id: "presidio",
    async analyze(text, { language = "en" } = {}) {
      if (!text.trim()) return [];
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text, language, score_threshold: 0.4 }),
        signal: AbortSignal.timeout(config.timeoutMs || 2500),
      });
      if (!res.ok) throw new Error(`Presidio analyzer returned ${res.status}`);
      const results = await res.json();
      return results
        .filter((r) => MAP[r.entity_type])
        .map((r) => ({ entity: MAP[r.entity_type], start: r.start, end: r.end, score: r.score, recognizer: `presidio:${r.entity_type}` }));
    },
  };
}
