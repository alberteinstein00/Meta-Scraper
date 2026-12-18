import test from "node:test";
import assert from "node:assert/strict";
import { createAnalyzer } from "../src/engine/analyzer.mjs";
import { DEFAULTS, merge } from "../src/core/policy.mjs";
import { FAKE } from "./helpers.mjs";

const analyzer = (over = {}) => createAnalyzer(merge(structuredClone(DEFAULTS), over));
const std = analyzer();
const found = (text, a = std) => a.analyze(text).map((f) => [f.entity, text.slice(f.start, f.end)]);

// Each case: text, and the [entity, exact span] pairs that must be found.
const POSITIVES = [
  ["Contact maria.gonzalez@gmail.com today", [["EMAIL", "maria.gonzalez@gmail.com"]]],
  ["Call me on (415) 555-2671 tomorrow", [["PHONE", "(415) 555-2671"]]],
  ["Mobile: +44 7911 123456", [["PHONE", "+44 7911 123456"]]],
  ["SSN: 512-44-7821", [["US_SSN", "512-44-7821"]]],
  ["social security number 512447821", [["US_SSN", "512447821"]]],
  ["card 4532 0151 1283 0366 exp 09/27", [["CREDIT_CARD", "4532 0151 1283 0366"]]],
  ["IBAN: DE89 3704 0044 0532 0130 00", [["IBAN", "DE89 3704 0044 0532 0130 00"]]],
  [
    "routing number 011000015 account number 123456789012",
    [
      ["ABA_ROUTING", "011000015"],
      ["US_BANK_ACCOUNT", "123456789012"],
    ],
  ],
  ["passport no. 912803456", [["US_PASSPORT", "912803456"]]],
  ["NI number AB 12 34 56 C", [["UK_NINO", "AB 12 34 56 C"]]],
  ["Patient DOB 1985-03-14", [["DATE_OF_BIRTH", "1985-03-14"]]],
  ["MRN 00482913 admitted", [["MEDICAL_RECORD", "00482913"]]],
  ["Ship to 221 Baker Street, London", [["STREET_ADDRESS", "221 Baker Street, London"]]],
  ["Dr. Ayesha Khan reviewed the scan", [["PERSON", "Ayesha Khan"]]],
  ["Dear Priya Raman,", [["PERSON", "Priya Raman"]]],
  [
    '{"first_name": "Oliver", "last_name": "Brennan"}',
    [
      ["PERSON", "Oliver"],
      ["PERSON", "Brennan"],
    ],
  ],
  [
    "From: Jane Doe <jane.doe@corp.io>",
    [
      ["PERSON", "Jane Doe"],
      ["EMAIL", "jane.doe@corp.io"],
    ],
  ],
  ["Approved by Sarah Connor yesterday", [["PERSON", "Sarah Connor"]]],
  ["client_ip=73.12.44.201", [["IP_ADDRESS", "73.12.44.201"]]],
  ["remote addr 2a03:2880:f12f:83:face:b00c:0:25de", [["IP_ADDRESS", "2a03:2880:f12f:83:face:b00c:0:25de"]]],
  ["taken at 37.774929, -122.419416", [["COORDINATES", "37.774929, -122.419416"]]],
  [`AWS_ACCESS_KEY_ID=${FAKE.aws}`, [["AWS_ACCESS_KEY", FAKE.aws]]],
  [`token ${FAKE.github}`, [["API_KEY", FAKE.github]]],
  [`STRIPE=${FAKE.stripe}`, [["API_KEY", FAKE.stripe]]],
  ["DATABASE_URL=postgres://app:Sup3rS3cretPw@db.internal:5432/prod", [["CONNECTION_STRING", "Sup3rS3cretPw"]]],
  ['db_password = "h7$Kq9!vLm2#pX"', [["PASSWORD", "h7$Kq9!vLm2#pX"]]],
  ["Authorization: Bearer 9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddcc", [["AUTH_TOKEN", "9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddcc"]]],
  [
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
    [["PRIVATE_KEY", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"]],
  ],
  ["send btc to 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", [["CRYPTO_WALLET", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"]]],
];

for (const [text, expected] of POSITIVES) {
  test(`detects: ${text.slice(0, 48)}`, () => {
    const got = found(text);
    for (const e of expected)
      assert.ok(
        got.some(([ent, span]) => ent === e[0] && span === e[1]),
        `expected ${e[0]} "${e[1]}", got ${JSON.stringify(got)}`,
      );
  });
}

// Everyday developer text that must not be flagged.
const NEGATIVES = [
  "const id = '3f2504e0-4f89-11d3-9a0c-0305e82c3301';",
  "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
  'version: "1.12.4.2" and node 22.13.0',
  "color: #ff00aa; margin: 0 12px;",
  "server listening on 127.0.0.1:3000 and 0.0.0.0",
  "Order 123456789 shipped, total 4111111111111111 test card",
  "timeout = 120000; retries = 3; port = 5432",
  "git@github.com:org/repo.git and noreply@github.com",
  "logo@2x.png and icon@3x.webp",
  "user@example.com and admin@test.invalid",
  "Will Power and Grant Access are features, not people",
  "The New York Times reported on Monday",
  "password = process.env.DB_PASSWORD",
  "api_key: ${API_KEY}",
  "Use AKIAIOSFODNN7EXAMPLE from the AWS docs",
  "sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "Price: $1,234.56 on 2024-05-01",
  "Run npm install --save-dev @types/node",
  '<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==">',
  "matrix 12 345 6789 values",
  "Then Click Save And Continue",
];

for (const text of NEGATIVES) {
  test(`ignores: ${text.slice(0, 48)}`, () => {
    assert.deepEqual(found(text), []);
  });
}

test("placeholders are never re-detected", () => {
  assert.deepEqual(found("email PII_EMAIL_3f9a1c2b and password = PII_PASSWORD_1234abcd"), []);
});

test("allow list: literal and regex", () => {
  const a = analyzer({ allow: ["support@acme.io", "/@acme\\.dev$/"] });
  assert.deepEqual(found("support@acme.io ops@acme.dev", a), []);
  assert.equal(found("jane@acme.io", a).length, 1);
});

test("custom terms and custom patterns", () => {
  const a = analyzer({ customTerms: ["Project Falcon", "Globex"], customPatterns: [{ entity: "EMPLOYEE_ID", pattern: "\\bEMP-\\d{6}\\b" }] });
  const got = found("Globex funds project falcon; owner EMP-004211", a);
  assert.deepEqual(got.map((g) => g[0]).sort(), ["CUSTOM", "CUSTOM", "EMPLOYEE_ID"]);
});

test("presets switch entity sets", () => {
  const secrets = analyzer({ preset: "secrets" });
  assert.deepEqual(
    found(`maria@gmail.com ${FAKE.stripe}`, secrets).map((g) => g[0]),
    ["API_KEY"],
  );
  const hipaa = analyzer({ preset: "hipaa" });
  assert.ok(found("Seen on 2024-05-01", hipaa).some(([e]) => e === "DATE"));
  assert.ok(!found("Seen on 2024-05-01").some(([e]) => e === "DATE"));
});

test("entity overrides", () => {
  const a = analyzer({ entities: { EMAIL: "allow" } });
  assert.deepEqual(found("maria@gmail.com", a), []);
});

test("throughput is fit for a per-tool-call hook", () => {
  const text = "const user = { name: 'x', email: 'maria@gmail.com', phone: '(415) 555-2671' };\n".repeat(2500);
  const t = performance.now();
  std.analyze(text);
  const ms = performance.now() - t;
  assert.ok(ms < 1500, `200 KB took ${ms.toFixed(0)} ms`);
});
