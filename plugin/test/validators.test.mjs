import test from "node:test";
import assert from "node:assert/strict";
import * as v from "../src/engine/validators.mjs";

test("Luhn and card networks", () => {
  assert.ok(v.creditCard("4532015112830366"));
  assert.ok(v.creditCard("5425 2334 3010 9903"));
  assert.ok(v.creditCard("378282246310005"));
  assert.ok(!v.creditCard("4532015112830367"), "bad check digit");
  assert.ok(!v.creditCard("0000000000000000"), "repeated digits");
  assert.ok(!v.creditCard("1234567812345670"), "no issuer");
});

test("US SSN structure", () => {
  assert.ok(v.usSsn("512-44-7821"));
  for (const bad of ["000-12-3456", "666-12-3456", "912-12-3456", "123-00-4567", "123-45-0000", "078-05-1120", "123-45-6789", "111-11-1111"])
    assert.ok(!v.usSsn(bad), bad);
});

test("IBAN mod-97 and country length", () => {
  assert.ok(v.iban("GB82 WEST 1234 5698 7654 32"));
  assert.ok(v.iban("DE89370400440532013000"));
  assert.ok(!v.iban("GB82 WEST 1234 5698 7654 33"));
  assert.ok(!v.iban("DE8937040044053201300"), "wrong length");
});

test("national identifiers", () => {
  assert.ok(v.abaRouting("011000015"));
  assert.ok(!v.abaRouting("011000016"));
  assert.ok(v.npi("1234567893"));
  assert.ok(v.caSin("130 000 003"));
  assert.ok(!v.caSin("046 454 286"), "0 prefix is never issued");
  assert.ok(v.ukNhs("943 476 5919"));
  assert.ok(v.ukNino("AB123456C"));
  assert.ok(!v.ukNino("GB123456C"));
  assert.ok(v.aadhaar("2345 6789 0124") === v.verhoeff("234567890124"));
  assert.ok(v.esNif("12345678Z"));
  assert.ok(!v.esNif("12345678A"));
  assert.ok(v.sgNric("S1234567D"));
  assert.ok(v.auTfn("123 456 782"));
});

test("secret values reject placeholders and low entropy", () => {
  assert.ok(v.secretValue("Sup3rS3cretPw!x"));
  for (const p of ["changeme", "${DB_PASSWORD}", "process.env.KEY", "your_api_key_here", "<password>", "xxxxxxxxxx", "password", "PII_PASSWORD_1234abcd"])
    assert.ok(!v.secretValue(p), p);
});

test("JWT header check and coordinates", () => {
  const header = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString("base64url");
  assert.ok(v.jwt(`${header}.eyJzdWIiOiIxIn0.sig`));
  assert.ok(!v.jwt("eyJub3Rqc29u.x.y"));
  assert.ok(v.coordinates("37.774929, -122.419416"));
  assert.ok(!v.coordinates("97.774929, -122.419416"));
});
