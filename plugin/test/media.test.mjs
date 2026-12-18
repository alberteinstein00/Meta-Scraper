import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { strip, sniff, tiffOrientation } from "../src/modules/media/formats.mjs";
import { inspect, sensitive } from "../src/modules/media/inspect.mjs";
import { scrubFile } from "../src/modules/media/scrub.mjs";
import { FIXTURES, sandbox } from "./helpers.mjs";

const fixture = (f) => fs.readFileSync(path.join(FIXTURES, f));

for (const [file, cats] of [
  ["gps.jpg", ["location", "people", "device", "time", "text"]],
  ["gps.png", ["location", "people", "device", "time", "text"]],
  ["gps.webp", ["location", "people", "device", "time"]],
  ["comment.gif", ["text"]],
]) {
  test(`${file}: inspection finds ${cats.join(", ")}; stripping removes all of it`, async () => {
    const before = await inspect(fixture(file));
    for (const c of cats) assert.ok(before.categories[c], `missing ${c}`);
    const { data, format } = strip(fixture(file));
    assert.equal(sniff(data), format);
    const after = await inspect(data);
    assert.deepEqual(sensitive(after), []);
    for (const s of ["Jane Example", "FictionalCam", "SN-0000-FAKE", "holiday", "shot at home"]) assert.ok(!data.includes(s), `${s} survived`);
    // Idempotent: a second pass changes nothing.
    assert.ok(strip(data).data.equals(data));
  });
}

test("JPEG keeps orientation (and only orientation) so photos don't rotate", async () => {
  const { data, orientation } = strip(fixture("gps.jpg"));
  assert.equal(orientation, 6);
  assert.equal((await inspect(data)).orientation, 6);
  const app1 = data.indexOf(Buffer.from("Exif\0\0"));
  assert.equal(tiffOrientation(data.subarray(app1 + 6)), 6);
  assert.ok(data.length < fixture("gps.jpg").length - 300, "EXIF payload is gone");
  const off = strip(fixture("gps.jpg"), { keepOrientation: false }).data;
  assert.equal(off.indexOf(Buffer.from("Exif\0\0")), -1);
});

test("JPEG image data is byte-identical after stripping", () => {
  const src = fixture("gps.jpg");
  const out = strip(src).data;
  const sos = (b) => b.subarray(b.indexOf(Buffer.from([0xff, 0xda])));
  assert.ok(sos(src).equals(sos(out)));
});

test("data appended after the image (e.g. motion-photo video) is removed", async () => {
  const withTrailer = Buffer.concat([fixture("clean.png"), Buffer.from("TRAILING VIDEO DATA with GPS")]);
  assert.ok((await inspect(withTrailer)).categories.hidden);
  const { data, removed } = strip(withTrailer);
  assert.ok(removed.includes("trailer"));
  assert.ok(!data.includes("TRAILING"));
});

test("malformed and unsupported input is rejected, never half-written", async (t) => {
  assert.throws(() => strip(fixture("gps.jpg").subarray(0, 200)), /Malformed JPEG/);
  assert.throws(() => strip(Buffer.from("hello")), /not built in/);
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const file = sb.write("broken.jpg", fixture("gps.jpg").subarray(0, 200));
  await assert.rejects(scrubFile(file), /Malformed/);
  assert.equal(fs.readFileSync(file).length, 200, "original untouched on failure");
});

test("scrubFile writes atomically, verifies, and preserves permissions", async (t) => {
  const sb = sandbox();
  t.after(() => sb.cleanup());
  const file = sb.write("a.webp", fixture("gps.webp"));
  fs.chmodSync(file, 0o640);
  const r = await scrubFile(file);
  assert.equal(r.verified, true);
  assert.ok(r.before.includes("location"));
  assert.equal(fs.statSync(file).mode & 0o777, 0o640);
  assert.deepEqual(fs.readdirSync(sb.project), ["a.webp"], "no temp files left behind");
});
