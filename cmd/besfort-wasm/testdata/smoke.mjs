// Usage: node smoke.mjs <wasm_exec.js> <besfort-check.wasm> <backup.conf>
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [support, wasm, backup] = process.argv.slice(2);

// A review needs no network. Every way out that the Go runtime could take fails here.
let requests = 0;
globalThis.fetch = globalThis.WebSocket = function () {
  requests++;
  throw new Error("the review must not use the network");
};

await import(pathToFileURL(resolve(support)).href);
const go = new globalThis.Go();
const { instance } = await WebAssembly.instantiate(readFileSync(wasm), go.importObject);
go.run(instance); // it stays running, so that the function can be called

const check = (...args) => JSON.parse(globalThis.besfortCheckBackup(...args));

const text = readFileSync(backup, "utf8");
const report = check(text, "sample.conf");
assert.equal(report.ok, true, report.error);
assert.equal(report.firmware, "v7.4.14");
assert.equal(report.policies_reviewed, 2);
assert.equal(report.policies_enabled, 1);
const found = report.findings.map((f) => f.id);
for (const id of ["FGT-001", "FGT-004"]) assert.ok(found.includes(id), `no ${id} in ${found}`);
assert.equal(Object.values(report.counts).reduce((a, b) => a + b), found.length);
assert.ok(report.not_checked.some((g) => g.id === "FGT-007"), "a backup has no hit counters");
assert.ok(!JSON.stringify(report).includes("SAMPLEsecret"));

// A finding names its interface, and only the guard takes a secret out of that name.
const secret = "psk=Madeup-4711";
const guarded = check(text.replaceAll('"wan1"', `"${secret}"`), "sample.conf");
assert.equal(guarded.ok, true, guarded.error);
const admin = guarded.findings.find((f) => f.id === "FGT-010");
assert.ok(admin?.interface, "the finding about admin access has to name its interface");
assert.ok(!JSON.stringify(guarded).includes("4711"), "a secret is in the report");

// Line ends of Windows give the same report.
assert.deepEqual(check(text.replaceAll("\n", "\r\n"), "sample.conf"), report);

for (const bad of [["not a backup", "notes.txt"], [text.slice(0, text.indexOf("config firewall policy")), "cut.conf"], [], [42, "x"]]) {
  const answer = check(...bad);
  assert.equal(answer.ok, false);
  assert.ok(answer.error);
  assert.equal(answer.findings, undefined);
}

assert.equal(requests, 0);
process.exit(0);
