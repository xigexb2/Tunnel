// Tests of challenge.js, with any JavaScript runtime that has
// node:crypto and require (Node.js, Bun):
//
//   node rules/challenge/test.mjs     (or: bun rules/challenge/test.mjs)
//
// The vector is the one of the engine's test
// (crates/modsecurity/src/challenge/tests.rs,
// the_vector_shared_with_the_solver).
import { createHash } from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { sha256, hasZeroBits, solve, method } = require("./challenge.js");

let failed = 0;
function check(name, ok) {
  console.log(`${ok ? "ok" : "FAIL"}\t${name}`);
  if (!ok) failed++;
}

const hex = (words) => words.map((w) => (w >>> 0).toString(16).padStart(8, "0")).join("");
const reference = (text) => createHash("sha256").update(text, "latin1").digest("hex");

// SHA-256 against node:crypto on every length around the block sizes.
let same = true;
for (let length = 0; length < 200; length++) {
  const text = Array.from({ length }, (_, i) => String.fromCharCode(32 + ((i * 7 + length) % 95))).join("");
  if (hex(sha256(text)) !== reference(text)) {
    same = false;
    console.log(`length ${length}: ${hex(sha256(text))} != ${reference(text)}`);
  }
}
check("sha256 matches node:crypto, lengths 0-199", same);
check("sha256 of abc", hex(sha256("abc")) === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

check("zero bits: none needed", hasZeroBits([0xffffffff], 0));
check("zero bits: 4 of 0x0fffffff", hasZeroBits([0x0fffffff], 4) && !hasZeroBits([0x0fffffff], 5));
check("zero bits: 40 across words", hasZeroBits([0, 0x00ffffff], 40) && !hasZeroBits([0, 0x00ffffff], 41));

const token = "1.1765700000.12.M-h89syp_0m2HqA096Df_w";
check("the engine's vector", solve(token) === `${token}.204`);

// A token as the server issues them by default (18 bits), and the time it
// takes here.
const started = Date.now();
const value = solve("1.1765700000.18.M-h89syp_0m2HqA096Df_w");
const digest = createHash("sha256").update(value).digest();
check(`18 bits in ${Date.now() - started} ms (${value})`, digest[0] === 0 && digest[1] === 0 && digest[2] < 0x40);

// What the page does, by the level of the rule and the provider.
const methods = [
  ["pow", "", "pow"],
  ["pow", "turnstile", "pow"],
  ["interactive", "turnstile", "provider"],
  ["interactive", "", "unavailable"],
  ["", "", "pow"],
  ["", "hcaptcha", "provider"]
];
check(
  "the method of each level",
  methods.every(([level, provider, expected]) => method(level, provider) === expected)
);

if (failed) {
  console.log(`${failed} failed`);
  process.exit(1);
}
console.log("All checks passed.");
