// Run the actual wasm-bindgen Node module against the published-wheel vectors.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { verify_log_json } = require(path.resolve(process.argv[2]));
const testKey = Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString("hex");

for (const version of ["0.5.0", "0.5.1"]) {
  const read = name => fs.readFileSync(
    path.join(__dirname, "../tests/compatibility", version, name), "utf8"
  );
  const log = read("case.ndjson");
  const receipt = read("case.receipt.json");
  const pub = read("public.hex").trim();
  const manifest = read("case.manifest.json");
  const check = (expected, ...args) => {
    const result = JSON.parse(verify_log_json(...args));
    assert.equal(result.exit_code, expected, version + " " + result.summary);
    if (expected === 0) {
      assert.equal(result.record_count, 3);
      assert.equal(result.last_hash, JSON.parse(receipt).payload.final_hash);
    }
  };
  check(0, log, receipt, pub);
  check(0, log, receipt, pub, manifest, testKey);
  check(1, log.replace("hello", "changed"), receipt, pub);
  const altered = JSON.parse(manifest);
  altered.payload.records += 1;
  check(1, log, undefined, undefined, JSON.stringify(altered), testKey);
  check(2, log.split("\n").slice(0, 2).join("\n") + "\n");
  check(3, log, receipt);
  console.log("Verified WASM compatibility with", version);
}
