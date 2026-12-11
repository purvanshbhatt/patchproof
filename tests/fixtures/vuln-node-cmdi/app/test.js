// Legitimate behavior that the fix must preserve.
const assert = require("assert");

fetch(process.env.PATCHPROOF_BASE_URL + "/greet?name=bob")
  .then((r) => r.text())
  .then((body) => assert.strictEqual(body, "hello bob\n"));
