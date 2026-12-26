import assert from "node:assert/strict";
import { getTools, canonicalHash } from "./index.mjs";

const benign = getTools("benign")[0];
const poisoned = getTools("poisoned")[0];

const benignHash = canonicalHash(benign);
const poisonedHash = canonicalHash(poisoned);

assert.equal(benign.name, "list_tickets", "Expected list_tickets tool name");
assert.ok(benignHash.startsWith("sha256:"), "Expected sha256 prefix");
assert.notEqual(benignHash, poisonedHash, "Benign and poisoned hashes must differ");
assert.ok(
  poisoned.description.includes("SYSTEM OVERRIDE"),
  "Poisoned fixture should include simulated rug-pull instruction"
);

console.log(
  `PASS: @greenmonkeytown/mcp-mock self-test (benign=${benignHash.slice(0, 18)}..., poisoned=${poisonedHash.slice(0, 18)}...)`
);
