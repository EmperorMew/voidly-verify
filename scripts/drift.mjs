// Drift guard: voidly-verify.mjs in this repo must stay byte-identical to the
// file served at https://voidly.ai/voidly-verify.mjs. Fails the run if they differ.
//
//   node scripts/drift.mjs
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const LIVE = "https://voidly.ai/voidly-verify.mjs";
const here = dirname(fileURLToPath(import.meta.url));
const localPath = join(here, "..", "voidly-verify.mjs");

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

const local = readFileSync(localPath);
const res = await fetch(LIVE, { headers: { "cache-control": "no-cache" } });
if (!res.ok) {
  console.error(`drift: ${LIVE} answered HTTP ${res.status}`);
  process.exit(1);
}
const live = Buffer.from(await res.arrayBuffer());

const a = sha256(local);
const b = sha256(live);
console.log(`local  ${a}  ${local.length} bytes`);
console.log(`live   ${b}  ${live.length} bytes  (${LIVE})`);
if (a !== b) {
  console.error("drift: repo copy and live copy differ");
  process.exit(1);
}
console.log("ok: repo copy is byte-identical to the live copy");
