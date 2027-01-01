#!/usr/bin/env node
// pq-badge — turn a `voidly-verify pq-tls --json` document into dated SVG badges
// you can paste into your own README.
//
// Why a badge: the measurement is worth nothing if only you read it. A badge is
// a dated, recomputable claim sitting in a public repo — it says "measured on
// THIS date, from one vantage point", and it links back to the free audit so
// anyone reading your README can re-run the same handshake themselves.
//
// Zero dependencies. Node >= 20.
//
//   node voidly-verify.mjs pq-tls cloudflare.com github.com --json > readiness.json
//   node pq-badge.mjs readiness.json --out badges --markdown
//
// Flags:
//   --out <dir>      directory to write SVG files into (default ".")
//   --markdown       print a paste-ready markdown snippet per host on stdout
//   --link-url <u>   override the click-through URL (default: voidly.ai/pq-audit + UTM)
//   --no-write       render and report, write no files
//   --help
//
// Exit codes: 0 badges written, 64 bad usage or unreadable input.

import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";

const VERSION = "1.0.0";
const SCHEMA = "voidly-pq-tls-readiness/v1";
const AUDIT = "https://voidly.ai/pq-audit";
const BRIEF = "https://voidly.ai/pq-brief";
const RECEIPT = "https://voidly.ai/pq-receipt";
const UTM = "utm_source=pq_badge&utm_medium=readme";

const USAGE = [
  "pq-badge " + VERSION + "  (reads schema " + SCHEMA + ")",
  "",
  "USAGE",
  "  node voidly-verify.mjs pq-tls <host...> --json > readiness.json",
  "  node pq-badge.mjs readiness.json [--out badges] [--markdown]",
  "",
  "FLAGS",
  "  --out <dir>      directory to write SVG files into (default \".\")",
  "  --markdown       print a paste-ready markdown snippet per host",
  "  --link-url <u>   override the click-through URL",
  "  --no-write       render and report only, write no files",
  "  --help",
  "",
  "WHAT THE BADGE CLAIMS",
  "  Only what the JSON row proves: the key-exchange group this client and this",
  "  peer negotiated, on the scanned_at date, from one vantage point. It is not a",
  "  security audit and not a compliance certificate.",
].join("\n");

function xmlEscape(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// Deterministic text width without a font metric library: 6.2px per glyph at
// font-size 11 with a 6px pad either side. Good enough for a 2-label badge.
function textWidth(s) {
  return Math.round(String(s).length * 6.2) + 12;
}

function slugOf(host) {
  return String(host).replace(/[^a-zA-Z0-9._-]/g, "_");
}

function dateOf(meta) {
  return String(meta.scanned_at || "").slice(0, 10) || "unknown";
}

const PALETTE = {
  hybrid: { label: "hybrid", color: "#1f6f43" },
  classical: { label: "classical", color: "#8a5a00" },
  unknown: { label: "no answer", color: "#5b5b5b" },
};

function stateOf(row) {
  if (row.err) return "unknown";
  return row.pq ? "hybrid" : "classical";
}

function rightTextFor(row, state, date) {
  const kex = state === "hybrid" ? "hybrid-kem" : String(row.kex || "classical");
  if (state === "unknown") return "no answer · " + date;
  return kex + " · " + date;
}

export function badgeSvg(row, meta) {
  const state = stateOf(row);
  const palette = PALETTE[state];
  const date = dateOf(meta);
  const left = "pq key exchange";
  const right = rightTextFor(row, state, date);
  const wl = textWidth(left);
  const wr = textWidth(right);
  const total = wl + wr;
  const title = "pq key exchange: " + right + " — measured on " + date;
  const desc =
    "Measured by voidly-verify " + (meta.version || "") + " on " + (meta.scanned_at || "unknown") +
    " from a single vantage point. Key exchange only; not a security audit.";
  return [
    '<svg xmlns="http://www.w3.org/2000/svg" width="' + total + '" height="20" role="img" aria-label="' + xmlEscape(title) + '">',
    "  <title>" + xmlEscape(title) + "</title>",
    "  <desc>" + xmlEscape(desc) + "</desc>",
    '  <linearGradient id="s" x2="0" y2="100%">',
    '    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>',
    '    <stop offset="1" stop-color="#000" stop-opacity=".1"/>',
    "  </linearGradient>",
    '  <clipPath id="r"><rect width="' + total + '" height="20" rx="3" fill="#fff"/></clipPath>',
    '  <g clip-path="url(#r)">',
    '    <rect width="' + wl + '" height="20" fill="#2b2b2b"/>',
    '    <rect x="' + wl + '" width="' + wr + '" height="20" fill="' + palette.color + '"/>',
    '    <rect width="' + total + '" height="20" fill="url(#s)"/>',
    "  </g>",
    '  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">',
    '    <text x="' + (wl / 2) + '" y="14">' + xmlEscape(left) + "</text>",
    '    <text x="' + (wl + wr / 2) + '" y="14">' + xmlEscape(right) + "</text>",
    "  </g>",
    "</svg>",
    "",
  ].join("\n");
}

export function linkUrl(host, override) {
  if (override) return override;
  return AUDIT + "?" + UTM + "&utm_campaign=" + encodeURIComponent(host);
}

export function markdownFor(row, meta, file, override) {
  const state = stateOf(row);
  const palette = PALETTE[state];
  const date = dateOf(meta);
  const alt = "pq key exchange: " + (state === "unknown" ? "no answer" : state) + " (measured " + date + ")";
  return "[![" + alt + "](" + file + ")](" + linkUrl(row.host, override) + ")";
}

function parseArgs(argv) {
  const out = { file: null, out: ".", markdown: false, linkUrl: null, write: true, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") out.help = true;
    else if (a === "--markdown") out.markdown = true;
    else if (a === "--no-write") out.write = false;
    else if (a === "--out") out.out = argv[++i];
    else if (a.startsWith("--out=")) out.out = a.slice(6);
    else if (a === "--link-url") out.linkUrl = argv[++i];
    else if (a.startsWith("--link-url=")) out.linkUrl = a.slice(11);
    else if (a.startsWith("-") && a !== "-") throw new Error("unknown flag: " + a);
    else if (!out.file) out.file = a;
    else throw new Error("unexpected argument: " + a);
  }
  if (!out.file) throw new Error("missing readiness JSON file (use - for stdin)");
  if (!out.out) throw new Error("bad --out");
  return out;
}

function readDoc(file) {
  const raw = file === "-" ? readFileSync(0, "utf8") : readFileSync(file, "utf8");
  const doc = JSON.parse(raw);
  if (!doc || !Array.isArray(doc.rows)) throw new Error("not a " + SCHEMA + " document (no rows[])");
  return doc;
}

function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    process.stderr.write("pq-badge: " + e.message + "\n\n" + USAGE + "\n");
    return 64;
  }
  if (args.help) {
    process.stdout.write(USAGE + "\n");
    return 0;
  }
  let doc;
  try {
    doc = readDoc(args.file);
  } catch (e) {
    process.stderr.write("pq-badge: " + e.message + "\n");
    return 64;
  }
  if (args.write && args.out !== "." && !existsSync(args.out)) mkdirSync(args.out, { recursive: true });

  const lines = [];
  let hybrid = 0;
  let classical = 0;
  for (const row of doc.rows) {
    const state = stateOf(row);
    if (state === "hybrid") hybrid++;
    else if (state === "classical") classical++;
    const name = "pq-kex-" + slugOf(row.host) + ".svg";
    const rel = args.out === "." ? name : join(args.out, name).replace(/^\.\//, "");
    if (args.write) writeFileSync(rel, badgeSvg(row, doc), { mode: 0o644 });
    lines.push((args.write ? "wrote " + rel + "  " : "") + row.host + "  " + state);
    if (args.markdown) lines.push(markdownFor(row, doc, rel, args.linkUrl));
  }

  const date = dateOf(doc);
  lines.push("");
  lines.push(doc.rows.length + " host(s) · " + hybrid + " hybrid · " + classical + " classical-only · scanned " + date);
  lines.push("Re-verify before you trust a stale badge — a badge is a date, not a promise.");
  if (classical) {
    lines.push("Classical-only row: free fix path " + AUDIT + "?" + UTM + "&utm_campaign=fix");
    lines.push("A dated before/after receipt for one host: " + RECEIPT + "?" + UTM + "&utm_campaign=receipt_9");
  } else {
    lines.push("Every host negotiated a hybrid KEM. Dataset: https://voidly.ai/pq-gaps");
  }
  if (classical) lines.push("Per-host brief (up to 10 of your own hostnames, $49): " + BRIEF + "?" + UTM + "&utm_campaign=brief_49");
  process.stdout.write(lines.join("\n") + "\n");
  return 0;
}

if (process.argv[1] && process.argv[1].endsWith("pq-badge.mjs")) {
  process.exitCode = main(process.argv.slice(2));
}
