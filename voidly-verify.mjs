#!/usr/bin/env node
// voidly-verify — one TLS 1.3 handshake per host, one vantage point, one date.
//
// Zero install, zero dependencies, Node >= 20 (OpenSSL 3.5 offers X25519MLKEM768
// by default, so a plain TLS 1.3 handshake already asks the post-quantum question).
//
//   curl -sS https://voidly.ai/voidly-verify.mjs | node --input-type=module - pq-tls github.com
//
// Schema: voidly-pq-tls-readiness/v1  (same dataset as https://voidly.ai/pq-gaps)
//
// What it answers, honestly:
//   * negotiated key exchange group — ECDH name (X25519, prime256v1, ...) means
//     classical-only; an empty ephemeral key means the peer chose a KEM (hybrid).
//   * TLS protocol version, cipher suite.
//   * certificate signature algorithm (parsed from the DER, not guessed),
//     issuer, expiry and days remaining.
//   * a handshake that fails is a refusal, not proof of a broken stack — a load
//     balancer, WAF or client-IP policy can sit in front of the peer.
//
// Exit codes: 0 = every host negotiated hybrid, 2 = at least one classical-only,
//             3 = at least one handshake failed, 64 = bad usage.

import tls from "node:tls";
import net from "node:net";
import process from "node:process";

const SCHEMA = "voidly-pq-tls-readiness/v1";
const VERSION = "1.4.0";
const DATASET = "https://voidly.ai/pq-gaps";
const UTM = "utm_source=voidly_verify_cli&utm_medium=terminal";
const FIX_URL = "https://voidly.ai/pq-brief?" + UTM + "&utm_campaign=brief_49";
const RECEIPT_URL = "https://voidly.ai/pq-receipt?" + UTM + "&utm_campaign=receipt_9";
const AUDIT_URL = "https://voidly.ai/pq-audit?" + UTM + "&utm_campaign=free_audit";
const WATCH_URL = "https://buy.stripe.com/eVq7sKfoZaEs7W26vxgfu1p?utm_source=voidly_verify_cli&utm_medium=terminal&utm_campaign=pq_watch_149";
const CONSULTANT_URL = "https://buy.stripe.com/4gM4gy2CddQE4JQaLNgfu1s";
const SOLO_URL = "https://buy.stripe.com/fZueVc6St7sgb8eaLNgfu1t?utm_source=voidly_verify_cli&utm_medium=terminal&utm_campaign=pq_watch_solo_19";

const USAGE = [
  "voidly-verify " + VERSION + "  schema " + SCHEMA,
  "",
  "USAGE",
  "  voidly-verify pq-tls <host> [host...] [--json] [--markdown] [--report] [--port 443] [--timeout 8000]",
  "  voidly-verify --help",
  "",
  "EXAMPLES",
  "  curl -sS https://voidly.ai/voidly-verify.mjs | node --input-type=module - pq-tls github.com",
  "  curl -sS https://voidly.ai/voidly-verify.mjs > voidly-verify.mjs",
  "  node voidly-verify.mjs pq-tls example.com mail.example.com --json > readiness.json",
  "",
  "FLAGS",
  "  --json            machine-readable voidly-pq-tls-readiness/v1 document on stdout",
  "  --markdown        paste-ready ticket for a GitHub issue, Jira comment or Slack thread",
  "  --report          table plus the dated continuity line: a 30-day re-scan of up to",
  "                    5 of your own hostnames with a one-page diff memo ($149 one-time)",
  "  --port <n>        TCP port (default 443)",
  "  --timeout <ms>    per-host handshake timeout (default 8000)",
  "  --no-color        plain output (also honoured via NO_COLOR=1)",
  "",
  "WHAT COUNTS AS POST-QUANTUM HERE",
  "  Node's TLS stack offers X25519MLKEM768 first. If the peer picks it, the",
  "  socket has no ECDH ephemeral key at all and the row is marked pq=true.",
  "  If the peer picks a classical group, the ephemeral key is reported by name",
  "  and the row is pq=false (classical-only). The exact hybrid group name is",
  "  not exposed by Node's API, so the row reports kex=\"hybrid-kem\".",
  "",
  "LIMITS — read these before you quote a row",
  "  * one handshake per host, one vantage point, one date. Networks differ.",
  "  * a failed handshake is a refusal from this client, not a verdict on the peer.",
  "  * the Paradox line is one comparison, not a certification: a hybrid key",
  "    exchange protects the session key, while a classical certificate",
  "    signature is a separate exposure (a forged cert, not a broken handshake).",
  "",
  "The dated public dataset: " + DATASET,
  "A per-host brief (up to 10 of your own hostnames, $49): " + FIX_URL,
  "A 30-day re-scan of up to 5 hostnames with a diff memo ($149): " + WATCH_URL,
].join("\n");

// ---- DER helpers: read the certificate's own signature algorithm ------------
function derElement(buf, off) {
  if (off + 2 > buf.length) throw new Error("der: truncated");
  const tag = buf[off];
  let len = buf[off + 1];
  let p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error("der: bad length");
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[p + i];
    p += n;
  }
  return { tag: tag, start: p, end: p + len, next: p + len };
}

function oidToString(bytes) {
  if (!bytes.length) return "";
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let acc = 0;
  for (let i = 1; i < bytes.length; i++) {
    acc = (acc << 7) | (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      parts.push(acc);
      acc = 0;
    }
  }
  return parts.join(".");
}

const SIG_OIDS = {
  "1.2.840.113549.1.1.10": "rsaPSS",
  "1.2.840.113549.1.1.11": "rsa_sha256",
  "1.2.840.113549.1.1.12": "rsa_sha384",
  "1.2.840.113549.1.1.13": "rsa_sha512",
  "1.2.840.10045.4.3.2": "ecdsa_sha256",
  "1.2.840.10045.4.3.3": "ecdsa_sha384",
  "1.2.840.10045.4.3.4": "ecdsa_sha512",
  "1.3.101.112": "ed25519",
  "1.3.101.113": "ed448",
};

// Post-quantum signature algorithms Node does not name yet. ML-DSA and SLH-DSA
// live under 2.16.840.1.101.3.4.3.*, Falcon under 1.3.9999.*; a peer that
// presents one of those is NOT classical and must never be counted as a paradox.
function isPqSig(name) {
  if (!name) return false;
  if (/ml-?dsa|slh-?dsa|falcon|dilithium|sphincs/i.test(name)) return true;
  if (/^2\.16\.840\.1\.101\.3\.4\.3\./.test(name)) return true;
  if (/^1\.3\.9999\./.test(name)) return true;
  return false;
}

function certSigAlg(raw) {
  try {
    const cert = derElement(raw, 0);
    const tbs = derElement(raw, cert.start);
    const algId = derElement(raw, tbs.next);
    const oidEl = derElement(raw, algId.start);
    const oid = oidToString(raw.subarray(oidEl.start, oidEl.end));
    return SIG_OIDS[oid] || oid;
  } catch (e) {
    return null;
  }
}

// ---- one handshake ---------------------------------------------------------
function probe(host, opts) {
  return new Promise(function (resolve) {
    let settled = false;
    let sock = null;
    const done = function (row) {
      if (settled) return;
      settled = true;
      try { if (sock) sock.destroy(); } catch (e) {}
      resolve(row);
    };
    const hostname = host.replace(/^\[|\]$/g, "");
    try {
      sock = tls.connect({
        host: hostname,
        port: opts.port,
        servername: net.isIP(hostname) ? undefined : hostname,
        minVersion: "TLSv1.3",
        ALPNProtocols: ["http/1.1"],
        rejectUnauthorized: true,
      });
    } catch (e) {
      return done(baseRow(host, null, e.code || e.message));
    }
    sock.setTimeout(opts.timeout, function () {
      done(baseRow(host, null, "ETIMEDOUT"));
    });
    sock.on("error", function (e) {
      done(baseRow(host, null, e.code || e.message));
    });
    sock.on("secureConnect", function () {
      try {
        const eph = sock.getEphemeralKeyInfo() || {};
        const cert = sock.getPeerCertificate() || {};
        const raw = cert.raw ? new Uint8Array(cert.raw) : null;
        // A classical ECDH ephemeral key means the peer chose a classical group.
        const classical = eph && eph.type === "ECDH";
        const row = baseRow(host, {
          pq: !classical,
          kex: classical ? String(eph.name || "ecdh") : "hybrid-kem",
          sig: raw ? certSigAlg(raw) : null,
          protocol: sock.getProtocol(),
          cipher: (sock.getCipher() || {}).name || null,
          issuer: cert.issuer ? (cert.issuer.O || cert.issuer.CN || null) : null,
          subject: cert.subject ? (cert.subject.CN || null) : null,
          valid_to: cert.valid_to || null,
          days_to_expiry: daysUntil(cert.valid_to),
        }, null);
        done(row);
      } catch (e) {
        done(baseRow(host, null, e.code || e.message));
      }
    });
  });
}

function daysUntil(dateStr) {
  if (!dateStr) return null;
  const t = Date.parse(dateStr);
  if (isNaN(t)) return null;
  return Math.floor((t - Date.now()) / 86400000);
}

function baseRow(host, data, err) {
  const d = data || {};
  return {
    host: host,
    pq: d.pq === undefined ? null : d.pq,
    kex: d.kex || null,
    sig: d.sig || null,
    protocol: d.protocol || null,
    cipher: d.cipher || null,
    issuer: d.issuer || null,
    subject: d.subject || null,
    valid_to: d.valid_to || null,
    days_to_expiry: d.days_to_expiry === undefined ? null : d.days_to_expiry,
    err: err || null,
  };
}

// ---- rendering -------------------------------------------------------------
const USE_COLOR = process.stdout.isTTY && !process.env.NO_COLOR;

function paint(code, s) {
  return USE_COLOR ? "\u001b[" + code + "m" + s + "\u001b[0m" : s;
}

function pad(s, n) {
  const str = String(s === null || s === undefined ? "-" : s);
  return str.length >= n ? str : str + " ".repeat(n - str.length);
}

function verdictOf(r) {
  if (r.err) return "handshake-failed";
  return r.pq ? "hybrid" : "classical-only";
}

function renderTable(rows, meta) {
  const head = ["HOST", "TLS", "KEX", "PQ", "CERT SIG", "ISSUER", "EXP(D)", "VERDICT"];
  const widths = [0, 0, 0, 0, 0, 0, 0, 0];
  const cells = rows.map(function (r) {
    const v = verdictOf(r);
    const row = [
      r.host,
      r.protocol || "-",
      r.kex || "-",
      r.err ? "-" : (r.pq ? "yes" : "no"),
      r.sig || "-",
      r.issuer || "-",
      r.days_to_expiry === null ? "-" : String(r.days_to_expiry),
      r.err ? v + " (" + r.err + ")" : v,
    ];
    row.forEach(function (c, i) { widths[i] = Math.max(widths[i], String(c).length); });
    return row;
  });
  head.forEach(function (h, i) { widths[i] = Math.max(widths[i], h.length); });

  const lines = [];
  lines.push(head.map(function (h, i) { return pad(h, widths[i]); }).join("  "));
  cells.forEach(function (row, ri) {
    const r = rows[ri];
    const v = verdictOf(r);
    const line = row.map(function (c, i) {
      const s = pad(c, widths[i]);
      if (i === 7) {
        if (v === "hybrid") return paint("32", s);
        if (v === "classical-only") return paint("31", s);
        return paint("33", s);
      }
      return s;
    }).join("  ");
    lines.push(line);
  });

  const hybrid = rows.filter(function (r) { return !r.err && r.pq; }).length;
  const classical = rows.filter(function (r) { return !r.err && !r.pq; }).length;
  const failed = rows.filter(function (r) { return r.err; }).length;
  lines.push("");
  lines.push(rows.length + " host" + (rows.length === 1 ? "" : "s") + " \u00b7 " +
    hybrid + " hybrid \u00b7 " + classical + " classical-only \u00b7 " + failed + " failed" +
    " \u00b7 scanned " + meta.scanned_at + " \u00b7 node " + meta.node + " \u00b7 schema " + SCHEMA);
  lines.push("One handshake per host, one vantage point, one date. A failure is a refusal, not proof.");
  lines.push("Dated public dataset: " + DATASET + " \u00b7 per-host brief: " + FIX_URL);
  lines.push("A scan is a snapshot. PQ Watch re-scans up to 5 of your hostnames 30 days later and sends the dated diff memo, $149 one-time (refund if the re-scan is missed): " + WATCH_URL);
  lines.push("Watching one client for a consultant or MSP: PQ Watch Consultant, $49/mo (founding 5, locked 12 months), monthly cited brief + CLI run: " + CONSULTANT_URL);
  lines.push("Watching your own endpoints monthly instead of a one-time re-scan: PQ Watch Solo, $19/mo (up to 3 hostnames, dated monthly diff brief, cancel anytime): " + SOLO_URL);
  if (classical > 0) {
    lines.push("Classical-only peer found (" + classical + " host" + (classical === 1 ? "" : "s") + "). Fix path \u2014 dated baseline plus a ranked three-step plan, $29 one-time: " +
      "https://voidly.ai/pq-fix?utm_source=voidly-verify&utm_medium=cli&utm_campaign=shield29#shield");
    lines.push("  free audit: " + AUDIT_URL + " \u00b7 dated $9 receipt, no account: " + RECEIPT_URL + " \u00b7 paste-ready ticket: add --markdown");
  }
  // The P-256 Paradox: hybrid key exchange, classical certificate signature.
  // This is the one thing the free row does not explain by itself, and it is
  // the exact line the procurement form does not ask about.
  const paradoxRows = rows.filter(function (r) {
    return !r.err && r.pq && r.sig && !isPqSig(r.sig);
  });
  if (paradoxRows.length > 0) {
    const sigs = [];
    paradoxRows.forEach(function (r) { if (sigs.indexOf(r.sig) === -1) sigs.push(r.sig); });
    lines.push("Paradox: " + paradoxRows.length + " of " + hybrid + " hybrid host" + (hybrid === 1 ? "" : "s") +
      (paradoxRows.length === 1 ? " still signs" : " still sign") +
      " the certificate classically (" + sigs.join(", ") + ") \u2014 the session key is post-quantum, the certificate is not." +
      " What that does and does not expose, plus the ranked fix, $29 one-time: " +
      "https://voidly.ai/pq-fix?utm_source=voidly-verify&utm_medium=cli&utm_campaign=hybrid_classical_sig#shield");
  }
  return lines.join("\n");
}

// ---- paste-ready ticket: the artefact people actually send to a colleague ------
function renderMarkdown(rows, meta) {
  const classical = rows.filter(function (r) { return !r.err && !r.pq; }).length;
  const hybrid = rows.filter(function (r) { return !r.err && r.pq; }).length;
  const failed = rows.filter(function (r) { return r.err; }).length;
  const out = [];
  out.push("### Post-quantum TLS readiness \u2014 " + hybrid + " hybrid, " + classical + " classical-only, " + failed + " failed");
  out.push("");
  out.push("| Host | Verdict | Key exchange | Cert signature | Cert expires |");
  out.push("| --- | --- | --- | --- | --- |");
  rows.forEach(function (r) {
    if (r.err) { out.push("| " + r.host + " | handshake failed | \u2014 | \u2014 | \u2014 |"); return; }
    out.push("| " + r.host + " | " + (r.pq ? "hybrid" : "classical-only") + " | " + r.kex + " | " +
      (r.sig || "unknown") + " | " + (r.valid_to || "unknown") + " |");
  });
  out.push("");
  out.push("Scanned " + meta.scanned_at + " by voidly-verify " + meta.version + " (schema " + meta.schema + ").");
  out.push("One TLS 1.3 handshake per host, one vantage point, one date. A failure is a refusal, not proof.");
  const paradoxRows = rows.filter(function (r) { return !r.err && r.pq && r.sig && !isPqSig(r.sig); });
  if (paradoxRows.length > 0) {
    const sigs = [];
    paradoxRows.forEach(function (r) { if (sigs.indexOf(r.sig) === -1) sigs.push(r.sig); });
    out.push("");
    out.push("Paradox: " + paradoxRows.length + " of " + hybrid + " hybrid host" + (hybrid === 1 ? "" : "s") +
      (paradoxRows.length === 1 ? " still signs" : " still sign") +
      " the certificate classically (" + sigs.join(", ") + ") \u2014 the session key is post-quantum, the certificate is not.");
  }
  out.push("");
  if (classical > 0) {
    out.push("Still classical-only. One handshake, one vantage point, one date, so treat this row as a signal and not a verdict on the whole stack.");
    out.push("- Free audit and fix path (no signup): " + AUDIT_URL);
    out.push("- Dated PQ Deadline Receipt, $9, no account and no email: " + RECEIPT_URL);
  } else if (failed > 0) {
    out.push("No classical-only host answered. " + failed + " handshake" + (failed === 1 ? "" : "s") +
      " failed from this vantage point \u2014 a refusal, not proof. Dated public dataset: " + DATASET);
  } else {
    out.push("Every host negotiated a hybrid KEM. Dated public dataset: " + DATASET);
  }
  return out.join("\n");
}

// ---- --report: the table plus the one continuity offer, nothing else --------
function renderReport(rows, meta) {
  const table = renderTable(rows, meta);
  const hybrid = rows.filter(function (r) { return !r.err && r.pq; }).length;
  const classical = rows.filter(function (r) { return !r.err && !r.pq; }).length;
  const out = [table, ""];
  out.push("VOIDLY PQ WATCH \u2014 30-day edge re-scan, $149 one-time");
  out.push("  Today: up to 5 of your own public hostnames scanned with this same engine.");
  out.push("  Day 30: the same 5 hostnames scanned again, plus a one-page diff memo.");
  out.push("  Refund in full if the 30-day re-scan is not delivered within 31 days.");
  out.push("  Scope is the public TLS edge only: key exchange group and leaf signature algorithm.");
  out.push("  Buy: " + WATCH_URL);
  out.push("  Consultant/MSP watching one client domain: PQ Watch Consultant, $49/mo (founding 5, locked 12 months): " + CONSULTANT_URL);
  if (classical === 0 && hybrid > 0) {
    out.push("  Every host answered hybrid today \u2014 that is a snapshot. A load balancer,");
    out.push("  a certificate renewal or a vendor flip can change it before your next review.");
  }
  return out.join("\n");
}

// ---- args ------------------------------------------------------------------
function parseArgs(argv) {
  const out = { cmd: null, hosts: [], json: false, markdown: false, report: false, port: 443, timeout: 8000, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") out.help = true;
    else if (a === "--version" || a === "-v") out.version = true;
    else if (a === "--json") out.json = true;
    else if (a === "--markdown") out.markdown = true;
    else if (a === "--report") out.report = true;
    else if (a === "--no-color") process.env.NO_COLOR = "1";
    else if (a === "--port") out.port = Number(argv[++i]);
    else if (a.startsWith("--port=")) out.port = Number(a.slice(7));
    else if (a === "--timeout") out.timeout = Number(argv[++i]);
    else if (a.startsWith("--timeout=")) out.timeout = Number(a.slice(10));
    else if (a.startsWith("-")) throw new Error("unknown flag: " + a);
    else if (!out.cmd) out.cmd = a;
    else out.hosts.push(a);
  }
  if (!Number.isFinite(out.port) || out.port < 1 || out.port > 65535) throw new Error("bad --port");
  if (!Number.isFinite(out.timeout) || out.timeout < 500) throw new Error("bad --timeout");
  return out;
}

async function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    process.stderr.write("voidly-verify: " + e.message + "\n\n" + USAGE + "\n");
    return 64;
  }
  if (args.version) {
    process.stdout.write(VERSION + "\n");
    return 0;
  }
  if (args.help || !args.cmd) {
    process.stdout.write(USAGE + "\n");
    return args.help ? 0 : 64;
  }
  if (args.cmd !== "pq-tls") {
    process.stderr.write("voidly-verify: unknown command '" + args.cmd + "'\n\n" + USAGE + "\n");
    return 64;
  }
  const hosts = args.hosts.map(function (h) { return h.replace(/^https?:\/\//, "").replace(/\/.*$/, ""); });
  if (!hosts.length) {
    process.stderr.write("voidly-verify: pq-tls needs at least one host\n\n" + USAGE + "\n");
    return 64;
  }

  const opts = { port: args.port, timeout: args.timeout };
  const rows = [];
  const POOL = 4;
  let next = 0;
  async function worker() {
    while (next < hosts.length) {
      const i = next++;
      rows[i] = await probe(hosts[i], opts);
    }
  }
  const workers = [];
  for (let i = 0; i < Math.min(POOL, hosts.length); i++) workers.push(worker());
  await Promise.all(workers);

  const meta = {
    schema: SCHEMA,
    tool: "voidly-verify",
    version: VERSION,
    scanned_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    node: process.version,
    port: opts.port,
    vantage: "single-host, single-vantage",
  };

  if (args.json) {
    process.stdout.write(JSON.stringify(Object.assign({}, meta, { rows: rows }), null, 2) + "\n");
  } else if (args.markdown) {
    process.stdout.write(renderMarkdown(rows, meta) + "\n");
  } else if (args.report) {
    process.stdout.write(renderReport(rows, meta) + "\n");
  } else {
    process.stdout.write(renderTable(rows, meta) + "\n");
  }

  if (rows.some(function (r) { return r.err; })) return 3;
  if (rows.some(function (r) { return !r.pq; })) return 2;
  return 0;
}

const code = await main(process.argv.slice(2));
process.exitCode = code;
