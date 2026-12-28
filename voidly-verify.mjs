#!/usr/bin/env node
/**
 * voidly-verify — does this endpoint actually negotiate post-quantum key exchange?
 *
 * Zero dependencies. Drives your local OpenSSL 3.5+ (via `openssl s_client`) to make a
 * REAL TLS 1.3 handshake restricted to the hybrid group X25519MLKEM768, then reads the
 * group OpenSSL reports it negotiated.
 *
 *   PQ      -> "Negotiated TLS1.3 group: X25519MLKEM768"
 *   NO-PQ   -> handshake failure / "<NULL>"  (server does not offer the hybrid group)
 *   DOWN    -> TCP connect failed (we also try a plain X25519 handshake to tell
 *              "no PQ" apart from "unreachable")
 *
 * MIT licensed. Public scorecard of 82 endpoints: https://voidly.ai/pq-scorecard
 *
 * Usage:
 *   voidly-verify voidly.ai github.com
 *   voidly-verify --json cloudflare.com
 *   voidly-verify --port 8443 host.internal
 *   voidly-verify --timeout 6 --quiet a.com b.com
 */

import { spawnSync } from 'node:child_process';

const HYBRID = 'X25519MLKEM768';
const CLASSIC = 'X25519';

/**
 * OpenSSL reports the negotiated group in two different places:
 *   hybrid/KEM  -> "Negotiated TLS1.3 group: X25519MLKEM768"
 *   classic ECDH -> "Peer Temp Key: X25519, 253 bits"
 * A refused group prints "Negotiated TLS1.3 group: <NULL>" plus alert 40.
 */
function parseGroup(text) {
  const g1 = /Negotiated TLS1\.3 group:\s*([A-Za-z0-9_\-]+)/i.exec(text);
  if (g1 && !/^<null>$/i.test(g1[1])) return g1[1];
  const g2 = /(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_\-]+)/i.exec(text);
  return g2 ? g2[1] : null;
}

function parseArgs(argv) {
  const out = { hosts: [], json: false, timeout: 8, port: 443, quiet: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') out.json = true;
    else if (a === '--quiet' || a === '-q') out.quiet = true;
    else if (a === '--help' || a === '-h') out.help = true;
    else if (a === '--timeout' || a === '-t') out.timeout = Number(argv[++i]) || out.timeout;
    else if (a === '--port' || a === '-p') out.port = Number(argv[++i]) || out.port;
    else if (a.startsWith('-')) throw new Error(`unknown flag: ${a}`);
    else out.hosts.push(a);
  }
  return out;
}

function opensslVersion() {
  const r = spawnSync('openssl', ['version'], { encoding: 'utf8' });
  if (r.error) return null;
  const m = /^OpenSSL\s+(\d+)\.(\d+)\.(\d+)/.exec((r.stdout || '').trim());
  if (!m) return { raw: (r.stdout || '').trim(), major: 0, minor: 0 };
  return { raw: (r.stdout || '').trim(), major: +m[1], minor: +m[2], patch: +m[3] };
}

/** One TLS 1.3 handshake pinned to a single named group. */
function handshake(host, port, group, timeout) {
  const args = [
    's_client', '-connect', `${host}:${port}`, '-servername', host,
    '-tls1_3', '-groups', group,
  ];
  const r = spawnSync('openssl', args, {
    input: '\n',
    encoding: 'utf8',
    timeout: timeout * 1000,
    maxBuffer: 1 << 20,
  });
  const text = `${r.stdout || ''}\n${r.stderr || ''}`;
  if (r.error && r.error.code === 'ETIMEDOUT') {
    return { ok: false, kind: 'timeout', group: null, text };
  }
  const negotiated = parseGroup(text);
  const cipherM = /Cipher is\s+([A-Za-z0-9_()]+)/i.exec(text);
  const cipher = cipherM ? cipherM[1] : null;
  const handshakeEstablished = !!cipher && !/^\(none\)$/i.test(cipher);
  const alert = /alert handshake failure|alert number 40/i.test(text);
  const noShared = /no shared cipher|no suitable signature|no ciphers available/i.test(text);
  const unknownGroup = /unknown group|invalid.*group|failed to set.*group/i.test(text);
  const refused = /Connection refused/i.test(text);
  const unres = /Could not resolve|Name or service not known|nodename/i.test(text);
  const netDown = /connect:errno|Connection timed out|Network is unreachable/i.test(text);

  if (unknownGroup) return { ok: false, kind: 'local-openssl-unsupported', group: null, text };
  if (unres) return { ok: false, kind: 'dns', group: null, text };
  if (refused) return { ok: false, kind: 'refused', group: null, text };
  if (netDown) return { ok: false, kind: 'unreachable', group: null, text };
  if (handshakeEstablished && negotiated) return { ok: true, kind: 'negotiated', group: negotiated, text };
  if (alert || noShared) return { ok: false, kind: 'no-shared-group', group: null, text };
  return { ok: false, kind: 'unknown-failure', group: null, text };
}

function classify(host, port, timeout) {
  const pq = handshake(host, port, HYBRID, timeout);
  if (pq.ok && pq.group && pq.group.toUpperCase().includes('MLKEM')) {
    return { host, port, verdict: 'PQ', negotiated: pq.group };
  }
  if (pq.kind === 'local-openssl-unsupported') {
    return { host, port, verdict: 'LOCAL-OPENSSL-OLD', negotiated: null, note: 'your openssl cannot offer X25519MLKEM768 (need 3.5+)' };
  }
  if (pq.kind === 'dns' || pq.kind === 'refused' || pq.kind === 'unreachable' || pq.kind === 'timeout') {
    return { host, port, verdict: 'DOWN', negotiated: null, note: pq.kind };
  }
  // Hybrid was refused: is the endpoint alive at all on a classic group?
  const base = handshake(host, port, CLASSIC, timeout);
  if (base.ok) {
    return { host, port, verdict: 'NO-PQ', negotiated: base.group, note: `classic ${base.group} only` };
  }
  return { host, port, verdict: 'DOWN', negotiated: null, note: `hybrid refused (${pq.kind}); classic probe also failed (${base.kind})` };
}

function main() {
  let opts;
  try { opts = parseArgs(process.argv.slice(2)); } catch (e) {
    console.error(`voidly-verify: ${e.message}`);
    process.exit(2);
  }
  if (opts.help || opts.hosts.length === 0) {
    console.log('voidly-verify — real TLS 1.3 hybrid-PQ handshake probe (zero deps, needs OpenSSL 3.5+)\n');
    console.log('  voidly-verify <host> [host...]        probe host:443');
    console.log('  voidly-verify --port 8443 <host>      custom port');
    console.log('  voidly-verify --json <host>           machine-readable');
    console.log('  voidly-verify --timeout 6 <host>      per-handshake timeout (s)');
    console.log('\nGroups tested: X25519MLKEM768 (hybrid PQ) with X25519 as the liveness control.');
    console.log('Exit: 0 = all PQ, 1 = at least one NO-PQ, 2 = usage / infra error.');
    process.exit(opts.help ? 0 : 2);
  }

  const v = opensslVersion();
  if (!v) {
    console.error('voidly-verify: `openssl` not found on PATH. Install OpenSSL 3.5+ (macOS: brew install openssl@3).');
    process.exit(2);
  }

  const results = opts.hosts.map((h) => {
    const m = /^([^:]+):(\d+)$/.exec(h);
    const host = m ? m[1] : h;
    const port = m ? Number(m[2]) : opts.port;
    return classify(host, port, opts.timeout);
  });

  if (opts.json) {
    console.log(JSON.stringify({ tool: 'voidly-verify', openssl: v.raw, hybrid_group: HYBRID, checked_at: new Date().toISOString(), results }, null, 2));
  } else if (!opts.quiet) {
    console.log(`voidly-verify  (openssl: ${v.raw})\n`);
    const w = Math.max(12, ...results.map((r) => r.host.length)) + 2;
    console.log(`${'HOST'.padEnd(w)}${'VERDICT'.padEnd(10)}${'NEGOTIATED GROUP'.padEnd(22)}NOTE`);
    for (const r of results) {
      console.log(`${r.host.padEnd(w)}${r.verdict.padEnd(10)}${String(r.negotiated || '-').padEnd(22)}${r.note || ''}`);
    }
    const pq = results.filter((r) => r.verdict === 'PQ').length;
    console.log(`\n${pq}/${results.length} negotiated ${HYBRID}.`);
    console.log('Public scorecard of 82 endpoints + free re-scan: https://voidly.ai/pq-scorecard');
    console.log('Post-quantum desktop VPN (triple-hybrid KEX, 2-hop): https://voidly.ai/pricing?utm_source=voidly-verify-cli&utm_campaign=github');
  }

  const anyNoPq = results.some((r) => r.verdict === 'NO-PQ');
  process.exit(anyNoPq ? 1 : 0);
}

main();
