# voidly-verify

**Does that endpoint actually negotiate post-quantum key exchange?**

One command, one real TLS 1.3 handshake. No dependencies, no HTTP client library, no trust in a vendor's marketing page — `voidly-verify` drives your own OpenSSL 3.5+ (`openssl s_client`) with the group list pinned to a single hybrid post-quantum group, **`X25519MLKEM768`**, and reports the group OpenSSL says it negotiated.

```console
$ node voidly-verify.mjs voidly.ai github.com cloudflare.com

voidly-verify  (openssl: OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026))

HOST            VERDICT   NEGOTIATED GROUP      NOTE
voidly.ai       PQ        X25519MLKEM768
github.com      NO-PQ     X25519                classic X25519 only
cloudflare.com  PQ        X25519MLKEM768

2/3 negotiated X25519MLKEM768.
```

*Measured 2026-12-28 from a single vantage point. Your result may differ by edge, region, and the client groups you offer.*

## Run it

```console
# straight from GitHub, no install, no dependencies
npx github:EmperorMew/voidly-verify voidly.ai github.com cloudflare.com

# or clone and run
git clone https://github.com/EmperorMew/voidly-verify && cd voidly-verify
node voidly-verify.mjs voidly.ai
```

## Why this exists

"Harvest now, decrypt later" doesn't need your future traffic — it only needs your today's traffic to have been captured on a classic key exchange. Hybrid `X25519MLKEM768` is the deployed standard for closing that gap on the key exchange itself. But "PQ-ready" is a claim, and claims should be checkable by a third party with one command.

Two things this tool deliberately does **not** do:

- It does **not** trust an API. It runs the handshake.
- It does **not** conflate key exchange with signatures. Hybrid KEX protects the session key; **post-quantum signatures (ML-DSA/SLH-DSA) are still essentially undeployed** in public TLS. If a vendor says "fully post-quantum TLS", ask which half.

## How it works

1. `openssl s_client -connect host:443 -servername host -tls1_3 -groups X25519MLKEM768`
2. Parse the negotiated group:
   - hybrid/KEM → `Negotiated TLS1.3 group: X25519MLKEM768`
   - classic ECDH → `Peer Temp Key: X25519, 253 bits`
   - refused → `Negotiated TLS1.3 group: <NULL>` + `alert handshake failure` (alert 40)
3. If the hybrid group was refused, re-probe with `-groups X25519` as a **liveness control** — so `NO-PQ` means "alive but no hybrid", and `DOWN` means "could not reach it at all".

That distinction matters: a server that refuses an unknown group and a server that is simply offline both produce a failed handshake.

## Verdicts

| Verdict | Meaning |
|---|---|
| `PQ` | Hybrid `X25519MLKEM768` negotiated |
| `NO-PQ` | Endpoint is alive (classic `X25519` works) but does not offer the hybrid group |
| `DOWN` | DNS / TCP / timeout — no liveness proof either way |
| `LOCAL-OPENSSL-OLD` | Your local OpenSSL cannot offer `X25519MLKEM768` (needs 3.5+) |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Every probed host negotiated hybrid PQ |
| `1` | At least one host is `NO-PQ` |
| `2` | Usage error / local OpenSSL missing |

Drop it in CI to fail a build when a dependency's edge quietly drops the hybrid group:

```yaml
- run: node voidly-verify.mjs --quiet api.your-service.com
```

## Usage

```console
node voidly-verify.mjs <host> [host...]     # probe :443
node voidly-verify.mjs --port 8443 host     # custom port (or host:8443)
node voidly-verify.mjs --json host          # machine-readable
node voidly-verify.mjs --timeout 6 host     # per-handshake timeout (s)
node voidly-verify.mjs --quiet host         # exit code only
```

Requires Node 18+ and `openssl` on `PATH` at **3.5 or newer** (`openssl version`).

## Limitations — read these

- **Key exchange only.** It does not check certificates, signature algorithms, or whether ML-DSA is offered.
- **One vantage point, one handshake.** CDNs route by edge; a PQ edge in one region does not prove another.
- **Client-side group list is pinned** to exactly one group, which is the point: it removes negotiation ambiguity at the cost of not measuring what a default browser would pick.
- **`NO-PQ` is not a vulnerability report.** It means the hybrid group was not negotiated in this handshake, nothing more.

## Public data

A static scorecard of 82 public endpoints run with the same method: **68 negotiated hybrid PQ, 9 answered X25519 only, 5 could not complete a hybrid-only offer, 0 of 82 presented a post-quantum signature** — with a free re-scan request form:

→ <https://voidly.ai/pq-scorecard>

Built and maintained by [Voidly](https://voidly.ai/pricing?utm_source=voidly-verify-github&utm_campaign=voidly-verify-repo) — a post-quantum desktop VPN (triple-hybrid KEX, 2-hop routing, cancel anytime). The tool is standalone and useful whether or not you ever look at the VPN.

## License

MIT
