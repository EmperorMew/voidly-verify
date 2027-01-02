# voidly-verify

**Ask a TLS endpoint one question: did the key exchange we just negotiated use a post-quantum hybrid?**

One real TLS 1.3 handshake per host. No API to trust, no dashboard, no dependency, no install step. Node's TLS stack offers `X25519MLKEM768` first; if the peer picks it, the socket has no classical ECDH ephemeral key at all and the row reads `hybrid`. If the peer picks `X25519` or `prime256v1`, the row reads `classical-only`.

```console
$ npx github:voidly-ai/voidly-verify pq-tls voidly.ai github.com cloudflare.com

HOST            TLS      KEX         PQ   CERT SIG      ISSUER                 EXP(D)  VERDICT
voidly.ai       TLSv1.3  hybrid-kem  yes  ecdsa_sha384  Google Trust Services  59      hybrid
github.com      TLSv1.3  X25519      no   ecdsa_sha384  Let's Encrypt          89      classical-only
cloudflare.com  TLSv1.3  hybrid-kem  yes  ecdsa_sha256  Google Trust Services  35      hybrid

3 hosts · 2 hybrid · 1 classical-only · 0 failed · scanned 2026-12-28T15:14:31Z · node v25.4.0 · schema voidly-pq-tls-readiness/v1
One handshake per host, one vantage point, one date. A failure is a refusal, not proof.
Dated public dataset: https://voidly.ai/pq-gaps · per-host brief: https://voidly.ai/pq-brief
```

*Measured 2026-12-28 from one vantage point. Edges, regions and offered group lists differ, so your row may differ.*

**After the row, if it needs a record:** free audit at https://voidly.ai/pq-audit · dated $9 receipt · $29 Shield baseline · **$19/mo PQ Watch Solo** (monthly re-scan of up to 3 of your own hostnames) · $49/mo Consultant (client work) · $149 one-time re-scan. Every rung is one handshake from one vantage point, refunded if a re-scan is missed.

## Run it

```console
# no install — the same bytes served at voidly.ai
curl -sS https://voidly.ai/voidly-verify.mjs | node --input-type=module - pq-tls github.com

# or from this repo
npx github:voidly-ai/voidly-verify pq-tls voidly.ai github.com cloudflare.com

# machine-readable
node voidly-verify.mjs pq-tls example.com mail.example.com --json > readiness.json
```

Flags: `--json`, `--port <n>` (default 443), `--timeout <ms>` (default 8000), `--no-color` (or `NO_COLOR=1`).

Exit codes: `0` every host negotiated a hybrid KEM · `2` at least one classical-only · `3` at least one failed handshake · `64` usage.

**Runtime note:** the hybrid group has to be *offered* by your client. Node 24+ bundles OpenSSL 3.5, which offers `X25519MLKEM768` by default. On an older runtime the client never asks, every row reads `classical-only`, and that is a fact about your laptop — not about the server. Check with `node -p "process.versions.openssl"`.

## Use it in CI

```yaml
- uses: voidly-ai/voidly-verify@v1
  with:
    hosts: cloudflare.com github.com
    fail-on-classical: 'false'
```

The action sets `hybrid`, `classical` and `failed` outputs, writes the table into the job summary, and (with `fail-on-classical: 'true'`) fails the step if any endpoint stops negotiating the hybrid group.

## What the columns mean

| Column | Meaning |
|---|---|
| `TLS` | Protocol version of the handshake |
| `KEX` | Negotiated group: `hybrid-kem`, or the classical group name reported by the peer (`X25519`, `prime256v1`, …) |
| `PQ` | `yes` when the negotiated group was a hybrid KEM |
| `CERT SIG` | Signature algorithm the peer presented (`ecdsa_sha256`, `rsa_sha384`, …) — reported, **not judged** |
| `ISSUER` / `EXP(D)` | Certificate issuer and days to expiry, straight from the presented chain |
| `VERDICT` | `hybrid`, `classical-only`, or `failed` |

The exact hybrid group name is not exposed by Node's TLS API, so the row says `hybrid-kem` rather than guessing between `X25519MLKEM768` and anything else.

## Limits — read these before you quote a row

- **One handshake per host, one vantage point, one date.** A CDN edge, a region, or an offered-group list can change the answer. This is a probe, not a survey.
- **A failed handshake is a refusal from this client, not a verdict on the peer.** Timeouts, DNS and local network problems land in the same bucket.
- **Key exchange is one half of the problem.** Hybrid KEX protects the session key against harvest-now-decrypt-later. Post-quantum *signatures* (ML-DSA, SLH-DSA) are still rare in public TLS — the `CERT SIG` column is there so you can see that for yourself instead of taking a vendor's word for "post-quantum TLS".
- **No trust in any API.** The handshake runs in your process against the real endpoint.

## The dated dataset

Every host on this list was probed the same way and published with the date it was scanned:

- Free instant audit of any host, no email: https://voidly.ai/pq-audit?utm_source=github&utm_medium=repo&utm_campaign=voidly-verify
- Dataset: https://voidly.ai/pq-gaps?utm_source=github&utm_medium=repo&utm_campaign=voidly-verify
- Scorecard (82 endpoints, dated): https://voidly.ai/pq-scorecard?utm_source=github&utm_medium=repo&utm_campaign=voidly-verify
- A per-host brief, up to 10 of your own hostnames: https://voidly.ai/pq-brief?utm_source=github&utm_medium=repo&utm_campaign=voidly-verify
- **Voidly PQ Watch, $149 one-time:** up to 5 of your own hostnames re-scanned 30 days later, with a one-page diff memo. Refund in full if the re-scan is missed: https://buy.stripe.com/eVq7sKfoZaEs7W26vxgfu1p?utm_source=github&utm_medium=repo&utm_campaign=pq_watch_149
- Voidly's own VPN (post-quantum desktop client, 2-hop routing, cancel anytime): https://voidly.ai/pricing?utm_source=github&utm_medium=repo&utm_campaign=voidly-verify#vpn
- **First month of Voidly VPN Pro is $1** with code `PROOF1` at checkout, then $12/mo. 14-day full refund on the first payment, cancel anytime: https://voidly.ai/pricing?utm_source=github&utm_medium=repo&utm_campaign=proof1#vpn

`voidly-verify.mjs` in this repo is byte-identical to https://voidly.ai/voidly-verify.mjs. CI compares the SHA-256 on every run and fails if the two drift (`scripts/drift.mjs`).

## Watch the edge, don't just sample it

A scan is a snapshot. Load balancers change, certificates renew, and a vendor can quietly
flip a group back to classical after the date on your receipt. `--report` prints the table
plus the continuity line, and Voidly PQ Watch ($149 one-time) re-scans up to 5 of your own
hostnames 30 days later with the same engine and sends a one-page diff memo — refund in full
if the 30-day re-scan is not delivered within 31 days.

```sh
node voidly-verify.mjs pq-tls yourdomain.com api.yourdomain.com --report
```

Scope stays honest: public TLS edge only (key exchange group + leaf signature algorithm).
A hybrid KEX row does not prove the vendor's internal PKI or signing pipeline is post-quantum.

## Put a dated badge in your README

A scan you keep to yourself persuades nobody. `pq-badge.mjs` turns a `--json` run into an
SVG badge that states the key-exchange group and the day it was measured, from one
vantage point, and links to the free audit so anyone reading your repo can re-run the
same handshake.

```sh
node voidly-verify.mjs pq-tls yourdomain.com --json > readiness.json
node pq-badge.mjs readiness.json --out badges --markdown
```

Paste the printed snippet:

```md
[![pq key exchange: hybrid (measured 2027-01-01)](badges/pq-kex-yourdomain.com.svg)](https://voidly.ai/pq-audit?utm_source=pq_badge&utm_medium=readme&utm_campaign=yourdomain.com)
```

A badge is a date, not a promise — and not a certificate. Re-run it when your certificate
or your vendor changes, and delete the badge if the row stops being true.

## License

MIT — AI Analytics LLC. Probe whatever you like.

## Watching one client (consultant / MSP lane)

If you run PQ reviews for clients, the $149 one-time re-scan is per engagement. The
monthly lane is **PQ Watch Consultant — $49/mo** (founding 5, locked 12 months, then
$99/mo): one client domain kept current with a dated monthly brief citing the Atlas
record, the `voidly-verify` run behind it, and the same refund-on-miss rule.

Buy: https://buy.stripe.com/4gM4gy2CddQE4JQaLNgfu1s (`plink_1UtUMVAeMXxhZbx2NMrTtPF1`,
`price_1UtUMTAeMXxhZbx2qs1YOkgN`, $49.00 USD/month). Checkout asks for the client
domain, then redirects to https://voidly.ai/pq-audit?consultant=1.

Scope stays the public TLS edge only: key exchange group and leaf signature algorithm.
A hybrid KEX row does not prove a vendor's internal PKI is post-quantum.

## Watching your own endpoints monthly (solo lane)

The $149 PQ Watch is a one-time 30-day re-scan. If you want the same dated brief every
month for your own endpoints, the monthly lane is **PQ Watch Solo — $19/mo**: up to 3
hostnames re-scanned monthly, a dated diff brief citing the Atlas record and the
`voidly-verify` run behind it, refunded for any month not delivered, cancel anytime via
the Stripe Billing Portal link in the receipt email.

Buy: https://buy.stripe.com/fZueVc6St7sgb8eaLNgfu1t (`plink_1UtVMPAeMXxhZbx2Um0xN3gD`,
`price_1UtVMMAeMXxhZbx2Hd0zIoOy`, $19.00 USD/month). Checkout asks for the primary domain
to watch, then redirects to https://voidly.ai/pq-audit?watch=solo.
