# Voidly PQ Watch — 30-Day Edge Re-Scan ($149, one-time)

**Buy:** https://buy.stripe.com/eVq7sKfoZaEs7W26vxgfu1p
**Stripe:** `plink_1UtTQvAeMXxhZbx2F0dQcEET` · `price_1UtTQoAeMXxhZbx2ydRRZjQg` ($149.00 USD, one-time)

## Why this exists

A passing post-quantum scan is a snapshot, not a promise. Load balancers change,
certificates renew, a vendor quietly flips a group back to classical — and the
dated evidence your customer's security team asked for is suddenly last quarter's.

## What you get

1. Today: `voidly-verify` scans up to 5 of your public hostnames (TLS key exchange
   group, leaf signature algorithm, chain) and returns dated JSON receipts.
2. 30 days later: the same 5 hostnames are scanned again with the same engine.
3. You receive the second dated receipt plus a one-page diff memo (what changed,
   what regressed, what to ask your edge/CDN vendor) that you can forward as-is.

## Price rationale

$149 is roughly 10% of the cost of one stalled enterprise security review that the
receipt unblocks. Free tier remains a single-host public scan at
https://voidly.ai/pq-audit — this buys continuity and a forwardable artifact.

## Guarantee

If the 30-day re-scan has not been delivered within 31 days, refund in full.

## Honest limits

- Scope is the public TLS edge only: key exchange group + signature algorithm.
- A hybrid KEX row does not prove the vendor's internal PKI or signing pipeline is
  post-quantum; the memo states exactly what the scan observed and nothing more.
- No streaming, no "no logs", no unverifiable claims. Cancel/refund by replying to
  the receipt email.
