# Voidly PQ Watch Consultant — $49/mo (founding 5, locked 12 months)

**Buy:** https://buy.stripe.com/4gM4gy2CddQE4JQaLNgfu1s
**Stripe:** `plink_1UtUMVAeMXxhZbx2NMrTtPF1` · `price_1UtUMTAeMXxhZbx2qs1YOkgN` ($49.00 USD/month) · `prod_VvL2JFQey2oLKf`
**Checkout:** required custom field `domain` (client domain to watch) -> redirect https://voidly.ai/pq-audit?consultant=1

## Who it is for
An MSP, vCISO or independent consultant who runs post-quantum readiness reviews for clients.

## What $49/mo buys (founding 5 seats, price locked 12 months; then $99/mo)
1. One client domain kept current: monthly dated brief citing the Atlas record plus the `voidly-verify` run behind it.
2. Re-run of the same engine each month so a silent regression (CDN flip, cert renewal, group downgrade) is caught before the client's next review.
3. The same refund-on-miss rule: if a month's brief is not delivered, that month is refunded.

## Free lane (no email gate)
One instant scan per domain at https://voidly.ai/pq-audit, plus `npx voidly-verify pq-tls <host> --report` for a paste-ready ticket.

## Honest limits
- Scope is the public TLS edge only: key exchange group + leaf signature algorithm.
- A hybrid KEX row does not prove the vendor's internal PKI or signing pipeline is post-quantum.
- One domain per seat; no claim of continuous monitoring beyond the monthly scan.
- Cancel anytime via the Stripe Billing Portal link in the receipt email.
