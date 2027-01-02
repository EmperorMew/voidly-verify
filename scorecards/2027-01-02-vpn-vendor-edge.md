# Consumer VPN vendor edge PQ TLS readiness — 2027-01-02

Scanned **2027-01-02T11:08:53Z** from a single vantage point with `voidly-verify pq-tls` v1.1.0 (Node v24.15.0, TLS 1.3, client offers X25519MLKEM768 first).

The question this measures is narrow: when a customer lands on the vendor's public web edge, is the **key exchange** post-quantum hybrid, and is the **server certificate signature** still classical (RSA / ECDSA)?

A hybrid KEX covers harvest-now-decrypt-later for the session. It does **not** cover post-Q-Day impersonation — that needs a PQ signature (ML-DSA / SLH-DSA) on the certificate chain. A host that shows `hybrid-kem` + `ecdsa_sha256` has covered exactly one half.

| Host | PQ KEX | Negotiated KEX | Cert signature | Protocol | Cert issuer | Cert valid to |
|---|---|---|---|---|---|---|
| www.hotspotshield.com | no | X25519 | rsa_sha256 | TLSv1.3 | Amazon | Apr  8 23:59:59 2027 GMT |
| surfshark.com | yes | hybrid-kem | ecdsa_sha256 | TLSv1.3 | Google Trust Services | Feb 12 01:25:07 2027 GMT |
| windscribe.com | yes | hybrid-kem | ecdsa_sha256 | TLSv1.3 | Google Trust Services | Feb  7 23:48:26 2027 GMT |
| hide.me | yes | hybrid-kem | ecdsa_sha256 | TLSv1.3 | Google Trust Services | Feb 22 14:01:16 2027 GMT |
| privatevpn.com | yes | hybrid-kem | ecdsa_sha256 | TLSv1.3 | Google Trust Services | Feb  6 01:50:36 2027 GMT |
| protonvpn.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Let's Encrypt | Mar 13 13:13:14 2027 GMT |
| nordvpn.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Sectigo Limited | May  5 23:59:59 2027 GMT |

## Reading

- **www.hotspotshield.com** — `X25519` + `rsa_sha256`: both halves classical on the web edge.
- **surfshark.com, windscribe.com, hide.me, privatevpn.com** — `hybrid-kem` + `ecdsa_sha256`: KEX half covered, authentication half classical.
- **protonvpn.com, nordvpn.com** — `hybrid-kem` + `rsa_sha256`: same split, RSA authentication.

Caveats: single vantage point, single point in time (2027-01-02T11:08:53Z), web edge only — this does not measure the VPN tunnel protocol itself, which is a separate stack. Re-run with:

```bash
node voidly-verify.mjs pq-tls www.hotspotshield.com surfshark.com windscribe.com hide.me privatevpn.com protonvpn.com nordvpn.com --json
```

