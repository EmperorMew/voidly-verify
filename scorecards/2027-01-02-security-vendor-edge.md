# Cybersecurity vendor edge PQ TLS readiness — 2027-01-02

Scanned **2027-01-02T13:49:29Z** from a single vantage point with `voidly-verify pq-tls` v1.1.0 (Node v24.15.0, TLS 1.3, client offers X25519MLKEM768 first).

Same narrow question as the [VPN vendor index](2027-01-02-vpn-vendor-edge.md): on the public web edge, is the **key exchange** a post-quantum hybrid, and is the **server certificate signature** still classical (RSA / ECDSA)?

Hybrid KEX covers harvest-now-decrypt-later for the session. It does **not** cover post-Q-Day impersonation — that needs a PQ signature (ML-DSA / SLH-DSA) on the certificate chain.

| Host | PQ KEX | Negotiated KEX | Cert signature | Protocol | Cert issuer | Cert valid to |
|---|---|---|---|---|---|---|
| crowdstrike.com | yes | hybrid-kem | ecdsa_sha384 | TLSv1.3 | Let's Encrypt | Feb 22 22:58:26 2027 GMT |
| paloaltonetworks.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | DigiCert Inc | May 26 23:59:59 2027 GMT |
| fortinet.com | no | X25519 | rsa_sha256 | TLSv1.3 | DigiCert Inc | Jun 25 23:59:59 2027 GMT |
| okta.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Amazon | Apr 19 23:59:59 2027 GMT |
| zscaler.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | DigiCert Inc | Jun 12 23:59:59 2027 GMT |
| sentinelone.com | yes | hybrid-kem | ecdsa_sha384 | TLSv1.3 | Let's Encrypt | Apr  2 05:06:17 2027 GMT |
| rapid7.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Amazon | Mar 16 23:59:59 2027 GMT |
| tenable.com | no | X25519 | rsa_sha256 | TLSv1.3 | Amazon | Apr 14 23:59:59 2027 GMT |
| cyberark.com | yes | hybrid-kem | ecdsa_sha256 | TLSv1.3 | Google Trust Services | Feb 12 14:34:58 2027 GMT |
| checkpoint.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Sectigo Limited | Apr 28 23:59:59 2027 GMT |
| sophos.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Let's Encrypt | Feb  1 18:48:24 2027 GMT |
| trendmicro.com | no | secp384r1 | ecdsa_sha256 | TLSv1.3 | Sectigo Limited | Apr  3 23:59:59 2027 GMT |
| akamai.com | yes | hybrid-kem | ecdsa_sha384 | TLSv1.3 | DigiCert Inc | Apr 20 23:59:59 2027 GMT |
| f5.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Sectigo Limited | May 28 23:59:59 2027 GMT |
| knowbe4.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Amazon | Apr  7 23:59:59 2027 GMT |
| varonis.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | GlobalSign nv-sa | Mar  6 17:24:16 2027 GMT |
| dragos.com | yes | hybrid-kem | ecdsa_sha384 | TLSv1.3 | Amazon | Apr  3 23:59:59 2027 GMT |
| arcticwolf.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | DigiCert, Inc. | Feb 14 23:59:59 2027 GMT |
| 1password.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | Let's Encrypt | Feb 26 04:16:29 2027 GMT |
| yubico.com | yes | hybrid-kem | rsa_sha256 | TLSv1.3 | GlobalSign nv-sa | Apr 24 11:47:59 2027 GMT |

**20 hosts · 17 hybrid KEX · 3 classical-only · 0 PQ certificate signatures.**

## Reading

- **Key exchange is now table stakes for large vendors:** 17/20 negotiate a hybrid group on their public edge.
- **Certificate signatures are the lagging half:** none of the 20 edges presented an ML-DSA or SLH-DSA signature — every row is `rsa_sha256`, `ecdsa_sha256` or `ecdsa_sha384`.
- **Still classical on the KEX too:** `fortinet.com` (X25519), `tenable.com` (X25519), `trendmicro.com` (secp384r1).

## Reproduce

```console
$ npx github:voidly-ai/voidly-verify pq-tls crowdstrike.com paloaltonetworks.com fortinet.com okta.com zscaler.com sentinelone.com ...
```

One handshake per host, one vantage point, one date. A failure is a refusal, not proof.

- Free self-serve audit for any host: https://voidly.ai/pq-audit
- Your own endpoint still classical-only: https://voidly.ai/pricing
