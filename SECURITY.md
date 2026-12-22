# Security Policy

Report issues privately via GitHub Security Advisories.

## Split: public vs private

| Public repo | Private / offline |
|-------------|-------------------|
| Library source, demos | `x25519.priv`, `mlkem.sec` |
| `recipient.pub.json` | Full keypair directories |
| Seal JSON (CT, HMAC, eph pub) | Raw shared secrets |
| Cyberloom observations | Signing wallets / seeds |

## Hybrid seal

- **X25519**: real peer encapsulate (ephemeral sender key → recipient static public).
- **ML-KEM-768**: when `liboqs-python` is installed (FIPS 203 algorithm family via liboqs).
- Combined with HKDF-SHA256 over `ss_x25519 || ss_mlkem`.
- This library is **not** a FIPS-validated cryptographic module by itself.

## qurl-pqc

Attaches public seal metadata headers only. Does not disable TLS. Large ML-KEM CT should not be stuffed into headers in production (hash of CT is sent; full CT belongs in body/sidecar).
