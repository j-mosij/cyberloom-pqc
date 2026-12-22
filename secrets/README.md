# PRIVATE KEY MATERIAL — DO NOT COMMIT

This directory is gitignored.

```bash
python -m cyberloom_pqc gen-keypair --priv-dir ./secrets/keypair --public-out ./public_release/recipient.pub.json
```

- `secrets/keypair/x25519.priv` — private
- `secrets/keypair/mlkem.sec` — private (if liboqs)
- Publish only `public_release/recipient.pub.json`

Recommended: keep a **private** GitHub repo (or offline volume) for `secrets/`; keep this public repo free of priv keys.
