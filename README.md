# Cyberloom PQC

**Real hybrid seals** (X25519 peer encapsulate + optional **ML-KEM-768** via liboqs), **PQC qurl**, and **Cyberloom**: lattice automata driving a **four-corner nested Bloch** stack (sphere ⊂ sphere ⊂ sphere).

**License:** CC BY-NC-ND 4.0 · **Security:** [SECURITY.md](SECURITY.md) · **Notice:** [NOTICE](NOTICE)

## Public vs private

```
public repo  →  code, recipient.pub.json, seal.json, observations
private/offline → secrets/keypair/*.priv, mlkem.sec
```

## Install

```bash
pip install -e .
pip install -e ".[mlkem]"   # liboqs-python for ML-KEM-768
pip install -e ".[viz]"     # matplotlib Bloch renders
```

## Hybrid seal (real peer, not self-self demo)

```bash
python -m cyberloom_pqc gen-keypair \
  --priv-dir ./secrets/keypair \
  --public-out ./public_release/recipient.pub.json

echo "blueprint" > /tmp/msg.txt
python -m cyberloom_pqc seal \
  --recipient ./public_release/recipient.pub.json \
  --payload /tmp/msg.txt \
  --out ./public_release/seal.json

python -m cyberloom_pqc open \
  --priv-dir ./secrets/keypair \
  --seal ./public_release/seal.json \
  --payload /tmp/msg.txt
```

## Cyberloom observation

```bash
python -m cyberloom_pqc cyberloom \
  --recipient ./public_release/recipient.pub.json \
  --steps 8 \
  --out-dir ./public_release/observe
```

## Design notes

| Mode | Meaning |
|------|---------|
| `hybrid-x25519-mlkem` | X25519 ECDH + ML-KEM-768 encap; HKDF combine |
| `x25519-only` | Peer X25519 seal when liboqs missing |

Former loom-os `x25519-hkdf-hmac` generated both parties locally (demo only). This repo uses **recipient static public + sender ephemeral** for a real seal.

Copyright (c) 2026 j-mosij.
