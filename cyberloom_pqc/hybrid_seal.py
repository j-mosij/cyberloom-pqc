"""
Real hybrid seal: X25519 (elliptic) + ML-KEM-768 (FIPS 203 / liboqs when present).

Public: X25519 public, ML-KEM public, encaps ciphertext + attestation metadata.
Private (never commit): X25519 private, ML-KEM secret, shared secret after decap.

Combined: HKDF-SHA256( ss_x25519 || ss_mlkem_or_empty , info="cyberloom-hybrid-v1" )
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

try:
    import oqs  # type: ignore
except ImportError:
    oqs = None

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as e:
    raise ImportError(
        "cryptography is required for real X25519 seals: pip install cryptography"
    ) from e


KEM_ALG = "ML-KEM-768"
INFO = b"cyberloom-hybrid-v1"


def _hkdf(ikm: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=INFO).derive(ikm)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class HybridKeypair:
    x25519_private: X25519PrivateKey
    x25519_public_raw: bytes
    mlkem_public: Optional[bytes] = None
    mlkem_secret: Optional[bytes] = None
    kem_alg: str = KEM_ALG
    has_mlkem: bool = False

    @classmethod
    def generate(cls, kem_alg: str = KEM_ALG) -> "HybridKeypair":
        priv = X25519PrivateKey.generate()
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        ml_pub = ml_sec = None
        has = False
        if oqs is not None and kem_alg in oqs.get_enabled_kem_mechanisms():
            with oqs.KeyEncapsulation(kem_alg) as kem:
                ml_pub = kem.generate_keypair()
                ml_sec = kem.export_secret_key()
            has = True
        return cls(
            x25519_private=priv,
            x25519_public_raw=pub_raw,
            mlkem_public=ml_pub,
            mlkem_secret=ml_sec,
            kem_alg=kem_alg,
            has_mlkem=has,
        )

    def public_bundle(self) -> Dict[str, Any]:
        return {
            "curve": "X25519",
            "x25519_public_hex": self.x25519_public_raw.hex(),
            "kem_alg": self.kem_alg,
            "mlkem_public_hex": self.mlkem_public.hex() if self.mlkem_public else None,
            "has_mlkem": self.has_mlkem,
        }

    def save_private(self, directory: Path) -> Path:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        x_raw = self.x25519_private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        (directory / "x25519.priv").write_bytes(x_raw)
        (directory / "x25519.pub").write_bytes(self.x25519_public_raw)
        if self.mlkem_secret is not None and self.mlkem_public is not None:
            (directory / "mlkem.sec").write_bytes(self.mlkem_secret)
            (directory / "mlkem.pub").write_bytes(self.mlkem_public)
        meta = {"kem_alg": self.kem_alg, "has_mlkem": self.has_mlkem, "warning": "PRIVATE — do not commit"}
        (directory / "keypair.meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        return directory

    @classmethod
    def load_private(cls, directory: Path) -> "HybridKeypair":
        directory = Path(directory)
        x_raw = (directory / "x25519.priv").read_bytes()
        pub = (directory / "x25519.pub").read_bytes()
        priv = X25519PrivateKey.from_private_bytes(x_raw)
        meta_path = directory / "keypair.meta.json"
        kem_alg = KEM_ALG
        if meta_path.exists():
            kem_alg = json.loads(meta_path.read_text()).get("kem_alg", KEM_ALG)
        ml_pub = ml_sec = None
        has = False
        if (directory / "mlkem.sec").exists():
            ml_sec = (directory / "mlkem.sec").read_bytes()
            ml_pub = (directory / "mlkem.pub").read_bytes()
            has = True
        return cls(
            x25519_private=priv,
            x25519_public_raw=pub,
            mlkem_public=ml_pub,
            mlkem_secret=ml_sec,
            kem_alg=kem_alg,
            has_mlkem=has,
        )


@dataclass
class SealRecord:
    mode: str
    kem_alg: str
    x25519_ephemeral_public_hex: str
    mlkem_ciphertext_hex: Optional[str]
    payload_sha256: str
    hmac_sha256: str
    has_mlkem: bool
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "kem_alg": self.kem_alg,
            "x25519_ephemeral_public_hex": self.x25519_ephemeral_public_hex,
            "mlkem_ciphertext_hex": self.mlkem_ciphertext_hex,
            "payload_sha256": self.payload_sha256,
            "hmac_sha256": self.hmac_sha256,
            "has_mlkem": self.has_mlkem,
            "note": self.note,
        }

    def write(self, path: Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return path


def hybrid_encapsulate(
    recipient_public: Dict[str, Any],
    payload: bytes,
) -> Tuple[SealRecord, bytes]:
    peer_x = bytes.fromhex(recipient_public["x25519_public_hex"])
    peer_pub = X25519PublicKey.from_public_bytes(peer_x)

    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ss_x = eph.exchange(peer_pub)

    ss_ml = b""
    ct_hex = None
    has_ml = False
    kem_alg = recipient_public.get("kem_alg", KEM_ALG)
    ml_pub_hex = recipient_public.get("mlkem_public_hex")
    if (
        oqs is not None
        and ml_pub_hex
        and recipient_public.get("has_mlkem")
        and kem_alg in oqs.get_enabled_kem_mechanisms()
    ):
        ml_pub = bytes.fromhex(ml_pub_hex)
        with oqs.KeyEncapsulation(kem_alg) as kem:
            ciphertext, ss_ml = kem.encap_secret(ml_pub)
        ct_hex = ciphertext.hex()
        has_ml = True
        mode = "hybrid-x25519-mlkem"
        note = "FIPS 203 ML-KEM path via liboqs + X25519"
    else:
        mode = "x25519-only"
        note = "ML-KEM unavailable — X25519 peer seal only; install liboqs-python for hybrid"

    shared = _hkdf(ss_x + (ss_ml if ss_ml else b""))
    digest = _sha256(payload)
    tag = hmac.new(shared, payload, hashlib.sha256).hexdigest()

    record = SealRecord(
        mode=mode,
        kem_alg=kem_alg,
        x25519_ephemeral_public_hex=eph_pub.hex(),
        mlkem_ciphertext_hex=ct_hex,
        payload_sha256=digest,
        hmac_sha256=tag,
        has_mlkem=has_ml,
        note=note,
    )
    return record, shared


def hybrid_decapsulate(
    keypair: HybridKeypair,
    record: Dict[str, Any],
    payload: bytes,
) -> Tuple[bool, bytes]:
    eph_pub = bytes.fromhex(record["x25519_ephemeral_public_hex"])
    peer = X25519PublicKey.from_public_bytes(eph_pub)
    ss_x = keypair.x25519_private.exchange(peer)

    ss_ml = b""
    if (
        record.get("has_mlkem")
        and record.get("mlkem_ciphertext_hex")
        and keypair.has_mlkem
        and keypair.mlkem_secret is not None
        and oqs is not None
    ):
        ct = bytes.fromhex(record["mlkem_ciphertext_hex"])
        with oqs.KeyEncapsulation(keypair.kem_alg, keypair.mlkem_secret) as kem:
            ss_ml = kem.decap_secret(ct)

    shared = _hkdf(ss_x + (ss_ml if ss_ml else b""))
    tag = hmac.new(shared, payload, hashlib.sha256).hexdigest()
    ok = hmac.compare_digest(tag, record.get("hmac_sha256", ""))
    ok = ok and _sha256(payload) == record.get("payload_sha256", "")
    return ok, shared
