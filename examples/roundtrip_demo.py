#!/usr/bin/env python3
"""Generate keys, seal, open — private dir local only."""

from pathlib import Path
import json
from cyberloom_pqc import HybridKeypair, hybrid_encapsulate, hybrid_decapsulate, CyberLoom

def main():
    priv = Path("./secrets/keypair")
    pub_path = Path("./public_release/recipient.pub.json")
    kp = HybridKeypair.generate()
    kp.save_private(priv)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.write_text(json.dumps(kp.public_bundle(), indent=2) + "\n")
    print("has_mlkem:", kp.has_mlkem)

    payload = b"cyberloom-observation-v1"
    rec, ss = hybrid_encapsulate(kp.public_bundle(), payload)
    print("seal mode:", rec.mode)
    ok, ss2 = hybrid_decapsulate(kp, rec.to_dict(), payload)
    print("verified:", ok, "shared_match:", ss == ss2)

    loom = CyberLoom(seed=11)
    loom.step(4)
    out = loom.seal_observation(kp.public_bundle(), Path("./public_release/observe"))
    print("observation:", out["observation"])

if __name__ == "__main__":
    main()
