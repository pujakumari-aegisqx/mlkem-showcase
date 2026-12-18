#!/usr/bin/env python3
"""E0 - ML-KEM-768 reference baseline through liboqs (Milestone 1).

Runs one complete KEM exchange plus the baseline properties every later
milestone relies on, and writes a secret-free JSON summary to results/.

    python experiments/e0_mlkem768_baseline.py [--param ML-KEM-768] [--trials 100]

Exit code 0 means every check passed.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from reference.input_checks import split_decapsulation_key  # noqa: E402
from reference.oqs_kem import (  # noqa: E402
    OqsMlKem,
    public_fingerprint,
    runtime_versions,
    secrets_equal,
)


def flip_bit(data: bytes, byte_index: int, bit: int = 0) -> bytes:
    out = bytearray(data)
    out[byte_index] ^= 1 << bit
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--param", default="ML-KEM-768")
    ap.add_argument("--trials", type=int, default=100, help="round trips to repeat")
    args = ap.parse_args()

    checks: dict[str, bool] = {}
    kem = OqsMlKem(args.param)
    p = kem.params
    versions = runtime_versions()

    print(f"== E0 baseline: {p.name} via liboqs {versions['liboqs']} "
          f"(liboqs-python {versions['liboqs_python']})")
    print(f"   enabled ML-KEM mechanisms: {', '.join(kem.enabled_ml_kem())}")
    print(f"   FIPS 203 params: k={p.k} eta1={p.eta1} eta2={p.eta2} du={p.du} dv={p.dv} "
          f"(NIST category {p.nist_category})")

    # 1. One full exchange ---------------------------------------------------
    keys = kem.keygen()  # receiver ("server")
    ct, ss_sender = kem.encaps(keys.ek)  # sender ("client")
    ss_receiver = kem.decaps(keys.dk, ct)  # receiver

    checks["sizes_match_fips203"] = (
        len(keys.ek), len(keys.dk), len(ct), len(ss_sender)
    ) == (p.ek_bytes, p.dk_bytes, p.ct_bytes, p.ss_bytes)
    checks["shared_secrets_match"] = secrets_equal(ss_sender, ss_receiver)

    print(f"   ek  {len(keys.ek):5d} B  fp={public_fingerprint(keys.ek)}")
    print(f"   dk  {len(keys.dk):5d} B  (not printed)")
    print(f"   ct  {len(ct):5d} B  fp={public_fingerprint(ct)}")
    print(f"   ss  {len(ss_sender):5d} B  (not printed) match={checks['shared_secrets_match']}")

    # 2. dk embeds ek and H(ek) exactly as FIPS 203 Algorithm 16 lays it out
    layout = split_decapsulation_key(p, keys.dk)
    checks["dk_embeds_ek"] = keys.dk[layout["ek"]] == keys.ek

    # 3. Serialization: a fresh liboqs object rebuilt from dk bytes decaps
    kem_reloaded = OqsMlKem(args.param)
    checks["serialized_dk_roundtrip"] = secrets_equal(
        kem_reloaded.decaps(bytes(bytearray(keys.dk)), ct), ss_sender
    )

    # 4. Fresh randomness: two encapsulations to the same ek differ
    ct2, ss2 = kem.encaps(keys.ek)
    checks["encaps_is_randomized"] = ct2 != ct and not secrets_equal(ss2, ss_sender)

    # 5. Implicit rejection: a modified ciphertext gives a different 32-byte
    #    secret, raises nothing, and is deterministic in (dk, c).
    bad_ct = flip_bit(ct, byte_index=0)
    rej1 = kem.decaps(keys.dk, bad_ct)
    rej2 = kem.decaps(keys.dk, bad_ct)
    checks["implicit_rejection_no_exception"] = len(rej1) == p.ss_bytes
    checks["implicit_rejection_differs"] = not secrets_equal(rej1, ss_sender)
    checks["implicit_rejection_deterministic"] = secrets_equal(rej1, rej2)

    # 6. Repeated round trips (correctness over many fresh keys, not a benchmark)
    failures = 0
    for _ in range(args.trials):
        kp = kem.keygen()
        c, s = kem.encaps(kp.ek)
        failures += not secrets_equal(s, kem.decaps(kp.dk, c))
    checks[f"roundtrips_{args.trials}_ok"] = failures == 0

    # Report -----------------------------------------------------------------
    print("\n   checks:")
    for name, ok in checks.items():
        print(f"     [{'PASS' if ok else 'FAIL'}] {name}")
    all_ok = all(checks.values())
    print(f"\n== RESULT: {'ALL CHECKS PASSED' if all_ok else 'FAILURES PRESENT'}")

    summary = {
        "experiment": "E0",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "parameter_set": p.name,
        "versions": versions,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "sizes_bytes": {"ek": len(keys.ek), "dk": len(keys.dk), "ct": len(ct), "ss": len(ss_sender)},
        "public_fingerprints": {"ek": public_fingerprint(keys.ek), "ct": public_fingerprint(ct)},
        "trials": args.trials,
        "roundtrip_failures": failures,
        "checks": checks,
        "all_passed": all_ok,
    }
    out = ROOT / "results" / f"e0_baseline_{p.name.lower()}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"   summary written to {out.relative_to(ROOT)} (contains no secrets)")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
