# mlkem-lab — a hands-on FIPS 203 ML-KEM laboratory

An educational, from-scratch Python implementation of NIST ML-KEM
(FIPS 203: ML-KEM-512, -768, -1024), tested and benchmarked against
**liboqs** as an independent native reference.

> **Educational code. Not production cryptography.**
> Pure Python is not constant-time and this project never claims otherwise.
> Passing tests shows algorithmic agreement, not side-channel resistance or
> deployment readiness. liboqs itself describes its purpose as prototyping
> and research.

## Status

| Milestone | Content | State |
|---|---|---|
| 1 | Environment, liboqs baseline (E0) | **done — this commit** |
| 2 | Baseline API hardening, serialization, parameter-set checks for all sets | next |
| 3 | Mathematics: R_q, NTT, module arithmetic (notes + code) | |
| 4 | Primitives: SHA-3/SHAKE wrappers, sampling, ByteEncode/Decode, Compress | |
| 5 | K-PKE | |
| 6 | ML-KEM with implicit rejection | |
| 7 | Validation: official ACVP vectors, differential tests vs liboqs | |
| 8 | Benchmarks (E1–E4, E6) | |
| 9 | Client–server demo with HKDF + AES-256-GCM (E7, E8) | |
| 10 | Analysis and technical report | |

## Layout

```
mlkem-lab/
├── src/
│   ├── reference/          liboqs wrapper + FIPS 203 constants and §7 input checks
│   │   ├── params.py         parameter sets, size formulas, length checks
│   │   ├── input_checks.py   encapsulation-key modulus check, decapsulation-key hash check
│   │   └── oqs_kem.py        OqsMlKem: keygen / encaps / decaps via liboqs
│   ├── core/               educational implementation (Milestones 3–6)
│   └── application/        client–server demonstration (Milestone 9)
├── tests/                  pytest; tests marked `liboqs` skip cleanly without it
├── experiments/            one script per experiment, writing to results/
├── results/                JSON/CSV outputs and plots (never secrets)
├── scripts/                check_env.py, install_liboqs.sh
└── docs/                   SETUP.md, STANDARDS.md (and later: math notes, report)
```

## Quick start

Full, platform-specific instructions are in [docs/SETUP.md](docs/SETUP.md).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
bash scripts/install_liboqs.sh                 # builds liboqs 0.16.0 into ~/_oqs
export OQS_INSTALL_PATH=$HOME/_oqs LD_LIBRARY_PATH=$HOME/_oqs/lib
pip install "liboqs-python @ git+https://github.com/open-quantum-safe/liboqs-python.git@0.16.0.1"

python scripts/check_env.py --oqs
python -m pytest -v
python experiments/e0_mlkem768_baseline.py
```

## Using the reference wrapper

```python
from reference.oqs_kem import OqsMlKem, secrets_equal

kem = OqsMlKem("ML-KEM-768")
keys = kem.keygen()                 # receiver
ct, k_sender = kem.encaps(keys.ek)  # sender
k_receiver = kem.decaps(keys.dk, ct)
assert secrets_equal(k_sender, k_receiver)
```

Run from the repo root with `PYTHONPATH=src` (pytest sets this itself).

## Rules this project follows

* FIPS 203 names and behaviour only; round-3 Kyber is never substituted
  ([docs/STANDARDS.md](docs/STANDARDS.md)).
* No hand-written expected values. Official vectors only (Milestone 7).
* Private keys and shared secrets are never printed, logged or written to
  `results/`. Only public values get fingerprints.
* Randomness comes from the OS (liboqs RNG, later `secrets`/`os.urandom`).
  Deterministic paths are named `..._TEST_ONLY`.
* Four claims are kept separate: algorithmic correctness, conformance to
  official vectors, side-channel resistance, and application-level
  authentication. ML-KEM by itself authenticates nobody.
