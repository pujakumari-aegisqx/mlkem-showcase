# Milestone 1 — Environment setup and liboqs baseline

Pinned versions used throughout this project:

| Component | Version | Why this one |
|---|---|---|
| Python | 3.10 or newer (developed on 3.13) | `match`, modern typing; liboqs-python supports 3.x |
| liboqs (C) | **0.16.0** | Paired release for the wrapper below; ML-KEM comes from mlkem-native |
| liboqs-python | **0.16.0.1** | Security maintenance release built for liboqs 0.16.0. Versions 0.10.0–0.16.0 that rely on auto-install should be upgraded |
| CMake | 3.x (developed on 3.28) | liboqs build |
| C compiler | GCC, Clang, or MSVC (Build Tools for Visual Studio) | liboqs build |
| OpenSSL dev headers | 1.1.1 or newer | liboqs uses OpenSSL for SHA-3/AES by default (`OQS_USE_OPENSSL=ON`) |

We build liboqs ourselves rather than letting liboqs-python download it on
first import. That keeps the C library version explicit and reproducible.

---

## Step 1 — System packages

**Ubuntu / Debian**
```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build libssl-dev git python3-pip python3-venv
```

**Fedora**
```bash
sudo dnf install -y gcc gcc-c++ cmake ninja-build openssl-devel git python3-pip
```

**macOS** (Homebrew)
```bash
xcode-select --install
brew install cmake ninja openssl@3 git python@3.13
export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"   # helps CMake find OpenSSL
```

**Windows**
1. Install *Build Tools for Visual Studio* with the **Desktop development with C++** workload (gives MSVC, Windows SDK and CMake).
2. Install Python 3.13 from python.org and Git for Windows.
3. Run every build command below from a **Developer Command Prompt for VS**. (WSL2 with the Ubuntu steps is the simpler alternative.)

## Step 2 — Project and virtual environment

```bash
cd mlkem-lab
git init && git add . && git commit -m "Milestone 1: liboqs baseline"

python3 -m venv .venv
source .venv/bin/activate          # PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Step 3 — Build liboqs 0.16.0 and install the wrapper

**Linux / macOS** (installs to `~/_oqs`, no sudo):
```bash
bash scripts/install_liboqs.sh
# then, as the script prints:
export OQS_INSTALL_PATH="$HOME/_oqs"
export LD_LIBRARY_PATH="$HOME/_oqs/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"      # Linux
export DYLD_LIBRARY_PATH="$HOME/_oqs/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}" # macOS
```
Put the `export` lines at the end of `.venv/bin/activate` so they are set every time.

The script builds only ML-KEM-512/768/1024 (`-DOQS_MINIMAL_BUILD=...`) to save
time. Run `OQS_MINIMAL=0 bash scripts/install_liboqs.sh` for every algorithm.

**Windows (PowerShell)** — no bash needed; the script enters the MSVC environment itself:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\install_liboqs.ps1
# then, in every session that runs the project:
$env:OQS_INSTALL_PATH = "$HOME\_oqs"
$env:PATH = "$HOME\_oqs\bin;$env:PATH"
```
OpenSSL is turned off in the Windows build (`-DOQS_USE_OPENSSL=OFF`), so you do
not need to install it; liboqs uses its own SHA-3 and AES code instead.

**Then the Python wrapper (all platforms):**
```bash
pip install "liboqs-python @ git+https://github.com/open-quantum-safe/liboqs-python.git@0.16.0.1"
pip freeze > requirements.lock
```

## Step 4 — Verify

```bash
python scripts/check_env.py --oqs          # toolchain, packages, enabled ML-KEM sets
python -m pytest -v                        # 115 tests, none skipped once liboqs works
python experiments/e0_mlkem768_baseline.py # the first experiment
```

### Expected output

`check_env.py --oqs` ends with:
```
== liboqs runtime (importing oqs)
   liboqs 0.16.0, liboqs-python 0.16.0.1
   [OK] ML-KEM-512
   [OK] ML-KEM-768
   [OK] ML-KEM-1024

== OK
```

`pytest` ends with `115 passed`. If you see `93 skipped`, liboqs-python is not
importable from the active environment.

`e0_mlkem768_baseline.py` prints the following. Sizes are fixed by FIPS 203; the
fingerprints (`fp=`) are of random public values and **will differ every run**.
```
== E0 baseline: ML-KEM-768 via liboqs 0.16.0 (liboqs-python 0.16.0.1)
   enabled ML-KEM mechanisms: ML-KEM-512, ML-KEM-768, ML-KEM-1024
   FIPS 203 params: k=3 eta1=2 eta2=2 du=10 dv=4 (NIST category 3)
   ek   1184 B  fp=<16 hex chars, random>
   dk   2400 B  (not printed)
   ct   1088 B  fp=<16 hex chars, random>
   ss     32 B  (not printed) match=True

   checks:
     [PASS] sizes_match_fips203
     [PASS] shared_secrets_match
     [PASS] dk_embeds_ek
     [PASS] serialized_dk_roundtrip
     [PASS] encaps_is_randomized
     [PASS] implicit_rejection_no_exception
     [PASS] implicit_rejection_differs
     [PASS] implicit_rejection_deterministic
     [PASS] roundtrips_100_ok

== RESULT: ALL CHECKS PASSED
   summary written to results/e0_baseline_ml-kem-768.json (contains no secrets)
```
The exact liboqs-python version string is whatever the package reports; if it
differs slightly from `0.16.0.1` that is fine as long as the major.minor
matches liboqs (the wrapper warns otherwise).

Try the other sets: `--param ML-KEM-512`, `--param ML-KEM-1024`
(sizes 800/1632/768 and 1568/3168/1568 bytes).

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Importing `oqs` starts cloning and compiling liboqs | liboqs-python could not find a liboqs library, so it auto-installs one. Stop it, set `OQS_INSTALL_PATH` and `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` / `PATH` as in Step 3, and retry. |
| `OSError: liboqs.so: cannot open shared object file` | Library path not set: export `LD_LIBRARY_PATH` (Linux), or run `sudo ldconfig` if you installed to `/usr/local`. |
| macOS: `Library not loaded: @rpath/liboqs...dylib` | Export `DYLD_LIBRARY_PATH="$HOME/_oqs/lib"`. SIP strips this variable from system binaries, so use the venv's `python`, not `/usr/bin/python3`. |
| PowerShell: `Activate.ps1 cannot be loaded because running scripts is disabled` | Run `Set-ExecutionPolicy -Scope Process Bypass` in that window, then activate again. |
| PowerShell: `Visual Studio Build Tools not found` | Install Build Tools for Visual Studio with the *Desktop development with C++* workload, then open a new window. |
| Windows: `Could not load oqs.dll` | `%USERPROFILE%\_oqs\bin` is not on `PATH`, or liboqs was built without `CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=TRUE`. |
| CMake: `Could NOT find OpenSSL` | Install `libssl-dev` / `openssl-devel`, or on macOS set `OPENSSL_ROOT_DIR`. Last resort: add `-DOQS_USE_OPENSSL=OFF`. |
| `UserWarning` about liboqs vs liboqs-python version mismatch | The library and wrapper major.minor differ. Rebuild liboqs at tag `0.16.0`. |
| `ML-KEM-768 is not enabled in this liboqs build` | liboqs was built with a minimal list that excludes it. Rebuild with the script's default list. |
| `ConformanceError: liboqs ... disagrees with FIPS 203` | Your liboqs reports sizes that do not match FIPS 203 Table 3 — most likely a very old build exposing a draft variant. Use 0.16.0. |
| `MechanismNotSupportedError` for `Kyber768` | Intentional. This project accepts only FIPS 203 names. |

## What this milestone does and does not establish

* **Established:** liboqs is installed and reports FIPS 203 sizes; a full KEM
  exchange agrees; keys serialize; decapsulation of a modified ciphertext
  returns a deterministic pseudorandom value (implicit rejection) without
  raising; the wrapper enforces FIPS 203 §7 input checks.
* **Not established yet:** conformance to official test vectors (Milestone 7),
  timing (Milestone 8), or anything about side channels. Passing these tests
  is not evidence of production security.
