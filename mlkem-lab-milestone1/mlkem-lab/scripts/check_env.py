#!/usr/bin/env python3
"""Phase 1 environment check: Python, toolchain, Python packages, liboqs.

    python scripts/check_env.py            # report only, never imports oqs
    python scripts/check_env.py --oqs      # also load liboqs and list ML-KEM

Without --oqs this script never imports `oqs`, because importing it when no
liboqs library is found makes liboqs-python download and build liboqs.
Writes results/environment.json. Exit code 1 if a hard requirement is missing.
"""

from __future__ import annotations

import argparse
import importlib.metadata as md
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIN_PYTHON = (3, 10)
PY_PACKAGES = ["numpy", "pytest", "matplotlib", "cryptography", "psutil", "liboqs-python"]
TOOLS = {"cmake": ["--version"], "ninja": ["--version"], "git": ["--version"],
         "gcc": ["--version"], "clang": ["--version"], "cl": []}
WANTED = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]


def first_line(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        text = (out.stdout or out.stderr).strip()
        return text.splitlines()[0] if text else ""
    except (OSError, subprocess.TimeoutExpired):
        return None


def find_liboqs_library() -> list[str]:
    names = ("liboqs.so", "liboqs.dylib", "oqs.dll")
    dirs = [os.environ.get("OQS_INSTALL_PATH", ""), str(Path.home() / "_oqs"),
            "/usr/local", "/usr", "/opt/homebrew", r"C:\Program Files (x86)\liboqs"]
    hits = []
    for d in filter(None, dirs):
        for sub in ("lib", "lib64", "bin"):
            for n in names:
                if (Path(d) / sub / n).exists():
                    hits.append(str(Path(d) / sub / n))
    return hits


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--oqs", action="store_true", help="import liboqs and list mechanisms")
    args = ap.parse_args()
    report: dict = {"problems": []}

    print("== Python")
    report["python"] = platform.python_version()
    report["platform"] = platform.platform()
    report["machine"] = platform.machine()
    print(f"   {report['python']} on {report['platform']} ({report['machine']})")
    if sys.version_info < MIN_PYTHON:
        report["problems"].append(f"Python >= {'.'.join(map(str, MIN_PYTHON))} required")
    if sys.prefix == sys.base_prefix:
        print("   note: not running inside a virtual environment")

    print("== Toolchain (needed to build liboqs)")
    report["tools"] = {}
    for tool, flag in TOOLS.items():
        path = shutil.which(tool)
        ver = first_line([tool, *flag]) if path and flag else ("found" if path else None)
        report["tools"][tool] = ver
        print(f"   {tool:6s} {ver or '-- not found'}")
    if not report["tools"]["cmake"]:
        report["problems"].append("cmake not found")
    if not any(report["tools"][c] for c in ("gcc", "clang", "cl")):
        report["problems"].append("no C compiler found (gcc, clang or MSVC cl)")

    print("== Python packages")
    report["packages"] = {}
    for pkg in PY_PACKAGES:
        try:
            v = md.version(pkg)
        except md.PackageNotFoundError:
            v = None
        report["packages"][pkg] = v
        print(f"   {pkg:14s} {v or '-- not installed'}")
    for pkg in ("numpy", "pytest", "cryptography", "liboqs-python"):
        if not report["packages"][pkg]:
            report["problems"].append(f"{pkg} not installed (see docs/SETUP.md)")

    print("== liboqs shared library")
    report["liboqs_library_candidates"] = find_liboqs_library()
    for hit in report["liboqs_library_candidates"] or ["-- none found in the usual places"]:
        print(f"   {hit}")

    if args.oqs:
        print("== liboqs runtime (importing oqs)")
        if importlib.util.find_spec("oqs") is None:
            report["problems"].append("liboqs-python not installed")
            print("   -- liboqs-python not installed")
        else:
            import oqs

            enabled = [m for m in oqs.get_enabled_kem_mechanisms() if m.startswith("ML-KEM")]
            report["liboqs"] = oqs.oqs_version()
            report["liboqs_python"] = oqs.oqs_python_version()
            report["enabled_ml_kem"] = enabled
            print(f"   liboqs {report['liboqs']}, liboqs-python {report['liboqs_python']}")
            for m in WANTED:
                ok = m in enabled
                print(f"   [{'OK' if ok else 'MISSING'}] {m}")
                if not ok:
                    report["problems"].append(f"{m} not enabled in liboqs")

    out = ROOT / "results" / "environment.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"\n== {'OK' if not report['problems'] else 'PROBLEMS:'}")
    for prob in report["problems"]:
        print(f"   - {prob}")
    print(f"   report written to {out.relative_to(ROOT)}")
    return 1 if report["problems"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
