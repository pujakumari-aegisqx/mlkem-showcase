"""liboqs-backed ML-KEM: the independent reference baseline.

This is a thin wrapper, not an implementation. All lattice arithmetic happens
inside liboqs (which uses mlkem-native for ML-KEM). The wrapper adds:

* FIPS 203 parameter names only, cross-checked against liboqs' own lengths;
* FIPS 203 §7 input checks (input_checks.py) before every native call;
* key material kept out of repr() and logs;
* constant-time comparison for shared secrets;
* a clearly labelled, test-only deterministic key generation path.

Security note: liboqs states it is intended for prototyping and research.
Passing these tests says the wrapper and liboqs agree with FIPS 203 sizes and
behave as a KEM; it is not a claim of production security.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
from dataclasses import dataclass, field
from types import ModuleType

from .input_checks import check_decapsulation_inputs, check_encapsulation_key
from .params import MlKemParams, get_params, require_bytes


class LiboqsUnavailableError(RuntimeError):
    """liboqs-python is not installed or liboqs could not be loaded."""


class ConformanceError(RuntimeError):
    """liboqs reports sizes or properties that disagree with FIPS 203."""


def oqs_installed() -> bool:
    """True if the `oqs` package is importable. Does not import it.

    Importing `oqs` when no liboqs shared library can be found makes
    liboqs-python download and build liboqs itself, so callers that only want
    to know whether it is present should use this instead of importing.
    """
    return importlib.util.find_spec("oqs") is not None


def load_oqs() -> ModuleType:
    if not oqs_installed():
        raise LiboqsUnavailableError(
            "liboqs-python is not installed; see docs/SETUP.md (Step 3)"
        )
    import oqs  # noqa: PLC0415 - deliberate lazy import

    return oqs


@dataclass(frozen=True)
class KeyPair:
    """An ML-KEM key pair. dk is excluded from repr so it never reaches logs."""

    ek: bytes
    dk: bytes = field(repr=False)


def public_fingerprint(data: bytes) -> str:
    """Short SHA3-256 fingerprint for *public* values (ek, ciphertext) only.

    Never call this on dk or a shared secret: even a hash prefix of a secret
    is information you have no reason to print.
    """
    return hashlib.sha3_256(data).hexdigest()[:16]


def secrets_equal(a: bytes, b: bytes) -> bool:
    """Constant-time equality for shared secrets (hmac.compare_digest)."""
    return hmac.compare_digest(a, b)


class OqsMlKem:
    """ML-KEM-512/768/1024 via liboqs, with FIPS 203 checks at the boundary."""

    def __init__(self, name: str = "ML-KEM-768", *, check_inputs: bool = True) -> None:
        self.params: MlKemParams = get_params(name)
        self.name = name
        self.check_inputs = check_inputs
        self._oqs = load_oqs()
        if not self._oqs.is_kem_enabled(name):
            raise LiboqsUnavailableError(
                f"{name} is not enabled in this liboqs build; enabled ML-KEM "
                f"mechanisms: {self.enabled_ml_kem()}"
            )
        self.details = self._read_details()
        self._verify_against_fips203()

    # -- introspection -----------------------------------------------------
    def enabled_ml_kem(self) -> list[str]:
        return [m for m in self._oqs.get_enabled_kem_mechanisms() if m.startswith("ML-KEM")]

    def _read_details(self) -> dict:
        with self._oqs.KeyEncapsulation(self.name) as kem:
            return dict(kem.details)

    def _verify_against_fips203(self) -> None:
        p, d = self.params, self.details
        expected = {
            "length_public_key": p.ek_bytes,
            "length_secret_key": p.dk_bytes,
            "length_ciphertext": p.ct_bytes,
            "length_shared_secret": p.ss_bytes,
            "claimed_nist_level": p.nist_category,
            "is_ind_cca": True,
        }
        wrong = {key: (d.get(key), want) for key, want in expected.items() if d.get(key) != want}
        if wrong:
            raise ConformanceError(f"liboqs {self.name} disagrees with FIPS 203: {wrong}")

    # -- KEM operations ----------------------------------------------------
    def keygen(self) -> KeyPair:
        """ML-KEM.KeyGen with randomness from liboqs' OS-backed RNG."""
        with self._oqs.KeyEncapsulation(self.name) as kem:
            ek = kem.generate_keypair()
            dk = kem.export_secret_key()
        return KeyPair(bytes(ek), bytes(dk))

    def keygen_from_seed_TEST_ONLY(self, seed: bytes) -> KeyPair:
        """Deterministic ML-KEM.KeyGen_internal(d, z) from a 64-byte seed d||z.

        TEST-ONLY. Anyone who knows the seed knows the private key. Used for
        reproducibility checks and, later, Known Answer Tests.
        """
        seed = require_bytes("seed (d||z)", seed, 64)
        with self._oqs.KeyEncapsulation(self.name) as kem:
            if not hasattr(kem, "generate_keypair_seed"):
                raise LiboqsUnavailableError("this liboqs-python has no generate_keypair_seed")
            ek = kem.generate_keypair_seed(seed)
            dk = kem.export_secret_key()
        return KeyPair(bytes(ek), bytes(dk))

    def encaps(self, ek: bytes) -> tuple[bytes, bytes]:
        """ML-KEM.Encaps(ek) -> (ciphertext, shared_secret)."""
        if self.check_inputs:
            ek = check_encapsulation_key(self.params, ek)
        else:
            ek = require_bytes("encapsulation key", ek, self.params.ek_bytes)
        with self._oqs.KeyEncapsulation(self.name) as kem:
            ct, ss = kem.encap_secret(ek)
        return bytes(ct), bytes(ss)

    def decaps(self, dk: bytes, ct: bytes) -> bytes:
        """ML-KEM.Decaps(dk, c) -> shared_secret.

        A well-formed but wrong ciphertext does NOT raise: ML-KEM uses implicit
        rejection and returns the pseudorandom value J(z || c) instead.
        """
        if self.check_inputs:
            dk, ct = check_decapsulation_inputs(self.params, dk, ct)
        else:
            ct = require_bytes("ciphertext", ct, self.params.ct_bytes)
            dk = require_bytes("decapsulation key", dk, self.params.dk_bytes)
        with self._oqs.KeyEncapsulation(self.name, secret_key=dk) as kem:
            ss = kem.decap_secret(ct)
        return bytes(ss)


def runtime_versions() -> dict[str, str | None]:
    oqs = load_oqs()
    return {"liboqs": oqs.oqs_version(), "liboqs_python": oqs.oqs_python_version()}
