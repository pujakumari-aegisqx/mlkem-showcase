"""FIPS 203 parameter sets and byte-length formulas for ML-KEM.

This module is pure Python and has no dependency on liboqs. It is the single
source of truth the rest of the project checks against.

Source: NIST FIPS 203 (August 13, 2024), Section 8, Table 2 (parameter sets)
and Table 3 (sizes in bytes). The byte lengths below are *computed* from the
parameters with the formulas in FIPS 203 rather than typed in, and
tests/test_params.py checks them against the Table 3 values.

    encapsulation key ek :  384*k + 32          (ByteEncode_12 of t_hat, then rho)
    decapsulation key dk :  768*k + 96          (dk_PKE || ek || H(ek) || z)
    ciphertext        c  :  32*(d_u*k + d_v)    (c1 = k compressed polys, c2 = one)
    shared secret     K  :  32
"""

from __future__ import annotations

from dataclasses import dataclass

# Ring constants shared by every parameter set (FIPS 203, Section 2.3 / 8).
N = 256  # polynomial degree: R_q = Z_q[X] / (X^256 + 1)
Q = 3329  # prime modulus, q = 13 * 2^8 + 1, so 256-th roots of unity exist mod q
SHARED_SECRET_BYTES = 32
SEED_BYTES = 32  # d, z, m, rho, sigma are each 32 bytes


@dataclass(frozen=True)
class MlKemParams:
    """One ML-KEM parameter set (FIPS 203, Table 2)."""

    name: str
    k: int  # module rank: A is k x k over R_q
    eta1: int  # CBD parameter for s, e (key generation) and y (encryption)
    eta2: int  # CBD parameter for e1, e2 (encryption)
    du: int  # compression bits for c1
    dv: int  # compression bits for c2
    nist_category: int

    @property
    def ek_bytes(self) -> int:
        return 384 * self.k + 32

    @property
    def dk_pke_bytes(self) -> int:
        return 384 * self.k

    @property
    def dk_bytes(self) -> int:
        return 768 * self.k + 96

    @property
    def ct_bytes(self) -> int:
        return 32 * (self.du * self.k + self.dv)

    @property
    def ss_bytes(self) -> int:
        return SHARED_SECRET_BYTES


ML_KEM_512 = MlKemParams("ML-KEM-512", k=2, eta1=3, eta2=2, du=10, dv=4, nist_category=1)
ML_KEM_768 = MlKemParams("ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4, nist_category=3)
ML_KEM_1024 = MlKemParams("ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5, nist_category=5)

PARAMS: dict[str, MlKemParams] = {p.name: p for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}


def get_params(name: str) -> MlKemParams:
    """Return the parameter set for a FIPS 203 name such as 'ML-KEM-768'.

    Older names such as 'Kyber768' are rejected on purpose: round-3 Kyber is a
    different, incompatible algorithm (see docs/STANDARDS.md).
    """
    try:
        return PARAMS[name]
    except KeyError:
        raise ValueError(
            f"unknown parameter set {name!r}; expected one of {sorted(PARAMS)} "
            "(pre-standard 'Kyber' names are deliberately not accepted)"
        ) from None


def require_bytes(label: str, data: object, expected_len: int) -> bytes:
    """Type- and length-check an input before it reaches native code.

    liboqs-python copies Python bytes into a C buffer and the C code reads the
    fixed length of the parameter set. A short buffer could therefore be read
    out of bounds, so every wrapper entry point calls this first.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"{label} must be bytes-like, got {type(data).__name__}")
    data = bytes(data)
    if len(data) != expected_len:
        raise ValueError(f"{label} must be {expected_len} bytes, got {len(data)}")
    return data
