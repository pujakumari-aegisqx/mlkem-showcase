"""FIPS 203 parameters and input checks. Pure Python, runs without liboqs."""

from __future__ import annotations

import hashlib
import os

import pytest

from reference.input_checks import (
    check_decapsulation_inputs,
    check_encapsulation_key,
    decode12_is_reduced,
)
from reference.oqs_kem import KeyPair
from reference.params import PARAMS, Q, get_params, require_bytes

# FIPS 203, Table 3: (ek, dk, ct, ss) in bytes, copied from the standard.
FIPS203_TABLE3 = {
    "ML-KEM-512": (800, 1632, 768, 32),
    "ML-KEM-768": (1184, 2400, 1088, 32),
    "ML-KEM-1024": (1568, 3168, 1568, 32),
}


@pytest.mark.parametrize("name", sorted(FIPS203_TABLE3))
def test_size_formulas_match_table3(name):
    p = get_params(name)
    assert (p.ek_bytes, p.dk_bytes, p.ct_bytes, p.ss_bytes) == FIPS203_TABLE3[name]


def test_parameter_table2():
    got = {n: (p.k, p.eta1, p.eta2, p.du, p.dv) for n, p in PARAMS.items()}
    assert got == {
        "ML-KEM-512": (2, 3, 2, 10, 4),
        "ML-KEM-768": (3, 2, 2, 10, 4),
        "ML-KEM-1024": (4, 2, 2, 11, 5),
    }


def test_q_supports_ntt():
    # q is prime and 256 | (q - 1), so a primitive 256th root of unity exists mod q.
    assert all(Q % d for d in range(2, int(Q**0.5) + 1))
    assert (Q - 1) % 256 == 0
    assert pow(17, 128, Q) == Q - 1  # zeta = 17 has order exactly 256 (FIPS 203 §4.3)


@pytest.mark.parametrize("bad", ["Kyber768", "ml-kem-768", "ML-KEM-2048", ""])
def test_rejects_non_fips_names(bad):
    with pytest.raises(ValueError):
        get_params(bad)


def test_require_bytes():
    assert require_bytes("x", bytearray(b"ab"), 2) == b"ab"
    with pytest.raises(ValueError):
        require_bytes("x", b"a", 2)
    with pytest.raises(TypeError):
        require_bytes("x", "ab", 2)


def pack12(a: int, b: int) -> bytes:
    return bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])


@pytest.mark.parametrize("a,b,ok", [(0, 0, True), (Q - 1, Q - 1, True),
                                    (Q, 0, False), (0, Q, False), (4095, 4095, False)])
def test_decode12_is_reduced_boundaries(a, b, ok):
    assert decode12_is_reduced(pack12(a, b)) is ok


@pytest.mark.parametrize("name", sorted(PARAMS))
def test_encapsulation_key_modulus_check(name):
    p = get_params(name)
    good = pack12(1, 2) * (128 * p.k) + os.urandom(32)  # 128 pairs = 256 coeffs per poly
    assert check_encapsulation_key(p, good) == good
    bad = pack12(Q, 0) + good[3:]
    with pytest.raises(ValueError, match="modulus"):
        check_encapsulation_key(p, bad)
    with pytest.raises(ValueError):
        check_encapsulation_key(p, good[:-1])


@pytest.mark.parametrize("name", sorted(PARAMS))
def test_decapsulation_key_hash_check(name):
    p = get_params(name)
    ek = pack12(5, 6) * (128 * p.k) + os.urandom(32)
    dk = os.urandom(384 * p.k) + ek + hashlib.sha3_256(ek).digest() + os.urandom(32)
    ct = bytes(p.ct_bytes)
    assert check_decapsulation_inputs(p, dk, ct) == (dk, ct)

    i = 768 * p.k + 32  # first byte of the stored H(ek)
    tampered = dk[:i] + bytes([dk[i] ^ 1]) + dk[i + 1:]
    with pytest.raises(ValueError, match="hash"):
        check_decapsulation_inputs(p, tampered, ct)
    with pytest.raises(ValueError):
        check_decapsulation_inputs(p, dk, ct + b"\x00")


def test_keypair_repr_hides_dk():
    kp = KeyPair(ek=b"\x01" * 4, dk=b"\xAA" * 4)
    assert "aa" not in repr(kp).lower() and "dk" not in repr(kp)
