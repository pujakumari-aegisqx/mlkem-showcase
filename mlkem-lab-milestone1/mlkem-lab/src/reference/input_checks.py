"""FIPS 203 Section 7 input checks, done in pure Python.

FIPS 203 requires two checks on keys that arrive from outside:

* Encapsulation key check (Section 7.2, before ML-KEM.Encaps):
    1. type check:    len(ek) == 384k + 32
    2. modulus check: ByteEncode_12(ByteDecode_12(ek[0:384k])) == ek[0:384k]
       i.e. every 12-bit coefficient packed in ek is already reduced (< q).

* Decapsulation key check (Section 7.3, before ML-KEM.Decaps):
    1. ciphertext type check: len(c)  == 32(d_u k + d_v)
    2. key type check:        len(dk) == 768k + 96
    3. hash check:            H(dk[384k : 768k+32]) == dk[768k+32 : 768k+64]
       where H = SHA3-256 and the slice is the embedded copy of ek.

Whether liboqs performs these checks internally is something the project
measures (experiment E5); this module makes the wrapper perform them
regardless, so the baseline is conformant at its API boundary.

These are *validity* checks only. They are not constant-time and they work
on public data (ek) or on a hash comparison of the caller's own key.
"""

from __future__ import annotations

import hashlib
import hmac

from .params import Q, MlKemParams, require_bytes


def decode12_is_reduced(encoded: bytes) -> bool:
    """Return True iff every 12-bit value packed in `encoded` is < q.

    ByteEncode_12 packs two 12-bit coefficients into three bytes:
        a = b0 | (b1 & 0x0F) << 8
        b = (b1 >> 4) | b2 << 4
    Decoding then re-encoding is the identity exactly when no value is >= q,
    because ByteDecode_12 reduces mod q (FIPS 203, Algorithm 6).
    """
    if len(encoded) % 3:
        raise ValueError("12-bit packed data must be a multiple of 3 bytes")
    for i in range(0, len(encoded), 3):
        b0, b1, b2 = encoded[i], encoded[i + 1], encoded[i + 2]
        if (b0 | ((b1 & 0x0F) << 8)) >= Q or ((b1 >> 4) | (b2 << 4)) >= Q:
            return False
    return True


def check_encapsulation_key(params: MlKemParams, ek: object) -> bytes:
    """FIPS 203 §7.2 type + modulus check. Returns ek as bytes or raises ValueError."""
    ek = require_bytes("encapsulation key", ek, params.ek_bytes)
    if not decode12_is_reduced(ek[: 384 * params.k]):
        raise ValueError("encapsulation key failed the FIPS 203 modulus check")
    return ek


def check_decapsulation_inputs(params: MlKemParams, dk: object, ct: object) -> tuple[bytes, bytes]:
    """FIPS 203 §7.3 type + hash check. Returns (dk, ct) or raises ValueError."""
    ct = require_bytes("ciphertext", ct, params.ct_bytes)
    dk = require_bytes("decapsulation key", dk, params.dk_bytes)
    k = params.k
    embedded_ek = dk[384 * k : 768 * k + 32]
    stored_hash = dk[768 * k + 32 : 768 * k + 64]
    if not hmac.compare_digest(hashlib.sha3_256(embedded_ek).digest(), stored_hash):
        raise ValueError("decapsulation key failed the FIPS 203 hash check")
    return dk, ct


def split_decapsulation_key(params: MlKemParams, dk: bytes) -> dict[str, slice]:
    """Byte layout of dk, as slices (FIPS 203, Algorithm 16, line 3)."""
    k = params.k
    return {
        "dk_pke": slice(0, 384 * k),
        "ek": slice(384 * k, 768 * k + 32),
        "h": slice(768 * k + 32, 768 * k + 64),
        "z": slice(768 * k + 64, 768 * k + 96),
    }
