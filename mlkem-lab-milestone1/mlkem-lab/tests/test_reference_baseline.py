"""liboqs baseline tests for all three parameter sets. Skipped without liboqs.

These are property tests: they need no expected values, so nothing here is
an invented test vector. Official vectors arrive with Milestone 7.
"""

from __future__ import annotations

import os

import pytest

from reference.input_checks import split_decapsulation_key
from reference.oqs_kem import KeyPair, OqsMlKem, secrets_equal

pytestmark = pytest.mark.liboqs


def test_sizes_and_details(oqs_kem):
    p = oqs_kem.params
    kp = oqs_kem.keygen()
    ct, ss = oqs_kem.encaps(kp.ek)
    assert (len(kp.ek), len(kp.dk), len(ct), len(ss)) == (p.ek_bytes, p.dk_bytes, p.ct_bytes, 32)
    assert oqs_kem.details["is_ind_cca"] is True


@pytest.mark.parametrize("_", range(20))
def test_roundtrip(oqs_kem, _):
    kp = oqs_kem.keygen()
    ct, ss = oqs_kem.encaps(kp.ek)
    assert secrets_equal(ss, oqs_kem.decaps(kp.dk, ct))


def test_generated_keys_pass_fips203_input_checks(oqs_kem):
    kp = oqs_kem.keygen()
    layout = split_decapsulation_key(oqs_kem.params, kp.dk)
    assert kp.dk[layout["ek"]] == kp.ek  # also implies the hash check passed in decaps
    ct, ss = oqs_kem.encaps(kp.ek)  # modulus check runs here
    assert secrets_equal(ss, oqs_kem.decaps(kp.dk, ct))


def test_keygen_and_encaps_are_randomized(oqs_kem):
    a, b = oqs_kem.keygen(), oqs_kem.keygen()
    assert a.ek != b.ek and a.dk != b.dk
    (c1, s1), (c2, s2) = oqs_kem.encaps(a.ek), oqs_kem.encaps(a.ek)
    assert c1 != c2 and not secrets_equal(s1, s2)


def test_dk_survives_serialization_into_new_object(oqs_kem):
    kp = oqs_kem.keygen()
    ct, ss = oqs_kem.encaps(kp.ek)
    fresh = OqsMlKem(oqs_kem.name)
    assert secrets_equal(ss, fresh.decaps(bytes.fromhex(kp.dk.hex()), ct))


@pytest.mark.parametrize("position", ["first", "middle", "last"])
def test_implicit_rejection(oqs_kem, position):
    kp = oqs_kem.keygen()
    ct, ss = oqs_kem.encaps(kp.ek)
    i = {"first": 0, "middle": len(ct) // 2, "last": len(ct) - 1}[position]
    bad = ct[:i] + bytes([ct[i] ^ 0x80]) + ct[i + 1:]
    r1, r2 = oqs_kem.decaps(kp.dk, bad), oqs_kem.decaps(kp.dk, bad)
    assert len(r1) == 32  # no exception, correct length
    assert not secrets_equal(r1, ss)  # rejected
    assert secrets_equal(r1, r2)  # J(z || c) is deterministic


def test_wrong_key_does_not_recover_secret(oqs_kem):
    a, b = oqs_kem.keygen(), oqs_kem.keygen()
    ct, ss = oqs_kem.encaps(a.ek)
    assert not secrets_equal(ss, oqs_kem.decaps(b.dk, ct))


def test_wrapper_rejects_malformed_lengths(oqs_kem):
    kp = oqs_kem.keygen()
    ct, _ = oqs_kem.encaps(kp.ek)
    with pytest.raises(ValueError):
        oqs_kem.encaps(kp.ek[:-1])
    with pytest.raises(ValueError):
        oqs_kem.decaps(kp.dk, ct + b"\x00")
    with pytest.raises(ValueError):
        oqs_kem.decaps(kp.dk[:-1], ct)


def test_wrapper_rejects_unreduced_ek(oqs_kem):
    ek = bytes([0xFF, 0xFF, 0xFF]) + oqs_kem.keygen().ek[3:]  # coefficients 4095 >= q
    with pytest.raises(ValueError, match="modulus"):
        oqs_kem.encaps(ek)


def test_seeded_keygen_is_deterministic_TEST_ONLY(oqs_kem):
    seed = os.urandom(64)  # test-only seed, generated fresh each run
    try:
        a = oqs_kem.keygen_from_seed_TEST_ONLY(seed)
    except Exception as exc:  # older wrappers or builds without the seed API
        pytest.skip(f"seeded keygen unavailable: {exc}")
    b = oqs_kem.keygen_from_seed_TEST_ONLY(seed)
    assert (a.ek, a.dk) == (b.ek, b.dk)
    # Assumes liboqs orders the seed as d || z (FIPS 203 KeyGen_internal(d, z));
    # Algorithm 16 then places z as the last 32 bytes of dk.
    assert a.dk[-32:] == seed[32:]
