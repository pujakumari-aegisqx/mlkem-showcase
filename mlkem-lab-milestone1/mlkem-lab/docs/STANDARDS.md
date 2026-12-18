# Standards, assumptions and differences from Kyber

## Normative source

* **NIST FIPS 203**, *Module-Lattice-Based Key-Encapsulation Mechanism
  Standard*, effective 14 August 2024 — https://csrc.nist.gov/pubs/fips/203/final
* **Errata.** The FIPS 203 page carries a planning note dated 17 Nov 2025: NIST
  has identified an issue to be corrected in a future revision, listed in the
  "Errata (potential updates)" spreadsheet under *Documentation* on that page.
  **Action before Milestone 4:** download that spreadsheet, record each item
  in the table below, and state whether it affects code or only text.

| Errata item | Section | Affects implementation? | Status in this project |
|---|---|---|---|
| (to be filled from NIST spreadsheet) | | | |

* Related: NIST SP 800-227 (recommendations for using KEMs) for the
  application milestone.

## Parameter sets (FIPS 203, Tables 2–3)

| Set | k | η₁ | η₂ | dᵤ | dᵥ | ek | dk | ct | K | Category |
|---|---|---|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 2 | 3 | 2 | 10 | 4 | 800 | 1632 | 768 | 32 | 1 |
| ML-KEM-768 | 3 | 2 | 2 | 10 | 4 | 1184 | 2400 | 1088 | 32 | 3 |
| ML-KEM-1024 | 4 | 2 | 2 | 11 | 5 | 1568 | 3168 | 1568 | 32 | 5 |

Shared: n = 256, q = 3329. `src/reference/params.py` computes the byte sizes
from the formulas and `tests/test_params.py` checks them against this table.

## ML-KEM is not round-3 Kyber

Byte-for-byte outputs differ, so Kyber code, Kyber KATs and `Kyber768` names
are never substituted. The differences relevant to implementation:

1. **Shared-secret derivation.** Kyber hashed the ciphertext into the final
   key (K = KDF(K̄ ‖ H(c))). ML-KEM returns K directly from
   (K, r) = G(m ‖ H(ek)), and the 32-byte secret length is fixed.
2. **No hashing of m.** Kyber replaced the random m by H(m) before use; ML-KEM
   uses m from the RNG directly.
3. **Implicit rejection** returns K̄ = J(z ‖ c) with J = SHAKE256 (32 bytes).
4. **Domain separation in key generation.** ML-KEM computes
   (ρ, σ) = G(d ‖ k), appending the module rank k as one byte, so the same seed
   gives unrelated keys for different parameter sets.
5. **Matrix indexing.** The initial public draft (2023) had swapped A
   indices in K-PKE.Encrypt; the final standard reverted to Kyber v3.02's
   indexing. Draft-IPD implementations are therefore also incompatible.
6. **Mandatory input checks** (§7.2 encapsulation-key modulus check, §7.3
   decapsulation-key hash check), which Kyber did not require.
7. **Explicit XOF/hash API**: SHA3-256 (H), SHA3-512 (G), SHAKE128 (XOF for
   matrix sampling), SHAKE256 (PRF and J).

## Assumptions recorded so far

* A1. liboqs 0.16.0's ML-KEM (from mlkem-native) implements final FIPS 203.
  liboqs' algorithm page lists ML-KEM and links FIPS 203 but does not state
  "final" in so many words. **To be confirmed** by official KATs in Milestone 7.
* A2. liboqs' 64-byte keypair seed is laid out as d ‖ z, matching
  ML-KEM.KeyGen_internal(d, z). Checked indirectly by
  `test_seeded_keygen_is_deterministic_TEST_ONLY` (z must appear as the last
  32 bytes of dk).
* A3. The wrapper performs the §7 input checks itself. Whether liboqs also
  performs them is measured in E5, not assumed.

## Test vectors

No expected values are written by hand in this project. Official vectors
come from NIST ACVP (github.com/usnistgov/ACVP-Server, `ML-KEM-keyGen-FIPS203`
and `ML-KEM-encapDecap-FIPS203`); they will be downloaded, checksummed and
recorded in Milestone 7.
