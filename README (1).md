# ML-KEM (FIPS 203) Showcase

An interactive, in-browser demonstration of **ML-KEM**, NIST's post-quantum key-encapsulation standard ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), August 2024).

**Live demo:** https://pujakumari-aegisqx.github.io/mlkem-showcase/

Everything runs locally in your browser. Nothing is sent to a server.

## What is ML-KEM?

ML-KEM lets two parties agree on a shared 32-byte secret key over an open network. Its security rests on the Module Learning With Errors (Module-LWE) problem, which is believed to be hard even for large quantum computers. RSA and elliptic-curve key exchange, by contrast, could be broken by such machines.

It has three operations:

| Operation | What it does |
| --- | --- |
| `KeyGen` | Makes a public key (shared openly) and a private key (kept secret) |
| `Encaps` | Uses the public key to create a shared secret and a ciphertext |
| `Decaps` | Uses the private key to recover the same shared secret from the ciphertext |

## What you can do on the page

- **Make a key:** generate keys and run encapsulation and decapsulation for ML-KEM-512, 768 and 1024.
- **Try to break it:** flip bits in a ciphertext and see *implicit rejection* return a pseudo-random key instead of an error.
- **Noise:** see how much noise decryption tolerates.
- **Man in the middle:** see why ML-KEM alone does not authenticate who you are talking to.
- **Run NIST's tests:** run all 240 official NIST ACVP test vectors live in your browser.
- **Measurements:** benchmark results from the full Python project.

## Parameter sets

| Version | Security category | Public key | Ciphertext | Shared secret |
| --- | --- | --- | --- | --- |
| ML-KEM-512 | 1 (about AES-128) | 800 B | 768 B | 32 B |
| ML-KEM-768 | 3 (about AES-192) | 1,184 B | 1,088 B | 32 B |
| ML-KEM-1024 | 5 (about AES-256) | 1,568 B | 1,568 B | 32 B |

## Validation

The underlying Python implementation was written from scratch, following FIPS 203 algorithm by algorithm. It was checked in three ways:

- It passes **all 240 NIST ACVP test vectors** (key generation, encapsulation and decapsulation) across all three parameter sets.
- Its outputs are byte-for-byte identical to [liboqs](https://github.com/open-quantum-safe/liboqs) 0.16.0 and [pyca/cryptography](https://cryptography.io/) (ML-KEM-768 and 1024).
- It has 328 automated tests.

This JavaScript port is checked against the same NIST vectors, which you can run on the page.

## Selected results (ML-KEM-768, median time per operation)

| Operation | liboqs (C) | Pure Python | Slowdown |
| --- | --- | --- | --- |
| KeyGen | 49.1 µs | 8,216.6 µs | ~167× |
| Encaps | 51.2 µs | 9,167.8 µs | ~179× |
| Decaps | 62.1 µs | 13,391.0 µs | ~216× |

Other results:

- The largest decryption noise observed was 303, 265 and 214 (for 512, 768 and 1024) against a failure threshold of 832.
- NTT-based multiplication was 10.7× faster than schoolbook multiplication.
- A full client–server handshake with liboqs ML-KEM-768, HKDF-SHA256 and AES-256-GCM took 2.62 ms.

## Files

| File | Purpose |
| --- | --- |
| `index.html` | The demo page |
| `mlkem.js` | ML-KEM implementation in JavaScript (SHA-3/SHAKE included) |
| `ML-KEM-keyGen-FIPS203.json` | NIST ACVP key-generation test vectors |
| `ML-KEM-encapDecap-FIPS203.json` | NIST ACVP encapsulation/decapsulation test vectors |

To run it locally, serve the folder with any static server, for example `python -m http.server`, and open `http://localhost:8000`. Opening `index.html` directly from disk will block loading the test-vector files.

## Security notice

This is an **educational implementation**.

- It is **not constant-time** and may leak secrets through timing side channels.
- It has not been audited.
- Passing the NIST tests shows functional correctness, not resistance to every attack.
- ML-KEM alone provides **no authentication**. Real protocols pair it with signatures or certificates, for example ML-DSA.

Do not use it to protect real data. For production, use a vetted library such as liboqs or pyca/cryptography.

## References

- NIST FIPS 203: *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, https://csrc.nist.gov/pubs/fips/203/final
- NIST ACVP test vectors: https://github.com/usnistgov/ACVP-Server
- Open Quantum Safe (liboqs): https://openquantumsafe.org/

## Author

Puja Kumari
