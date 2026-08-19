# PQC-deal

### A From-Scratch Python Implementation of ML-DSA

A pure-Python implementation of **ML-DSA** (Module-Lattice-Based Digital Signature Algorithm, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), built from the ground up as a learning project to understand post-quantum signatures at the algorithm level.

> ⚠️ **Educational project — not for production use.** See [Limitations](#limitations--honest-caveats) below.

## Table of Contents

- [PQC-deal](#pqc-deal)
    - [A From-Scratch Python Implementation of ML-DSA](#a-from-scratch-python-implementation-of-ml-dsa)
  - [Table of Contents](#table-of-contents)
  - [What is PQC?](#what-is-pqc)
  - [Better Signatures: Replacing RSA/ECDSA](#better-signatures-replacing-rsaecdsa)
  - [Introduction to ML-DSA](#introduction-to-ml-dsa)
  - [What's in This Project](#whats-in-this-project)
    - [How it fits together](#how-it-fits-together)
  - [Requirements](#requirements)
  - [Sample Usage](#sample-usage)
  - [Limitations \& Honest Caveats](#limitations--honest-caveats)
  - [References](#references)

---

## What is PQC?

**Post-Quantum Cryptography (PQC)** is cryptography designed to stay secure even against an attacker with a large-scale quantum computer.

Almost all public-key cryptography in use today — RSA, Diffie-Hellman, ECDSA, ECDH — relies on math problems (integer factorization, discrete logarithms) that are *hard for classical computers* but were proven in 1994 by **Shor's algorithm** to be *easy for a sufficiently powerful quantum computer*. That means a working large-scale quantum computer could break essentially every digital signature and key exchange scheme securing the internet today.

No such computer exists yet, but data harvested *today* can be decrypted *later*, and signatures issued today may need to remain trustworthy for decades (firmware, certificates, legal documents). That risk is why NIST ran a multi-year public competition to standardize new algorithms whose hardness comes from **entirely different math problems** — mainly problems on structured lattices — that have no known efficient quantum attack. PQC is the umbrella term for this generation of algorithms.

## Better Signatures: Replacing RSA/ECDSA

Digital signatures specifically needed a quantum-resistant replacement because they authenticate almost everything: TLS certificates, code signing, software updates, blockchain transactions. In 2022–2024, NIST finalized its first PQC standards:

| Standard | Purpose | Based on |
|---|---|---|
| **FIPS 203 (ML-KEM)** | Key encapsulation | Module lattices |
| **FIPS 204 (ML-DSA)** | Digital signatures | Module lattices |
| **FIPS 205 (SLH-DSA)** | Digital signatures | Hash functions |

**ML-DSA** (formerly known as **CRYSTALS-Dilithium** during the competition) is now the primary, recommended general-purpose signature standard — a good balance of signature size, key size, and speed compared to the hash-based alternative (SLH-DSA), which is more conservative but produces much larger signatures.

## Introduction to ML-DSA

ML-DSA is a **lattice-based** signature scheme whose security rests on the hardness of the **Module Learning With Errors (MLWE)** and **Module Short Integer Solution (MSIS)** problems — believed to be hard even for quantum computers.

At a high level, it works over polynomial rings: elements are polynomials of degree 255 with coefficients modulo a prime `q = 8,380,417`, arranged into vectors/matrices ("modules") of such polynomials. The scheme uses the **Fiat-Shamir with Aborts** paradigm:

1. **Key generation** samples a public matrix `A` and short secret vectors `s1`, `s2`, and derives `t = A·s1 + s2`, which is split into a public high-order part `t1` and a private low-order part `t0`.
2. **Signing** commits to a random masking vector `y`, derives a challenge `c` by hashing the commitment together with the message, computes a response `z = y + c·s1`, and — this is the "aborts" part — **rejects and retries** if `z` or related quantities leak information about the secret or overflow their expected range. This rejection sampling is what makes the signature statistically independent of the secret key.
3. **Verification** recomputes the commitment from `z`, `c`, and the public key, and checks it hashes back to the same challenge `c`.

This implementation follows **FIPS 204** and targets the **ML-DSA-44** parameter set (NIST security category 2):

| Parameter | Value | Meaning |
|---|---|---|
| `q` | 8,380,417 | Ring modulus |
| `n` | 256 | Polynomial degree |
| `(k, l)` | (4, 4) | Matrix/vector dimensions |
| `η` | 2 | Secret coefficient bound |
| `γ1` | 2¹⁷ | Mask coefficient bound |
| `γ2` | (q−1)/88 | Low-order rounding range |
| `τ` | 39 | Challenge polynomial weight |
| `β` | 78 | Rejection bound |
| `ω` | 80 | Max hint weight |

---

## What's in This Project

The implementation is organized as a small package (`ml_dsa/`), split into single-responsibility modules that mirror the structure of FIPS 204:

```
PQC-deal/
└── ml_dsa/
    ├── __init__.py     # Package entry point
    ├── ml_dsa.py       # Public API (ML_DSA) + internal algorithm (ML_DSA_INTERNAL):
    │                   #   keygen_internal, sign_internal, verify_internal
    ├── polynomial.py   # Ring arithmetic: poly add/sub/mul, NTT-domain
    │                   #   matrix-vector and vector-vector products
    ├── ntt.py          # Number-Theoretic Transform: toNTT / fromNTT / multiply_ntts
    │                   #   (fast polynomial multiplication in the ring)
    ├── sampling.py     # Deterministic pseudo-random sampling from seeds:
    │                   #   ExpandA (matrix), ExpandS (secrets), ExpandMask (y),
    │                   #   SampleInBall (challenge polynomial c)
    ├── drbg.py         # AES-256-CTR DRBG used as the system randomness source
    ├── hashes.py       # SHAKE-based hashing (H) used for domain separation,
    │                   #   commitments, and the challenge hash
    └── utils.py        # Byte_utils / Encode / Rounding:
                        #   bit-packing (BitPack_*), key/signature (de)serialization
                        #   (pkEncode/skEncode/sigEncode + their decode counterparts),
                        #   Power2Round, Decompose, MakeHint/UseHint
```

### How it fits together

- **`ML_DSA`** (in `ml_dsa.py`) is the outer, user-facing class. It owns the system randomness (`AES256_CTR_DRBG`) and implements the message-formatting wrapper (`M' = 0 ‖ len(ctx) ‖ ctx ‖ M`) required by the standard before handing off to the internal algorithm.
- **`ML_DSA_INTERNAL`** implements the three core algorithms exactly as specified:
  - `keygen_internal` — expands a seed into `(ρ, ρ', K)`, samples `A`, `s1`, `s2`, computes `t = As1 + s2`, rounds it into `(t1, t0)`, and encodes `pk = (ρ, t1)` and `sk = (ρ, K, tr, s1, s2, t0)`.
  - `sign_internal` — the rejection-sampling loop described above, producing `σ = (z, h, c̃)`.
  - `verify_internal` — recomputes the commitment from the signature and public key and checks it against the embedded challenge hash.
- **`Polynomial`** and **`NTT`** provide the ring arithmetic. Multiplication is done in the NTT domain for speed (`toNTT` → pointwise multiply → `fromNTT`), matching how real implementations avoid O(n²) schoolbook multiplication.
- **`Encode`** and **`Byte_utils`** handle every bit-packing routine required by the spec — this is where fixed-width, coefficient-by-coefficient serialization happens for keys, signatures, and the `w1` commitment.
- **`Rounding`** implements the number-theoretic rounding functions (`Power2Round`, `Decompose`, `MakeHint`/`UseHint`) that let the signer hide most of `t` from the public key while still letting the verifier reconstruct enough of it to check the signature.

---

## Requirements

- Python 3.9+
- No external dependencies (standard library only)

## Sample Usage

```python
from ml_dsa.ml_dsa import ML_DSA

dsa = ML_DSA()

# Key generation
pk, sk = dsa.keygen()

# Sign a message (optional context string, ≤255 bytes)
message = b"hello, post-quantum world"
signature = dsa.sign(sk, message, ctx=b"")

# Verify
is_valid = dsa.verify(pk, message, signature, ctx=b"")
print(is_valid)  # True
```

---

## Limitations & Honest Caveats

This is a **learning implementation**, written to understand the algorithm, not to be depended on. Specifically:

- **Not constant-time.** Branching and timing in this code depend on secret data (secret keys, the masking vector `y`, rejection sampling decisions). A real attacker with timing/power access could plausibly recover key material. Production implementations require careful constant-time engineering that this project does not attempt.
- **Not validated against the official NIST/FIPS 204 test vectors (KATs).** The implementation round-trips correctly against itself (sign → verify), but has not been cross-checked coefficient-by-coefficient against reference vectors, so subtle deviations from the spec could still exist without being obvious from self-consistency alone.
- **Pure Python, unoptimized.** Polynomial multiplication, sampling, and bit-packing are written for clarity, not speed. Expect this to be orders of magnitude slower than reference C/Rust implementations — fine for learning, not for any latency- or throughput-sensitive use.
- **No side-channel hardening at all** — no blinding, no masking, no protection against fault attacks.


---

## References

- [FIPS 204 — Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [CRYSTALS-Dilithium (original submission)](https://pq-crystals.org/dilithium/)
