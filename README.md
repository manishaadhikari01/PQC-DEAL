# PQC-deal

### A From-Scratch Python Implementation of ML-KEM, ML-DSA, and a Post-Quantum Secure Messaging App

A pure-Python implementation of **ML-KEM** (Module-Lattice-Based Key Encapsulation Mechanism, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) and **ML-DSA** (Module-Lattice-Based Digital Signature Algorithm, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), built from the ground up as a learning project to understand post-quantum cryptography at the algorithm level — plus a terminal-based secure messaging app that puts both primitives to work end to end.

> ⚠️ **Educational project — not for production use.** See [Limitations](#limitations--honest-caveats) below.

## Table of Contents

- [PQC-deal](#pqc-deal)
    - [A From-Scratch Python Implementation of ML-KEM, ML-DSA, and a Post-Quantum Secure Messaging App](#a-from-scratch-python-implementation-of-ml-kem-ml-dsa-and-a-post-quantum-secure-messaging-app)
  - [Table of Contents](#table-of-contents)
  - [What is PQC?](#what-is-pqc)
  - [Replacing RSA/ECDH/ECDSA](#replacing-rsaecdhecdsa)
  - [Introduction to ML-KEM](#introduction-to-ml-kem)
  - [Introduction to ML-DSA](#introduction-to-ml-dsa)
  - [The Secure Messaging App](#the-secure-messaging-app)
  - [What's in This Project](#whats-in-this-project)
    - [How it fits together](#how-it-fits-together)
  - [How the Complete System Fits Together](#how-the-complete-system-fits-together)
  - [Requirements](#requirements)
  - [Sample Usage](#sample-usage)
  - [](#)
  - [NIST KAT Validation](#nist-kat-validation)
    - [ML-KEM-768](#ml-kem-768)
    - [ML-DSA-44](#ml-dsa-44)
    - [Validation Screenshots](#validation-screenshots)
      - [ML-KEM-768](#ml-kem-768-1)
      - [ML-DSA-44](#ml-dsa-44-1)
    - [Validation Status](#validation-status)
  - [Limitations \& Honest Caveats](#limitations--honest-caveats)
  - [References](#references)

---

## What is PQC?

**Post-Quantum Cryptography (PQC)** is cryptography designed to stay secure even against an attacker with a large-scale quantum computer.

Almost all public-key cryptography in use today — RSA, Diffie-Hellman, ECDSA, ECDH — relies on math problems (integer factorization, discrete logarithms) that are *hard for classical computers* but were proven in 1994 by **Shor's algorithm** to be *easy for a sufficiently powerful quantum computer*. That means a working large-scale quantum computer could break essentially every digital signature and key exchange scheme securing the internet today.

No such computer exists yet, but data harvested *today* can be decrypted *later*, and signatures issued today may need to remain trustworthy for decades (firmware, certificates, legal documents). That risk is why NIST ran a multi-year public competition to standardize new algorithms whose hardness comes from **entirely different math problems** — mainly problems on structured lattices — that have no known efficient quantum attack. PQC is the umbrella term for this generation of algorithms.

## Replacing RSA/ECDH/ECDSA

Both key exchange and digital signatures needed quantum-resistant replacements: key exchange protects confidentiality (TLS sessions, VPNs), while signatures authenticate almost everything (TLS certificates, code signing, software updates). In 2022–2024, NIST finalized its first PQC standards:

| Standard | Purpose | Based on |
|---|---|---|
| **FIPS 203 (ML-KEM)** | Key encapsulation | Module lattices |
| **FIPS 204 (ML-DSA)** | Digital signatures | Module lattices |
| **FIPS 205 (SLH-DSA)** | Digital signatures | Hash functions |

**ML-KEM** (formerly **CRYSTALS-Kyber**) is now the primary, recommended general-purpose key-establishment standard, and **ML-DSA** (formerly **CRYSTALS-Dilithium**) is the primary, recommended general-purpose signature standard — a good balance of signature size, key size, and speed compared to the hash-based alternative (SLH-DSA), which is more conservative but produces much larger signatures. This project implements both from scratch, then combines them to build an actual secure channel rather than stopping at the primitives in isolation.

## Introduction to ML-KEM

ML-KEM is a **lattice-based** key encapsulation mechanism whose security rests on the hardness of the **Module Learning With Errors (Module-LWE)** problem. It works over the same style of polynomial ring as ML-DSA: elements are polynomials of degree 255 with coefficients modulo a prime `q = 3329`, arranged into vectors/matrices ("modules") of such polynomials.

A KEM is defined by three algorithms:

1. **KeyGen()** — samples a public matrix `A` and short secret/error vectors `s`, `e`, and derives `t = A·s + e`. The public **encapsulation key** is `ek = (t, ρ)`; the private **decapsulation key** is `dk = (s, ek, H(ek), z)`.
2. **Encaps(ek)** — the sender samples a fresh message `m`, derives a shared secret `K` and randomness `r` from it, and encrypts `m` under the public key to produce ciphertext `c = (u, v)`. Outputs `(K, c)`.
3. **Decaps(dk, c)** — the receiver decrypts `c` to recover a candidate message `m'`, re-derives `K'` and re-encrypts to check `c' == c` (the Fujisaki–Okamoto transform). If the check fails, a pseudorandom **implicit-rejection** fallback key is returned instead of an error, so a malformed ciphertext gives an attacker no distinguishing signal.

This implementation follows **FIPS 203** and targets the **ML-KEM-768** parameter set (NIST security category 3).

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

## The Secure Messaging App

The messaging app is a terminal-to-terminal chat between two independently running endpoints, **Terminal 1** and **Terminal 2**, that puts ML-KEM and ML-DSA to work together to build one real secure channel instead of two isolated primitives:

1. **Key generation.** Terminal 1 generates an ML-KEM key pair (`ek`, `dk`) and both terminals generate an ML-DSA key pair for signing their own outgoing messages.
2. **Handshake.** Terminal 1 sends its encapsulation key `ek`, signed with its ML-DSA private key, to Terminal 2. Terminal 2 verifies the signature, then runs `Encaps(ek)` to obtain a shared secret `K` and ciphertext `c`, and sends `c` — signed with its own ML-DSA private key — back to Terminal 1, which verifies it before proceeding.
3. **Key derivation.** Terminal 1 runs `Decaps(dk, c)` to recover the same `K`. Both sides derive a symmetric session key from `K` — the raw ML-KEM shared secret is never used directly as an encryption key.
4. **Sending a message.** The sender signs the plaintext with their ML-DSA private key, then encrypts it under the derived session key before transmitting it to the other terminal.
5. **Receiving a message.** The receiver decrypts the message and verifies the ML-DSA signature against the sender's public key, accepting the message only if verification succeeds.

```
Terminal 1                                      Terminal 2
    │                                                │
    │       Generate ML-KEM / ML-DSA Keys            │
    │                                                │
    │────── Exchange required public keys ─────────►│
    │                                                │
    │────── ML-DSA authenticated exchange ─────────►│
    │                                                │
    │◄───── ML-KEM ciphertext / key material ───────│
    │                                                │
    │       Derive shared symmetric key              │
    │                                                │
    │────── Encrypted + authenticated message ─────►│
    │                                                │
    │◄───── Encrypted + authenticated reply ────────│
    │                                                │
```

This means a message is only accepted if it is (a) encrypted with a key only the two terminals could have derived, and (b) actually signed by the claimed sender's ML-DSA key — combining ML-KEM's confidentiality guarantee with ML-DSA's authenticity guarantee into a single channel.

---

## What's in This Project

- **`ml_kem/`** — Complete implementation of **ML-KEM (FIPS 203)**, including key generation, encapsulation, decapsulation, polynomial operations, NTT, sampling, encoding/decoding, and shared-secret generation.
- **`ml_dsa/`** — Complete implementation of **ML-DSA (FIPS 204)**, including key generation, signing, verification, polynomial arithmetic, NTT, sampling, hashing, rounding, and serialization.
- **`terminal1.py`** — First endpoint of the two-terminal secure messaging application; handles network communication and participates in the cryptographic handshake and encrypted messaging.
- **`terminal2.py`** — Second endpoint; communicates with Terminal 1 and performs the corresponding key exchange, authentication, decryption, and message-handling operations.
- **ML-KEM + ML-DSA integration** — ML-KEM establishes the shared secret, while ML-DSA provides authentication/signatures during the communication process.
- **Symmetric encryption** — The established shared secret is used to derive a symmetric key for protecting the actual messages.
- **Two-terminal communication** — Demonstrates an end-to-end secure messaging workflow between two independently running terminals.
- **Pure Python implementation** — The cryptographic algorithms are implemented from scratch rather than being built around an external PQC library.
- **Overall objective** — Demonstrate how standardized post-quantum primitives can be implemented and integrated into a practical secure communication application.

```
PQC-deal/
│
├── ml_kem/
│   ├── __init__.py     # Package entry point
│   ├── ml_kem.py       # Public API (ML_KEM): KeyGen, Encaps, Decaps
│   │                   #   + internal K-PKE algorithm (K_PKE_INTERNAL):
│   │                   #   keygen, encrypt, decrypt
│   ├── polynomial.py   # Ring arithmetic: poly add/sub/mul, NTT-domain
│   │                   #   matrix-vector and vector-vector products
│   ├── ntt.py          # Number-Theoretic Transform: toNTT / fromNTT / multiply_ntts
│   │                   #   (fast polynomial multiplication in the ring)
│   ├── sampling.py     # Deterministic pseudo-random sampling from seeds:
│   │                   #   SampleNTT (matrix A), SamplePolyCBD (noise/error)
│   ├── drbg.py         # AES-256-CTR DRBG used as the system randomness source
│   ├── hashes.py       # SHA3/SHAKE-based hashing (H, J, G) used for domain
│   │                   #   separation, the FO transform, and key derivation
│   └── utils.py        # Byte_utils / Encode / Compress:
│                       #   bit-packing (ByteEncode/ByteDecode), key/ciphertext
│                       #   (de)serialization, Compress/Decompress rounding
│
├── ml_dsa/
│   ├── __init__.py           # Package entry point
│   ├── ml_dsa.py             # ML-DSA public API and core algorithms
│   ├── polynomial.py         # Polynomial and ring operations
│   ├── ntt.py                # Number-Theoretic Transform operations
│   ├── sampling.py           # Deterministic sampling routines
│   ├── drbg.py               # AES-256-CTR DRBG
│   ├── hashes.py             # SHAKE-based hashing
│   └── utils.py              # Encoding, decoding, rounding and utilities
│
├── terminal1.py               # First terminal / messaging endpoint
├── terminal2.py               # Second terminal / messaging endpoint
│
└── README.md
```

### How it fits together

- **`ml_kem/ml_kem.py`** implements `ML_KEM`, the outer, public-facing class exposing `KeyGen`, `Encaps`, and `Decaps`, backed by the internal K-PKE algorithm (`K_PKE_INTERNAL`: `keygen`, `encrypt`, `decrypt`) that does the underlying lattice work. The seed expansion, matrix/vector generation, and FO-transform re-encryption check described in Sections above are implemented here, while the supporting arithmetic and sampling live in the rest of the package.
  - `keygen` — expands a seed into `(ρ, σ)`, samples `A`, `s`, `e`, computes `t = As + e`, and encodes `ek = (t, ρ)` and `dk = (s, ek, H(ek), z)`.
  - `encrypt` / `decrypt` — implement the FO-transform encryption/decryption and re-encryption check described above.
- **`ML_DSA`** (in `ml_dsa/ml_dsa.py`) is the outer, user-facing class for the signature scheme, backed by an internal algorithm class (`ML_DSA_INTERNAL`) implementing the operations exactly as specified in FIPS 204, split across the package's files:
  - `ML_DSA_INTERNAL.keygen_internal` — expands a seed into `(ρ, ρ', K)`, samples `A`, `s1`, `s2`, computes `t = As1 + s2`, rounds it into `(t1, t0)`, and encodes `pk = (ρ, t1)` and `sk = (ρ, K, tr, s1, s2, t0)`.
  - `ML_DSA_INTERNAL.sign_internal` — the rejection-sampling loop described above, producing `σ = (z, h, c̃)`.
  - `ML_DSA_INTERNAL.verify_internal` — recomputes the commitment from the signature and public key and checks it against the embedded challenge hash.
- **`Polynomial`** and **`NTT`** logic is implemented independently in `ml_kem/polynomial.py` / `ml_kem/ntt.py` and in `ml_dsa/polynomial.py` / `ml_dsa/ntt.py`, since ML-KEM and ML-DSA use different moduli `q` and can't share the same arithmetic. Multiplication is done in the NTT domain for speed (`toNTT` → pointwise multiply → `fromNTT`) in both, matching how real implementations avoid O(n²) schoolbook multiplication.
- **`ml_kem/utils.py`** handles the ML-KEM-specific bit-packing routines (`ByteEncode`/`ByteDecode`) as well as `Compress`/`Decompress` rounding used to shrink the ciphertext before transmission. **`ml_dsa/utils.py`** plays the equivalent role for ML-DSA: bit-packing (`pkEncode`/`skEncode`/`sigEncode` and their decode counterparts) plus the rounding functions `Power2Round`, `Decompose`, and `MakeHint`/`UseHint`, letting the signer hide most of `t` from the public key while still letting the verifier reconstruct enough of it to check the signature.
- **`terminal1.py` and `terminal2.py`** are the two ends of the chat. Each imports `ml_kem` and `ml_dsa` directly for the cryptographic handshake and signing, derives a symmetric session key from the ML-KEM shared secret, and uses it to encrypt and decrypt messages exchanged between the two processes.

---

## How the Complete System Fits Together

The complete project can be viewed as three layers:

```
┌──────────────────────────────────────────────┐
│             Two-Terminal Messaging           │
│                                              │
│     Terminal 1  ◄──── Network ────►  Terminal 2
└───────────────────────┬──────────────────────┘
                        │
┌───────────────────────▼──────────────────────┐
│          Secure Communication Layer           │
│                                              │
│   ML-DSA Authentication + Symmetric AEAD     │
│              Message Protection              │
└───────────────────────┬──────────────────────┘
                        │
┌───────────────────────▼──────────────────────┐
│       Post-Quantum Cryptographic Layer       │
│                                              │
│     ML-KEM              ML-DSA               │
│  Key Establishment     Sign / Verify         │
└──────────────────────────────────────────────┘
```

A simplified communication sequence is:

```
Terminal 1                                      Terminal 2
    │                                                │
    │       Generate ML-KEM / ML-DSA Keys            │
    │                                                │
    │────── Exchange required public keys ─────────►│
    │                                                │
    │────── ML-DSA authenticated exchange ─────────►│
    │                                                │
    │◄───── ML-KEM ciphertext / key material ───────│
    │                                                │
    │       Derive shared symmetric key              │
    │                                                │
    │────── Encrypted + authenticated message ─────►│
    │                                                │
    │◄───── Encrypted + authenticated reply ────────│
    │                                                │
```

This integration demonstrates the distinction between post-quantum public-key operations and symmetric encryption: ML-KEM establishes the secret, ML-DSA provides authentication, and symmetric authenticated encryption protects the ongoing message exchange. The terminals exchange cryptographic keys, authenticate communication using ML-DSA signatures, establish a shared secret using ML-KEM, and use symmetric authenticated encryption to securely exchange messages. The project is primarily an educational implementation intended to understand and demonstrate the practical integration of post-quantum cryptographic algorithms rather than serve as a production-ready secure messaging system.

---

## Requirements

- Python 3.9+
- [`cryptography`](https://pypi.org/project/cryptography/) — used for the ChaCha20 encryption primitive and the AES component of the DRBG in the messaging app; the ML-KEM and ML-DSA algorithms themselves have no external dependencies beyond the standard library.

## Sample Usage

**ML-KEM:**

```python
from ml_kem import ML_KEM

kem = ML_KEM()

# Key generation
ek, dk = kem.keygen()

# Encapsulation (sender)
K1, c = kem.encap(ek)

# Decapsulation (receiver)
K2 = kem.decaps(dk, c)

print(K1 == K2)  # True
```

**ML-DSA:**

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

**Secure messaging app:**

```bash
# Run in one terminal window
python terminal1.py

# Run in a second terminal window
python terminal2.py
```

The two terminals perform the ML-KEM handshake automatically on startup, then drop into a chat prompt where every message is signed (ML-DSA) and encrypted before being sent to the other side.

![alt text](images/image.png)
---


## NIST KAT Validation

The implementations have been validated against **NIST Known Answer Test (KAT) vectors** for the supported parameter sets. The KAT validation checks that the implementation produces the expected deterministic outputs specified by the standard, rather than only checking that its own operations are internally consistent.

### ML-KEM-768

| Operation | Test Cases | Result |
|---|---:|---|
| KeyGen | 25 | **25/25 passed** |
| Encaps | 25 | **25/25 passed** |
| Decaps | 10 | **10/10 passed** |

All tested ML-KEM-768 KAT cases passed with **0 failures**.

### ML-DSA-44

| Operation | Applicable Tests Passed | Failed | Skipped |
|---|---:|---:|---:|
| KeyGen | **25** | 0 | 0 |
| SignGen | **60** | 0 | 60 |
| SignVer | **30** | 0 | 30 |

ML-DSA-44 key generation passes all **25/25** KAT cases.

For signing and verification, the available KAT validation reports **no failures** among the implemented test paths. The skipped cases are grouped into two currently unsupported NIST test modes:

- `preHash` (30 SignGen + 15 SignVer cases)
- `mu`-based internal signing/verification (30 SignGen + 15 SignVer cases)

Therefore, **ML-DSA key generation has full KAT coverage for the tested vectors, while signing and verification currently have partial KAT coverage because the `preHash` and `mu`-based internal modes are not implemented.**

### Validation Screenshots

The following screenshots show the KAT validation runs directly from the project test scripts. They are included as execution evidence for the results reported above.

#### ML-KEM-768

| KeyGen | Encaps | Decaps |
|---|---|---|
| ![ML-KEM-768 KeyGen KAT validation](images/keygen_kem.png) | ![ML-KEM-768 Encaps KAT validation](images/encaps.png) | ![ML-KEM-768 Decaps KAT validation](images/decaps.png) |

#### ML-DSA-44

| KeyGen | SignGen | SignVer |
|---|---|---|
| ![ML-DSA-44 KeyGen KAT validation](images/keygen.png) | ![ML-DSA-44 SignGen KAT validation](images/siggen.png) | ![ML-DSA-44 SignVer KAT validation](images/sigver.png) |

### Validation Status

Overall, the project has moved beyond self-consistency testing and has been checked against NIST KAT vectors for the implemented test paths. In particular, **ML-KEM-768 passes all tested KeyGen, Encaps, and Decaps KAT cases**, and **ML-DSA-44 KeyGen passes all tested KAT cases**. Remaining ML-DSA signing and verification KAT coverage is limited to the unsupported modes described above.

## Limitations & Honest Caveats

This is a **learning implementation**, written to understand the algorithms, not to be depended on. Specifically:

- **Not constant-time.** Branching and timing in this code depend on secret data (secret keys, ML-DSA's masking vector `y`, rejection sampling decisions). A real attacker with timing/power access could plausibly recover key material. Production implementations require careful constant-time engineering that this project does not attempt.
- **KAT coverage is not yet complete for every ML-DSA test mode.** ML-KEM-768 passes all tested KeyGen, Encaps, and Decaps KAT cases. ML-DSA-44 KeyGen passes all tested KAT cases. ML-DSA signing and verification have no reported failures in the implemented paths, but `preHash` and `mu`-based internal signing/verification test cases are currently skipped because those modes are not implemented.
- **Pure Python, unoptimized.** Polynomial multiplication, sampling, and bit-packing are written for clarity, not speed. Expect this to be orders of magnitude slower than reference C/Rust implementations — fine for learning, not for any latency- or throughput-sensitive use.
- **No side-channel hardening at all** — no blinding, no masking, no protection against fault attacks, in either the ML-KEM/ML-DSA implementations or the messaging app built on top of them.
- **The messaging app is a protocol demonstration, not a hardened transport.** It has not been reviewed for the kind of protocol-level pitfalls (e.g., replay attacks, key/nonce reuse, denial-of-service on the handshake) that a real secure-messaging protocol needs to rule out explicitly.

---

## References

- [FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204 — Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [CRYSTALS-Kyber (original submission)](https://pq-crystals.org/kyber/)
- [CRYSTALS-Dilithium (original submission)](https://pq-crystals.org/dilithium/)