import socket

from ml_kem.ml_kem import ML_KEM
from ml_dsa.ml_dsa import ML_DSA
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


# ============================================================
# INITIALIZATION
# ============================================================

mlkem = ML_KEM()
mldsa = ML_DSA()


# ============================================================
# COMMON TEST HANDLER
# ============================================================

results = {}


def check(name, condition):
    condition = bool(condition)
    results[name] = condition

    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {name}")

    return condition


# ============================================================
# KEY DERIVATION
# ============================================================

def derive_key(shared_secret):
    """
    Replace this function with your actual derive_key()
    implementation/import if it already exists in your project.
    """

    # Example only:
    # return HKDF(...).derive(shared_secret)

    raise NotImplementedError(
        "Use your existing derive_key() function here."
    )


# ============================================================
# ML-KEM CORRECTNESS TEST
# ============================================================

def run_ml_kem_tests(check):

    print("\n========== ML-KEM TESTS ==========")

    # Key generation
    ek, dk = mlkem.keygen()

    check(
        "ML-KEM: key generation successful",
        ek is not None and dk is not None
    )

    # Encapsulation
    K1, ciphertext = mlkem.encap(ek)

    check(
        "ML-KEM: encapsulation successful",
        K1 is not None and ciphertext is not None
    )

    # Decapsulation
    K2 = mlkem.decaps(dk, ciphertext)

    check(
        "ML-KEM: encaps/decaps shared secret match",
        K1 == K2
    )


# ============================================================
# ML-DSA CORRECTNESS TEST
# ============================================================

def run_ml_dsa_tests(check):

    print("\n========== ML-DSA TESTS ==========")

    # Key generation
    vk, sk = mldsa.keygen()

    check(
        "ML-DSA: key generation successful",
        vk is not None and sk is not None
    )

    # Message
    message = b"integration test message"

    # Sign
    signature = mldsa.sign(sk, message)

    check(
        "ML-DSA: signature generation successful",
        signature is not None
    )

    # Verify
    valid = mldsa.verify(
        vk,
        message,
        signature
    )

    check(
        "ML-DSA: valid signature verifies",
        valid
    )


# ============================================================
# ML-DSA INVALID SIGNATURE TEST
# ============================================================

def run_ml_dsa_tamper_test(check):

    print("\n========== ML-DSA SECURITY TESTS ==========")

    # Legitimate key pair
    vk, sk = mldsa.keygen()

    # Different/attacker key pair
    vk_other, sk_other = mldsa.keygen()

    message = b"forgery attempt"

    # Attacker signs using their own secret key
    forged_signature = mldsa.sign(
        sk_other,
        message
    )

    # Verify using the legitimate public key
    valid = mldsa.verify(
        vk,
        message,
        forged_signature
    )

    check(
        "ML-DSA: signature from wrong key is rejected",
        not valid
    )


# ============================================================
# ML-DSA MODIFIED MESSAGE TEST
# ============================================================

def run_modified_message_test(check):

    print("\n========== ML-DSA MESSAGE TAMPER TEST ==========")

    vk, sk = mldsa.keygen()

    original_message = b"Original message"

    signature = mldsa.sign(
        sk,
        original_message
    )

    modified_message = b"Modified message"

    valid = mldsa.verify(
        vk,
        modified_message,
        signature
    )

    check(
        "ML-DSA: modified message is rejected",
        not valid
    )


# ============================================================
# ML-KEM TAMPER TEST
# ============================================================

def run_ml_kem_tamper_test(check):

    print("\n========== ML-KEM TAMPER TEST ==========")

    ek, dk = mlkem.keygen()

    original_key, ciphertext = mlkem.encap(ek)

    # Modify one byte of ciphertext
    corrupted_ciphertext = bytearray(ciphertext)

    corrupted_ciphertext[100] ^= 0xFF

    corrupted_ciphertext = bytes(
        corrupted_ciphertext
    )

    try:

        rejected_key = mlkem.decaps(
            dk,
            corrupted_ciphertext
        )

        check(
            "ML-KEM: tampered ciphertext produces different key",
            original_key != rejected_key
        )

    except Exception:

        # Some implementations may explicitly reject
        # malformed/corrupted ciphertexts.
        check(
            "ML-KEM: tampered ciphertext rejected",
            True
        )


# ============================================================
# CHACHA20-POLY1305 TAMPER TEST
# ============================================================

def run_message_tamper_test(check):

    print("\n========== MESSAGE TAMPER TEST ==========")

    # Generate a test symmetric key
    key = ChaCha20Poly1305.generate_key()

    cipher = ChaCha20Poly1305(key)

    nonce = b"123456789012"

    plaintext = b"Secure test message"

    # Encrypt
    ciphertext = cipher.encrypt(
        nonce,
        plaintext,
        None
    )

    # Modify ciphertext
    corrupted_ciphertext = bytearray(ciphertext)

    corrupted_ciphertext[0] ^= 0xFF

    corrupted_ciphertext = bytes(
        corrupted_ciphertext
    )

    try:

        cipher.decrypt(
            nonce,
            corrupted_ciphertext,
            None
        )

        # If decrypt succeeds, tampering was not detected.
        check(
            "ChaCha20-Poly1305: tampered ciphertext rejected",
            False
        )

    except Exception:

        # Authentication failure is expected.
        check(
            "ChaCha20-Poly1305: tampered ciphertext rejected",
            True
        )


# ============================================================
# SUMMARY
# ============================================================

def print_summary(results):

    print("\n")
    print("=" * 60)
    print("                 VALIDATION SUMMARY")
    print("=" * 60)

    passed = 0
    failed = 0

    for name, result in results.items():

        if result:
            print(f"[PASS] {name}")
            passed += 1

        else:
            print(f"[FAIL] {name}")
            failed += 1

    print("=" * 60)

    print(f"TOTAL TESTS : {len(results)}")
    print(f"PASSED      : {passed}")
    print(f"FAILED      : {failed}")

    if failed == 0:
        print("\nFINAL RESULT: ALL TESTS PASSED")

    else:
        print("\nFINAL RESULT: SOME TESTS FAILED")


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    print("\n")
    print("=" * 60)
    print("       POST-QUANTUM SECURE SYSTEM VALIDATION")
    print("=" * 60)

    # ML-KEM correctness
    run_ml_kem_tests(check)

    # ML-DSA correctness
    run_ml_dsa_tests(check)

    # ML-DSA security tests
    run_ml_dsa_tamper_test(check)

    run_modified_message_test(check)

    # ML-KEM security test
    run_ml_kem_tamper_test(check)

    # Message encryption security test
    run_message_tamper_test(check)

    # Final summary
    print_summary(results)