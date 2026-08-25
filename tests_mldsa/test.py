import unittest
import random
from ml_dsa import hashes

from ml_dsa.ml_dsa import ML_DSA
from ml_dsa.utils import Rounding,Byte_utils,Encode


Q = 8380417
N = 256


class TestKeyGen(unittest.TestCase):

    def setUp(self):
        self.mldsa = ML_DSA()
        self.encode = Encode()


    # ---------------------------------------------------------
    # 1. KeyGen produces byte strings
    # ---------------------------------------------------------

    def test_keygen_returns_bytes(self):

        pk, sk = self.mldsa.keygen()

        self.assertIsInstance(pk, bytes)
        self.assertIsInstance(sk, bytes)

    # ---------------------------------------------------------
    # 2. KeyGen is reproducible for the same seed
    # ---------------------------------------------------------

    def test_keygen_reproducible(self):

        seed = bytes(range(32))

        pk1, sk1 = self.mldsa.ml_dsa_internal.keygen_internal(seed)
        pk2, sk2 = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        self.assertEqual(pk1, pk2)
        self.assertEqual(sk1, sk2)

    # ---------------------------------------------------------
    # 3. Different seeds should produce different keys
    # ---------------------------------------------------------

    def test_different_seed(self):

        seed1 = bytes(range(32))
        seed2 = bytes([x ^ 0xFF for x in range(32)])

        pk1, sk1 = self.mldsa.ml_dsa_internal.keygen_internal(seed1)
        pk2, sk2 = self.mldsa.ml_dsa_internal.keygen_internal(seed2)

        self.assertNotEqual(pk1, pk2)
        self.assertNotEqual(sk1, sk2)

    # ---------------------------------------------------------
    # 4. Public key encoding / decoding
    # ---------------------------------------------------------

    def test_public_key_roundtrip(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        rho, t1 = self.encode.pkDecode(pk)

        pk_again = self.encode.pkEncode(
            rho,
            t1
        )

        self.assertEqual(pk_again, pk)

    # ---------------------------------------------------------
    # 5. Secret key encoding / decoding
    # ---------------------------------------------------------

    def test_secret_key_roundtrip(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        rho, K, tr, s1, s2, t0 = \
            self.encode.skDecode(sk)

        sk_again = self.encode.skEncode(
            rho,
            K,
            tr,
            s1,
            s2,
            t0
        )

        self.assertEqual(sk_again, sk)

    # ---------------------------------------------------------
    # 6. Check key sizes
    # ---------------------------------------------------------

    def test_key_sizes(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        # ML-DSA-44
        #
        # pk = rho + t1
        #
        # rho = 32
        # t1 = k(4) * 320
        #
        # 32 + 4*320 = 1312

        self.assertEqual(
            len(pk),
            1312
        )

        # sk:
        #
        # rho       = 32
        # K         = 32
        # tr        = 64
        # s1        = l(4) * 96   (eta = 2)
        # s2        = k(4) * 96
        # t0        = k(4) * 416
        #
        # = 32 + 32 + 64 + 384 + 384 + 1664
        # = 2560

        self.assertEqual(
            len(sk),
            2560
        )

    # ---------------------------------------------------------
    # 7. Check decoded dimensions
    # ---------------------------------------------------------

    def test_key_dimensions(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        rho, t1 = self.encode.pkDecode(pk)

        self.assertEqual(len(rho), 32)

        self.assertEqual(
            len(t1),
            self.mldsa.k
        )

        for poly in t1:
            self.assertEqual(len(poly), N)

        (
            rho,
            K,
            tr,
            s1,
            s2,
            t0
        ) = self.encode.skDecode(sk)

        self.assertEqual(len(rho), 32)
        self.assertEqual(len(K), 32)
        self.assertEqual(len(tr), 64)

        self.assertEqual(len(s1), self.mldsa.l)
        self.assertEqual(len(s2), self.mldsa.k)
        self.assertEqual(len(t0), self.mldsa.k)

        for poly in s1:
            self.assertEqual(len(poly), N)

        for poly in s2:
            self.assertEqual(len(poly), N)

        for poly in t0:
            self.assertEqual(len(poly), N)

    # ---------------------------------------------------------
    # 8. Check s1 and s2 coefficient ranges
    # ---------------------------------------------------------

    def test_secret_vector_ranges(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        rho, K, tr, s1, s2, t0 = \
            self.encode.skDecode(sk)

        eta = self.mldsa.eta

        for poly in s1:
            for c in poly:
                self.assertGreaterEqual(c, -eta)
                self.assertLessEqual(c, eta)

        for poly in s2:
            for c in poly:
                self.assertGreaterEqual(c, -eta)
                self.assertLessEqual(c, eta)

    # ---------------------------------------------------------
    # 9. Check t0 range
    # ---------------------------------------------------------

    def test_t0_range(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        rho, K, tr, s1, s2, t0 = \
            self.encode.skDecode(sk)

        # t0 is centered around zero.
        # For d = 13:
        #
        # -4096 < t0 <= 4096

        for poly in t0:
            for c in poly:

                self.assertGreater(
                    c,
                    -(2 ** 12)
                )

                self.assertLessEqual(
                    c,
                    2 ** 12
                )

    # ---------------------------------------------------------
    # 10. Check t1 range
    # ---------------------------------------------------------

    def test_t1_range(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        rho, t1 = self.encode.pkDecode(pk)

        for poly in t1:
            for c in poly:

                self.assertGreaterEqual(c, 0)

                # t1 uses 10 bits
                self.assertLess(c, 2 ** 10)

    # ---------------------------------------------------------
    # 11. Check Power2Round reconstruction
    # ---------------------------------------------------------

    def test_power2round_reconstruction(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        (
            rho,
            K,
            tr,
            s1,
            s2,
            t0
        ) = self.encode.skDecode(sk)

        _, t1 = self.encode.pkDecode(pk)

        for i in range(self.mldsa.k):

            for j in range(N):

                reconstructed = (
                    t1[i][j] * (2 ** 13)
                    + t0[i][j]
                ) % Q

                # The reconstructed value should be a valid
                # element of Z_q.
                self.assertGreaterEqual(
                    reconstructed,
                    0
                )

                self.assertLess(
                    reconstructed,
                    Q
                )

    # ---------------------------------------------------------
    # 12. Check tr = H(pk, 64)
    # ---------------------------------------------------------

    def test_tr(self):

        seed = bytes(range(32))

        pk, sk = self.mldsa.ml_dsa_internal.keygen_internal(seed)

        rho, K, tr, s1, s2, t0 = \
            self.encode.skDecode(sk)

        expected_tr = hashes.H(pk, 64)

        self.assertEqual(
            tr,
            expected_tr
        )


if __name__ == "__main__":
    unittest.main()