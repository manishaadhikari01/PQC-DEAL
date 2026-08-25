import unittest
import random
from ml_dsa import hashes


from ml_dsa.ml_dsa import ML_DSA, ML_DSA_INTERNAL


Q = 8380417
N = 256


class TestSigningInternals(unittest.TestCase):

    def setUp(self):
        self.dsa = ML_DSA()
        self.internal = ML_DSA_INTERNAL()

        # Fixed values so every test is reproducible
        self.seed = bytes(range(32))
        self.message = b"hello ML-DSA"
        self.rnd = bytes(range(32, 64))

        self.pk, self.sk = self.internal.keygen_internal(self.seed)

        (
            self.rho,
            self.K,
            self.tr,
            self.s1,
            self.s2,
            self.t0
        ) = self.internal.encode.skDecode(self.sk)

    # =========================================================
    # 1. Secret-key decoding
    # =========================================================

    def test_secret_key_decoding(self):

        self.assertEqual(len(self.rho), 32)
        self.assertEqual(len(self.K), 32)
        self.assertEqual(len(self.tr), 64)

        self.assertEqual(
            len(self.s1),
            self.internal.l
        )

        self.assertEqual(
            len(self.s2),
            self.internal.k
        )

        self.assertEqual(
            len(self.t0),
            self.internal.k
        )

        for poly in self.s1:
            self.assertEqual(len(poly), N)

        for poly in self.s2:
            self.assertEqual(len(poly), N)

        for poly in self.t0:
            self.assertEqual(len(poly), N)

    # =========================================================
    # 2. NTT(s1), NTT(s2), NTT(t0) round trip
    # =========================================================

    def test_secret_vectors_ntt_roundtrip(self):

        for poly in self.s1:

            poly_ntt = self.internal.ntt.toNTT(poly)
            recovered = self.internal.ntt.fromNTT(poly_ntt)

            self.assertEqual(
                recovered,
                [x % Q for x in poly]
            )

        for poly in self.s2:

            poly_ntt = self.internal.ntt.toNTT(poly)
            recovered = self.internal.ntt.fromNTT(poly_ntt)

            self.assertEqual(
                recovered,
                [x % Q for x in poly]
            )

        for poly in self.t0:

            poly_ntt = self.internal.ntt.toNTT(poly)
            recovered = self.internal.ntt.fromNTT(poly_ntt)

            self.assertEqual(
                recovered,
                [x % Q for x in poly]
            )

    # =========================================================
    # 3. Matrix A generation
    # =========================================================

    def test_matrix_A(self):

        A = [
            [0] * self.internal.l
            for _ in range(self.internal.k)
        ]

        for i in range(self.internal.k):
            for j in range(self.internal.l):
                A[i][j] = self.internal.sample.ExpandA(
                    self.rho,
                    j,
                    i
                )

        self.assertEqual(
            len(A),
            self.internal.k
        )

        for row in A:

            self.assertEqual(
                len(row),
                self.internal.l
            )

            for poly in row:

                self.assertEqual(
                    len(poly),
                    N
                )

                for c in poly:
                    self.assertGreaterEqual(c, 0)
                    self.assertLess(c, Q)

    # =========================================================
    # 4. mu = H(tr || M')
    # =========================================================

    def test_mu(self):

        M_dash = self.message

        mu1 = hashes.H(
            self.tr + M_dash,
            64
        )

        mu2 = hashes.H(
            self.tr + M_dash,
            64
        )

        self.assertEqual(mu1, mu2)
        self.assertEqual(len(mu1), 64)

    # =========================================================
    # 5. rho_prime reproducibility
    # =========================================================

    def test_rho_prime(self):

        mu = hashes.H(
            self.tr + self.message,
            64
        )

        rho_prime_1 = hashes.H(
            self.K + self.rnd + mu,
            64
        )

        rho_prime_2 = hashes.H(
            self.K + self.rnd + mu,
            64
        )

        self.assertEqual(
            rho_prime_1,
            rho_prime_2
        )

        self.assertEqual(
            len(rho_prime_1),
            64
        )

    # =========================================================
    # 6. ExpandMask
    # =========================================================

    def test_expand_mask(self):

        mu = hashes.H(
            self.tr + self.message,
            64
        )

        rho_prime = hashes.H(
            self.K + self.rnd + mu,
            64
        )

        y = [
            self.internal.sample.ExpandMask(
                rho_prime,
                0,
                i
            )
            for i in range(self.internal.l)
        ]

        self.assertEqual(
            len(y),
            self.internal.l
        )

        for poly in y:

            self.assertEqual(
                len(poly),
                N
            )

            for c in poly:

                # ExpandMask range:
                self.assertGreaterEqual(
                    c,
                    -self.internal.gamma1 + 1
                )

                self.assertLessEqual(
                    c,
                    self.internal.gamma1
                )

    # =========================================================
    # 7. A * y
    # =========================================================

    def test_A_times_y(self):

        mu = hashes.H(
            self.tr + self.message,
            64
        )

        rho_prime = hashes.H(
            self.K + self.rnd + mu,
            64
        )

        y = [
            self.internal.sample.ExpandMask(
                rho_prime,
                0,
                i
            )
            for i in range(self.internal.l)
        ]

        y_ntt = [
            self.internal.ntt.toNTT(poly)
            for poly in y
        ]

        A = [
            [
                self.internal.sample.ExpandA(
                    self.rho,
                    j,
                    i
                )
                for j in range(self.internal.l)
            ]
            for i in range(self.internal.k)
        ]

        w_ntt = self.internal.poly.matrix_vector_mul_ntt(
            A,
            y_ntt
        )

        w = [
            self.internal.ntt.fromNTT(poly)
            for poly in w_ntt
        ]

        self.assertEqual(
            len(w),
            self.internal.k
        )

        for poly in w:
            self.assertEqual(len(poly), N)

    # =========================================================
    # 8. HighBits(w)
    # =========================================================

    def test_w1_generation(self):

        mu = hashes.H(
            self.tr + self.message,
            64
        )

        rho_prime = hashes.H(
            self.K + self.rnd + mu,
            64
        )

        y = [
            self.internal.sample.ExpandMask(
                rho_prime,
                0,
                i
            )
            for i in range(self.internal.l)
        ]

        y_ntt = [
            self.internal.ntt.toNTT(poly)
            for poly in y
        ]

        A = [
            [
                self.internal.sample.ExpandA(
                    self.rho,
                    j,
                    i
                )
                for j in range(self.internal.l)
            ]
            for i in range(self.internal.k)
        ]

        w_ntt = self.internal.poly.matrix_vector_mul_ntt(
            A,
            y_ntt
        )

        w = [
            self.internal.ntt.fromNTT(poly)
            for poly in w_ntt
        ]

        w1 = [
            [
                self.internal.round.highbits(x)
                for x in poly
            ]
            for poly in w
        ]

        self.assertEqual(
            len(w1),
            self.internal.k
        )

        for poly in w1:

            self.assertEqual(
                len(poly),
                N
            )

    # =========================================================
    # 9. c_tilde reproducibility
    # =========================================================

    def test_challenge_hash(self):

        mu = hashes.H(
            self.tr + self.message,
            64
        )

        rho_prime = hashes.H(
            self.K + self.rnd + mu,
            64
        )

        y = [
            self.internal.sample.ExpandMask(
                rho_prime,
                0,
                i
            )
            for i in range(self.internal.l)
        ]

        y_ntt = [
            self.internal.ntt.toNTT(poly)
            for poly in y
        ]

        A = [
            [
                self.internal.sample.ExpandA(
                    self.rho,
                    j,
                    i
                )
                for j in range(self.internal.l)
            ]
            for i in range(self.internal.k)
        ]

        w_ntt = self.internal.poly.matrix_vector_mul_ntt(
            A,
            y_ntt
        )

        w = [
            self.internal.ntt.fromNTT(poly)
            for poly in w_ntt
        ]

        w1 = [
            [
                self.internal.round.highbits(x)
                for x in poly
            ]
            for poly in w
        ]

        w1_encoded = self.internal.encode.w1Encode(w1)

        c_tilde = hashes.H(
            mu + w1_encoded,
            self.internal.tilde_bytes
        )

        self.assertEqual(
            len(c_tilde),
            self.internal.tilde_bytes
        )

    # =========================================================
    # 10. SampleInBall
    # =========================================================

    def test_challenge_polynomial(self):

        c_tilde = bytes(range(32))

        c = self.internal.sample.SampleInBall(
            c_tilde
        )

        self.assertEqual(
            len(c),
            N
        )

        nonzero = 0

        for x in c:

            self.assertIn(
                x,
                [-1, 0, 1]
            )

            if x != 0:
                nonzero += 1

        self.assertEqual(
            nonzero, 39        )

    # =========================================================
    # 11. c*s1 and c*s2
    # =========================================================

    def test_challenge_multiplication(self):

        c = self.internal.sample.SampleInBall(
            bytes(range(32))
        )

        c_ntt = self.internal.ntt.toNTT(c)

        s1_ntt = [
            self.internal.ntt.toNTT(poly)
            for poly in self.s1
        ]

        s2_ntt = [
            self.internal.ntt.toNTT(poly)
            for poly in self.s2
        ]

        cs1_ntt = self.internal.poly.scalar_vector_mul_ntt(
            c_ntt,
            s1_ntt
        )

        cs2_ntt = self.internal.poly.scalar_vector_mul_ntt(
            c_ntt,
            s2_ntt
        )

        cs1 = [
            self.internal.ntt.fromNTT(poly)
            for poly in cs1_ntt
        ]

        cs2 = [
            self.internal.ntt.fromNTT(poly)
            for poly in cs2_ntt
        ]

        self.assertEqual(
            len(cs1),
            self.internal.l
        )

        self.assertEqual(
            len(cs2),
            self.internal.k
        )

        for poly in cs1:
            self.assertEqual(len(poly), N)

        for poly in cs2:
            self.assertEqual(len(poly), N)

    # =========================================================
    # 12. z = y + c*s1
    # =========================================================

    def test_z_computation(self):

        # Small direct test of the operation
        y = [
            [random.randint(-10, 10) for _ in range(N)]
            for _ in range(self.internal.l)
        ]

        cs1 = [
            [random.randint(-10, 10) for _ in range(N)]
            for _ in range(self.internal.l)
        ]

        z = [
            self.internal.poly.poly_add(
                y[i],
                cs1[i]
            )
            for i in range(self.internal.l)
        ]

        for i in range(self.internal.l):
            for j in range(N):

                expected = (
                    y[i][j] + cs1[i][j]
                ) % Q

                self.assertEqual(
                    z[i][j],
                    expected
                )

    # =========================================================
    # 13. Norm bound
    # =========================================================

    def test_z_bound(self):

        z = [
            [
                random.randint(
                    -self.internal.gamma1 + 1,
                    self.internal.gamma1
                )
                for _ in range(N)
            ]
            for _ in range(self.internal.l)
        ]

        self.assertFalse(
            self.internal.round.check_norm_bound(
                z,
                self.internal.gamma1 - self.internal.beta
            )
        )

    # =========================================================
    # 14. MakeHint
    # =========================================================

    def test_hint_generation(self):

        r = [
            [
                random.randrange(Q)
                for _ in range(N)
            ]
            for _ in range(self.internal.k)
        ]

        z = [
            [
                random.randint(-100, 100)
                for _ in range(N)
            ]
            for _ in range(self.internal.k)
        ]

        h = self.internal.round.MakeHintVector(
            z,
            r
        )

        self.assertEqual(
            len(h),
            self.internal.k
        )

        for poly in h:

            self.assertEqual(
                len(poly),
                N
            )

            for bit in poly:
                self.assertIn(
                    bit,
                    [0, 1]
                )

    # =========================================================
    # 15. Hint weight
    # =========================================================

    def test_hint_weight(self):

        h = [
            [0] * N
            for _ in range(self.internal.k)
        ]

        # Manually create a known hint
        h[0][0] = 1
        h[1][10] = 1
        h[2][20] = 1

        weight = self.internal.round.sum_hint(h)

        self.assertEqual(
            weight,
            3
        )

    # =========================================================
    # 16. Full signing
    # =========================================================

    def test_full_signing(self):

        sig = self.dsa.sign(
            self.sk,
            self.message
        )

        self.assertIsInstance(
            sig,
            bytes
        )

        self.assertGreater(
            len(sig),
            0
        )

    # =========================================================
    # 17. Full sign → verify
    # =========================================================

    def test_sign_verify(self):

        sig = self.dsa.sign(
            self.sk,
            self.message
        )

        valid = self.dsa.verify(
            self.pk,
            self.message,
            sig
        )

        self.assertTrue(valid)

    # =========================================================
    # 18. Modified message must fail
    # =========================================================

    def test_modified_message(self):

        sig = self.dsa.sign(
            self.sk,
            self.message
        )

        valid = self.dsa.verify(
            self.pk,
            b"something else",
            sig
        )

        self.assertFalse(valid)


if __name__ == "__main__":
    unittest.main()