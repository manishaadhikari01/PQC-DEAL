import unittest
import random

from ml_dsa.polynomial import Polynomial
from ml_dsa.ntt import NTT

Q = 8380417
D = 13
N = 256

class TestNTT(unittest.TestCase):

    def test_ntt_round_trip(self):
        ntt = NTT()

        for trial in range(500):

            a = [
                random.randrange(Q)
                for _ in range(N)
            ]

            a_ntt = ntt.toNTT(a)
            recovered = ntt.fromNTT(a_ntt)

            self.assertEqual(
                recovered,
                a,
                f"NTT round-trip failed on trial {trial}"
            )

    def test_ntt_multiplication(self):

        ntt = NTT()
        poly = Polynomial()

        for trial in range(500):

            # Random polynomials
            a = [
                random.randrange(Q)
                for _ in range(N)
            ]

            b = [
                random.randrange(Q)
                for _ in range(N)
            ]

            # -------------------------------
            # Normal schoolbook multiplication
            # -------------------------------

            expected = poly.poly_mul(a, b)

            # -------------------------------
            # NTT multiplication
            # -------------------------------

            a_ntt = ntt.toNTT(a)
            b_ntt = ntt.toNTT(b)

            product_ntt = ntt.multiply_ntts(
                a_ntt,
                b_ntt
            )

            result = ntt.fromNTT(product_ntt)
            # -------------------------------
            # Compare
            # -------------------------------

            self.assertEqual(
                result,
                expected,
                f"NTT multiplication failed on trial {trial}"
            )


if __name__ == "__main__":
    unittest.main()
