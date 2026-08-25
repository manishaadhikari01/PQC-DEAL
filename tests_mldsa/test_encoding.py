import unittest
import random

from ml_dsa.utils import Byte_utils,Encode,Rounding


class TestRounding(unittest.TestCase):

    def setUp(self):
        self.rounding = Rounding()

    def test_gamma2(self):
        self.assertEqual(
            self.rounding.gamma2,
            95232
        )

    def test_decompose_reconstruction(self):

        for _ in range(10000):

            r = random.randrange(self.rounding.q)

            r1, r0 = self.rounding.decompose(r)

            reconstructed = (
                r1 * 2 * self.rounding.gamma2 + r0
            ) % self.rounding.q

            self.assertEqual(
                reconstructed,
                r
            )

    def test_high_low_bits(self):

        for _ in range(10000):

            r = random.randrange(self.rounding.q)

            r1, r0 = self.rounding.decompose(r)

            self.assertEqual(
                self.rounding.highbits(r),
                r1
            )

            self.assertEqual(
                self.rounding.lowbits(r),
                r0
            )

    def test_make_hint(self):

        for _ in range(10000):

            r = random.randrange(self.rounding.q)
            z = random.randint(-1000, 1000)

            h = self.rounding.MakeHint(z, r)

            expected = int(
                self.rounding.highbits(r + z)
                != self.rounding.highbits(r)
            )

            self.assertEqual(h, expected)

            self.assertIn(h, [0, 1])


if __name__ == "__main__":
    unittest.main()