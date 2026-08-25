import unittest
import random

from ml_dsa.sampling import Sampling

Q = 8380417
D = 13
N = 256


class test_sampling(unittest.TestCase):
    def setUp(self):
        self.sampler = Sampling()

    #expand A

    def test_expandA_reproducible(self):

        rho = bytes(range(32))

        a1 = self.sampler.ExpandA(rho, 0, 0)
        a2 = self.sampler.ExpandA(rho, 0, 0)

        self.assertEqual(a1, a2)

    def test_expandA_range(self):

        rho = bytes(range(32))

        for i in range(6):
            for j in range(5):

                poly = self.sampler.ExpandA(rho, j, i)

                self.assertEqual(len(poly), 256)

                for c in poly:
                    self.assertGreaterEqual(c, 0)
                    self.assertLess(c, Q)

    #expand s

    def test_expandS_reproducible(self):

        # rho' is 64 bytes
        rho = bytes(range(64))

        s1 = self.sampler.ExpandS(rho, 0)
        s2 = self.sampler.ExpandS(rho, 0)

        self.assertEqual(s1, s2)

    def test_expandS_range(self):

        rho = bytes(range(64))

        poly = self.sampler.ExpandS(rho, 0)

        self.assertEqual(len(poly), 256)

        for c in poly:
            self.assertGreaterEqual(
                c,
                -self.sampler.eta
            )

            self.assertLessEqual(
                c,
                self.sampler.eta
            )

    
    #sampleInBall

    def test_sample_in_ball_fixed_seed(self):

        seed = bytes(range(32))

        c1 = self.sampler.SampleInBall(seed)
        c2 = self.sampler.SampleInBall(seed)

        self.assertEqual(c1, c2)

    def test_sample_in_ball_properties(self):

        for _ in range(500):

            seed = bytes(
                random.getrandbits(8)
                for _ in range(32)
            )

            c = self.sampler.SampleInBall(seed)

            # Must contain exactly 256 coefficients
            self.assertEqual(len(c), 256)

            # Every coefficient must be -1, 0, or +1
            for x in c:
                self.assertIn(x, [-1, 0, 1])

            # Exactly tau non-zero coefficients
            nonzero = sum(
                1 for x in c
                if x != 0
            )

            self.assertEqual(
                nonzero,
                self.sampler.tao
            )

if __name__ == "__main__":
    unittest.main()
