class NTT:
    def __init__(self):
        self.Q = 8380417
        self.ZETA = 1753
        self.N = 256
        self.zetas = self.generate_zetas()
        self.n_inv = pow(256, -1, self.Q)


    @staticmethod
    def BitRev8(num):
        rev = 0
        for _ in range(8):
            rev = (rev << 1) | (num & 1)
            num >>= 1
        return rev

    
    def generate_zetas(self):
        zetas = [0] * 256

        # print("GENERATING ZETAS")

        for i in range(1, 256):
            zetas[i] = pow(
                self.ZETA,
                self.BitRev8(i),
                self.Q
            )

        return zetas

    def toNTT(self, coeffs):
        a = coeffs.copy()
        zetas = self.zetas

        k = 0
        length = 128

        while length >= 1:

            start = 0

            while start < 256:

                k += 1
                zeta = zetas[k]

                for j in range(start, start + length):

                    t = (zeta * a[j + length]) % self.Q

                    a[j + length] = (
                        a[j] - t
                    ) % self.Q

                    a[j] = (
                        a[j] + t
                    ) % self.Q

                start += 2 * length

            length //= 2

        return a


    def fromNTT(self, coeffs_ntt):
        a = coeffs_ntt.copy()
        zetas = self.zetas

        k = 256
        length = 1

        while length <= 128:

            start = 0

            while start < 256:

                k -= 1
                zeta = zetas[k]

                for j in range(start, start + length):

                    t = a[j]

                    a[j] = (
                        t + a[j + length]
                    ) % self.Q

                    a[j + length] = (
                        zeta * (a[j + length] - t)
                    ) % self.Q

                start += 2 * length

            length *= 2

        # 256^(-1) mod q
        n_inv = self.n_inv
        for i in range(256):
            a[i] = (a[i] * n_inv) % self.Q

        return a


    def multiply_ntts(self, f, g):
        return [
            (a * b) % self.Q
            for a, b in zip(f, g)
        ]

    def add_ntt(self, a, b):
        return [
            (x+y) % self.Q for x,y in zip(a,b)
        ]

    def add_vector_ntt(self, v, w):
        u = []
        for i in range(len(v)):
            u.append(self.add_ntt(v[i],w[i]))
        return u

    


    
# ntt = NTT()

# a = list(range(256))

# a_ntt = ntt.toNTT(a)
# a_back = ntt.fromNTT(a_ntt)

# print(a_back == [x % NTT.Q for x in a])