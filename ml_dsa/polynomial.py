from .ntt import NTT

class Polynomial:

    def __init__(self):
        self.k=4
        self.l=4
        self.ntt = NTT()
        self.q = 8380417

    def poly_add(self, a, b):
        return [(a[i] + b[i]) % self.q for i in range(256)]

    def poly_sub(self, a, b):
            return [(a[i] - b[i]) % self.q for i in range(256)]

    def poly_mul(self, a, b):
        result = [0] * 256

        for i in range(256):
            for j in range(256):
                coeff = a[i] * b[j]
                index = i + j

                if index >= 256:
                    # X^256 = -1
                    result[index - 256] -= coeff
                else:
                    result[index] += coeff

        return [x % self.q for x in result]


    def matrix_vector_mul_ntt(self, A, s):
        result = [[0] * 256 for _ in range(self.k)]

        for i in range(self.k):
            for j in range(self.l):
                temp = self.ntt.multiply_ntts(A[i][j], s[j])
                result[i] = self.poly_add(result[i], temp)

        return result

    def vector_dot_ntt(self, a,b):
        if len(a)!=len(b):
            raise ValueError("vectors are of diffrent length")
        
        result = [0]*256

        for i in range(len(a)):
            temp = self.ntt.multiply_ntts(a[i],b[i])
            result = self.poly_add(result, temp)

        return result

    def scalar_vector_mul_ntt(self, scalar, vector):
        result = []

        for poly in vector:
            result.append(
                self.ntt.multiply_ntts(scalar, poly)
            )

        return result

    def scalar_vector_mul(self, vector, scalar):
        return [
            [(scalar * coeff) % self.q for coeff in poly]
            for poly in vector
        ]