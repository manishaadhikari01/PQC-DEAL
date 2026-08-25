from .ntt import NTT

class Polynomial:
    def __init__(self):
        pass

    def poly_add(self, a, b):
        return [(a[i] + b[i]) % 3329 for i in range(256)]

    def poly_sub(self, a, b):
        return [(a[i] - b[i]) % 3329 for i in range(256)]

    def poly_mul(self, a, b):
        temp = [0] * (2 * 256 - 1)

        for i in range(256):
            for j in range(256):
                temp[i + j] += a[i] * b[j]

        for k in range(256, 2 * 256 - 1):
            temp[k - 256] -= temp[k]

        return [x % 3329 for x in temp[:256]]

class PolynomialNTT():
    def __init__(self):
        self.ntt = NTT()
        self.poly = Polynomial()

    def vector_add(self,a,b):
        result = [0]*3
        for i in range(3):
            result[i] = self.poly.poly_add(a[i],b[i])
        return result

    def vector_dot_ntt(self, a, b):
        if len(a) != len(b):
            raise ValueError("Vectors must have the same length.")

        result = [0] * 256

        for i in range(len(a)):
            temp = self.ntt.multiplyntts(a[i], b[i])
            result = self.poly.poly_add(result, temp)

        return result
            
    def matrix_vector_mul_ntt(self, A, s):
        result = [[0] * 256 for _ in range(3)]
        for i in range(3):
            for j in range(3):
                temp = self.ntt.multiplyntts(A[i][j], s[j])
                result[i] = self.poly.poly_add(result[i],temp)
        return result

class matrix():
    def transpose(self , A):
        for i in range(3):
            for j in range(i,3):
                A[i][j] , A[j][i]= A[j][i], A[i][j]
        return A
        

    

# a = [1,2,3,4]
# b = [5,6,7,8]
# poly= Polynomial(17,len(a))


# print(poly.poly_add(a,b)) 
# print(poly.poly_sub(a,b))   
# print(poly.poly_mul(a,b))   
    
