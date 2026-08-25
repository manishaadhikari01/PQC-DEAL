from . import hashes
from .sampling import Sampling
from .ntt import NTT
from .ring import Polynomial, PolynomialNTT , matrix
from . import byte_utils

class k_pke():
    def __init__(self):

        self.sample = Sampling()
        self.ntt = NTT()
        self.polyntt = PolynomialNTT()
        self.matrix = matrix()
        self.poly = Polynomial()

    def k_pke_keygen(self, d:bytes):
        seed = d + bytes([3])
        rho, sigma = hashes.G(seed)
        # genrating the matrix A 3*3
        A = [[0] * 3 for _ in range(3)]
        for i in range(3):
            for j in range(3):
                A[i][j] = self.sample.SampleNTT(rho,bytes([j]),bytes([i]))

        #genrating the error and secret vectors
        s=[0]*3
        e=[0]*3
        N =0
        for i in range(3):
            B = hashes.prf(sigma, bytes([N]), 2)
            s[i]= self.sample.SamplePolyCBD(B)
            N +=1
        for i in range(3):
            B = hashes.prf(sigma, bytes([N]), 2)
            e[i]= self.sample.SamplePolyCBD(B)
            N +=1

        s_ntt = [self.ntt.toNTT(poly) for poly in s]
        e_ntt = [self.ntt.toNTT(poly) for poly in e]
        temp_vector = (self.polyntt.matrix_vector_mul_ntt(A,s_ntt))
        t_ntt = self.polyntt.vector_add(temp_vector, e_ntt)

        encrypt_key=b""
        decrypt_key=b""

        for i in range(3):
            encrypt_key += byte_utils.ByteEncode(t_ntt[i],12)
        encrypt_key = encrypt_key + (rho)

        for i in range(3):
            decrypt_key += byte_utils.ByteEncode(s_ntt[i],12)

        return encrypt_key, decrypt_key

    def k_pke_encrypt(self, ek,m,r):
        N =0
        t_ntt = []
        for i in range (3):
            t_ntt.append(byte_utils.ByteDecode(ek[i*384: 384*(i+1)],12))
        rho = ek [384*3: 384*3 +32]

        # genrating the matrix A 3*3
        A = [[0] * 3 for _ in range(3)]
        for i in range(3):
            for j in range(3):
                A[i][j] = self.sample.SampleNTT(rho,bytes([j]),bytes([i]))

        y = [0]*3
        for i in range(3):
            B = hashes.prf(r, bytes([N]), 2)
            y[i]= self.sample.SamplePolyCBD(B)
            N +=1

        e1 = [0]*3
        for i in range(3):
            B = hashes.prf(r, bytes([N]), 2)
            e1[i]=self.sample.SamplePolyCBD(B)
            N+=1

        e2 = self.sample.SamplePolyCBD(hashes.prf(r, bytes([N]), 2))

        y_ntt = [self.ntt.toNTT(poly) for poly in y]

        A_transpose = self.matrix.transpose(A)
        

        temp_vector_ntt = self.polyntt.matrix_vector_mul_ntt(A_transpose,y_ntt)
        temp_vector = [self.ntt.fromNTT(poly) for poly in temp_vector_ntt]

        u = self.polyntt.vector_add(temp_vector,e1)
        mu = byte_utils.decompress_poly(byte_utils.ByteDecode(m,1),1)

        v =  self.ntt.fromNTT(self.polyntt.vector_dot_ntt(t_ntt,y_ntt))
        v = self.poly.poly_add((self.poly.poly_add(v,e2)),mu)

        c1 = b""

        for poly in u:
            compressed = byte_utils.compress_poly(poly, 10)
            c1 += byte_utils.ByteEncode(compressed, 10)

        c2 = byte_utils.ByteEncode(byte_utils.compress_poly(v, 4), 4)

        return c1+c2

    def k_pke_decrypt(self, decrypt_key, c):

        c1 = c[0:960]   #32*10*3=960
        c2 =c[960:1088]  # 𝑐[32*𝑑𝑢*𝑘 ∶ 32*(𝑑𝑢*𝑘 + 𝑑𝑣)]

        u_dash = []
        for i in range(3):
            temp = byte_utils.decompress_poly(byte_utils.ByteDecode(c1[i*320: i*320+320], 10),10)   # we have k compressed polynomials of each 32×du=320 bytes, so we sliced them like it
            u_dash.append(temp)
        v_dash = byte_utils.decompress_poly(byte_utils.ByteDecode(c2, 4),4)

        s_ntt = []
        for i in range(3):
            s_ntt.append(byte_utils.ByteDecode(decrypt_key[i*384:(i+1)*384],12))
        u_dash = [self.ntt.toNTT(poly) for poly in u_dash]
        temp1 = self.ntt.fromNTT(self.polyntt.vector_dot_ntt(s_ntt,u_dash))
        w = self.poly.poly_sub(v_dash , temp1)
        m = byte_utils.ByteEncode((byte_utils.compress_poly(w,1)),1)
        return m

