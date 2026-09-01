from .drbg import AES256_CTR_DRBG
from . import hashes
from .sampling import Sampling
from .ntt import NTT
from .polynomial import  Polynomial
from . import utils
from .utils import Byte_utils,Rounding,Encode
import os


class ML_DSA:
    def __init__(self):
        self.seed = os.urandom(48) #seed for DRBG
        self.drbg = AES256_CTR_DRBG(self.seed)
        self.q = 8380417
        self.n = 256
        self.k=4
        self.l = 4
        self.eta =2
        self.gamma1 = 2**17
        self.gamma2 = (self.q -1)//88
        self.tao=39
        self.beta = 78
        self.omega = 80
        self.d =13
        self.ml_dsa_internal = ML_DSA_INTERNAL()
        

    def keygen(self):

        master_seed = self.drbg.random_bytes(32)
        if len(master_seed) == 0:
            raise ValueError("The master seed is empty")

        return self.ml_dsa_internal.keygen_internal(master_seed)

    def sign(self, sk, M, ctx:bytes = b""):
        if len(ctx) > 255:
            raise ValueError("context is longer than 255 bytes")

        rnd = self.drbg.random_bytes(32)
        if len(rnd) == 0:
            raise ValueError("The master seed is empty")
        print(type(M))

        M_dash = bytes([0]) + bytes([len(ctx)]) + ctx + M
        

        signature = self.ml_dsa_internal.sign_internal(sk,M_dash,rnd)
        return signature

    def verify(self, pk,M,signature,ctx:bytes=b""):
        if len(ctx) > 255:
                    raise ValueError("context is longer than 255 bytes")
        M_dash =  bytes([0]) + bytes([len(ctx)]) + ctx + M
        return self.ml_dsa_internal.verify_internal(pk,M_dash,signature)






class ML_DSA_INTERNAL():
    def __init__(self):
        self.q = 8380417
        self.n = 256
        self.k=4
        self.l = 4
        self.eta =2
        self.gamma1 = 2**17
        self.gamma2 = (self.q -1)//88
        self.tao=39
        self.beta = 78
        self.omega = 80
        self.d =13
        self.tilde_bytes = 32
        self.sample = Sampling()
        self.ntt = NTT()
        self.poly = Polynomial()
        self.round = Rounding()
        self.encode = Encode()

    def keygen_internal(self, seed):
        input_seed = seed + bytes([self.k]) + bytes([self.l])
        ctx = hashes.H(input_seed, 128)
        rho , rho_dash, K = ctx[:32],ctx[32:96],ctx[96:]

        # sampling matrix A
        A = [[0]*self.l for _ in range(self.k)]
        for i in range(self.k):
            for j in range(self.l):
                A[i][j] = self.sample.ExpandA(rho,j,i)

        #sampling secret vectors
        s1, s2 =[],[]
        for i in range(self.l):
            s1.append(self.sample.ExpandS(rho_dash,i))

        for i in range(self.k):
            s2.append(self.sample.ExpandS(rho_dash,i+self.l))

        s1_ntt = [self.ntt.toNTT(element) for element in s1]
        temp_ntt = self.poly.matrix_vector_mul_ntt(A,s1_ntt)
        temp = [self.ntt.fromNTT(ele) for ele in temp_ntt]

        t =[ self.poly.poly_add(temp[i],s2[i] ) for i in range(self.k)]

        t1,t0 = [],[]

        for poly in t:
            poly_t1 = []
            poly_t0 = []

            for r in poly:
                r1,r0 = self.round.power2round(r)
                poly_t1.append(r1)
                poly_t0.append(r0)

            t1.append(poly_t1)
            t0.append(poly_t0)

        pk = self.encode.pkEncode(rho,t1)
        tr = hashes.H(pk,64)
        sk = self.encode.skEncode(rho,K,tr,s1,s2,t0)


        return pk,sk

    def sign_internal(self, sk,M_dash,rnd):
        rho,K,tr,s1,s2,t0 = self.encode.skDecode(sk)
        s1_ntt = [self.ntt.toNTT(element) for element in s1]
        s2_ntt = [self.ntt.toNTT(ele) for ele in s2]
        t0_ntt = [self.ntt.toNTT(ele) for ele in t0]

        
        # sampling matrix A
        A = [[0]*self.l for _ in range(self.k)]
        for i in range(self.k):
            for j in range(self.l):
                A[i][j] = self.sample.ExpandA(rho,j,i)

        #msg representative
        mu = hashes.H((tr + M_dash) ,64)
        #master seed of this singing session 
        rho_prime = hashes.H(K+rnd+mu,64)

        #the signing loop 
        kappa = 0
        while True:
            y = [
                self.sample.ExpandMask(rho_prime, kappa, i) for i in range(self.l)
                ]
            y_ntt = [self.ntt.toNTT(ele)  for ele in y]
            w_ntt = self.poly.matrix_vector_mul_ntt(A,y_ntt)
            w = [self.ntt.fromNTT(ele) for ele in w_ntt]


            kappa += self.l

            w1 = []
            
            for i in range(self.k):
                coeffs = [ self.round.highbits(x) for x in w[i]]
                w1.append(coeffs)

            #callange polynomial
            c_tilde = hashes.H(mu + self.encode.w1Encode(w1),self.tilde_bytes)
            c = self.sample.SampleInBall(c_tilde)
            c_ntt = self.ntt.toNTT(c)

            cs1_ntt = self.poly.scalar_vector_mul_ntt(c_ntt,s1_ntt)
            cs1 = [self.ntt.fromNTT(x) for x in cs1_ntt]

            cs2_ntt = (self.poly.scalar_vector_mul_ntt(c_ntt,s2_ntt))
            cs2 = [self.ntt.fromNTT(x) for x in cs2_ntt]
            #response
            z =[0]*self.l
            for i in range(self.l):
                zi = self.poly.poly_add(y[i],cs1[i])
                z[i] = zi

            #check 1
            if self.round.check_norm_bound(z,self.gamma1 - self.beta):
                # print("REJECT: z")
                continue

        
            r0 = [0]*self.k
            for i in range(self.k):
                coeffs = (self.poly.poly_sub(w[i],cs2[i]))
                coeffs_round = [ self.round.lowbits(x) for x in coeffs
                                ]
                r0[i]= coeffs_round

            
            if self.round.check_norm_bound(r0, self.gamma2-self.beta): 
                # print("REJECT: r0")
                continue

            ct0_ntt = self.poly.scalar_vector_mul_ntt(c_ntt, t0_ntt)
            c_t0 =  [self.ntt.fromNTT(x) for x in ct0_ntt]

            if self.round.check_norm_bound(c_t0,self.gamma2):
                # print("REJECT: ct0")
                continue

            #hint
            w_minus_cs2_plus_ct0 = [0] * self.k
            for i in range(self.k):
                temp = self.poly.poly_sub(w[i], cs2[i])
                w_minus_cs2_plus_ct0[i] = self.poly.poly_add(temp, c_t0[i])
            neg_c_t0 = [
                [-x for x in c_t0[i]]
                for i in range(self.k)
            ]
            h = self.round.MakeHintVector(
                neg_c_t0,
                w_minus_cs2_plus_ct0
            )

            if self.round.sum_hint(h) > self.omega:
                # print("REJECT: hints =", self.round.sum_hint(h))
                continue

            z_centered = self.round.center_vector(z)

            return self.encode.sigEncode(z_centered,h,c_tilde,self.gamma1,self.omega)

    def verify_internal(self, pk, M_dash, signature):
        rho, t1 = self.encode.pkDecode(pk)
        z, h, c_tilde = self.encode.sigDecode(signature,self.l,self.gamma1,self.omega)
        if h is None:
            return False
        
        if self.round.sum_hint(h) > self.omega:
            return False

        # sampling matrix A
        A = [[0]*self.l for _ in range(self.k)]
        for i in range(self.k):
            for j in range(self.l):
                A[i][j] = self.sample.ExpandA(rho,j,i)

        tr = hashes.H(pk,64)
        #msg representative
        mu = hashes.H((tr + M_dash) ,64)
        
        c = self.sample.SampleInBall(c_tilde)
        c_ntt = self.ntt.toNTT(c)

        z_ntt = [self.ntt.toNTT(x) for x in z]
        t1_scaled = self.poly.scalar_vector_mul(t1, 2**self.d)
        t1_scaled_ntt = [self.ntt.toNTT(poly) for poly in t1_scaled]
        ct1_ntt = self.poly.scalar_vector_mul_ntt( c_ntt, t1_scaled_ntt)

        A_times_z = self.poly.matrix_vector_mul_ntt(A,z_ntt)
        w_prime_ntt = [
            [   
                (A_times_z[i][j] - ct1_ntt[i][j]) % self.q
                for j in range(self.n)
            ]
            for i in range(self.k)
        ]

        w_prime = [
            self.ntt.fromNTT(poly)
            for poly in w_prime_ntt
        ] 

        w1 = self.round.UseHintVector(h, w_prime)

        c_tilde_dash = hashes.H(mu + self.encode.w1Encode(w1),self.tilde_bytes)
        flag = True
        if self.round.check_norm_bound(z,self.gamma1 - self.beta):
            flag = False

        return (flag) and (c_tilde == c_tilde_dash)





# expample to test each phase
# mldsa = ML_DSA()

# Key generation


# print("PK length:", len(pk))
# print("SK length:", len(sk))

# # Message



# # Sign
# sig = dsa.sign( sk,M)

# print("Signature length:", len(sig))
# print("Signature:", sig.hex().strip)

# # Verify
# valid = dsa.verify(pk, M, sig)

# print("Verification:", valid)
# pk, sk = mldsa.keygen()
# message = b"hello"
# sig = mldsa.sign(sk, message)
# tampered = bytearray(message)
# tampered[0] ^= 0xFF
# valid = mldsa.verify(pk, bytes(tampered), sig)
# assert valid == False
# print("✓ Message integrity check passed")      
# sk2, pk2 = mldsa.keygen()
# sig = mldsa.sign(sk, message)
# valid = mldsa.verify(pk2, message, sig)
# assert valid == False
# print("✓ Key-substitution check passed")