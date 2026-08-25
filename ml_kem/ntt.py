class NTT():
    def __init__(self):
        pass

    @staticmethod
    def BitRev7(num, bits = 7):
        rev = 0
        for _ in range(bits):
            rev = (rev << 1) | (num &1)
            num >>=1

        return rev


    def toNTT(self, coffs:list[int]):
        coffs_ntt = coffs.copy()
        i ,length =1,128
        while length >=2:
            start = 0
            while start <256:
                zeta = pow(17, NTT.BitRev7(i), 3329)
                i +=1
                for j in range(start,start+length):
                    t = (zeta * coffs_ntt[j+length]  )% 3329  #this is the butterfly operation {a + ζb, a − ζb}
                    coffs_ntt[j+length]= (coffs_ntt[j]-t)% 3329
                    coffs_ntt[j] = (coffs_ntt[j] + t) % 3329
                start += 2*length
            length //=2
        return  coffs_ntt


    def fromNTT(self, coffs_ntt:list):
        coffs = coffs_ntt.copy()
        length, i = 2,127
        while length<=128:
            start = 0
            while start <256:

                zeta = pow(17, NTT.BitRev7(i), 3329)
                i -=1
                for j in range(start, start+length):
                    t = coffs [j] % 3329
                    coffs[j] = (t + coffs[j+ length]) %3329
                    coffs [ j+length] = (zeta * (coffs[j+length]-t))% 3329
                start += 2*length
            length *= 2
        for i in range(256):
            coffs[i] = (coffs[i] * 3303) % 3329

        return coffs

    @staticmethod
    def basecasemultiply(a0,a1,b0,b1,zeta):
        q =3329
        c0 = (a0*b0+a1*b1*zeta) % q
        c1 = (a0*b1 +a1*b0) % q
        return c0,c1


    def multiplyntts(self, f:list , g:list):
        h = [0]*256
        for i in range(128):
            zeta = pow(17, (2*NTT.BitRev7(i)+1), 3329)
            h[2*i],h[2*i+1]= NTT.basecasemultiply(f[2*i],f[2*i+1],g[2*i],g[2*i+1],zeta)

        return h


#--------for testing------>
# ntt = NTT()
# test1 = Polynomial()


# f = [0] * 256
# # g = [0] * 256

# # First polynomial
# f[:16] = [
#     1, 2, 3, 4,
#     5, 6, 7, 8,
#     9, 10, 11, 12,
#     13, 14, 15, 16
# ]

# print(ntt.fromNTT(ntt.toNTT(f)))

# # Second polynomial
# g[:16] = [
#     16, 15, 14, 13,
#     12, 11, 10, 9,
#     8, 7, 6, 5,
#     4, 3, 2, 1
# ]



# normal = test1.poly_mul(f,g)  #normal textbook multiplication and the ntt multiplication give the same answer
# ntt_multiplication = ntt.multiplyntts(ntt.toNTT(f),ntt.toNTT(g))
# multiplication = ntt.fromNTT(ntt_multiplication)

# if normal==multiplication:
#     print ("yayyy")
# else:
#     print("fail")

# print(normal[:8],multiplication[:8])

# test = NTT()
# coeffs = list(range(256))
# # print(coeffs)

# coeffs_ntt = (test.toNTT(coeffs))   
# # print (coeffs_ntt)
# op =test.fromNTT(coeffs_ntt)
# # print (op)
# # for i in range(256):
# #     if op[i] != coeffs[i]:
# #         print(i, coeffs[i], op[i])
# #         # break
# if op == coeffs:
#     print ("yayyy")
# else:
#     print("failed")

