from . import hashes
from . import byte_utils


class Sampling:

    def SampleNTT(self,b:bytes,i:bytes,j:bytes):
        ctx = hashes.xof(b,i,j)
        q = 3329
        k,m=0,0
        A=[0]*256
        while k<256:
            C = ctx[m*3:m*3+3]
            m+=1
            d1 = C[0]+256*(C[1]%16)                 #splitting the 3 bytes into 2 , 12 bit sequences where d1 = C[0]+ (lower nibble of C1 << 8) and d2 = (upper nibble of C1) + (C2 << 4)
            d2 = (C[1]//16 )+(16*C[2])
            if d1<q:
                A[k]=d1
                k+=1
            if d2<q and k<256:
                A[k] = d2
                k+=1

        return A

    def SamplePolyCBD(self,B:bytes ):   # for implementation simplification i have not used the eta =3 just hardcoded eta =2 acc to mlkem768
        f=[0]*256
        b= byte_utils.BytesToBits(B)
        j=0
        for i in range(256):
            x = b[j] + b[(j+1)]
            y = b[(j+2)] + b[(j+3)]
            j+=4
            f[i]= (x-y)% 3329
        return f   




# b2 = os.urandom(128)
# # b = os.urandom(32)
# # i = os.urandom(1)
# # j = os.urandom(1)



# test = Sampling()
# A = test.SamplePolyCBD(b2)
# # print(test.SampleNTT(b,i,j))
# print(A)     

