from . import hashes
from . import utils

class Sampling:

    def __init__(self):
        self.eta = 2
        self.tao = 39
        self.gamma1 = 2**17

    def ExpandA(self, rho, j , i ):
        P = []
        q = 8380417   
        seed = rho + bytes([j])+bytes([i])
        ctx = hashes.G_init()
        ctx = hashes.G_absorb (ctx,seed)
        x = 0
        while x<256:
            z = hashes.G_squeeze(ctx,3)
            z2 = z[2] & 0x7F
            coff = 2**16 * z2 + 2**8 * z[1] +z[0]
            if coff < q:
                P.append(coff)
                x +=1
        return P

    def ExpandS(self, rho, r):
        P = []
        seed = rho + r.to_bytes(2, byteorder="little")
        ctx = hashes.H_init()
        ctx = hashes.H_absorb(ctx, seed)
        while len(P) <256:
            z = hashes.H_squeeze(ctx, 1)[0]
            z0 = z & 0x0F
            z1 = z >> 4
            if self.eta ==2 and z0 <15:
                z0 = z0 % 5
                P.append(2 - z0)
            elif self.eta == 4 and z0< 9:
                z0 = z0 % 9
                P.append(4 - z0)

            if len(P) >= 256:
                break

            if self.eta ==2 and z1 <15:
                z1 = z1 % 5
                P.append(2 - z1)
            elif self.eta == 4 and z1< 9:
                z1 = z1 % 9
                P.append(4 - z1)

        return P

    def SampleInBall(self,seed):
        c = [0]*256
        ctx = hashes.H_init()
        ctx = hashes.H_absorb(ctx,seed)
        s = hashes.H_squeeze(ctx,8)
        h = utils.BytesToBits(s)
        for i in range(256-self.tao,256):
            j = hashes.H_squeeze(ctx,1)
            while int.from_bytes(j,byteorder='big')>i:
                j = hashes.H_squeeze(ctx,1)
            j = int.from_bytes(j,byteorder='big')    
            c[i]= c[j]
            c[j]= ((-1)**h[i+self.tao-256])
        return c

    def ExpandMask(self, rho, kappa,i):
        if self.gamma1 == (1 << 17):
            bit_count = 18
            total_bytes = 576#(256*18)//8
        else:
            bit_count = 20
            total_bytes = 640

        seed = rho + int.to_bytes(kappa+i,2,"little")
        ctx = hashes.H(seed,total_bytes)
        r = int.from_bytes(ctx,"little")
        mask = (1<<bit_count) - 1
        coeffs =[self.gamma1 - ((r>> bit_count * i) & mask) for i in range(256)]
        return coeffs

    # we convert the random string into a big integer , create  a mask representing the largest number we can have with bit_len number of bits(1111...) and then do and of it withthe integer while continusoly shifting it right.




