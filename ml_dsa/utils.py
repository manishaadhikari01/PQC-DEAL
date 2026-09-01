q= 8380417
n=256

def BitsToBytes(b):
    B = [0]*(len(b)//8)
    for i in range(0,len(b)):
        B[i//8] += b[i] * (2**(i % 8))

    return bytes(B)    

def BytesToBits(B:bytes):
    C = list(B)
    b = [0]*(len(B)*8)
    for i in range(len(B)):
        for j in range(8):
            b[8*i +j]= C[i] %2
            C[i] = (C[i]//2)
    return b 


class Byte_utils():
    def __init__(self):
         self.n = 256
         self.q = 8380417

    @staticmethod
    def bit_pack(coeffs, n_bits):
        bits = [0] * (len(coeffs) * n_bits)
        for i, c in enumerate(coeffs):
            for j in range(n_bits):
                bits[i * n_bits + j] = c & 1
                c >>= 1
        return BitsToBytes(bits)    

    # @staticmethod
    # def bit_unpack(data, n_bits, n_coeffs):
    #     bits = BytesToBits(data)
    #     coeffs = []

    #     for i in range(n_coeffs):
    #         value = 0

    #         for j in range(n_bits):
    #             value |= bits[i * n_bits + j] << j

    #         coeffs.append(value)

    #     return coeffs 

    @staticmethod
    def bit_unpack(data, n_bits, n_coeffs):
        bits = BytesToBits(data)

        required_bits = n_bits * n_coeffs

        if len(bits) < required_bits:
            raise ValueError(
                f"Not enough data: got {len(bits)} bits, "
                f"need {required_bits} bits "
                f"({n_coeffs} coefficients × {n_bits} bits)"
            )

        coeffs = []

        for i in range(n_coeffs):
            value = 0

            for j in range(n_bits):
                value |= bits[i * n_bits + j] << j

            coeffs.append(value)

        return coeffs
            
    def BitPackSigned(self,w,a,b):
        bit_len = (a+b).bit_length()
        shifted = [b - wi for wi in w]
        return self.bit_pack(shifted, bit_len)

    def BitUnpackSigned(self,B,a,b):
        bit_len = (a+b).bit_length()
        shifted = self.bit_unpack(B,bit_len)
        return [b - v for v in shifted]

    def BitPack_t0(self, coeffs):
        shifted = [(1 << 12) - c for c in coeffs]

        return self.bit_pack(shifted, 13)


    def BitUnpack_t0(self, data):
        shifted = self.bit_unpack(data, 13, 256)

        return [(1 << 12) - c for c in shifted]

    def BitPack_t1(self,coeffs):
        return self.bit_pack(coeffs, 10)


    def BitUnpack_t1(self,data):
        return self.bit_unpack(data, 10, 256)

    def BitPack_z(self,coeffs, gamma1):
        n_bits = 18 if gamma1 == (1 << 17) else 20

        shifted = [gamma1 - c for c in coeffs]

        return self.bit_pack(shifted, n_bits)


    def BitUnpack_z(self,data, gamma1):
        n_bits = 18 if gamma1 == (1 << 17) else 20

        shifted = self.bit_unpack(data, n_bits, 256)

        return [gamma1 - c for c in shifted]

    def BitPack_w1(self,coeffs, gamma2):
        if gamma2 == 95232:
            n_bits = 6
        else:
            n_bits = 4

        return self.bit_pack(coeffs, n_bits)


    def BitUnpack_w1(self,data, gamma2):
        if gamma2 == 95232:
            n_bits = 6
        else:
            n_bits = 4

        return self.bit_unpack(data, n_bits, 256)


    def BitPack_s(self,coeffs, eta):
        n_bits = 3 if eta == 2 else 4

        shifted = [eta - c for c in coeffs]

        return self.bit_pack(shifted, n_bits)


    def BitUnpack_s(self,data, eta):
        n_bits = 3 if eta == 2 else 4

        shifted = self.bit_unpack(data, n_bits, 256)

        return [eta - c for c in shifted]

    def HintBitPack(self, h, omega, k):
        y = bytearray(omega + k)
        index = 0

        for i in range(k):
            for j in range(256):
                if h[i][j] != 0:
                    y[index] = j
                    index += 1
            y[omega + i] = index   # cumulative cutoff after polynomial i

        return bytes(y)


    def HintBitUnpack(self, y, omega, k):
        h = [[0] * 256 for _ in range(k)]
        index = 0

        for i in range(k):
            cutoff = y[omega + i]

            if cutoff < index or cutoff > omega:
                return None

            first = index
            while index < cutoff:
                if index > first:
                    # positions within a polynomial must be strictly
                    # increasing -- rejects non-canonical encodings
                    if y[index - 1] >= y[index]:
                        return None
                h[i][y[index]] = 1
                index += 1

        # every byte after the last real entry must be zero-padding
        for i in range(index, omega):
            if y[i] != 0:
                return None

        return h


class Encode():
    def __init__(self):
        self.n = 256
        self.q = 8380417
        self.k=4
        self.l = 4
        self.eta =2
        self.gamma1 = 2**17
        self.gamma2 = (self.q -1)/88
        self.tao=39
        self.beta = 78
        self.omega = 80
        self.utils = Byte_utils()

    def pkEncode(self, rho, t1_vector):
        output = bytearray()

        output.extend(rho)

        for poly in t1_vector:
            output.extend(self.utils.BitPack_t1(poly))

        return bytes(output)

    def pkDecode(self,pk ):
        rho = pk[:32]

        offset = 32
        t1 = []

        for _ in range(self.k):
            block = pk[offset:offset + 320]
            t1.append(self.utils.BitUnpack_t1(block))
            offset += 320

        return rho, t1

    def skEncode(self, rho, K, tr, s1, s2, t0):
        output = bytearray()

        output.extend(rho)
        output.extend(K)
        output.extend(tr)

        for poly in s1:
            output.extend(self.utils.BitPack_s(poly, self.eta))

        for poly in s2:
            output.extend(self.utils.BitPack_s(poly, self.eta))

        for poly in t0:
            output.extend(self.utils.BitPack_t0(poly))

        return bytes(output)

    def skDecode(self,sk):
        rho = sk[:32]
        offset = 32
        K = sk[offset: offset+32]
        offset +=32
        tr  = sk[offset : offset +64]
        offset +=64

        s1=[]
        for _ in range(self.l):
            block = sk[offset : offset+96]
            
            s1.append(self.utils.BitUnpack_s(block,self.eta))
            offset += 96

        s2=[]
        for _ in range(self.k):
                block = sk[offset : offset+96]
                s2.append(self.utils.BitUnpack_s(block,self.eta))
                offset += 96

        t0 =[]
        for _ in range(self.k):
                block = sk[offset : offset+416]
                t0.append(self.utils.BitUnpack_t0(block))
                offset += 416

        return rho,K,tr,s1,s2,t0



    def sigEncode(self, z, h, c_hash, gamma1, omega):
        output = bytearray()

        output.extend(c_hash)

        for poly in z:
            output.extend(self.utils.BitPack_z(poly, gamma1))

        output.extend(self.utils.HintBitPack(h, omega, self.k))

        return bytes(output)

    def sigDecode(self, sig, l, gamma1, omega):
        offset = 0

        c_hash = sig[offset:offset + 32]
        offset += 32

        z = []

        n_bits = (gamma1.bit_length())
        z_bytes = (256 * n_bits) // 8

        for _ in range(l):
            block = sig[offset:offset + z_bytes]
            z.append(self.utils.BitUnpack_z(block, gamma1))
            offset += z_bytes

        h_bytes = omega + self.k
        h = self.utils.HintBitUnpack(
            sig[offset:offset + h_bytes],
            omega, self.k
        )
        offset += h_bytes


        return z, h, c_hash

    def w1Encode(self, w1):
        output = bytearray()

        for poly in w1:
            output.extend(
                self.utils.BitPack_w1(
                    poly,
                    self.gamma2
                )
            )

        return bytes(output)



class Rounding:
    def __init__(self):
        self.q = 8380417
        self.n = 256
        self.k = 4
        self.l = 4
        self.gamma2 = (self.q -1)//88

    def power2round(self, r:int):
        d= 13
        r_plus = r % self.q
        r0 = r_plus % (2**d)
        if r0 > 2 ** (d - 1): # we shifting the clock of lower bits to negative and postive ( signed) basically centrening it with 2**(d-1)
            r0 -= 2 ** d # r0- 2**d
        return (r_plus - r0)//2**d, r0

    def decompose(self,r):
        r_plus = r % self.q
        r0 = r_plus % (2*self.gamma2)
        if r0 > self.gamma2:
            r0 -= 2*self.gamma2
        if r_plus - r0 == self.q -1:
            r1 = 0
            r0 -= 1
        else:
            r1= (r_plus -r0)// (2*self.gamma2)
        return r1,r0

    def highbits(self,r):
        r1,r0 = self.decompose(r)
        return r1

    def lowbits(self,r):
        r1,r0 = self.decompose(r)
        return r0

    def MakeHint(self,z,r):
        r1 = self.highbits(r)
        v1 = self.highbits(r+z)
        return r1 != v1

    
    def MakeHintVector(self, z, r):
        h =[]
        for i in range(self.k):
            h_i = [self.MakeHint(
                        z[i][j],
                        r[i][j]
                    )
                    for j in range(256)]
            h.append(h_i)
        return h

    def UseHint(self,h,r):
        m = (self.q-1)//(2*self.gamma2)
        r1,r0 = self.decompose(r)
        if h == 1 and r0 >0:
            return (r1+1)%m
        elif h==1 and r0<=0:
            return (r1-1)%m
        return r1

    def UseHintVector(self,h,r):
        v = []
        for i in range(self.k):
            v_i = [
                self.UseHint(h[i][j],r[i][j]) for j in range(256)
            ]
            v.append(v_i)
        return v

    def sum_hint(self, h):
        return sum(
            1
            for poly in h
            for hint in poly
            if hint
        )

    def center_mod(self, r):
        r = r % self.q
        if r > self.q // 2:
            r -= self.q
        return r
 
    def center_poly(self, poly):
        return [self.center_mod(x) for x in poly]
 
    def center_vector(self, vector):
        return [self.center_poly(poly) for poly in vector]    

    def check_norm_bound(self, z, bound):

        def centered(x):
            x %= q
            if x > q // 2:
                x -= q
            return x

        # Single polynomial
        if len(z) == 256 and all(isinstance(x, int) for x in z):
            return any(
                abs(centered(x)) >= bound
                for x in z
            )

        # Vector of polynomials
        for poly in z:
            if any(
                abs(centered(x)) >= bound
                for x in poly
            ):
                return True

        return False

           