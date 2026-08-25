import os
from .sampling import Sampling
from .kpke import k_pke
from .drbg import AES256_CTR_DRBG
from . import hashes


class ML_KEM:
    def __init__(self):
        # # ml-kem params
        # self.k = 3
        # self.eta_1 = 2
        # self.eta_2 = 2
        # self.du = 10
        # self.dv = 4
        self.k_pke = k_pke()
        self.seed = os.urandom(48) #seed for DRBG
        self.drbg = AES256_CTR_DRBG(self.seed)
        self.ml_kem_internal = ML_KEM_INTERNAL()
        # self.byte_utils = byte_utils()

    def keygen(self):

        d = self.drbg.random_bytes(32)
        z = self.drbg.random_bytes(32)

        if len(d) == 0 or len(z) == 0:
            raise ValueError("The d and z are empty") 
        ek , dk = self.ml_kem_internal.keygen_internal(d,z)
        return ek,dk

    def encap(self, ek):
        m = os.urandom(32)
        K, c = self.ml_kem_internal.encaps_internal(ek,m)
        return K,c

    def decaps(self,dk,c):
        shared_secret = self.ml_kem_internal.decaps_internal(dk,c)
        return shared_secret


class ML_KEM_INTERNAL():
    def __init__(self):
        self.k_pke = k_pke()

    def keygen_internal(self,d,z):
        encrpt_key , decrypt_key = self.k_pke.k_pke_keygen(d)
        ek = encrpt_key
        dk = decrypt_key + ek + hashes.H(ek) +z

        return ek, dk 

    
    def encaps_internal(self, ek, m):
        seed = m + hashes.H(ek)
        K , r = hashes.G(seed)
        c = self.k_pke.k_pke_encrypt(ek,m,r)
        return K,c

    def decaps_internal(self, dk,c):
        decrypt_key = dk[0: 384*3]
        ek = dk[384*3: 768*3+32]
        h_ek = dk [768*3+32:768*3+64]
        z = dk[768*3+64:768*3+96]

        m_dash = self.k_pke.k_pke_decrypt(decrypt_key, c)

        #FO transform--->

        K_dash , r_dash = hashes.G(m_dash+h_ek)
        fallback_key = hashes.J(z+c)

        c_dash = self.k_pke.k_pke_encrypt(ek,m_dash,r_dash)
        if c != c_dash :
            K_dash = fallback_key
        return K_dash