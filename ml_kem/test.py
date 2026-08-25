import os
from kyber_py.ml_kem import ML_KEM_768
# import byte_utils
from ml_kem.ml_kem import ML_KEM , ML_KEM_INTERNAL

mlkem = ML_KEM()
mlkemint = ML_KEM_INTERNAL()


def getseed():
    seed = os.urandom(64)
    d = seed[:32]
    z = seed[32:]

    return d,z,seed

d,z ,seed= getseed()

ek_yours, dk_yours= mlkemint.keygen_internal(d,z)
ek_ref, dk_ref = ML_KEM_768.key_derive(seed)


assert ek_yours == ek_ref
assert dk_yours == dk_ref

print("key genration is validated!!")


#---- each phase check------
# ek, dk = mlkem.keygen()

# print("ek length :", len(ek))
# print("dk length :", len(dk))

# assert len(ek) == 1184
# assert len(dk) == 2400

# print("✓ Key generation passed")

# from ml_kem import ML_KEM

# mlkem = ML_KEM()

# ek, dk = mlkem.keygen()

# K, c = mlkem.encap(ek)

# print("Shared secret length :", len(K))
# print("Ciphertext length    :", len(c))

# assert len(K) == 32
# assert len(c) == 1088

# print("✓ Encapsulation passed")

# from ml_kem import ML_KEM

# mlkem = ML_KEM()

# ek, dk = mlkem.keygen()

# K, c = mlkem.encap(ek)

# K2 = mlkem.decaps(dk, c)

# print("Recovered secret length :", len(K2))

# assert len(K2) == 32

# print("✓ Decapsulation runs")


#-----complete check -----

# ek, dk = mlkem.keygen()

# K1, c = mlkem.encap(ek)

# K2 = mlkem.decaps(dk, c)

# print("K1:", K1.hex())
# print("K2:", K2.hex())

# assert K1 == K2

# print("✓ ML-KEM passed")


#--tamper check------

ek, dk = mlkem.keygen()
K1, c = mlkem.encap(ek)
c = bytearray(c)
c[100] ^= 0xFF
K2 = mlkem.decaps(dk, bytes(c))
assert K1 != K2
print("✓ Ciphertext integrity passed")

