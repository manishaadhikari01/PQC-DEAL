from hashlib import shake_128,shake_256,sha256,sha3_256,sha3_512

def xof(b:bytes,j:bytes,i:bytes):
    input_bytes = b+j+i
    if len(input_bytes)!= 34:
        raise ValueError(
                "Input bytes should be one 32 byte array and 2 single bytes."
            )
    return shake_128(input_bytes).digest(1000)

def prf(b:bytes,n:bytes,eta:int=3):
    input_bytes = b+n
    if len(input_bytes) != 33:
            raise ValueError(
                "Input bytes should be one 32 byte array and one single byte."
            )
    return shake_256(input_bytes).digest(eta*64)

def H(s: bytes) -> bytes:
        
    return sha3_256(s).digest()

    
def J(s: bytes) -> bytes:
        
    return shake_256(s).digest(32)

   
def G(s: bytes) -> tuple[bytes, bytes]:
       
    h = sha3_512(s).digest()
    return h[:32], h[32:]


