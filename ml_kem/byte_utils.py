q= 3329
n=256

def ByteEncode(f:list[int] , d):
    """Encodes an array of integers into byte array
    here the integers are use 12 bits each for representation.(0-3329)
    """
    b=[0]*(d*len(f))
    
    for i in range(len(f)):
        a = f[i]
        for j in range(d):

            b[(i*d)+j]= a%2
            a //= 2
    byte_array = BitsToBytes(b)
    return byte_array

def BitsToBytes(b):
    B = [0]*(len(b)//8)
    for i in range(0,len(b)):
        B[i//8] += b[i] * (2**(i % 8))

    return bytes(B)    

def ByteDecode(B:bytes , d):
    '''Converts a byte array into array of integers.
      each int uses 12 bits here.
    '''
    b = BytesToBits(B)
    values = []
    for i in range(len(b)//d):
        value = 0
        for j in range(d):
            value += b[(i*d)+j] * (2**j)
        values.append(value)
    return values

def BytesToBits(B:bytes):
    C = list(B)
    b = [0]*(len(B)*8)
    for i in range(len(B)):
        for j in range(8):
            b[8*i +j]= C[i] %2
            C[i] = (C[i]//2)
    return b  

def compress( x ,d=10): # compress a coff from scale of [0-3329] to smaller scale [0-2^d]
    return (((1<<d)*x + q//2)//q) % (1<<d)
       
def decompress(y,d=10): # retrives commressed coff.
    return ((q*y)+(1 << d-1))//(1<<d)

def compress_poly(poly,d):
    return [compress(coeff, d) for coeff in poly]

def decompress_poly(poly,d):
    return [decompress(coeff, d) for coeff in poly]


# m = compress(1665)
# print(m)
# print(decompress(m))

# arr =ByteEncode([5,6,8,12] , 4)
# print(arr)
# print(ByteDecode(arr, 4))





  




