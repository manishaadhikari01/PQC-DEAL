import socket
# from kyber_py.ml_kem import ML_KEM_768
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import os
import threading
from ml_kem.ml_kem import ML_KEM
from ml_dsa.ml_dsa import ML_DSA

mlkem = ML_KEM()
mldsa = ML_DSA()

def derive_key(shared_secret):
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"ml-kem-handshake",
    )
    return hkdf.derive(shared_secret)

def send_framed(conn, data:bytes):
    '''to send the data from here we created frame, where first four bytes 
    tell how large the data is
    so that the reciever is able to read whole data at once by using
    a loop.
    '''
    header = len(data).to_bytes(4, 'big')
    conn.sendall(header)
    conn.sendall(data)

def recv_exact(conn, n: int) -> bytes:
    buf = b''
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed unexpectedly")
        buf += chunk
    return buf

def recv_framed(conn) -> bytes:
    '''this is function for receiveing framed data
    reads 4 bytes coverts it to integers and then
    reades that integer bytes ( actual data).
    '''
    header = recv_exact(conn, 4)
    length = int.from_bytes(header, 'big')
    return recv_exact(conn, length)


def setup_connection():
    term1 = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    term1.bind(('127.0.0.1',9999))
    term1.listen(1)
    # print(f"connected by {address}")
    return term1.accept()


def send_message(conn, ek_peer, message:str):
    shared_secret , ciphertext = mlkem.encap(ek_peer)
    symmetric_key = derive_key(shared_secret)
    nonce = os.urandom(12)
    chacha_ciphertext = ChaCha20Poly1305(symmetric_key).encrypt(nonce,message.encode(),None)
    # edited = bytearray(ciphertext)
    # bit_index = 2 
    # edited[0]^= (1 << bit_index) # was checking iof we send wrong ciphertext what would happen!!
    send_framed(conn, ciphertext)
    send_framed(conn, nonce)
    send_framed(conn, chacha_ciphertext)

    print(f'{{Sent msg using the shared secret {shared_secret.hex()}}}')

def recieve_loop(conn,dk_own):
    while True:
        ciphertext = recv_framed(conn)
        nonce = recv_framed(conn)
        ciphertext_aes = recv_framed(conn)

        shared_secret = mlkem.decaps(dk_own , ciphertext)
        symmetric_key = derive_key(shared_secret)
        plaintext = ChaCha20Poly1305(symmetric_key).decrypt(nonce, ciphertext_aes, None)

        print(f'Peer:{plaintext.decode()} \n{{Shared using the shared secret {shared_secret.hex()}}}')


def main():
    #setting up the connection
    client1 ,address = setup_connection()

    #genrating ml_dsa publick and private keys and exchanging them
    pk_dsa_own, sk_dsa_own = mldsa.keygen()
    send_framed(client1,pk_dsa_own)
    pk_dsa_peer = recv_framed(client1)
    print("Peer ML-DSA public key received:", len(pk_dsa_peer))

    #genrating ek and dk ,signing the public key and sending the pk with the signature and recieveing the peer's ek with signature
    ek_own, dk_own = mlkem.keygen()
    #TRANSCRIPT to be signed = protocol_identifier|| own_MLKEM_public_key || own_MLDSA_public_key
    signed_msg = b"ML_KEM_ML_DSA_HANDSHAKE"+ ek_own + pk_dsa_own
    signature = mldsa.sign(sk_dsa_own, signed_msg)

    send_framed(client1,ek_own)
    send_framed(client1, signature)

    ek_peer= recv_framed(client1)
    signature_peer = recv_framed(client1)

    #check if the signature is valid
    transcript =  b"ML_KEM_ML_DSA_HANDSHAKE"+ ek_peer + pk_dsa_peer
    valid = mldsa.verify(pk_dsa_peer, transcript ,signature_peer)
    if valid:
        print("ML-DSA signature Verified!!")
    else:
        print("ML-DSA signature verification Failed!!")
        client1.close()

    #if signature is valid messaging starts
    recieve_loop_thread= threading.Thread(target= recieve_loop, args=(client1, dk_own), daemon=True)
    recieve_loop_thread.start()

    # recieve_loop(client1, dk_own)
    while True:
        message = input()
        send_message(client1,ek_peer,message)

main()