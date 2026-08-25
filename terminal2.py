import socket
# from kyber_py.ml_kem import ML_KEM_768
from ml_kem.ml_kem import ML_KEM
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import os
import threading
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

def recv_exact(conn, n: int) -> bytes:
    buf = b''
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed unexpectedly")
        buf += chunk
    return buf

def recv_framed(conn) -> bytes:
    header = recv_exact(conn, 4)
    length = int.from_bytes(header, 'big')
    return recv_exact(conn, length)

def send_framed(conn, data:bytes):
    header = len(data).to_bytes(4, 'big')
    conn.sendall(header)
    conn.sendall(data)

def setup_connection():   
    term2 = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    term2.connect(('127.0.0.1',9999))
    return term2
    # print("connected")

def send_message(conn,ek_peer,message:str):
    
    shared_secret , ciphertext = mlkem.encap(ek_peer)
    symmetric_key = derive_key(shared_secret)
    nonce = os.urandom(12)
    chacha_ciphertext = ChaCha20Poly1305(symmetric_key).encrypt(nonce,message.encode(),None)

    send_framed(conn, ciphertext)
    send_framed(conn, nonce)
    send_framed(conn, chacha_ciphertext)

    print(f'{{Sent message using the shared secret {shared_secret.hex()} }}')

def recieve_loop(conn,dk_own):
    while True:
        ciphertext = recv_framed(conn)
        nonce = recv_framed(conn)
        ciphertext_aes = recv_framed(conn)

        shared_secret = mlkem.decaps(dk_own , ciphertext)

        # print(shared_secret.hex())
        symmetric_key = derive_key(shared_secret)
        plaintext = ChaCha20Poly1305(symmetric_key).decrypt(nonce, ciphertext_aes, None)

        print(f'Peer:{plaintext.decode()} \n{{Shared using the shared secret {shared_secret.hex()}}}')

def main():
    #setting up the connection
    conn = setup_connection() 

    #genrating ml_dsa publick and private keys and exchanging them
    pk_dsa_own, sk_dsa_own = mldsa.keygen()
    send_framed(conn,pk_dsa_own)
    pk_dsa_peer = recv_framed(conn)
    print("Peer ML-DSA public key received:", len(pk_dsa_peer))

    #genrating ek and dk ,signing the public key and sending the pk with the signature and recieveing the peer's ek with signature
    ek_own, dk_own = mlkem.keygen()
    signed_msg =  b"ML_KEM_ML_DSA_HANDSHAKE"+ ek_own + pk_dsa_own
    signature = mldsa.sign(sk_dsa_own, signed_msg)

    send_framed(conn,ek_own)
    send_framed(conn,signature)
    
    ek_peer= recv_framed(conn)
    signature_peer = recv_framed(conn)

    #check if the signature is valid
    transcript =  b"ML_KEM_ML_DSA_HANDSHAKE"+ ek_peer + pk_dsa_peer
    valid = mldsa.verify(pk_dsa_peer, transcript ,signature_peer)
    if valid:
            print("ML-DSA signature Verified!!")
    else:
            print("ML-DSA signature verification Failed!!")
            conn.close()


    #if signature is valid messaging starts
    recieve_loop_thread= threading.Thread(target= recieve_loop, args=(conn, dk_own), daemon=True)
    recieve_loop_thread.start()

    # recieve_loop(conn,dk_own)
    while True:
        message = input() 
        send_message(conn,ek_peer,message)

main() 

