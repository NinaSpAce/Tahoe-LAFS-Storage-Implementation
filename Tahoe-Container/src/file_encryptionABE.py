from Crypto.Random import get_random_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from charm.toolbox.pairinggroup import PairingGroup, GT
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from charm.core.engine.util import objectToBytes, bytesToObject
from charm.adapters.abenc_adapt_hybrid import HybridABEnc
import base64

group = PairingGroup('SS512')
cpabe = CPabe_BSW07(group)
hybrid_abe = HybridABEnc(cpabe, group)

public_key = None
master_secret = None
user_secret_key = None


def init_abe(attributes=None):
    global public_key, master_secret, user_secret_key

    if public_key is None or master_secret is None:
        (public_key, master_secret) = cpabe.setup()

    if attributes is not None:
        user_secret_key = cpabe.keygen(
            public_key,
            master_secret,
            attributes
        )
    return public_key, master_secret

aes_key= get_random_bytes(32)


def encrypt_file(file):
    cipher = AES.new(aes_key, AES.MODE_CBC)
    with open(file) as f:
        text = f.read()
        plaintext = text.encode()
    encrypted_text = cipher.encrypt(pad(plaintext, AES.block_size))
    encrypted_file = cipher.iv + encrypted_text
    return encrypted_file

def decrypt_file(encrypted_file, aes_key):
    vector = encrypted_file[:16]
    encrypted_text = encrypted_file[16:]
    cipher = AES.new(aes_key, AES.MODE_CBC, vector)
    text = unpad(cipher.decrypt(encrypted_text), AES.block_size)
    return text

def encrypt_aeskey(policy):
    aes_key_str = base64.b64encode(aes_key)
    aes_key_encrypted = hybrid_abe.encrypt(public_key, aes_key_str, policy)
    serialized_key = objectToBytes(aes_key_encrypted,group)
    return base64.b64encode(serialized_key).decode()

def decrypt_aeskey(encrypted_aes_key):
    key_obj = base64.b64decode(encrypted_aes_key)
    cipher_object = bytesToObject(key_obj,group)
    aes_key = hybrid_abe.decrypt(public_key, user_secret_key, cipher_object)
    return  base64.b64decode(aes_key)