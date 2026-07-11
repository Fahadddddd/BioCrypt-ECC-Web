import os
import json
import base64
from pathlib import Path
from datetime import datetime

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric import ec

from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import ENCRYPTED_DIR


# =====================================
# HKDF (Fingerprint -> AES Unlock Key)
# =====================================

def derive_biometric_key(master_hash):

    hkdf = HKDF(

        algorithm=hashes.SHA256(),

        length=32,

        salt=b"biometric_salt",

        info=b"fingerprint_unlock",

    )

    return hkdf.derive(
        master_hash.encode()
    )


# =====================================
# Generate ECC Key Pair
# =====================================

def generate_ecc_keypair():

    private_key = ec.generate_private_key(
        ec.SECP256R1()
    )

    return private_key, private_key.public_key()


# =====================================
# Generate Ephemeral ECC Key Pair
# =====================================

def generate_ephemeral_keypair():

    private_key = ec.generate_private_key(
        ec.SECP256R1()
    )

    return private_key, private_key.public_key()


# =====================================
# Save Public Key
# =====================================

def save_public_key(

        public_key,

        path

):

    public_bytes = public_key.public_bytes(

        encoding=serialization.Encoding.PEM,

        format=serialization.PublicFormat.SubjectPublicKeyInfo

    )

    with open(path, "wb") as f:

        f.write(public_bytes)


# =====================================
# Load Public Key
# =====================================

def load_public_key(path):

    with open(path, "rb") as f:

        return serialization.load_pem_public_key(
            f.read()
        )


# =====================================
# Public Key -> Bytes
# =====================================

def public_key_to_bytes(public_key):

    return public_key.public_bytes(

        encoding=serialization.Encoding.X962,

        format=serialization.PublicFormat.UncompressedPoint

    )


# =====================================
# Bytes -> Public Key
# =====================================

def public_key_from_bytes(data):

    return ec.EllipticCurvePublicKey.from_encoded_point(

        ec.SECP256R1(),

        data

    )


# =====================================
# Encrypt Private Key
# =====================================

def encrypt_private_key(

        private_key,

        biometric_key,

        path

):

    private_bytes = private_key.private_bytes(

        encoding=serialization.Encoding.PEM,

        format=serialization.PrivateFormat.PKCS8,

        encryption_algorithm=serialization.NoEncryption()

    )

    nonce = os.urandom(12)

    aes = AESGCM(
        biometric_key
    )

    encrypted = aes.encrypt(

        nonce,

        private_bytes,

        None

    )

    with open(path, "wb") as f:

        f.write(
            nonce + encrypted
        )


# =====================================
# Load Private Key
# =====================================

def load_private_key(

        path,

        biometric_key

):

    with open(path, "rb") as f:

        data = f.read()

    nonce = data[:12]

    encrypted = data[12:]

    aes = AESGCM(
        biometric_key
    )

    private_bytes = aes.decrypt(

        nonce,

        encrypted,

        None

    )

    return serialization.load_pem_private_key(

        private_bytes,

        password=None

    )


# =====================================
# Generate Random AES Session Key
# =====================================

def generate_session_key():

    return os.urandom(32)


# =====================================
# Derive Shared Key (ECDH + HKDF)
# =====================================

def derive_shared_key(

        private_key,

        public_key

):

    shared = private_key.exchange(

        ec.ECDH(),

        public_key

    )

    hkdf = HKDF(

        algorithm=hashes.SHA256(),

        length=32,

        salt=None,

        info=b"ecc_shared",

    )

    return hkdf.derive(
        shared
    )


# =====================================
# AES Encrypt
# =====================================

def aes_encrypt(

        key,

        plaintext

):

    aes = AESGCM(key)

    nonce = os.urandom(12)

    ciphertext = aes.encrypt(

        nonce,

        plaintext,

        None

    )

    return nonce, ciphertext


# =====================================
# AES Decrypt
# =====================================

def aes_decrypt(

        key,

        nonce,

        ciphertext

):

    aes = AESGCM(key)

    return aes.decrypt(

        nonce,

        ciphertext,

        None

    )


# =====================================
# Base64 Encode
# =====================================

def encode(data):

    return base64.b64encode(
        data
    ).decode()


# =====================================
# Base64 Decode
# =====================================

def decode(data):

    return base64.b64decode(
        data
    )


# =====================================
# Save Encrypted Package
# =====================================

def save_package(

        package,

        receiver

):

    receiver_folder = ENCRYPTED_DIR / receiver

    receiver_folder.mkdir(

        parents=True,

        exist_ok=True

    )

    filename = (

        datetime.now().strftime(

            "%Y%m%d_%H%M%S"

        )

        + ".package"

    )

    filepath = receiver_folder / filename

    with open(filepath, "w") as f:

        json.dump(

            package,

            f,

            indent=4

        )

    return filepath


# =====================================
# User Inbox
# =====================================

def get_user_packages(username):

    folder = ENCRYPTED_DIR / username

    if not folder.exists():

        return []

    packages = sorted(

        folder.glob("*.package"),

        reverse=True

    )

    return packages

# =====================================
# Delete Package
# =====================================

def delete_package(path):

    Path(path).unlink(

        missing_ok=True

    )


# =====================================
# Load Encrypted Package
# =====================================

def load_package(path):

    with open(path, "r") as f:

        return json.load(f)