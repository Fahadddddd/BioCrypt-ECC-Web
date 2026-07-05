import os
import json
import base64
import argparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric import ec

from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography.hazmat.primitives.serialization import (
    load_pem_public_key
)

# parser = argparse.ArgumentParser()

# parser.add_argument(
#     "-m",
#     "--message",
#     required=True
# )

# args = parser.parse_args()

# with open("keys/public_key.pem", "rb") as f:

#     public_key = load_pem_public_key(
#         f.read()
#     ) import json

# -----------------------------
# USERNAME INPUT
# -----------------------------

username = input("Send message to username: ")

print("\nWhat do you want to send?")

print("1. Secure Message")
print("2. Secure File")

choice = input("\nChoice: ")
# -----------------------------
# LOAD USERS DATABASE
# -----------------------------

with open("users.json", "r") as f:

    users = json.load(f)

if username not in users:

    print("User not found!")

    exit()

public_key_path = users[username]["public_key"]

# -----------------------------
# LOAD USER PUBLIC KEY
# -----------------------------

with open(public_key_path, "rb") as f:

    public_key = load_pem_public_key(
        f.read()
    )

session_key = os.urandom(32)

aes = AESGCM(session_key)

nonce = os.urandom(12)

if choice == "1":

    message = input("\nEnter Message: ")

    plaintext = message.encode()

    package_type = "message"

    filename = ""

elif choice == "2":

    filepath = input("\nEnter File Path: ")

    with open(filepath, "rb") as f:
        plaintext = f.read()

    package_type = "file"

    filename = os.path.basename(filepath)

else:

    print("Invalid Choice")
    exit()

ciphertext = aes.encrypt(
    nonce,
    plaintext,
    None
)

ephemeral_private = ec.generate_private_key(
    ec.SECP256R1()
)

shared_key = ephemeral_private.exchange(
    ec.ECDH(),
    public_key
)

hkdf = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b"ecc_shared",
)

wrapping_key = hkdf.derive(
    shared_key
)

wrap_aes = AESGCM(wrapping_key)

wrap_nonce = os.urandom(12)

wrapped_session = wrap_aes.encrypt(
    wrap_nonce,
    session_key,
    None
)

ephemeral_public_bytes = (
    ephemeral_private.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )
)

package = {
    

    "type": package_type,

    "filename": filename,

    "ciphertext": base64.b64encode(
        ciphertext
    ).decode(),

    "nonce": base64.b64encode(
        nonce
    ).decode(),

    "wrapped_session": base64.b64encode(
        wrapped_session
    ).decode(),

    "wrap_nonce": base64.b64encode(
        wrap_nonce
    ).decode(),

    "ephemeral_public": base64.b64encode(
        ephemeral_public_bytes
    ).decode()
}

os.makedirs("encrypted", exist_ok=True)

with open(
    "encrypted/package.json",
    "w"
) as f:

    json.dump(
        package,
        f,
        indent=4
    )

print("Message encrypted successfully!")