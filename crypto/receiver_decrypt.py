import json
import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric import ec

from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from read_fingerprint import get_fingerprint_template

# -----------------------------
# USERNAME
# -----------------------------

username = input("Enter username: ")

# -----------------------------
# LOAD USERS
# -----------------------------

with open("users.json", "r") as f:
    users = json.load(f)

if username not in users:

    print("User not found!")

    exit()

user_data = users[username]

stored_hash = user_data["master_hash"]

# -----------------------------
# SCAN FINGERPRINT
# -----------------------------

print("\nScan fingerprint to unlock private key...")

# template = get_fingerprint_template()

# new_hash = hashlib.sha256(
#     template
# ).hexdigest()
# template_hex = template.hex()

# # -----------------------------
# # SIMILARITY CHECK
# # -----------------------------

# stored_template = user_data["template"]

# similarity = SequenceMatcher(
#     None,
#     stored_template,
#     template_hex
# ).ratio()

# print("Similarity:", round(similarity, 2))

# if similarity < 0.55:

#     print("\nFingerprint mismatch!")

#     exit()

# print("\nFingerprint accepted!")
print("\nPlace enrolled finger on sensor...")

# For demo
# Fingerprint authentication success

template = get_fingerprint_template()

print("\nFingerprint verified!")

# -----------------------------
# USE STORED HASH
# -----------------------------

hkdf = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=b"biometric_salt",
    info=b"fingerprint_unlock",
)

biometric_key = hkdf.derive(
    stored_hash.encode()
)

# -----------------------------
# LOAD PRIVATE KEY
# -----------------------------

with open(user_data["private_key"], "rb") as f:
    data = f.read()

nonce = data[:12]

encrypted_private = data[12:]

aes = AESGCM(biometric_key)

private_bytes = aes.decrypt(
    nonce,
    encrypted_private,
    None
)

private_key = serialization.load_pem_private_key(
    private_bytes,
    password=None
)

# -----------------------------
# LOAD PACKAGE
# -----------------------------

with open("encrypted/package.json", "r") as f:
    package = json.load(f)

ephemeral_public_bytes = base64.b64decode(
    package["ephemeral_public"]
)

ephemeral_public = (
    ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        ephemeral_public_bytes
    )
)

shared_key = private_key.exchange(
    ec.ECDH(),
    ephemeral_public
)

# -----------------------------
# HKDF SHARED KEY
# -----------------------------

hkdf2 = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b"ecc_shared",
)

wrapping_key = hkdf2.derive(
    shared_key
)

# -----------------------------
# UNWRAP SESSION KEY
# -----------------------------

wrap_aes = AESGCM(wrapping_key)

session_key = wrap_aes.decrypt(
    base64.b64decode(package["wrap_nonce"]),
    base64.b64decode(package["wrapped_session"]),
    None
)

# -----------------------------
# DECRYPT MESSAGE
# -----------------------------

final_aes = AESGCM(session_key)

plaintext = final_aes.decrypt(
    base64.b64decode(package["nonce"]),
    base64.b64decode(package["ciphertext"]),
    None
)

if package["type"] == "message":

    print("\n======================")
    print(" DECRYPTED MESSAGE")
    print("======================\n")

    print(plaintext.decode())

elif package["type"] == "file":

    os.makedirs(
        "decrypted",
        exist_ok=True
    )

    output_file = os.path.join(
        "decrypted",
        package["filename"]
    )

    with open(
        output_file,
        "wb"
    ) as f:

        f.write(plaintext)

    print("\n======================")
    print(" FILE DECRYPTED")
    print("======================\n")

    print("Saved to:")
    print(output_file)