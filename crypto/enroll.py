import sys
import os

sys.path.append(
    os.path.dirname(__file__)
)

import json
import hashlib


from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from read_fingerprint import get_fingerprint_template

# -----------------------------
# Load database
# -----------------------------

if not os.path.exists("users.json"):

    with open("users.json", "w") as f:
        json.dump({}, f)

with open("users.json", "r") as f:
    users = json.load(f)

os.makedirs("keys", exist_ok=True)

# -----------------------------
# USERNAME
# -----------------------------

if len(sys.argv) > 1:

    username = sys.argv[1]

else:

    username = input("Enter username: ")

# -----------------------------
# USERNAME CHECK
# -----------------------------

if username in users:

    print("\nUsername already exists!")

    exit()

# -----------------------------
# FINGERPRINT
# -----------------------------

print("\nScan fingerprint for enrollment...")

template = get_fingerprint_template()

fingerprint_hash = hashlib.sha256(
    template
).hexdigest()
# template_hex = template.hex()

# # -----------------------------
# # SIMILARITY CHECK
# # -----------------------------

# for user, data in users.items():

#     old_template = data["template"]

#     similarity = SequenceMatcher(
#         None,
#         old_template,
#         template_hex
#     ).ratio()

#     print(
#         f"Similarity with {user}:",
#         round(similarity, 2)
#     )

#     if similarity > 0.85:

#         print("\nFingerprint already enrolled!")

#         exit()

# -----------------------------
# HKDF
# -----------------------------

hkdf = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=b"biometric_salt",
    info=b"fingerprint_unlock",
)

biometric_key = hkdf.derive(
    fingerprint_hash.encode()
)

# -----------------------------
# ECC KEYS
# -----------------------------

private_key = ec.generate_private_key(
    ec.SECP256R1()
)

public_key = private_key.public_key()

private_bytes = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

# -----------------------------
# ENCRYPT PRIVATE KEY
# -----------------------------

nonce = os.urandom(12)

aes = AESGCM(biometric_key)

encrypted_private = aes.encrypt(
    nonce,
    private_bytes,
    None
)

private_path = f"keys/{username}_private.bin"

with open(private_path, "wb") as f:
    f.write(nonce + encrypted_private)

# -----------------------------
# SAVE PUBLIC KEY
# -----------------------------

public_bytes = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

public_path = f"keys/{username}_public.pem"

with open(public_path, "wb") as f:
    f.write(public_bytes)

# -----------------------------
# SAVE USER
# -----------------------------

users[username] = {

    "master_hash": fingerprint_hash,

    "public_key": public_path,

    "private_key": private_path
}

with open("users.json", "w") as f:

    json.dump(users, f, indent=4)

print("\nUser enrolled successfully!")