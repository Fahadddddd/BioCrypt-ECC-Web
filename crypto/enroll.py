import os
import sys
import json
import hashlib

from .read_fingerprint import get_fingerprint_template
from .config import KEYS_DIR
from .storage import UserStorage
from .crypto_utils import (
    derive_biometric_key,
    generate_ecc_keypair,
    encrypt_private_key,
    save_public_key
)

# ---------------------------------------
# DATABASE INITIALIZATION
# ---------------------------------------

from .config import USERS_DB
if not USERS_DB.exists():

    with open(USERS_DB,"w") as f:

        json.dump({},f)

    with open(USERS_DB,"w") as f:
        json.dump({}, f)

with open(USERS_DB,"r") as f:
    users = json.load(f)

os.makedirs("keys", exist_ok=True)


# ---------------------------------------
# ENROLL FUNCTION
# ---------------------------------------

def enroll_user(username):

    global users

    # -----------------------------
    # Username Check
    # -----------------------------

    if UserStorage.user_exists(username):

        return False, "Username already exists!"

    # -----------------------------
    # Fingerprint Scan
    # -----------------------------

    print("\nScan fingerprint for enrollment...")

    template = get_fingerprint_template()

    fingerprint_hash = hashlib.sha256(
        template
    ).hexdigest()

    # -----------------------------
    # Biometric Unlock Key
    # -----------------------------

    biometric_key = derive_biometric_key(
        fingerprint_hash
    )

    # -----------------------------
    # ECC Key Pair
    # -----------------------------

    private_key, public_key = generate_ecc_keypair()

    # -----------------------------
    # File Paths
    # -----------------------------

    private_path = KEYS_DIR / f"{username}_private.bin"

    public_path = KEYS_DIR / f"{username}_public.pem"


    # -----------------------------
    # Encrypt Private Key
    # -----------------------------

    encrypt_private_key(

        private_key,

        biometric_key,

        private_path

    )

    # -----------------------------
    # Save Public Key
    # -----------------------------

    save_public_key(

        public_key,

        public_path

    )

    # -----------------------------
    # Save User
    # -----------------------------

    UserStorage.add_user(

        username,

        {

            "master_hash": fingerprint_hash,

            "public_key": str(public_path),

            "private_key": str(private_path)

        }

    )

    return True, "User enrolled successfully!"


# ---------------------------------------
# CLI SUPPORT
# ---------------------------------------

if __name__ == "__main__":

    if len(sys.argv) > 1:

        username = sys.argv[1]

    else:

        username = input("Enter username: ")

    success, message = enroll_user(username)

    print("\n" + message)