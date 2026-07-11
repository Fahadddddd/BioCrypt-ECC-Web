from .storage import UserStorage

from .crypto_utils import (

    derive_biometric_key,

    load_private_key,

    load_package,

    public_key_from_bytes,

    derive_shared_key,

    aes_decrypt,

    decode

)

from .read_fingerprint import get_fingerprint_template

from .config import DECRYPTED_DIR


# =====================================
# Decrypt Message / File
# =====================================

def decrypt_package(

        username,

        package_path

):

    try:

        # -----------------------------
        # Load User
        # -----------------------------

        user = UserStorage.get_user(

            username

        )

        if user is None:

            return {

                "success": False,

                "error": "User not found."

            }

        # -----------------------------
        # Fingerprint Authentication
        # -----------------------------

        print("\nPlace enrolled finger on sensor...")

        get_fingerprint_template()

        print("Fingerprint verified.")

        # -----------------------------
        # Derive Biometric AES Key
        # -----------------------------

        biometric_key = derive_biometric_key(

            user["master_hash"]

        )

        # -----------------------------
        # Unlock ECC Private Key
        # -----------------------------

        private_key = load_private_key(

            user["private_key"],

            biometric_key

        )

        # -----------------------------
        # Load Encrypted Package
        # -----------------------------

        package = load_package(

            package_path

        )

        # -----------------------------
        # Recover Sender Ephemeral Public Key
        # -----------------------------

        ephemeral_public = public_key_from_bytes(

            decode(

                package["ephemeral_public"]

            )

        )

        # -----------------------------
        # Derive Wrapping Key
        # -----------------------------

        wrapping_key = derive_shared_key(

            private_key,

            ephemeral_public

        )

        # -----------------------------
        # Recover AES Session Key
        # -----------------------------

        session_key = aes_decrypt(

            wrapping_key,

            decode(

                package["wrap_nonce"]

            ),

            decode(

                package["wrapped_session"]

            )

        )

        # -----------------------------
        # Decrypt Payload
        # -----------------------------

        plaintext = aes_decrypt(

            session_key,

            decode(

                package["nonce"]

            ),

            decode(

                package["ciphertext"]

            )

        )

        # -----------------------------
        # Message
        # -----------------------------

        if package["type"] == "message":

            return {

                "success": True,

                "type": "message",

                "message": plaintext.decode()

            }

        # -----------------------------
        # File
        # -----------------------------

        elif package["type"] == "file":

            DECRYPTED_DIR.mkdir(

                exist_ok=True

            )

            filename = package["filename"]

            output_path = DECRYPTED_DIR / filename

            with open(

                output_path,

                "wb"

            ) as f:

                f.write(

                    plaintext

                )

            return {

                "success": True,

                "type": "file",

                "filename": filename,

                "path": str(

                    output_path

                )

            }

        else:

            return {

                "success": False,

                "error": "Unknown package type."

            }

    except Exception as e:

        return {

            "success": False,

            "error": str(e)

        }