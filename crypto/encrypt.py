from pathlib import Path
from datetime import datetime
from .storage import UserStorage
from cryptography.hazmat.primitives import serialization

from .crypto_utils import (

    load_public_key,

    generate_session_key,

    aes_encrypt,

    derive_shared_key,

    generate_ephemeral_keypair,

    public_key_to_bytes,

    encode,

    save_package

)


# =====================================
# Encrypt Message
# =====================================

def encrypt_message(

        sender_username,

        receiver_username,

        message

):

    # -----------------------------
    # Load Receiver
    # -----------------------------

    receiver = UserStorage.get_user(
        receiver_username
    )

    if receiver is None:

        raise Exception(
            "Receiver not found."
        )

    # -----------------------------
    # Receiver Public Key
    # -----------------------------

    receiver_public = load_public_key(

        receiver["public_key"]

    )

    # -----------------------------
    # Generate AES Session Key
    # -----------------------------

    session_key = generate_session_key()

    # -----------------------------
    # Encrypt Message
    # -----------------------------

    nonce, ciphertext = aes_encrypt(

        session_key,

        message.encode()

    )

    # -----------------------------
    # Generate Ephemeral ECC Keys
    # -----------------------------

    ephemeral_private, ephemeral_public = (

        generate_ephemeral_keypair()

    )

    ephemeral_public_bytes = ephemeral_public.public_bytes(

        encoding=serialization.Encoding.X962,

        format=serialization.PublicFormat.UncompressedPoint

    )

    # -----------------------------
    # Derive Wrapping Key
    # -----------------------------

    wrapping_key = derive_shared_key(

        ephemeral_private,

        receiver_public

    )

    # -----------------------------
    # Wrap AES Session Key
    # -----------------------------

    wrap_nonce, wrapped_session = aes_encrypt(

        wrapping_key,

        session_key

    )

    # -----------------------------
    # Package
    # -----------------------------

    package = {

    "type": "message",

    "sender": sender_username,

    "receiver": receiver_username,

    "timestamp": datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    ),

    "ciphertext": encode(ciphertext),

    "nonce": encode(nonce),

    "wrapped_session": encode(wrapped_session),

    "wrap_nonce": encode(wrap_nonce),

    "ephemeral_public": encode(
        ephemeral_public_bytes
    )

}

    filename = save_package(
        package,

        receiver_username,

        
    )

    return filename


# =====================================
# Encrypt File
# =====================================

def encrypt_file(

        receiver_username,

        filepath

):

    receiver = UserStorage.get_user(

        receiver_username

    )

    if receiver is None:

        raise Exception(
            "Receiver not found."
        )

    receiver_public = load_public_key(

        receiver["public_key"]

    )

    session_key = generate_session_key()

    with open(filepath, "rb") as f:

        file_bytes = f.read()

    nonce, ciphertext = aes_encrypt(

        session_key,

        file_bytes

    )

    ephemeral_private, ephemeral_public = (

        generate_ephemeral_keypair()

    )

    wrapping_key = derive_shared_key(

        ephemeral_private,

        receiver_public

    )

    wrap_nonce, wrapped_session = aes_encrypt(

        wrapping_key,

        session_key

    )

    package = {

    "type": "file",

    "sender": sender_username,

    "receiver": receiver_username,

    "filename": uploaded_file.filename,

    "timestamp": datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    ),

    "ciphertext": encode(ciphertext),

    "nonce": encode(nonce),

    "wrapped_session": encode(wrapped_session),

    "wrap_nonce": encode(wrap_nonce),

    "ephemeral_public": encode(
        ephemeral_public_bytes
    )

}

    filename = save_package(
        package,

        receiver_username
    )

    return filename