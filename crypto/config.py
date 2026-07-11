from pathlib import Path

# =====================================
# PROJECT ROOT
# =====================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# =====================================
# DIRECTORIES
# =====================================

KEYS_DIR = PROJECT_ROOT / "keys"

UPLOADS_DIR = PROJECT_ROOT / "uploads"

ENCRYPTED_DIR = PROJECT_ROOT / "encrypted"

DECRYPTED_DIR = PROJECT_ROOT / "decrypted"

# =====================================
# DATABASE FILES
# =====================================

USERS_DB = PROJECT_ROOT / "users.json"

# =====================================
# CREATE DIRECTORIES
# =====================================

KEYS_DIR.mkdir(exist_ok=True)

UPLOADS_DIR.mkdir(exist_ok=True)

ENCRYPTED_DIR.mkdir(exist_ok=True)

DECRYPTED_DIR.mkdir(exist_ok=True)