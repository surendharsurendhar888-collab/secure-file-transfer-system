from cryptography.fernet import Fernet
import hashlib
import os

# ===========================================================
#  🔑 Key Management
# ===========================================================

KEY_FILE = os.path.join(os.path.dirname(__file__), "secret.key")

def load_key():
    """Load the AES-based Fernet key from a file, or create it if missing."""
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as key_file:
            key_file.write(key)
        print("🔑 New encryption key generated and saved to secret.key")
    else:
        with open(KEY_FILE, "rb") as key_file:
            key = key_file.read()
    return key


# Initialize Fernet instance with the loaded key
fernet = Fernet(load_key())

# ===========================================================
#  🔒 File Encryption and Decryption
# ===========================================================

def encrypt_file(input_path, output_path):
    """
    Encrypt a file using Fernet AES encryption.
    :param input_path: path to the input file (plaintext)
    :param output_path: path to save the encrypted file
    """
    with open(input_path, "rb") as f:
        data = f.read()
    encrypted_data = fernet.encrypt(data)
    with open(output_path, "wb") as f:
        f.write(encrypted_data)


def decrypt_file(input_path, output_path):
    """
    Decrypt an encrypted file using the same Fernet key.
    :param input_path: path to the encrypted file
    :param output_path: path to save the decrypted file
    """
    with open(input_path, "rb") as f:
        encrypted_data = f.read()
    decrypted_data = fernet.decrypt(encrypted_data)
    with open(output_path, "wb") as f:
        f.write(decrypted_data)


# ===========================================================
#  🧩 Integrity Verification (SHA-256)
# ===========================================================

def generate_sha256(file_path):
    """
    Generate SHA-256 hash of a file for integrity verification.
    :param file_path: path to the file to hash
    :return: SHA-256 hex digest
    """
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(block)
    return sha256_hash.hexdigest()
