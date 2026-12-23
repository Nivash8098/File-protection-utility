"""File protection utility (VirtualWorks Task 4).
Usage:
    python protect.py encrypt <file>      -> writes <file>.enc
    python protect.py decrypt <file.enc>  -> writes <file> with ".dec" added before the extension
Requires: pip install cryptography
"""
import argparse
import base64
import hashlib
import os
import sys
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 600_000


def sha256_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def derive_key(password, salt):
    """Turn a password and salt into a Fernet key."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def ask_password(confirm=False):
    """Read a hidden password; stop rather than show it on screen."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        password = getpass("Password: ")
        if not password:
            sys.exit("The password cannot be empty.")
        if confirm and getpass("Repeat password: ") != password:
            sys.exit("The passwords do not match. Nothing was written.")
    return password


def write_new(path, data):
    """Write a new file; never overwrite an existing one."""
    with open(path, "xb") as file:
        file.write(data)
    print("Written:", path)


def check_free(path):
    if path.exists():
        sys.exit(f"{path} already exists. Move or rename it first.")


def encrypt_file(path):
    source = Path(path)
    target = source.with_name(source.name + ".enc")
    check_free(target)
    data = source.read_bytes()
    salt = os.urandom(SALT_SIZE)
    key = derive_key(ask_password(confirm=True), salt)
    write_new(target, salt + Fernet(key).encrypt(data))


def decrypt_file(path):
    source = Path(path)
    if source.suffix != ".enc":
        sys.exit("Choose a file that ends in .enc")
    original = Path(source.stem)
    target = source.with_name(f"{original.stem}.dec{original.suffix}")
    check_free(target)
    blob = source.read_bytes()
    key = derive_key(ask_password(), blob[:SALT_SIZE])
    try:
        data = Fernet(key).decrypt(blob[SALT_SIZE:])
    except InvalidToken:
        sys.exit("Wrong password, or the file is damaged. Nothing was written.")
    write_new(target, data)


def main():
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a file with a password.")
    parser.add_argument("command", choices=["encrypt", "decrypt", "hash"])
    parser.add_argument("file")
    args = parser.parse_args()
    if not Path(args.file).is_file():
        sys.exit(f"File not found: {args.file}")
    try:
        if args.command == "hash":
            print(sha256_of(args.file), args.file)
        elif args.command == "encrypt":
            encrypt_file(args.file)
        else:
            decrypt_file(args.file)
    except GetPassWarning:
        sys.exit("Input cannot be hidden here. Use a real terminal.")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nStopped.")
    except (OSError, UnicodeError) as error:
        sys.exit(f"Error: {error}")


if __name__ == "__main__":
    main()
