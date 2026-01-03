"""
gen_keys.py

用途：
產生多種數位簽章用的金鑰，統一存放於 keys/ 資料夾。

包含：
- RSA 2048 bits (private / public)
- ECDSA P-256 (private / public)
- Ed25519 (private / public)

輸出位置：
keys/
 ├─ rsa_private.pem
 ├─ rsa_public.pem
 ├─ ecdsa_private.pem
 ├─ ecdsa_public.pem
 ├─ ed25519_private.pem
 └─ ed25519_public.pem
"""

import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519

# 金鑰存放資料夾
KEY_DIR = "keys"


def write_pem(filename: str, data: bytes) -> None:
    """
    將 PEM 格式金鑰寫入 keys/ 資料夾。
    若資料夾不存在，會自動建立。
    """
    os.makedirs(KEY_DIR, exist_ok=True)
    path = os.path.join(KEY_DIR, filename)

    with open(path, "wb") as f:
        f.write(data)

    print(f"[Key saved] {path}")


def generate_rsa_keys() -> None:
    print("[+] Generating RSA 2048-bit key pair...")

    rsa_priv = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    rsa_pub = rsa_priv.public_key()

    write_pem(
        "rsa_private.pem",
        rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )

    write_pem(
        "rsa_public.pem",
        rsa_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )

    print("    - Algorithm : RSA")
    print("    - Key size  : 2048 bits")
    print("    - Usage     : markup1 signature\n")



def generate_ecdsa_keys() -> None:
    print("[+] Generating ECDSA P-256 key pair...")

    ecdsa_priv = ec.generate_private_key(ec.SECP256R1())
    ecdsa_pub = ecdsa_priv.public_key()

    write_pem(
        "ecdsa_private.pem",
        ecdsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )

    write_pem(
        "ecdsa_public.pem",
        ecdsa_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )

    print("    - Algorithm : ECDSA")
    print("    - Curve     : secp256r1 (P-256)")
    print("    - Usage     : markup2 signature\n")



def generate_ed25519_keys() -> None:
    print("[+] Generating Ed25519 key pair...")

    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()

    write_pem(
        "ed25519_private.pem",
        ed_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )

    write_pem(
        "ed25519_public.pem",
        ed_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )

    print("    - Algorithm : Ed25519")
    print("    - Key size  : 256 bits (fixed)")
    print("    - Usage     : markup3 signature\n")



def main() -> None:
    print("===================================")
    print(" Image Multiple Markup Key Generator")
    print("===================================\n")

    generate_rsa_keys()
    generate_ecdsa_keys()
    generate_ed25519_keys()

    print("===================================")
    print(" Key generation completed")
    print(" Generated keys:")
    print("  - RSA     → keys/rsa_private.pem, keys/rsa_public.pem")
    print("  - ECDSA   → keys/ecdsa_private.pem, keys/ecdsa_public.pem")
    print("  - Ed25519 → keys/ed25519_private.pem, keys/ed25519_public.pem")
    print("===================================")



if __name__ == "__main__":
    main()
