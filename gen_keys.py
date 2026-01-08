# gen_keys.py
"""
Generate key pairs for multiple identities (clients).
For each client_id, generate:
- RSA 2048 (private/public)
- ECDSA P-256 (private/public)
- Ed25519 (private/public)

Output:
keys/<client_id>/
  rsa_private.pem, rsa_public.pem
  ecdsa_private.pem, ecdsa_public.pem
  ed25519_private.pem, ed25519_public.pem

Usage:
  python gen_keys.py
  python gen_keys.py clientA clientB clientC
"""

import os
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519


def write_pem(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    print(f"[Key saved] {path}")


def generate_for_client(client_id: str, base_dir: str = "keys") -> None:
    out_dir = os.path.join(base_dir, client_id)
    os.makedirs(out_dir, exist_ok=True)

    print(f"\n=== Generating keys for {client_id} ===")

    # RSA
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub = rsa_priv.public_key()

    write_pem(
        os.path.join(out_dir, "rsa_private.pem"),
        rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    write_pem(
        os.path.join(out_dir, "rsa_public.pem"),
        rsa_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )
    print("  - RSA 2048 OK")

    # ECDSA P-256
    ecdsa_priv = ec.generate_private_key(ec.SECP256R1())
    ecdsa_pub = ecdsa_priv.public_key()

    write_pem(
        os.path.join(out_dir, "ecdsa_private.pem"),
        ecdsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    write_pem(
        os.path.join(out_dir, "ecdsa_public.pem"),
        ecdsa_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )
    print("  - ECDSA P-256 OK")

    # Ed25519
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()

    write_pem(
        os.path.join(out_dir, "ed25519_private.pem"),
        ed_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    write_pem(
        os.path.join(out_dir, "ed25519_public.pem"),
        ed_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )
    print("  - Ed25519 OK")


def main():
    client_ids = sys.argv[1:] if len(sys.argv) > 1 else ["clientA", "clientB", "clientC"]
    print("===================================")
    print(" Multi-Identity Key Generator")
    print("===================================")
    for cid in client_ids:
        generate_for_client(cid, base_dir="keys")
    print("\nDone.")


if __name__ == "__main__":
    main()
