# clientB_clientA.py
import base64
import socket
import time
import statistics

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec

from common import (
    RELATIVE_MARKUPS,
    relative_to_absolute_markups,
    load_image_bytes,
    pil_from_bytes,
    pil_to_png_bytes,
    crop_region,
    sha256,
    send_packet,
    recv_packet,
    pack_message,
    validate_markups,
)

HOST = "127.0.0.1"
PORT = 5000

CLIENT_ID = "clientC"
IMAGE_ID = "img_demo_001"
EXPECTED_SIGNERS = 3


# -------------------------
# Progress bar utilities
# -------------------------
def progress(step: int, total: int, desc: str):
    bar_len = 30
    filled = int(bar_len * step / total)
    bar = "=" * filled + "." * (bar_len - filled)
    print(f"\r[{bar}] {step}/{total} {desc}", end="")
    if step == total:
        print("\n")


# -------------------------
# Crypto helpers
# -------------------------
def load_private_keys(client_id: str):
    base = f"keys/{client_id}"
    with open(f"{base}/rsa_private.pem", "rb") as f:
        rsa_priv = serialization.load_pem_private_key(f.read(), password=None)
    with open(f"{base}/ecdsa_private.pem", "rb") as f:
        ecdsa_priv = serialization.load_pem_private_key(f.read(), password=None)
    with open(f"{base}/ed25519_private.pem", "rb") as f:
        ed_priv = serialization.load_pem_private_key(f.read(), password=None)
    return rsa_priv, ecdsa_priv, ed_priv


def sign_hash_rsa(rsa_priv, h: bytes) -> bytes:
    return rsa_priv.sign(
        h,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

def bench_ms(fn, rounds: int = 30, warmup: int = 1):
    """
    回傳 (median_ms, mean_ms)
    - warmup 次數不記錄（避免冷啟動）
    - rounds 次數計時後取統計
    """
    for _ in range(warmup):
        fn()

    samples = []
    for _ in range(rounds):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000)

    return statistics.median(samples), statistics.mean(samples)

def sign_hash_ecdsa(ecdsa_priv, h: bytes) -> bytes:
    return ecdsa_priv.sign(h, ec.ECDSA(hashes.SHA256()))


def sign_hash_ed25519(ed_priv, h: bytes) -> bytes:
    return ed_priv.sign(h)


# -------------------------
# Main
# -------------------------
def main():
    print(f"\n=== B mode client start: {CLIENT_ID} ===")
    TOTAL = 8
    step = 0

    # 1) Load keys
    rsa_priv, ecdsa_priv, ed_priv = load_private_keys(CLIENT_ID)
    step += 1
    progress(step, TOTAL, "Loaded private keys")

    # 2) Load image
    original_bytes = load_image_bytes("dog_1.jpg")
    img = pil_from_bytes(original_bytes)
    step += 1
    progress(step, TOTAL, "Loaded image")

    # 3) Resolve markups
    w, h = img.size
    abs_markups = relative_to_absolute_markups(RELATIVE_MARKUPS, w, h)
    validate_markups(abs_markups, w, h)
    step += 1
    progress(step, TOTAL, "Resolved & validated markups")

    # 4) Hash each markup
    markup_hashes = {}
    for name, box in abs_markups.items():
        region_png = crop_region(img, box)
        markup_hashes[name] = sha256(region_png)
    step += 1
    progress(step, TOTAL, "Hashed markup regions")

    # 5) Sign markup1 (RSA)
    signatures = {}
    perf = {}

    # t0 = time.time()
    # sig1 = sign_hash_rsa(rsa_priv, markup_hashes["markup1"])
    # perf["rsa_sign_markup1_ms"] = (time.time() - t0) * 1000

    h1 = markup_hashes["markup1"]

    med, avg = bench_ms(lambda: sign_hash_rsa(rsa_priv, h1), rounds=30, warmup=1)
    perf["rsa_sign_markup1_median_ms"] = med
    perf["rsa_sign_markup1_mean_ms"] = avg

    # 真正要送去 server 的簽章（做一次就好）
    sig1 = sign_hash_rsa(rsa_priv, h1)

    signatures["markup1"] = {
        "alg": "RSA-PSS-SHA256",
        "sig_b64": base64.b64encode(sig1).decode("utf-8"),
    }
    step += 1
    progress(step, TOTAL, "Signed markup1 (RSA)")

    # 6) Sign markup2 (ECDSA)
    # t0 = time.time()
    # sig2 = sign_hash_ecdsa(ecdsa_priv, markup_hashes["markup2"])
    # perf["ecdsa_sign_markup2_ms"] = (time.time() - t0) * 1000
    h2 = markup_hashes["markup2"]

    med, avg = bench_ms(lambda: sign_hash_ecdsa(ecdsa_priv, h2), rounds=30, warmup=1)
    perf["ecdsa_sign_markup2_median_ms"] = med
    perf["ecdsa_sign_markup2_mean_ms"] = avg

    sig2 = sign_hash_ecdsa(ecdsa_priv, h2)

    signatures["markup2"] = {
        "alg": "ECDSA-P256-SHA256",
        "sig_b64": base64.b64encode(sig2).decode("utf-8"),
    }
    step += 1
    progress(step, TOTAL, "Signed markup2 (ECDSA)")

    # 7) Sign markup3 (Ed25519)

    # t0 = time.time()
    # sig3 = sign_hash_ed25519(ed_priv, markup_hashes["markup3"])
    # perf["ed25519_sign_markup3_ms"] = (time.time() - t0) * 1000

    h3 = markup_hashes["markup3"]

    med, avg = bench_ms(lambda: sign_hash_ed25519(ed_priv, h3), rounds=30, warmup=1)
    perf["ed25519_sign_markup3_median_ms"] = med
    perf["ed25519_sign_markup3_mean_ms"] = avg

    sig3 = sign_hash_ed25519(ed_priv, h3)


    signatures["markup3"] = {
        "alg": "Ed25519",
        "sig_b64": base64.b64encode(sig3).decode("utf-8"),
    }
    step += 1
    progress(step, TOTAL, "Signed markup3 (Ed25519)")

    # 8) Send to server
    img_bytes_to_send = pil_to_png_bytes(img)
    meta = {
        "image_id": IMAGE_ID,
        "expected_signers": EXPECTED_SIGNERS,
        "client_id": CLIENT_ID,
        "markup_mode": "relative",
        "markups": {k: list(v) for k, v in RELATIVE_MARKUPS.items()},
        "signatures": signatures,
        "client_perf_ms": perf,
        "note": "B mode: single client submission",
        "image_format": "PNG",
    }

    payload = pack_message(img_bytes_to_send, meta)
    with socket.create_connection((HOST, PORT)) as s:
        send_packet(s, payload)
        resp = recv_packet(s)

    step += 1
    progress(step, TOTAL, "Sent to server & received response")

    print("----- Server Response -----")
    print(resp.decode("utf-8"))


if __name__ == "__main__":
    main()
