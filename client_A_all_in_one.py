# client_A_all_in_one.py
import base64
import socket
import time
from typing import Dict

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
    draw_markups_preview,
    send_packet,
    recv_packet,
    pack_message,
    validate_markups,
)

HOST = "127.0.0.1"
PORT = 5000


def progress(step: int, total: int, desc: str):
    bar_len = 30
    filled = int(bar_len * step / total)
    bar = "=" * filled + "." * (bar_len - filled)
    print(f"\r[{bar}] {step}/{total} {desc}", end="")
    if step == total:
        print("\n")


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
def print_client_timing(timing: dict, sign_perf: dict):
    print("\n===== Client Timing Summary (ms) =====")
    for k, v in timing.items():
        print(f"- {k}: {v:.3f}")
    print("----- Sign perf (ms) -----")
    for k, v in sign_perf.items():
        print(f"- {k}: {v:.3f}")
    print("======================================\n")


def sign_hash_ecdsa(ecdsa_priv, h: bytes) -> bytes:
    return ecdsa_priv.sign(h, ec.ECDSA(hashes.SHA256()))


def sign_hash_ed25519(ed_priv, h: bytes) -> bytes:
    return ed_priv.sign(h)


def sign_for_client(client_id: str, markup_hashes: Dict[str, bytes]) -> dict:
    print(f"\n--- Signing as {client_id} ---")
    rsa_priv, ecdsa_priv, ed_priv = load_private_keys(client_id)

    signatures = {}
    perf = {}

    t0 = time.time()
    sig1 = sign_hash_rsa(rsa_priv, markup_hashes["markup1"])
    perf["rsa_sign_markup1_ms"] = (time.time() - t0) * 1000
    signatures["markup1"] = {"alg": "RSA-PSS-SHA256", "sig_b64": base64.b64encode(sig1).decode("utf-8")}
    print("  ✔ markup1 signed (RSA)")

    t0 = time.time()
    sig2 = sign_hash_ecdsa(ecdsa_priv, markup_hashes["markup2"])
    perf["ecdsa_sign_markup2_ms"] = (time.time() - t0) * 1000
    signatures["markup2"] = {"alg": "ECDSA-P256-SHA256", "sig_b64": base64.b64encode(sig2).decode("utf-8")}
    print("  ✔ markup2 signed (ECDSA)")

    t0 = time.time()
    sig3 = sign_hash_ed25519(ed_priv, markup_hashes["markup3"])
    perf["ed25519_sign_markup3_ms"] = (time.time() - t0) * 1000
    signatures["markup3"] = {"alg": "Ed25519", "sig_b64": base64.b64encode(sig3).decode("utf-8")}
    print("  ✔ markup3 signed (Ed25519)")

    return {"client_id": client_id, "signatures": signatures, "client_perf_ms": perf}
def print_signers_sign_perf(signers: list):
    print("\n===== Sign Time per Identity (ms) =====")
    total_all = 0.0

    for signer in signers:
        cid = signer.get("client_id", "unknown")
        perf = signer.get("client_perf_ms", {})

        rsa_ms = float(perf.get("rsa_sign_markup1_ms", 0.0))
        ecdsa_ms = float(perf.get("ecdsa_sign_markup2_ms", 0.0))
        ed_ms = float(perf.get("ed25519_sign_markup3_ms", 0.0))
        total = rsa_ms + ecdsa_ms + ed_ms
        total_all += total

        print(f"\n[{cid}]")
        print(f"- rsa_sign_markup1_ms: {rsa_ms:.3f}")
        print(f"- ecdsa_sign_markup2_ms: {ecdsa_ms:.3f}")
        print(f"- ed25519_sign_markup3_ms: {ed_ms:.3f}")
        print(f"- total_sign_ms: {total:.3f}")

    print(f"\n[All identities] total_sign_ms: {total_all:.3f}")
    print("======================================\n")


def main():
    print("\n=== A mode: 3 identities signing in one payload ===")

    TOTAL = 6
    step = 0

    client_ids = ["clientA", "clientB", "clientC"]

    img_bytes = load_image_bytes("dog_1.jpg")
    img = pil_from_bytes(img_bytes)
    step += 1
    progress(step, TOTAL, "Loaded image")

    w, h = img.size
    abs_markups = relative_to_absolute_markups(RELATIVE_MARKUPS, w, h)
    validate_markups(abs_markups, w, h)
    draw_markups_preview(img, abs_markups, "clientA_mode_signed_preview.png")
    step += 1
    progress(step, TOTAL, "Prepared markups & preview")

    markup_hashes = {}
    for name, box in abs_markups.items():
        markup_hashes[name] = sha256(crop_region(img, box))
    step += 1
    progress(step, TOTAL, "Hashed all markups")

    signers = []
    for cid in client_ids:
        signers.append(sign_for_client(cid, markup_hashes))
    step += 1
    progress(step, TOTAL, "All identities signed")

    img_bytes_to_send = pil_to_png_bytes(img)
    meta = {
        "markup_mode": "relative",
        "markups": {k: list(v) for k, v in RELATIVE_MARKUPS.items()},
        "signers": signers,
        "note": "A mode: 3 identities signing same image",
        "image_format": "PNG",
    }

    payload = pack_message(img_bytes_to_send, meta)
    step += 1
    progress(step, TOTAL, "Packed payload")

    # with socket.create_connection((HOST, PORT)) as s:
    #     send_packet(s, payload)
    #     resp = recv_packet(s)
    t_socket0 = time.time()
    with socket.create_connection((HOST, PORT)) as s:
        send_packet(s, payload)
        resp = recv_packet(s)
    socket_roundtrip_ms = (time.time() - t_socket0) * 1000


    step += 1
    progress(step, TOTAL, "Sent to server & received response")

    print("----- Server Response -----")
    print(resp.decode("utf-8"))

    print("----- Server Response -----")
    print(resp.decode("utf-8"))

    print("\n===== Client Timing Summary (ms) =====")
    print(f"- socket_roundtrip_ms: {socket_roundtrip_ms:.3f}")
    print("======================================\n")
    
    print_signers_sign_perf(signers)

    # t_all0 = time.time()
    # timeline = {}

    # # ... load image, resolve markups, hash markups 的地方都像 B 模式一樣記到 timeline

    # t0 = time.time()
    # with socket.create_connection((HOST, PORT)) as s:
    #     send_packet(s, payload)
    # resp = recv_packet(s)
    # timeline["socket_roundtrip_ms"] = (time.time() - t0) * 1000
    # timeline["total_ms"] = (time.time() - t_all0) * 1000

    # print_client_timing(timeline, {"note": 0.0})  # 或你改成印每個 signer 的 sign perf


if __name__ == "__main__":
    main()
