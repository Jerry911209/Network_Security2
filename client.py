"""
client.py
流程：
1) 讀取圖片
2) 畫出 Markup 框（client_signed_preview.png）
3) 對每個 Markup 裁切 → SHA-256
4) 用兩種不同簽章：
   - markup1: RSA-PSS-SHA256
   - markup2: ECDSA-P256-SHA256
   - markup3: RSA-PSS-SHA256
5) (可選) 竄改圖片 markup2 區域，做 demo：只改圖不重簽 → server 會驗章失敗
6) 把 [meta + image_bytes] 用 socket 傳到 server
7) 印出 server 回傳的 JSON
"""

import base64
import socket
import time

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# from common import (
#     DEFAULT_MARKUPS,
#     load_image_bytes,
#     pil_from_bytes,
#     pil_to_png_bytes,
#     crop_region,
#     sha256,
#     draw_markups_preview,
#     tamper_image_in_box,
#     send_packet,
#     recv_packet,
#     pack_message,
#     validate_markups,
# )
from common import (
    RELATIVE_MARKUPS,
    relative_to_absolute_markups,
    load_image_bytes,
    pil_from_bytes,
    pil_to_png_bytes,
    crop_region,
    sha256,
    draw_markups_preview,
    tamper_image_in_box,
    send_packet,
    recv_packet,
    pack_message,
    validate_markups,
)

HOST = "127.0.0.1"
PORT = 5000

def progress(step: int, total: int, desc: str = "") -> None:
    bar_len = 30
    filled = int(bar_len * step / total)
    bar = "=" * filled + "." * (bar_len - filled)
    print(f"\r[{bar}] {step}/{total} {desc}", end="")
    if step == total:
        print()


def load_private_keys():
    """載入私鑰：RSA + ECDSA + Ed25519。"""
    with open("keys/rsa_private.pem", "rb") as f:
        rsa_priv = serialization.load_pem_private_key(f.read(), password=None)
    with open("keys/ecdsa_private.pem", "rb") as f:
        ecdsa_priv = serialization.load_pem_private_key(f.read(), password=None)
    with open("keys/ed25519_private.pem", "rb") as f:
        ed_priv = serialization.load_pem_private_key(f.read(), password=None)
    return rsa_priv, ecdsa_priv, ed_priv

def sign_hash_ed25519(ed_priv, h: bytes) -> bytes:
    # Ed25519 直接對訊息簽章；我們簽的是 32-byte hash
    return ed_priv.sign(h)


def sign_hash_rsa(rsa_priv, h: bytes) -> bytes:
    """
    RSA-PSS + SHA256
    注意：我們是簽「hash」，而不是簽原始資料。
    """
    return rsa_priv.sign(
        h,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )


def sign_hash_ecdsa(ecdsa_priv, h: bytes) -> bytes:
    """ECDSA + SHA256"""
    return ecdsa_priv.sign(h, ec.ECDSA(hashes.SHA256()))
def print_ms(label: str, ms: float) -> None:
    print(f"\n[Time] {label}: {ms:.3f} ms")


def main():
    image_path = "dog_1.jpg"     # <<< 換成你的圖片 4284*5712
    #image_path = "dog_2.jpg"     # <<< 換成你的圖片 225*225
    #image_path = "dog_3.jpg"     # <<< 換成你的圖片 259*194
    #image_path = "dog_4.jpg"     # <<< 換成你的圖片
    tamper_markup2 = False      # <<< True: 竄改圖片做 demo invalid
    #tamper_markup2 = True      # <<< True: 竄改圖片做 demo invalid

    #rsa_priv, ecdsa_priv = load_private_keys()
    TOTAL = 7
    step = 0

    rsa_priv, ecdsa_priv, ed_priv = load_private_keys()
    step += 1; progress(step, TOTAL, "Loaded keys")

    # 讀原圖 bytes → PIL image
    original_bytes = load_image_bytes(image_path)
    img = pil_from_bytes(original_bytes)
    step += 1; progress(step, TOTAL, "Loaded image")

    # 檢查 markups 是否在圖片範圍內
    # w, h = img.size
    # validate_markups(DEFAULT_MARKUPS, w, h)

    # # 先畫出 markup 框（讓 Demo 看得懂）
    # draw_markups_preview(img, DEFAULT_MARKUPS, "client_signed_preview.png")

    w, h = img.size

    # 把相對座標換成像素座標（真正拿來裁切/畫框/簽章用）
    abs_markups = relative_to_absolute_markups(RELATIVE_MARKUPS, w, h)

    validate_markups(abs_markups, w, h)
    draw_markups_preview(img, abs_markups, "client_signed_preview.png")


    # ---------------------------------------------------------
    # Step 1: 對每個 Markup 做 hash
    # ---------------------------------------------------------
    markup_hashes = {}
    for name, box in abs_markups.items():
        region_png = crop_region(img, box)
        markup_hashes[name] = sha256(region_png)
    step += 1; progress(step, TOTAL, "Hashed markups")

    # ---------------------------------------------------------
    # Step 2: 用 RSA/ECDSA 對不同 markup 簽章
    # ---------------------------------------------------------
    
    signatures = {}
    perf = {}
    
    # markup1: RSA
    t0 = time.time()
    sig1 = sign_hash_rsa(rsa_priv, markup_hashes["markup1"])
    rsa_ms = (time.time() - t0) * 1000
    perf["rsa_sign_markup1_ms"] = rsa_ms
    signatures["markup1"] = {
        "alg": "RSA-PSS-SHA256",
        "sig_b64": base64.b64encode(sig1).decode("utf-8"),
    }
    print_ms("RSA sign (markup1)", rsa_ms)
    step += 1; progress(step, TOTAL, "Signed markup1 (RSA)")


    # markup2: ECDSA
    t0 = time.time()
    sig2 = sign_hash_ecdsa(ecdsa_priv, markup_hashes["markup2"])
    ecdsa_ms = (time.time() - t0) * 1000
    perf["ecdsa_sign_markup2_ms"] = ecdsa_ms
    signatures["markup2"] = {
        "alg": "ECDSA-P256-SHA256",
        "sig_b64": base64.b64encode(sig2).decode("utf-8"),
    }
    print_ms("ECDSA sign (markup2)", ecdsa_ms)
    step += 1; progress(step, TOTAL, "Signed markup2 (ECDSA)")


    # markup3: Ed25519
    t0 = time.time()
    sig3 = sign_hash_ed25519(ed_priv, markup_hashes["markup3"])
    ed_ms = (time.time() - t0) * 1000
    perf["ed25519_sign_markup3_ms"] = ed_ms
    signatures["markup3"] = {
        "alg": "Ed25519",
        "sig_b64": base64.b64encode(sig3).decode("utf-8"),
    }
    print_ms("Ed25519 sign (markup3)", ed_ms)
    step += 1; progress(step, TOTAL, "Signed markup3 (Ed25519)")



    # ---------------------------------------------------------
    # Step 3: (可選) 竄改圖片內容做 demo
    # 重要：簽章是針對「竄改前」的內容
    #      如果現在竄改圖，但不重新簽章 → server 會驗章失敗
    # ---------------------------------------------------------
    img_to_send = img
    if tamper_markup2:
        img_to_send = tamper_image_in_box(img_to_send, abs_markups["markup2"])
        img_to_send.save("client_tampered_preview.png")
        print("[Tamper] Saved: client_tampered_preview.png")

    # 最後把要送出的圖轉成 bytes（用 PNG 穩定）
    img_bytes_to_send = pil_to_png_bytes(img_to_send)

    # meta 內含 markup 座標、signature、效能
    # meta = {
    #     "markups": {k: list(v) for k, v in abs_markups.items()},
    #     "signatures": signatures,
    #     "client_perf_ms": perf,
    #     "note": "Image Multiple Markup Signature (RSA + ECDSA) over local socket",
    #     "image_format": "PNG",
    #     "tampered": tamper_markup2,
    # }
    meta = {
        "markup_mode": "relative",
        "markups": {k: list(v) for k, v in RELATIVE_MARKUPS.items()},
        "signatures": signatures,
        "client_perf_ms": perf,
        "note": "Image Multiple Markup Signature (RSA + ECDSA) over local socket",
        "image_format": "PNG",
        "tampered": tamper_markup2,
    }
    payload = pack_message(img_bytes_to_send, meta)

    # ---------------------------------------------------------
    # Step 4: socket 傳送到 server
    # ---------------------------------------------------------
    with socket.create_connection((HOST, PORT)) as s:
        send_packet(s, payload)
        resp = recv_packet(s)
    step += 1; progress(step, TOTAL, "Sent to server")

    print("----- Server Response -----")
    print(resp.decode("utf-8"))


if __name__ == "__main__":
    # main()
    print ("換新架構 client_A_all_in_one.py or clientB_clientA.py or clientB_clientB.py or clientB_clientC.py")
