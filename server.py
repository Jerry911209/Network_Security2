"""
server.py
流程：
1) Listen socket
2) 收到 payload → 解出 meta + image bytes
3) 依 meta 的 markups 重新裁切 → SHA-256
4) 用對應 public key 驗章
5) 把每個 markup 的 valid/invalid 畫在圖上
   - VALID: 綠框
   - INVALID: 紅框
   存成 server_verified_preview_YYYYMMDD_HHMMSS.png
6) 回傳 JSON（包含驗證結果、效能、輸出檔名）
"""

import base64
import json
import socket
import time
from datetime import datetime

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# from common import (
#     pil_from_bytes,
#     crop_region,
#     sha256,
#     recv_packet,
#     send_packet,
#     unpack_message,
#     draw_verification_preview,
#     validate_markups,
# )

from common import (
    pil_from_bytes,
    crop_region,
    sha256,
    recv_packet,
    send_packet,
    unpack_message,
    draw_verification_preview,
    validate_markups,
    relative_to_absolute_markups,   # 新增
)

HOST = "0.0.0.0"
PORT = 5000


def load_public_keys():
    with open("keys/rsa_public.pem", "rb") as f:
        rsa_pub = serialization.load_pem_public_key(f.read())
    with open("keys/ecdsa_public.pem", "rb") as f:
        ecdsa_pub = serialization.load_pem_public_key(f.read())
    with open("keys/ed25519_public.pem", "rb") as f:
        ed_pub = serialization.load_pem_public_key(f.read())
    return rsa_pub, ecdsa_pub, ed_pub



def verify_rsa(rsa_pub, h: bytes, sig: bytes) -> bool:
    """驗證 RSA-PSS-SHA256 簽章。"""
    try:
        rsa_pub.verify(
            sig,
            h,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def verify_ecdsa(ecdsa_pub, h: bytes, sig: bytes) -> bool:
    """驗證 ECDSA P-256 + SHA256 簽章。"""
    try:
        ecdsa_pub.verify(sig, h, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def handle_client(conn, addr, rsa_pub, ecdsa_pub, ed_pub):
    payload = recv_packet(conn)
    meta, img_bytes = unpack_message(payload)

    img = pil_from_bytes(img_bytes)
    w, h = img.size

    # =========================
    # 顯示 Client 傳來的訊息（meta）
    # =========================
    print("\n========== Client Message ==========")
    print(f"From: {addr}")
    print(f"Note: {meta.get('note', '')}")
    print(f"Markup mode: {meta.get('markup_mode', 'absolute')}")
    print(f"Tampered flag (from client): {meta.get('tampered', None)}")
    print(f"Image format: {meta.get('image_format', 'unknown')}")
    print(f"Image bytes length: {len(img_bytes)}")

    # Client 簽章效能（如果 client 有送）
    client_perf = meta.get("client_perf_ms", {})
    if client_perf:
        print("Client perf (ms):")
        for k, v in client_perf.items():
            print(f"  - {k}: {v:.3f}")
    else:
        print("Client perf (ms): (none)")

    # 看看每個 markup 用什麼演算法（不印簽章內容，避免太長）
    sigs = meta.get("signatures", {})
    if sigs:
        print("Algorithms per markup:")
        for name, info in sigs.items():
            print(f"  - {name}: {info.get('alg')}")
    print("====================================\n")

    # 讀取 markups 與 signatures
    # markups = {k: tuple(v) for k, v in meta["markups"].items()}
    # signatures = meta["signatures"]

    mode = meta.get("markup_mode", "absolute")

    if mode == "relative":
        rel_markups = {k: tuple(v) for k, v in meta["markups"].items()}
        markups = relative_to_absolute_markups(rel_markups, w, h)
    else:
        markups = {k: tuple(v) for k, v in meta["markups"].items()}

    # 檢查座標合法
    validate_markups(markups, w, h)
    # signatures 
    signatures = meta["signatures"]

    # 驗證結果與效能
    results = {}
    perf = {}

    for name, box in markups.items():
        # Step 1: 重新裁切並 hash（server 端自己算）
        region_png = crop_region(img, box)
        h_region = sha256(region_png)

        # Step 2: 取出簽章與演算法
        alg = signatures[name]["alg"]
        sig = base64.b64decode(signatures[name]["sig_b64"])

        # Step 3: 驗章（不同演算法用不同 key）
        t0 = time.time()
        if alg.startswith("RSA"):
            ok = verify_rsa(rsa_pub, h_region, sig)
        elif alg.startswith("ECDSA"):
            ok = verify_ecdsa(ecdsa_pub, h_region, sig)
        elif alg == "Ed25519":
            ok = verify_ed25519(ed_pub, h_region, sig)
        else:
            ok = False
        perf[f"verify_{name}_ms"] = (time.time() - t0) * 1000

        results[name] = {"alg": alg, "valid": ok}

    # ---------------------------------------------------------
    # 視覺化：畫 valid/invalid 預覽圖
    # ---------------------------------------------------------
    verify_map = {k: v["valid"] for k, v in results.items()}
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_file = f"server_verified_preview_{ts}.png"
    draw_verification_preview(img, markups, verify_map, out_file)

    # 回傳給 client 的資訊
    resp = {
        "server_verify_results": results,
        "server_perf_ms": perf,
        "client_perf_ms": meta.get("client_perf_ms", {}),
        "server_output_preview": out_file,
        "received_note": meta.get("note", ""),
        "tampered_flag_from_client": meta.get("tampered", None),
        "image_size": {"width": w, "height": h},
    }

    send_packet(conn, json.dumps(resp, indent=2).encode("utf-8"))
def verify_ed25519(ed_pub, h: bytes, sig: bytes) -> bool:
    try:
        ed_pub.verify(sig, h)
        return True
    except InvalidSignature:
        return False


def main():
    #rsa_pub, ecdsa_pub = load_public_keys()
    rsa_pub, ecdsa_pub, ed_pub = load_public_keys()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(5)
        print(f"Server listening on {HOST}:{PORT}")

        while True:
            conn, addr = srv.accept()
            with conn:
                print("Connected:", addr)
                handle_client(conn, addr, rsa_pub, ecdsa_pub, ed_pub)



if __name__ == "__main__":
    main()
