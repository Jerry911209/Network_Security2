# server.py
import base64
import json
import os
import socket
import time
from datetime import datetime
from typing import Dict, Tuple, Any

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.exceptions import InvalidSignature

from common import (
    pil_from_bytes,
    crop_region,
    sha256,
    recv_packet,
    send_packet,
    unpack_message,
    draw_verification_preview,
    validate_markups,
    relative_to_absolute_markups,
)

HOST = "0.0.0.0"
PORT = 5000

KEYS_DIR = "keys"

# B 模式聚合：image_id -> state
# state = {
#   "created_ts": float,
#   "expected_signers": int,
#   "img_sha256_hex": str,
#   "img_bytes": bytes,
#   "meta_common": dict,
#   "signers": {client_id: signer_obj}
# }
AGG_STORE: Dict[str, Dict[str, Any]] = {}
AGG_TTL_SEC = 60.0  # 超過就丟掉避免記憶體堆積


def cleanup_agg_store() -> None:
    now = time.time()
    dead = []
    for image_id, st in AGG_STORE.items():
        if now - st["created_ts"] > AGG_TTL_SEC:
            dead.append(image_id)
    for k in dead:
        del AGG_STORE[k]


def load_public_keys_for(client_id: str):
    base = os.path.join(KEYS_DIR, client_id)
    with open(os.path.join(base, "rsa_public.pem"), "rb") as f:
        rsa_pub = serialization.load_pem_public_key(f.read())
    with open(os.path.join(base, "ecdsa_public.pem"), "rb") as f:
        ecdsa_pub = serialization.load_pem_public_key(f.read())
    with open(os.path.join(base, "ed25519_public.pem"), "rb") as f:
        ed_pub = serialization.load_pem_public_key(f.read())
    return rsa_pub, ecdsa_pub, ed_pub


def verify_rsa(rsa_pub, h: bytes, sig: bytes) -> bool:
    try:
        rsa_pub.verify(
            sig,
            h,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def verify_ecdsa(ecdsa_pub, h: bytes, sig: bytes) -> bool:
    try:
        ecdsa_pub.verify(sig, h, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def verify_ed25519(ed_pub, h: bytes, sig: bytes) -> bool:
    try:
        ed_pub.verify(sig, h)
        return True
    except InvalidSignature:
        return False


def parse_markups(meta: dict, w: int, h: int) -> Dict[str, Tuple[int, int, int, int]]:
    mode = meta.get("markup_mode", "absolute")
    if mode == "relative":
        rel_markups = {k: tuple(v) for k, v in meta["markups"].items()}
        markups = relative_to_absolute_markups(rel_markups, w, h)
    else:
        markups = {k: tuple(v) for k, v in meta["markups"].items()}
    validate_markups(markups, w, h)
    return markups


def verify_for_signer(
    img,
    markups: Dict[str, Tuple[int, int, int, int]],
    signer: dict,
    pubkeys_cache: dict,
) -> Tuple[dict, dict]:
    """
    signer = {"client_id": "...", "signatures": {...}, "client_perf_ms": {...}(optional)}
    """
    client_id = signer["client_id"]
    if client_id not in pubkeys_cache:
        pubkeys_cache[client_id] = load_public_keys_for(client_id)
    rsa_pub, ecdsa_pub, ed_pub = pubkeys_cache[client_id]

    signatures = signer["signatures"]
    results = {}
    perf = {}

    for name, box in markups.items():
        region_png = crop_region(img, box)
        h_region = sha256(region_png)

        alg = signatures[name]["alg"]
        sig = base64.b64decode(signatures[name]["sig_b64"])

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

    return results, perf


def save_preview_per_client(img, markups, verify_results_by_client: Dict[str, dict]) -> Dict[str, str]:
    """
    產生每個 client 一張圖：綠/紅框顯示該 client 的驗證結果。
    """
    out = {}
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    for client_id, results in verify_results_by_client.items():
        verify_map = {k: v["valid"] for k, v in results.items()}
        out_file = f"server_verified_{client_id}_{ts}.png"
        draw_verification_preview(img, markups, verify_map, out_file)
        out[client_id] = out_file
    return out


def normalize_signers(meta: dict) -> Tuple[str, list]:
    """
    回傳 (mode, signers_list)
    mode:
      - "A" if meta has "signers"
      - "B" if meta has single "client_id"+"signatures"
    """
    if "signers" in meta and isinstance(meta["signers"], list):
        return "A", meta["signers"]

    # B 模式：單一 signer 送上來
    if "client_id" in meta and "signatures" in meta:
        signer = {
            "client_id": meta["client_id"],
            "signatures": meta["signatures"],
            "client_perf_ms": meta.get("client_perf_ms", {}),
        }
        return "B", [signer]

    raise ValueError("meta must contain either 'signers' (A) or ('client_id'+'signatures') (B).")


def handle_payload(meta: dict, img_bytes: bytes) -> dict:
    img = pil_from_bytes(img_bytes)
    w, h = img.size
    markups = parse_markups(meta, w, h)

    mode, signers = normalize_signers(meta)

    pubkeys_cache = {}

    # -------------------
    # A：一次送齊三個 signer
    # -------------------
    if mode == "A":
        verify_results_by_client = {}
        verify_perf_by_client = {}
        for signer in signers:
            results, perf = verify_for_signer(img, markups, signer, pubkeys_cache)
            verify_results_by_client[signer["client_id"]] = results
            verify_perf_by_client[signer["client_id"]] = perf

        preview_files = save_preview_per_client(img, markups, verify_results_by_client)

        return {
            "mode": "A_all_in_one",
            "image_size": {"width": w, "height": h},
            "server_verify_results": verify_results_by_client,
            "server_perf_ms": verify_perf_by_client,
            "server_output_previews": preview_files,
            "received_note": meta.get("note", ""),
            "tampered_flag_from_client": meta.get("tampered", None),
        }

    # -------------------
    # B：三個 client 分開送，server 端聚合
    # -------------------
    cleanup_agg_store()

    image_id = meta.get("image_id")
    if not image_id:
        raise ValueError("B mode requires meta['image_id'].")

    expected_signers = int(meta.get("expected_signers", 3))
    signer = signers[0]
    client_id = signer["client_id"]

    img_hash = sha256(img_bytes).hex()

    if image_id not in AGG_STORE:
        AGG_STORE[image_id] = {
            "created_ts": time.time(),
            "expected_signers": expected_signers,
            "img_sha256_hex": img_hash,
            "img_bytes": img_bytes,
            "meta_common": {
                # 確保後續聚合使用同一套 markups
                "markup_mode": meta.get("markup_mode", "absolute"),
                "markups": meta.get("markups"),
                "note": meta.get("note", ""),
                "image_format": meta.get("image_format", "PNG"),
            },
            "signers": {},
        }
    else:
        st = AGG_STORE[image_id]
        if st["img_sha256_hex"] != img_hash:
            # 防止不同圖片混同一個 image_id
            return {
                "mode": "B_aggregate",
                "status": "error",
                "error": "image_id already exists but image content differs",
                "image_id": image_id,
            }

        # 也檢查 markups 一致（避免有人送不同 markup 定義）
        if st["meta_common"]["markups"] != meta.get("markups") or st["meta_common"]["markup_mode"] != meta.get(
            "markup_mode", "absolute"
        ):
            return {
                "mode": "B_aggregate",
                "status": "error",
                "error": "image_id already exists but markups differ",
                "image_id": image_id,
            }

    st = AGG_STORE[image_id]
    st["signers"][client_id] = signer
    st["created_ts"] = time.time()  # 更新存活時間

    collected = sorted(list(st["signers"].keys()))
    if len(collected) < st["expected_signers"]:
        return {
            "mode": "B_aggregate",
            "status": "pending",
            "image_id": image_id,
            "expected_signers": st["expected_signers"],
            "collected_signers": collected,
            "note": st["meta_common"].get("note", ""),
            "ttl_sec": AGG_TTL_SEC,
        }

    # 收齊，開始驗章
    img2 = pil_from_bytes(st["img_bytes"])
    w2, h2 = img2.size
    meta2 = st["meta_common"]
    meta2["markups"] = st["meta_common"]["markups"]
    meta2["markup_mode"] = st["meta_common"]["markup_mode"]
    markups2 = parse_markups(meta2, w2, h2)

    verify_results_by_client = {}
    verify_perf_by_client = {}
    for cid, s in st["signers"].items():
        results, perf = verify_for_signer(img2, markups2, s, pubkeys_cache)
        verify_results_by_client[cid] = results
        verify_perf_by_client[cid] = perf

    preview_files = save_preview_per_client(img2, markups2, verify_results_by_client)

    # 驗完就移除聚合狀態（避免同一 image_id 重複被用）
    del AGG_STORE[image_id]

    return {
        "mode": "B_aggregate",
        "status": "complete",
        "image_id": image_id,
        "image_size": {"width": w2, "height": h2},
        "server_verify_results": verify_results_by_client,
        "server_perf_ms": verify_perf_by_client,
        "server_output_previews": preview_files,
        "received_note": meta2.get("note", ""),
    }


def handle_client(conn, addr):
    payload = recv_packet(conn)
    meta, img_bytes = unpack_message(payload)

    print("\n========== Client Message ==========")
    print(f"From: {addr}")
    print(f"Note: {meta.get('note', '')}")
    print(f"Markup mode: {meta.get('markup_mode', 'absolute')}")
    print(f"Image format: {meta.get('image_format', 'unknown')}")
    print(f"Image bytes length: {len(img_bytes)}")
    if meta.get("image_id"):
        print(f"Image ID: {meta.get('image_id')}")
    if meta.get("client_id"):
        print(f"Client ID: {meta.get('client_id')}")
    if "signers" in meta:
        print("Signers:", [s.get("client_id") for s in meta.get("signers", [])])
    print("====================================")

    try:
        resp = handle_payload(meta, img_bytes)
    except Exception as e:
        resp = {"status": "error", "error": str(e)}

    send_packet(conn, json.dumps(resp, indent=2).encode("utf-8"))


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(5)
        print(f"Server listening on {HOST}:{PORT}")
        print("Press Ctrl+C to stop the server.")

        try:
            while True:
                conn, addr = srv.accept()
                with conn:
                    print("Connected:", addr)
                    handle_client(conn, addr)
        except KeyboardInterrupt:
            print("\n[Server] Ctrl+C received. Shutting down gracefully...")
        finally:
            # with 會自動 close srv；這裡留著讓流程更清楚
            try:
                srv.close()
            except Exception:
                pass
            print("[Server] Closed.")



if __name__ == "__main__":
    main()
