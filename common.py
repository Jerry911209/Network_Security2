"""
common.py
提供 client/server 共用功能：
- Socket 封包：長度前置（4 bytes big-endian）
- 圖片 bytes <-> PIL Image
- Markup 裁切 (crop)
- SHA-256 hash
- 畫出 markups 與驗證結果的預覽圖
"""

import io
import json
import struct
import hashlib
from typing import Dict, Tuple, Any

from PIL import Image, ImageDraw, ImageFont


# -----------------------------
# Markup 區域定義（你可以改）
# -----------------------------
# (left, top, right, bottom) - 像素座標
DEFAULT_MARKUPS: Dict[str, Tuple[int, int, int, int]] = {
    "markup1": (0, 0, 200, 200),
    "markup2": (200, 0, 400, 200),
    "markup3": (0, 200, 200, 400),
}
# (left, top, right, bottom) - 相對座標（0.0 ~ 1.0）
RELATIVE_MARKUPS = {
    "markup1": (0.0, 0.0, 0.5, 0.5),   # 左上
    "markup2": (0.5, 0.0, 1.0, 0.5),   # 右上
    "markup3": (0.0, 0.5, 0.5, 1.0),   # 左下
}

def relative_to_absolute_markups(rel_markups, width, height):
    """
    把相對座標(0~1)轉成像素座標 (int)。
    例如 (0.5, 0.0, 1.0, 0.5) 在 1920x1080 會變成 (960,0,1920,540)
    """
    abs_markups = {}
    for name, (lx, ty, rx, by) in rel_markups.items():
        abs_markups[name] = (
            int(lx * width),
            int(ty * height),
            int(rx * width),
            int(by * height),
        )
    return abs_markups


def load_image_bytes(path: str) -> bytes:
    """從檔案讀圖片原始 bytes。"""
    with open(path, "rb") as f:
        return f.read()


def pil_from_bytes(img_bytes: bytes) -> Image.Image:
    """
    把圖片 bytes 轉成 PIL Image。
    convert("RGB")：確保模式一致，避免 hash 時因模式差異導致不一致。
    """
    return Image.open(io.BytesIO(img_bytes)).convert("RGB")


def pil_to_png_bytes(img: Image.Image) -> bytes:
    """
    把 PIL Image 轉回 PNG bytes。
    用 PNG 是為了 region bytes 穩定（同樣像素通常會得到一致的 PNG 輸出）。
    """
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def crop_region(img: Image.Image, box: Tuple[int, int, int, int]) -> bytes:
    """
    裁切 markup 區域並輸出 PNG bytes，用於 hash。
    為什麼不直接 hash 原始像素？
    - 可以，但要自己處理 bytes 格式與一致性
    - 這裡用 PNG 方便且穩定（demo 夠用）
    """
    region = img.crop(box)
    return pil_to_png_bytes(region)


def sha256(data: bytes) -> bytes:
    """回傳 SHA-256 digest（32 bytes）。"""
    return hashlib.sha256(data).digest()


# -----------------------------
# Socket 封包：長度前置
# -----------------------------
def send_packet(sock, payload: bytes) -> None:
    """
    傳送封包：先送 4 bytes 長度，再送 payload
    """
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_exact(sock, n: int) -> bytes:
    """確保接收滿 n bytes，否則 raise error。"""
    chunks = []
    got = 0
    while got < n:
        part = sock.recv(n - got)
        if not part:
            raise ConnectionError("Socket closed unexpectedly")
        chunks.append(part)
        got += len(part)
    return b"".join(chunks)


def recv_packet(sock) -> bytes:
    """接收封包：先讀 4 bytes 長度，再讀 payload。"""
    header = recv_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    return recv_exact(sock, length)


# -----------------------------
# Message 格式：meta + image
# -----------------------------
def pack_message(img_bytes: bytes, meta: dict) -> bytes:
    """
    payload 格式：
    [meta_len:4][meta_json_bytes][image_bytes]
    """
    meta_bytes = json.dumps(meta).encode("utf-8")
    return struct.pack("!I", len(meta_bytes)) + meta_bytes + img_bytes


def unpack_message(payload: bytes) -> Tuple[dict, bytes]:
    """反解 pack_message 的 payload。"""
    meta_len = struct.unpack("!I", payload[:4])[0]
    meta_bytes = payload[4:4 + meta_len]
    img_bytes = payload[4 + meta_len:]
    meta = json.loads(meta_bytes.decode("utf-8"))
    return meta, img_bytes


# -----------------------------
# 視覺化：畫 Markup 框
# -----------------------------
def validate_markups(markups: Dict[str, Tuple[int, int, int, int]], w: int, h: int) -> None:
    """
    檢查 markups 是否都在圖片範圍內。
    不合法就直接 raise，避免 hash/裁切時默默出錯。
    """
    for name, (l, t, r, b) in markups.items():
        if not (0 <= l < r <= w and 0 <= t < b <= h):
            raise ValueError(
                f"Invalid box for {name}: {(l,t,r,b)} not within image size {(w,h)}"
            )


def draw_markups_preview(img: Image.Image, markups: Dict[str, Tuple[int, int, int, int]], out_path: str) -> None:
    """
    畫出 markup 框與名稱，存成圖片。
    """
    preview = img.copy()
    draw = ImageDraw.Draw(preview)

    w, h = preview.size
    validate_markups(markups, w, h)

    # 盡量找可用字體（沒找到就用預設）
    try:
        font = ImageFont.truetype("DejaVuSans.ttf", 16)
    except Exception:
        font = ImageFont.load_default()

    for name, box in markups.items():
        l, t, r, b = box
        draw.rectangle([l, t, r, b], outline="yellow", width=3)
        draw.text((l + 5, t + 5), name, fill="yellow", font=font)

    preview.save(out_path)
    print(f"[Preview] Saved: {out_path}")


def draw_verification_preview(
    img: Image.Image,
    markups: Dict[str, Tuple[int, int, int, int]],
    verify_results: Dict[str, bool],
    out_path: str
) -> None:
    """
    根據 verify_results（True/False）畫綠框/紅框。
    """
    preview = img.copy()
    draw = ImageDraw.Draw(preview)

    w, h = preview.size
    validate_markups(markups, w, h)

    try:
        font = ImageFont.truetype("DejaVuSans.ttf", 16)
    except Exception:
        font = ImageFont.load_default()

    for name, box in markups.items():
        l, t, r, b = box
        ok = bool(verify_results.get(name, False))
        color = "green" if ok else "red"
        label = f"{name}: {'VALID' if ok else 'INVALID'}"

        draw.rectangle([l, t, r, b], outline=color, width=4)
        draw.text((l + 5, t + 5), label, fill=color, font=font)

    preview.save(out_path)
    print(f"[Preview] Saved: {out_path}")


def tamper_image_in_box(img: Image.Image, box: Tuple[int, int, int, int]) -> Image.Image:
    """
    竄改圖片（Demo 用）：
    在指定 box 裡畫一個實心半透明色塊或線條，讓內容真的改變。
    """
    tampered = img.copy()
    draw = ImageDraw.Draw(tampered)
    l, t, r, b = box

    # 在區域中畫幾條線，保證像素改變
    for i in range(0, 10):
        y = t + 5 + i * 10
        if y < b:
            draw.line([(l, y), (r, y)], fill=(255, 0, 0), width=3)
    return tampered
