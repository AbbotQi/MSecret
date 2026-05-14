"""加密文件伪装模块。

支持四种伪装方式:
- 载体注入: 加密数据追加到真实文件末尾
- ZIP注释: 加密数据存入 ZIP comment 字段
- Base64文本: 加密数据 Base64 编码为文本
- LSB隐写: 加密数据替换图片像素最低有效位
"""

import base64
import io
import os
import shutil
import struct
import zipfile as _zipfile

# LSB 隐写需要 Pillow，可选依赖
try:
    from PIL import Image

    _HAS_PILLOW = True
except ImportError:
    Image = None  # type: ignore[assignment]
    _HAS_PILLOW = False


def _get_pixels(img) -> list:
    """兼容 Pillow 新旧 API 获取像素列表。"""
    if hasattr(img, "get_flattened_data"):
        return list(img.get_flattened_data())
    return list(img.getdata())  # type: ignore[attr-defined]

# ---------- 载体注入 ----------

MARKER_CARRIER = b"MSCR_EMBED"


def _carrier_embed(encrypted_data: bytes, carrier_path: str, output_path: str) -> None:
    """将加密数据追加到载体文件末尾。"""
    with open(carrier_path, "rb") as f:
        carrier = f.read()
    with open(output_path, "wb") as f:
        f.write(carrier)
        f.write(MARKER_CARRIER)
        f.write(struct.pack(">I", len(encrypted_data)))
        f.write(encrypted_data)


def _carrier_extract(disguised_path: str) -> bytes:
    """从载体文件中提取加密数据。"""
    with open(disguised_path, "rb") as f:
        data = f.read()
    idx = data.rfind(MARKER_CARRIER)
    if idx == -1:
        raise ValueError("未找到 MSCR_EMBED 嵌入标记")
    offset = idx + len(MARKER_CARRIER)
    data_len = struct.unpack(">I", data[offset : offset + 4])[0]
    offset += 4
    return data[offset : offset + data_len]


# ---------- ZIP 注释 ----------


def _zip_embed(encrypted_data: bytes, carrier_path: str, output_path: str) -> None:
    """将加密数据存入 ZIP 文件的 comment 字段。

    限制: comment 最大 65535 字节。
    """
    if len(encrypted_data) > 65535:
        raise ValueError(f"ZIP comment 最大 65535 字节，当前加密数据 {len(encrypted_data)} 字节，请使用载体注入")
    shutil.copy2(carrier_path, output_path)
    with _zipfile.ZipFile(output_path, "a") as zf:
        zf.comment = encrypted_data


def _zip_extract(disguised_path: str) -> bytes:
    """从 ZIP comment 中提取加密数据。"""
    with _zipfile.ZipFile(disguised_path, "r") as zf:
        data = zf.comment
    if not data:
        raise ValueError("ZIP comment 为空")
    return data


# ---------- Base64 文本 ----------


def _base64_embed(encrypted_data: bytes, _carrier_path: str | None, output_path: str) -> None:
    """将加密数据 Base64 编码后保存为文本文件。"""
    encoded = base64.b64encode(encrypted_data)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("-----BEGIN MSECRET-----\n")
        # 每 64 字符换行
        text = encoded.decode("ascii")
        for i in range(0, len(text), 64):
            f.write(text[i : i + 64] + "\n")
        f.write("-----END MSECRET-----\n")


def _base64_extract(disguised_path: str) -> bytes:
    """从 Base64 文本中提取加密数据。"""
    with open(disguised_path, "r", encoding="utf-8") as f:
        text = f.read()
    # 去除包裹行和换行符
    lines = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.strip().startswith("-----")]
    b64 = "".join(lines)
    return base64.b64decode(b64)


# ---------- LSB 像素隐写 ----------


def _lsb_embed(encrypted_data: bytes, carrier_image_path: str, output_path: str) -> None:
    """将加密数据嵌入图片像素 LSB，输出为 PNG 以避免压缩损失。"""
    if not _HAS_PILLOW:
        raise ImportError("LSB 隐写需要安装 Pillow: pip install Pillow")

    img = Image.open(carrier_image_path).convert("RGB")
    pixels = _get_pixels(img)

    capacity = len(pixels) * 3  # RGB 三通道
    needed = len(encrypted_data) * 8 + 64  # 64 位存储数据长度
    if needed > capacity:
        raise ValueError(f"图片容量不足: 需要 {needed} 位, 可用 {capacity} 位")

    # 构建比特流: 64 位长度头 + 数据
    bits: list[int] = []
    for b in struct.pack(">Q", len(encrypted_data)):
        for shift in range(7, -1, -1):
            bits.append((b >> shift) & 1)
    for b in encrypted_data:
        for shift in range(7, -1, -1):
            bits.append((b >> shift) & 1)

    # 写入像素 LSB
    new_pixels: list[tuple[int, int, int]] = []
    bi = 0
    for r, g, b in pixels:
        nr = (r & 0xFE) | (bits[bi] if bi < len(bits) else 0)
        bi += 1
        ng = (g & 0xFE) | (bits[bi] if bi < len(bits) else 0)
        bi += 1
        nb = (b & 0xFE) | (bits[bi] if bi < len(bits) else 0)
        bi += 1
        new_pixels.append((nr, ng, nb))

    new_img = Image.new("RGB", img.size)
    new_img.putdata(new_pixels)
    new_img.save(output_path, format="PNG")


def _lsb_extract(disguised_path: str) -> bytes:
    """从 LSB 隐写的 PNG 中提取加密数据。"""
    if not _HAS_PILLOW:
        raise ImportError("LSB 隐写需要安装 Pillow: pip install Pillow")

    img = Image.open(disguised_path).convert("RGB")
    pixels = _get_pixels(img)

    bits: list[int] = []
    for r, g, b in pixels:
        bits.append(r & 1)
        bits.append(g & 1)
        bits.append(b & 1)

    # 读取 64 位长度
    length_bytes = bytearray(8)
    for i in range(8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i * 8 + j]
        length_bytes[i] = byte
    data_len = struct.unpack(">Q", bytes(length_bytes))[0]

    # 读取数据
    data = bytearray(data_len)
    for i in range(data_len):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[64 + i * 8 + j]
        data[i] = byte

    return bytes(data)


# ---------- 注册表 ----------


METHODS = {
    "none": {
        "name": "无伪装",
        "suffix": ".mse",
        "needs_carrier": False,
        "embed": None,
        "extract": None,
    },
    "carrier": {
        "name": "载体注入",
        "suffix": None,  # 与载体文件相同
        "needs_carrier": True,
        "embed": _carrier_embed,
        "extract": _carrier_extract,
    },
    "zip_comment": {
        "name": "ZIP 注释隐藏",
        "suffix": ".zip",
        "needs_carrier": True,
        "embed": _zip_embed,
        "extract": _zip_extract,
    },
    "base64": {
        "name": "Base64 文本编码",
        "suffix": ".txt",
        "needs_carrier": False,
        "embed": _base64_embed,
        "extract": _base64_extract,
    },
    "lsb": {
        "name": "LSB 像素隐写",
        "suffix": ".png",
        "needs_carrier": True,
        "embed": _lsb_embed,
        "extract": _lsb_extract,
    },
}


def get_methods() -> dict:
    """返回所有伪装方式（不含 LSB 如果 Pillow 未安装）。"""
    if _HAS_PILLOW:
        return METHODS
    return {k: v for k, v in METHODS.items() if k != "lsb"}


# ---------- 自动检测 ----------


def auto_detect(disguised_path: str) -> bytes:
    """自动检测伪装方式并提取加密数据。

    检测优先级:
    1. 直接 .mse (MSCR 魔数)
    2. 载体注入 (末尾 MSCR_EMBED)
    3. ZIP comment
    4. Base64 文本
    5. LSB 隐写
    """
    # 先读文件头检测 .mse
    with open(disguised_path, "rb") as f:
        header = f.read(1024)

    # 1. 直接 .mse
    if header[:4] == b"MSCR" and header[4:6] != b"_E":
        return _read_raw_file(disguised_path)

    # 2. 载体注入 — 全文件扫描
    if MARKER_CARRIER in _read_full(disguised_path, 4096):
        return _carrier_extract(disguised_path)

    # 3. ZIP comment
    try:
        result = _zip_extract(disguised_path)
        if result and len(result) >= 10:
            return result
    except Exception:
        pass

    # 4. Base64 文本
    try:
        with open(disguised_path, "r", encoding="utf-8") as f:
            first = f.read(200)
        if "BEGIN MSECRET" in first or (
            first.strip() and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r" for c in first.strip().splitlines()[0])
        ):
            return _base64_extract(disguised_path)
    except Exception:
        pass

    # 5. LSB — 尝试提取，验证魔数
    if _HAS_PILLOW:
        try:
            data = _lsb_extract(disguised_path)
            if data[:4] == b"MSCR":
                return data
        except Exception:
            pass

    raise ValueError("无法识别该文件的加密方式，请确认文件格式。")


def _read_full(path: str, tail_bytes: int = 0) -> bytes:
    with open(path, "rb") as f:
        if tail_bytes:
            f.seek(max(0, os.path.getsize(path) - tail_bytes))
        return f.read()


def _read_raw_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()
