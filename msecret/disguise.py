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

STREAM_CHUNK = 1024 * 1024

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
MARKER_CARRIER64 = b"MSCR64_EMBED"


def _ensure_output_available(output_path: str) -> None:
    if os.path.exists(output_path):
        raise ValueError(f"输出路径已存在，为避免覆盖请更换文件名: {output_path}")


def _carrier_embed(encrypted_data: bytes, carrier_path: str, output_path: str) -> None:
    """将加密数据追加到载体文件末尾。"""
    _ensure_output_available(output_path)
    with open(carrier_path, "rb") as f:
        carrier = f.read()
    with open(output_path, "xb") as f:
        f.write(carrier)
        f.write(MARKER_CARRIER)
        f.write(struct.pack(">I", len(encrypted_data)))
        f.write(encrypted_data)


def _copy_stream(src_path: str, dst_file, progress_callback=None) -> None:
    total = max(1, os.path.getsize(src_path))
    copied = 0
    if progress_callback:
        progress_callback(0, total)
    with open(src_path, "rb") as src:
        while True:
            chunk = src.read(STREAM_CHUNK)
            if not chunk:
                break
            dst_file.write(chunk)
            copied += len(chunk)
            if progress_callback:
                progress_callback(min(copied, total), total)


def _carrier_embed_file(encrypted_path: str, carrier_path: str, output_path: str) -> None:
    _ensure_output_available(output_path)
    data_size = os.path.getsize(encrypted_path)
    with open(output_path, "xb") as out:
        _copy_stream(carrier_path, out)
        if data_size <= 0xFFFFFFFF:
            out.write(MARKER_CARRIER)
            out.write(struct.pack(">I", data_size))
        else:
            out.write(MARKER_CARRIER64)
            out.write(struct.pack(">Q", data_size))
        _copy_stream(encrypted_path, out)


def _find_carrier_payload(disguised_path: str, progress_callback=None) -> tuple[int, int]:
    file_size = os.path.getsize(disguised_path)
    marker_specs = (
        (MARKER_CARRIER64, 8, ">Q"),
        (MARKER_CARRIER, 4, ">I"),
    )
    max_marker = max(len(marker) for marker, _len_size, _fmt in marker_specs)
    overlap = b""
    pos = 0
    if progress_callback:
        progress_callback(0, max(1, file_size))
    with open(disguised_path, "rb") as f:
        while True:
            chunk = f.read(STREAM_CHUNK)
            if not chunk:
                break
            buf = overlap + chunk
            base = pos - len(overlap)
            for marker, len_size, fmt in marker_specs:
                start = 0
                while True:
                    idx = buf.find(marker, start)
                    if idx < 0:
                        break
                    abs_idx = base + idx
                    len_off = abs_idx + len(marker)
                    data_off = len_off + len_size
                    if data_off <= file_size:
                        cur = f.tell()
                        f.seek(len_off)
                        raw_len = f.read(len_size)
                        f.seek(cur)
                        if len(raw_len) == len_size:
                            data_len = struct.unpack(fmt, raw_len)[0]
                            if data_off + data_len == file_size:
                                f.seek(data_off)
                                magic = f.read(4)
                                f.seek(cur)
                                if magic == b"MSCR":
                                    if progress_callback:
                                        progress_callback(file_size, max(1, file_size))
                                    return data_off, data_len
                    start = idx + 1
            pos += len(chunk)
            if progress_callback:
                progress_callback(min(pos, file_size), max(1, file_size))
            overlap = buf[-(max_marker - 1):]
    raise ValueError("未找到 MSCR_EMBED 嵌入标记")


def _copy_range(src_path: str, offset: int, length: int, dst_file, progress_callback=None) -> None:
    remaining = length
    copied = 0
    total = max(1, length)
    if progress_callback:
        progress_callback(0, total)
    with open(src_path, "rb") as src:
        src.seek(offset)
        while remaining > 0:
            chunk = src.read(min(STREAM_CHUNK, remaining))
            if not chunk:
                break
            dst_file.write(chunk)
            remaining -= len(chunk)
            copied += len(chunk)
            if progress_callback:
                progress_callback(min(copied, total), total)


def _carrier_extract(disguised_path: str) -> bytes:
    """从载体文件中提取加密数据。"""
    offset, data_len = _find_carrier_payload(disguised_path)
    with open(disguised_path, "rb") as f:
        f.seek(offset)
        return f.read(data_len)


def _carrier_extract_file(disguised_path: str, output_path: str, progress_callback=None) -> None:
    _ensure_output_available(output_path)
    scan_total = max(1, os.path.getsize(disguised_path))

    def scan_progress(current, _total):
        if progress_callback:
            progress_callback(int(min(current, scan_total) * 1000 / scan_total), 2000)

    offset, data_len = _find_carrier_payload(disguised_path, scan_progress)
    with open(output_path, "xb") as out:
        def copy_progress(current, _total):
            if progress_callback:
                copy_total = max(1, data_len)
                progress_callback(1000 + int(min(current, copy_total) * 1000 / copy_total), 2000)

        _copy_range(disguised_path, offset, data_len, out, copy_progress)


# ---------- ZIP 注释 ----------


def _zip_embed(encrypted_data: bytes, carrier_path: str, output_path: str) -> None:
    """将加密数据存入 ZIP 文件的 comment 字段。

    限制: comment 最大 65535 字节。
    """
    if len(encrypted_data) > 65535:
        raise ValueError(f"ZIP comment 最大 65535 字节，当前加密数据 {len(encrypted_data)} 字节，请使用载体注入")
    _ensure_output_available(output_path)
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
    _ensure_output_available(output_path)
    encoded = base64.b64encode(encrypted_data)
    with open(output_path, "x", encoding="utf-8") as f:
        f.write("-----BEGIN MSECRET-----\n")
        # 每 64 字符换行
        text = encoded.decode("ascii")
        for i in range(0, len(text), 64):
            f.write(text[i : i + 64] + "\n")
        f.write("-----END MSECRET-----\n")


def _base64_embed_file(encrypted_path: str, _carrier_path: str | None, output_path: str) -> None:
    _ensure_output_available(output_path)
    carry = b""
    with open(encrypted_path, "rb") as src, open(output_path, "x", encoding="utf-8") as out:
        out.write("-----BEGIN MSECRET-----\n")
        while True:
            chunk = src.read(STREAM_CHUNK)
            if not chunk:
                break
            chunk = carry + chunk
            usable = (len(chunk) // 3) * 3
            if usable:
                encoded = base64.b64encode(chunk[:usable]).decode("ascii")
                for i in range(0, len(encoded), 64):
                    out.write(encoded[i:i + 64] + "\n")
            carry = chunk[usable:]
        if carry:
            encoded = base64.b64encode(carry).decode("ascii")
            for i in range(0, len(encoded), 64):
                out.write(encoded[i:i + 64] + "\n")
        out.write("-----END MSECRET-----\n")


def _base64_extract(disguised_path: str) -> bytes:
    """从 Base64 文本中提取加密数据。"""
    with open(disguised_path, "r", encoding="utf-8") as f:
        text = f.read()
    # 去除包裹行和换行符
    lines = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.strip().startswith("-----")]
    b64 = "".join(lines)
    return base64.b64decode(b64)


def _base64_extract_file(disguised_path: str, output_path: str, progress_callback=None) -> None:
    _ensure_output_available(output_path)
    carry = ""
    total = max(1, os.path.getsize(disguised_path))
    read_bytes = 0
    if progress_callback:
        progress_callback(0, total)
    with open(disguised_path, "r", encoding="utf-8") as src, open(output_path, "xb") as out:
        for line in src:
            read_bytes += len(line.encode("utf-8", errors="ignore"))
            line = line.strip()
            if not line or line.startswith("-----"):
                if progress_callback:
                    progress_callback(min(read_bytes, total), total)
                continue
            data = carry + line
            usable = (len(data) // 4) * 4
            if usable:
                out.write(base64.b64decode(data[:usable]))
            carry = data[usable:]
            if progress_callback:
                progress_callback(min(read_bytes, total), total)
        if carry:
            out.write(base64.b64decode(carry))
    if progress_callback:
        progress_callback(total, total)


def _base64_magic_from_sample(sample: bytes) -> bool:
    b64 = bytearray()
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    try:
        for line in sample.splitlines():
            line = line.strip()
            if not line or line.startswith(b"-----"):
                continue
            if any(ch not in alphabet for ch in line):
                return False
            b64.extend(line)
            usable = (len(b64) // 4) * 4
            if usable >= 8:
                return base64.b64decode(bytes(b64[:usable]), validate=True)[:4] == b"MSCR"
            if len(b64) > 128:
                return False
        if b64:
            return base64.b64decode(bytes(b64), validate=True)[:4] == b"MSCR"
    except Exception:
        return False
    return False


def _base64_magic_is_msecret(disguised_path: str) -> bool:
    try:
        with open(disguised_path, "rb") as src:
            return _base64_magic_from_sample(src.read(4096))
    except Exception:
        return False


# ---------- LSB 像素隐写 ----------


def _lsb_embed(encrypted_data: bytes, carrier_image_path: str, output_path: str) -> None:
    """将加密数据嵌入图片像素 LSB，输出为 PNG。内存优化版。"""
    if not _HAS_PILLOW:
        raise ImportError("LSB 隐写需要安装 Pillow: pip install Pillow")
    _ensure_output_available(output_path)

    img = Image.open(carrier_image_path).convert("RGB")
    w, h = img.size
    total_pixels = w * h
    capacity_bits = total_pixels * 3
    needed_bits = len(encrypted_data) * 8 + 64

    if needed_bits > capacity_bits:
        raise ValueError(
            f"图片容量不足: 需要 {needed_bits:,} 位 ({needed_bits//8:,} 字节)\n"
            f"图片可用: {capacity_bits:,} 位 ({capacity_bits//8:,} 字节)\n"
            f"建议使用更大的载体图片或缩小加密数据"
        )

    # 构建长度头 (64 位) + 数据 → 合并到一个 bytes 对象中
    header = struct.pack(">Q", len(encrypted_data))
    all_data = header + encrypted_data
    total_bits = len(all_data) * 8

    # 逐像素写入 LSB，不建全量 bits 列表
    pixels = _get_pixels(img)
    new_pixels: list[tuple[int, int, int]] = []
    chunk = []
    bi = 0

    for r, g, b in pixels:
        # 从 all_data 中按位索引取值
        def _bit(pos):
            if pos >= total_bits: return 0
            return (all_data[pos >> 3] >> (7 - (pos & 7))) & 1

        nr = (r & 0xFE) | _bit(bi); bi += 1
        ng = (g & 0xFE) | _bit(bi); bi += 1
        nb = (b & 0xFE) | _bit(bi); bi += 1
        chunk.append((nr, ng, nb))

        # 分批写入，减少内存
        if len(chunk) >= 65536:
            new_pixels.extend(chunk)
            chunk.clear()

    if chunk:
        new_pixels.extend(chunk)

    new_img = Image.new("RGB", (w, h))
    new_img.putdata(new_pixels)
    new_img.save(output_path, format="PNG")


def _lsb_extract(disguised_path: str) -> bytes:
    """从 LSB 隐写的 PNG 中提取加密数据。单次遍历像素。"""
    if not _HAS_PILLOW:
        raise ImportError("LSB 隐写需要安装 Pillow: pip install Pillow")

    img = Image.open(disguised_path).convert("RGB")
    pixels = _get_pixels(img)

    buf = 0
    bit_count = 0
    byte_buf = bytearray()
    data_len = None

    for r, g, b in pixels:
        for v in (r & 1, g & 1, b & 1):
            buf = (buf << 1) | v
            bit_count += 1
            if bit_count == 8:
                byte_buf.append(buf)
                buf = 0
                bit_count = 0
                # 检查是否已读到长度头
                if data_len is None and len(byte_buf) == 8:
                    data_len = struct.unpack(">Q", bytes(byte_buf))[0]
                    byte_buf.clear()
                    if data_len == 0:
                        return b""
                # 数据已读完
                if data_len is not None and len(byte_buf) >= data_len:
                    return bytes(byte_buf[:data_len])

    return b""


def _lsb_magic_is_msecret(disguised_path: str) -> bool:
    if not _HAS_PILLOW:
        return False
    try:
        img = Image.open(disguised_path).convert("RGB")
        buf = 0
        bit_count = 0
        out = bytearray()
        for r, g, b in img.getdata():  # type: ignore[union-attr]
            for v in (r & 1, g & 1, b & 1):
                buf = (buf << 1) | v
                bit_count += 1
                if bit_count == 8:
                    out.append(buf)
                    buf = 0
                    bit_count = 0
                    if len(out) >= 12:
                        data_len = struct.unpack(">Q", bytes(out[:8]))[0]
                        return data_len > 0 and bytes(out[8:12]) == b"MSCR"
    except Exception:
        return False
    return False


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


def embed_file(method_key: str, encrypted_path: str, carrier_path: str | None, output_path: str) -> None:
    """Embed an encrypted file without loading it all into memory when possible."""
    _ensure_output_available(output_path)
    if method_key == "none":
        with open(output_path, "xb") as out:
            _copy_stream(encrypted_path, out)
        return
    if method_key == "carrier":
        if not carrier_path:
            raise ValueError("载体注入需要载体文件")
        _carrier_embed_file(encrypted_path, carrier_path, output_path)
        return
    if method_key == "base64":
        _base64_embed_file(encrypted_path, carrier_path, output_path)
        return

    size = os.path.getsize(encrypted_path)
    if size > 64 * 1024 * 1024:
        raise ValueError("该伪装方式需要一次性载入加密数据，超过 64 MiB 请改用无伪装、载体注入或 Base64")
    with open(encrypted_path, "rb") as f:
        data = f.read()
    method = get_methods().get(method_key)
    if not method or not callable(method.get("embed")):
        raise ValueError(f"无效的伪装方式: {method_key}")
    method["embed"](data, carrier_path, output_path)


def _looks_like_msecret(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"MSCR"
    except OSError:
        return False


def looks_like_msecret_payload(disguised_path: str, suffix: str | None = None) -> bool:
    """Cheaply test whether a file contains an MSecret payload."""
    suffix = (suffix or os.path.splitext(disguised_path)[1]).lower()
    try:
        with open(disguised_path, "rb") as f:
            header = f.read(1024)
    except OSError:
        return False

    if header[:4] == b"MSCR" and header[4:6] != b"_E":
        return True
    if suffix == ".mse":
        return False
    if suffix == ".txt":
        return _base64_magic_from_sample(header)
    if suffix == ".zip":
        try:
            return _zip_extract(disguised_path)[:4] == b"MSCR"
        except Exception:
            return False
    if suffix == ".png":
        return _lsb_magic_is_msecret(disguised_path)
    if suffix == ".dat":
        try:
            _find_carrier_payload(disguised_path)
            return True
        except Exception:
            return False
    return False


def extract_to_file(disguised_path: str, output_path: str, progress_callback=None) -> None:
    """Extract encrypted payload to a file without loading large payloads into memory."""
    _ensure_output_available(output_path)
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

    with open(disguised_path, "rb") as f:
        header = f.read(1024)

    if header[:4] == b"MSCR" and header[4:6] != b"_E":
        with open(output_path, "xb") as out:
            _copy_stream(disguised_path, out, progress_callback)
        return

    try:
        _carrier_extract_file(disguised_path, output_path, progress_callback)
        if _looks_like_msecret(output_path):
            return
        if os.path.exists(output_path):
            os.remove(output_path)
    except Exception:
        if os.path.exists(output_path):
            try: os.remove(output_path)
            except OSError: pass
        pass

    try:
        result = _zip_extract(disguised_path)
        if result[:4] == b"MSCR":
            if progress_callback:
                progress_callback(0, 1)
            with open(output_path, "xb") as out:
                out.write(result)
            if progress_callback:
                progress_callback(1, 1)
            return
    except Exception:
        pass

    try:
        with open(disguised_path, "r", encoding="utf-8") as f:
            first = f.read(200)
        if "BEGIN MSECRET" in first or (
            first.strip() and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r" for c in first.strip().splitlines()[0])
        ):
            _base64_extract_file(disguised_path, output_path, progress_callback)
            if _looks_like_msecret(output_path):
                return
            if os.path.exists(output_path):
                os.remove(output_path)
    except Exception:
        if os.path.exists(output_path):
            try: os.remove(output_path)
            except OSError: pass
        pass

    if _HAS_PILLOW:
        try:
            if progress_callback:
                progress_callback(0, 1)
            data = _lsb_extract(disguised_path)
            if data[:4] == b"MSCR":
                with open(output_path, "xb") as out:
                    out.write(data)
                if progress_callback:
                    progress_callback(1, 1)
                return
        except Exception:
            pass

    try:
        if os.path.exists(output_path):
            os.remove(output_path)
    except OSError:
        pass
    raise ValueError("无法识别该文件的加密方式，请确认文件格式。")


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

    # 2. 载体注入
    try:
        result = _carrier_extract(disguised_path)
        if result[:4] == b"MSCR":
            return result
    except Exception:
        pass

    # 3. ZIP comment
    try:
        result = _zip_extract(disguised_path)
        if result[:4] == b"MSCR":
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
