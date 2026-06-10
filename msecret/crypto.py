"""加密/解密核心逻辑。

密码模式: Argon2id 或 PBKDF2 派生 AES-256-GCM 密钥
RSA 模式: RSA-4096 + AES-256-GCM 混合加密

V3 格式: 支持 Argon2id KDF + zlib 压缩 + 次数限制自毁
"""

import hashlib
import io
import os
import struct
import tarfile
import tempfile
import threading
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Argon2id — 可选但推荐
_HAS_ARGON2 = False
try:
    from argon2.low_level import hash_secret_raw
    from argon2.low_level import Type as Argon2Type
    _HAS_ARGON2 = True
except ImportError:
    pass

# ---------- 常量 ----------
MAGIC = b"MSCR"
VERSION = 4  # V4: KDF + FLAGS + integrity hash

MODE_PASSWORD = 0
MODE_RSA = 1

KDF_PBKDF2 = 0
KDF_ARGON2ID = 1

FLAG_COMPRESSED = 0x01
FLAG_CHUNKED = 0x02
FLAG_INTEGRITY = 0x04

_HASH_LEN = 32  # SHA-256

CHUNK_SIZE = 1024 * 1024 * 1024  # 1 GiB per AES-GCM chunk

AES_KEY_SIZE = 32
NONCE_SIZE = 12
SALT_SIZE = 32       # V3: Argon2 推荐 ≥256-bit salt
SALT_SIZE_LEGACY = 16  # V1/V2: 128-bit salt
PBKDF2_ITERATIONS = 600_000

ARGON2_TIME = 3
ARGON2_MEM = 65536   # 64 MiB
ARGON2_PAR = 4

CHUNK = 64 * 1024 * 1024  # 64 MiB I/O 缓冲
COMPRESS_LEVEL = 6
COMPRESS_MAX = 500 * 1024 * 1024  # 500 MiB — 超过则跳过压缩
ENCRYPT_MAX = 1900 * 1024 * 1024  # ~1.9 GiB — AES-GCM 上限约 2 GiB

_MAGIC_LEN = 4
_VERSION_LEN = 1
_MODE_LEN = 1
_KDF_LEN = 1
_FLAGS_LEN = 1
_MAX_ATTEMPTS_LEN = 1
_REMAINING_LEN = 1

# V3 基础头部: MAGIC(4)+VERSION(1)+MODE(1)+KDF(1)+FLAGS(1)+MAX(1)+REMAINING(1) = 10
_HEADER_V3_BASE = 10
_HEADER_V2_BASE = 8
_HEADER_V1_BASE = 6

# V3 remaining 偏移
OFFSET_REMAINING_V3 = _MAGIC_LEN + _VERSION_LEN + _MODE_LEN + _KDF_LEN + _FLAGS_LEN + _MAX_ATTEMPTS_LEN  # 9
# V2 remaining 偏移 (兼容)
OFFSET_REMAINING_V2 = _MAGIC_LEN + _VERSION_LEN + _MODE_LEN + _MAX_ATTEMPTS_LEN  # 7

SHRED_PASSES = 3


class MSecretError(Exception): pass
class AttemptsExhaustedError(MSecretError): pass
class IntegrityError(MSecretError): pass


# ---------- KDF ----------

def derive_key(password: str, salt: bytes, kdf: int = KDF_PBKDF2) -> bytes:
    """从密码派生 AES-256 密钥。kdf=0→PBKDF2, kdf=1→Argon2id。"""
    if kdf == KDF_ARGON2ID and _HAS_ARGON2:
        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=ARGON2_TIME,
            memory_cost=ARGON2_MEM,
            parallelism=ARGON2_PAR,
            hash_len=AES_KEY_SIZE,
            type=Argon2Type.ID,
        )
    # 回退 PBKDF2
    k = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=AES_KEY_SIZE,
        salt=salt, iterations=PBKDF2_ITERATIONS, backend=default_backend(),
    )
    return k.derive(password.encode("utf-8"))


def _default_kdf() -> int:
    return KDF_ARGON2ID if _HAS_ARGON2 else KDF_PBKDF2


# ---------- 底层加解密 ----------

def _encrypt_data(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    if not isinstance(plaintext, bytes):
        raise MSecretError(f"加密数据异常: 期望 bytes 但收到 {type(plaintext).__name__}")
    nonce = os.urandom(NONCE_SIZE)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, None)


def _decrypt_data(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, None)


# ---------- 大文件分块读写 ----------

def _read_file(path: str) -> bytes:
    """分块读取文件，避免一次性全部加载。"""
    parts = []
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk: break
            parts.append(chunk)
    return b"".join(parts)


def _write_file(path: str, data: bytes) -> None:
    """分块写入文件。"""
    with open(path, "wb") as f:
        for i in range(0, len(data), CHUNK):
            f.write(data[i:i + CHUNK])


# ---------- zlib 压缩 ----------

def _compress(data: bytes) -> bytes:
    return zlib.compress(data, COMPRESS_LEVEL)


def _decompress(data: bytes) -> bytes:
    return zlib.decompress(data)


# ---------- 头部读写 ----------

def _read_header(f) -> dict:
    """读取 V1/V2/V3 头部，返回 dict。"""
    magic = f.read(_MAGIC_LEN)
    if magic != MAGIC:
        raise MSecretError("不是有效的 MSecret 加密文件")

    version = struct.unpack("B", f.read(_VERSION_LEN))[0]
    if version not in (1, 2, 3, 4):
        raise MSecretError(f"不支持的版本: {version}")

    mode = struct.unpack("B", f.read(_MODE_LEN))[0]
    if mode not in (MODE_PASSWORD, MODE_RSA):
        raise MSecretError(f"未知的加密模式: {mode}")

    kdf = KDF_PBKDF2
    flags = 0
    max_attempts = 0
    remaining = 0

    if version >= 3:
        kdf = struct.unpack("B", f.read(_KDF_LEN))[0]
        flags = struct.unpack("B", f.read(_FLAGS_LEN))[0]
        max_attempts = struct.unpack("B", f.read(_MAX_ATTEMPTS_LEN))[0]
        remaining = struct.unpack("B", f.read(_REMAINING_LEN))[0]
    elif version == 2:
        max_attempts = struct.unpack("B", f.read(_MAX_ATTEMPTS_LEN))[0]
        remaining = struct.unpack("B", f.read(_REMAINING_LEN))[0]

    if flags & FLAG_CHUNKED:
        if mode == MODE_RSA:
            enc_key_len = struct.unpack(">H", f.read(2))[0]
            enc_aes_key = f.read(enc_key_len)
            return {"version": version, "mode": mode, "kdf": kdf, "flags": flags,
                    "max_attempts": max_attempts, "remaining": remaining,
                    "enc_aes_key": enc_aes_key, "nonce": b"", "hash_stored": b""}
        return {"version": version, "mode": mode, "kdf": kdf, "flags": flags,
                "max_attempts": max_attempts, "remaining": remaining,
                "enc_aes_key": b"", "salt": b"", "nonce": b"", "hash_stored": b""}
    elif mode == MODE_PASSWORD:
        salt_len = SALT_SIZE if version >= 3 else SALT_SIZE_LEGACY
        salt = f.read(salt_len)
        nonce = f.read(NONCE_SIZE)
        hash_stored = f.read(_HASH_LEN) if (flags & FLAG_INTEGRITY) else b""
        return {"version": version, "mode": mode, "kdf": kdf, "flags": flags,
                "max_attempts": max_attempts, "remaining": remaining,
                "salt": salt, "nonce": nonce, "hash_stored": hash_stored}
    else:
        enc_key_len = struct.unpack(">H", f.read(2))[0]
        enc_aes_key = f.read(enc_key_len)
        nonce = f.read(NONCE_SIZE)
        hash_stored = f.read(_HASH_LEN) if (flags & FLAG_INTEGRITY) else b""
        return {"version": version, "mode": mode, "kdf": kdf, "flags": flags,
                "max_attempts": max_attempts, "remaining": remaining,
                "enc_aes_key": enc_aes_key, "nonce": nonce, "hash_stored": hash_stored}


def _write_header(f, mode: int, max_attempts: int = 0,
                  kdf: int | None = None, flags: int = 0) -> None:
    """写入 V3 头部。"""
    if kdf is None:
        kdf = _default_kdf() if mode == MODE_PASSWORD else KDF_PBKDF2

    f.write(MAGIC)
    f.write(struct.pack("B", VERSION))
    f.write(struct.pack("B", mode))
    f.write(struct.pack("B", kdf))
    f.write(struct.pack("B", flags))
    f.write(struct.pack("B", max_attempts))
    f.write(struct.pack("B", max_attempts))


# ---------- 文件自毁 ----------

def _decrement_remaining(filepath: str, header: dict, error: Exception) -> None:
    if header["version"] < 2 or header["max_attempts"] == 0:
        raise MSecretError(f"解密失败: {error}") from error

    new_remaining = header["remaining"] - 1
    offset = OFFSET_REMAINING_V3 if header["version"] >= 3 else OFFSET_REMAINING_V2

    try:
        with open(filepath, "r+b") as f:
            f.seek(offset)
            f.write(struct.pack("B", max(new_remaining, 0)))
    except OSError:
        pass

    if new_remaining <= 0:
        _shred_file(filepath)
        raise AttemptsExhaustedError("解密尝试次数已耗尽，文件已销毁。") from error

    raise MSecretError(f"解密失败 (剩余 {new_remaining} 次): {error}") from error


def _shred_file(filepath: str) -> None:
    try:
        size = os.path.getsize(filepath)
        for _ in range(SHRED_PASSES):
            with open(filepath, "wb") as f:
                f.write(os.urandom(size))
    except OSError: pass
    try: os.remove(filepath)
    except OSError: pass


# ---------- 单文件 — 密码 — 文件级 ----------

def encrypt_file_password(
    input_path: str, output_path: str, password: str,
    max_attempts: int = 0, compress: bool = False,
) -> None:
    data = encrypt_file_password_to_bytes(input_path, password, max_attempts, compress, integrity=True)
    _write_file(output_path, data)


def decrypt_file_password(input_path: str, output_path: str, password: str) -> None:
    with open(input_path, "rb") as f:
        header = _read_header(f)
        ciphertext = f.read()

    if header["mode"] != MODE_PASSWORD:
        raise MSecretError("该文件不是密码模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("该文件已被销毁。")

    key = derive_key(password, header["salt"], header.get("kdf", KDF_PBKDF2))
    try:
        plaintext = _decrypt_data(ciphertext, key, header["nonce"])
    except Exception as e:
        _decrement_remaining(input_path, header, e)

    if header.get("flags", 0) & FLAG_COMPRESSED:
        try:
            plaintext = _decompress(plaintext)
        except Exception:
            pass  # 兼容: 压缩标志但实际未压缩

    _write_file(output_path, plaintext)


# ---------- 单文件 — RSA — 文件级 ----------

def encrypt_file_rsa(
    input_path: str, output_path: str, public_key_pem: bytes,
    max_attempts: int = 0, compress: bool = False,
) -> None:
    data = encrypt_file_rsa_to_bytes(input_path, public_key_pem, max_attempts, compress, integrity=True)
    _write_file(output_path, data)


def decrypt_file_rsa(
    input_path: str, output_path: str, private_key_pem: bytes,
    key_password: str | None = None,
) -> None:
    with open(input_path, "rb") as f:
        header = _read_header(f)
        ciphertext = f.read()

    if header["mode"] != MODE_RSA:
        raise MSecretError("该文件不是 RSA 模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("该文件已被销毁。")

    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=key_password.encode("utf-8") if key_password else None,
        backend=default_backend(),
    )
    try:
        aes_key = private_key.decrypt(
            header["enc_aes_key"],
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None),
        )
    except Exception as e:
        _decrement_remaining(input_path, header, e)

    try:
        plaintext = _decrypt_data(ciphertext, aes_key, header["nonce"])
    except Exception as e:
        _decrement_remaining(input_path, header, e)

    if header.get("flags", 0) & FLAG_COMPRESSED:
        try: plaintext = _decompress(plaintext)
        except Exception: pass

    _write_file(output_path, plaintext)


# ---------- 单文件 — 字节级 (供伪装等使用) ----------

def encrypt_file_password_to_bytes(
    input_path: str, password: str,
    max_attempts: int = 0, compress: bool = False,
    integrity: bool = True,
) -> bytes:
    """密码加密，返回完整 V4 字节流。"""
    file_size = os.path.getsize(input_path)
    if file_size > ENCRYPT_MAX:
        raise MSecretError(
            f"文件过大 ({file_size / 1024**3:.1f} GiB)，超出 AES-GCM 上限 (~2 GiB)。\n"
            f"请先将大文件拆分为小于 2 GiB 的片段后再加密。"
        )
    plaintext = _read_file(input_path)
    # 完整性哈希 (压缩前)
    plain_hash = hashlib.sha256(plaintext).digest() if integrity else b""
    flags = FLAG_INTEGRITY if integrity else 0
    if compress and file_size <= COMPRESS_MAX:
        plaintext = _compress(plaintext)
        flags |= FLAG_COMPRESSED

    salt = os.urandom(SALT_SIZE)
    kdf = _default_kdf()
    key = derive_key(password, salt, kdf)
    nonce, ciphertext = _encrypt_data(plaintext, key)

    buf = io.BytesIO()
    _write_header(buf, MODE_PASSWORD, max_attempts, kdf, flags)
    buf.write(salt)
    buf.write(nonce)
    if integrity:
        buf.write(plain_hash)
    buf.write(ciphertext)
    return buf.getvalue()


def encrypt_file_rsa_to_bytes(
    input_path: str, public_key_pem: bytes,
    max_attempts: int = 0, compress: bool = False,
    integrity: bool = True,
) -> bytes:
    """RSA 公钥加密，返回完整 V4 字节流。"""
    if not public_key_pem:
        raise MSecretError("请先生成或加载 RSA 公钥")
    file_size = os.path.getsize(input_path)
    if file_size > ENCRYPT_MAX:
        raise MSecretError(
            f"文件过大 ({file_size / 1024**3:.1f} GiB)，超出 AES-GCM 上限 (~2 GiB)。\n"
            f"请先将大文件拆分为小于 2 GiB 的片段后再加密。"
        )
    plaintext = _read_file(input_path)
    plain_hash = hashlib.sha256(plaintext).digest() if integrity else b""
    flags = FLAG_INTEGRITY if integrity else 0
    if compress and file_size <= COMPRESS_MAX:
        plaintext = _compress(plaintext)
        flags |= FLAG_COMPRESSED

    pub = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
    aes_key = AESGCM.generate_key(bit_length=256)
    enc_aes = pub.encrypt(aes_key, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    nonce, ciphertext = _encrypt_data(plaintext, aes_key)

    buf = io.BytesIO()
    _write_header(buf, MODE_RSA, max_attempts, KDF_PBKDF2, flags)
    buf.write(struct.pack(">H", len(enc_aes)))
    buf.write(enc_aes)
    buf.write(nonce)
    if integrity:
        buf.write(plain_hash)
    buf.write(ciphertext)
    return buf.getvalue()


def decrypt_bytes_password(data: bytes, password: str) -> bytes:
    buf = io.BytesIO(data)
    header = _read_header(buf)
    ciphertext = buf.read()
    if header["mode"] != MODE_PASSWORD:
        raise MSecretError("数据不是密码模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("解密尝试次数已耗尽。")
    key = derive_key(password, header["salt"], header.get("kdf", KDF_PBKDF2))
    try:
        plaintext = _decrypt_data(ciphertext, key, header["nonce"])
    except Exception as e:
        raise MSecretError(f"解密失败: {e}") from e
    if header.get("flags", 0) & FLAG_COMPRESSED:
        try: plaintext = _decompress(plaintext)
        except Exception: pass
    # 完整性校验
    if header.get("hash_stored"):
        if hashlib.sha256(plaintext).digest() != header["hash_stored"]:
            raise IntegrityError("完整性校验失败 — 文件数据可能已损坏或被篡改。")
    return plaintext


def decrypt_bytes_rsa(data: bytes, private_key_pem: bytes,
                      key_password: str | None = None) -> bytes:
    buf = io.BytesIO(data)
    header = _read_header(buf)
    if header["mode"] != MODE_RSA:
        raise MSecretError("数据不是 RSA 模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("解密尝试次数已耗尽。")
    if not header.get("enc_aes_key"):
        raise MSecretError("文件头缺少加密密钥，数据可能已损坏。")
    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=key_password.encode("utf-8") if key_password else None,
        backend=default_backend(),
    )
    try:
        aes_key = private_key.decrypt(
            header["enc_aes_key"],
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None))
    except Exception as e:
        raise MSecretError(f"RSA 私钥解密失败（密钥不匹配或已损坏）: {e}") from e

    if header.get("flags", 0) & FLAG_CHUNKED:
        return _decrypt_chunked_rsa_from_stream(buf, aes_key)
    ciphertext = buf.read()
    try:
        plaintext = _decrypt_data(ciphertext, aes_key, header["nonce"])
    except Exception as e:
        raise MSecretError(f"解密失败: {e}") from e
    if header.get("flags", 0) & FLAG_COMPRESSED:
        try: plaintext = _decompress(plaintext)
        except Exception: pass
    if header.get("hash_stored"):
        if hashlib.sha256(plaintext).digest() != header["hash_stored"]:
            raise IntegrityError("完整性校验失败 — 文件数据可能已损坏或被篡改。")
    return plaintext


# ---------- 文件夹 — 逐文件 ----------

def encrypt_folder_password(
    input_dir: str, output_dir: str, password: str,
    progress_callback=None, max_attempts: int = 0, compress: bool = False,
) -> list[tuple[str, str]]:
    results = []
    files = _collect_files(input_dir, output_dir)
    total = len(files)
    for idx, (src, dst) in enumerate(files, 1):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        encrypt_file_password(src, dst, password, max_attempts, compress)
        results.append((src, dst))
        if progress_callback: progress_callback(idx, total)
    return results


def encrypt_folder_rsa(
    input_dir: str, output_dir: str, public_key_pem: bytes,
    progress_callback=None, max_attempts: int = 0, compress: bool = False,
) -> list[tuple[str, str]]:
    results = []
    files = _collect_files(input_dir, output_dir)
    total = len(files)
    for idx, (src, dst) in enumerate(files, 1):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        encrypt_file_rsa(src, dst, public_key_pem, max_attempts, compress)
        results.append((src, dst))
        if progress_callback: progress_callback(idx, total)
    return results


def decrypt_folder_password(
    input_dir: str, output_dir: str, password: str, progress_callback=None,
) -> list[tuple[str, str]]:
    results = []
    files = _collect_encrypted_files(input_dir, output_dir)
    total = len(files)
    for idx, (src, dst) in enumerate(files, 1):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            _decrypt_any_file_password(src, dst, password)
            results.append((src, dst))
        except Exception as e:
            results.append((src, f"[解密失败] {e}"))
        if progress_callback: progress_callback(idx, total)
    return results


def decrypt_folder_rsa(
    input_dir: str, output_dir: str, private_key_pem: bytes,
    key_password: str | None = None, progress_callback=None,
) -> list[tuple[str, str]]:
    results = []
    files = _collect_encrypted_files(input_dir, output_dir)
    total = len(files)
    for idx, (src, dst) in enumerate(files, 1):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            _decrypt_any_file_rsa(src, dst, private_key_pem, key_password)
            results.append((src, dst))
        except Exception as e:
            results.append((src, f"[解密失败] {e}"))
        if progress_callback: progress_callback(idx, total)
    return results


# ---------- 文件夹 — 打包为单文件（流式管道） ----------


def _walk_folder(folder_path: str):
    """生成器：遍历文件夹中所有文件，供 tarfile.add() 使用。"""
    for root, _d, filenames in os.walk(folder_path):
        for fname in filenames:
            full = os.path.join(root, fname)
            yield full, os.path.relpath(full, folder_path)


# ================================================================
# 流式加密写入器 — 零磁盘明文落地
# ================================================================

class _StreamingEncryptor:
    """拦截 tarfile 输出，在内存中分块加密后直接写入 .mse 文件。

    生命周期:
      1. __init__: 初始化缓冲区和加密引擎
      2. write(b):  tarfile 持续灌入 tar 数据，满一块即加密写出
      3. close():  冲刷残留数据，返回 (total_bytes, chunks_count)
    """

    def __init__(self, fout, key: bytes, compress: bool = False):
        self._fout = fout                       # 输出的 .mse 文件句柄
        self._buf = bytearray()                 # 明文缓冲区
        self._aesgcm = AESGCM(key)              # AES-GCM 加密器
        self._compress = compress
        self._compressor = zlib.compressobj(COMPRESS_LEVEL) if compress else None
        self._chunks = 0                        # 已写入的块数
        self._written = 0                       # 进入缓冲区的原始字节数
        self._closed = False

    def write(self, data: bytes) -> int:
        """接收 tarfile 灌入的明文，缓冲后分块加密写入。"""
        if self._compress:
            data = self._compressor.compress(data)
        self._buf.extend(data)
        self._written += len(data)  # 累计写入缓冲区的字节数
        # 缓冲区满一块即冲刷
        while len(self._buf) >= CHUNK_SIZE:
            self._flush_chunk()
        return len(data)

    def _flush_chunk(self) -> None:
        """取缓冲区前 CHUNK_SIZE 字节，加密写为一块。"""
        chunk = bytes(self._buf[:CHUNK_SIZE])
        del self._buf[:CHUNK_SIZE]
        nc = os.urandom(NONCE_SIZE)
        ct = self._aesgcm.encrypt(nc, chunk, None)
        # 写入块格式: CHUNK_LEN(4) + NONCE(12) + CIPHERTEXT
        self._fout.write(struct.pack(">I", len(ct)))
        self._fout.write(nc)
        self._fout.write(ct)
        self._chunks += 1

    def close(self) -> tuple[int, int]:
        """冲刷压缩器残留 + 剩余缓冲区，返回 (total_bytes, chunk_count)。"""
        if self._closed:
            return self._written, self._chunks
        self._closed = True
        # 冲刷压缩器
        if self._compressor:
            tail = self._compressor.flush()
            if tail:
                self._buf.extend(tail)
                self._written += len(tail)  # flush 尾部字节也计入 total
        # 冲刷剩余缓冲区（最后一块可能小于 CHUNK_SIZE）
        if self._buf:
            self._flush_chunk()
        # 返回进入缓冲区的总字节数（用于头部占位符回填）
        return self._written, self._chunks


# ================================================================
# 流式解密读取器 — 从 .mse 逐块解密供 tarfile 解包
# ================================================================

class _StreamingDecryptor:
    """从 .mse 文件逐块读取密文，解密后以 .read(size) 接口供 tarfile 消费。

    生命周期:
      1. __init__: 初始化，解密第一块数据放入缓冲区
      2. read(n): tarfile 按需拉取明文
      3. 内部按需逐块解密，缓冲区空了自动解密下一块
    """

    def __init__(self, fin, key: bytes, total: int, n_chunks: int,
                 decompress: bool = False):
        self._fin = fin                          # 打开的 .mse 文件句柄
        self._aesgcm = AESGCM(key)               # AES-GCM 解密器
        self._total = total                      # 期望的明文总字节数
        self._remaining = n_chunks               # 剩余未解密的块数
        self._buf = bytearray()                  # 已解密的明文缓冲区
        self._decompress = decompress
        self._decrypted = 0                      # 已解密的总字节数
        self._raw_delivered = 0                  # 用于 seek 的位置跟踪

        # 若启用压缩，一次性解密+解压所有数据（zlib 需要完整流才能解压）
        if decompress:
            raw = bytearray()
            while self._remaining > 0:
                self._decrypt_next_chunk(raw)
            self._buf = bytearray(zlib.decompress(bytes(raw)))
            self._remaining = 0  # 标记已全部处理

    def read(self, size: int = -1) -> bytes:
        """供 tarfile 调用的读取接口。"""
        # 按需解密更多块直到满足请求（仅非压缩模式；压缩模式已在 __init__ 全部解压）
        while self._remaining > 0 and (size < 0 or len(self._buf) < size):
            self._decrypt_next_chunk(self._buf)

        if size < 0 or size >= len(self._buf):
            result = bytes(self._buf)
            self._buf.clear()
        else:
            result = bytes(self._buf[:size])
            del self._buf[:size]

        self._raw_delivered += len(result)
        return result

    def tell(self) -> int:
        """返回当前在原始（解压前）流中的位置。"""
        return self._raw_delivered

    def seek(self, offset: int, whence: int = 0) -> int:
        """tarfile 需要的基本 seek 支持。"""
        if whence == 1:  # SEEK_CUR
            offset = self._raw_delivered + offset
        elif whence == 2:  # SEEK_END
            return self._raw_delivered
        # 前向移动：消费缓冲区
        need = offset - self._raw_delivered
        if need > 0:
            self.read(need)
        return self._raw_delivered

    def _decrypt_next_chunk(self, target: bytearray | None = None) -> None:
        """解密下一块，追加到 target（默认 self._buf）。"""
        if target is None:
            target = self._buf
        if self._remaining <= 0:
            return
        cl = struct.unpack(">I", self._fin.read(4))[0]
        nc = self._fin.read(NONCE_SIZE)
        ct = self._fin.read(cl)
        chunk = self._aesgcm.decrypt(nc, ct, None)
        self._decrypted += len(chunk)
        # 最后一块截断至 total
        if self._decrypted > self._total:
            overflow = self._decrypted - self._total
            chunk = chunk[:len(chunk) - overflow]
            self._decrypted = self._total
        target.extend(chunk)
        self._remaining -= 1

    def flush_decompressor(self) -> bytes:
        return b""


def _untar_to_folder(source, output_dir: str) -> None:
    """从 tar 文件路径或 bytes 解包到文件夹。"""
    os.makedirs(output_dir, exist_ok=True)
    if isinstance(source, str) and os.path.isfile(source):
        with tarfile.open(source, mode="r") as tar:
            _safe_extract_tar(tar, output_dir)
    else:
        with tarfile.open(fileobj=io.BytesIO(source), mode="r") as tar:
            _safe_extract_tar(tar, output_dir)


def _stream_extract_tar(tar: tarfile.TarFile, output_dir: str) -> None:
    """逐个成员提取 tar 流（兼容 mode='r|' 流式读取）。"""
    base = os.path.abspath(output_dir)
    member = tar.next()
    while member is not None:
        target = os.path.abspath(os.path.join(base, member.name))
        try:
            is_inside = os.path.commonpath([base, target]) == base
        except ValueError:
            is_inside = False
        if not is_inside:
            raise MSecretError(f"压缩包包含不安全路径: {member.name}")
        if member.issym() or member.islnk():
            raise MSecretError(f"压缩包包含不支持的链接: {member.name}")
        if not (member.isfile() or member.isdir()):
            raise MSecretError(f"压缩包包含不支持的条目: {member.name}")
        tar.extract(member, base)
        member = tar.next()


def _safe_extract_tar(tar: tarfile.TarFile, output_dir: str) -> None:
    base = os.path.abspath(output_dir)
    for member in tar.getmembers():
        target = os.path.abspath(os.path.join(base, member.name))
        try:
            is_inside = os.path.commonpath([base, target]) == base
        except ValueError:
            is_inside = False
        if not is_inside:
            raise MSecretError(f"压缩包包含不安全路径: {member.name}")
        if member.issym() or member.islnk():
            raise MSecretError(f"压缩包包含不支持的链接: {member.name}")
        if not (member.isfile() or member.isdir()):
            raise MSecretError(f"压缩包包含不支持的条目: {member.name}")
    tar.extractall(path=base)


def encrypt_folder_to_file_password(
    input_dir: str, output_file: str, password: str,
    progress_callback=None, max_attempts: int = 0, compress: bool = False,
) -> None:
    """流式打包加密：tarfile 输出 → _StreamingEncryptor → 直接写入 .mse。

    全程明文不落地磁盘，零临时文件。
    """
    if progress_callback: progress_callback(0, 2)

    flags = FLAG_CHUNKED  # 统一使用分块格式
    if compress:
        flags |= FLAG_COMPRESSED
    salt = os.urandom(SALT_SIZE)
    kdf = _default_kdf()
    key = derive_key(password, salt, kdf)

    with open(output_file, "wb") as fout:
        # 1. 写入 V4 头部
        _write_header(fout, MODE_PASSWORD, max_attempts, kdf, flags)
        # 2. 写入占位符 + salt（分块格式: TOTAL(8) + N(4) + SALT(32)）
        placeholder_off = fout.tell()            # 记录占位符起始位置
        fout.write(struct.pack(">Q", 0))         # total 占位
        fout.write(struct.pack(">I", 0))         # n 占位
        fout.write(salt)                          # salt 紧随其后

        # 3. 创建流式加密器作为 tarfile 的 sink
        enc = _StreamingEncryptor(fout, key, compress)

        # 4. 流式 tar 打包 → 加密器拦截 → 直接写块到 fout
        with tarfile.open(fileobj=enc, mode="w|") as tar:
            for full, arcname in _walk_folder(input_dir):
                tar.add(full, arcname=arcname)

        # 5. 冲刷残留数据，获取真实字节数和块数
        total, n = enc.close()

        # 6. 回填头部占位符（salt 已正确写入，无需改动）
        fout.seek(placeholder_off)
        fout.write(struct.pack(">Q", total))
        fout.write(struct.pack(">I", n))

    if progress_callback: progress_callback(2, 2)


def encrypt_folder_to_file_rsa(
    input_dir: str, output_file: str, public_key_pem: bytes,
    progress_callback=None, max_attempts: int = 0, compress: bool = False,
) -> None:
    """流式 RSA 打包加密：tarfile 输出 → _StreamingEncryptor → 直接写入 .mse。

    全程明文不落地磁盘，零临时文件。
    """
    if not public_key_pem:
        raise MSecretError("请先生成或加载 RSA 公钥")
    if progress_callback: progress_callback(0, 2)

    flags = FLAG_CHUNKED
    if compress:
        flags |= FLAG_COMPRESSED

    # 生成 AES 会话密钥 + RSA 加密
    pub = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
    aes_key = AESGCM.generate_key(bit_length=256)
    enc_aes = pub.encrypt(aes_key, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))

    with open(output_file, "wb") as fout:
        # 1. 写入 V4 头部 + RSA 加密的 AES 密钥
        _write_header(fout, MODE_RSA, max_attempts, KDF_PBKDF2, flags)
        fout.write(struct.pack(">H", len(enc_aes)))
        fout.write(enc_aes)
        # 2. 写入占位符
        placeholder_off = fout.tell()
        fout.write(struct.pack(">Q", 0))
        fout.write(struct.pack(">I", 0))

        # 3. 流式加密管道
        enc = _StreamingEncryptor(fout, aes_key, compress)
        with tarfile.open(fileobj=enc, mode="w|") as tar:
            for full, arcname in _walk_folder(input_dir):
                tar.add(full, arcname=arcname)

        total, n = enc.close()

        # 4. 回填占位符
        fout.seek(placeholder_off)
        fout.write(struct.pack(">Q", total))
        fout.write(struct.pack(">I", n))

    if progress_callback: progress_callback(2, 2)


def _encrypt_chunked_rsa(data, out, pub_pem, max_att, flags):
    flags |= FLAG_CHUNKED
    pub = serialization.load_pem_public_key(pub_pem, backend=default_backend())
    aes_key = AESGCM.generate_key(bit_length=256)
    enc_aes = pub.encrypt(aes_key, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    n = (len(data) + CHUNK_SIZE - 1) // CHUNK_SIZE
    with open(out, "wb") as f:
        _write_header(f, MODE_RSA, max_att, KDF_PBKDF2, flags)
        f.write(struct.pack(">H", len(enc_aes)))
        f.write(enc_aes)
        f.write(struct.pack(">Q", len(data)))
        f.write(struct.pack(">I", n))
        for ci in range(n):
            chunk = data[ci * CHUNK_SIZE:(ci + 1) * CHUNK_SIZE]
            nc = os.urandom(NONCE_SIZE)
            ct = AESGCM(aes_key).encrypt(nc, chunk, None)
            f.write(struct.pack(">I", len(ct)))
            f.write(nc)
            f.write(ct)


# ---- 分块解密（流式输出）----


def _decrypt_chunked_rsa_from_stream(buf: io.BytesIO, aes_key: bytes) -> bytes:
    """从 BytesIO 流解密分块 RSA 数据（供内存场景使用）。"""
    total = struct.unpack(">Q", buf.read(8))[0]
    n = struct.unpack(">I", buf.read(4))[0]
    # 流式写入临时文件，避免 bytearray 累积
    tmp = tempfile.NamedTemporaryFile(suffix=".chunk", delete=False)
    tmp.close()
    try:
        aesgcm = AESGCM(aes_key)
        written = 0
        with open(tmp.name, "wb") as fout:
            for _ in range(n):
                cl = struct.unpack(">I", buf.read(4))[0]
                nc = buf.read(NONCE_SIZE)
                ct = buf.read(cl)
                chunk = aesgcm.decrypt(nc, ct, None)
                if written + len(chunk) > total:
                    chunk = chunk[:total - written]
                fout.write(chunk)
                written += len(chunk)
        with open(tmp.name, "rb") as fin:
            return fin.read()
    finally:
        try: os.remove(tmp.name)
        except OSError: pass


def _decrypt_chunked_rsa(f, header, private_key):
    """流式解密分块 RSA 数据到临时文件，返回完整明文。"""
    enc_kl = struct.unpack(">H", f.read(2))[0]
    enc_aes = f.read(enc_kl)
    aes_key = private_key.decrypt(enc_aes, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    total = struct.unpack(">Q", f.read(8))[0]
    n = struct.unpack(">I", f.read(4))[0]
    tmp = tempfile.NamedTemporaryFile(suffix=".chunk", delete=False)
    tmp.close()
    try:
        aesgcm = AESGCM(aes_key)
        written = 0
        with open(tmp.name, "wb") as fout:
            for _ in range(n):
                cl = struct.unpack(">I", f.read(4))[0]
                nc = f.read(NONCE_SIZE)
                ct = f.read(cl)
                chunk = aesgcm.decrypt(nc, ct, None)
                if written + len(chunk) > total:
                    chunk = chunk[:total - written]
                fout.write(chunk)
                written += len(chunk)
        with open(tmp.name, "rb") as fin:
            return fin.read()
    finally:
        try: os.remove(tmp.name)
        except OSError: pass


def _decrypt_chunked_password(f, header, pw):
    """流式解密分块密码数据到临时文件，避免 bytearray 累积在内存。"""
    total = struct.unpack(">Q", f.read(8))[0]
    n = struct.unpack(">I", f.read(4))[0]
    salt = f.read(SALT_SIZE)
    key = derive_key(pw, salt, header.get("kdf", KDF_PBKDF2))
    tmp = tempfile.NamedTemporaryFile(suffix=".chunk", delete=False)
    tmp.close()
    try:
        aesgcm = AESGCM(key)
        written = 0
        with open(tmp.name, "wb") as fout:
            for _ in range(n):
                cl = struct.unpack(">I", f.read(4))[0]
                nc = f.read(NONCE_SIZE)
                ct = f.read(cl)
                chunk = aesgcm.decrypt(nc, ct, None)
                if written + len(chunk) > total:
                    chunk = chunk[:total - written]
                fout.write(chunk)
                written += len(chunk)
        with open(tmp.name, "rb") as fin:
            return fin.read()
    finally:
        try: os.remove(tmp.name)
        except OSError: pass


# ---------- 打包文件解密 ----------

def decrypt_folder_from_file_password(
    input_file: str, output_dir: str, password: str, progress_callback=None,
) -> None:
    """流式解密解包：.mse → _StreamingDecryptor → tarfile 直接解压到磁盘。

    分块模式的明文不积压在内存，边解密边解包。
    """
    if progress_callback: progress_callback(0, 2)
    os.makedirs(output_dir, exist_ok=True)

    with open(input_file, "rb") as f:
        header = _read_header(f)
        if header["mode"] != MODE_PASSWORD:
            raise MSecretError("该文件不是密码模式加密的")
        if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
            raise AttemptsExhaustedError("该文件已被销毁。")

        if header.get("flags", 0) & FLAG_CHUNKED:
            # 流式解密路径：_StreamingDecryptor 逐块解密供 tarfile 消费
            total = struct.unpack(">Q", f.read(8))[0]
            n = struct.unpack(">I", f.read(4))[0]
            salt = f.read(SALT_SIZE)
            key = derive_key(password, salt, header.get("kdf", KDF_PBKDF2))
            decompress = bool(header.get("flags", 0) & FLAG_COMPRESSED)

            dec = _StreamingDecryptor(f, key, total, n, decompress)
            try:
                with tarfile.open(fileobj=dec, mode="r|") as tar:
                    _stream_extract_tar(tar, output_dir)
            except Exception as e:
                _decrement_remaining(input_file, header, e)
        else:
            # 标准解密路径（兼容旧版非分块文件）
            ciphertext = f.read()
            key = derive_key(password, header["salt"], header.get("kdf", KDF_PBKDF2))
            try:
                plaintext = _decrypt_data(ciphertext, key, header["nonce"])
            except Exception as e:
                _decrement_remaining(input_file, header, e)
            if header.get("flags", 0) & FLAG_COMPRESSED:
                try: plaintext = _decompress(plaintext)
                except Exception: pass
            _untar_to_folder(plaintext, output_dir)

    if progress_callback: progress_callback(2, 2)


def decrypt_folder_from_file_rsa(
    input_file: str, output_dir: str, private_key_pem: bytes,
    key_password: str | None = None, progress_callback=None,
) -> None:
    """流式 RSA 解密解包：.mse → _StreamingDecryptor → tarfile 解压。"""
    if progress_callback: progress_callback(0, 2)
    os.makedirs(output_dir, exist_ok=True)

    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=key_password.encode("utf-8") if key_password else None,
        backend=default_backend(),
    )

    with open(input_file, "rb") as f:
        header = _read_header(f)
        if header["mode"] != MODE_RSA:
            raise MSecretError("该文件不是 RSA 模式加密的")
        if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
            raise AttemptsExhaustedError("该文件已被销毁。")

        if header.get("flags", 0) & FLAG_CHUNKED:
            # 流式解密路径 — _read_header 已读取 enc_aes_key
            enc_aes_key = header.get("enc_aes_key")
            if not enc_aes_key:
                raise MSecretError("文件头缺少 RSA 加密密钥。")
            try:
                aes_key = private_key.decrypt(enc_aes_key, padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None))
            except Exception as e:
                _decrement_remaining(input_file, header, e)
            total = struct.unpack(">Q", f.read(8))[0]
            n = struct.unpack(">I", f.read(4))[0]
            decompress = bool(header.get("flags", 0) & FLAG_COMPRESSED)

            dec = _StreamingDecryptor(f, aes_key, total, n, decompress)
            try:
                with tarfile.open(fileobj=dec, mode="r|") as tar:
                    _stream_extract_tar(tar, output_dir)
            except Exception as e:
                _decrement_remaining(input_file, header, e)
        else:
            # 标准解密路径（兼容旧版）
            ciphertext = f.read()
            try:
                aes_key = private_key.decrypt(
                    header["enc_aes_key"],
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                 algorithm=hashes.SHA256(), label=None))
            except Exception as e:
                _decrement_remaining(input_file, header, e)
            try:
                plaintext = _decrypt_data(ciphertext, aes_key, header["nonce"])
            except Exception as e:
                _decrement_remaining(input_file, header, e)
            if header.get("flags", 0) & FLAG_COMPRESSED:
                try: plaintext = _decompress(plaintext)
                except Exception: pass
            _untar_to_folder(plaintext, output_dir)

    if progress_callback: progress_callback(2, 2)


# ---------- 辅助 ----------

def _collect_files(input_dir: str, output_dir: str) -> list[tuple[str, str]]:
    pairs = []
    for root, _d, filenames in os.walk(input_dir):
        for fn in filenames:
            src = os.path.join(root, fn)
            rel = os.path.relpath(src, input_dir)
            dst = os.path.join(output_dir, rel + ".mse")
            pairs.append((src, dst))
    return pairs


def _collect_encrypted_files(input_dir: str, output_dir: str) -> list[tuple[str, str]]:
    pairs = []
    suffixes = (".mse", ".txt", ".zip", ".png", ".dat")
    for root, _d, filenames in os.walk(input_dir):
        for fn in filenames:
            suffix = next((s for s in suffixes if fn.endswith(s)), None)
            if suffix:
                src = os.path.join(root, fn)
                rel = os.path.relpath(src, input_dir)
                dst = os.path.join(output_dir, rel[:-len(suffix)])
                pairs.append((src, dst))
    return pairs


def _decrypt_any_file_password(input_path: str, output_path: str, password: str) -> None:
    if _is_raw_msecret_file(input_path):
        decrypt_file_password(input_path, output_path, password)
        return
    from msecret import disguise
    data = disguise.auto_detect(input_path)
    plaintext = decrypt_bytes_password(data, password)
    _write_file(output_path, plaintext)


def _decrypt_any_file_rsa(
    input_path: str, output_path: str, private_key_pem: bytes,
    key_password: str | None = None,
) -> None:
    if _is_raw_msecret_file(input_path):
        decrypt_file_rsa(input_path, output_path, private_key_pem, key_password)
        return
    from msecret import disguise
    data = disguise.auto_detect(input_path)
    plaintext = decrypt_bytes_rsa(data, private_key_pem, key_password)
    _write_file(output_path, plaintext)


def _is_raw_msecret_file(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            header = f.read(6)
        return header[:4] == MAGIC and header[4:6] != b"_E"
    except OSError:
        return False


# ---------- 文件夹 — 并行 ----------

def _parallel_workers(files: list, max_workers: int | None = None) -> int:
    n = len(files)
    if max_workers is None:
        max_workers = min(os.cpu_count() or 4, n, 8)
    return max(1, min(max_workers, n))


def encrypt_folder_password_parallel(
    input_dir: str, output_dir: str, password: str,
    progress_callback=None, max_attempts: int = 0, compress: bool = True,
    workers: int | None = None,
) -> list[tuple[str, str]]:
    files = _collect_files(input_dir, output_dir)
    total = len(files)
    w = _parallel_workers(files, workers)
    results = []
    lock = threading.Lock()
    done = 0

    def _task(src, dst):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            encrypt_file_password(src, dst, password, max_attempts, compress)
            return (src, dst)
        except Exception as e:
            return (src, f"[加密失败] {e}")

    with ThreadPoolExecutor(max_workers=w) as ex:
        futs = {ex.submit(_task, s, d): (s, d) for s, d in files}
        for _f in as_completed(futs):
            r = _f.result()
            with lock:
                results.append(r)
                done += 1
                if progress_callback: progress_callback(done, total)
    return results


def encrypt_folder_rsa_parallel(
    input_dir: str, output_dir: str, public_key_pem: bytes,
    progress_callback=None, max_attempts: int = 0, compress: bool = True,
    workers: int | None = None,
) -> list[tuple[str, str]]:
    files = _collect_files(input_dir, output_dir)
    total = len(files)
    w = _parallel_workers(files, workers)
    results = []
    lock = threading.Lock()
    done = 0

    def _task(src, dst):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            encrypt_file_rsa(src, dst, public_key_pem, max_attempts, compress)
            return (src, dst)
        except Exception as e:
            return (src, f"[加密失败] {e}")

    with ThreadPoolExecutor(max_workers=w) as ex:
        futs = {ex.submit(_task, s, d): (s, d) for s, d in files}
        for _f in as_completed(futs):
            r = _f.result()
            with lock:
                results.append(r)
                done += 1
                if progress_callback: progress_callback(done, total)
    return results


def decrypt_folder_password_parallel(
    input_dir: str, output_dir: str, password: str,
    progress_callback=None, workers: int | None = None,
) -> list[tuple[str, str]]:
    files = _collect_encrypted_files(input_dir, output_dir)
    total = len(files)
    w = _parallel_workers(files, workers)
    results = []
    lock = threading.Lock()
    done = 0

    def _task(src, dst):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            _decrypt_any_file_password(src, dst, password)
            return (src, dst)
        except Exception as e:
            return (src, f"[解密失败] {e}")

    with ThreadPoolExecutor(max_workers=w) as ex:
        futs = {ex.submit(_task, s, d): (s, d) for s, d in files}
        for _f in as_completed(futs):
            r = _f.result()
            with lock:
                results.append(r)
                done += 1
                if progress_callback: progress_callback(done, total)
    return results


def decrypt_folder_rsa_parallel(
    input_dir: str, output_dir: str, private_key_pem: bytes,
    key_password: str | None = None, progress_callback=None,
    workers: int | None = None,
) -> list[tuple[str, str]]:
    files = _collect_encrypted_files(input_dir, output_dir)
    total = len(files)
    w = _parallel_workers(files, workers)
    results = []
    lock = threading.Lock()
    done = 0

    def _task(src, dst):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            _decrypt_any_file_rsa(src, dst, private_key_pem, key_password)
            return (src, dst)
        except Exception as e:
            return (src, f"[解密失败] {e}")

    with ThreadPoolExecutor(max_workers=w) as ex:
        futs = {ex.submit(_task, s, d): (s, d) for s, d in files}
        for _f in as_completed(futs):
            r = _f.result()
            with lock:
                results.append(r)
                done += 1
                if progress_callback: progress_callback(done, total)
    return results
