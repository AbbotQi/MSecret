"""加密/解密核心逻辑。

支持两种模式:
- 密码模式: PBKDF2 派生 AES-256-GCM 密钥
- RSA 模式: RSA-4096 加密随机 AES-256 会话密钥，再用 AES-256-GCM 加密

V2 文件格式新增解密失败次数限制与文件自毁机制。
"""

import io
import os
import struct
import tarfile

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------- 常量 ----------
MAGIC = b"MSCR"
VERSION = 2  # V2 支持次数限制
MODE_PASSWORD = 0
MODE_RSA = 1

AES_KEY_SIZE = 32
NONCE_SIZE = 12
SALT_SIZE = 16
PBKDF2_ITERATIONS = 600_000

_MAGIC_LEN = 4
_VERSION_LEN = 1
_MODE_LEN = 1
_MAX_ATTEMPTS_LEN = 1
_REMAINING_LEN = 1

# V2 头部 (8 字节): MAGIC(4) + VERSION(1) + MODE(1) + MAX_ATTEMPTS(1) + REMAINING(1)
_HEADER_V2_BASE = _MAGIC_LEN + _VERSION_LEN + _MODE_LEN + _MAX_ATTEMPTS_LEN + _REMAINING_LEN  # 8
# V1 头部 (6 字节): MAGIC(4) + VERSION(1) + MODE(1)
_HEADER_V1_BASE = _MAGIC_LEN + _VERSION_LEN + _MODE_LEN  # 6

OFFSET_REMAINING = _MAGIC_LEN + _VERSION_LEN + _MODE_LEN + _MAX_ATTEMPTS_LEN  # 7

SHRED_PASSES = 3


class MSecretError(Exception):
    """MSecret 自定义异常基类。"""
    pass


class AttemptsExhaustedError(MSecretError):
    """解密尝试次数耗尽，文件已销毁。"""
    pass


# ---------- 底层加解密 ----------

def _encrypt_data(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def _decrypt_data(ciphertext_with_tag: bytes, key: bytes, nonce: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext_with_tag, None)


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


# ---------- 头部读写 ----------

def _read_header(f) -> dict:
    """统一读取 V1/V2 文件头部，返回解析后的 dict。

    调用者可以继续从 f 读取 ciphertext。
    返回 dict 包含: version, mode, max_attempts, remaining,
                    salt (密码模式), enc_aes_key+nonce (RSA模式)
    """
    magic = f.read(_MAGIC_LEN)
    if magic != MAGIC:
        raise MSecretError("不是有效的 MSecret 加密文件")

    version = struct.unpack("B", f.read(_VERSION_LEN))[0]
    if version not in (1, 2):
        raise MSecretError(f"不支持的版本: {version}")

    mode = struct.unpack("B", f.read(_MODE_LEN))[0]
    if mode not in (MODE_PASSWORD, MODE_RSA):
        raise MSecretError(f"未知的加密模式: {mode}")

    max_attempts = 0
    remaining = 0
    if version >= 2:
        max_attempts = struct.unpack("B", f.read(_MAX_ATTEMPTS_LEN))[0]
        remaining = struct.unpack("B", f.read(_REMAINING_LEN))[0]

    if mode == MODE_PASSWORD:
        salt = f.read(SALT_SIZE)
        nonce = f.read(NONCE_SIZE)
        return {
            "version": version, "mode": mode,
            "max_attempts": max_attempts, "remaining": remaining,
            "salt": salt, "nonce": nonce,
        }
    else:
        enc_key_len = struct.unpack(">H", f.read(2))[0]
        enc_aes_key = f.read(enc_key_len)
        nonce = f.read(NONCE_SIZE)
        return {
            "version": version, "mode": mode,
            "max_attempts": max_attempts, "remaining": remaining,
            "enc_aes_key": enc_aes_key, "nonce": nonce,
        }


def _write_header(f, mode: int, max_attempts: int = 0) -> None:
    """写入 V2 文件头部（不含模式特有字段）。"""
    f.write(MAGIC)
    f.write(struct.pack("B", VERSION))
    f.write(struct.pack("B", mode))
    f.write(struct.pack("B", max_attempts))
    f.write(struct.pack("B", max_attempts))  # remaining = max_attempts


# ---------- 文件自毁 ----------

def _decrement_remaining(filepath: str, header: dict, error: Exception) -> None:
    """解密失败后减少剩余尝试次数；次数归零则粉碎文件。

    仅在 V2 格式且 max_attempts > 0 时执行计数。
    """
    if header["version"] < 2 or header["max_attempts"] == 0:
        raise MSecretError(f"解密失败: {error}") from error

    new_remaining = header["remaining"] - 1

    try:
        with open(filepath, "r+b") as f:
            f.seek(OFFSET_REMAINING)
            f.write(struct.pack("B", max(new_remaining, 0)))
    except OSError:
        pass  # 文件只读等情况，静默跳过

    if new_remaining <= 0:
        _shred_file(filepath)
        raise AttemptsExhaustedError(
            f"解密尝试次数已耗尽，文件已销毁。"
        ) from error

    raise MSecretError(
        f"解密失败 (剩余 {new_remaining} 次尝试): {error}"
    ) from error


def _shred_file(filepath: str) -> None:
    """多次随机覆写后删除文件。"""
    try:
        size = os.path.getsize(filepath)
        for _ in range(SHRED_PASSES):
            with open(filepath, "wb") as f:
                f.write(os.urandom(size))
    except OSError:
        pass
    try:
        os.remove(filepath)
    except OSError:
        pass


# ---------- 单文件加解密 (密码) ----------

def encrypt_file_password(
    input_path: str, output_path: str, password: str, max_attempts: int = 0
) -> None:
    """使用密码加密单个文件。max_attempts=0 表示无限次。"""
    data = encrypt_file_password_to_bytes(input_path, password, max_attempts)
    with open(output_path, "wb") as f:
        f.write(data)


def decrypt_file_password(input_path: str, output_path: str, password: str) -> None:
    """使用密码解密单个文件。"""
    with open(input_path, "rb") as f:
        header = _read_header(f)
        ciphertext = f.read()

    if header["mode"] != MODE_PASSWORD:
        raise MSecretError("该文件不是密码模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("该文件已被销毁（解密尝试次数已耗尽）。")

    key = derive_key(password, header["salt"])
    try:
        plaintext = _decrypt_data(ciphertext, key, header["nonce"])
    except Exception as e:
        _decrement_remaining(input_path, header, e)

    with open(output_path, "wb") as f:
        f.write(plaintext)


# ---------- 单文件加解密 (RSA) ----------

def encrypt_file_rsa(
    input_path: str, output_path: str, public_key_pem: bytes, max_attempts: int = 0
) -> None:
    """使用 RSA 公钥加密单个文件。"""
    data = encrypt_file_rsa_to_bytes(input_path, public_key_pem, max_attempts)
    with open(output_path, "wb") as f:
        f.write(data)


def decrypt_file_rsa(
    input_path: str,
    output_path: str,
    private_key_pem: bytes,
    key_password: str | None = None,
) -> None:
    """使用 RSA 私钥解密单个文件。"""
    with open(input_path, "rb") as f:
        header = _read_header(f)
        ciphertext = f.read()

    if header["mode"] != MODE_RSA:
        raise MSecretError("该文件不是 RSA 模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("该文件已被销毁（解密尝试次数已耗尽）。")

    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=key_password.encode("utf-8") if key_password else None,
        backend=default_backend(),
    )

    try:
        aes_key = private_key.decrypt(
            header["enc_aes_key"],
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except Exception as e:
        _decrement_remaining(input_path, header, e)

    try:
        plaintext = _decrypt_data(ciphertext, aes_key, header["nonce"])
    except Exception as e:
        _decrement_remaining(input_path, header, e)

    with open(output_path, "wb") as f:
        f.write(plaintext)


# ---------- 字节级加解密 (供伪装等功能使用) ----------

def encrypt_file_password_to_bytes(
    input_path: str, password: str, max_attempts: int = 0
) -> bytes:
    """使用密码加密文件，返回加密后的完整字节（含头部）。"""
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    with open(input_path, "rb") as f:
        plaintext = f.read()
    nonce, ciphertext = _encrypt_data(plaintext, key)
    buf = io.BytesIO()
    _write_header(buf, MODE_PASSWORD, max_attempts)
    buf.write(salt)
    buf.write(nonce)
    buf.write(ciphertext)
    return buf.getvalue()


def encrypt_file_rsa_to_bytes(
    input_path: str, public_key_pem: bytes, max_attempts: int = 0
) -> bytes:
    """使用 RSA 公钥加密文件，返回加密后的完整字节（含头部）。"""
    public_key = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
    aes_key = AESGCM.generate_key(bit_length=256)
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None,
        ),
    )
    with open(input_path, "rb") as f:
        plaintext = f.read()
    nonce, ciphertext = _encrypt_data(plaintext, aes_key)
    buf = io.BytesIO()
    _write_header(buf, MODE_RSA, max_attempts)
    buf.write(struct.pack(">H", len(encrypted_aes_key)))
    buf.write(encrypted_aes_key)
    buf.write(nonce)
    buf.write(ciphertext)
    return buf.getvalue()


def decrypt_bytes_password(data: bytes, password: str) -> bytes:
    """从加密字节流中使用密码解密，返回明文。"""
    buf = io.BytesIO(data)
    header = _read_header(buf)
    ciphertext = buf.read()
    if header["mode"] != MODE_PASSWORD:
        raise MSecretError("数据不是密码模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("解密尝试次数已耗尽。")
    key = derive_key(password, header["salt"])
    try:
        return _decrypt_data(ciphertext, key, header["nonce"])
    except Exception as e:
        # 字节级解密无法更新文件中的 remaining，直接抛异常
        raise MSecretError(f"解密失败: {e}") from e


def decrypt_bytes_rsa(data: bytes, private_key_pem: bytes,
                      key_password: str | None = None) -> bytes:
    """从加密字节流中使用 RSA 私钥解密，返回明文。"""
    buf = io.BytesIO(data)
    header = _read_header(buf)
    ciphertext = buf.read()
    if header["mode"] != MODE_RSA:
        raise MSecretError("数据不是 RSA 模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("解密尝试次数已耗尽。")
    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=key_password.encode("utf-8") if key_password else None,
        backend=default_backend(),
    )
    try:
        aes_key = private_key.decrypt(
            header["enc_aes_key"],
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(), label=None,
            ),
        )
    except Exception as e:
        raise MSecretError(f"RSA 解密失败: {e}") from e
    try:
        return _decrypt_data(ciphertext, aes_key, header["nonce"])
    except Exception as e:
        raise MSecretError(f"解密失败: {e}") from e


# ---------- 文件夹加解密 ----------

def encrypt_folder_password(
    input_dir: str, output_dir: str, password: str,
    progress_callback=None, max_attempts: int = 0,
) -> list[tuple[str, str]]:
    results = []
    files = _collect_files(input_dir, output_dir)
    total = len(files)
    for idx, (src, dst) in enumerate(files, 1):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        encrypt_file_password(src, dst, password, max_attempts=max_attempts)
        results.append((src, dst))
        if progress_callback:
            progress_callback(idx, total)
    return results


def encrypt_folder_rsa(
    input_dir: str, output_dir: str, public_key_pem: bytes,
    progress_callback=None, max_attempts: int = 0,
) -> list[tuple[str, str]]:
    results = []
    files = _collect_files(input_dir, output_dir)
    total = len(files)
    for idx, (src, dst) in enumerate(files, 1):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        encrypt_file_rsa(src, dst, public_key_pem, max_attempts=max_attempts)
        results.append((src, dst))
        if progress_callback:
            progress_callback(idx, total)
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
            decrypt_file_password(src, dst, password)
            results.append((src, dst))
        except Exception as e:
            results.append((src, f"[解密失败] {e}"))
        if progress_callback:
            progress_callback(idx, total)
    return results


def decrypt_folder_rsa(
    input_dir: str,
    output_dir: str,
    private_key_pem: bytes,
    key_password: str | None = None,
    progress_callback=None,
) -> list[tuple[str, str]]:
    results = []
    files = _collect_encrypted_files(input_dir, output_dir)
    total = len(files)
    for idx, (src, dst) in enumerate(files, 1):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            decrypt_file_rsa(src, dst, private_key_pem, key_password)
            results.append((src, dst))
        except Exception as e:
            results.append((src, f"[解密失败] {e}"))
        if progress_callback:
            progress_callback(idx, total)
    return results


# ---------- 文件夹打包为单个加密文件 ----------

def _tar_folder(folder_path: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for root, _dirs, filenames in os.walk(folder_path):
            for fname in filenames:
                full = os.path.join(root, fname)
                tar.add(full, arcname=os.path.relpath(full, folder_path))
    return buf.getvalue()


def _untar_to_folder(data: bytes, output_dir: str) -> None:
    buf = io.BytesIO(data)
    os.makedirs(output_dir, exist_ok=True)
    with tarfile.open(fileobj=buf, mode="r") as tar:
        tar.extractall(path=output_dir)


def encrypt_folder_to_file_password(
    input_dir: str, output_file: str, password: str,
    progress_callback=None, max_attempts: int = 0,
) -> None:
    if progress_callback:
        progress_callback(0, 2)
    tar_data = _tar_folder(input_dir)
    if progress_callback:
        progress_callback(1, 2)

    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    nonce, ciphertext = _encrypt_data(tar_data, key)

    with open(output_file, "wb") as f:
        _write_header(f, MODE_PASSWORD, max_attempts)
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)

    if progress_callback:
        progress_callback(2, 2)


def encrypt_folder_to_file_rsa(
    input_dir: str, output_file: str, public_key_pem: bytes,
    progress_callback=None, max_attempts: int = 0,
) -> None:
    if progress_callback:
        progress_callback(0, 2)
    tar_data = _tar_folder(input_dir)
    if progress_callback:
        progress_callback(1, 2)

    public_key = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
    aes_key = AESGCM.generate_key(bit_length=256)
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    nonce, ciphertext = _encrypt_data(tar_data, aes_key)

    with open(output_file, "wb") as f:
        _write_header(f, MODE_RSA, max_attempts)
        f.write(struct.pack(">H", len(encrypted_aes_key)))
        f.write(encrypted_aes_key)
        f.write(nonce)
        f.write(ciphertext)

    if progress_callback:
        progress_callback(2, 2)


def decrypt_folder_from_file_password(
    input_file: str, output_dir: str, password: str, progress_callback=None,
) -> None:
    if progress_callback:
        progress_callback(0, 2)

    with open(input_file, "rb") as f:
        header = _read_header(f)
        ciphertext = f.read()

    if header["mode"] != MODE_PASSWORD:
        raise MSecretError("该文件不是密码模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("该文件已被销毁。")

    key = derive_key(password, header["salt"])
    try:
        tar_data = _decrypt_data(ciphertext, key, header["nonce"])
    except Exception as e:
        _decrement_remaining(input_file, header, e)

    if progress_callback:
        progress_callback(1, 2)
    _untar_to_folder(tar_data, output_dir)
    if progress_callback:
        progress_callback(2, 2)


def decrypt_folder_from_file_rsa(
    input_file: str,
    output_dir: str,
    private_key_pem: bytes,
    key_password: str | None = None,
    progress_callback=None,
) -> None:
    if progress_callback:
        progress_callback(0, 2)

    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=key_password.encode("utf-8") if key_password else None,
        backend=default_backend(),
    )

    with open(input_file, "rb") as f:
        header = _read_header(f)
        ciphertext = f.read()

    if header["mode"] != MODE_RSA:
        raise MSecretError("该文件不是 RSA 模式加密的")
    if header["version"] >= 2 and header["max_attempts"] > 0 and header["remaining"] == 0:
        raise AttemptsExhaustedError("该文件已被销毁。")

    try:
        aes_key = private_key.decrypt(
            header["enc_aes_key"],
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except Exception as e:
        _decrement_remaining(input_file, header, e)

    try:
        tar_data = _decrypt_data(ciphertext, aes_key, header["nonce"])
    except Exception as e:
        _decrement_remaining(input_file, header, e)

    if progress_callback:
        progress_callback(1, 2)
    _untar_to_folder(tar_data, output_dir)
    if progress_callback:
        progress_callback(2, 2)


# ---------- 辅助 ----------

def _collect_files(input_dir: str, output_dir: str) -> list[tuple[str, str]]:
    pairs = []
    for root, _dirs, filenames in os.walk(input_dir):
        for filename in filenames:
            src = os.path.join(root, filename)
            rel = os.path.relpath(src, input_dir)
            dst = os.path.join(output_dir, rel + ".mse")
            pairs.append((src, dst))
    return pairs


def _collect_encrypted_files(input_dir: str, output_dir: str) -> list[tuple[str, str]]:
    pairs = []
    for root, _dirs, filenames in os.walk(input_dir):
        for filename in filenames:
            if filename.endswith(".mse"):
                src = os.path.join(root, filename)
                rel = os.path.relpath(src, input_dir)
                orig_rel = rel[:-4]
                dst = os.path.join(output_dir, orig_rel)
                pairs.append((src, dst))
    return pairs
