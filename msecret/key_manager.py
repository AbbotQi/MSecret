"""RSA 密钥对的生成、序列化与加载。"""

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEY_SIZE = 4096
PUBLIC_EXPONENT = 65537


def generate_key_pair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """生成 4096 位 RSA 密钥对。"""
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=KEY_SIZE,
        backend=default_backend(),
    )
    return private_key, private_key.public_key()


def serialize_private_key(private_key: rsa.RSAPrivateKey, password: str | None = None) -> bytes:
    """将私钥序列化为 PEM 格式，可选密码加密。"""
    encryption = (
        serialization.BestAvailableEncryption(password.encode("utf-8"))
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    """将公钥序列化为 PEM 格式。"""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(pem_data: bytes, password: str | None = None) -> rsa.RSAPrivateKey:
    """从 PEM 数据加载私钥。"""
    return serialization.load_pem_private_key(
        pem_data,
        password=password.encode("utf-8") if password else None,
        backend=default_backend(),
    )


def load_public_key(pem_data: bytes) -> rsa.RSAPublicKey:
    """从 PEM 数据加载公钥。"""
    return serialization.load_pem_public_key(pem_data, backend=default_backend())
