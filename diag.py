"""诊断工具 — 分析加密文件头部"""
import sys, struct
from pathlib import Path

path = sys.argv[1] if len(sys.argv) > 1 else input("加密文件路径: ").strip()
data = Path(path).read_bytes()
print(f"文件: {path}")
print(f"大小: {len(data)} bytes")

# 手工解析头部
if data[:4] != b"MSCR":
    print("前4字节: ", data[:4].hex())
    # 尝试找 MSCR_EMBED
    idx = data.rfind(b"MSCR_EMBED")
    if idx >= 0:
        print(f"检测到载体注入, MSCR_EMBED @ offset {idx}")
        data_len = struct.unpack(">I", data[idx+10:idx+14])[0]
        data = data[idx+14:idx+14+data_len]
        print(f"提取加密数据: {len(data)} bytes")
    else:
        # 尝试 Base64
        try:
            import base64
            text = data.decode("utf-8")
            if "BEGIN MSECRET" in text:
                print("检测到 Base64 编码")
                lines = [l.strip() for l in text.splitlines() if l.strip() and "---" not in l]
                data = base64.b64decode("".join(lines))
                print(f"解码: {len(data)} bytes")
        except:
            pass

if len(data) < 10:
    print("数据太短，无法解析头部")
    sys.exit(1)

offset = 0
magic = data[offset:offset+4]; offset += 4
version = data[offset]; offset += 1
mode = data[offset]; offset += 1
mode_name = "密码" if mode == 0 else "RSA" if mode == 1 else f"未知({mode})"

print(f"\n=== 头部 ===")
print(f"MAGIC:   {magic}")
print(f"VERSION: {version}")
print(f"MODE:    {mode} ({mode_name})")

kdf = 0; flags = 0; max_att = 0; remaining = 0
if version >= 3:
    kdf = data[offset]; offset += 1
    flags = data[offset]; offset += 1
    max_att = data[offset]; offset += 1
    remaining = data[offset]; offset += 1
    kdf_name = "Argon2id" if kdf == 1 else "PBKDF2"
    print(f"KDF:     {kdf} ({kdf_name})")
    print(f"FLAGS:   0x{flags:02x}")
    print(f"  COMPRESSED:  {bool(flags & 0x01)}")
    print(f"  CHUNKED:     {bool(flags & 0x02)}")
    print(f"  INTEGRITY:   {bool(flags & 0x04)}")
    print(f"MAX_ATT:  {max_att}")
    print(f"REMAINING:{remaining}")
elif version == 2:
    max_att = data[offset]; offset += 1
    remaining = data[offset]; offset += 1
    print(f"MAX_ATT:  {max_att}")
    print(f"REMAINING:{remaining}")

print(f"\n头部偏移: {offset}")

if mode == 0:  # PASSWORD
    salt_len = 32 if version >= 3 else 16
    salt = data[offset:offset+salt_len]; offset += salt_len
    nonce = data[offset:offset+12]; offset += 12
    hash_len = 32 if (flags & 0x04) else 0
    pwhash = data[offset:offset+hash_len]; offset += hash_len
    ct = data[offset:]
    print(f"SALT:     {salt.hex()[:32]}... ({salt_len}B)")
    print(f"NONCE:    {nonce.hex()} (12B)")
    print(f"HASH:     {pwhash.hex()[:32]}... ({hash_len}B)")
    print(f"密文:     {len(ct)} bytes")
else:  # RSA
    enc_kl = struct.unpack(">H", data[offset:offset+2])[0]; offset += 2
    enc_key = data[offset:offset+enc_kl]; offset += enc_kl
    nonce = data[offset:offset+12]; offset += 12
    hash_len = 32 if (flags & 0x04) else 0
    pwhash = data[offset:offset+hash_len]; offset += hash_len
    ct = data[offset:]
    print(f"ENC_KEY_LEN: {enc_kl}")
    print(f"ENC_KEY:     {enc_key[:16].hex()}... ({len(enc_key)}B)")
    print(f"NONCE:       {nonce.hex()} (12B)")
    print(f"HASH:        {pwhash.hex()[:32]}... ({hash_len}B)")
    print(f"密文:        {len(ct)} bytes")

print(f"\n=== 摘要 ===")
print(f"加密模式: {mode_name}")
if mode == 1:
    print(f"enc_aes_key: {'✓ 存在' if enc_kl > 0 else '✗ 缺失!'}")
print(f"版本: V{version}")
print(f"存在 CHUNKED 标记: {bool(flags & 0x02)}")
