# MSecret

文件与文件夹加解密工具，支持密码和 RSA 公钥/私钥两种方式，带 Qt 图形界面。

## 功能

- **双模式加密** — 密码模式 (Argon2id) 或 RSA-4096 公钥加密
- **单文件 / 文件夹** — 支持单个文件或整个文件夹（含子目录）
- **打包模式** — 文件夹可打包为单个加密文件，或每个文件单独加密
- **伪装加密** — 四种伪装方式：载体注入、ZIP 注释、Base64 文本、LSB 像素隐写
- **次数限制** — 解密失败达指定次数后安全自毁（随机覆写 + 删除）
- **安全擦除** — 加密成功后可擦除原文件
- **图片元数据** — 查看图片 EXIF/GPS/时间溯源 + LSB 隐写检测
- **文本加解密** — 输入文本直接加密为 Base64 或解密还原
- **预览不落盘** — 解密预览在临时目录用系统程序打开，退出时安全清除
- **大文件支持** — 流式分块加密突破 AES-GCM 2 GiB 限制，零磁盘明文落地
- **实时进度条** — 文件/文件夹加解密显示字节级进度，支持取消操作
- **深色 Qt 界面** — PySide6 + Fusion 深色主题

## 安装

```bash
pip install -r requirements.txt
```

## 启动

```bash
python main.py
```

## 打包为 exe

```bash
pip install pyinstaller
python -m PyInstaller --onefile --windowed --name "MSecret" ^
  --hidden-import msecret --hidden-import msecret.crypto ^
  --hidden-import msecret.disguise --hidden-import msecret.key_manager ^
  --hidden-import msecret.gui --hidden-import argon2 ^
  --hidden-import argon2.low_level --hidden-import PIL ^
  --hidden-import PIL.Image --hidden-import PIL.ExifTags ^
  --add-data "msecret;msecret" main.py
```

`dist\MSecret.exe` 可直接运行，无需 Python 环境。

## 项目结构

```
MSecret/
├── main.py              # 启动入口
├── requirements.txt     # 依赖
├── README.md
├── diag.py              # 加密文件头诊断工具
└── msecret/
    ├── __init__.py
    ├── crypto.py        # 加解密核心 (AES-256-GCM + RSA-4096)
    ├── key_manager.py   # RSA 密钥生成/保存/加载
    ├── disguise.py      # 四种文件伪装方式
    └── gui.py           # PySide6 Qt 图形界面
```

## 加密原理

### 密码模式

```
Argon2id(password, salt, 64MiB, 3轮, 4并行) → AES-256 密钥
AES-256-GCM(密钥, nonce) → 密文 + 认证标签
```

若 `argon2-cffi` 未安装则回退 PBKDF2-SHA256（60 万次迭代）。

### RSA 模式

```
随机 AES-256 会话密钥
├── RSA-4096 + OAEP(SHA-256) 加密会话密钥 → 存入文件头
└── AES-256-GCM(会话密钥) 加密文件 → 密文
```

### 文件格式 (V5)

```
MAGIC(4) + VERSION(1) + MODE(1) + KDF(1) + FLAGS(1) + MAX(1) + REMAINING(1)
+ [模式特定字段] + [分块密文]
```

V5 在 V4 的基础上增加了 AAD（附加认证数据）保护头部元数据不被篡改。V1/V2/V3/V4 文件完全兼容解密。

### 伪装方式

| 方式 | 原理 | 载体 |
|------|------|------|
| 载体注入 | 加密数据追加到真实文件末尾 | 任意文件 |
| ZIP 注释 | 存入 ZIP comment 字段 (≤64KB) | .zip/.docx |
| Base64 | 编码为 Base64 文本 | 无 |
| LSB 隐写 | 比特替换像素最低有效位 | 图片 (.png) |

## 快捷键

| 按键 | 功能 |
|------|------|
| `Ctrl+O` | 选择文件 |
| `Ctrl+E` | 加密 |
| `Ctrl+D` | 解密 |
| `Ctrl+P` | 预览 |
| `Esc` (操作中) | 点击取消按钮中止当前任务 |

## 依赖

- `cryptography` — AES-GCM、RSA、PBKDF2
- `argon2-cffi` — Argon2id KDF（可选，回退 PBKDF2）
- `PySide6` — Qt GUI
- `Pillow` — LSB 隐写 + 图片元数据

## License

MIT
