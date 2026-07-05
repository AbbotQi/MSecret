"""MSecret 构建脚本 — 使用 PyInstaller 打包为独立可执行文件。

用法:
    python build.py              # 清理 + 构建
    python build.py --clean      # 仅清理
    python build.py --console    # 带控制台窗口（调试用）
    python build.py --onedir     # 目录模式（调试用，启动更快）
    python build.py --icon path/to/icon.ico   # 指定图标文件
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
ASSETS_DIR = PROJECT_ROOT / "assets"
DIST_DIR = PROJECT_ROOT / "dist"
BUILD_DIR = PROJECT_ROOT / "build"
SPEC_FILE = PROJECT_ROOT / "MSecret.spec"  # 保留的 spec 模板

HIDDEN_IMPORTS = [
    "msecret", "msecret.crypto", "msecret.disguise",
    "msecret.key_manager", "msecret.gui",
    "argon2", "argon2.low_level",
    "PIL", "PIL.Image", "PIL.ExifTags",
]

ADD_DATA_SEP = ";" if os.name == "nt" else ":"

# ---- 图标自动检测 ----

def _find_icon(icon_path: str | None = None) -> Path | None:
    """按用户指定 → 平台默认 → None 的优先级查找图标文件。"""
    if icon_path:
        p = Path(icon_path)
        if p.is_file():
            return p.resolve()
        sys.exit(f"❌ 指定的图标文件不存在: {icon_path}")

    # 平台默认图标
    candidates = []
    if os.name == "nt":
        candidates = ["icon.ico", "icon.png"]
    elif sys.platform == "darwin":
        candidates = ["icon.icns", "icon.png"]
    else:
        candidates = ["icon.png", "icon.ico"]

    for name in candidates:
        p = ASSETS_DIR / name
        if p.is_file():
            return p
    return None


# ================================================================
# 核心
# ================================================================

def get_version() -> str:
    """从 msecret/__init__.py 提取版本号。"""
    init = PROJECT_ROOT / "msecret" / "__init__.py"
    text = init.read_text(encoding="utf-8")
    m = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    if not m:
        sys.exit("❌ 无法从 msecret/__init__.py 中解析 __version__")
    return m.group(1)


def clean() -> None:
    """删除旧的构建产物。"""
    for d in (BUILD_DIR, DIST_DIR):
        if d.exists():
            print(f"  删除: {d}")
            shutil.rmtree(d, ignore_errors=True)

    # 删除 PyInstaller 生成的临时 spec（保留模板）
    for spec in PROJECT_ROOT.glob("*.spec"):
        if spec.name != SPEC_FILE.name:
            spec.unlink()
            print(f"  删除: {spec}")

    # 删除 PyInstaller 缓存
    pyinstaller_cache = Path.home() / "AppData" / "Roaming" / "pyinstaller"
    if os.name == "nt" and pyinstaller_cache.exists():
        shutil.rmtree(pyinstaller_cache, ignore_errors=True)


def ensure_pyinstaller() -> None:
    """确保 PyInstaller 已安装。"""
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("📦 PyInstaller 未安装，正在安装...")
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "pyinstaller"]
        )
        print()


def build(*, console: bool = False, onefile: bool = True,
          icon: str | None = None) -> Path:
    """运行 PyInstaller 构建。"""
    version = get_version()
    exe_ext = ".exe" if os.name == "nt" else ""
    name = f"MSecret-{version}"
    icon_path = _find_icon(icon)

    cmd = [
        sys.executable, "-m", "PyInstaller",
        f"--name={name}",
        "--clean",
        "--noconfirm",
    ]

    if onefile:
        cmd.append("--onefile")
    else:
        cmd.append("--onedir")

    if not console:
        cmd.append("--windowed")

    # --- 图标 ---
    if icon_path:
        cmd.extend(["--icon", str(icon_path)])
        # 将图标也打包进 exe 内部，供运行时 setWindowIcon 使用
        icon_rel = icon_path.relative_to(PROJECT_ROOT)
        cmd.extend(["--add-data", f"{icon_rel}{ADD_DATA_SEP}{icon_rel.parent}"])
        icon_note = f"{icon_path.name}"
    else:
        icon_note = "（未找到图标文件，使用默认图标）"

    for hi in HIDDEN_IMPORTS:
        cmd.extend(["--hidden-import", hi])

    cmd.extend(["--add-data", f"msecret{ADD_DATA_SEP}msecret"])
    cmd.append(str(PROJECT_ROOT / "main.py"))

    # ---- 打印构建信息 ----
    print(f"  MSecret 版本: {version}")
    print(f"  输出名称:     {name}{exe_ext}")
    print(f"  模式:         {'单文件' if onefile else '目录'}")
    print(f"  控制台:       {'是' if console else '否'}")
    print(f"  图标:         {icon_note}")
    print(f"  输出目录:     {DIST_DIR}")
    print()

    # ---- 运行 PyInstaller ----
    result = subprocess.run(cmd, cwd=str(PROJECT_ROOT))
    if result.returncode != 0:
        sys.exit("\n❌ 构建失败，请检查上方 PyInstaller 输出。")

    # ---- 校验输出 ----
    exe_path = DIST_DIR / f"{name}{exe_ext}"
    if not exe_path.exists():
        # onedir 输出在 dist/<name>/
        exe_path = DIST_DIR / name / f"{name}{exe_ext}"
    if not exe_path.exists():
        sys.exit(f"\n❌ 输出文件未找到: {exe_path}")

    size_mb = exe_path.stat().st_size / (1024 * 1024)
    print(f"\n✅ 构建成功")
    print(f"   文件: {exe_path}")
    print(f"   大小: {size_mb:.1f} MiB")
    if not icon_path:
        print(f"   提示: 将 icon.ico 放入 assets/ 目录后重新构建即可嵌入图标")
    return exe_path


# ================================================================
# 入口
# ================================================================

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="构建 MSecret 可执行文件",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""示例:
  python build.py                          # 单文件 + 窗口模式
  python build.py --console                # 单文件 + 控制台（调试）
  python build.py --onedir                 # 目录模式（启动快，调试用）
  python build.py --icon assets/icon.ico   # 指定图标
  python build.py --clean                  # 仅清理旧构建产物""",
    )
    parser.add_argument(
        "--clean", action="store_true",
        help="仅清理 build/ 和 dist/ 目录，不执行构建",
    )
    parser.add_argument(
        "--console", action="store_true",
        help="保留控制台窗口（调试用，默认隐藏）",
    )
    parser.add_argument(
        "--onedir", action="store_true",
        help="目录模式而非单文件模式（调试用，启动更快）",
    )
    parser.add_argument(
        "--icon", type=str, metavar="PATH",
        help="图标文件路径（默认自动检测 assets/icon.ico 或 assets/icon.png）",
    )
    args = parser.parse_args()

    if args.clean:
        print("🧹 清理旧构建产物...")
        clean()
        print("✅ 清理完成。")
        sys.exit(0)

    print("=" * 60)
    print("  MSecret 构建脚本")
    print("=" * 60)
    print()

    ensure_pyinstaller()
    clean()
    build(console=args.console, onefile=not args.onedir, icon=args.icon)
