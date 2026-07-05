"""MSecret GUI — PySide6 Qt 加解密图形界面。"""

import os, shutil, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal, QTimer, QUrl, QSettings
from PySide6.QtGui import QColor, QDesktopServices, QFont, QPalette, QPixmap, QShortcut, QKeySequence
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QCheckBox, QComboBox, QFileDialog, QFrame, QGridLayout,
    QGroupBox, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPlainTextEdit, QProgressBar, QPushButton,
    QRadioButton, QScrollArea, QSizePolicy, QSpinBox, QSplitter, QStatusBar,
    QTabWidget, QVBoxLayout, QWidget,
)

from msecret import __version__, crypto, disguise, key_manager

# ---------- QSS ----------

QSS = """
QMainWindow { background-color:#1e1e2e; color:#cdd6f4; font-family:"Microsoft YaHei"; font-size:13px; }
QWidget { color:#cdd6f4; font-family:"Microsoft YaHei"; font-size:13px; }
QWidget#topArea { background-color:#2e2e42; }
QTabWidget { background-color:#2e2e42; }
QTabWidget::pane { border:1px solid #45475a; background:#1e1e2e; margin-top:0; }
QTabBar { background:#2e2e42; }
QTabBar::tab { background:#2e2e42; color:#cdd6f4; padding:9px 20px; border:none; border-top-left-radius:6px; border-top-right-radius:6px; margin-right:2px; font-weight:bold; }
QTabBar::tab:selected { background:#89b4fa; color:#1e1e2e; }
QTabBar::tab:hover:!selected { background:#3e3e56; }
QGroupBox { border:1px solid #45475a; border-radius:8px; margin-top:12px; padding-top:16px; font-weight:bold; color:#cdd6f4; }
QGroupBox::title { subcontrol-origin:margin; left:12px; padding:0 6px; }
QPushButton { background:#3e3e56; color:#cdd6f4; border:1px solid #45475a; border-radius:6px; padding:7px 18px; font-weight:bold; }
QPushButton:hover { background:#89b4fa; color:#1e1e2e; border-color:#89b4fa; }
QPushButton:pressed { background:#74a8f0; }
QPushButton#encryptBtn { background:#89b4fa; color:#1e1e2e; padding:10px 28px; font-size:14px; }
QPushButton#encryptBtn:hover { background:#b4d0fb; }
QPushButton#decryptBtn { background:#f38ba8; color:#1e1e2e; padding:10px 28px; font-size:14px; }
QPushButton#decryptBtn:hover { background:#f5a0b5; }
QLineEdit { background:#262637; color:#cdd6f4; border:1px solid #45475a; border-radius:6px; padding:7px 10px; selection-background-color:#89b4fa; }
QLineEdit:focus { border-color:#89b4fa; }
QComboBox { background:#262637; color:#cdd6f4; border:1px solid #45475a; border-radius:6px; padding:6px 10px; min-width:140px; }
QComboBox:hover { border-color:#89b4fa; }
QComboBox::drop-down { border:none; width:24px; }
QComboBox QAbstractItemView { background:#2e2e42; color:#cdd6f4; selection-background-color:#89b4fa; selection-color:#1e1e2e; }
QSpinBox { background:#262637; color:#cdd6f4; border:1px solid #45475a; border-radius:6px; padding:5px 8px; }
QRadioButton { spacing:8px; color:#cdd6f4; }
QRadioButton::indicator { width:16px; height:16px; border-radius:8px; }
QRadioButton::indicator:unchecked { background:#3e3e56; border:2px solid #45475a; }
QRadioButton::indicator:checked { background:#89b4fa; border:2px solid #89b4fa; }
QCheckBox { spacing:8px; color:#cdd6f4; }
QCheckBox::indicator { width:16px; height:16px; border-radius:3px; }
QCheckBox::indicator:unchecked { background:#3e3e56; border:2px solid #45475a; }
QCheckBox::indicator:checked { background:#89b4fa; border:2px solid #89b4fa; }
QProgressBar { background:#262637; border:1px solid #45475a; border-radius:6px; height:12px; text-align:center; color:#cdd6f4; }
QProgressBar::chunk { background:#89b4fa; border-radius:4px; }
QPlainTextEdit { background:#262637; color:#cdd6f4; border:1px solid #45475a; border-radius:6px; font-family:"Consolas","Microsoft YaHei"; font-size:12px; }
QStatusBar { background:#2e2e42; color:#cdd6f4; border-top:1px solid #45475a; }
QFrame#banner { background:#2e2e42; border-radius:8px; }
QLabel#titleLabel { font-size:18px; font-weight:bold; color:#89b4fa; }
QLabel#subtitleLabel { font-size:12px; color:#9399b2; }
QLabel#hintLabel { font-size:12px; color:#9399b2; }
QLabel#pathHint { font-size:12px; color:#89b4fa; padding:2px 6px; }
QFrame#sep { color:#45475a; }
QLabel#statusDot { font-size:14px; font-weight:bold; }
QToolTip { background:#2e2e42; color:#cdd6f4; border:1px solid #45475a; border-radius:4px; padding:4px 8px; font-size:12px; }
"""

# ---------- 线程 ----------

class DropLineEdit(QLineEdit):
    """支持拖拽文件/文件夹的输入框。"""
    path_dropped = Signal(str)

    def __init__(self, parent=None, folder_mode: bool = False):
        super().__init__(parent)
        self._folder_mode = folder_mode
        self.setAcceptDrops(True)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setStyleSheet(
                "QLineEdit { background:#262637; color:#cdd6f4; border:2px solid #89b4fa; "
                "border-radius:6px; padding:7px 10px; }"
            )

    def dragLeaveEvent(self, event):
        self.setStyleSheet("")

    def dropEvent(self, event):
        self.setStyleSheet("")
        for url in event.mimeData().urls():
            path = url.toLocalFile()
            if path:
                if self._folder_mode and not os.path.isdir(path):
                    path = os.path.dirname(path)
                self.setText(path)
                self.path_dropped.emit(path)
                break


class CancelError(Exception):
    """任务被用户取消。"""


class WorkerThread(QThread):
    progress = Signal(object, object)
    finished = Signal(object)
    error_occurred = Signal(str)
    cancelled = Signal()

    def __init__(self, task_fn, parent=None):
        super().__init__(parent)
        self._task_fn = task_fn
        self._cancel = threading.Event()

    def cancel(self):
        """请求取消当前操作。"""
        self._cancel.set()
        self.requestInterruption()

    def is_cancelled(self) -> bool:
        return self._cancel.is_set()

    def run(self):
        def _progress(c, t):
            if self._cancel.is_set():
                raise CancelError()
            self.progress.emit(c, t)

        try:
            result = self._task_fn(_progress)
            if not self._cancel.is_set():
                self.finished.emit(result)
        except CancelError:
            self.cancelled.emit()
        except Exception as e:
            self.error_occurred.emit(str(e))

# ---------- 工具 ----------

def _hsep(): f = QFrame(objectName="sep"); f.setFrameShape(QFrame.Shape.HLine); return f
def _vsep(): f = QFrame(objectName="sep"); f.setFrameShape(QFrame.Shape.VLine); return f
def _hint(t): return QLabel(t, objectName="hintLabel")
def _phint(t): return QLabel(t, objectName="pathHint")


def _resolve_icon_path() -> str | None:
    """应用图标解析，兼容源码运行和 PyInstaller 打包后的路径。

    优先级: assets/icon.ico > assets/icon.png > None (默认图标)
    """
    # PyInstaller 打包后的临时目录
    base = getattr(sys, "_MEIPASS", None)
    if base:
        root = Path(base)
    else:
        root = Path(__file__).resolve().parent.parent  # msecret/ → 项目根

    for name in ("icon.ico", "icon.png"):
        p = root / "assets" / name
        if p.is_file():
            return str(p)
    return None


# ---------- 主窗口 ----------

class MSecretWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("MSecret — 文件加解密工具")
        self.resize(920, 740)
        self.setMinimumSize(820, 680)
        self.setAcceptDrops(True)  # 拖拽支持

        # 设置窗口与应用图标（如果有）
        icon_path = _resolve_icon_path()
        if icon_path:
            app_icon = QPixmap(icon_path)
            QApplication.instance().setWindowIcon(app_icon)
            self.setWindowIcon(app_icon)

        self.private_key_pem: bytes | None = None
        self.private_key_password: str | None = None
        self.public_key_pem: bytes | None = None
        self._dk_map = {m["name"]: k for k, m in disguise.get_methods().items()}
        self._preview_dir = os.path.join(tempfile.gettempdir(), "msecret_preview")
        self._pending_folder_shred: str | None = None
        self._settings = QSettings("MSecret", "MSecret")

        QApplication.instance().aboutToQuit.connect(self._cleanup_preview)
        self._setup_theme()
        self._build_ui()
        self._setup_shortcuts()
        self._restore_settings()
        self._log("MSecret 已启动。")

    # ================================================================
    # 主题 / 设置 / 快捷键
    # ================================================================

    def _setup_theme(self):
        QApplication.setStyle("Fusion")
        p = QApplication.palette()
        for role, color in [
            (QPalette.ColorRole.Window, "#1e1e2e"), (QPalette.ColorRole.WindowText, "#cdd6f4"),
            (QPalette.ColorRole.Base, "#262637"), (QPalette.ColorRole.Text, "#cdd6f4"),
            (QPalette.ColorRole.Button, "#3e3e56"), (QPalette.ColorRole.ButtonText, "#cdd6f4"),
            (QPalette.ColorRole.Highlight, "#89b4fa"), (QPalette.ColorRole.HighlightedText, "#1e1e2e"),
            (QPalette.ColorRole.PlaceholderText, "#6c7086"),
        ]: p.setColor(role, QColor(color))
        QApplication.setPalette(p)

    def _setup_shortcuts(self):
        QShortcut(QKeySequence("Ctrl+O"), self, self._on_browse_file)
        QShortcut(QKeySequence("Ctrl+E"), self, self._on_encrypt_file)
        QShortcut(QKeySequence("Ctrl+D"), self, self._on_decrypt_file)
        QShortcut(QKeySequence("Ctrl+P"), self, self._on_preview_file)

    def _restore_settings(self):
        s = self._settings
        self._f_dis.setCurrentIndex(s.value("disguise_file", 0, int))
        self._f_att.setValue(s.value("attempts_file", 0, int))
        self._d_dis.setCurrentIndex(s.value("disguise_folder", 0, int))
        self._d_att.setValue(s.value("attempts_folder", 0, int))
        geo = s.value("geometry")
        if geo: self.restoreGeometry(geo)

    def _save_settings(self):
        s = self._settings
        s.setValue("disguise_file", self._f_dis.currentIndex())
        s.setValue("attempts_file", self._f_att.value())
        s.setValue("disguise_folder", self._d_dis.currentIndex())
        s.setValue("attempts_folder", self._d_att.value())
        s.setValue("geometry", self.saveGeometry())

    def closeEvent(self, event):
        self._save_settings()
        super().closeEvent(event)

    # ================================================================
    # 拖拽
    # ================================================================

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event):
        for url in event.mimeData().urls():
            path = url.toLocalFile()
            if os.path.isfile(path):
                # 判断当前标签页
                idx = self.findChild(QTabWidget).currentIndex()
                if idx == 4:  # Meta 标签页
                    self._show_meta(path)
                else:
                    self._f_path.setText(path)
                    self._up_file_hint()
                    self._d_src.setText(path)
            elif os.path.isdir(path):
                self._d_src.setText(path)
            self._log(f"拖入: {path}")
            break

    # ================================================================
    # UI 骨架
    # ================================================================

    def _build_ui(self):
        cw = QWidget(); self.setCentralWidget(cw)
        root = QVBoxLayout(cw); root.setContentsMargins(8, 8, 8, 8); root.setSpacing(4)

        top = QWidget(objectName="topArea")
        tl = QVBoxLayout(top); tl.setContentsMargins(0, 0, 0, 0); tl.setSpacing(0)

        banner = QFrame(objectName="banner"); banner.setFixedHeight(44)
        bl = QHBoxLayout(banner); bl.setContentsMargins(16, 0, 16, 0)
        bl.addWidget(QLabel("MSecret", objectName="titleLabel"))
        bl.addWidget(QLabel("文件与文件夹加解密工具", objectName="subtitleLabel"))
        bl.addSpacing(12)
        bl.addWidget(QLabel(f"v{__version__}", objectName="subtitleLabel"))
        bl.addStretch()
        tl.addWidget(banner)

        tabs = QTabWidget()
        tabs.addTab(self._build_key_tab(), "  密钥管理  ")
        tabs.addTab(self._build_file_tab(), "  文件加解密  ")
        tabs.addTab(self._build_folder_tab(), "  文件夹加解密  ")
        tabs.addTab(self._build_text_tab(), "  文本加解密  ")
        tabs.addTab(self._build_meta_tab(), "  图片Meta  ")
        tl.addWidget(tabs)
        root.addWidget(top)

        lg = QGroupBox("日志")
        self._log_text = QPlainTextEdit(); self._log_text.setReadOnly(True)
        self._log_text.setMaximumBlockCount(500); self._log_text.setFixedHeight(90)
        ll = QVBoxLayout(lg); ll.addWidget(self._log_text)
        root.addWidget(lg)

        self._st = QStatusBar(); self._st.showMessage("● 就绪")
        self.setStatusBar(self._st)

    # ================================================================
    # 标签页 1 — 密钥管理
    # ================================================================

    def _build_key_tab(self):
        page = QWidget(); layout = QVBoxLayout(page); layout.setSpacing(8)
        grid = QGridLayout(); grid.setSpacing(8)

        gen = QGroupBox("生成密钥对")
        g1 = QVBoxLayout(gen)
        g1.addWidget(QPushButton("生成 RSA-4096 密钥对", toolTip="生成新的 RSA 密钥对",
            clicked=self._on_generate_keys))
        self._key_info = QLabel("尚未生成或加载密钥")
        self._key_info.setWordWrap(True); self._key_info.setMinimumHeight(32)
        self._key_info.setStyleSheet("color:#9399b2;font-size:11px;")
        g1.addWidget(self._key_info)
        self._key_prog = QProgressBar(); self._key_prog.setRange(0, 0)
        self._key_prog.setVisible(False); self._key_prog.setFixedHeight(6)
        g1.addWidget(self._key_prog); g1.addStretch()
        grid.addWidget(gen, 0, 0)

        save = QGroupBox("保存密钥")
        g2 = QVBoxLayout(save)
        g2.addWidget(QPushButton("保存私钥", toolTip="导出私钥 PEM 文件", clicked=self._on_save_private))
        g2.addWidget(QPushButton("保存公钥", toolTip="导出公钥 PEM 文件", clicked=self._on_save_public))
        g2.addWidget(_hsep()); g2.addWidget(QLabel("私钥保护密码 (可选):"))
        self._key_pwd = QLineEdit(); self._key_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self._key_pwd.setPlaceholderText("留空则不加密私钥")
        g2.addWidget(self._key_pwd); g2.addStretch()
        grid.addWidget(save, 0, 1)

        load = QGroupBox("加载密钥")
        g3 = QVBoxLayout(load)
        g3.addWidget(QPushButton("加载私钥", toolTip="从 PEM 文件加载私钥", clicked=self._on_load_private))
        g3.addWidget(QPushButton("加载公钥", toolTip="从 PEM 文件加载公钥", clicked=self._on_load_public))
        g3.addWidget(_hsep())
        self._key_status = QLabel('<span style="color:#6c7086">○ 私钥</span>  '
                                  '<span style="color:#6c7086">○ 公钥</span>')
        g3.addWidget(self._key_status); g3.addStretch()
        grid.addWidget(load, 0, 2)

        grid.setColumnStretch(0, 1); grid.setColumnStretch(1, 1); grid.setColumnStretch(2, 1)
        layout.addLayout(grid); layout.addStretch()
        return page

    # ================================================================
    # 标签页 2 — 文件加解密
    # ================================================================

    def _build_file_tab(self):
        page = QWidget(); layout = QVBoxLayout(page); layout.setSpacing(4)

        banner = QFrame(objectName="banner"); banner.setFixedHeight(36)
        bl = QHBoxLayout(banner); bl.setContentsMargins(12, 0, 12, 0)
        self._f_mode_pwd = QRadioButton("密码模式"); self._f_mode_pwd.setChecked(True)
        self._f_mode_rsa = QRadioButton("RSA 密钥模式")
        self._f_mode_pwd.toggled.connect(self._on_file_mode_toggle)
        bl.addWidget(self._f_mode_pwd); bl.addWidget(self._f_mode_rsa); bl.addStretch()
        layout.addWidget(banner)

        # 文件路径
        fg = QGroupBox("文件操作")
        fl = QVBoxLayout(fg); fl.setSpacing(4)
        fr = QHBoxLayout()
        self._f_path = DropLineEdit(); self._f_path.setPlaceholderText("选择文件或直接拖入...")
        fr.addWidget(self._f_path, 1)
        fr.addWidget(QPushButton("浏览", clicked=self._on_browse_file))
        fl.addLayout(fr)
        self._f_out = _phint(""); fl.addWidget(self._f_out)
        layout.addWidget(fg)

        # 密码 (仅密码模式显示)
        self._f_pwd_card = QGroupBox("密码设置")
        gl = QVBoxLayout(self._f_pwd_card); gl.setSpacing(4)
        r1 = QHBoxLayout()
        r1.addWidget(QLabel("密码:"))
        self._f_pwd = QLineEdit(); self._f_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self._f_pwd.setPlaceholderText("输入密码"); self._f_pwd.setMinimumWidth(140)
        self._f_pwd.textChanged.connect(lambda: self._up_pw("file"))
        r1.addWidget(self._f_pwd)
        r1.addWidget(QLabel("确认:"))
        self._f_pwd2 = QLineEdit(); self._f_pwd2.setEchoMode(QLineEdit.EchoMode.Password)
        self._f_pwd2.setPlaceholderText("再次输入"); self._f_pwd2.setMinimumWidth(140)
        r1.addWidget(self._f_pwd2)
        self._f_pw_bar = QProgressBar(); self._f_pw_bar.setRange(0, 5)
        self._f_pw_bar.setFixedWidth(70); self._f_pw_bar.setFixedHeight(8); self._f_pw_bar.setTextVisible(False)
        r1.addWidget(self._f_pw_bar)
        self._f_pw_lbl = _hint(""); r1.addWidget(self._f_pw_lbl)
        gl.addLayout(r1)
        layout.addWidget(self._f_pwd_card)

        # 安全 + 伪装 (两种模式通用)
        sec = QGroupBox("安全与伪装设置")
        sl = QVBoxLayout(sec); sl.setSpacing(4)
        r2 = QHBoxLayout()
        r2.addWidget(QLabel("尝试:"))
        self._f_att = QSpinBox(); self._f_att.setRange(0, 255); self._f_att.setMaximumWidth(60)
        self._f_att.setToolTip("0=无限；设 N 则输错 N 次后文件自毁")
        r2.addWidget(self._f_att)
        r2.addWidget(QLabel("伪装:"))
        self._f_dis = QComboBox(); self._f_dis.addItems([m["name"] for m in disguise.get_methods().values()])
        self._f_dis.currentTextChanged.connect(self._on_file_dis_change)
        r2.addWidget(self._f_dis)
        self._f_shred = QCheckBox("擦除原文件")
        self._f_shred.setToolTip("加密成功后用随机数据覆写并删除原始文件")
        r2.addWidget(self._f_shred)
        self._f_integrity = QCheckBox("完整性校验")
        self._f_integrity.setChecked(True)
        self._f_integrity.setToolTip("嵌入 SHA-256 哈希，解密时自动校验文件是否被篡改")
        r2.addWidget(self._f_integrity)
        r2.addStretch()
        sl.addLayout(r2)
        layout.addWidget(sec)

        # 载体 (伪装时显示)
        self._f_carrier_card = QWidget()
        cr2 = QHBoxLayout(self._f_carrier_card); cr2.setContentsMargins(0, 0, 0, 0)
        self._f_carrier = DropLineEdit(); self._f_carrier.setPlaceholderText("载体文件路径...")
        cr2.addWidget(self._f_carrier, 1)
        cr2.addWidget(QPushButton("浏览", clicked=self._on_browse_carrier))
        self._f_carrier_card.setVisible(False)
        layout.addWidget(self._f_carrier_card)

        # 按钮
        br = QHBoxLayout(); br.addStretch()
        br.addWidget(QPushButton("  加 密  ", objectName="encryptBtn", clicked=self._on_encrypt_file))
        br.addWidget(QPushButton("  预 览  ", clicked=self._on_preview_file))
        br.addWidget(QPushButton("  解 密  ", objectName="decryptBtn", clicked=self._on_decrypt_file))
        layout.addLayout(br)

        # 进度条
        pr = QHBoxLayout()
        self._f_prog = QProgressBar(); self._f_prog.setVisible(False)
        pr.addWidget(self._f_prog, 1)
        self._f_prog_lbl = _hint(""); pr.addWidget(self._f_prog_lbl)
        self._f_cancel_btn = QPushButton("取消"); self._f_cancel_btn.setVisible(False)
        self._f_cancel_btn.setStyleSheet("QPushButton{background:#f38ba8;color:#1e1e2e;padding:4px 12px;}")
        self._f_cancel_btn.clicked.connect(self._on_cancel_file)
        pr.addWidget(self._f_cancel_btn)
        layout.addLayout(pr); layout.addStretch()
        return page

    # ================================================================
    # 标签页 3 — 文件夹加解密
    # ================================================================

    def _build_folder_tab(self):
        page = QWidget(); layout = QVBoxLayout(page); layout.setSpacing(4)

        banner = QFrame(objectName="banner"); banner.setFixedHeight(36)
        bl = QHBoxLayout(banner); bl.setContentsMargins(12, 0, 12, 0)
        # 模式互斥组
        _mode_grp = QButtonGroup(self)
        self._d_mode_pwd = QRadioButton("密码模式"); self._d_mode_pwd.setChecked(True)
        self._d_mode_rsa = QRadioButton("RSA 密钥模式")
        _mode_grp.addButton(self._d_mode_pwd); _mode_grp.addButton(self._d_mode_rsa)
        self._d_mode_pwd.toggled.connect(self._on_folder_mode_toggle)
        bl.addWidget(self._d_mode_pwd); bl.addWidget(self._d_mode_rsa); bl.addWidget(_vsep())
        # 打包互斥组 (独立)
        _pack_grp = QButtonGroup(self)
        self._d_pack_per = QRadioButton("逐文件"); self._d_pack_per.setChecked(True)
        self._d_pack_single = QRadioButton("打包为单文件")
        _pack_grp.addButton(self._d_pack_per); _pack_grp.addButton(self._d_pack_single)
        self._d_pack_single.toggled.connect(self._on_pack_toggle)
        bl.addWidget(self._d_pack_per); bl.addWidget(self._d_pack_single); bl.addStretch()
        layout.addWidget(banner)

        # 路径
        pg = QGroupBox("路径设置")
        pl = QVBoxLayout(pg); pl.setSpacing(4)
        sr = QHBoxLayout()
        self._d_src = DropLineEdit(folder_mode=True); self._d_src.setPlaceholderText("源文件夹 (支持拖入)...")
        sr.addWidget(self._d_src, 1)
        self._btn_src_folder = QPushButton("浏览", clicked=self._on_browse_src_folder)
        sr.addWidget(self._btn_src_folder)
        self._btn_src_file = QPushButton("选择文件", clicked=self._on_browse_src_file)
        self._btn_src_file.setVisible(False); sr.addWidget(self._btn_src_file)
        pl.addLayout(sr)
        dr = QHBoxLayout()
        self._d_dst = DropLineEdit(folder_mode=True); self._d_dst.setPlaceholderText("输出文件夹...")
        dr.addWidget(self._d_dst, 1); dr.addWidget(QPushButton("浏览", clicked=self._on_browse_dst_folder))
        pl.addLayout(dr)
        layout.addWidget(pg)

        # 密码 (仅密码模式显示)
        self._d_pwd_card = QGroupBox("密码设置")
        pc = QVBoxLayout(self._d_pwd_card); pc.setSpacing(4)
        r1 = QHBoxLayout()
        r1.addWidget(QLabel("密码:"))
        self._d_pwd = QLineEdit(); self._d_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self._d_pwd.setPlaceholderText("输入密码"); self._d_pwd.setMinimumWidth(140)
        self._d_pwd.textChanged.connect(lambda: self._up_pw("folder"))
        r1.addWidget(self._d_pwd)
        r1.addWidget(QLabel("确认:"))
        self._d_pwd2 = QLineEdit(); self._d_pwd2.setEchoMode(QLineEdit.EchoMode.Password)
        self._d_pwd2.setPlaceholderText("再次输入"); self._d_pwd2.setMinimumWidth(140)
        r1.addWidget(self._d_pwd2)
        self._d_pw_bar = QProgressBar(); self._d_pw_bar.setRange(0, 5)
        self._d_pw_bar.setFixedWidth(70); self._d_pw_bar.setFixedHeight(8); self._d_pw_bar.setTextVisible(False)
        r1.addWidget(self._d_pw_bar)
        self._d_pw_lbl = _hint(""); r1.addWidget(self._d_pw_lbl)
        pc.addLayout(r1)
        layout.addWidget(self._d_pwd_card)

        # 安全 + 伪装 (两种模式通用)
        sec = QGroupBox("安全与伪装设置")
        sl = QVBoxLayout(sec); sl.setSpacing(4)
        r2 = QHBoxLayout()
        r2.addWidget(QLabel("尝试:"))
        self._d_att = QSpinBox(); self._d_att.setRange(0, 255); self._d_att.setMaximumWidth(60)
        r2.addWidget(self._d_att)
        r2.addWidget(QLabel("伪装:"))
        self._d_dis = QComboBox(); self._d_dis.addItems([m["name"] for m in disguise.get_methods().values()])
        self._d_dis.currentTextChanged.connect(self._on_folder_dis_change)
        r2.addWidget(self._d_dis)
        self._d_shred = QCheckBox("擦除原文件")
        r2.addWidget(self._d_shred)
        self._d_integrity = QCheckBox("完整性校验")
        self._d_integrity.setChecked(True)
        r2.addWidget(self._d_integrity)
        r2.addStretch()
        sl.addLayout(r2)
        layout.addWidget(sec)

        # 载体文件 (伪装需要时显示)
        self._d_carrier_card = QWidget()
        cr = QHBoxLayout(self._d_carrier_card); cr.setContentsMargins(0, 0, 0, 0)
        self._d_carrier = DropLineEdit(); self._d_carrier.setPlaceholderText("载体文件路径 (伪装需要)...")
        cr.addWidget(self._d_carrier, 1)
        cr.addWidget(QPushButton("浏览", clicked=self._on_browse_folder_carrier))
        self._d_carrier_card.setVisible(False)
        layout.addWidget(self._d_carrier_card)

        br = QHBoxLayout(); br.addStretch()
        br.addWidget(QPushButton("  加密文件夹  ", objectName="encryptBtn", clicked=self._on_encrypt_folder))
        br.addWidget(QPushButton("  预 览  ", clicked=self._on_preview_folder))
        br.addWidget(QPushButton("  解密文件夹  ", objectName="decryptBtn", clicked=self._on_decrypt_folder))
        layout.addLayout(br)

        pr2 = QHBoxLayout()
        self._d_prog = QProgressBar(); self._d_prog.setVisible(False)
        pr2.addWidget(self._d_prog, 1)
        self._d_prog_lbl = _hint(""); pr2.addWidget(self._d_prog_lbl)
        self._d_cancel_btn = QPushButton("取消"); self._d_cancel_btn.setVisible(False)
        self._d_cancel_btn.setStyleSheet("QPushButton{background:#f38ba8;color:#1e1e2e;padding:4px 12px;}")
        self._d_cancel_btn.clicked.connect(self._on_cancel_folder)
        pr2.addWidget(self._d_cancel_btn)
        layout.addLayout(pr2); layout.addStretch()
        return page

    # ================================================================
    # 标签页 4 — 文本加解密
    # ================================================================

    def _build_text_tab(self):
        page = QWidget(); layout = QVBoxLayout(page); layout.setSpacing(6)

        # 输入
        ig = QGroupBox("输入")
        il = QVBoxLayout(ig)
        self._txt_in = QPlainTextEdit()
        self._txt_in.setPlaceholderText("输入要加密的文本，或粘贴加密文本...")
        self._txt_in.setMaximumBlockCount(0)
        il.addWidget(self._txt_in)
        layout.addWidget(ig)

        # 设置
        sg = QGroupBox("设置")
        sl = QHBoxLayout(sg); sl.addWidget(QLabel("密码:"))
        self._txt_pwd = QLineEdit(); self._txt_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self._txt_pwd.setPlaceholderText("输入密码")
        sl.addWidget(self._txt_pwd, 1)
        self._txt_pw_bar = QProgressBar(); self._txt_pw_bar.setRange(0, 5)
        self._txt_pw_bar.setFixedWidth(80); self._txt_pw_bar.setFixedHeight(8); self._txt_pw_bar.setTextVisible(False)
        sl.addWidget(self._txt_pw_bar)
        self._txt_pw_lbl = _hint(""); sl.addWidget(self._txt_pw_lbl)
        sl.addWidget(QLabel("强度"))
        self._txt_pwd.textChanged.connect(self._up_pw_txt)
        layout.addWidget(sg)

        # 按钮
        br = QHBoxLayout(); br.addStretch()
        self._txt_enc_btn = QPushButton("  加 密  ", objectName="encryptBtn",
            clicked=lambda: self._on_text_crypto(encrypt=True))
        self._txt_dec_btn = QPushButton("  解 密  ", objectName="decryptBtn",
            clicked=lambda: self._on_text_crypto(encrypt=False))
        br.addWidget(self._txt_enc_btn); br.addWidget(self._txt_dec_btn)
        layout.addLayout(br)

        # 输出
        og = QGroupBox("输出")
        ol = QVBoxLayout(og)
        self._txt_out = QPlainTextEdit()
        self._txt_out.setReadOnly(True)
        self._txt_out.setPlaceholderText("加密/解密结果...")
        ol.addWidget(self._txt_out)
        br2 = QHBoxLayout(); br2.addStretch()
        btn_copy = QPushButton("复制结果", clicked=self._on_copy_text)
        br2.addWidget(btn_copy)
        ol.addLayout(br2)
        layout.addWidget(og)
        return page

    def _up_pw_txt(self):
        pw = self._txt_pwd.text(); sc, lb, cl = self._calc_pw(pw)
        self._txt_pw_bar.setValue(sc)
        self._txt_pw_bar.setStyleSheet(f"QProgressBar::chunk {{ background: {cl}; }}")
        self._txt_pw_lbl.setText(lb); self._txt_pw_lbl.setStyleSheet(f"color:{cl};font-size:11px;")

    def _on_copy_text(self):
        QApplication.clipboard().setText(self._txt_out.toPlainText())
        self._log("文本结果已复制到剪贴板")

    def _on_text_crypto(self, encrypt: bool):
        pw = self._txt_pwd.text()
        if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
        text = self._txt_in.toPlainText()
        if not text: return QMessageBox.warning(self, "提示", "请输入文本。")

        try:
            if encrypt:
                # 加密文本 → Base64 输出
                import base64
                # 先写入临时文件再加密
                tmp_src = self._secure_temp_path(".txt")
                tmp_enc = self._secure_temp_path(".mse")
                try:
                    with open(tmp_src, "x", encoding="utf-8") as f: f.write(text)
                    crypto.encrypt_file_password(tmp_src, tmp_enc, pw, compress=True)
                    with open(tmp_enc, "rb") as f: enc_data = f.read()
                finally:
                    for p in [tmp_src, tmp_enc]:
                        self._cleanup_temp_path(p)
                b64 = base64.b64encode(enc_data).decode("ascii")
                self._txt_out.setPlainText(b64)
                self._log(f"[成功] 文本已加密 ({len(text)} → {len(b64)} 字符)")
            else:
                # Base64 → 解密
                import base64
                enc_data = base64.b64decode(text.strip())
                tmp_enc = self._secure_temp_path(".mse")
                tmp_dec = self._secure_temp_path(".txt")
                try:
                    with open(tmp_enc, "xb") as f: f.write(enc_data)
                    crypto.decrypt_file_password(tmp_enc, tmp_dec, pw)
                    with open(tmp_dec, "r", encoding="utf-8") as f: plain = f.read()
                finally:
                    for p in [tmp_enc, tmp_dec]:
                        self._cleanup_temp_path(p)
                self._txt_out.setPlainText(plain)
                self._log(f"[成功] 文本已解密 ({len(text)} → {len(plain)} 字符)")
            self._status("● 完成", "#a6e3a1")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"操作失败:\n{e}")
            self._log(f"[错误] 文本加解密失败: {e}")

    # ================================================================
    # 标签页 5 — 图片 Meta 查看器
    # ================================================================

    def _build_meta_tab(self):
        page = QWidget(); layout = QVBoxLayout(page); layout.setSpacing(6)

        # 提示 + 浏览按钮
        top = QHBoxLayout()
        top.addWidget(QLabel("拖入图片或点击浏览，查看 EXIF / 元数据"))
        top.addStretch()
        btn = QPushButton("浏览图片", clicked=self._on_browse_meta_image)
        top.addWidget(btn)
        layout.addLayout(top)

        # 左右分栏: 图片+LSB | Meta
        split = QSplitter(Qt.Orientation.Horizontal)

        # 左: 图片 + LSB 平面
        left_panel = QWidget()
        ll = QVBoxLayout(left_panel); ll.setContentsMargins(0, 0, 0, 0); ll.setSpacing(4)

        self._meta_img = QLabel("将图片拖入此区域")
        self._meta_img.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._meta_img.setMinimumSize(280, 260)
        self._meta_img.setStyleSheet("color: #6c7086; font-size: 14px; background: #1e1e2e; border: 1px solid #45475a; border-radius: 6px;")
        self._meta_img.setAcceptDrops(True)
        ll.addWidget(self._meta_img, 1)

        self._meta_lsb_img = QLabel("")
        self._meta_lsb_img.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._meta_lsb_img.setMinimumHeight(160)
        self._meta_lsb_img.setStyleSheet("background: #1e1e2e; border: 1px solid #45475a; border-radius: 6px;")
        self._meta_lsb_img.setVisible(False)
        ll.addWidget(self._meta_lsb_img)

        self._meta_lsb_label = QLabel("", objectName="hintLabel")
        self._meta_lsb_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._meta_lsb_label.setVisible(False)
        ll.addWidget(self._meta_lsb_label)

        split.addWidget(left_panel)

        # 右: Meta 信息
        right = QWidget()
        rl = QVBoxLayout(right); rl.setContentsMargins(0, 0, 0, 0)
        rl.addWidget(QLabel("图片元数据", objectName="subtitleLabel"))
        self._meta_text = QPlainTextEdit()
        self._meta_text.setReadOnly(True)
        self._meta_text.setPlaceholderText("选择图片后显示元数据...")
        self._meta_text.setStyleSheet("font-size: 12px;")
        rl.addWidget(self._meta_text)
        split.addWidget(right)

        split.setSizes([400, 400])
        layout.addWidget(split)
        return page

    def _on_browse_meta_image(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "选择图片", "",
            "图片文件 (*.jpg *.jpeg *.png *.gif *.bmp *.webp *.tiff);;所有文件 (*.*)")
        if path: self._show_meta(path)

    def _show_meta(self, path: str):
        """读取图片元数据 — 7源深度时间溯源 + 亚秒 + GPS原子钟 + 时区。"""
        try:
            from PIL import Image, ExifTags, TiffImagePlugin
            import re
            img = Image.open(path)
            info_lines = []
            stat = os.stat(path)
            sources = []  # (label, datetime, reliability(0-7), detail)

            # ---- 1. 文件系统时间 (可靠性 1) ----
            sources.append(("文件创建时间",
                time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stat.st_ctime)),
                1, "文件系统 ctime — 可能是下载/复制到此设备的时间"))

            # ---- 2-3. EXIF 时间 + 亚秒 + 时区 ----
            exif = img.getexif()
            exif_raw = {}  # tag_id → value mapping for all tags
            subsec_orig = ""
            subsec_digi = ""
            offset_orig = ""
            offset_digi = ""

            if exif:
                for tag_id, value in exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, "")
                    exif_raw[tag_name] = value
                    # 亚秒精度
                    if tag_id == 0x9291:  # SubsecTimeOriginal
                        if isinstance(value, str): subsec_orig = value
                        elif isinstance(value, bytes):
                            try: subsec_orig = value.decode("ascii").rstrip("\x00")
                            except: pass
                    elif tag_id == 0x9292:  # SubsecTimeDigitized
                        if isinstance(value, str): subsec_digi = value
                        elif isinstance(value, bytes):
                            try: subsec_digi = value.decode("ascii").rstrip("\x00")
                            except: pass
                    # 时区偏移 (EXIF 2.31+)
                    if tag_id == 0x9010:  # OffsetTimeOriginal
                        try: offset_orig = str(value).rstrip("\x00")
                        except: pass
                    elif tag_id == 0x9011:  # OffsetTimeDigitized
                        try: offset_digi = str(value).rstrip("\x00")
                        except: pass

            # 构建完整 EXIF 时间字符串
            dt_orig = exif_raw.get("DateTimeOriginal", "")
            dt_digi = exif_raw.get("DateTimeDigitized", "")
            dt_mod = exif_raw.get("DateTime", "")

            if dt_orig:
                full_time = str(dt_orig)
                if subsec_orig: full_time += f".{subsec_orig}"
                if offset_orig: full_time += f" {offset_orig}"
                sources.append(("EXIF 拍摄时间", full_time, 6,
                    "相机快门触发时刻（传感器硬件时间戳）" +
                    (f"，亚秒精度" if subsec_orig else "") +
                    (f"，带时区" if offset_orig else "")))

            if dt_digi:
                full_time = str(dt_digi)
                if subsec_digi: full_time += f".{subsec_digi}"
                if offset_digi: full_time += f" {offset_digi}"
                sources.append(("EXIF 数字化时间", full_time, 5,
                    "影像数字化存储时刻"))

            if dt_mod:
                sources.append(("EXIF 最后修改", str(dt_mod), 3,
                    "图像最后一次被软件处理的时间"))

            # ---- 4. GPS 卫星原子钟时间 (可靠性 7 — 最高) ----
            gps = exif.get_ifd(ExifTags.IFD.GPSInfo) if exif else {}
            gps_date = gps.get(29, "") if gps else ""  # GPSDateStamp
            gps_time_tuple = gps.get(7) if gps else None  # GPSTimeStamp

            gps_full = ""
            if gps_date and gps_time_tuple:
                try:
                    h = gps_time_tuple[0][0] / max(gps_time_tuple[0][1], 1)
                    m = gps_time_tuple[1][0] / max(gps_time_tuple[1][1], 1)
                    s = gps_time_tuple[2][0] / max(gps_time_tuple[2][1], 1)
                    gps_full = f"{gps_date} {int(h):02d}:{int(m):02d}:{s:.3f} UTC"
                    sources.append(("GPS 卫星原子钟时间", gps_full, 7,
                        "GPS 卫星铷/铯原子钟 (±30纳秒) ★★★★★★★"))
                except: pass

            # ---- 5. XMP 元数据 ----
            xmp_data = img.info.get("xmp") or img.info.get("xml")
            if xmp_data and isinstance(xmp_data, (str, bytes)):
                if isinstance(xmp_data, bytes):
                    try: xmp_data = xmp_data.decode("utf-8", errors="replace")
                    except: pass
                for pat, label in [
                    (r'xmp:CreateDate\s*=\s*"([^"]+)"', "XMP 创建日期"),
                    (r'dc:date\s*=\s*"([^"]+)"', "XMP Dublin Core 日期"),
                    (r'xmp:MetadataDate\s*=\s*"([^"]+)"', "XMP 元数据修改日期"),
                ]:
                    m = re.search(pat, str(xmp_data))
                    if m:
                        sources.append((label, m.group(1), 3, "XMP 嵌入元数据"))

            # ---- 6. PNG tIME ----
            if img.format == "PNG":
                png_t = img.info.get("Creation Time")
                if png_t:
                    sources.append(("PNG 创建时间", str(png_t), 4, "PNG tIME 块"))

            # ---- 7. HEIC QuickTime ----
            if img.format in ("HEIC", "HEIF"):
                qt_t = img.info.get("quicktime") or img.info.get("creation_time")
                if qt_t:
                    sources.append(("QuickTime 创建", str(qt_t), 4, "HEIC 容器"))

            # ---- 最佳估计 ----
            best = max(sources, key=lambda s: s[2]) if sources else None
            if best and best[2] >= 3:
                info_lines.append(f"★ 最佳估计创建时间: {best[1]}")
                info_lines.append(f"   来源: {best[0]} (可靠性 {best[2]}/7)")
                if best[2] >= 6:
                    info_lines.append("   ✓ 高置信度 — 此为照片实际拍摄时间")
                info_lines.append("")

            # ---- 基本信息 ----
            info_lines.append(f"文件名: {os.path.basename(path)}")
            info_lines.append(f"文件大小: {os.path.getsize(path):,} 字节")
            info_lines.append(f"格式: {img.format}  |  模式: {img.mode}")
            info_lines.append(f"尺寸: {img.width} × {img.height} 像素")
            dpi = img.info.get('dpi', None)
            info_lines.append(f"DPI: {dpi if dpi else '未知'}")
            info_lines.append("")

            # ---- 完整时间溯源 ----
            info_lines.append("──── 时间溯源 (★ 越多越可靠，最高7星) ────")
            for label, val, rel, note in sources:
                stars = "★" * rel + "☆" * max(0, 7 - rel)
                info_lines.append(f"  [{stars}] {label}")
                info_lines.append(f"         {val}")
                info_lines.append(f"         {note}")
            info_lines.append("")

            # ---- EXIF 详情 ----
            if exif:
                info_lines.append("──── EXIF 全部标签 ────")
                for tag_id, value in exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, f"0x{tag_id:04X}")
                    if tag_name in ("MakerNote", "PrintImageMatching", "SceneType"):
                        value = f"<{len(value)} 字节>"
                    elif isinstance(value, bytes):
                        try: value = value.decode("ascii", errors="replace").rstrip("\x00")
                        except: value = f"<{len(value)} 字节>"
                    elif isinstance(value, tuple) and len(value) == 2 and all(isinstance(v, int) for v in value):
                        if value[1] != 0:
                            value = f"{value[0]}/{value[1]} ({value[0]/value[1]:.4f})"
                    info_lines.append(f"  {tag_name}: {value}")

                # GPS 详情
                if gps:
                    info_lines.append("")
                    info_lines.append("──── GPS 详情 ────")
                    for key, val in gps.items():
                        tag = ExifTags.GPSTAGS.get(key, f"Tag{key}")
                        if isinstance(val, tuple) and len(val) == 2:
                            if val[1] != 0:
                                val = f"{val[0]}/{val[1]} = {val[0]/val[1]:.8f}"
                        info_lines.append(f"  {tag}: {val}")
            else:
                info_lines.append("(无 EXIF 数据)")

            # ---- 其他 ----
            other = {k: v for k, v in img.info.items()
                     if k not in ("exif", "dpi", "icc_profile", "xmp", "xml")}
            if other:
                info_lines.append("")
                info_lines.append("──── 其他 ────")
                for k, v in other.items():
                    info_lines.append(f"  {k}: {v}")

            # ---- LSB 隐写检测 (增强版) ----
            if img.mode in ("RGB", "RGBA", "L"):
                info_lines.append("")
                info_lines.append("──── LSB 隐写检测 ────")
                try:
                    rgb = img.convert("RGB")
                    px = list(rgb.getdata())
                    total = len(px)
                    w, h = rgb.size
                    lsb_r = [p[0] & 1 for p in px]
                    lsb_g = [p[1] & 1 for p in px]
                    lsb_b = [p[2] & 1 for p in px]

                    # --- 全局 Chi² ---
                    def chi2(o0, o1):
                        e = (o0 + o1) / 2
                        return (o0 - e) ** 2 / e + (o1 - e) ** 2 / e if e > 0 else 0

                    r0, g0, b0 = lsb_r.count(0), lsb_g.count(0), lsb_b.count(0)
                    chi2_g = (chi2(r0, total - r0) + chi2(g0, total - g0) + chi2(b0, total - b0)) / 3
                    r_bias = abs(r0 / total - 0.5) * 100
                    g_bias = abs(g0 / total - 0.5) * 100
                    b_bias = abs(b0 / total - 0.5) * 100
                    max_bias = max(r_bias, g_bias, b_bias)

                    # --- 分块 Chi² (检测局部隐写) ---
                    block_size = 256  # 256x256 blocks
                    n_blocks = 0
                    block_chi2s = []
                    for by in range(0, h, block_size):
                        for bx in range(0, w, block_size):
                            # 采样 block
                            r0b, r1b = 0, 0
                            cnt = 0
                            for y in range(by, min(by + block_size, h)):
                                for x in range(bx, min(bx + block_size, w)):
                                    idx = y * w + x
                                    if lsb_r[idx] == 0: r0b += 1
                                    else: r1b += 1
                                    cnt += 1
                            if cnt >= 1024:  # 足够大的块
                                block_chi2s.append(chi2(r0b, r1b))
                                n_blocks += 1

                    block_chi2_avg = sum(block_chi2s) / len(block_chi2s) if block_chi2s else 0
                    block_chi2_max = max(block_chi2s) if block_chi2s else 0
                    suspicious_blocks = sum(1 for c in block_chi2s if c > 10)

                    # --- Sample Pair 容量估计 ---
                    # Pair: pixels differing only in LSB
                    pairs = 0
                    bits_flipped = 0
                    for i in range(0, total - 1, 2):
                        if (px[i][0] >> 1) == (px[i+1][0] >> 1):  # same high bits
                            pairs += 1
                            if (px[i][0] & 1) != (px[i+1][0] & 1):
                                bits_flipped += 1
                    sp_ratio = bits_flipped / max(pairs, 1)
                    estimated_capacity = total * sp_ratio / 8  # bytes

                    # --- 综合风险评分 (0-100) ---
                    risk = 0
                    if chi2_g > 3.84: risk += min(20, chi2_g * 3)
                    if max_bias > 2: risk += min(15, max_bias * 5)
                    if suspicious_blocks > 0: risk += min(30, suspicious_blocks * 10)
                    if sp_ratio > 0.55: risk += min(25, (sp_ratio - 0.5) * 200)
                    risk = min(100, risk)

                    # 风险等级
                    if risk < 15: level = "✓ 安全"
                    elif risk < 35: level = "⚠ 轻微可疑"
                    elif risk < 60: level = "⚠ 可疑"
                    else: level = "✗ 高危险"

                    info_lines.append(f"  图片尺寸: {w}×{h}  |  像素总数: {total:,}")
                    info_lines.append(f"  分块数: {n_blocks} (各 {block_size}×{block_size})")
                    info_lines.append("")
                    info_lines.append(f"  ── 全局 LSB 统计 ──")
                    info_lines.append(f"  LSB 偏差: R {r_bias:.2f}%  G {g_bias:.2f}%  B {b_bias:.2f}%")
                    info_lines.append(f"  全局 Chi²: {chi2_g:.2f}  (<3.84 正常)")
                    info_lines.append("")
                    info_lines.append(f"  ── 分块扫描 ──")
                    info_lines.append(f"  平均 Chi²: {block_chi2_avg:.2f}")
                    info_lines.append(f"  最大 Chi²: {block_chi2_max:.2f}")
                    info_lines.append(f"  可疑分块: {suspicious_blocks}/{n_blocks} (Chi²>10)")
                    info_lines.append("")
                    info_lines.append(f"  ── Sample Pair 分析 ──")
                    info_lines.append(f"  SP 比率: {sp_ratio:.4f}  (0.50=自然, >0.55=异常)")
                    info_lines.append(f"  估计隐藏容量: {estimated_capacity:,.0f} 字节 ({estimated_capacity/total*100:.1f}% 像素)")
                    info_lines.append("")
                    info_lines.append(f"  ── 综合风险评分: {risk:.0f}/100  [{level}] ──")

                    # --- LSB 平面图 (缩略) ---
                    try:
                        lsb_plane = Image.new("L", (w, h))
                        lsb_data = bytes((lsb_r[i] | (lsb_g[i] << 1) | (lsb_b[i] << 2)) * 85
                                        for i in range(total))
                        lsb_plane.putdata(list(lsb_data))
                        lsb_thumb = lsb_plane.copy()
                        lsb_thumb.thumbnail((400, 300))
                        from PIL.ImageQt import ImageQt
                        qimg2 = ImageQt(lsb_thumb)
                        pix2 = QPixmap.fromImage(qimg2)
                        self._meta_lsb_img.setPixmap(pix2)
                        self._meta_lsb_img.setScaledContents(True)
                        self._meta_lsb_img.setVisible(True)
                        self._meta_lsb_label.setText("▼ LSB 平面 (R+G+B 通道叠加)")
                        self._meta_lsb_label.setVisible(True)
                    except Exception:
                        self._meta_lsb_img.setVisible(False)
                        self._meta_lsb_label.setVisible(False)

                except Exception as e:
                    info_lines.append(f"  分析失败: {e}")
                    self._meta_lsb_img.setVisible(False)
                    self._meta_lsb_label.setVisible(False)
            else:
                self._meta_lsb_img.setVisible(False)
                self._meta_lsb_label.setVisible(False)

            self._meta_text.setPlainText("\n".join(info_lines))

            # 显示缩略图
            thumb = img.copy()
            thumb.thumbnail((600, 450))
            from PIL.ImageQt import ImageQt
            qimg = ImageQt(thumb)
            pix = QPixmap.fromImage(qimg)
            self._meta_img.setPixmap(pix)
            self._meta_img.setScaledContents(True)
            self._meta_img.setAlignment(Qt.AlignmentFlag.AlignCenter)

            self._log(f"已加载图片: {os.path.basename(path)}")
        except Exception as e:
            self._meta_text.setPlainText(f"读取失败:\n{e}")
            self._log(f"[错误] 图片加载失败: {e}")

    # ================================================================
    # 通用方法
    # ================================================================

    def _calc_pw(self, pw):  # → (score, label, color)
        if not pw: return 0, "", "#3e3e56"
        s = sum([len(pw) >= 8, len(pw) >= 14,
            any(c.islower() for c in pw) and any(c.isupper() for c in pw),
            any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)])
        colors = ["", "#f38ba8", "#fab387", "#f9e2af", "#a6e3a1", "#89b4fa"]
        labels = ["", "弱", "较弱", "中等", "较强", "强"]
        x = min(s, 5); return x, labels[x], colors[x]

    def _up_pw(self, t):
        if t == "file": pw, bar, lbl = self._f_pwd.text(), self._f_pw_bar, self._f_pw_lbl
        else: pw, bar, lbl = self._d_pwd.text(), self._d_pw_bar, self._d_pw_lbl
        sc, lb, cl = self._calc_pw(pw)
        bar.setValue(sc); bar.setStyleSheet(f"QProgressBar::chunk {{ background: {cl}; }}")
        lbl.setText(lb); lbl.setStyleSheet(f"color:{cl};font-size:11px;")

    def _check_pwds(self, pwd, pwd2, what="file"):
        """检查密码: 非空 + 两次一致。返回 (True, pwd) 或 (False, None)。"""
        if not pwd:
            QMessageBox.warning(self, "提示", "请输入密码。"); return False, None
        if pwd != pwd2:
            QMessageBox.warning(self, "提示", "两次密码不一致。"); return False, None
        return True, pwd

    def _shred_original(self, path: str):
        """安全擦除原文件。"""
        try:
            sz = os.path.getsize(path)
            for _ in range(3):
                with open(path, "wb") as f: f.write(os.urandom(sz))
            os.remove(path)
            self._log(f"原文件已安全删除: {os.path.basename(path)}")
        except OSError as e:
            self._log(f"[警告] 删除原文件失败: {e}")

    def _log(self, msg: str):
        self._log_text.appendPlainText(f"{time.strftime('%H:%M:%S')}  {msg}")

    def _status(self, text: str, color: str = "#cdd6f4"):
        self._st.showMessage(text)
        self._st.setStyleSheet(f"QStatusBar{{background:#2e2e42;color:{color};border-top:1px solid #45475a;font-weight:bold;}}")
        if color != "#cdd6f4":
            # 成功(绿)停留2.5s，错误(红)停留4s以增强视觉提醒
            timeout = 4000 if color == "#f38ba8" else 2500
            QTimer.singleShot(timeout, lambda: self._st.setStyleSheet(
                "QStatusBar{background:#2e2e42;color:#cdd6f4;border-top:1px solid #45475a;}"))

    def _cleanup_preview(self):
        if os.path.isdir(self._preview_dir):
            for fn in os.listdir(self._preview_dir):
                fp = os.path.join(self._preview_dir, fn)
                try:
                    sz = os.path.getsize(fp)
                    for _ in range(2): open(fp, "wb").write(os.urandom(sz))
                    os.remove(fp)
                except OSError: pass
            shutil.rmtree(self._preview_dir, ignore_errors=True)

    def _secure_temp_path(self, suffix: str) -> str:
        temp_dir = tempfile.mkdtemp(prefix="msecret_")
        return os.path.join(temp_dir, "payload" + suffix)

    def _cleanup_temp_path(self, path: str | None):
        if not path:
            return
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass
        try:
            os.rmdir(os.path.dirname(path))
        except OSError:
            pass

    def _preview_open(self, data: bytes, name: str):
        os.makedirs(self._preview_dir, exist_ok=True)
        for sfx in [".mse", ".txt", ".png", ".zip", ".jpg"]:
            if name.endswith(sfx): name = name[:-len(sfx)]; break
        tmp_path = os.path.join(self._preview_dir, name)
        with open(tmp_path, "wb") as f: f.write(data)
        # 在文件管理器中打开并选中文件
        if os.name == "nt":
            subprocess.Popen(["explorer", "/select,", tmp_path], shell=True)
        else:
            is_mac = hasattr(os, "uname") and os.uname().sysname == "Darwin"
            subprocess.Popen(["open", "-R", tmp_path] if is_mac
                             else ["xdg-open", os.path.dirname(tmp_path)])

    def _decrypt_folder_single_payload(self, src, dst, pwd_mode, pwd, priv_pem, cb):
        tmp = None
        raw_src = src
        if not self._is_raw_msecret_file(src):
            tmp = self._secure_temp_path(".mse")
            self._emit_task_stage(cb, "正在提取伪装载荷...", 0, 0)
            disguise.extract_to_file(
                src, tmp,
                lambda c, t: self._emit_task_stage(cb, "正在提取伪装载荷...", c, t),
            )
            raw_src = tmp
        self._emit_task_stage(
            cb,
            "正在派生密钥..." if pwd_mode else "正在解锁私钥...",
            0,
            0,
        )
        try:
            if pwd_mode:
                crypto.decrypt_folder_from_file_password(raw_src, dst, pwd, cb)
            else:
                crypto.decrypt_folder_from_file_rsa(raw_src, dst, priv_pem, self.private_key_password, cb)
        finally:
            self._cleanup_temp_path(tmp)

    def _decrypt_disguised_file_to_path(
        self, src, dst, pwd_mode, password, private_key_pem,
        progress_callback=None, stage_callback=None, private_key_loaded=None,
    ):
        tmp = self._secure_temp_path(".mse")
        try:
            self._emit_task_stage(stage_callback, "正在提取伪装载荷...", 0, 0)
            disguise.extract_to_file(
                src, tmp,
                lambda c, t: self._emit_task_stage(stage_callback, "正在提取伪装载荷...", c, t),
            )
            self._emit_task_stage(
                stage_callback,
                "正在派生密钥..." if pwd_mode else "正在解锁私钥...",
                0,
                0,
            )
            if pwd_mode:
                crypto.decrypt_file_password(tmp, dst, password, progress_callback)
            else:
                if private_key_loaded is not None:
                    crypto.decrypt_file_rsa_loaded(tmp, dst, private_key_loaded, progress_callback)
                else:
                    crypto.decrypt_file_rsa(tmp, dst, private_key_pem, self.private_key_password, progress_callback)
        finally:
            self._cleanup_temp_path(tmp)

    def _decrypt_file_to_path(
        self, src, dst, pwd_mode, password, private_key_pem,
        progress_callback=None, stage_callback=None, private_key_loaded=None,
    ):
        os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
        if self._is_raw_msecret_file(src):
            self._emit_task_stage(
                stage_callback,
                "正在派生密钥..." if pwd_mode else "正在解锁私钥...",
                0,
                0,
            )
            if pwd_mode:
                crypto.decrypt_file_password(src, dst, password, progress_callback)
            else:
                if private_key_loaded is not None:
                    crypto.decrypt_file_rsa_loaded(src, dst, private_key_loaded, progress_callback)
                else:
                    crypto.decrypt_file_rsa(src, dst, private_key_pem, self.private_key_password, progress_callback)
        else:
            self._decrypt_disguised_file_to_path(
                src, dst, pwd_mode, password, private_key_pem,
                progress_callback, stage_callback, private_key_loaded,
            )

    def _is_raw_msecret_file(self, path: str) -> bool:
        try:
            with open(path, "rb") as f:
                header = f.read(6)
            return header[:4] == b"MSCR" and header[4:6] != b"_E"
        except OSError:
            return False

    # ================================================================
    # 密钥事件
    # ================================================================

    def _on_generate_keys(self):
        self._status("● 正在生成密钥对...", "#89b4fa")
        self._key_prog.setVisible(True); self._key_prog.setRange(0, 0)

        class GT(QThread):
            done = Signal(object, object); fail = Signal(str)
            def run(self):
                try:
                    priv, pub = key_manager.generate_key_pair()
                    self.done.emit(key_manager.serialize_private_key(priv),
                                   key_manager.serialize_public_key(pub))
                except Exception as e: self.fail.emit(str(e))

        self._gt = GT()
        self._gt.done.connect(self._on_keys_done)
        self._gt.fail.connect(lambda e: self._log(f"[错误] 密钥生成失败: {e}"))
        self._gt.finished.connect(lambda: (
            self._key_prog.setVisible(False), self._key_prog.setRange(0, 100), self._status("● 就绪")))
        self._gt.start()

    def _on_keys_done(self, priv_pem, pub_pem):
        self.private_key_pem = priv_pem; self.public_key_pem = pub_pem
        self.private_key_password = None
        fp = hex(key_manager.load_public_key(pub_pem).public_numbers().n)[2:41]
        self._key_info.setText(f"RSA-4096 已生成\n指纹: {fp}...")
        self._update_key_status(); self._log("[成功] RSA-4096 密钥对已生成。")

    def _update_key_status(self):
        priv = '<span style="color:#a6e3a1">● 私钥</span>' if self.private_key_pem else '<span style="color:#6c7086">○ 私钥</span>'
        pub = '<span style="color:#a6e3a1">● 公钥</span>' if self.public_key_pem else '<span style="color:#6c7086">○ 公钥</span>'
        self._key_status.setText(f"{priv}  {pub}")

    def _on_save_private(self):
        if not self.private_key_pem: return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")
        path, _ = QFileDialog.getSaveFileName(self, "保存私钥", "", "PEM (*.pem);;All (*.*)")
        if not path: return
        try:
            pwd = self._key_pwd.text() or None
            pem = key_manager.serialize_private_key(
                key_manager.load_private_key(self.private_key_pem), pwd) if pwd else self.private_key_pem
            with open(path, "wb") as f: f.write(pem)
            self._log(f"[成功] 私钥已保存: {os.path.basename(path)}")
        except Exception as e: QMessageBox.critical(self, "错误", f"保存失败:\n{e}")

    def _on_save_public(self):
        if not self.public_key_pem: return QMessageBox.warning(self, "提示", "请先生成或加载公钥。")
        path, _ = QFileDialog.getSaveFileName(self, "保存公钥", "", "PEM (*.pem);;All (*.*)")
        if not path: return
        with open(path, "wb") as f: f.write(self.public_key_pem)
        self._log(f"[成功] 公钥已保存: {os.path.basename(path)}")

    def _on_load_private(self):
        path, _ = QFileDialog.getOpenFileName(self, "加载私钥", "", "PEM (*.pem);;All (*.*)")
        if not path: return
        try:
            with open(path, "rb") as f: pem = f.read()
            try:
                key_manager.load_private_key(pem)
                self.private_key_pem = pem
                self.private_key_password = None
            except Exception:
                pwd, ok = QInputDialog.getText(self, "输入密码", "私钥受密码保护:", QLineEdit.EchoMode.Password)
                if not ok or not pwd: return
                key_manager.load_private_key(pem, pwd)
                self.private_key_pem = pem
                self.private_key_password = pwd
            self._update_key_status(); self._log(f"[成功] 私钥已加载: {os.path.basename(path)}")
        except Exception as e: QMessageBox.critical(self, "错误", f"加载失败:\n{e}")

    def _on_load_public(self):
        path, _ = QFileDialog.getOpenFileName(self, "加载公钥", "", "PEM (*.pem);;All (*.*)")
        if not path: return
        try:
            with open(path, "rb") as f: pem = f.read()
            pub = key_manager.load_public_key(pem); self.public_key_pem = pem
            self._key_info.setText(f"已加载公钥\n指纹: {hex(pub.public_numbers().n)[2:41]}...")
            self._update_key_status(); self._log(f"[成功] 公钥已加载: {os.path.basename(path)}")
        except Exception as e: QMessageBox.critical(self, "错误", f"加载失败:\n{e}")

    # ================================================================
    # 文件事件
    # ================================================================

    def _on_file_mode_toggle(self):
        self._f_pwd_card.setVisible(self._f_mode_pwd.isChecked())

    def _on_browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择文件")
        if path: self._f_path.setText(path); self._up_file_hint()

    def _up_file_hint(self):
        p = self._f_path.text()
        if not p: self._f_out.setText(""); return
        dk = self._dk_map.get(self._f_dis.currentText(), "none")
        sfx = disguise.get_methods().get(dk, {}).get("suffix", ".mse") or ".dat"
        if p.endswith(sfx) or p.endswith(".mse"):
            # 安全获取最后一个点的位置，兼容无后缀文件
            dot = p.rfind(".")
            if dot >= 0:
                self._f_out.setText(f"→ 解密输出: {p[:dot]}")
            else:
                self._f_out.setText(f"→ 解密输出: {p}_decrypted")
        else:
            self._f_out.setText(f"→ 加密输出: {p}{sfx}")

    def _on_file_dis_change(self, name: str):
        dk = self._dk_map.get(name, "none")
        m = disguise.get_methods().get(dk, {})
        self._f_carrier_card.setVisible(m.get("needs_carrier", False))
        self._up_file_hint()

    def _on_browse_carrier(self):
        dk = self._dk_map.get(self._f_dis.currentText(), "none")
        flt = "ZIP (*.zip *.docx *.xlsx);;All (*.*)" if dk == "zip_comment" else "All (*.*)"
        path, _ = QFileDialog.getOpenFileName(self, "选择载体", "", flt)
        if path: self._f_carrier.setText(path)

    def _on_encrypt_file(self):
        """异步加密单文件：耗时 I/O 移入 WorkerThread，避免 UI 冻结。"""
        p = self._f_path.text()
        if not p: return QMessageBox.warning(self, "提示", "请先选择文件。")
        pwd_mode = self._f_mode_pwd.isChecked(); max_att = self._f_att.value()
        dk = self._dk_map.get(self._f_dis.currentText(), "none")
        m = disguise.get_methods().get(dk, {}); sfx = m.get("suffix", ".mse") or ".dat"
        carrier = self._f_carrier.text() if m.get("needs_carrier") else None

        if m.get("needs_carrier") and not carrier:
            return QMessageBox.warning(self, "提示", "该伪装方式需要载体文件。")

        # 主线程读取所有 UI 值
        if pwd_mode:
            ok, pw = self._check_pwds(self._f_pwd.text(), self._f_pwd2.text())
            if not ok: return
            pub_pem = None
        else:
            if not self.public_key_pem:
                return QMessageBox.warning(self, "提示", "请先生成或加载公钥。")
            pw = ""
            pub_pem = self.public_key_pem

        out = (carrier + sfx) if carrier else p + sfx
        shred = self._f_shred.isChecked()
        m_name = m["name"]; embed = m.get("embed")

        self._status("● 正在加密...", "#89b4fa")
        self._show_file_progress(True)

        def _task(cb):
            tmp = out if dk == "none" else self._secure_temp_path(".mse")
            try:
                if pwd_mode:
                    crypto.encrypt_file_password_to_file(p, tmp, pw, max_att, compress=True, progress_callback=cb)
                else:
                    crypto.encrypt_file_rsa_to_file(p, tmp, pub_pem, max_att, compress=True, progress_callback=cb)
                if dk != "none":
                    disguise.embed_file(dk, tmp, carrier, out)
            finally:
                if dk != "none":
                    self._cleanup_temp_path(tmp)
            return (p, out, m_name, shred)

        self._worker = WorkerThread(_task)
        self._worker.progress.connect(self._on_file_progress)
        self._worker.finished.connect(self._on_encrypt_file_done)
        self._worker.error_occurred.connect(self._on_file_error)
        self._worker.cancelled.connect(self._on_file_cancelled)
        self._worker.start()

    def _on_encrypt_file_done(self, result):
        p, out, m_name, shred = result
        self._show_file_progress(False)
        self._log(f"[成功] 加密: {os.path.basename(p)} → {os.path.basename(out)} [{m_name}]")
        self._status("● 加密完成", "#a6e3a1")
        if shred: self._shred_original(p)

    def _on_decrypt_file(self):
        """异步解密单文件：耗时 I/O 移入 WorkerThread，显示进度条。"""
        p = self._f_path.text()
        if not p: return QMessageBox.warning(self, "提示", "请先选择文件。")
        pwd_mode = self._f_mode_pwd.isChecked()
        out = os.path.splitext(p)[0]

        # 防御：重命名后无后缀的文件 → 输出==输入时自动追加 _decrypted
        if os.path.normpath(out) == os.path.normpath(p):
            out = p + "_decrypted"
            self._log(f"[提示] 文件无识别后缀，解密输出改名: {os.path.basename(out)}")

        if pwd_mode:
            pw = self._f_pwd.text()
            if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
        else:
            if not self.private_key_pem:
                return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")

        # 捕获非 UI 属性（线程安全）
        priv_pem = self.private_key_pem
        priv_pwd = self.private_key_password

        self._status("● 正在解密...", "#89b4fa")
        self._show_file_progress(True)

        def _task(cb):
            try:
                self._decrypt_file_to_path(p, out, pwd_mode,
                    pw if pwd_mode else None,
                    priv_pem,
                    progress_callback=cb,
                    private_key_loaded=None)
                return ("ok", p, out)
            except crypto.AttemptsExhaustedError as e:
                return ("exhausted", p, str(e))

        self._worker = WorkerThread(_task)
        self._worker.progress.connect(self._on_file_progress)
        self._worker.finished.connect(self._on_decrypt_file_done)
        self._worker.error_occurred.connect(self._on_file_error)
        self._worker.cancelled.connect(self._on_file_cancelled)
        self._worker.start()

    def _on_decrypt_file_done(self, result):
        self._show_file_progress(False)
        status, *args = result
        if status == "ok":
            p, out = args
            self._log(f"[成功] 解密: {os.path.basename(p)} → {os.path.basename(out)}")
            self._status("● 解密完成", "#a6e3a1")
        elif status == "exhausted":
            p, msg = args
            self._log(f"[错误] 文件自毁: {p}")
            self._status("● 文件已销毁", "#f38ba8")
            QMessageBox.critical(self, "文件已销毁", f"解密尝试次数已耗尽!\n\n{msg}")

    # ---------- 文件标签页进度 / 取消 ----------

    def _show_file_progress(self, visible: bool):
        """显示或隐藏文件标签页的进度条及取消按钮。"""
        self._f_prog.setVisible(visible)
        self._f_prog.setValue(0)
        self._f_prog_lbl.setText("")
        self._f_cancel_btn.setVisible(visible)

    def _on_file_error(self, msg: str):
        """文件操作出错。"""
        self._show_file_progress(False)
        QMessageBox.critical(self, "错误", f"操作失败:\n{msg}")
        self._log(f"[错误] {msg}")
        self._status("● 操作失败", "#f38ba8")

    def _on_file_cancelled(self):
        """文件操作被用户取消。"""
        self._show_file_progress(False)
        self._log("[取消] 文件操作已被用户取消。")
        self._status("● 已取消", "#fab387")

    def _on_cancel_file(self):
        """取消当前文件标签页的后台任务。"""
        if hasattr(self, "_worker") and self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self._f_prog_lbl.setText("正在取消...")

    def _on_cancel_folder(self):
        """取消当前文件夹标签页的后台任务。"""
        if hasattr(self, "_worker") and self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self._d_prog_lbl.setText("正在取消...")

    def _on_preview_file(self):
        """异步预览单文件 — 避免主线程阻塞。"""
        p = self._f_path.text()
        if not p:
            return QMessageBox.warning(self, "提示", "请先选择文件。")
        pwd_mode = self._f_mode_pwd.isChecked()

        # ---- 主线程：提前读取所有 UI 控件值，绝不传入子线程 ----
        if pwd_mode:
            pw = self._f_pwd.text()
            if not pw:
                return QMessageBox.warning(self, "提示", "请输入密码。")
        else:
            if not self.private_key_pem:
                return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")

        # 捕获非 UI 属性（Python 对象，线程安全）
        priv_pem = self.private_key_pem
        priv_pwd = self.private_key_password
        fname = os.path.basename(p)

        self._status("● 正在解密以供预览...", "#89b4fa")

        # ---- 后台任务：耗时 I/O 与解密全部移入子线程 ----
        def _task(cb):
            try:
                enc = disguise.auto_detect(p)
                if pwd_mode:
                    pt = crypto.decrypt_bytes_password(enc, pw)
                else:
                    pt = crypto.decrypt_bytes_rsa(enc, priv_pem, priv_pwd)  # type: ignore[arg-type]
                cb(1, 1)
                # 返回状态标记 + 数据，用于在主线程安全处理
                return ("ok", pt, fname)
            except crypto.AttemptsExhaustedError as e:
                return ("exhausted", str(e), fname)

        self._worker = WorkerThread(_task)
        self._worker.finished.connect(self._on_preview_file_done)
        self._worker.error_occurred.connect(self._on_preview_error)
        self._worker.start()

    def _on_preview_file_done(self, result):
        """主线程：预览数据已就绪，写入临时目录并打开。"""
        status, *args = result
        if status == "ok":
            pt, name = args
            self._preview_open(pt, name)  # type: ignore[arg-type]
            self._log(f"[成功] 预览: {name}")
            self._status("● 预览就绪", "#a6e3a1")
        elif status == "exhausted":
            msg = args[0] if args else ""
            self._log(f"[错误] 文件自毁: {msg}")
            self._status("● 文件已销毁", "#f38ba8")
            QMessageBox.critical(self, "文件已销毁", f"解密尝试次数已耗尽!\n\n{msg}")

    def _on_preview_error(self, err: str):
        """主线程：预览解密失败。"""
        self._log(f"[错误] 预览失败: {err}")
        self._status("● 密钥不匹配", "#f38ba8")
        QMessageBox.warning(self, "密钥不匹配", f"解密失败，密钥不匹配。\n\n{err}")

    def _format_progress_size(self, value) -> str:
        try:
            size = float(value)
        except (TypeError, ValueError):
            return str(value)
        units = ("B", "KiB", "MiB", "GiB", "TiB")
        idx = 0
        while size >= 1024 and idx < len(units) - 1:
            size /= 1024
            idx += 1
        if idx == 0:
            return f"{int(size)} {units[idx]}"
        return f"{size:.1f} {units[idx]}"

    def _emit_task_stage(self, cb, message: str, current=0, total=0):
        if cb:
            cb({"phase": "stage", "message": message, "current": current, "total": total}, 0)

    def _emit_task_reset(self, cb, message: str = ""):
        if cb:
            cb({"phase": "reset", "message": message, "current": 0, "total": 0}, 0)

    def _update_progress_bar(self, bar, lbl, current, total):
        """通用进度条更新逻辑 — 供文件/文件夹标签页共用。"""
        try:
            current = int(current)
            total = int(total)
        except (TypeError, ValueError):
            return
        if total <= 0:
            bar.setRange(0, 0)
            lbl.setText(self._format_progress_size(current))
            return
        current = max(0, min(current, total))
        percent = current / total if total else 0
        is_byte_progress = total >= 1024 or current >= 1024
        if is_byte_progress:
            bar.setRange(0, 1000)
            bar.setValue(int(percent * 1000))
            lbl.setText(
                f"{self._format_progress_size(current)} / "
                f"{self._format_progress_size(total)}  ({percent * 100:.1f}%)"
            )
        else:
            bar.setRange(0, max(total, 1))
            bar.setValue(current)
            lbl.setText(f"{current}/{total}  ({int(percent * 100)}%)")

    def _on_task_progress(self, current, total):
        if isinstance(current, dict):
            phase = current.get("phase", "stage")
            message = str(current.get("message", ""))
            cur = current.get("current", 0)
            tot = current.get("total", 0)
            if phase == "reset":
                self._d_prog.setRange(0, 1000)
                self._d_prog.setValue(0)
                self._d_prog_lbl.setText(message)
                return
            try:
                cur = int(cur)
                tot = int(tot)
            except (TypeError, ValueError):
                cur = 0
                tot = 0
            if tot <= 0:
                self._d_prog.setRange(0, 0)
                self._d_prog_lbl.setText(message)
                return
            cur = max(0, min(cur, tot))
            percent = cur / tot if tot else 0
            self._d_prog.setRange(0, 1000)
            self._d_prog.setValue(int(percent * 1000))
            detail = f"{percent * 100:.1f}%"
            self._d_prog_lbl.setText(f"{message}  {detail}".strip())
            return
        self._update_progress_bar(self._d_prog, self._d_prog_lbl, current, total)

    def _on_file_progress(self, current, total):
        """文件标签页进度回调。"""
        if isinstance(current, dict):
            # 兼容伪装提取的阶段消息
            message = str(current.get("message", ""))
            self._f_prog_lbl.setText(message)
            return
        self._update_progress_bar(self._f_prog, self._f_prog_lbl, current, total)

    # ================================================================
    # 文件夹事件
    # ================================================================

    def _on_folder_mode_toggle(self):
        self._d_pwd_card.setVisible(self._d_mode_pwd.isChecked())

    def _on_pack_toggle(self, checked: bool):
        self._btn_src_file.setVisible(checked)

    def _on_browse_src_file(self):
        p, _ = QFileDialog.getOpenFileName(
            self, "选择加密文件", "",
            "加密文件 (*.mse *.txt *.zip *.png *.dat *.jpg *.pdf *.docx);;MSecret (*.mse);;所有文件 (*.*)")

        if p: self._d_src.setText(p)

    def _on_browse_src_folder(self):
        p = QFileDialog.getExistingDirectory(self, "选择源文件夹")
        if p: self._d_src.setText(p)

    def _on_browse_dst_folder(self):
        p = QFileDialog.getExistingDirectory(self, "选择输出文件夹")
        if p: self._d_dst.setText(p)

    def _on_folder_dis_change(self, name: str):
        dk = self._dk_map.get(name, "none")
        m = disguise.get_methods().get(dk, {})
        self._d_carrier_card.setVisible(m.get("needs_carrier", False))

    def _on_browse_folder_carrier(self):
        dk = self._dk_map.get(self._d_dis.currentText(), "none")
        flt = "ZIP (*.zip *.docx *.xlsx);;All (*.*)" if dk == "zip_comment" else "All (*.*)"
        path, _ = QFileDialog.getOpenFileName(self, "选择载体", "", flt)
        if path: self._d_carrier.setText(path)

    def _on_encrypt_folder(self):
        src = self._d_src.text(); dst = self._d_dst.text()
        if not src or not dst: return QMessageBox.warning(self, "提示", "请选择源和目标。")
        if src == dst: return QMessageBox.warning(self, "提示", "输出文件夹不能与源相同。")
        if not os.path.isdir(src): return QMessageBox.warning(self, "提示", "源必须是文件夹。")
        src_abs = os.path.abspath(src)
        dst_abs = os.path.abspath(dst)
        if os.path.commonpath([src_abs, dst_abs]) == src_abs:
            return QMessageBox.warning(self, "提示", "输出目录不能位于源文件夹内部。")
        self._pending_folder_shred = None
        pwd_mode = self._d_mode_pwd.isChecked(); single = self._d_pack_single.isChecked()
        max_att = self._d_att.value()
        dk = self._dk_map.get(self._d_dis.currentText(), "none")
        m = disguise.get_methods().get(dk, {}); sfx = m.get("suffix", ".mse") or ".dat"
        carrier = self._d_carrier.text() if m.get("needs_carrier") else None

        if m.get("needs_carrier") and not carrier:
            return QMessageBox.warning(self, "提示", f"伪装方式「{m['name']}」需要选择载体文件。")

        if pwd_mode:
            ok, pw = self._check_pwds(self._d_pwd.text(), self._d_pwd2.text())
            if not ok: return

        self._pending_folder_shred = src if self._d_shred.isChecked() else None

        if single:
            if pwd_mode and pw is None: return  # type: ignore[arg-type]
            if not pwd_mode and not self.public_key_pem:
                return QMessageBox.warning(self, "提示", "请先生成或加载公钥。")
            out = os.path.join(dst, os.path.basename(src.rstrip(os.sep)) + sfx)
            # 在主线程捕获密码，避免WorkerThread访问Qt控件
            _pwd = self._d_pwd.text() if pwd_mode else ""
            _pub = self.public_key_pem
            self._run_task(lambda cb, ma=max_att: self._enc_single(src, out, pwd_mode, ma, dk, m, carrier, _pwd, _pub, cb), "加密打包")
        else:
            if pwd_mode:
                _pwd = pw
                self._run_task(lambda cb, ma=max_att: self._enc_multi(src, dst, _pwd, None, ma, dk, m, carrier, cb), "加密")  # type: ignore[arg-type]
            else:
                if not self.public_key_pem: return QMessageBox.warning(self, "提示", "请先生成或加载公钥。")
                _pub = self.public_key_pem
                self._run_task(lambda cb, ma=max_att: self._enc_multi(src, dst, None, _pub, ma, dk, m, carrier, cb), "加密")

    def _enc_single(self, src, out, pwd_mode, max_att, dk, m, carrier, pwd, pub_pem, cb):
        tmp = self._secure_temp_path(".mse")
        try:
            if pwd_mode:
                crypto.encrypt_folder_to_file_password(src, tmp, pwd, cb, max_att, compress=True)
            else:
                crypto.encrypt_folder_to_file_rsa(src, tmp, pub_pem, cb, max_att, compress=True)
            if not os.path.exists(tmp) or os.path.getsize(tmp) == 0:
                raise RuntimeError("加密后临时文件为空或不存在，请检查源文件夹权限")
            if dk != "none" and m.get("embed"):
                if not callable(m.get("embed")):
                    raise RuntimeError(f"伪装方式 '{dk}' 无效")
                disguise.embed_file(dk, tmp, carrier, out)
            else:
                disguise.embed_file("none", tmp, None, out)
        finally:
            self._cleanup_temp_path(tmp)

    def _enc_multi(self, src, dst, pwd, pub_pem, max_att, dk, m, carrier, cb):
        sfx = m.get("suffix", ".mse") or ".dat"
        flist = []
        for root, _, files in os.walk(src):
            for fn in files:
                fp = os.path.join(root, fn)
                flist.append((fp, os.path.join(dst, os.path.relpath(fp, src) + sfx)))
        total = len(flist)
        if total == 0:
            return []
        w = min(os.cpu_count() or 4, total, 8) if total > 1 else 1
        file_sizes = [max(1, os.path.getsize(fp)) for fp, _out in flist]
        total_bytes = max(1, sum(file_sizes))
        progress_done = [0] * total
        progress_lock = threading.Lock()
        results = [None] * total
        lock = threading.Lock()
        if cb: cb(0, total_bytes)

        def _mark_progress(idx, current):
            if not cb:
                return
            try:
                current = int(current)
            except (TypeError, ValueError):
                current = 0
            with progress_lock:
                progress_done[idx] = max(progress_done[idx], min(current, file_sizes[idx]))
                cb(sum(progress_done), total_bytes)

        def _task(idx, fp, out):
            os.makedirs(os.path.dirname(out), exist_ok=True)
            sub_cb = lambda c, _t, i=idx: _mark_progress(i, c)
            try:
                if dk == "none":
                    if pwd:
                        crypto.encrypt_file_password_to_file(
                            fp, out, pwd, max_att, compress=True, progress_callback=sub_cb
                        )
                    else:
                        crypto.encrypt_file_rsa_to_file(
                            fp, out, pub_pem, max_att, compress=True, progress_callback=sub_cb
                        )
                else:
                    tmp = self._secure_temp_path(".mse")
                    try:
                        if pwd:
                            crypto.encrypt_file_password_to_file(
                                fp, tmp, pwd, max_att, compress=True, progress_callback=sub_cb
                            )
                        else:
                            crypto.encrypt_file_rsa_to_file(
                                fp, tmp, pub_pem, max_att, compress=True, progress_callback=sub_cb
                            )
                        disguise.embed_file(dk, tmp, carrier, out)
                    finally:
                        self._cleanup_temp_path(tmp)
                return (idx, (fp, out))
            except Exception as e: return (idx, (fp, f"[加密失败] {e}"))

        with ThreadPoolExecutor(max_workers=w) as ex:
            futs = {ex.submit(_task, i, fp, out): i for i, (fp, out) in enumerate(flist)}
            for _f in as_completed(futs):
                idx, r = _f.result()
                _mark_progress(idx, file_sizes[idx])
                with lock:
                    results[idx] = r
        return results

    def _on_decrypt_folder(self):
        src = self._d_src.text(); dst = self._d_dst.text()
        if not src or not dst: return QMessageBox.warning(self, "提示", "请选择源和目标。")
        if src == dst: return QMessageBox.warning(self, "提示", "输出文件夹不能与源相同。")
        pwd_mode = self._d_mode_pwd.isChecked(); single = self._d_pack_single.isChecked()

        if single:
            if not os.path.isfile(src): return QMessageBox.warning(self, "提示", "打包解密时源必须是加密文件。")
            if pwd_mode:
                _pwd = self._d_pwd.text()
                if not _pwd: return QMessageBox.warning(self, "提示", "请输入密码。")
                _priv = None
            elif not self.private_key_pem:
                return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")
            else:
                _pwd = ""
                _priv = self.private_key_pem
            self._run_task(lambda cb: self._dec_single(src, dst, pwd_mode, _pwd, _priv, cb), "解密解包")
        else:
            if pwd_mode:
                pw = self._d_pwd.text()
                if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
                self._run_task(lambda cb: self._dec_multi(src, dst, True, pw, None, cb), "解密")
            else:
                if not self.private_key_pem: return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")
                self._run_task(lambda cb: self._dec_multi(src, dst, False, None, self.private_key_pem, cb), "解密")  # type: ignore[arg-type]

    def _dec_single(self, src, dst, pwd_mode, pwd, priv_pem, cb):
        self._decrypt_folder_single_payload(src, dst, pwd_mode, pwd, priv_pem, cb)

    def _dec_multi(self, src, dst, pwd_mode, pwd, priv_pem, cb):
        self._emit_task_stage(cb, "正在扫描加密文件...", 0, 0)
        files = crypto._collect_encrypted_files(  # type: ignore[attr-defined]
            src,
            dst,
            progress_callback=lambda c, t: self._emit_task_stage(
                cb, "正在识别加密文件...", c, t
            ),
        )
        total = len(files)
        if total == 0:
            return []
        self._emit_task_stage(
            cb,
            "正在派生密钥..." if pwd_mode else "正在解锁私钥...",
            0,
            0,
        )
        w = min(os.cpu_count() or 4, total, 8) if total > 1 else 1
        progress_total = [max(1, os.path.getsize(fp)) for fp, _out in files]
        progress_done = [0] * total
        progress_lock = threading.Lock()
        results = [None] * total
        lock = threading.Lock()
        key_local = threading.local()

        def _loaded_private_key():
            if pwd_mode:
                return None
            key = getattr(key_local, "private_key", None)
            if key is None:
                key = key_manager.load_private_key(priv_pem, self.private_key_password)
                key_local.private_key = key
            return key

        def _mark_progress(idx, current, total_for_file=None):
            if not cb:
                return
            try:
                current = int(current)
            except (TypeError, ValueError):
                current = 0
            if total_for_file:
                try:
                    progress_total[idx] = max(1, int(total_for_file))
                except (TypeError, ValueError):
                    pass
            with progress_lock:
                progress_done[idx] = max(progress_done[idx], min(current, progress_total[idx]))
                cb(sum(progress_done), max(1, sum(progress_total)))

        def _task(idx, fp, out):
            sub_cb = lambda c, t, i=idx: _mark_progress(i, c, t)
            try:
                self._decrypt_file_to_path(
                    fp, out, pwd_mode, pwd, priv_pem,
                    sub_cb, private_key_loaded=_loaded_private_key(),
                )
                return (idx, (fp, out))
            except Exception as e:
                return (idx, (fp, f"[解密失败] {e}"))

        with ThreadPoolExecutor(max_workers=w) as ex:
            futs = {ex.submit(_task, i, fp, out): i for i, (fp, out) in enumerate(files)}
            for _f in as_completed(futs):
                idx, r = _f.result()
                _mark_progress(idx, progress_total[idx], progress_total[idx])
                with lock:
                    results[idx] = r
        return [r for r in results if r is not None]

    def _on_preview_folder(self):
        """异步预览打包加密的文件夹 — 避免主线程阻塞。"""
        src = self._d_src.text()
        if not src:
            return QMessageBox.warning(self, "提示", "请选择源。")
        pwd_mode = self._d_mode_pwd.isChecked()
        single = self._d_pack_single.isChecked()

        if not single:
            return QMessageBox.information(self, "提示", "逐文件模式请切换到「文件加解密」标签页预览单个文件。")

        if not os.path.isfile(src):
            return QMessageBox.warning(self, "提示", "打包模式下请选择加密文件。")

        # ---- 主线程：提前读取所有 UI 控件值 ----
        if pwd_mode:
            pw = self._d_pwd.text()
            if not pw:
                return QMessageBox.warning(self, "提示", "请输入密码。")
        else:
            if not self.private_key_pem:
                return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")

        # 捕获非 UI 属性（Python 对象，线程安全）
        priv_pem = self.private_key_pem
        priv_pwd = self.private_key_password
        preview_dir = self._preview_dir
        src_basename = os.path.basename(src)
        is_nt = (os.name == "nt")

        self._status("● 正在解密以供预览...", "#89b4fa")

        # ---- 后台任务：耗时 I/O、解密、解包全部移入子线程 ----
        def _task(cb):
            try:
                enc = disguise.auto_detect(src)
                if pwd_mode:
                    pt = crypto.decrypt_bytes_password(enc, pw)
                else:
                    pt = crypto.decrypt_bytes_rsa(enc, priv_pem, priv_pwd)  # type: ignore[arg-type]
                cb(1, 2)
                base = os.path.splitext(src_basename)[0]
                ed = os.path.join(preview_dir, base)
                os.makedirs(ed, exist_ok=True)
                crypto._untar_to_folder(pt, ed)  # type: ignore[attr-defined]
                cb(2, 2)
                return ("ok", ed, src_basename)
            except crypto.AttemptsExhaustedError as e:
                return ("exhausted", str(e), src_basename)

        self._worker = WorkerThread(_task)
        self._worker.finished.connect(self._on_preview_folder_done)
        self._worker.error_occurred.connect(self._on_preview_error)
        self._worker.start()

    def _on_preview_folder_done(self, result):
        """主线程：预览已解包，打开系统资源管理器。"""
        status, *args = result
        if status == "ok":
            ed, name = args
            if os.name == "nt":
                subprocess.Popen(["explorer", ed], shell=True)
            else:
                QDesktopServices.openUrl(QUrl.fromLocalFile(ed))
            self._log(f"[成功] 预览文件夹: {name}")
            self._status("● 预览就绪", "#a6e3a1")
        elif status == "exhausted":
            msg = args[0] if args else ""
            self._log(f"[错误] 文件自毁: {msg}")
            self._status("● 文件已销毁", "#f38ba8")
            QMessageBox.critical(self, "文件已销毁", f"解密尝试次数已耗尽!\n\n{msg}")

    def _run_task(self, task_fn, action: str):
        self._status(f"● 正在{action}...", "#89b4fa")
        self._d_prog.setVisible(True); self._d_prog_lbl.setText("")
        self._d_cancel_btn.setVisible(True)
        self._worker = WorkerThread(task_fn)
        self._worker.progress.connect(self._on_task_progress)
        self._worker.finished.connect(lambda r: self._on_task_done(r, action))
        self._worker.error_occurred.connect(lambda e: (
            self._log(f"[错误] {action}失败: {e}"), QMessageBox.critical(self, "错误", e),
            self._status(f"● {action}失败", "#f38ba8"),
            self._d_prog.setVisible(False), self._d_prog_lbl.setText(""),
            self._d_cancel_btn.setVisible(False),
            setattr(self, "_pending_folder_shred", None)))
        self._worker.cancelled.connect(lambda: self._on_task_cancelled(action))
        self._worker.start()

    def _on_task_cancelled(self, action: str):
        self._d_prog.setVisible(False); self._d_prog.setValue(0)
        self._d_prog_lbl.setText(""); self._d_cancel_btn.setVisible(False)
        self._log(f"[取消] {action}已被用户取消。")
        self._status(f"● {action}已取消", "#fab387")

    def _on_task_done(self, results, action: str):
        self._d_prog.setVisible(False); self._d_prog.setValue(0); self._d_prog_lbl.setText("")
        self._d_cancel_btn.setVisible(False)
        if isinstance(results, list):
            ok = sum(1 for _, d in results if not str(d).startswith("["))
            fail = len(results) - ok
            if self._pending_folder_shred and ok == len(results):
                shutil.rmtree(self._pending_folder_shred, ignore_errors=True)
                self._log(f"源文件夹已删除: {self._pending_folder_shred}")
                self._pending_folder_shred = None
            self._log(f"[成功] {action}完成: {ok} 成功, {fail} 失败")
            self._status(f"● {action}完成", "#a6e3a1")
            # UX优化：全部成功静默完成；有失败时才弹窗提醒用户
            if fail > 0:
                if fail == len(results):
                    QMessageBox.critical(self, "操作失败", f"{action}全部失败:\n{fail} 个文件处理出错。")
                else:
                    QMessageBox.warning(self, "部分失败", f"{action}完成:\n{ok} 成功, {fail} 失败\n请检查日志了解详情。")
        else:
            # 单文件打包任务：成功静默
            if self._pending_folder_shred:
                shutil.rmtree(self._pending_folder_shred, ignore_errors=True)
                self._log(f"源文件夹已删除: {self._pending_folder_shred}")
                self._pending_folder_shred = None
            self._log(f"[成功] {action}完成。")
            self._status(f"● {action}完成", "#a6e3a1")


# ---------- 入口 ----------

def main():
    import sys
    app = QApplication(sys.argv); app.setStyleSheet(QSS)
    w = MSecretWindow(); w.show(); sys.exit(app.exec())

if __name__ == "__main__": main()
