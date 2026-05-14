"""MSecret GUI — 基于 PySide6 Qt 的加解密图形界面。

三个标签页:
- 密钥管理: 生成/保存/加载 RSA 密钥对
- 文件加解密: 单文件加密与解密
- 文件夹加解密: 批量文件夹加密与解密
"""

import os
import tempfile
import time

from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QAction, QColor, QFont, QPalette
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QSizePolicy,
    QSpinBox,
    QStatusBar,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from msecret import crypto, disguise, key_manager

# ---------- QSS 深色主题 ----------

QSS = """
QMainWindow, QWidget {
    background-color: #1e1e2e;
    color: #cdd6f4;
    font-family: "Microsoft YaHei";
    font-size: 13px;
}
QWidget#topArea {
    background-color: #2e2e42;
}
QTabWidget {
    background-color: #2e2e42;
}
QTabWidget::pane {
    border: 1px solid #45475a;
    background: #1e1e2e;
    margin-top: 0px;
}
QTabBar {
    background: #2e2e42;
}
QTabBar::tab {
    background: #2e2e42;
    color: #cdd6f4;
    padding: 10px 22px;
    border: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 2px;
    font-weight: bold;
}
QTabBar::tab:selected {
    background: #89b4fa;
    color: #1e1e2e;
}
QTabBar::tab:hover:!selected {
    background: #3e3e56;
}
QGroupBox {
    border: 1px solid #45475a;
    border-radius: 8px;
    margin-top: 14px;
    padding-top: 18px;
    font-weight: bold;
    color: #cdd6f4;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}
QPushButton {
    background: #3e3e56;
    color: #cdd6f4;
    border: 1px solid #45475a;
    border-radius: 6px;
    padding: 7px 18px;
    min-width: 72px;
    font-weight: bold;
}
QPushButton:hover {
    background: #89b4fa;
    color: #1e1e2e;
    border-color: #89b4fa;
}
QPushButton:pressed {
    background: #74a8f0;
}
QPushButton#encryptBtn {
    background: #89b4fa;
    color: #1e1e2e;
    padding: 9px 24px;
    font-size: 14px;
}
QPushButton#encryptBtn:hover {
    background: #b4d0fb;
}
QPushButton#decryptBtn {
    background: #f38ba8;
    color: #1e1e2e;
    padding: 9px 24px;
    font-size: 14px;
}
QPushButton#decryptBtn:hover {
    background: #f5a0b5;
}
QLineEdit {
    background: #262637;
    color: #cdd6f4;
    border: 1px solid #45475a;
    border-radius: 6px;
    padding: 7px 10px;
    selection-background-color: #89b4fa;
}
QLineEdit:focus {
    border-color: #89b4fa;
}
QComboBox {
    background: #262637;
    color: #cdd6f4;
    border: 1px solid #45475a;
    border-radius: 6px;
    padding: 6px 10px;
    min-width: 140px;
}
QComboBox:hover {
    border-color: #89b4fa;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox QAbstractItemView {
    background: #2e2e42;
    color: #cdd6f4;
    selection-background-color: #89b4fa;
    selection-color: #1e1e2e;
}
QSpinBox {
    background: #262637;
    color: #cdd6f4;
    border: 1px solid #45475a;
    border-radius: 6px;
    padding: 5px 8px;
}
QRadioButton {
    spacing: 8px;
    color: #cdd6f4;
}
QRadioButton::indicator {
    width: 16px;
    height: 16px;
    border-radius: 8px;
}
QRadioButton::indicator:unchecked {
    background: #3e3e56;
    border: 2px solid #45475a;
}
QRadioButton::indicator:checked {
    background: #89b4fa;
    border: 2px solid #89b4fa;
}
QProgressBar {
    background: #262637;
    border: 1px solid #45475a;
    border-radius: 6px;
    height: 12px;
    text-align: center;
    color: #cdd6f4;
}
QProgressBar::chunk {
    background: #89b4fa;
    border-radius: 4px;
}
QPlainTextEdit {
    background: #262637;
    color: #cdd6f4;
    border: 1px solid #45475a;
    border-radius: 6px;
    font-family: "Consolas", "Microsoft YaHei";
    font-size: 12px;
}
QStatusBar {
    background: #2e2e42;
    color: #cdd6f4;
    border-top: 1px solid #45475a;
}
QFrame#banner {
    background: #2e2e42;
    border-radius: 8px;
}
QLabel#titleLabel {
    font-size: 18px;
    font-weight: bold;
    color: #89b4fa;
}
QLabel#subtitleLabel {
    font-size: 12px;
    color: #9399b2;
}
QLabel#hintLabel {
    font-size: 12px;
    color: #9399b2;
}
QLabel#carrierLabel {
    font-size: 12px;
    color: #fab387;
}
"""


# ---------- 后台工作线程 ----------

class WorkerThread(QThread):
    progress = Signal(int, int)
    finished = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, task_fn, parent=None):
        super().__init__(parent)
        self._task_fn = task_fn

    def run(self):
        try:
            result = self._task_fn(lambda c, t: self.progress.emit(c, t))
            self.finished.emit(result)
        except Exception as e:
            self.error_occurred.emit(str(e))


# ---------- 主窗口 ----------

class MSecretWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("MSecret — 文件加解密工具")
        self.resize(960, 760)
        self.setMinimumSize(860, 600)

        self.private_key_pem: bytes | None = None
        self.public_key_pem: bytes | None = None

        self._disguise_name_to_key = {m["name"]: k for k, m in disguise.get_methods().items()}

        self._setup_theme()
        self._build_ui()
        self._log("MSecret 已启动。")

    # ================================================================
    # 主题
    # ================================================================

    def _setup_theme(self):
        QApplication.setStyle("Fusion")
        pal = QApplication.palette()
        pal.setColor(QPalette.ColorRole.Window, QColor("#1e1e2e"))
        pal.setColor(QPalette.ColorRole.WindowText, QColor("#cdd6f4"))
        pal.setColor(QPalette.ColorRole.Base, QColor("#262637"))
        pal.setColor(QPalette.ColorRole.Text, QColor("#cdd6f4"))
        pal.setColor(QPalette.ColorRole.Button, QColor("#3e3e56"))
        pal.setColor(QPalette.ColorRole.ButtonText, QColor("#cdd6f4"))
        pal.setColor(QPalette.ColorRole.Highlight, QColor("#89b4fa"))
        pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#1e1e2e"))
        pal.setColor(QPalette.ColorRole.PlaceholderText, QColor("#6c7086"))
        QApplication.setPalette(pal)

    # ================================================================
    # UI 骨架
    # ================================================================

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(6)

        # 顶部区域: 标题栏 + 标签页 (统一 #2e2e42 背景)
        top_area = QWidget(objectName="topArea")
        top_layout = QVBoxLayout(top_area)
        top_layout.setContentsMargins(0, 0, 0, 0)
        top_layout.setSpacing(0)

        banner = QFrame(objectName="banner")
        banner.setFixedHeight(46)
        bl = QHBoxLayout(banner)
        bl.setContentsMargins(16, 0, 16, 0)
        bl.addWidget(QLabel("MSecret", objectName="titleLabel"))
        bl.addWidget(QLabel("文件与文件夹加解密工具", objectName="subtitleLabel"))
        bl.addStretch()
        top_layout.addWidget(banner)

        tabs = QTabWidget()
        tabs.addTab(self._build_key_tab(), "  密钥管理  ")
        tabs.addTab(self._build_file_tab(), "  文件加解密  ")
        tabs.addTab(self._build_folder_tab(), "  文件夹加解密  ")
        top_layout.addWidget(tabs)

        root.addWidget(top_area)

        # 日志
        log_group = QGroupBox("日志")
        ll = QVBoxLayout(log_group)
        self._log_text = QPlainTextEdit()
        self._log_text.setReadOnly(True)
        self._log_text.setMaximumBlockCount(500)
        self._log_text.setFixedHeight(110)
        ll.addWidget(self._log_text)
        root.addWidget(log_group)

        # 状态栏
        self._status_bar = QStatusBar()
        self._status_bar.showMessage("● 就绪")
        self.setStatusBar(self._status_bar)

    # ================================================================
    # 标签页 1 — 密钥管理 (三栏)
    # ================================================================

    def _build_key_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(10)

        cols = QHBoxLayout()
        cols.setSpacing(10)

        # 栏 1 — 生成
        gen = QGroupBox("生成密钥对")
        gen.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        g1 = QVBoxLayout(gen)
        btn_gen = QPushButton("生成 RSA-4096 密钥对")
        btn_gen.clicked.connect(self._on_generate_keys)
        g1.addWidget(btn_gen)
        self._key_info_label = QLabel("尚未生成或加载密钥")
        self._key_info_label.setWordWrap(True)
        self._key_info_label.setMinimumHeight(36)
        self._key_info_label.setStyleSheet("color: #9399b2; font-size: 12px;")
        g1.addWidget(self._key_info_label)
        self._key_progress = QProgressBar()
        self._key_progress.setRange(0, 0)
        self._key_progress.setVisible(False)
        self._key_progress.setFixedHeight(8)
        g1.addWidget(self._key_progress)
        g1.addStretch()
        cols.addWidget(gen, 1)

        # 栏 2 — 保存
        save = QGroupBox("保存密钥到文件")
        save.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        g2 = QVBoxLayout(save)
        g2.addWidget(QPushButton("保存私钥", clicked=self._on_save_private))
        g2.addWidget(QPushButton("保存公钥", clicked=self._on_save_public))
        g2.addWidget(_hsep())
        g2.addWidget(QLabel("私钥保护密码 (可选):"))
        self._key_password_edit = QLineEdit()
        self._key_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        g2.addWidget(self._key_password_edit)
        g2.addStretch()
        cols.addWidget(save, 1)

        # 栏 3 — 加载
        load = QGroupBox("从文件加载密钥")
        load.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        g3 = QVBoxLayout(load)
        g3.addWidget(QPushButton("加载私钥", clicked=self._on_load_private))
        g3.addWidget(QPushButton("加载公钥", clicked=self._on_load_public))
        g3.addWidget(_hsep())
        self._loaded_status_label = QLabel("私钥: ✗    公钥: ✗")
        g3.addWidget(self._loaded_status_label)
        g3.addStretch()
        cols.addWidget(load, 1)

        layout.addLayout(cols)
        layout.addStretch()
        return page

    # ================================================================
    # 标签页 2 — 文件加解密
    # ================================================================

    def _build_file_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(8)

        # 模式横幅
        banner = QFrame(objectName="banner")
        banner.setFixedHeight(42)
        bl = QHBoxLayout(banner)
        bl.setContentsMargins(16, 0, 16, 0)
        self._file_mode_pwd = QRadioButton("密码模式")
        self._file_mode_pwd.setChecked(True)
        self._file_mode_rsa = QRadioButton("RSA 密钥模式")
        self._file_mode_pwd.toggled.connect(self._on_file_mode_toggle)
        bl.addWidget(self._file_mode_pwd)
        bl.addWidget(self._file_mode_rsa)
        bl.addStretch()
        layout.addWidget(banner)

        # 文件选择
        file_group = QGroupBox("选择文件")
        fl = QVBoxLayout(file_group)
        row = QHBoxLayout()
        self._file_path_edit = QLineEdit()
        self._file_path_edit.setPlaceholderText("选择要加解密的文件...")
        row.addWidget(self._file_path_edit, 1)
        btn_browse = QPushButton("浏览")
        btn_browse.clicked.connect(self._on_browse_file)
        row.addWidget(btn_browse)
        fl.addLayout(row)
        self._file_output_hint = QLabel("", objectName="hintLabel")
        fl.addWidget(self._file_output_hint)
        layout.addWidget(file_group)

        # 密码 + 强度
        self._file_pwd_group = QGroupBox("密码设置")
        pwd_layout = QVBoxLayout(self._file_pwd_group)
        pwd_row = QHBoxLayout()
        pwd_row.addWidget(QLabel("密码:"))
        self._file_password_edit = QLineEdit()
        self._file_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._file_password_edit.setPlaceholderText("输入加密/解密密码")
        self._file_password_edit.textChanged.connect(lambda: self._update_pw_strength("file"))
        pwd_row.addWidget(self._file_password_edit, 1)
        self._file_pw_bar = QProgressBar()
        self._file_pw_bar.setRange(0, 5)
        self._file_pw_bar.setFixedWidth(100)
        self._file_pw_bar.setFixedHeight(8)
        self._file_pw_bar.setTextVisible(False)
        pwd_row.addWidget(self._file_pw_bar)
        self._file_pw_label = QLabel("", objectName="hintLabel")
        pwd_row.addWidget(self._file_pw_label)
        pwd_layout.addLayout(pwd_row)

        # 次数
        att_row = QHBoxLayout()
        att_row.addWidget(QLabel("最大解密尝试次数 (0=无限):"))
        self._file_attempts_spin = QSpinBox()
        self._file_attempts_spin.setRange(0, 255)
        att_row.addWidget(self._file_attempts_spin)
        att_row.addStretch()
        pwd_layout.addLayout(att_row)
        layout.addWidget(self._file_pwd_group)

        # 伪装
        dis_group = QGroupBox("伪装方式")
        dl = QHBoxLayout(dis_group)
        dl.addWidget(QLabel("伪装方式:"))
        self._file_disguise_combo = QComboBox()
        self._file_disguise_combo.addItems([m["name"] for m in disguise.get_methods().values()])
        self._file_disguise_combo.currentTextChanged.connect(self._on_file_disguise_change)
        dl.addWidget(self._file_disguise_combo)
        dl.addStretch()
        layout.addWidget(dis_group)

        # 载体
        self._file_carrier_group = QGroupBox("载体文件")
        cl = QHBoxLayout(self._file_carrier_group)
        self._file_carrier_edit = QLineEdit()
        self._file_carrier_edit.setPlaceholderText("选择载体文件...")
        cl.addWidget(self._file_carrier_edit, 1)
        btn_carrier = QPushButton("浏览")
        btn_carrier.clicked.connect(self._on_browse_file_carrier)
        cl.addWidget(btn_carrier)
        self._file_carrier_group.setVisible(False)
        layout.addWidget(self._file_carrier_group)

        # 操作按钮
        btn_row = QHBoxLayout()
        btn_enc = QPushButton("  加 密  ", objectName="encryptBtn")
        btn_enc.clicked.connect(self._on_encrypt_file)
        btn_dec = QPushButton("  解 密  ", objectName="decryptBtn")
        btn_dec.clicked.connect(self._on_decrypt_file)
        btn_row.addStretch()
        btn_row.addWidget(btn_enc)
        btn_row.addWidget(btn_dec)
        layout.addLayout(btn_row)
        layout.addStretch()
        return page

    # ================================================================
    # 标签页 3 — 文件夹加解密
    # ================================================================

    def _build_folder_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(8)

        # 模式 + 打包横幅
        banner = QFrame(objectName="banner")
        banner.setFixedHeight(42)
        bl = QHBoxLayout(banner)
        bl.setContentsMargins(16, 0, 16, 0)
        self._folder_mode_pwd = QRadioButton("密码模式")
        self._folder_mode_pwd.setChecked(True)
        self._folder_mode_rsa = QRadioButton("RSA 密钥模式")
        self._folder_mode_pwd.toggled.connect(self._on_folder_mode_toggle)
        bl.addWidget(self._folder_mode_pwd)
        bl.addWidget(self._folder_mode_rsa)
        bl.addWidget(_vsep())
        self._folder_pack_per = QRadioButton("每个文件单独加密")
        self._folder_pack_per.setChecked(True)
        self._folder_pack_single = QRadioButton("打包为单个文件")
        self._folder_pack_single.toggled.connect(self._on_pack_mode_toggle)
        bl.addWidget(self._folder_pack_per)
        bl.addWidget(self._folder_pack_single)
        bl.addStretch()
        layout.addWidget(banner)

        # 源
        self._src_group = QGroupBox("源文件夹")
        sl = QVBoxLayout(self._src_group)
        sr = QHBoxLayout()
        self._folder_src_edit = QLineEdit()
        self._folder_src_edit.setPlaceholderText("选择源文件夹...")
        sr.addWidget(self._folder_src_edit, 1)
        self._btn_src_folder = QPushButton("浏览")
        self._btn_src_folder.clicked.connect(self._on_browse_src_folder)
        sr.addWidget(self._btn_src_folder)
        self._btn_src_file = QPushButton("选择文件")
        self._btn_src_file.clicked.connect(self._on_browse_src_file)
        self._btn_src_file.setVisible(False)
        sr.addWidget(self._btn_src_file)
        sl.addLayout(sr)
        layout.addWidget(self._src_group)

        # 目标
        dst_group = QGroupBox("输出文件夹")
        dl = QHBoxLayout(dst_group)
        self._folder_dst_edit = QLineEdit()
        self._folder_dst_edit.setPlaceholderText("选择输出文件夹...")
        dl.addWidget(self._folder_dst_edit, 1)
        dl.addWidget(QPushButton("浏览", clicked=self._on_browse_dst_folder))
        layout.addWidget(dst_group)

        # 密码 + 强度
        self._folder_pwd_group = QGroupBox("密码设置")
        pwd_layout = QVBoxLayout(self._folder_pwd_group)
        pwd_row = QHBoxLayout()
        pwd_row.addWidget(QLabel("密码:"))
        self._folder_password_edit = QLineEdit()
        self._folder_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._folder_password_edit.setPlaceholderText("输入加密/解密密码")
        self._folder_password_edit.textChanged.connect(lambda: self._update_pw_strength("folder"))
        pwd_row.addWidget(self._folder_password_edit, 1)
        self._folder_pw_bar = QProgressBar()
        self._folder_pw_bar.setRange(0, 5)
        self._folder_pw_bar.setFixedWidth(100)
        self._folder_pw_bar.setFixedHeight(8)
        self._folder_pw_bar.setTextVisible(False)
        pwd_row.addWidget(self._folder_pw_bar)
        self._folder_pw_label = QLabel("", objectName="hintLabel")
        pwd_row.addWidget(self._folder_pw_label)
        pwd_layout.addLayout(pwd_row)

        att_row = QHBoxLayout()
        att_row.addWidget(QLabel("最大解密尝试次数 (0=无限):"))
        self._folder_attempts_spin = QSpinBox()
        self._folder_attempts_spin.setRange(0, 255)
        att_row.addWidget(self._folder_attempts_spin)
        att_row.addStretch()
        pwd_layout.addLayout(att_row)
        layout.addWidget(self._folder_pwd_group)

        # 伪装
        dis_group = QGroupBox("伪装方式")
        disl = QHBoxLayout(dis_group)
        disl.addWidget(QLabel("伪装方式:"))
        self._folder_disguise_combo = QComboBox()
        self._folder_disguise_combo.addItems([m["name"] for m in disguise.get_methods().values()])
        disl.addWidget(self._folder_disguise_combo)
        disl.addStretch()
        layout.addWidget(dis_group)

        # 操作
        btn_row = QHBoxLayout()
        btn_enc = QPushButton("  加密文件夹  ", objectName="encryptBtn")
        btn_enc.clicked.connect(self._on_encrypt_folder)
        btn_dec = QPushButton("  解密文件夹  ", objectName="decryptBtn")
        btn_dec.clicked.connect(self._on_decrypt_folder)
        btn_row.addStretch()
        btn_row.addWidget(btn_enc)
        btn_row.addWidget(btn_dec)
        layout.addLayout(btn_row)

        # 进度
        prog_row = QHBoxLayout()
        self._folder_progress = QProgressBar()
        self._folder_progress.setVisible(False)
        prog_row.addWidget(self._folder_progress, 1)
        self._folder_progress_label = QLabel("", objectName="hintLabel")
        prog_row.addWidget(self._folder_progress_label)
        layout.addLayout(prog_row)
        layout.addStretch()
        return page

    # ================================================================
    # 密码强度
    # ================================================================

    def _calc_pw_strength(self, pw: str) -> tuple[int, str, str]:
        if not pw:
            return 0, "", "#3e3e56"
        score = 0
        if len(pw) >= 8:
            score += 1
        if len(pw) >= 14:
            score += 1
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw):
            score += 1
        if any(c.isdigit() for c in pw):
            score += 1
        if any(not c.isalnum() for c in pw):
            score += 1
        colors = ["", "#f38ba8", "#fab387", "#f9e2af", "#a6e3a1", "#89b4fa"]
        labels = ["", "弱", "较弱", "中等", "较强", "强"]
        s = min(score, 5)
        return s, labels[s], colors[s]

    def _update_pw_strength(self, target: str):
        if target == "file":
            pw = self._file_password_edit.text()
            bar = self._file_pw_bar
            lbl = self._file_pw_label
        else:
            pw = self._folder_password_edit.text()
            bar = self._folder_pw_bar
            lbl = self._folder_pw_label
        score, label, color = self._calc_pw_strength(pw)
        bar.setValue(score)
        bar.setStyleSheet(f"QProgressBar::chunk {{ background: {color}; }}")
        lbl.setText(label)
        lbl.setStyleSheet(f"color: {color}; font-size: 12px;")

    # ================================================================
    # 日志 & 状态
    # ================================================================

    def _log(self, message: str):
        ts = time.strftime("%H:%M:%S")
        self._log_text.appendPlainText(f"{ts}  {message}")

    def _set_status(self, text: str, color: str = "#cdd6f4"):
        self._status_bar.showMessage(text)
        self._status_bar.setStyleSheet(
            f"QStatusBar {{ background: #2e2e42; color: {color}; "
            f"border-top: 1px solid #45475a; font-weight: bold; }}"
        )
        if color != "#cdd6f4":
            QTimer.singleShot(2500, lambda: self._status_bar.setStyleSheet(
                "QStatusBar { background: #2e2e42; color: #cdd6f4; "
                "border-top: 1px solid #45475a; }"
            ))

    # ================================================================
    # 密钥管理 — 事件
    # ================================================================

    def _on_generate_keys(self):
        self._set_status("● 正在生成密钥对...", "#89b4fa")
        self._key_progress.setVisible(True)
        self._key_progress.setRange(0, 0)

        class GenThread(QThread):
            done = Signal(object, object)  # (priv_pem, pub_pem)
            failed = Signal(str)

            def run(self):
                try:
                    priv, pub = key_manager.generate_key_pair()
                    priv_pem = key_manager.serialize_private_key(priv)
                    pub_pem = key_manager.serialize_public_key(pub)
                    fingerprint = hex(pub.public_numbers().n)[2:41]
                    self.done.emit(priv_pem, pub_pem)
                except Exception as e:
                    self.failed.emit(str(e))

        self._gen_thread = GenThread()
        self._gen_thread.done.connect(self._on_keys_generated)
        self._gen_thread.failed.connect(lambda e: self._log(f"[错误] 密钥生成失败: {e}"))
        self._gen_thread.finished.connect(lambda: (
            self._key_progress.setVisible(False),
            self._key_progress.setRange(0, 100),
            self._set_status("● 就绪")
        ))
        self._gen_thread.start()

    def _on_keys_generated(self, priv_pem, pub_pem):
        self.private_key_pem = priv_pem
        self.public_key_pem = pub_pem
        fp = hex(key_manager.load_public_key(pub_pem).public_numbers().n)[2:41]
        self._key_info_label.setText(f"RSA-4096 密钥对已生成\n公钥指纹: {fp}...")
        self._update_loaded_status()
        self._log("[成功] RSA-4096 密钥对已生成。")

    def _on_save_private(self):
        if not self.private_key_pem:
            QMessageBox.warning(self, "提示", "请先生成或加载私钥。")
            return
        path, _ = QFileDialog.getSaveFileName(self, "保存私钥", "", "PEM 文件 (*.pem);;所有文件 (*.*)")
        if not path:
            return
        try:
            pwd = self._key_password_edit.text() or None
            if pwd and self.private_key_pem:
                priv = key_manager.load_private_key(self.private_key_pem)
                pem = key_manager.serialize_private_key(priv, pwd)
            else:
                pem = self.private_key_pem
            with open(path, "wb") as f:
                f.write(pem)
            self._log(f"[成功] 私钥已保存: {os.path.basename(path)}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"保存私钥失败:\n{e}")

    def _on_save_public(self):
        if not self.public_key_pem:
            QMessageBox.warning(self, "提示", "请先生成或加载公钥。")
            return
        path, _ = QFileDialog.getSaveFileName(self, "保存公钥", "", "PEM 文件 (*.pem);;所有文件 (*.*)")
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self.public_key_pem)
            self._log(f"[成功] 公钥已保存: {os.path.basename(path)}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"保存公钥失败:\n{e}")

    def _on_load_private(self):
        path, _ = QFileDialog.getOpenFileName(self, "加载私钥", "", "PEM 文件 (*.pem);;所有文件 (*.*)")
        if not path:
            return
        try:
            with open(path, "rb") as f:
                pem = f.read()
            try:
                key_manager.load_private_key(pem)
                self.private_key_pem = pem
            except Exception:
                pwd = self._prompt_password("私钥受密码保护，请输入密码:")
                if pwd is None:
                    return
                key_manager.load_private_key(pem, pwd)
                self.private_key_pem = pem
            self._update_loaded_status()
            self._log(f"[成功] 私钥已加载: {os.path.basename(path)}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载私钥失败:\n{e}")

    def _on_load_public(self):
        path, _ = QFileDialog.getOpenFileName(self, "加载公钥", "", "PEM 文件 (*.pem);;所有文件 (*.*)")
        if not path:
            return
        try:
            with open(path, "rb") as f:
                pem = f.read()
            pub = key_manager.load_public_key(pem)
            self.public_key_pem = pem
            fp = hex(pub.public_numbers().n)[2:41]
            self._key_info_label.setText(f"已加载公钥\n指纹: {fp}...")
            self._update_loaded_status()
            self._log(f"[成功] 公钥已加载: {os.path.basename(path)}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载公钥失败:\n{e}")

    def _update_loaded_status(self):
        priv_ok = "✓" if self.private_key_pem else "✗"
        pub_ok = "✓" if self.public_key_pem else "✗"
        self._loaded_status_label.setText(f"私钥: {priv_ok}    公钥: {pub_ok}")

    # ================================================================
    # 文件加解密 — 事件
    # ================================================================

    def _on_file_mode_toggle(self):
        self._file_pwd_group.setVisible(self._file_mode_pwd.isChecked())

    def _on_browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择文件")
        if path:
            self._file_path_edit.setText(path)
            self._update_file_hint()

    def _update_file_hint(self):
        path = self._file_path_edit.text()
        if not path:
            self._file_output_hint.setText("")
            return
        dk = self._disguise_name_to_key.get(self._file_disguise_combo.currentText(), "none")
        method = disguise.get_methods().get(dk, {})
        suffix = method.get("suffix", ".mse") or ".dat"
        if path.endswith(suffix) or path.endswith(".mse"):
            self._file_output_hint.setText(f"→ 解密输出: {path[:path.rfind('.')]}")
        else:
            self._file_output_hint.setText(f"→ 加密输出: {path}{suffix}")

    def _on_file_disguise_change(self, name: str):
        dk = self._disguise_name_to_key.get(name, "none")
        method = disguise.get_methods().get(dk, {})
        self._file_carrier_group.setVisible(method.get("needs_carrier", False))
        self._update_file_hint()

    def _on_browse_file_carrier(self):
        dk = self._disguise_name_to_key.get(self._file_disguise_combo.currentText(), "none")
        if dk == "zip_comment":
            path, _ = QFileDialog.getOpenFileName(
                self, "选择 ZIP 载体", "", "ZIP 文件 (*.zip *.docx *.xlsx);;所有文件 (*.*)"
            )
        else:
            path, _ = QFileDialog.getOpenFileName(self, "选择载体文件")
        if path:
            self._file_carrier_edit.setText(path)

    def _on_encrypt_file(self):
        path = self._file_path_edit.text()
        if not path:
            QMessageBox.warning(self, "提示", "请先选择要加密的文件。")
            return
        mode_pwd = self._file_mode_pwd.isChecked()
        max_attempts = self._file_attempts_spin.value()
        dk = self._disguise_name_to_key.get(self._file_disguise_combo.currentText(), "none")
        method = disguise.get_methods().get(dk, {})
        suffix = method.get("suffix", ".mse") or ".dat"
        carrier = self._file_carrier_edit.text() if method.get("needs_carrier") else None

        if method.get("needs_carrier") and not carrier:
            QMessageBox.warning(self, "提示", "该伪装方式需要选择载体文件。")
            return

        out_path = (carrier + suffix) if carrier else path + suffix

        try:
            if mode_pwd:
                pwd = self._file_password_edit.text()
                if not pwd:
                    QMessageBox.warning(self, "提示", "请输入密码。")
                    return
                encrypted = crypto.encrypt_file_password_to_bytes(path, pwd, max_attempts)
            else:
                if not self.public_key_pem:
                    QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载公钥。")
                    return
                encrypted = crypto.encrypt_file_rsa_to_bytes(path, self.public_key_pem, max_attempts)

            if dk == "none":
                with open(out_path, "wb") as f:
                    f.write(encrypted)
            else:
                method["embed"](encrypted, carrier, out_path)  # type: ignore[arg-type]

            self._log(f"[成功] 已加密: {os.path.basename(path)} → {os.path.basename(out_path)} [{method['name']}]")
            self._set_status("● 加密完成", "#a6e3a1")
            QMessageBox.information(self, "完成", f"文件已加密:\n{out_path}\n伪装: {method['name']}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加密失败:\n{e}")
            self._log(f"[错误] 加密失败: {e}")

    def _on_decrypt_file(self):
        path = self._file_path_edit.text()
        if not path:
            QMessageBox.warning(self, "提示", "请先选择要解密的文件。")
            return
        mode_pwd = self._file_mode_pwd.isChecked()

        try:
            encrypted = disguise.auto_detect(path)
            base = os.path.splitext(path)[0]
            out_path = base

            if mode_pwd:
                pwd = self._file_password_edit.text()
                if not pwd:
                    QMessageBox.warning(self, "提示", "请输入密码。")
                    return
                plaintext = crypto.decrypt_bytes_password(encrypted, pwd)
            else:
                if not self.private_key_pem:
                    QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载私钥。")
                    return
                plaintext = crypto.decrypt_bytes_rsa(encrypted, self.private_key_pem)

            with open(out_path, "wb") as f:
                f.write(plaintext)

            self._log(f"[成功] 已解密: {os.path.basename(path)} → {os.path.basename(out_path)}")
            self._set_status("● 解密完成", "#a6e3a1")
            QMessageBox.information(self, "完成", f"文件已解密:\n{out_path}")
        except crypto.AttemptsExhaustedError:
            self._log(f"[错误] 文件自毁: {path} — 尝试次数耗尽!")
            self._set_status("● 文件已销毁", "#f38ba8")
            QMessageBox.critical(self, "文件已销毁", f"解密尝试次数已耗尽!\n\n{path}\n\n该文件已被安全销毁。")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"解密失败:\n{e}")
            self._log(f"[错误] 解密失败: {e}")

    # ================================================================
    # 文件夹加解密 — 事件
    # ================================================================

    def _on_folder_mode_toggle(self):
        self._folder_pwd_group.setVisible(self._folder_mode_pwd.isChecked())

    def _on_pack_mode_toggle(self, checked: bool):
        if checked:
            self._src_group.setTitle("源 (加密:选文件夹 / 解密:选.mse文件)")
            self._btn_src_file.setVisible(True)
        else:
            self._src_group.setTitle("源文件夹")
            self._btn_src_file.setVisible(False)

    def _on_browse_src_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "选择加密文件", "", "MSecret 加密文件 (*.mse);;所有文件 (*.*)"
        )
        if path:
            self._folder_src_edit.setText(path)

    def _on_browse_src_folder(self):
        path = QFileDialog.getExistingDirectory(self, "选择源文件夹")
        if path:
            self._folder_src_edit.setText(path)

    def _on_browse_dst_folder(self):
        path = QFileDialog.getExistingDirectory(self, "选择输出文件夹")
        if path:
            self._folder_dst_edit.setText(path)

    def _on_encrypt_folder(self):
        src = self._folder_src_edit.text()
        dst = self._folder_dst_edit.text()
        if not src or not dst:
            QMessageBox.warning(self, "提示", "请选择源和目标。")
            return
        if src == dst:
            QMessageBox.warning(self, "提示", "输出文件夹不能与源文件夹相同。")
            return
        if not os.path.isdir(src):
            QMessageBox.warning(self, "提示", "加密时源必须是文件夹。")
            return

        mode_pwd = self._folder_mode_pwd.isChecked()
        single = self._folder_pack_single.isChecked()
        max_attempts = self._folder_attempts_spin.value()
        dk = self._disguise_name_to_key.get(self._folder_disguise_combo.currentText(), "none")
        method = disguise.get_methods().get(dk, {})
        suffix = method.get("suffix", ".mse") or ".dat"

        if single:
            if mode_pwd:
                pwd = self._folder_password_edit.text()
                if not pwd:
                    QMessageBox.warning(self, "提示", "请输入密码。")
                    return
            elif not self.public_key_pem:
                QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载公钥。")
                return

            out_file = os.path.join(dst, os.path.basename(src.rstrip(os.sep)) + suffix)
            self._run_folder_task(
                lambda cb: self._encrypt_single(src, out_file, mode_pwd, max_attempts, dk, method, cb),
                "加密打包"
            )
        else:
            if mode_pwd:
                pwd = self._folder_password_edit.text()
                if not pwd:
                    QMessageBox.warning(self, "提示", "请输入密码。")
                    return
                self._run_folder_task(
                    lambda cb: self._encrypt_per_file(src, dst, pwd, None, max_attempts, dk, method, cb),
                    "加密"
                )
            else:
                if not self.public_key_pem:
                    QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载公钥。")
                    return
                self._run_folder_task(
                    lambda cb: self._encrypt_per_file(src, dst, None, self.public_key_pem, max_attempts, dk, method, cb),
                    "加密"
                )

    def _encrypt_single(self, src, out_file, mode_pwd, max_attempts, dk, method, cb):
        """单文件打包 + 伪装（后台调用）。"""
        tmp_enc = tempfile.mktemp(suffix=".mse")
        try:
            if mode_pwd:
                pwd = self._folder_password_edit.text()
                crypto.encrypt_folder_to_file_password(src, tmp_enc, pwd, None, max_attempts)
            else:
                crypto.encrypt_folder_to_file_rsa(src, tmp_enc, self.public_key_pem, None, max_attempts)  # type: ignore[arg-type]
            with open(tmp_enc, "rb") as f:
                encrypted = f.read()
            if dk != "none" and method.get("embed"):
                method["embed"](encrypted, None, out_file)  # type: ignore[arg-type]
            else:
                with open(out_file, "wb") as f:
                    f.write(encrypted)
        finally:
            if os.path.exists(tmp_enc):
                os.remove(tmp_enc)
        if cb:
            cb(2, 2)

    def _encrypt_per_file(self, src, dst, pwd, pub_pem, max_attempts, dk, method, cb):
        """逐文件加密 + 伪装，返回结果列表。"""
        suffix = method.get("suffix", ".mse") or ".dat"
        files = []
        for root, _d, filenames in os.walk(src):
            for fname in filenames:
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, src)
                out = os.path.join(dst, rel + suffix)
                files.append((full, out))
        total = len(files)
        results = []
        for idx, (fp, out) in enumerate(files, 1):
            os.makedirs(os.path.dirname(out), exist_ok=True)
            try:
                if pwd:
                    encrypted = crypto.encrypt_file_password_to_bytes(fp, pwd, max_attempts)
                else:
                    encrypted = crypto.encrypt_file_rsa_to_bytes(fp, pub_pem, max_attempts)
                if dk != "none" and method.get("embed"):
                    method["embed"](encrypted, None, out)  # type: ignore[arg-type]
                else:
                    with open(out, "wb") as wf:
                        wf.write(encrypted)
                results.append((fp, out))
            except Exception as e:
                results.append((fp, f"[加密失败] {e}"))
            if cb:
                cb(idx, total)
        return results

    def _on_decrypt_folder(self):
        src = self._folder_src_edit.text()
        dst = self._folder_dst_edit.text()
        if not src or not dst:
            QMessageBox.warning(self, "提示", "请选择源和目标。")
            return
        if src == dst:
            QMessageBox.warning(self, "提示", "输出文件夹不能与源文件夹相同。")
            return

        mode_pwd = self._folder_mode_pwd.isChecked()
        single = self._folder_pack_single.isChecked()

        if single:
            if not os.path.isfile(src):
                QMessageBox.warning(self, "提示", "打包解密时，源必须是加密文件。")
                return
            if mode_pwd:
                pwd = self._folder_password_edit.text()
                if not pwd:
                    QMessageBox.warning(self, "提示", "请输入密码。")
                    return
            elif not self.private_key_pem:
                QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载私钥。")
                return

            self._run_folder_task(
                lambda cb: self._decrypt_single(src, dst, mode_pwd, cb), "解密解包"
            )
        else:
            if mode_pwd:
                pwd = self._folder_password_edit.text()
                if not pwd:
                    QMessageBox.warning(self, "提示", "请输入密码。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.decrypt_folder_password(src, dst, pwd, cb), "解密"
                )
            else:
                if not self.private_key_pem:
                    QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载私钥。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.decrypt_folder_rsa(
                        src, dst, self.private_key_pem, None, cb  # type: ignore[arg-type]
                    ), "解密"
                )

    def _decrypt_single(self, src, dst, mode_pwd, cb):
        """单文件解包（后台调用）。"""
        if mode_pwd:
            pwd = self._folder_password_edit.text()
            crypto.decrypt_folder_from_file_password(src, dst, pwd, cb)
        else:
            crypto.decrypt_folder_from_file_rsa(src, dst, self.private_key_pem, None, cb)  # type: ignore[arg-type]

    def _run_folder_task(self, task_fn, action_name: str):
        self._set_status(f"● 正在{action_name}...", "#89b4fa")
        self._folder_progress.setVisible(True)
        self._folder_progress_label.setText("")

        self._worker = WorkerThread(task_fn)
        self._worker.progress.connect(lambda c, t: (
            self._folder_progress.setMaximum(t),
            self._folder_progress.setValue(c),
            self._folder_progress_label.setText(f"{c}/{t}")
        ))
        self._worker.finished.connect(lambda results: (
            self._on_folder_done(results, action_name)
        ))
        self._worker.error_occurred.connect(lambda e: (
            self._log(f"[错误] 文件夹{action_name}失败: {e}"),
            QMessageBox.critical(self, "错误", e),
            self._set_status(f"● {action_name}失败", "#f38ba8"),
            self._folder_progress.setVisible(False),
            self._folder_progress_label.setText("")
        ))
        self._worker.start()

    def _on_folder_done(self, results, action_name: str):
        self._folder_progress.setVisible(False)
        self._folder_progress.setValue(0)
        self._folder_progress_label.setText("")
        if isinstance(results, list):
            ok = sum(1 for _, dst in results if not str(dst).startswith("[解密失败"))
            fail = len(results) - ok
            self._log(f"[成功] 文件夹{action_name}完成: {ok} 成功, {fail} 失败")
            self._set_status(f"● {action_name}完成", "#a6e3a1")
            QMessageBox.information(self, "完成", f"文件夹{action_name}完成:\n{ok} 成功, {fail} 失败")
        else:
            self._log(f"[成功] 文件夹{action_name}完成。")
            self._set_status(f"● {action_name}完成", "#a6e3a1")
            QMessageBox.information(self, "完成", f"文件夹{action_name}完成。")

    # ================================================================
    # 辅助
    # ================================================================

    def _prompt_password(self, prompt: str) -> str | None:
        from PySide6.QtWidgets import QInputDialog
        text, ok = QInputDialog.getText(
            self, "输入密码", prompt, QLineEdit.EchoMode.Password
        )
        return text if ok else None


def _hsep() -> QFrame:
    f = QFrame()
    f.setFrameShape(QFrame.Shape.HLine)
    f.setStyleSheet("color: #45475a;")
    return f


def _vsep() -> QFrame:
    f = QFrame()
    f.setFrameShape(QFrame.Shape.VLine)
    f.setStyleSheet("color: #45475a;")
    return f


def main() -> None:
    import sys
    app = QApplication(sys.argv)
    app.setStyleSheet(QSS)
    window = MSecretWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
