"""MSecret GUI — 基于 PySide6 Qt 的加解密图形界面。"""

import os
import shutil
import tempfile
import threading
import time

from PySide6.QtCore import Qt, QThread, Signal, QTimer, QUrl
from PySide6.QtGui import QColor, QDesktopServices, QFont, QPalette
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QFrame, QGroupBox,
    QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPlainTextEdit, QProgressBar, QPushButton,
    QRadioButton, QSizePolicy, QSpinBox, QStatusBar,
    QTabWidget, QVBoxLayout, QWidget,
)

from msecret import crypto, disguise, key_manager

# ---------- QSS ----------

QSS = """
QMainWindow {
    background-color: #1e1e2e; color: #cdd6f4;
    font-family: "Microsoft YaHei"; font-size: 13px;
}
QWidget {
    color: #cdd6f4;
    font-family: "Microsoft YaHei"; font-size: 13px;
}
QWidget#topArea { background-color: #2e2e42; }
QTabWidget { background-color: #2e2e42; }
QTabWidget::pane { border: 1px solid #45475a; background: #1e1e2e; margin-top: 0px; }
QTabBar { background: #2e2e42; }
QTabBar::tab {
    background: #2e2e42; color: #cdd6f4; padding: 9px 20px;
    border: none; border-top-left-radius: 6px; border-top-right-radius: 6px;
    margin-right: 2px; font-weight: bold;
}
QTabBar::tab:selected { background: #89b4fa; color: #1e1e2e; }
QTabBar::tab:hover:!selected { background: #3e3e56; }
QGroupBox {
    border: 1px solid #45475a; border-radius: 8px;
    margin-top: 12px; padding-top: 16px; font-weight: bold; color: #cdd6f4;
}
QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }
QPushButton {
    background: #3e3e56; color: #cdd6f4; border: 1px solid #45475a;
    border-radius: 6px; padding: 7px 18px; font-weight: bold;
}
QPushButton:hover { background: #89b4fa; color: #1e1e2e; border-color: #89b4fa; }
QPushButton:pressed { background: #74a8f0; }
QPushButton#encryptBtn {
    background: #89b4fa; color: #1e1e2e; padding: 10px 28px; font-size: 14px;
}
QPushButton#encryptBtn:hover { background: #b4d0fb; }
QPushButton#decryptBtn {
    background: #f38ba8; color: #1e1e2e; padding: 10px 28px; font-size: 14px;
}
QPushButton#decryptBtn:hover { background: #f5a0b5; }
QLineEdit {
    background: #262637; color: #cdd6f4; border: 1px solid #45475a;
    border-radius: 6px; padding: 7px 10px; selection-background-color: #89b4fa;
}
QLineEdit:focus { border-color: #89b4fa; }
QComboBox {
    background: #262637; color: #cdd6f4; border: 1px solid #45475a;
    border-radius: 6px; padding: 6px 10px; min-width: 140px;
}
QComboBox:hover { border-color: #89b4fa; }
QComboBox::drop-down { border: none; width: 24px; }
QComboBox QAbstractItemView {
    background: #2e2e42; color: #cdd6f4;
    selection-background-color: #89b4fa; selection-color: #1e1e2e;
}
QSpinBox {
    background: #262637; color: #cdd6f4; border: 1px solid #45475a;
    border-radius: 6px; padding: 5px 8px;
}
QRadioButton { spacing: 8px; color: #cdd6f4; }
QRadioButton::indicator {
    width: 16px; height: 16px; border-radius: 8px;
}
QRadioButton::indicator:unchecked { background: #3e3e56; border: 2px solid #45475a; }
QRadioButton::indicator:checked { background: #89b4fa; border: 2px solid #89b4fa; }
QProgressBar {
    background: #262637; border: 1px solid #45475a; border-radius: 6px;
    height: 12px; text-align: center; color: #cdd6f4;
}
QProgressBar::chunk { background: #89b4fa; border-radius: 4px; }
QPlainTextEdit {
    background: #262637; color: #cdd6f4; border: 1px solid #45475a;
    border-radius: 6px; font-family: "Consolas", "Microsoft YaHei"; font-size: 12px;
}
QStatusBar { background: #2e2e42; color: #cdd6f4; border-top: 1px solid #45475a; }
QFrame#banner { background: #2e2e42; border-radius: 8px; }
QLabel#titleLabel { font-size: 18px; font-weight: bold; color: #89b4fa; }
QLabel#subtitleLabel { font-size: 12px; color: #9399b2; }
QLabel#hintLabel { font-size: 12px; color: #9399b2; }
QLabel#pathHint { font-size: 12px; color: #89b4fa; padding: 2px 6px; }
QFrame#sep { color: #45475a; }
QLabel#statusDot { font-size: 14px; font-weight: bold; }
QToolTip {
    background: #2e2e42; color: #cdd6f4; border: 1px solid #45475a;
    border-radius: 4px; padding: 4px 8px; font-size: 12px;
}
"""

# ---------- 线程 ----------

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

# ---------- 工具 ----------

def _hsep() -> QFrame:
    f = QFrame(objectName="sep"); f.setFrameShape(QFrame.Shape.HLine); return f

def _vsep() -> QFrame:
    f = QFrame(objectName="sep"); f.setFrameShape(QFrame.Shape.VLine); return f

def _hint(text: str) -> QLabel:
    return QLabel(text, objectName="hintLabel")

def _path_hint(text: str) -> QLabel:
    return QLabel(text, objectName="pathHint")

# ---------- 主窗口 ----------

class MSecretWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("MSecret — 文件加解密工具")
        self.resize(920, 720)
        self.setMinimumSize(820, 580)

        self.private_key_pem: bytes | None = None
        self.public_key_pem: bytes | None = None
        self._dk_map = {m["name"]: k for k, m in disguise.get_methods().items()}
        self._preview_dir = os.path.join(tempfile.gettempdir(), "msecret_preview")

        # 退出时清理临时预览文件
        QApplication.instance().aboutToQuit.connect(self._cleanup_preview)

        self._setup_theme()
        self._build_ui()
        self._log("MSecret 已启动。")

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
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(4)

        # 顶部: 标题 + 标签
        top = QWidget(objectName="topArea")
        tl = QVBoxLayout(top); tl.setContentsMargins(0, 0, 0, 0); tl.setSpacing(0)

        banner = QFrame(objectName="banner"); banner.setFixedHeight(44)
        bl = QHBoxLayout(banner); bl.setContentsMargins(16, 0, 16, 0)
        bl.addWidget(QLabel("MSecret", objectName="titleLabel"))
        bl.addWidget(QLabel("文件与文件夹加解密工具", objectName="subtitleLabel"))
        bl.addStretch()
        tl.addWidget(banner)

        tabs = QTabWidget()
        tabs.addTab(self._build_key_tab(), "  密钥管理  ")
        tabs.addTab(self._build_file_tab(), "  文件加解密  ")
        tabs.addTab(self._build_folder_tab(), "  文件夹加解密  ")
        tl.addWidget(tabs)
        root.addWidget(top)

        # 日志
        log_g = QGroupBox("日志")
        self._log_text = QPlainTextEdit()
        self._log_text.setReadOnly(True); self._log_text.setMaximumBlockCount(500)
        self._log_text.setFixedHeight(100)
        ll = QVBoxLayout(log_g); ll.addWidget(self._log_text)
        root.addWidget(log_g)

        # 状态栏
        self._st = QStatusBar(); self._st.showMessage("● 就绪")
        self.setStatusBar(self._st)

    # ================================================================
    # 标签页 1 — 密钥管理
    # ================================================================

    def _build_key_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page); layout.setSpacing(8)

        cols = QHBoxLayout(); cols.setSpacing(8)

        # 生成
        gen = QGroupBox("生成密钥对")
        g1 = QVBoxLayout(gen)
        g1.addWidget(QPushButton("生成 RSA-4096 密钥对",
            toolTip="生成一对新的 4096 位 RSA 密钥，用于非对称加解密",
            clicked=self._on_generate_keys))
        self._key_info = QLabel("尚未生成或加载密钥")
        self._key_info.setWordWrap(True); self._key_info.setMinimumHeight(32)
        self._key_info.setStyleSheet("color: #9399b2; font-size: 11px;")
        g1.addWidget(self._key_info)
        self._key_prog = QProgressBar(); self._key_prog.setRange(0, 0)
        self._key_prog.setVisible(False); self._key_prog.setFixedHeight(6)
        g1.addWidget(self._key_prog)
        g1.addStretch()
        cols.addWidget(gen, 1)

        # 保存
        save = QGroupBox("保存密钥")
        g2 = QVBoxLayout(save)
        g2.addWidget(QPushButton("保存私钥",
            toolTip="将私钥导出为 PEM 文件，可设密码保护", clicked=self._on_save_private))
        g2.addWidget(QPushButton("保存公钥",
            toolTip="将公钥导出为 PEM 文件，可公开分发", clicked=self._on_save_public))
        g2.addWidget(_hsep())
        g2.addWidget(QLabel("私钥保护密码 (可选):"))
        self._key_pwd = QLineEdit()
        self._key_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self._key_pwd.setPlaceholderText("留空则不加密私钥")
        g2.addWidget(self._key_pwd)
        g2.addStretch()
        cols.addWidget(save, 1)

        # 加载
        load = QGroupBox("加载密钥")
        g3 = QVBoxLayout(load)
        g3.addWidget(QPushButton("加载私钥",
            toolTip="从 PEM 文件加载私钥到内存", clicked=self._on_load_private))
        g3.addWidget(QPushButton("加载公钥",
            toolTip="从 PEM 文件加载公钥到内存", clicked=self._on_load_public))
        g3.addWidget(_hsep())
        self._key_status = QLabel('<span style="color:#6c7086">私钥</span>  '
                                  '<span style="color:#6c7086">公钥</span>')
        g3.addWidget(self._key_status)
        g3.addStretch()
        cols.addWidget(load, 1)

        layout.addLayout(cols)
        layout.addStretch()
        return page

    def _update_key_status(self):
        priv = '<span style="color:#a6e3a1">● 私钥</span>' if self.private_key_pem \
               else '<span style="color:#6c7086">○ 私钥</span>'
        pub = '<span style="color:#a6e3a1">● 公钥</span>' if self.public_key_pem \
              else '<span style="color:#6c7086">○ 公钥</span>'
        self._key_status.setText(f"{priv}  {pub}")

    # ================================================================
    # 标签页 2 — 文件加解密
    # ================================================================

    def _build_file_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page); layout.setSpacing(6)

        # 模式 + 路径 合并卡片
        card1 = QGroupBox("文件操作")
        c1 = QVBoxLayout(card1); c1.setSpacing(6)

        # 模式行
        mr = QHBoxLayout()
        self._f_mode_pwd = QRadioButton("密码模式"); self._f_mode_pwd.setChecked(True)
        self._f_mode_rsa = QRadioButton("RSA 密钥模式")
        self._f_mode_pwd.toggled.connect(self._on_file_mode_toggle)
        mr.addWidget(self._f_mode_pwd); mr.addWidget(self._f_mode_rsa); mr.addStretch()
        c1.addLayout(mr)

        # 文件选择行
        fr = QHBoxLayout()
        self._f_path = QLineEdit()
        self._f_path.setPlaceholderText("点击右侧「浏览」选择文件...")
        fr.addWidget(self._f_path, 1)
        fr.addWidget(QPushButton("浏览", clicked=self._on_browse_file,
            toolTip="选择要加密或解密的文件"))
        c1.addLayout(fr)

        # 输出提示
        self._f_out = _path_hint("")
        c1.addWidget(self._f_out)
        layout.addWidget(card1)

        # 密码 + 次数 合并卡片
        self._f_pwd_card = QGroupBox("密码与安全设置")
        pc = QVBoxLayout(self._f_pwd_card); pc.setSpacing(6)

        pr = QHBoxLayout()
        pr.addWidget(QLabel("密码:"))
        self._f_pwd = QLineEdit()
        self._f_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self._f_pwd.setPlaceholderText("输入密码")
        self._f_pwd.textChanged.connect(lambda: self._up_pw("file"))
        pr.addWidget(self._f_pwd, 1)
        self._f_pw_bar = QProgressBar()
        self._f_pw_bar.setRange(0, 5); self._f_pw_bar.setFixedWidth(80)
        self._f_pw_bar.setFixedHeight(8); self._f_pw_bar.setTextVisible(False)
        pr.addWidget(self._f_pw_bar)
        self._f_pw_lbl = _hint(""); pr.addWidget(self._f_pw_lbl)
        pr.addWidget(QLabel("强度"))
        pc.addLayout(pr)

        ar = QHBoxLayout()
        ar.addWidget(QLabel("最大解密尝试次数:"))
        self._f_att = QSpinBox(); self._f_att.setRange(0, 255)
        self._f_att.setToolTip("0=无限次；设为 3 则输错 3 次密码后文件自毁")
        ar.addWidget(self._f_att)
        ar.addWidget(QLabel("(0=无限)", objectName="hintLabel")); ar.addStretch()
        pc.addLayout(ar)
        layout.addWidget(self._f_pwd_card)

        # 伪装 + 载体 合并卡片
        dis_card = QGroupBox("伪装方式")
        dc = QVBoxLayout(dis_card); dc.setSpacing(6)

        dr = QHBoxLayout()
        dr.addWidget(QLabel("输出格式:"))
        self._f_dis = QComboBox()
        self._f_dis.addItems([m["name"] for m in disguise.get_methods().values()])
        self._f_dis.currentTextChanged.connect(self._on_file_dis_change)
        self._f_dis.setToolTip("将加密文件伪装成常见格式以提高隐蔽性")
        dr.addWidget(self._f_dis); dr.addStretch()
        dc.addLayout(dr)

        self._f_carrier_card = QWidget()
        cr = QHBoxLayout(self._f_carrier_card); cr.setContentsMargins(0, 0, 0, 0)
        self._f_carrier = QLineEdit()
        self._f_carrier.setPlaceholderText("载体文件路径...")
        cr.addWidget(self._f_carrier, 1)
        cr.addWidget(QPushButton("浏览", clicked=self._on_browse_carrier,
            toolTip="选择一张真实图片/ZIP等作为伪装外壳"))
        self._f_carrier_card.setVisible(False)
        dc.addWidget(self._f_carrier_card)
        layout.addWidget(dis_card)

        # 按钮
        br = QHBoxLayout(); br.addStretch()
        br.addWidget(QPushButton("  加 密  ", objectName="encryptBtn",
            clicked=self._on_encrypt_file))
        br.addWidget(QPushButton("  预 览  ", toolTip="解密后在窗口中查看内容，不写入文件",
            clicked=self._on_preview_file))
        br.addWidget(QPushButton("  解 密  ", objectName="decryptBtn",
            clicked=self._on_decrypt_file))
        layout.addLayout(br)
        layout.addStretch()
        return page

    # ================================================================
    # 标签页 3 — 文件夹加解密
    # ================================================================

    def _build_folder_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page); layout.setSpacing(6)

        # 模式 + 打包 横幅
        banner = QFrame(objectName="banner"); banner.setFixedHeight(40)
        bl = QHBoxLayout(banner); bl.setContentsMargins(12, 0, 12, 0)
        self._d_mode_pwd = QRadioButton("密码模式"); self._d_mode_pwd.setChecked(True)
        self._d_mode_rsa = QRadioButton("RSA 密钥模式")
        self._d_mode_pwd.toggled.connect(self._on_folder_mode_toggle)
        bl.addWidget(self._d_mode_pwd); bl.addWidget(self._d_mode_rsa)
        bl.addWidget(_vsep())
        self._d_pack_per = QRadioButton("逐文件"); self._d_pack_per.setChecked(True)
        self._d_pack_single = QRadioButton("打包为单个文件")
        self._d_pack_single.toggled.connect(self._on_pack_toggle)
        bl.addWidget(self._d_pack_per); bl.addWidget(self._d_pack_single)
        bl.addStretch()
        layout.addWidget(banner)

        # 源 + 目标
        card = QGroupBox("路径设置")
        cl = QVBoxLayout(card); cl.setSpacing(6)

        sr = QHBoxLayout()
        self._d_src = QLineEdit()
        self._d_src.setPlaceholderText("源文件夹路径...")
        sr.addWidget(self._d_src, 1)
        self._btn_src_folder = QPushButton("浏览",
            toolTip="选择源文件夹", clicked=self._on_browse_src_folder)
        sr.addWidget(self._btn_src_folder)
        self._btn_src_file = QPushButton("选择文件",
            toolTip="选择单个加密文件", clicked=self._on_browse_src_file)
        self._btn_src_file.setVisible(False)
        sr.addWidget(self._btn_src_file)
        cl.addLayout(sr)

        dr = QHBoxLayout()
        self._d_dst = QLineEdit()
        self._d_dst.setPlaceholderText("输出文件夹路径...")
        dr.addWidget(self._d_dst, 1)
        dr.addWidget(QPushButton("浏览", toolTip="选择输出目标文件夹",
            clicked=self._on_browse_dst_folder))
        cl.addLayout(dr)
        layout.addWidget(card)

        # 密码 + 强度 + 次数
        self._d_pwd_card = QGroupBox("密码与安全设置")
        pc = QVBoxLayout(self._d_pwd_card); pc.setSpacing(6)

        pr = QHBoxLayout()
        pr.addWidget(QLabel("密码:"))
        self._d_pwd = QLineEdit()
        self._d_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self._d_pwd.setPlaceholderText("输入密码")
        self._d_pwd.textChanged.connect(lambda: self._up_pw("folder"))
        pr.addWidget(self._d_pwd, 1)
        self._d_pw_bar = QProgressBar()
        self._d_pw_bar.setRange(0, 5); self._d_pw_bar.setFixedWidth(80)
        self._d_pw_bar.setFixedHeight(8); self._d_pw_bar.setTextVisible(False)
        pr.addWidget(self._d_pw_bar)
        self._d_pw_lbl = _hint(""); pr.addWidget(self._d_pw_lbl)
        pr.addWidget(QLabel("强度"))
        pc.addLayout(pr)

        ar = QHBoxLayout()
        ar.addWidget(QLabel("最大解密尝试次数:"))
        self._d_att = QSpinBox(); self._d_att.setRange(0, 255)
        self._d_att.setToolTip("0=无限次")
        ar.addWidget(self._d_att)
        ar.addWidget(QLabel("(0=无限)", objectName="hintLabel")); ar.addStretch()
        pc.addLayout(ar)
        layout.addWidget(self._d_pwd_card)

        # 伪装
        dis_card = QGroupBox("伪装方式")
        dl = QHBoxLayout(dis_card)
        dl.addWidget(QLabel("输出格式:"))
        self._d_dis = QComboBox()
        self._d_dis.addItems([m["name"] for m in disguise.get_methods().values()])
        self._d_dis.setToolTip("将加密文件伪装成常见格式")
        dl.addWidget(self._d_dis); dl.addStretch()
        layout.addWidget(dis_card)

        # 按钮
        br = QHBoxLayout(); br.addStretch()
        br.addWidget(QPushButton("  加密文件夹  ", objectName="encryptBtn",
            clicked=self._on_encrypt_folder))
        br.addWidget(QPushButton("  预 览  ", toolTip="解密到临时文件夹并用资源管理器打开",
            clicked=self._on_preview_folder))
        br.addWidget(QPushButton("  解密文件夹  ", objectName="decryptBtn",
            clicked=self._on_decrypt_folder))
        layout.addLayout(br)

        # 进度
        pr2 = QHBoxLayout()
        self._d_prog = QProgressBar(); self._d_prog.setVisible(False)
        pr2.addWidget(self._d_prog, 1)
        self._d_prog_lbl = _hint(""); pr2.addWidget(self._d_prog_lbl)
        layout.addLayout(pr2)
        layout.addStretch()
        return page

    # ================================================================
    # 密码强度
    # ================================================================

    def _calc_pw(self, pw: str) -> tuple[int, str, str]:
        if not pw: return 0, "", "#3e3e56"
        s = sum([len(pw) >= 8, len(pw) >= 14,
                 any(c.islower() for c in pw) and any(c.isupper() for c in pw),
                 any(c.isdigit() for c in pw),
                 any(not c.isalnum() for c in pw)])
        colors = ["", "#f38ba8", "#fab387", "#f9e2af", "#a6e3a1", "#89b4fa"]
        labels = ["", "弱", "较弱", "中等", "较强", "强"]
        x = min(s, 5)
        return x, labels[x], colors[x]

    def _up_pw(self, t):
        if t == "file":
            pw = self._f_pwd.text(); bar = self._f_pw_bar; lbl = self._f_pw_lbl
        else:
            pw = self._d_pwd.text(); bar = self._d_pw_bar; lbl = self._d_pw_lbl
        sc, lb, cl = self._calc_pw(pw)
        bar.setValue(sc)
        bar.setStyleSheet(f"QProgressBar::chunk {{ background: {cl}; }}")
        lbl.setText(lb); lbl.setStyleSheet(f"color: {cl}; font-size: 11px;")

    # ================================================================
    # 日志 & 状态
    # ================================================================

    def _log(self, msg: str):
        self._log_text.appendPlainText(f"{time.strftime('%H:%M:%S')}  {msg}")

    def _status(self, text: str, color: str = "#cdd6f4"):
        self._st.showMessage(text)
        self._st.setStyleSheet(
            f"QStatusBar {{ background:#2e2e42; color:{color}; "
            f"border-top:1px solid #45475a; font-weight:bold; }}")
        if color != "#cdd6f4":
            QTimer.singleShot(2500, lambda: self._st.setStyleSheet(
                "QStatusBar { background:#2e2e42; color:#cdd6f4; border-top:1px solid #45475a; }"))

    # ================================================================
    # 密钥管理 —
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
            self._key_prog.setVisible(False), self._key_prog.setRange(0, 100),
            self._status("● 就绪")))
        self._gt.start()

    def _on_keys_done(self, priv_pem, pub_pem):
        self.private_key_pem = priv_pem; self.public_key_pem = pub_pem
        fp = hex(key_manager.load_public_key(pub_pem).public_numbers().n)[2:41]
        self._key_info.setText(f"RSA-4096 已生成\n指纹: {fp}...")
        self._update_key_status()
        self._log("[成功] RSA-4096 密钥对已生成。")

    def _on_save_private(self):
        if not self.private_key_pem: return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")
        path, _ = QFileDialog.getSaveFileName(self, "保存私钥", "", "PEM (*.pem);;All (*.*)")
        if not path: return
        try:
            pwd = self._key_pwd.text() or None
            pem = key_manager.serialize_private_key(
                key_manager.load_private_key(self.private_key_pem), pwd
            ) if pwd else self.private_key_pem
            with open(path, "wb") as f: f.write(pem)
            self._log(f"[成功] 私钥已保存: {os.path.basename(path)}")
        except Exception as e: QMessageBox.critical(self, "错误", f"保存失败:\n{e}")

    def _on_save_public(self):
        if not self.public_key_pem: return QMessageBox.warning(self, "提示", "请先生成或加载公钥。")
        path, _ = QFileDialog.getSaveFileName(self, "保存公钥", "", "PEM (*.pem);;All (*.*)")
        if not path: return
        try:
            with open(path, "wb") as f: f.write(self.public_key_pem)
            self._log(f"[成功] 公钥已保存: {os.path.basename(path)}")
        except Exception as e: QMessageBox.critical(self, "错误", f"保存失败:\n{e}")

    def _on_load_private(self):
        path, _ = QFileDialog.getOpenFileName(self, "加载私钥", "", "PEM (*.pem);;All (*.*)")
        if not path: return
        try:
            with open(path, "rb") as f: pem = f.read()
            try: key_manager.load_private_key(pem); self.private_key_pem = pem
            except Exception:
                pwd, ok = QInputDialog.getText(
                    self, "输入密码", "私钥受密码保护:", QLineEdit.EchoMode.Password)
                if not ok or not pwd: return
                key_manager.load_private_key(pem, pwd); self.private_key_pem = pem
            self._update_key_status()
            self._log(f"[成功] 私钥已加载: {os.path.basename(path)}")
        except Exception as e: QMessageBox.critical(self, "错误", f"加载失败:\n{e}")

    def _on_load_public(self):
        path, _ = QFileDialog.getOpenFileName(self, "加载公钥", "", "PEM (*.pem);;All (*.*)")
        if not path: return
        try:
            with open(path, "rb") as f: pem = f.read()
            pub = key_manager.load_public_key(pem); self.public_key_pem = pem
            self._key_info.setText(f"已加载公钥\n指纹: {hex(pub.public_numbers().n)[2:41]}...")
            self._update_key_status()
            self._log(f"[成功] 公钥已加载: {os.path.basename(path)}")
        except Exception as e: QMessageBox.critical(self, "错误", f"加载失败:\n{e}")

    # ================================================================
    # 文件加解密 —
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
            self._f_out.setText(f"→ 解密输出: {p[:p.rfind('.')]}")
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
        p = self._f_path.text()
        if not p: return QMessageBox.warning(self, "提示", "请先选择文件。")
        pwd_mode = self._f_mode_pwd.isChecked()
        max_att = self._f_att.value()
        dk = self._dk_map.get(self._f_dis.currentText(), "none")
        m = disguise.get_methods().get(dk, {})
        sfx = m.get("suffix", ".mse") or ".dat"
        carrier = self._f_carrier.text() if m.get("needs_carrier") else None
        if m.get("needs_carrier") and not carrier:
            return QMessageBox.warning(self, "提示", "该伪装方式需要载体文件。")
        out = (carrier + sfx) if carrier else p + sfx

        try:
            if pwd_mode:
                pw = self._f_pwd.text()
                if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
                enc = crypto.encrypt_file_password_to_bytes(p, pw, max_att, compress=True)
            else:
                if not self.public_key_pem:
                    return QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载公钥。")
                enc = crypto.encrypt_file_rsa_to_bytes(p, self.public_key_pem, max_att, compress=True)
            if dk == "none":
                with open(out, "wb") as f: f.write(enc)
            else:
                m["embed"](enc, carrier, out)  # type: ignore[arg-type]
            self._log(f"[成功] 加密: {os.path.basename(p)} → {os.path.basename(out)} [{m['name']}]")
            self._status("● 加密完成", "#a6e3a1")
            QMessageBox.information(self, "完成", f"已加密:\n{out}\n伪装: {m['name']}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加密失败:\n{e}")
            self._log(f"[错误] 加密失败: {e}")

    def _on_decrypt_file(self):
        p = self._f_path.text()
        if not p: return QMessageBox.warning(self, "提示", "请先选择文件。")
        pwd_mode = self._f_mode_pwd.isChecked()
        try:
            enc = disguise.auto_detect(p)
            out = os.path.splitext(p)[0]
            if pwd_mode:
                pw = self._f_pwd.text()
                if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
                pt = crypto.decrypt_bytes_password(enc, pw)
            else:
                if not self.private_key_pem:
                    return QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载私钥。")
                pt = crypto.decrypt_bytes_rsa(enc, self.private_key_pem)
            with open(out, "wb") as f: f.write(pt)
            self._log(f"[成功] 解密: {os.path.basename(p)} → {os.path.basename(out)}")
            self._status("● 解密完成", "#a6e3a1")
            QMessageBox.information(self, "完成", f"已解密:\n{out}")
        except crypto.AttemptsExhaustedError:
            self._log(f"[错误] 文件自毁: {p}")
            self._status("● 文件已销毁", "#f38ba8")
            QMessageBox.critical(self, "文件已销毁", f"解密尝试次数已耗尽!\n\n{p}\n\n文件已安全销毁。")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"解密失败:\n{e}")
            self._log(f"[错误] 解密失败: {e}")

    def _cleanup_preview(self):
        """退出时安全擦除临时预览目录。"""
        if os.path.isdir(self._preview_dir):
            for fn in os.listdir(self._preview_dir):
                fp = os.path.join(self._preview_dir, fn)
                try:
                    # 随机覆写后删除
                    sz = os.path.getsize(fp)
                    for _ in range(2):
                        with open(fp, "wb") as f: f.write(os.urandom(sz))
                    os.remove(fp)
                except OSError:
                    pass
            try: shutil.rmtree(self._preview_dir, ignore_errors=True)
            except OSError: pass

    def _preview_open(self, data: bytes, name: str) -> None:
        """解密数据写入临时文件并用系统默认程序打开。"""
        os.makedirs(self._preview_dir, exist_ok=True)
        # 去掉加密后缀
        base = name
        for sfx in [".mse", ".txt", ".png", ".zip", ".jpg"]:
            if base.endswith(sfx):
                base = base[:-len(sfx)]
                break
        tmp_path = os.path.join(self._preview_dir, base)
        with open(tmp_path, "wb") as f: f.write(data)
        QDesktopServices.openUrl(QUrl.fromLocalFile(tmp_path))

    def _on_preview_file(self):
        """文件预览 — 解密后用系统默认程序打开。"""
        p = self._f_path.text()
        if not p: return QMessageBox.warning(self, "提示", "请先选择文件。")
        pwd_mode = self._f_mode_pwd.isChecked()

        try:
            enc = disguise.auto_detect(p)
            if pwd_mode:
                pw = self._f_pwd.text()
                if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
                pt = crypto.decrypt_bytes_password(enc, pw)
            else:
                if not self.private_key_pem:
                    return QMessageBox.warning(self, "提示", "请先在「密钥管理」中生成或加载私钥。")
                pt = crypto.decrypt_bytes_rsa(enc, self.private_key_pem)

            self._preview_open(pt, os.path.basename(p))
            self._log(f"[成功] 预览: {os.path.basename(p)}")
            self._status("● 预览就绪", "#a6e3a1")
        except crypto.AttemptsExhaustedError:
            self._log(f"[错误] 文件自毁: {p}")
            self._status("● 文件已销毁", "#f38ba8")
            QMessageBox.critical(self, "文件已销毁", f"解密尝试次数已耗尽!\n\n{p}")
        except Exception as e:
            self._log(f"[错误] 预览失败: {e}")
            self._status("● 密钥不匹配", "#f38ba8")
            QMessageBox.warning(self, "密钥不匹配", f"解密失败，密钥不匹配。\n\n{e}")

    def _on_preview_folder(self):
        """文件夹预览 — 解密到临时目录并用资源管理器打开。"""
        src = self._d_src.text()
        if not src: return QMessageBox.warning(self, "提示", "请选择源。")
        pwd_mode = self._d_mode_pwd.isChecked()
        single = self._d_pack_single.isChecked()

        try:
            if single:
                if not os.path.isfile(src):
                    return QMessageBox.warning(self, "提示", "打包模式下请选择加密文件。")
                enc = disguise.auto_detect(src)
                if pwd_mode:
                    pw = self._d_pwd.text()
                    if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
                    pt = crypto.decrypt_bytes_password(enc, pw)
                else:
                    if not self.private_key_pem:
                        return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")
                    pt = crypto.decrypt_bytes_rsa(enc, self.private_key_pem)

                # 解 tar 到临时目录
                base = os.path.splitext(os.path.basename(src))[0]
                extract_dir = os.path.join(self._preview_dir, base)
                os.makedirs(extract_dir, exist_ok=True)
                import io as _io, tarfile as _tarfile
                with _tarfile.open(fileobj=_io.BytesIO(pt), mode="r") as tar:
                    tar.extractall(path=extract_dir)
                QDesktopServices.openUrl(QUrl.fromLocalFile(extract_dir))
                self._log(f"[成功] 预览文件夹: {os.path.basename(src)} → {len(os.listdir(extract_dir))} 个文件")
            else:
                # 逐文件模式: 预览源文件夹中第一个文件
                return QMessageBox.information(
                    self, "提示", "逐文件模式下请切换到「文件加解密」标签页预览单个文件。")
        except crypto.AttemptsExhaustedError:
            self._log(f"[错误] 文件自毁: {src}")
            self._status("● 文件已销毁", "#f38ba8")
            QMessageBox.critical(self, "文件已销毁", f"解密尝试次数已耗尽!\n\n{src}")
        except Exception as e:
            self._log(f"[错误] 预览失败: {e}")
            self._status("● 密钥不匹配", "#f38ba8")
            QMessageBox.warning(self, "密钥不匹配", f"解密失败，密钥不匹配。\n\n{e}")

    # ================================================================
    # 文件夹加解密 —
    # ================================================================

    def _on_folder_mode_toggle(self):
        self._d_pwd_card.setVisible(self._d_mode_pwd.isChecked())

    def _on_pack_toggle(self, checked: bool):
        if checked:
            self._btn_src_file.setVisible(True)
        else:
            self._btn_src_file.setVisible(False)

    def _on_browse_src_file(self):
        p, _ = QFileDialog.getOpenFileName(self, "选择加密文件", "",
                                           "MSecret (*.mse);;All (*.*)")
        if p: self._d_src.setText(p)

    def _on_browse_src_folder(self):
        p = QFileDialog.getExistingDirectory(self, "选择源文件夹")
        if p: self._d_src.setText(p)

    def _on_browse_dst_folder(self):
        p = QFileDialog.getExistingDirectory(self, "选择输出文件夹")
        if p: self._d_dst.setText(p)

    def _on_encrypt_folder(self):
        src = self._d_src.text(); dst = self._d_dst.text()
        if not src or not dst: return QMessageBox.warning(self, "提示", "请选择源和目标。")
        if src == dst: return QMessageBox.warning(self, "提示", "输出文件夹不能与源相同。")
        if not os.path.isdir(src): return QMessageBox.warning(self, "提示", "源必须是文件夹。")

        pwd_mode = self._d_mode_pwd.isChecked()
        single = self._d_pack_single.isChecked()
        max_att = self._d_att.value()
        dk = self._dk_map.get(self._d_dis.currentText(), "none")
        m = disguise.get_methods().get(dk, {})
        sfx = m.get("suffix", ".mse") or ".dat"

        if single:
            if pwd_mode:
                pw = self._d_pwd.text()
                if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
            elif not self.public_key_pem:
                return QMessageBox.warning(self, "提示", "请先生成或加载公钥。")
            out = os.path.join(dst, os.path.basename(src.rstrip(os.sep)) + sfx)
            self._run_task(lambda cb: self._enc_single(src, out, pwd_mode, max_att, dk, m, cb), "加密打包")
        else:
            if pwd_mode:
                pw = self._d_pwd.text()
                if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
                self._run_task(lambda cb: self._enc_multi(src, dst, pw, None, max_att, dk, m, cb), "加密")
            else:
                if not self.public_key_pem:
                    return QMessageBox.warning(self, "提示", "请先生成或加载公钥。")
                self._run_task(lambda cb: self._enc_multi(src, dst, None, self.public_key_pem, max_att, dk, m, cb), "加密")

    def _enc_single(self, src, out, pwd_mode, max_att, dk, m, cb):
        tmp = tempfile.mktemp(suffix=".mse")
        try:
            if pwd_mode:
                crypto.encrypt_folder_to_file_password(src, tmp, self._d_pwd.text(), None, max_att, compress=True)
            else:
                crypto.encrypt_folder_to_file_rsa(src, tmp, self.public_key_pem, None, max_att, compress=True)  # type: ignore[arg-type]
            with open(tmp, "rb") as f: enc = f.read()
            if dk != "none" and m.get("embed"):
                m["embed"](enc, None, out)  # type: ignore[arg-type]
            else:
                with open(out, "wb") as f: f.write(enc)
        finally:
            if os.path.exists(tmp): os.remove(tmp)
        if cb: cb(2, 2)

    def _enc_multi(self, src, dst, pwd, pub_pem, max_att, dk, m, cb):
        """并行逐文件加密 + 伪装。"""
        from concurrent.futures import ThreadPoolExecutor, as_completed
        sfx = m.get("suffix", ".mse") or ".dat"
        flist = []
        for root, _, files in os.walk(src):
            for fn in files:
                fp = os.path.join(root, fn)
                flist.append((fp, os.path.join(dst, os.path.relpath(fp, src) + sfx)))
        total = len(flist)
        w = min(os.cpu_count() or 4, total, 8) if total > 1 else 1
        results = [None] * total
        lock = threading.Lock(); done = 0

        def _task(idx, fp, out):
            os.makedirs(os.path.dirname(out), exist_ok=True)
            try:
                enc = crypto.encrypt_file_password_to_bytes(fp, pwd, max_att, compress=True) if pwd \
                      else crypto.encrypt_file_rsa_to_bytes(fp, pub_pem, max_att, compress=True)
                if dk != "none" and m.get("embed"):
                    m["embed"](enc, None, out)  # type: ignore[arg-type]
                else:
                    with open(out, "wb") as f: f.write(enc)
                return (idx, (fp, out))
            except Exception as e:
                return (idx, (fp, f"[加密失败] {e}"))

        with ThreadPoolExecutor(max_workers=w) as ex:
            futs = {ex.submit(_task, i, fp, out): i for i, (fp, out) in enumerate(flist)}
            for _f in as_completed(futs):
                idx, r = _f.result()
                with lock:
                    results[idx] = r
                    done += 1
                    if cb: cb(done, total)
        return results

    def _on_decrypt_folder(self):
        src = self._d_src.text(); dst = self._d_dst.text()
        if not src or not dst: return QMessageBox.warning(self, "提示", "请选择源和目标。")
        if src == dst: return QMessageBox.warning(self, "提示", "输出文件夹不能与源相同。")
        pwd_mode = self._d_mode_pwd.isChecked(); single = self._d_pack_single.isChecked()

        if single:
            if not os.path.isfile(src):
                return QMessageBox.warning(self, "提示", "打包解密时源必须是加密文件。")
            if pwd_mode:
                pw = self._d_pwd.text()
                if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
            elif not self.private_key_pem:
                return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")
            self._run_task(lambda cb: self._dec_single(src, dst, pwd_mode, cb), "解密解包")
        else:
            if pwd_mode:
                pw = self._d_pwd.text()
                if not pw: return QMessageBox.warning(self, "提示", "请输入密码。")
                self._run_task(lambda cb: crypto.decrypt_folder_password_parallel(src, dst, pw, cb), "解密")
            else:
                if not self.private_key_pem:
                    return QMessageBox.warning(self, "提示", "请先生成或加载私钥。")
                self._run_task(lambda cb: crypto.decrypt_folder_rsa_parallel(
                    src, dst, self.private_key_pem, None, cb  # type: ignore[arg-type]
                ), "解密")

    def _dec_single(self, src, dst, pwd_mode, cb):
        if pwd_mode:
            crypto.decrypt_folder_from_file_password(src, dst, self._d_pwd.text(), cb)
        else:
            crypto.decrypt_folder_from_file_rsa(src, dst, self.private_key_pem, None, cb)  # type: ignore[arg-type]

    def _run_task(self, task_fn, action: str):
        self._status(f"● 正在{action}...", "#89b4fa")
        self._d_prog.setVisible(True); self._d_prog_lbl.setText("")

        self._worker = WorkerThread(task_fn)
        self._worker.progress.connect(lambda c, t: (
            self._d_prog.setMaximum(t), self._d_prog.setValue(c),
            self._d_prog_lbl.setText(f"{c}/{t}  ({int(c/t*100) if t else 0}%)")
        ))
        self._worker.finished.connect(lambda r: self._on_task_done(r, action))
        self._worker.error_occurred.connect(lambda e: (
            self._log(f"[错误] {action}失败: {e}"),
            QMessageBox.critical(self, "错误", e),
            self._status(f"● {action}失败", "#f38ba8"),
            self._d_prog.setVisible(False), self._d_prog_lbl.setText("")
        ))
        self._worker.start()

    def _on_task_done(self, results, action: str):
        self._d_prog.setVisible(False); self._d_prog.setValue(0); self._d_prog_lbl.setText("")
        if isinstance(results, list):
            ok = sum(1 for _, d in results if not str(d).startswith("[解密失败]"))
            self._log(f"[成功] {action}完成: {ok} 成功, {len(results)-ok} 失败")
            self._status(f"● {action}完成", "#a6e3a1")
            QMessageBox.information(self, "完成", f"{action}完成:\n{ok} 成功, {len(results)-ok} 失败")
        else:
            self._log(f"[成功] {action}完成。")
            self._status(f"● {action}完成", "#a6e3a1")
            QMessageBox.information(self, "完成", f"{action}完成。")


# ---------- 入口 ----------

# ---------- 入口 ----------

def main() -> None:
    import sys
    app = QApplication(sys.argv)
    app.setStyleSheet(QSS)
    w = MSecretWindow(); w.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
