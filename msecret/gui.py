"""MSecret GUI — 基于 Tkinter 的加解密图形界面。

三个标签页:
- 密钥管理: 生成/保存/加载 RSA 密钥对
- 文件加解密: 单文件加密与解密
- 文件夹加解密: 批量文件夹加密与解密
"""

import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from msecret import crypto, disguise, key_manager

# ---------- 主题配色 ----------

CLR = {
    "bg": "#1e1e2e",
    "surface": "#262637",
    "surface2": "#2e2e42",
    "fg": "#cdd6f4",
    "fg_dim": "#9399b2",
    "accent": "#89b4fa",
    "accent_hover": "#b4d0fb",
    "success": "#a6e3a1",
    "warn": "#fab387",
    "error": "#f38ba8",
    "border": "#45475a",
}

FONT = ("Microsoft YaHei", 10)
FONT_BOLD = ("Microsoft YaHei", 10, "bold")
FONT_SMALL = ("Microsoft YaHei", 9)
FONT_TITLE = ("Microsoft YaHei", 12, "bold")

PAD = {"padx": 10, "pady": 6}
PAD_SM = {"padx": 6, "pady": 3}

# ---------- 工具 ----------

def _timestamp() -> str:
    return time.strftime("%H:%M:%S")


# ---------- 主应用 ----------

class MSecretApp:
    """主应用窗口。"""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("MSecret — 文件加解密工具")
        self.root.geometry("920x740")
        self.root.minsize(800, 600)
        self.root.configure(bg=CLR["bg"])

        # 密钥状态
        self.private_key_pem: bytes | None = None
        self.public_key_pem: bytes | None = None

        # 日志队列
        self._log_queue: queue.Queue[str] = queue.Queue()
        # 状态恢复定时器
        self._status_revert_id: str | None = None

        self._setup_theme()
        self._build_ui()
        self._poll_log_queue()
        self._log("[信息]", "MSecret 已启动。")

    # ================================================================
    # 主题
    # ================================================================

    def _setup_theme(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass  # 回退默认主题

        # 通用
        style.configure(".", background=CLR["bg"], foreground=CLR["fg"], font=FONT)
        style.configure("TFrame", background=CLR["bg"])
        style.configure("TLabelframe", background=CLR["bg"], foreground=CLR["fg"])
        style.configure("TLabelframe.Label", background=CLR["bg"], foreground=CLR["fg"], font=FONT_BOLD)
        style.configure("TLabel", background=CLR["bg"], foreground=CLR["fg"], font=FONT)

        # Notebook
        style.configure("TNotebook", background=CLR["bg"], borderwidth=0, tabmargins=[2, 5, 2, 0])
        style.configure("TNotebook.Tab", background=CLR["surface2"], foreground=CLR["fg"],
                        padding=[16, 6], font=FONT_BOLD, borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", CLR["accent"]), ("active", CLR["surface"])],
                  foreground=[("selected", CLR["bg"])])

        # Button
        style.configure("TButton", background=CLR["surface2"], foreground=CLR["fg"],
                        padding=[14, 5], font=FONT, borderwidth=1, relief="flat")
        style.map("TButton",
                  background=[("active", CLR["accent"]), ("pressed", CLR["accent"])],
                  foreground=[("active", CLR["bg"])])
        # 主操作按钮 (加密/解密)
        style.configure("Accent.TButton", background=CLR["accent"], foreground=CLR["bg"],
                        padding=[18, 6], font=FONT_BOLD)
        style.map("Accent.TButton", background=[("active", CLR["accent_hover"])])
        # 危险按钮
        style.configure("Danger.TButton", background=CLR["error"], foreground=CLR["bg"],
                        padding=[14, 5], font=FONT)
        style.map("Danger.TButton", background=[("active", "#f5a0b5")])

        # Entry
        style.configure("TEntry", fieldbackground=CLR["surface"], foreground=CLR["fg"],
                        padding=[8, 4], borderwidth=1, relief="solid")
        style.map("TEntry", fieldbackground=[("focus", CLR["surface2"])])

        # Radiobutton
        style.configure("TRadiobutton", background=CLR["bg"], foreground=CLR["fg"], font=FONT)
        style.map("TRadiobutton", background=[("active", CLR["bg"])])

        # Spinbox
        style.configure("TSpinbox", fieldbackground=CLR["surface"], foreground=CLR["fg"],
                        arrowcolor=CLR["fg"], padding=[6, 3])

        # Progressbar
        style.configure("TProgressbar", background=CLR["accent"], troughcolor=CLR["surface"],
                        borderwidth=0, thickness=10)

        # Separator
        style.configure("TSeparator", background=CLR["border"])

        # 全局 tk 控件覆盖
        self.root.option_add("*Text.Background", CLR["surface"])
        self.root.option_add("*Text.Foreground", CLR["fg"])
        self.root.option_add("*Text.Font", FONT)
        self.root.option_add("*Text.InsertBackground", CLR["fg"])

    # ================================================================
    # UI 搭建 — 骨架
    # ================================================================

    def _build_ui(self) -> None:
        # 顶部标题栏
        title_bar = tk.Frame(self.root, bg=CLR["surface"], height=44)
        title_bar.pack(fill="x")
        title_bar.pack_propagate(False)
        tk.Label(title_bar, text="MSecret", font=FONT_TITLE,
                 bg=CLR["surface"], fg=CLR["accent"]).pack(side="left", padx=16, pady=8)
        tk.Label(title_bar, text="文件与文件夹加解密工具", font=FONT_SMALL,
                 bg=CLR["surface"], fg=CLR["fg_dim"]).pack(side="left", pady=10)

        # Notebook
        notebook = ttk.Notebook(self.root)
        notebook.pack(expand=True, fill="both", padx=8, pady=(0, 4))

        key_frame = ttk.Frame(notebook)
        self._build_key_tab(key_frame)
        notebook.add(key_frame, text="  密钥管理  ")

        file_frame = ttk.Frame(notebook)
        self._build_file_tab(file_frame)
        notebook.add(file_frame, text="  文件加解密  ")

        folder_frame = ttk.Frame(notebook)
        self._build_folder_tab(folder_frame)
        notebook.add(folder_frame, text="  文件夹加解密  ")

        # 底部: 日志 + 状态栏
        bottom = ttk.Frame(self.root)
        bottom.pack(side="bottom", fill="x", padx=8, pady=(0, 4))

        log_frame = ttk.LabelFrame(bottom, text="日志")
        log_frame.pack(fill="x", pady=(0, 4))
        self._log_text = tk.Text(log_frame, height=6, state="disabled", wrap="word",
                                 bg=CLR["surface"], fg=CLR["fg"], font=FONT_SMALL,
                                 relief="flat", borderwidth=0, padx=8, pady=4)
        log_scroll = ttk.Scrollbar(log_frame, command=self._log_text.yview)
        self._log_text.configure(yscrollcommand=log_scroll.set)
        self._log_text.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")

        self._status_var = tk.StringVar(value="● 就绪")
        self._status_bar = tk.Label(bottom, textvariable=self._status_var,
                                    anchor="w", font=FONT_SMALL, padx=12, pady=4,
                                    bg=CLR["border"], fg=CLR["fg"])
        self._status_bar.pack(fill="x")

    # ================================================================
    # 标签页 1 — 密钥管理 (三栏并排)
    # ================================================================

    def _build_key_tab(self, parent: ttk.Frame) -> None:
        # 上部: 三栏并排
        cols = ttk.Frame(parent)
        cols.pack(fill="x", **PAD)

        # 栏 1 — 生成
        col1 = ttk.Frame(cols)
        col1.pack(side="left", fill="both", expand=True, padx=(0, 6))
        gen_frame = ttk.LabelFrame(col1, text="生成密钥对")
        gen_frame.pack(fill="both", expand=True)
        ttk.Button(gen_frame, text="生成 RSA-4096 密钥对",
                   command=self._on_generate_keys).pack(**PAD)
        self._key_info_var = tk.StringVar(value="尚未生成或加载密钥")
        ttk.Label(gen_frame, textvariable=self._key_info_var, font=FONT_SMALL,
                  foreground=CLR["fg_dim"], wraplength=240).pack(**PAD)
        self._key_progress = ttk.Progressbar(gen_frame, mode="indeterminate", length=200)

        # 栏 2 — 保存
        col2 = ttk.Frame(cols)
        col2.pack(side="left", fill="both", expand=True, padx=6)
        save_frame = ttk.LabelFrame(col2, text="保存密钥到文件")
        save_frame.pack(fill="both", expand=True)
        ttk.Button(save_frame, text="保存私钥", command=self._on_save_private).pack(fill="x", **PAD_SM)
        ttk.Button(save_frame, text="保存公钥", command=self._on_save_public).pack(fill="x", **PAD_SM)
        ttk.Separator(save_frame, orient="horizontal").pack(fill="x", padx=8, pady=4)
        ttk.Label(save_frame, text="私钥保护密码 (可选):").pack(anchor="w", padx=8, pady=(4, 0))
        self._key_password_var = tk.StringVar()
        ttk.Entry(save_frame, textvariable=self._key_password_var, show="*").pack(fill="x", padx=8, pady=4)

        # 栏 3 — 加载
        col3 = ttk.Frame(cols)
        col3.pack(side="left", fill="both", expand=True, padx=(6, 0))
        load_frame = ttk.LabelFrame(col3, text="从文件加载密钥")
        load_frame.pack(fill="both", expand=True)
        ttk.Button(load_frame, text="加载私钥", command=self._on_load_private).pack(fill="x", **PAD_SM)
        ttk.Button(load_frame, text="加载公钥", command=self._on_load_public).pack(fill="x", **PAD_SM)
        ttk.Separator(load_frame, orient="horizontal").pack(fill="x", padx=8, pady=4)
        self._loaded_status_var = tk.StringVar(value="私钥: ✗    公钥: ✗")
        ttk.Label(load_frame, textvariable=self._loaded_status_var).pack(padx=8, pady=4)

    # ================================================================
    # 标签页 2 — 文件加解密
    # ================================================================

    def _build_file_tab(self, parent: ttk.Frame) -> None:
        # 模式选择 (横幅)
        banner = tk.Frame(parent, bg=CLR["surface"], height=36)
        banner.pack(fill="x", **PAD)
        banner.pack_propagate(False)
        self._file_mode_var = tk.StringVar(value="password")
        ttk.Radiobutton(banner, text="密码模式", variable=self._file_mode_var,
                        value="password", command=self._on_file_mode_change).pack(side="left", padx=16, pady=6)
        ttk.Radiobutton(banner, text="RSA 密钥模式", variable=self._file_mode_var,
                        value="rsa", command=self._on_file_mode_change).pack(side="left", padx=16, pady=6)

        # 文件选择
        pick_frame = ttk.LabelFrame(parent, text="选择文件")
        pick_frame.pack(fill="x", **PAD)
        row = ttk.Frame(pick_frame)
        row.pack(fill="x", **PAD)
        self._file_path_var = tk.StringVar()
        ttk.Entry(row, textvariable=self._file_path_var, font=FONT).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(row, text=" 浏 览 ", command=self._on_browse_file,
                   style="Accent.TButton").pack(side="right", padx=6)

        self._file_output_var = tk.StringVar()
        ttk.Label(pick_frame, textvariable=self._file_output_var,
                  foreground=CLR["fg_dim"], font=FONT_SMALL).pack(anchor="w", padx=10, pady=(0, 6))

        # 密码 + 强度
        self._file_password_frame = ttk.Frame(parent)
        self._file_password_frame.pack(fill="x", **PAD)
        ttk.Label(self._file_password_frame, text="密码:").pack(side="left")
        self._file_password_var = tk.StringVar()
        self._file_password_var.trace_add("write", lambda *a: self._update_pw_strength("file"))
        pw_entry = ttk.Entry(self._file_password_frame, textvariable=self._file_password_var,
                             show="*", width=36)
        pw_entry.pack(side="left", padx=6)
        pw_entry.bind("<KeyRelease>", lambda e: self._update_pw_strength("file"))
        # 强度条
        self._file_pw_bar = tk.Canvas(self._file_password_frame, width=100, height=8,
                                      bg=CLR["surface"], highlightthickness=0)
        self._file_pw_bar.pack(side="left", padx=6)
        self._file_pw_label = ttk.Label(self._file_password_frame, text="", font=FONT_SMALL,
                                        foreground=CLR["fg_dim"])
        self._file_pw_label.pack(side="left")

        # 次数限制
        attempts_frame = ttk.Frame(parent)
        attempts_frame.pack(fill="x", **PAD)
        ttk.Label(attempts_frame, text="最大解密尝试次数 (0=无限):").pack(side="left")
        self._file_attempts_var = tk.IntVar(value=0)
        ttk.Spinbox(attempts_frame, from_=0, to=255, textvariable=self._file_attempts_var,
                    width=5).pack(side="left", padx=6)

        # 伪装方式
        disguise_frame = ttk.Frame(parent)
        disguise_frame.pack(fill="x", **PAD)
        ttk.Label(disguise_frame, text="伪装方式:").pack(side="left")
        methods = disguise.get_methods()
        self._file_disguise_var = tk.StringVar(value="无伪装")
        self._file_disguise_combo = ttk.Combobox(
            disguise_frame, textvariable=self._file_disguise_var,
            values=[m["name"] for m in methods.values()],
            state="readonly", width=16,
        )
        self._file_disguise_combo.pack(side="left", padx=6)
        self._file_disguise_combo.bind("<<ComboboxSelected>>", self._on_file_disguise_change)
        self._disguise_name_to_key = {m["name"]: k for k, m in methods.items()}

        # 载体文件
        self._file_carrier_frame = ttk.Frame(parent)
        ttk.Label(self._file_carrier_frame, text="载体文件:").pack(side="left")
        self._file_carrier_var = tk.StringVar()
        ttk.Entry(self._file_carrier_frame, textvariable=self._file_carrier_var,
                  width=30).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(self._file_carrier_frame, text="浏览", command=self._on_browse_file_carrier,
                   style="Accent.TButton").pack(side="right", padx=4)
        self._file_carrier_label = ttk.Label(parent, text="", font=FONT_SMALL,
                                             foreground=CLR["warn"])

        # 输出提示
        self._file_output_var = tk.StringVar()
        ttk.Label(parent, textvariable=self._file_output_var, foreground=CLR["fg_dim"],
                  font=FONT_SMALL).pack(anchor="w", padx=10, pady=(4, 0))

        # 操作按钮
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill="x", **PAD)
        ttk.Button(btn_frame, text="  加 密  ", command=self._on_encrypt_file,
                   style="Accent.TButton").pack(side="left", padx=6)
        ttk.Button(btn_frame, text="  解 密  ", command=self._on_decrypt_file,
                   style="Danger.TButton").pack(side="left", padx=6)

    # ================================================================
    # 标签页 3 — 文件夹加解密
    # ================================================================

    def _build_folder_tab(self, parent: ttk.Frame) -> None:
        # 模式 + 打包横幅
        banner = tk.Frame(parent, bg=CLR["surface"], height=36)
        banner.pack(fill="x", **PAD)
        banner.pack_propagate(False)
        self._folder_mode_var = tk.StringVar(value="password")
        ttk.Radiobutton(banner, text="密码模式", variable=self._folder_mode_var,
                        value="password", command=self._on_folder_mode_change).pack(side="left", padx=16, pady=6)
        ttk.Radiobutton(banner, text="RSA 密钥模式", variable=self._folder_mode_var,
                        value="rsa", command=self._on_folder_mode_change).pack(side="left", padx=16, pady=6)
        ttk.Separator(banner, orient="vertical").pack(side="left", fill="y", padx=10, pady=4)
        self._folder_pack_var = tk.StringVar(value="per_file")
        ttk.Radiobutton(banner, text="每个文件单独加密", variable=self._folder_pack_var,
                        value="per_file", command=self._on_pack_mode_change).pack(side="left", padx=14, pady=6)
        ttk.Radiobutton(banner, text="打包为单个文件", variable=self._folder_pack_var,
                        value="single_file", command=self._on_pack_mode_change).pack(side="left", padx=14, pady=6)

        # 源
        self._src_frame = ttk.LabelFrame(parent, text="源文件夹")
        self._src_frame.pack(fill="x", **PAD)
        row1 = ttk.Frame(self._src_frame)
        row1.pack(fill="x", **PAD)
        self._folder_src_var = tk.StringVar()
        ttk.Entry(row1, textvariable=self._folder_src_var, font=FONT).pack(
            side="left", fill="x", expand=True
        )
        self._btn_browse_src_file = ttk.Button(row1, text="选择文件", command=self._on_browse_src_file)
        self._btn_browse_src_folder = ttk.Button(row1, text=" 浏 览 ", command=self._on_browse_src_folder,
                                                 style="Accent.TButton")
        self._btn_browse_src_folder.pack(side="right", padx=4)

        # 目标
        dst_frame = ttk.LabelFrame(parent, text="输出文件夹")
        dst_frame.pack(fill="x", **PAD)
        row2 = ttk.Frame(dst_frame)
        row2.pack(fill="x", **PAD)
        self._folder_dst_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self._folder_dst_var, font=FONT).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(row2, text=" 浏 览 ", command=self._on_browse_dst_folder,
                   style="Accent.TButton").pack(side="right", padx=4)

        # 密码 + 强度
        self._folder_password_frame = ttk.Frame(parent)
        self._folder_password_frame.pack(fill="x", **PAD)
        ttk.Label(self._folder_password_frame, text="密码:").pack(side="left")
        self._folder_password_var = tk.StringVar()
        self._folder_password_var.trace_add("write", lambda *a: self._update_pw_strength("folder"))
        pw_entry = ttk.Entry(self._folder_password_frame, textvariable=self._folder_password_var,
                             show="*", width=36)
        pw_entry.pack(side="left", padx=6)
        pw_entry.bind("<KeyRelease>", lambda e: self._update_pw_strength("folder"))
        self._folder_pw_bar = tk.Canvas(self._folder_password_frame, width=100, height=8,
                                        bg=CLR["surface"], highlightthickness=0)
        self._folder_pw_bar.pack(side="left", padx=6)
        self._folder_pw_label = ttk.Label(self._folder_password_frame, text="", font=FONT_SMALL,
                                          foreground=CLR["fg_dim"])
        self._folder_pw_label.pack(side="left")

        # 次数限制
        attempts_frame = ttk.Frame(parent)
        attempts_frame.pack(fill="x", **PAD)
        ttk.Label(attempts_frame, text="最大解密尝试次数 (0=无限):").pack(side="left")
        self._folder_attempts_var = tk.IntVar(value=0)
        ttk.Spinbox(attempts_frame, from_=0, to=255, textvariable=self._folder_attempts_var,
                    width=5).pack(side="left", padx=6)

        # 伪装方式
        folder_disguise_frame = ttk.Frame(parent)
        folder_disguise_frame.pack(fill="x", **PAD)
        ttk.Label(folder_disguise_frame, text="伪装方式:").pack(side="left")
        self._folder_disguise_var = tk.StringVar(value="无伪装")
        self._folder_disguise_combo = ttk.Combobox(
            folder_disguise_frame, textvariable=self._folder_disguise_var,
            values=[m["name"] for m in disguise.get_methods().values()],
            state="readonly", width=16,
        )
        self._folder_disguise_combo.pack(side="left", padx=6)
        self._folder_disguise_combo.bind("<<ComboboxSelected>>", self._on_folder_disguise_change)

        # 操作按钮
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill="x", **PAD)
        ttk.Button(btn_frame, text="  加密文件夹  ", command=self._on_encrypt_folder,
                   style="Accent.TButton").pack(side="left", padx=6)
        ttk.Button(btn_frame, text="  解密文件夹  ", command=self._on_decrypt_folder,
                   style="Danger.TButton").pack(side="left", padx=6)

        # 进度
        prog_frame = ttk.Frame(parent)
        prog_frame.pack(fill="x", **PAD)
        self._folder_progress = ttk.Progressbar(prog_frame, mode="determinate", length=400)
        self._folder_progress.pack(side="left", fill="x", expand=True, padx=4)
        self._folder_progress_var = tk.StringVar(value="")
        ttk.Label(prog_frame, textvariable=self._folder_progress_var,
                  font=FONT_SMALL, foreground=CLR["fg_dim"]).pack(side="right", padx=6)

    # ================================================================
    # 密码强度
    # ================================================================

    def _calc_pw_strength(self, pw: str) -> tuple[int, str]:
        if not pw:
            return 0, ""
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
        labels = ["", "弱", "较弱", "中等", "较强", "强"]
        return min(score, 5), labels[min(score, 5)]

    def _update_pw_strength(self, target: str) -> None:
        if target == "file":
            pw = self._file_password_var.get()
            bar = self._file_pw_bar
            lbl = self._file_pw_label
        else:
            pw = self._folder_password_var.get()
            bar = self._folder_pw_bar
            lbl = self._folder_pw_label

        score, label = self._calc_pw_strength(pw)
        colors = ["", CLR["error"], "#fab387", "#f9e2af", CLR["success"], CLR["accent"]]
        bar.delete("all")
        if score > 0:
            w = 100 * score / 5
            bar.create_rectangle(0, 0, w, 8, fill=colors[score], outline="", width=0)
        lbl.configure(text=label, foreground=colors[score] if score > 0 else CLR["fg_dim"])

    # ================================================================
    # 日志 & 状态
    # ================================================================

    def _log(self, tag: str = "[信息]", message: str = "") -> None:
        self._log_queue.put(f"{_timestamp()} {tag} {message}")

    def _poll_log_queue(self) -> None:
        while True:
            try:
                msg = self._log_queue.get_nowait()
            except queue.Empty:
                break
            self._log_text.configure(state="normal")

            # 根据标签着色
            tag_end = msg.index("] ", _timestamp().__len__()) + 2 if "] " in msg else len(msg)
            self._log_text.insert("end", msg[:tag_end])
            body = msg[tag_end:]
            if body:
                self._log_text.insert("end", body)

            # 颜色标记
            if "[成功]" in msg:
                self._log_text.tag_add("success", "end-1c linestart", "end-1c")
                self._log_text.tag_configure("success", foreground=CLR["success"])
            elif "[错误]" in msg or "失败" in msg:
                self._log_text.tag_add("error", "end-1c linestart", "end-1c")
                self._log_text.tag_configure("error", foreground=CLR["error"])

            self._log_text.insert("end", "\n")
            self._log_text.see("end")
            self._log_text.configure(state="disabled")
        self.root.after(200, self._poll_log_queue)

    def _set_status(self, text: str, color: str | None = None) -> None:
        self._status_var.set(text)
        if color:
            self._status_bar.configure(bg=color)
            # 2 秒后恢复
            if self._status_revert_id:
                self.root.after_cancel(self._status_revert_id)
            self._status_revert_id = self.root.after(2000, lambda: (
                self._status_bar.configure(bg=CLR["border"]),
                setattr(self, "_status_revert_id", None)
            ))

    # ================================================================
    # 密钥管理 — 事件处理
    # ================================================================

    def _on_generate_keys(self) -> None:
        self._set_status("● 正在生成密钥对...", CLR["accent"])
        self._key_progress.pack(**PAD)
        self._key_progress.start()

        def _task() -> None:
            try:
                priv, pub = key_manager.generate_key_pair()
                self.private_key_pem = key_manager.serialize_private_key(priv)
                self.public_key_pem = key_manager.serialize_public_key(pub)
                pub_numbers = pub.public_numbers()
                fingerprint = hex(pub_numbers.n)[2:41]
                self.root.after(0, lambda: self._key_info_var.set(
                    f"RSA-4096 密钥对已生成\n公钥指纹: {fingerprint}..."
                ))
                self.root.after(0, self._update_loaded_status)
                self.root.after(0, lambda: self._log("[成功]", "RSA-4096 密钥对已生成。"))
                self.root.after(0, lambda: self._set_status("● 就绪", CLR["success"]))
            except Exception as e:
                self.root.after(0, lambda: self._log("[错误]", f"密钥生成失败: {e}"))
                self.root.after(0, lambda: self._set_status("● 密钥生成失败", CLR["error"]))
            finally:
                self.root.after(0, self._key_progress.stop)
                self.root.after(0, lambda: self._key_progress.pack_forget())

        threading.Thread(target=_task, daemon=True).start()

    def _on_save_private(self) -> None:
        if self.private_key_pem is None:
            messagebox.showwarning("提示", "请先生成或加载私钥。")
            return
        path = filedialog.asksaveasfilename(
            title="保存私钥", defaultextension=".pem",
            filetypes=[("PEM 文件", "*.pem"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            pwd = self._key_password_var.get() or None
            if pwd and self.private_key_pem:
                priv = key_manager.load_private_key(self.private_key_pem)
                pem = key_manager.serialize_private_key(priv, pwd)
            else:
                pem = self.private_key_pem
            with open(path, "wb") as f:
                f.write(pem)
            self._log("[成功]", f"私钥已保存: {os.path.basename(path)}")
        except Exception as e:
            messagebox.showerror("错误", f"保存私钥失败:\n{e}")

    def _on_save_public(self) -> None:
        if self.public_key_pem is None:
            messagebox.showwarning("提示", "请先生成或加载公钥。")
            return
        path = filedialog.asksaveasfilename(
            title="保存公钥", defaultextension=".pem",
            filetypes=[("PEM 文件", "*.pem"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self.public_key_pem)
            self._log("[成功]", f"公钥已保存: {os.path.basename(path)}")
        except Exception as e:
            messagebox.showerror("错误", f"保存公钥失败:\n{e}")

    def _on_load_private(self) -> None:
        path = filedialog.askopenfilename(
            title="加载私钥",
            filetypes=[("PEM 文件", "*.pem"), ("所有文件", "*.*")],
        )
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
            self._log("[成功]", f"私钥已加载: {os.path.basename(path)}")
        except Exception as e:
            messagebox.showerror("错误", f"加载私钥失败:\n{e}")

    def _on_load_public(self) -> None:
        path = filedialog.askopenfilename(
            title="加载公钥",
            filetypes=[("PEM 文件", "*.pem"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "rb") as f:
                pem = f.read()
            key_manager.load_public_key(pem)
            self.public_key_pem = pem
            pub = key_manager.load_public_key(pem)
            pub_numbers = pub.public_numbers()
            fingerprint = hex(pub_numbers.n)[2:41]
            self._key_info_var.set(f"已加载公钥\n指纹: {fingerprint}...")
            self._update_loaded_status()
            self._log("[成功]", f"公钥已加载: {os.path.basename(path)}")
        except Exception as e:
            messagebox.showerror("错误", f"加载公钥失败:\n{e}")

    def _update_loaded_status(self) -> None:
        priv_ok = "✓" if self.private_key_pem else "✗"
        pub_ok = "✓" if self.public_key_pem else "✗"
        self._loaded_status_var.set(f"私钥: {priv_ok}    公钥: {pub_ok}")

    # ================================================================
    # 文件加解密 — 事件处理
    # ================================================================

    def _on_file_mode_change(self) -> None:
        if self._file_mode_var.get() == "password":
            self._file_password_frame.pack(fill="x", **PAD)
        else:
            self._file_password_frame.pack_forget()

    def _on_browse_file(self) -> None:
        path = filedialog.askopenfilename(title="选择文件")
        if path:
            self._file_path_var.set(path)
            self._update_file_output_hint()

    def _update_file_output_hint(self) -> None:
        path = self._file_path_var.get()
        if not path:
            self._file_output_var.set("")
            return
        dk = self._disguise_name_to_key.get(self._file_disguise_var.get(), "none")
        method = disguise.get_methods().get(dk, {})
        suffix = method.get("suffix", ".mse") or ".dat"
        if path.endswith(suffix) or path.endswith(".mse"):
            self._file_output_var.set(f"→ 解密输出: {path[:path.rfind('.')]}")
        else:
            self._file_output_var.set(f"→ 加密输出: {path}{suffix}")

    # ---- 伪装事件 ----

    def _on_file_disguise_change(self, _event=None) -> None:
        dk = self._disguise_name_to_key.get(self._file_disguise_var.get(), "none")
        method = disguise.get_methods().get(dk, {})
        if method.get("needs_carrier"):
            self._file_carrier_frame.pack(fill="x", **PAD)
        else:
            self._file_carrier_frame.pack_forget()
            self._file_carrier_label.pack_forget()
        self._update_file_output_hint()

    def _on_browse_file_carrier(self) -> None:
        dk = self._disguise_name_to_key.get(self._file_disguise_var.get(), "none")
        if dk == "zip_comment":
            path = filedialog.askopenfilename(
                title="选择 ZIP 载体文件",
                filetypes=[("ZIP 文件", "*.zip;*.docx;*.xlsx"), ("所有文件", "*.*")],
            )
        else:
            path = filedialog.askopenfilename(title="选择载体文件")
        if path:
            self._file_carrier_var.set(path)
            self._file_carrier_label.configure(text=f"载体: {os.path.basename(path)}")
            self._file_carrier_label.pack(anchor="w", padx=10)

    # ---- 文件加密 ----

    def _on_encrypt_file(self) -> None:
        path = self._file_path_var.get()
        if not path:
            messagebox.showwarning("提示", "请先选择要加密的文件。")
            return
        mode = self._file_mode_var.get()
        max_attempts = self._file_attempts_var.get()
        dk = self._disguise_name_to_key.get(self._file_disguise_var.get(), "none")
        method = disguise.get_methods().get(dk, {})
        suffix = method.get("suffix", ".mse") or ".dat"

        # 载体检查
        carrier = self._file_carrier_var.get() if method.get("needs_carrier") else None
        if method.get("needs_carrier") and not carrier:
            messagebox.showwarning("提示", "该伪装方式需要选择载体文件。")
            return

        out_path = path + suffix

        try:
            # 加密到字节
            if mode == "password":
                pwd = self._file_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                encrypted = crypto.encrypt_file_password_to_bytes(path, pwd, max_attempts)
            else:
                if self.public_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载公钥。")
                    return
                encrypted = crypto.encrypt_file_rsa_to_bytes(path, self.public_key_pem, max_attempts)

            # 伪装或直接写入
            if dk == "none":
                with open(out_path, "wb") as f:
                    f.write(encrypted)
            else:
                if not method.get("embed"):
                    raise ValueError(f"未知伪装方式: {dk}")
                if carrier:
                    out_path = carrier + suffix
                method["embed"](encrypted, carrier, out_path)  # type: ignore[arg-type]

            attempts_info = f" (最多 {max_attempts} 次尝试)" if max_attempts > 0 else ""
            self._log("[成功]", f"已加密: {os.path.basename(path)} → {os.path.basename(out_path)} [{method['name']}]{attempts_info}")
            self._set_status("● 加密完成", CLR["success"])
            messagebox.showinfo("完成", f"文件已加密:\n{out_path}\n伪装方式: {method['name']}{attempts_info}")
        except Exception as e:
            messagebox.showerror("错误", f"加密失败:\n{e}")
            self._log("[错误]", f"加密失败: {e}")

    # ---- 文件解密 ----

    def _on_decrypt_file(self) -> None:
        path = self._file_path_var.get()
        if not path:
            messagebox.showwarning("提示", "请先选择要解密的文件。")
            return
        mode = self._file_mode_var.get()

        try:
            # 自动检测并提取加密数据
            encrypted = disguise.auto_detect(path)

            # 确定输出路径
            base = os.path.splitext(path)[0]
            out_path = base

            # 解密
            if mode == "password":
                pwd = self._file_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                plaintext = crypto.decrypt_bytes_password(encrypted, pwd)
            else:
                if self.private_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载私钥。")
                    return
                plaintext = crypto.decrypt_bytes_rsa(encrypted, self.private_key_pem)

            with open(out_path, "wb") as f:
                f.write(plaintext)

            self._log("[成功]", f"已解密: {os.path.basename(path)} → {os.path.basename(out_path)}")
            self._set_status("● 解密完成", CLR["success"])
            messagebox.showinfo("完成", f"文件已解密:\n{out_path}")
        except crypto.AttemptsExhaustedError:
            self._log("[错误]", f"文件自毁: {path} — 尝试次数耗尽!")
            self._set_status("● 文件已销毁", CLR["error"])
            messagebox.showerror("⚠ 文件已销毁", f"解密尝试次数已耗尽!\n\n{path}\n\n该文件已被安全销毁。")
        except Exception as e:
            messagebox.showerror("错误", f"解密失败:\n{e}")
            self._log("[错误]", f"解密失败: {e}")

    # ================================================================
    # 文件夹加解密 — 事件处理
    # ================================================================

    def _on_folder_mode_change(self) -> None:
        if self._folder_mode_var.get() == "password":
            self._folder_password_frame.pack(fill="x", **PAD)
        else:
            self._folder_password_frame.pack_forget()

    def _on_pack_mode_change(self) -> None:
        if self._folder_pack_var.get() == "single_file":
            self._src_frame.configure(text="源 (加密:选文件夹 / 解密:选.mse文件)")
            self._btn_browse_src_file.pack(side="right", padx=4)
        else:
            self._src_frame.configure(text="源文件夹")
            self._btn_browse_src_file.pack_forget()

    def _on_folder_disguise_change(self, _event=None) -> None:
        pass  # 文件夹伪装 UI 较简单，仅用于传递选项

    def _on_browse_src_file(self) -> None:
        path = filedialog.askopenfilename(
            title="选择加密文件",
            filetypes=[("MSecret 加密文件", "*.mse"), ("所有文件", "*.*")],
        )
        if path:
            self._folder_src_var.set(path)

    def _on_browse_src_folder(self) -> None:
        path = filedialog.askdirectory(title="选择源文件夹")
        if path:
            self._folder_src_var.set(path)

    def _on_browse_dst_folder(self) -> None:
        path = filedialog.askdirectory(title="选择输出文件夹")
        if path:
            self._folder_dst_var.set(path)

    def _on_encrypt_folder(self) -> None:
        src = self._folder_src_var.get()
        dst = self._folder_dst_var.get()
        mode = self._folder_mode_var.get()
        pack = self._folder_pack_var.get()
        max_attempts = self._folder_attempts_var.get()
        dk = self._disguise_name_to_key.get(self._folder_disguise_var.get(), "none")
        method = disguise.get_methods().get(dk, {})
        suffix = method.get("suffix", ".mse") or ".dat"

        if not src or not dst:
            messagebox.showwarning("提示", "请选择源和目标。")
            return
        if src == dst:
            messagebox.showwarning("提示", "输出文件夹不能与源文件夹相同。")
            return
        if not os.path.isdir(src):
            messagebox.showwarning("提示", "加密时源必须是文件夹。")
            return

        if pack == "single_file":
            src_name = os.path.basename(src.rstrip(os.sep))
            out_file = os.path.join(dst, src_name + suffix)
            if mode == "password":
                pwd = self._folder_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                self._run_single_file_task(
                    lambda cb: crypto.encrypt_folder_to_file_password(
                        src, out_file, pwd, cb, max_attempts=max_attempts
                    ) if dk == "none" else self._disguise_single(
                        src, out_file, pwd, None, mode, dk, method, max_attempts, cb
                    ), "加密打包")
            else:
                if self.public_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载公钥。")
                    return
                self._run_single_file_task(
                    lambda cb: crypto.encrypt_folder_to_file_rsa(
                        src, out_file, self.public_key_pem, cb, max_attempts=max_attempts  # type: ignore[arg-type]
                    ) if dk == "none" else self._disguise_single(
                        src, out_file, None, self.public_key_pem, mode, dk, method, max_attempts, cb
                    ), "加密打包")
        else:
            if mode == "password":
                pwd = self._folder_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.encrypt_folder_password(
                        src, dst, pwd, cb, max_attempts=max_attempts
                    ) if dk == "none" else self._disguise_folder(
                        src, dst, pwd, None, mode, dk, method, max_attempts, cb
                    ), "加密")
            else:
                if self.public_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载公钥。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.encrypt_folder_rsa(
                        src, dst, self.public_key_pem, cb, max_attempts=max_attempts  # type: ignore[arg-type]
                    ) if dk == "none" else self._disguise_folder(
                        src, dst, None, self.public_key_pem, mode, dk, method, max_attempts, cb
                    ), "加密")

    def _disguise_single(self, src, out_file, pwd, pub_pem, mode, dk, method, max_attempts, cb):
        """单文件打包 + 伪装。先打包加密到临时文件，再伪装写入目标。"""
        import tempfile as _tmp
        tmp_enc = _tmp.mktemp(suffix=".mse")
        try:
            if mode == "password":
                crypto.encrypt_folder_to_file_password(src, tmp_enc, pwd, None, max_attempts)
            else:
                crypto.encrypt_folder_to_file_rsa(src, tmp_enc, pub_pem, None, max_attempts)  # type: ignore[arg-type]
            with open(tmp_enc, "rb") as f:
                encrypted = f.read()
            if method.get("embed"):
                method["embed"](encrypted, None, out_file)  # type: ignore[arg-type]
        finally:
            if os.path.exists(tmp_enc):
                os.remove(tmp_enc)
            if cb:
                cb(2, 2)

    def _disguise_folder(self, src, dst, pwd, pub_pem, mode, dk, method, max_attempts, cb):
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
                if mode == "password":
                    encrypted = crypto.encrypt_file_password_to_bytes(fp, pwd, max_attempts)
                else:
                    encrypted = crypto.encrypt_file_rsa_to_bytes(fp, pub_pem, max_attempts)
                if method.get("embed"):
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

    def _on_decrypt_folder(self) -> None:
        src = self._folder_src_var.get()
        dst = self._folder_dst_var.get()
        mode = self._folder_mode_var.get()
        pack = self._folder_pack_var.get()

        if not src or not dst:
            messagebox.showwarning("提示", "请选择源和目标。")
            return
        if src == dst:
            messagebox.showwarning("提示", "输出文件夹不能与源文件夹相同。")
            return

        if pack == "single_file":
            if not os.path.isfile(src):
                messagebox.showwarning("提示", "打包解密时，源必须是加密文件。")
                return
            if mode == "password":
                pwd = self._folder_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                self._run_single_file_task(
                    lambda cb: crypto.decrypt_folder_from_file_password(src, dst, pwd, cb),
                    "解密解包")
            else:
                if self.private_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载私钥。")
                    return
                self._run_single_file_task(
                    lambda cb: crypto.decrypt_folder_from_file_rsa(
                        src, dst, self.private_key_pem, None, cb  # type: ignore[arg-type]
                    ), "解密解包")
        else:
            if mode == "password":
                pwd = self._folder_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.decrypt_folder_password(src, dst, pwd, cb), "解密")
            else:
                if self.private_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载私钥。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.decrypt_folder_rsa(
                        src, dst, self.private_key_pem, None, cb  # type: ignore[arg-type]
                    ), "解密")

    def _run_folder_task(self, task_fn, action_name: str) -> None:
        def _progress(current: int, total: int) -> None:
            pct = int(current / total * 100) if total > 0 else 0
            self.root.after(0, lambda: self._folder_progress.configure(
                maximum=total, value=current))
            self.root.after(0, lambda: self._folder_progress_var.set(
                f"{current}/{total}  ({pct}%)"))

        def _task() -> None:
            try:
                self.root.after(0, lambda: self._set_status(f"● 正在{action_name}...", CLR["accent"]))
                results = task_fn(_progress)
                ok = sum(1 for _, dst in results if not str(dst).startswith("[解密失败"))
                fail = len(results) - ok
                self.root.after(0, lambda: self._log(
                    "[成功]", f"文件夹{action_name}完成: {ok} 成功, {fail} 失败"
                ))
                self.root.after(0, lambda: self._set_status(f"● {action_name}完成", CLR["success"]))
                self.root.after(0, lambda: messagebox.showinfo(
                    "完成", f"文件夹{action_name}完成:\n{ok} 成功, {fail} 失败"
                ))
            except Exception as e:
                self.root.after(0, lambda: self._log("[错误]", f"文件夹{action_name}失败: {e}"))
                self.root.after(0, lambda: messagebox.showerror("错误", str(e)))
                self.root.after(0, lambda: self._set_status(f"● {action_name}失败", CLR["error"]))
            finally:
                self.root.after(0, lambda: self._folder_progress.configure(value=0))
                self.root.after(0, lambda: self._folder_progress_var.set(""))

        threading.Thread(target=_task, daemon=True).start()

    def _run_single_file_task(self, task_fn, action_name: str) -> None:
        def _progress(current: int, total: int) -> None:
            steps = ["打包中...", f"{action_name}中..."]
            self.root.after(0, lambda: self._folder_progress.configure(
                maximum=total, value=current))
            pct = int(current / total * 100) if total > 0 else 0
            label = steps[current] if current < len(steps) else f"{current}/{total}"
            self.root.after(0, lambda: self._folder_progress_var.set(f"{label} ({pct}%)"))

        def _task() -> None:
            try:
                self.root.after(0, lambda: self._set_status(f"● 正在{action_name}...", CLR["accent"]))
                task_fn(_progress)
                self.root.after(0, lambda: self._log("[成功]", f"文件夹{action_name}完成。"))
                self.root.after(0, lambda: self._set_status(f"● {action_name}完成", CLR["success"]))
                self.root.after(0, lambda: messagebox.showinfo("完成", f"文件夹{action_name}完成。"))
            except Exception as e:
                self.root.after(0, lambda: self._log("[错误]", f"文件夹{action_name}失败: {e}"))
                self.root.after(0, lambda: messagebox.showerror("错误", str(e)))
                self.root.after(0, lambda: self._set_status(f"● {action_name}失败", CLR["error"]))
            finally:
                self.root.after(0, lambda: self._folder_progress.configure(value=0))
                self.root.after(0, lambda: self._folder_progress_var.set(""))

        threading.Thread(target=_task, daemon=True).start()

    # ================================================================
    # 辅助
    # ================================================================

    def _prompt_password(self, prompt: str) -> str | None:
        dialog = tk.Toplevel(self.root)
        dialog.title("输入密码")
        dialog.geometry("360x160")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)
        dialog.configure(bg=CLR["bg"])

        ttk.Label(dialog, text=prompt).pack(**PAD)
        var = tk.StringVar()
        entry = ttk.Entry(dialog, textvariable=var, show="*", width=38)
        entry.pack(**PAD)
        entry.focus_set()

        result: list[str | None] = [None]

        def _ok() -> None:
            result[0] = var.get()
            dialog.destroy()

        def _cancel() -> None:
            result[0] = None
            dialog.destroy()

        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(**PAD)
        ttk.Button(btn_frame, text="确定", style="Accent.TButton", command=_ok).pack(side="left", padx=4)
        ttk.Button(btn_frame, text="取消", command=_cancel).pack(side="left", padx=4)

        dialog.bind("<Return>", lambda _e: _ok())
        dialog.bind("<Escape>", lambda _e: _cancel())
        dialog.wait_window()
        return result[0]


def main() -> None:
    root = tk.Tk()
    MSecretApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
