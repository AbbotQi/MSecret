"""MSecret GUI — 基于 Tkinter 的加解密图形界面。

三个标签页:
- 密钥管理: 生成/保存/加载 RSA 密钥对
- 文件加解密: 单文件加密与解密
- 文件夹加解密: 批量文件夹加密与解密
"""

import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from msecret import crypto, key_manager

PADDING = {"padx": 8, "pady": 4}


class MSecretApp:
    """主应用窗口。"""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("MSecret — 文件加解密工具")
        self.root.geometry("820x680")
        self.root.minsize(700, 550)

        # 密钥状态
        self.private_key_pem: bytes | None = None
        self.public_key_pem: bytes | None = None

        # 日志队列 (工作线程 → 主线程)
        self._log_queue: queue.Queue[str] = queue.Queue()

        self._build_ui()
        self._poll_log_queue()
        self._log("MSecret 已启动。")

    # ================================================================
    # UI 搭建
    # ================================================================

    def _build_ui(self) -> None:
        notebook = ttk.Notebook(self.root)
        notebook.pack(expand=True, fill="both", **PADDING)  # type: ignore[arg-type]

        key_frame = ttk.Frame(notebook)
        self._build_key_tab(key_frame)
        notebook.add(key_frame, text="密钥管理")

        file_frame = ttk.Frame(notebook)
        self._build_file_tab(file_frame)
        notebook.add(file_frame, text="文件加解密")

        folder_frame = ttk.Frame(notebook)
        self._build_folder_tab(folder_frame)
        notebook.add(folder_frame, text="文件夹加解密")

        # 日志区域
        log_frame = ttk.LabelFrame(self.root, text="日志")
        self._log_text = tk.Text(log_frame, height=7, state="disabled", wrap="word")
        log_scroll = ttk.Scrollbar(log_frame, command=self._log_text.yview)
        self._log_text.configure(yscrollcommand=log_scroll.set)
        self._log_text.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")
        log_frame.pack(side="bottom", fill="x", **PADDING)  # type: ignore[arg-type]

        # 状态栏
        self._status_var = tk.StringVar(value="就绪")
        status_bar = ttk.Label(
            self.root, textvariable=self._status_var, relief="sunken", anchor="w"
        )
        status_bar.pack(side="bottom", fill="x")

    # ================================================================
    # 标签页 1 — 密钥管理
    # ================================================================

    def _build_key_tab(self, parent: ttk.Frame) -> None:
        # 生成区域
        gen_frame = ttk.LabelFrame(parent, text="生成密钥对")
        gen_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        ttk.Button(gen_frame, text="生成密钥对 (RSA-4096)", command=self._on_generate_keys).pack(
            **PADDING
        )

        self._key_info_var = tk.StringVar(value="尚未生成或加载密钥")
        ttk.Label(gen_frame, textvariable=self._key_info_var).pack(**PADDING)

        # 进度条 (生成时显示)
        self._key_progress = ttk.Progressbar(
            gen_frame, mode="indeterminate", length=300
        )

        # 保存区域
        save_frame = ttk.LabelFrame(parent, text="保存密钥到文件")
        save_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        row1 = ttk.Frame(save_frame)
        row1.pack(fill="x", **PADDING)
        ttk.Button(row1, text="保存私钥", command=self._on_save_private).pack(
            side="left", padx=4
        )
        ttk.Button(row1, text="保存公钥", command=self._on_save_public).pack(
            side="left", padx=4
        )

        # 私钥密码
        row2 = ttk.Frame(save_frame)
        row2.pack(fill="x", **PADDING)
        ttk.Label(row2, text="私钥保护密码 (可选):").pack(side="left")
        self._key_password_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self._key_password_var, show="*", width=30).pack(
            side="left", padx=4
        )

        # 加载区域
        load_frame = ttk.LabelFrame(parent, text="从文件加载密钥")
        load_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        row3 = ttk.Frame(load_frame)
        row3.pack(fill="x", **PADDING)
        ttk.Button(row3, text="加载私钥", command=self._on_load_private).pack(
            side="left", padx=4
        )
        ttk.Button(row3, text="加载公钥", command=self._on_load_public).pack(
            side="left", padx=4
        )

        self._loaded_status_var = tk.StringVar(value="私钥: ✗  公钥: ✗")
        ttk.Label(load_frame, textvariable=self._loaded_status_var).pack(**PADDING)

    # ================================================================
    # 标签页 2 — 文件加解密
    # ================================================================

    def _build_file_tab(self, parent: ttk.Frame) -> None:
        # 模式选择
        mode_frame = ttk.LabelFrame(parent, text="加密模式")
        mode_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        self._file_mode_var = tk.StringVar(value="password")
        ttk.Radiobutton(
            mode_frame, text="密码模式", variable=self._file_mode_var, value="password",
            command=self._on_file_mode_change,
        ).pack(side="left", padx=12, pady=4)
        ttk.Radiobutton(
            mode_frame, text="RSA 密钥模式", variable=self._file_mode_var, value="rsa",
            command=self._on_file_mode_change,
        ).pack(side="left", padx=12, pady=4)

        # 文件选择
        pick_frame = ttk.LabelFrame(parent, text="选择文件")
        pick_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        row = ttk.Frame(pick_frame)
        row.pack(fill="x", **PADDING)
        self._file_path_var = tk.StringVar()
        ttk.Entry(row, textvariable=self._file_path_var).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(row, text="浏览...", command=self._on_browse_file).pack(
            side="right", padx=4
        )

        # 密码输入 (密码模式)
        self._file_password_frame = ttk.Frame(parent)
        self._file_password_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
        ttk.Label(self._file_password_frame, text="密码:").pack(side="left")
        self._file_password_var = tk.StringVar()
        ttk.Entry(
            self._file_password_frame, textvariable=self._file_password_var, show="*", width=30
        ).pack(side="left", padx=4)
        ttk.Label(self._file_password_frame, text="  ").pack(side="left")

        # 次数限制 (密码和 RSA 模式共用)
        attempts_frame = ttk.Frame(parent)
        attempts_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
        ttk.Label(attempts_frame, text="最大解密尝试次数 (0=无限):").pack(side="left")
        self._file_attempts_var = tk.IntVar(value=0)
        ttk.Spinbox(
            attempts_frame, from_=0, to=255, textvariable=self._file_attempts_var, width=5,
        ).pack(side="left", padx=4)

        # 操作按钮
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
        ttk.Button(btn_frame, text="🔒 加密", command=self._on_encrypt_file).pack(
            side="left", padx=4
        )
        ttk.Button(btn_frame, text="🔓 解密", command=self._on_decrypt_file).pack(
            side="left", padx=4
        )

        # 输出提示
        self._file_output_var = tk.StringVar()
        ttk.Label(parent, textvariable=self._file_output_var, foreground="gray").pack(
            anchor="w", **PADDING
        )

    # ================================================================
    # 标签页 3 — 文件夹加解密
    # ================================================================

    def _build_folder_tab(self, parent: ttk.Frame) -> None:
        # 模式选择
        mode_frame = ttk.LabelFrame(parent, text="加密模式")
        mode_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        self._folder_mode_var = tk.StringVar(value="password")
        ttk.Radiobutton(
            mode_frame, text="密码模式", variable=self._folder_mode_var, value="password",
            command=self._on_folder_mode_change,
        ).pack(side="left", padx=12, pady=4)
        ttk.Radiobutton(
            mode_frame, text="RSA 密钥模式", variable=self._folder_mode_var, value="rsa",
            command=self._on_folder_mode_change,
        ).pack(side="left", padx=12, pady=4)

        # 打包方式
        pack_frame = ttk.LabelFrame(parent, text="打包方式")
        pack_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        self._folder_pack_var = tk.StringVar(value="per_file")
        ttk.Radiobutton(
            pack_frame, text="每个文件单独加密", variable=self._folder_pack_var,
            value="per_file", command=self._on_pack_mode_change,
        ).pack(side="left", padx=12, pady=4)
        ttk.Radiobutton(
            pack_frame, text="打包为单个加密文件", variable=self._folder_pack_var,
            value="single_file", command=self._on_pack_mode_change,
        ).pack(side="left", padx=12, pady=4)

        # 源文件夹 / 加密文件
        self._src_frame = ttk.LabelFrame(parent, text="源文件夹")
        self._src_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        row1 = ttk.Frame(self._src_frame)
        row1.pack(fill="x", **PADDING)
        self._folder_src_var = tk.StringVar()
        ttk.Entry(row1, textvariable=self._folder_src_var).pack(
            side="left", fill="x", expand=True
        )
        self._btn_browse_src_file = ttk.Button(
            row1, text="选择文件", command=self._on_browse_src_file
        )
        self._btn_browse_src_folder = ttk.Button(
            row1, text="浏览...", command=self._on_browse_src_folder
        )
        self._btn_browse_src_folder.pack(side="right", padx=4)

        # 目标文件夹
        dst_frame = ttk.LabelFrame(parent, text="输出文件夹")
        dst_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]

        row2 = ttk.Frame(dst_frame)
        row2.pack(fill="x", **PADDING)
        self._folder_dst_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self._folder_dst_var).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(row2, text="浏览...", command=self._on_browse_dst_folder).pack(
            side="right", padx=4
        )

        # 密码
        self._folder_password_frame = ttk.Frame(parent)
        self._folder_password_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
        ttk.Label(self._folder_password_frame, text="密码:").pack(side="left")
        self._folder_password_var = tk.StringVar()
        ttk.Entry(
            self._folder_password_frame,
            textvariable=self._folder_password_var,
            show="*",
            width=30,
        ).pack(side="left", padx=4)

        # 次数限制
        folder_attempts_frame = ttk.Frame(parent)
        folder_attempts_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
        ttk.Label(folder_attempts_frame, text="最大解密尝试次数 (0=无限):").pack(side="left")
        self._folder_attempts_var = tk.IntVar(value=0)
        ttk.Spinbox(
            folder_attempts_frame, from_=0, to=255, textvariable=self._folder_attempts_var, width=5,
        ).pack(side="left", padx=4)

        # 操作按钮
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
        ttk.Button(btn_frame, text="🔒 加密文件夹", command=self._on_encrypt_folder).pack(
            side="left", padx=4
        )
        ttk.Button(btn_frame, text="🔓 解密文件夹", command=self._on_decrypt_folder).pack(
            side="left", padx=4
        )

        # 进度
        prog_frame = ttk.Frame(parent)
        prog_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
        self._folder_progress = ttk.Progressbar(
            prog_frame, mode="determinate", length=400
        )
        self._folder_progress.pack(side="left", fill="x", expand=True, padx=4)
        self._folder_progress_var = tk.StringVar(value="")
        ttk.Label(prog_frame, textvariable=self._folder_progress_var).pack(
            side="right", padx=4
        )

    # ================================================================
    # 日志 & 状态
    # ================================================================

    def _log(self, message: str) -> None:
        """线程安全地写入日志。"""
        self._log_queue.put(message)

    def _poll_log_queue(self) -> None:
        """定时从队列中取出日志并显示。"""
        while True:
            try:
                msg = self._log_queue.get_nowait()
            except queue.Empty:
                break
            self._log_text.configure(state="normal")
            self._log_text.insert("end", msg + "\n")
            self._log_text.see("end")
            self._log_text.configure(state="disabled")
        self.root.after(200, self._poll_log_queue)

    def _set_status(self, text: str) -> None:
        self._status_var.set(text)

    # ================================================================
    # 密钥管理 — 事件处理
    # ================================================================

    def _on_generate_keys(self) -> None:
        self._set_status("正在生成密钥对...")
        self._key_progress.pack(**PADDING)  # type: ignore[arg-type]
        self._key_progress.start()

        def _task() -> None:
            try:
                priv, pub = key_manager.generate_key_pair()
                self.private_key_pem = key_manager.serialize_private_key(priv)
                self.public_key_pem = key_manager.serialize_public_key(pub)
                pub_numbers = pub.public_numbers()
                fingerprint = hex(pub_numbers.n)[2:41]
                self.root.after(0, lambda: self._key_info_var.set(
                    f"RSA-4096 密钥对已生成\n"
                    f"公钥指纹: {fingerprint}..."
                ))
                self.root.after(0, self._update_loaded_status)
                self.root.after(0, lambda: self._log("RSA-4096 密钥对已生成。"))
            except Exception as e:
                self.root.after(0, lambda: self._log(f"密钥生成失败: {e}"))
            finally:
                self.root.after(0, self._key_progress.stop)
                self.root.after(0, lambda: self._key_progress.pack_forget())
                self.root.after(0, lambda: self._set_status("就绪"))

        threading.Thread(target=_task, daemon=True).start()

    def _on_save_private(self) -> None:
        if self.private_key_pem is None:
            messagebox.showwarning("提示", "请先生成或加载私钥。")
            return
        path = filedialog.asksaveasfilename(
            title="保存私钥",
            defaultextension=".pem",
            filetypes=[("PEM 文件", "*.pem"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            # 如果需要密码保护，重新序列化
            pwd = self._key_password_var.get() or None
            if pwd and self.private_key_pem:
                priv = key_manager.load_private_key(self.private_key_pem)
                pem = key_manager.serialize_private_key(priv, pwd)
            else:
                pem = self.private_key_pem
            with open(path, "wb") as f:
                f.write(pem)
            self._log(f"私钥已保存到: {path}")
        except Exception as e:
            messagebox.showerror("错误", f"保存私钥失败:\n{e}")

    def _on_save_public(self) -> None:
        if self.public_key_pem is None:
            messagebox.showwarning("提示", "请先生成或加载公钥。")
            return
        path = filedialog.asksaveasfilename(
            title="保存公钥",
            defaultextension=".pem",
            filetypes=[("PEM 文件", "*.pem"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self.public_key_pem)
            self._log(f"公钥已保存到: {path}")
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
            # 尝试无密码加载
            try:
                key_manager.load_private_key(pem)
                self.private_key_pem = pem
            except Exception:
                # 可能需要密码
                pwd = self._prompt_password("私钥受密码保护，请输入密码:")
                if pwd is None:
                    return
                key_manager.load_private_key(pem, pwd)
                self.private_key_pem = pem
            self._update_loaded_status()
            self._log(f"私钥已加载: {os.path.basename(path)}")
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
            self._log(f"公钥已加载: {os.path.basename(path)}")
        except Exception as e:
            messagebox.showerror("错误", f"加载公钥失败:\n{e}")

    def _update_loaded_status(self) -> None:
        priv_ok = "✓" if self.private_key_pem else "✗"
        pub_ok = "✓" if self.public_key_pem else "✗"
        self._loaded_status_var.set(f"私钥: {priv_ok}  公钥: {pub_ok}")

    # ================================================================
    # 文件加解密 — 事件处理
    # ================================================================

    def _on_file_mode_change(self) -> None:
        if self._file_mode_var.get() == "password":
            self._file_password_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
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
        if path.endswith(".mse"):
            out = path[:-4]
            self._file_output_var.set(f"解密输出: {out}")
        else:
            self._file_output_var.set(f"加密输出: {path}.mse")

    def _on_encrypt_file(self) -> None:
        path = self._file_path_var.get()
        if not path:
            messagebox.showwarning("提示", "请先选择要加密的文件。")
            return
        mode = self._file_mode_var.get()
        out_path = path + ".mse"
        max_attempts = self._file_attempts_var.get()

        try:
            if mode == "password":
                pwd = self._file_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                crypto.encrypt_file_password(path, out_path, pwd, max_attempts=max_attempts)
            else:
                if self.public_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载公钥。")
                    return
                crypto.encrypt_file_rsa(path, out_path, self.public_key_pem, max_attempts=max_attempts)

            attempts_info = f" (最多 {max_attempts} 次尝试)" if max_attempts > 0 else ""
            self._log(f"已加密: {path} → {out_path}{attempts_info}")
            self._set_status("加密完成")
            messagebox.showinfo("完成", f"文件已加密:\n{out_path}{attempts_info}")
        except Exception as e:
            messagebox.showerror("错误", f"加密失败:\n{e}")
            self._log(f"加密失败: {e}")

    def _on_decrypt_file(self) -> None:
        path = self._file_path_var.get()
        if not path:
            messagebox.showwarning("提示", "请先选择要解密的文件 (.mse)。")
            return
        if not path.endswith(".mse"):
            messagebox.showwarning("提示", "请选择 .mse 加密文件。")
            return
        mode = self._file_mode_var.get()
        out_path = path[:-4]

        try:
            if mode == "password":
                pwd = self._file_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                crypto.decrypt_file_password(path, out_path, pwd)
            else:
                if self.private_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载私钥。")
                    return
                crypto.decrypt_file_rsa(path, out_path, self.private_key_pem)

            self._log(f"已解密: {path} → {out_path}")
            self._set_status("解密完成")
            messagebox.showinfo("完成", f"文件已解密:\n{out_path}")
        except crypto.AttemptsExhaustedError:
            self._log(f"文件自毁: {path} — 尝试次数已耗尽，文件已销毁!")
            self._set_status("文件已销毁")
            messagebox.showerror("⚠ 文件已销毁", f"解密尝试次数已耗尽!\n\n{path}\n\n该文件已被安全销毁。")
        except Exception as e:
            messagebox.showerror("错误", f"解密失败:\n{e}")
            self._log(f"解密失败: {e}")

    # ================================================================
    # 文件夹加解密 — 事件处理
    # ================================================================

    def _on_folder_mode_change(self) -> None:
        if self._folder_mode_var.get() == "password":
            self._folder_password_frame.pack(fill="x", **PADDING)  # type: ignore[arg-type]
        else:
            self._folder_password_frame.pack_forget()

    def _on_pack_mode_change(self) -> None:
        if self._folder_pack_var.get() == "single_file":
            self._src_frame.configure(text="源 (加密:选文件夹 / 解密:选.mse文件)")
            self._btn_browse_src_file.pack(side="right", padx=4)
        else:
            self._src_frame.configure(text="源文件夹")
            self._btn_browse_src_file.pack_forget()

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
            out_file = os.path.join(dst, src_name + ".mse")

            if mode == "password":
                pwd = self._folder_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                self._run_single_file_task(
                    lambda cb: crypto.encrypt_folder_to_file_password(
                        src, out_file, pwd, cb, max_attempts=max_attempts
                    ),
                    "加密打包",
                )
            else:
                if self.public_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载公钥。")
                    return
                self._run_single_file_task(
                    lambda cb: crypto.encrypt_folder_to_file_rsa(
                        src, out_file, self.public_key_pem, cb, max_attempts=max_attempts  # type: ignore[arg-type]
                    ),
                    "加密打包",
                )
        else:
            if mode == "password":
                pwd = self._folder_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.encrypt_folder_password(
                        src, dst, pwd, cb, max_attempts=max_attempts
                    ),
                    "加密",
                )
            else:
                if self.public_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载公钥。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.encrypt_folder_rsa(
                        src, dst, self.public_key_pem, cb, max_attempts=max_attempts  # type: ignore[arg-type]
                    ),
                    "加密",
                )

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
            if not src.endswith(".mse") or not os.path.isfile(src):
                messagebox.showwarning(
                    "提示", "打包解密时，源必须是 .mse 加密文件。\n请使用「选择文件」按钮选择。"
                )
                return

            if mode == "password":
                pwd = self._folder_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                self._run_single_file_task(
                    lambda cb: crypto.decrypt_folder_from_file_password(src, dst, pwd, cb),
                    "解密解包",
                )
            else:
                if self.private_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载私钥。")
                    return
                self._run_single_file_task(
                    lambda cb: crypto.decrypt_folder_from_file_rsa(
                        src, dst, self.private_key_pem, None, cb  # type: ignore[arg-type]
                    ),
                    "解密解包",
                )
        else:
            if mode == "password":
                pwd = self._folder_password_var.get()
                if not pwd:
                    messagebox.showwarning("提示", "请输入密码。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.decrypt_folder_password(src, dst, pwd, cb),
                    "解密",
                )
            else:
                if self.private_key_pem is None:
                    messagebox.showwarning("提示", "请先在「密钥管理」中生成或加载私钥。")
                    return
                self._run_folder_task(
                    lambda cb: crypto.decrypt_folder_rsa(
                        src, dst, self.private_key_pem, None, cb  # type: ignore[arg-type]
                    ),
                    "解密",
                )

    def _run_folder_task(
        self, task_fn, action_name: str
    ) -> None:
        """在后台线程运行文件夹加解密任务，并更新进度条。"""

        def _progress(current: int, total: int) -> None:
            self.root.after(0, lambda: self._folder_progress.configure(
                maximum=total, value=current
            ))
            self.root.after(0, lambda: self._folder_progress_var.set(
                f"{current}/{total}"
            ))

        def _task() -> None:
            try:
                self.root.after(0, lambda: self._set_status(f"正在{action_name}..."))
                results = task_fn(_progress)
                ok = sum(1 for _, dst in results if not str(dst).startswith("[解密失败"))
                fail = len(results) - ok
                self.root.after(0, lambda: self._log(
                    f"文件夹{action_name}完成: {ok} 成功, {fail} 失败"
                ))
                self.root.after(0, lambda: self._set_status(f"{action_name}完成"))
                self.root.after(0, lambda: messagebox.showinfo(
                    "完成", f"文件夹{action_name}完成:\n{ok} 成功, {fail} 失败"
                ))
            except Exception as e:
                self.root.after(0, lambda: self._log(f"文件夹{action_name}失败: {e}"))
                self.root.after(0, lambda: messagebox.showerror("错误", str(e)))
            finally:
                self.root.after(0, lambda: self._folder_progress.configure(value=0))
                self.root.after(0, lambda: self._folder_progress_var.set(""))

        threading.Thread(target=_task, daemon=True).start()

    def _run_single_file_task(self, task_fn, action_name: str) -> None:
        """在后台线程运行打包加密/解密任务，更新进度条（2 步）。"""

        def _progress(current: int, total: int) -> None:
            steps = ["打包中...", f"{action_name}中..."]
            self.root.after(0, lambda: self._folder_progress.configure(
                maximum=total, value=current
            ))
            label = steps[current] if current < len(steps) else f"{current}/{total}"
            self.root.after(0, lambda: self._folder_progress_var.set(label))

        def _task() -> None:
            try:
                self.root.after(0, lambda: self._set_status(f"正在{action_name}..."))
                task_fn(_progress)
                self.root.after(0, lambda: self._log(f"文件夹{action_name}完成。"))
                self.root.after(0, lambda: self._set_status(f"{action_name}完成"))
                self.root.after(0, lambda: messagebox.showinfo(
                    "完成", f"文件夹{action_name}完成。"
                ))
            except Exception as e:
                self.root.after(0, lambda: self._log(f"文件夹{action_name}失败: {e}"))
                self.root.after(0, lambda: messagebox.showerror("错误", str(e)))
            finally:
                self.root.after(0, lambda: self._folder_progress.configure(value=0))
                self.root.after(0, lambda: self._folder_progress_var.set(""))

        threading.Thread(target=_task, daemon=True).start()

    # ================================================================
    # 辅助
    # ================================================================

    def _prompt_password(self, prompt: str) -> str | None:
        """弹出密码输入对话框，返回密码或 None。"""
        dialog = tk.Toplevel(self.root)
        dialog.title("输入密码")
        dialog.geometry("320x140")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        ttk.Label(dialog, text=prompt).pack(**PADDING)
        var = tk.StringVar()
        entry = ttk.Entry(dialog, textvariable=var, show="*", width=35)
        entry.pack(**PADDING)
        entry.focus_set()

        result: list[str | None] = [None]

        def _ok() -> None:
            result[0] = var.get()
            dialog.destroy()

        def _cancel() -> None:
            result[0] = None
            dialog.destroy()

        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(**PADDING)
        ttk.Button(btn_frame, text="确定", command=_ok).pack(side="left", padx=4)
        ttk.Button(btn_frame, text="取消", command=_cancel).pack(side="left", padx=4)

        dialog.bind("<Return>", lambda _e: _ok())
        dialog.bind("<Escape>", lambda _e: _cancel())

        dialog.wait_window()
        return result[0]


def main() -> None:
    """启动 MSecret GUI。"""
    root = tk.Tk()
    MSecretApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
