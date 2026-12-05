"""启动入口：先弹「启动面板」，让用户看清将要执行什么，再决定是否启动服务。
设计要点
- 纯 Tkinter（Python 自带），不新增依赖，PyInstaller 可正常打包。
- 面板只做「列出操作 + 收集选择」，不碰扫描逻辑。
- 服务在后台线程启动（werkzeug make_server），面板实时显示状态、可随时停止。
- 环境变量 CODEPROOF_NO_GUI=1 或缺少图形环境时，直接跳过面板走无界面启动。
"""
from __future__ import annotations

import os
import webbrowser
from typing import Callable, Optional

# tkinter 延迟导入：部分精简版 Python 不带 Tk，不能让模块导入直接炸掉整个程序。
try:
    import tkinter as tk
    from tkinter import filedialog, ttk
    TkOK = True
    TkErr: Optional[str] = None
except Exception as exc:  # noqa: BLE001
    tk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]
    TkOK = False
    TkErr = f"{type(exc).__name__}: {exc}"

APP_NAME = "CodeProof"
VERSION = "1.1.0"

FONT = ("Microsoft YaHei UI", 9)
FONT_S = ("Microsoft YaHei UI", 8)
FONT_B = ("Microsoft YaHei UI", 10, "bold")
FONT_T = ("Microsoft YaHei UI", 16, "bold")
FONT_NUM = ("Segoe UI", 9, "bold")

PANEL_W = 640

BG = "#ffffff"
BG_SOFT = "#f7f9fc"
BG_HEAD = "#16202e"
LINE = "#e3e8ef"
LINE_SOFT = "#edf1f6"
TEXT = "#1f2d3d"
TEXT_SUB = "#6b7a8d"
TEXT_FAINT = "#9aa7b6"
ACCENT = "#2563eb"
ACCENT_DARK = "#1d4ed8"
ACCENT_SOFT = "#eaf1fe"
OK = "#0f9d58"
OK_SOFT = "#e8f6ee"
WARN = "#d97706"
ERR = "#d93025"
ERR_SOFT = "#fdecea"


def _mix(c1: str, c2: str, ratio: float) -> str:
    """两色按比例混合，用于生成同色系的禁用态。"""
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{int(a[i] + (b[i] - a[i]) * ratio):02x}" for i in range(3))


def _setup_theme(root) -> None:
    """统一控件外观：ttk + clam，去掉系统原生控件的浮雕感。"""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:  # noqa: BLE001  极少数环境无 clam，退回默认主题
        pass

    style.configure(".", font=FONT, foreground=TEXT, background=BG,
                    borderwidth=0, focuscolor=BG)

    # 主按钮：实心蓝
    style.configure("Accent.TButton", background=ACCENT, foreground="#ffffff",
                    padding=(18, 9), relief="flat", borderwidth=0, font=FONT_B)
    style.map("Accent.TButton",
              background=[("pressed", _mix(ACCENT, "#000000", .22)),
                          ("active", ACCENT_DARK),
                          ("disabled", _mix(ACCENT, "#ffffff", .55))],
              foreground=[("disabled", "#ffffff")])

    # 次按钮：白底描边
    style.configure("Ghost.TButton", background="#ffffff", foreground=TEXT,
                    padding=(14, 8), relief="flat", borderwidth=1,
                    bordercolor=LINE, lightcolor="#ffffff", darkcolor="#ffffff",
                    font=FONT)
    style.map("Ghost.TButton",
              background=[("pressed", "#e9eef6"), ("active", "#f4f7fc"),
                          ("disabled", "#fafbfd")],
              bordercolor=[("active", "#c3cfdf"), ("disabled", LINE_SOFT)],
              foreground=[("disabled", TEXT_FAINT)])

    # 文字按钮：无边框
    style.configure("Link.TButton", background=BG, foreground=TEXT_SUB,
                    padding=(10, 8), relief="flat", borderwidth=0, font=FONT)
    style.map("Link.TButton",
              background=[("active", BG_SOFT), ("pressed", "#e9eef6")],
              foreground=[("active", TEXT)])

    # 输入框 / 数字框
    for name in ("CP.TEntry", "CP.TSpinbox"):
        style.configure(name, fieldbackground="#ffffff", background="#ffffff",
                        foreground=TEXT, bordercolor=LINE, lightcolor=LINE,
                        darkcolor=LINE, borderwidth=1, padding=(10, 6),
                        arrowcolor=TEXT_SUB, arrowsize=11, font=FONT)
        style.map(name,
                  bordercolor=[("focus", ACCENT), ("hover", "#c3cfdf")],
                  lightcolor=[("focus", ACCENT)], darkcolor=[("focus", ACCENT)])

    # 复选框：贴合卡片底色
    style.configure("CP.TCheckbutton", background=BG_SOFT, foreground=TEXT,
                    font=FONT_S, focusthickness=0, padding=(2, 2),
                    indicatorbackground="#ffffff", indicatorforeground="#ffffff",
                    bordercolor="#b9c6d8", indicatormargin=(0, 0, 6, 0))
    style.map("CP.TCheckbutton",
              background=[("active", BG_SOFT)],
              foreground=[("disabled", TEXT_FAINT)],
              indicatorbackground=[("selected", ACCENT), ("pressed", "#dfe8fb")],
              bordercolor=[("selected", ACCENT), ("active", ACCENT)])


def _round_badge(parent, text: str, kind: str, bg: str):
    """圆形序号徽标。kind=must 实心蓝，kind=opt 空心描边。"""
    size = 22
    c = tk.Canvas(parent, width=size, height=size, bg=bg,
                  highlightthickness=0, bd=0)
    if kind == "must":
        c.create_oval(1, 1, size - 1, size - 1, fill=ACCENT, outline=ACCENT)
        c.create_text(size / 2, size / 2, text=text, fill="#ffffff", font=FONT_NUM)
    else:
        c.create_oval(1, 1, size - 1, size - 1, fill="#ffffff",
                      outline="#b9c6d8", width=1)
        c.create_text(size / 2, size / 2, text=text, fill=TEXT_SUB, font=FONT_NUM)
    return c


def _chip(parent, text: str, fg: str, bg: str):
    """小标签（必做 / 可选）。"""
    return tk.Label(parent, text=text, bg=bg, fg=fg, font=FONT_S, padx=7, pady=1)


def _dot(parent, bg: str, size: int = 10):
    """状态圆点，返回 (canvas, 画圆 id) 以便改色。"""
    c = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0, bd=0)
    oid = c.create_oval(1, 1, size - 1, size - 1, fill=TEXT_FAINT, outline="")
    return c, oid


class LauncherPanel:
    """启动前的确认面板。"""

    def __init__(self, port: int, sample_dir: Optional[str] = None,
                 open_browser_default: bool = True,
                 on_start: Optional[Callable[[dict], None]] = None,
                 probe_port: Optional[Callable[[int], bool]] = None):
        if not TkOK:
            raise RuntimeError(TkErr or "Tk 不可用")
        self.suggested_port = port
        self.sample_dir = sample_dir
        self.on_start = on_start
        self.probe_port = probe_port
        self.decision: Optional[dict] = None
        self.server_handle = None          # 由外部注入（停止服务用）
        self.external_url: Optional[str] = None

        self.root = tk.Tk()
        self.root.title(f"{APP_NAME} v{VERSION} · 启动")
        self.root.configure(bg=BG)
        self.root.resizable(False, False)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self.var_port = tk.StringVar(value=str(port))
        self.var_browser = tk.BooleanVar(value=open_browser_default)
        self.var_open_dir = tk.BooleanVar(value=False)
        self.var_path = tk.StringVar(value="")
        self.var_status = tk.StringVar(value="待启动")
        self.var_hint = tk.StringVar(value="")
        self._op_frames: list = []
        self._op2_desc = None
        self.W = PANEL_W
        self.window_size = (PANEL_W, 520)

        self._build()
        self._fit()

    # ------------------------------ 界面 ------------------------------

    def _build(self) -> None:
        _setup_theme(self.root)

        # —— 顶部：logo + 标题 + 版本 ——
        head = tk.Frame(self.root, bg=BG_HEAD, height=92)
        head.pack(fill="x")
        head.pack_propagate(False)

        logo = tk.Canvas(head, width=44, height=44, bg=BG_HEAD,
                         highlightthickness=0, bd=0)
        logo.place(x=24, y=24)
        logo.create_oval(2, 2, 42, 42, fill=ACCENT, outline="")
        logo.create_text(22, 22, text="CP", fill="#ffffff", font=("Segoe UI", 13, "bold"))

        tk.Label(head, text=APP_NAME, bg=BG_HEAD, fg="#ffffff", font=FONT_T
                 ).place(x=82, y=22)
        tk.Label(head, text="源码安全审计工作台 · 本地服务", bg=BG_HEAD, fg="#93a6bd",
                 font=FONT_S).place(x=83, y=56)
        tk.Label(head, text=f"v{VERSION}", bg="#263649", fg="#b8c7d9", font=FONT_S,
                 padx=9, pady=2).place(relx=1.0, x=-24, y=34, anchor="ne")

        # 主体：纵向 pack。子控件按内容自然堆叠，窗口高度取 body 的请求高度，
        # 避免 place + 未映射窗口量不准高度导致底部被裁。
        self._body = body = tk.Frame(self.root, bg=BG)
        body.pack(fill="x", padx=24, pady=(12, 16))

        # —— 将要执行的操作 ——
        body_row = tk.Frame(body, bg=BG)
        body_row.pack(fill="x")
        tk.Label(body_row, text="启动后将执行以下操作", bg=BG, fg=TEXT, font=FONT_B,
                 anchor="w").pack(side="left")
        tk.Label(body_row, text="蓝色为必做，灰色可取消", bg=BG, fg=TEXT_FAINT,
                 font=FONT_S, anchor="e").pack(side="right")

        ops = self._ops = tk.Frame(body, bg=BG_SOFT, highlightbackground=LINE,
                                   highlightthickness=1)
        ops.pack(fill="x", pady=(8, 0))

        self._op_row(ops, "1", "启动本地 Web 服务",
                     "在工作台内提供扫描 / 编辑 / 导出接口，仅监听本机回环地址",
                     kind="must")
        self._divider(ops)
        self._op_row(ops, "2", "监听 127.0.0.1",
                     "不对外开放端口，同网段的其他机器无法访问",
                     kind="must")
        self._divider(ops)
        self._op_row(ops, "3", "打开浏览器工作台", "",
                     kind="opt", check=self.var_browser, check_text="自动打开")
        self._divider(ops)
        self._op_row(ops, "4", "定位待审计目录",
                     "勾选后启动即扫描，不必在工作台里手填路径",
                     kind="opt", check=self.var_open_dir, check_text="启动后扫描",
                     pathbox=True)
        self._divider(ops)
        self._op_row(ops, "5", "不修改项目文件",
                     "扫描为只读；只有你在编辑器里点「保存」才会写盘，并自动备份 .bak",
                     kind="must", last=True)

        # —— 端口 ——
        self._port_row = port_row = tk.Frame(body, bg=BG)
        port_row.pack(fill="x", pady=(14, 0))
        tk.Label(port_row, text="服务端口", bg=BG, fg=TEXT, font=FONT
                 ).pack(side="left")
        self.spin_port = ttk.Spinbox(port_row, from_=1024, to=65535, width=9,
                                     textvariable=self.var_port, style="CP.TSpinbox",
                                     command=self._check_port)
        self.spin_port.pack(side="left", padx=(10, 12))
        self.lbl_hint = tk.Label(port_row, textvariable=self.var_hint, bg=BG,
                                 fg=WARN, font=FONT_S)
        self.lbl_hint.pack(side="left")
        ttk.Button(port_row, text="检测占用", style="Ghost.TButton",
                   command=self._check_port).pack(side="right")

        # —— 按钮 ——
        self._btns = btns = tk.Frame(body, bg=BG)
        btns.pack(fill="x", pady=(14, 0))
        self.btn_start = ttk.Button(btns, text="启动服务", style="Accent.TButton",
                                    command=self._start)
        self.btn_start.pack(side="left")
        self.btn_stop = ttk.Button(btns, text="停止服务", style="Ghost.TButton",
                                   state="disabled", command=self._stop)
        self.btn_stop.pack(side="left", padx=(10, 0))
        self.btn_open = ttk.Button(btns, text="打开工作台", style="Ghost.TButton",
                                   state="disabled", command=self._open_browser)
        self.btn_open.pack(side="left", padx=(10, 0))
        ttk.Button(btns, text="仅退出", style="Link.TButton",
                   command=self._on_close).pack(side="right")

        # —— 状态 ——
        self._stat = stat = tk.Frame(body, bg=BG_SOFT, highlightbackground=LINE,
                                     highlightthickness=1)
        stat.pack(fill="x", pady=(14, 0))
        self.dot, self._dot_id = _dot(stat, BG_SOFT)
        self.dot.pack(side="left", padx=(14, 8))
        self.lbl_stat = tk.Label(stat, textvariable=self.var_status, bg=BG_SOFT,
                                 fg=TEXT_SUB, font=FONT, anchor="w", justify="left")
        self.lbl_stat.pack(side="left", fill="x", expand=True)

        self._foot = foot = tk.Label(
            body, text="关闭此窗口等同退出；服务在后台运行，随时可点「停止服务」。",
            bg=BG, fg=TEXT_FAINT, font=FONT_S, anchor="w")
        foot.pack(fill="x", pady=(8, 0))

    def _divider(self, parent) -> None:
        tk.Frame(parent, bg=LINE_SOFT, height=1).pack(fill="x", padx=16)

    def _pathbox(self, parent) -> None:
        """第 4 条操作里的目录选择行。"""
        box = tk.Frame(parent, bg=BG_SOFT)
        box.pack(fill="x", pady=(6, 0))
        ent = ttk.Entry(box, textvariable=self.var_path, style="CP.TEntry")
        ent.pack(side="left", fill="x", expand=True)
        ttk.Button(box, text="浏览…", style="Ghost.TButton",
                   command=self._pick_dir).pack(side="left", padx=(8, 0))

    # ------------------------------ 尺寸 ------------------------------

    def _fit(self) -> None:
        """按内容实际高度定窗口尺寸（宽度固定，避免长句把窗口横向撑开）。"""
        self.root.update_idletasks()
        h = self._body.winfo_reqheight()
        self.root.update()               # 强制映射：末尾控件（页脚）才会计入请求高度
        h = max(h, self._body.winfo_reqheight())
        if h <= 2:                       # 仍量不到则用设计值兜底
            h = 560

        # 92=顶部栏高度；28=body 自身的上下 padding（12+16）
        w, total = self.W, 92 + h + 28
        limit_h = int(self.root.winfo_screenheight() * 0.92)
        if total > limit_h:              # 屏幕太矮时压缩行距，不压字
            self._compact()
            return
        self.window_size = (w, total)
        self._center(w, total)

    def _compact(self) -> None:
        """屏幕放不下时：收掉第 2 条说明、整体行距收紧。"""
        if getattr(self, "_op2_desc", None) is not None:
            self._op2_desc.destroy()
            self._op2_desc = None
        for f in self._op_frames:
            f.pack_configure(pady=4)
        self.root.update_idletasks()
        self._fit()

    def _op_row(self, parent: tk.Frame, no: str, title: str, desc: str,
                kind: str = "must", check: Optional[tk.BooleanVar] = None,
                check_text: str = "", pathbox: bool = False,
                last: bool = False) -> None:
        f = tk.Frame(parent, bg=BG_SOFT)
        f.pack(fill="x", padx=16, pady=(10 if no == "1" else 9,
                                        11 if last else 9))
        self._op_frames.append(f)

        _round_badge(f, no, kind, BG_SOFT).pack(side="left", anchor="n")

        col = tk.Frame(f, bg=BG_SOFT)
        col.pack(side="left", fill="x", expand=True, padx=(12, 8))
        tk.Label(col, text=title, bg=BG_SOFT, fg=TEXT, font=FONT, anchor="w"
                 ).pack(fill="x")
        if desc:
            lbl = tk.Label(col, text=desc, bg=BG_SOFT, fg=TEXT_SUB, font=FONT_S,
                           anchor="w", justify="left")
            lbl.pack(fill="x", pady=(1, 0))
            if no == "2":
                self._op2_desc = lbl
        if pathbox:
            self._pathbox(col)

        if check is not None:
            ttk.Checkbutton(f, text=check_text, variable=check,
                            style="CP.TCheckbutton").pack(side="right", anchor="n")
        elif kind == "must":
            _chip(f, "必做", ACCENT, ACCENT_SOFT).pack(side="right", anchor="n")
        else:
            _chip(f, "可选", TEXT_SUB, "#eef2f7").pack(side="right", anchor="n")

    def _center(self, w: int, h: int) -> None:
        self.root.update_idletasks()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 - 20)
        self.root.geometry(f"{w}x{h}+{x}+{y}")

    # ------------------------------ 交互 ------------------------------

    def _pick_dir(self) -> None:
        init = self.var_path.get().strip() or self.sample_dir or os.path.expanduser("~")
        d = filedialog.askdirectory(parent=self.root, title="选择待审计的项目目录",
                                    initialdir=init if os.path.isdir(init) else None)
        if d:
            self.var_path.set(os.path.abspath(d).replace("\\", "/"))
            self.var_open_dir.set(True)

    def _read_port(self) -> Optional[int]:
        try:
            p = int(self.var_port.get().strip())
        except ValueError:
            self.var_hint.set("端口必须是数字")
            return None
        if not (1024 <= p <= 65535):
            self.var_hint.set("端口范围 1024–65535")
            return None
        return p

    def _check_port(self) -> Optional[bool]:
        """返回 True 表示端口空闲；顺带更新提示文案。"""
        p = self._read_port()
        if p is None or not self.probe_port:
            return None
        free = self.probe_port(p)
        if free:
            self.var_hint.set("端口空闲")
            self.root.after(1400, lambda: self.var_hint.set(""))
        else:
            self.var_hint.set("端口已被占用，请换一个")
        return free

    def _collect(self) -> Optional[dict]:
        p = self._read_port()
        if p is None:
            return None
        path = self.var_path.get().strip().strip('"')
        if self.var_open_dir.get() and path and not os.path.isdir(path):
            self.var_hint.set("目录不存在")
            return None
        return {
            "port": p,
            "open_browser": bool(self.var_browser.get()),
            "scan_path": path.replace("\\", "/") if (self.var_open_dir.get() and path) else "",
        }

    def _start(self) -> None:
        if self.server_handle is not None:
            self._open_browser()
            return
        choice = self._collect()
        if choice is None:
            return
        self.decision = choice
        self.btn_start.configure(state="disabled", text="启动中…")
        self._set_status("正在启动服务，请稍候…", TEXT_FAINT)
        if self.on_start:
            self.on_start(choice)

    def _stop(self) -> None:
        if self.server_handle is not None:
            try:
                self.server_handle.shutdown()
            except Exception:  # noqa: BLE001
                pass
            self.server_handle = None
        self.external_url = None
        self.btn_start.configure(state="normal", text="启动服务")
        self.btn_stop.configure(state="disabled")
        self.btn_open.configure(state="disabled")
        self._set_status("服务已停止", TEXT_SUB)

    def _open_browser(self) -> None:
        if self.external_url:
            webbrowser.open(self.external_url)

    def _on_close(self) -> None:
        if self.server_handle is not None:
            try:
                self.server_handle.shutdown()
            except Exception:  # noqa: BLE001
                pass
        self.root.destroy()

    # ------------------------------ 外部调用 ------------------------------

    def _set_status(self, text: str, color: str = TEXT_SUB) -> None:
        """状态条三态配色：运行中=绿底、失败=红底、其余=中性灰底。"""
        if color == OK:
            bg, edge = OK_SOFT, _mix(OK, "#ffffff", .62)
        elif color in (ERR, "#d93025"):
            bg, edge = ERR_SOFT, _mix(ERR, "#ffffff", .62)
        else:
            bg, edge = BG_SOFT, LINE

        def apply() -> None:
            self.var_status.set(text)
            self._stat.configure(bg=bg, highlightbackground=edge)
            self.dot.configure(bg=bg)
            self.dot.itemconfigure(self._dot_id, fill=color)
            self.lbl_stat.configure(fg=color, bg=bg)

        self.root.after(0, apply)

    def attach_server(self, handle, url: str) -> None:
        """服务线程启动成功后回调：登记句柄，放行后续按钮。"""
        def apply() -> None:
            self.server_handle = handle
            self.external_url = url
            self.btn_start.configure(state="disabled", text="服务运行中")
            self.btn_stop.configure(state="normal")
            self.btn_open.configure(state="normal")
            self._set_status(f"服务运行中 · {url}", OK)
        self.root.after(0, apply)

    def fail(self, msg: str) -> None:
        def apply() -> None:
            self.server_handle = None
            self.btn_start.configure(state="normal", text="重新启动")
            self.btn_stop.configure(state="disabled")
            self._set_status(msg, ERR)
        self.root.after(0, apply)

    def run(self) -> Optional[dict]:
        self.root.mainloop()
        return self.decision


def has_display() -> bool:
    """能否开窗：需要 Tk 可用、未被环境变量禁用，且处于桌面会话。"""
    if os.environ.get("CODEPROOF_NO_GUI") == "1":
        return False
    if not TkOK:
        return False
    if os.name == "nt":
        return True
    return bool(os.environ.get("DISPLAY"))


def _shot_for_test(out_path: str) -> None:
    """开发期截图辅助：用 PrintWindow 抓窗口位图（不受遮挡影响），打包产物不调用。"""
    import ctypes
    import time
    from ctypes import wintypes

    from PIL import Image

    user32, gdi32 = ctypes.windll.user32, ctypes.windll.gdi32
    holder = {}
    panel = LauncherPanel(8420, probe_port=lambda p: True,
                          on_start=lambda c: holder["go"](c))
    holder["panel"] = panel
    panel.root.geometry(f"{panel.window_size[0]}x{panel.window_size[1]}+80+60")
    panel.root.update()
    time.sleep(0.4)
    panel.root.update()
    if os.environ.get("CODEPROOF_SHOT_STARTED"):      # 模拟点击启动，抓运行态
        import app as _app

        def go(choice):
            srv = _app.serve(int(choice["port"]))
            panel.attach_server(srv, f"http://127.0.0.1:{choice['port']}/")
            holder["srv"] = srv

        holder["go"] = go
        panel._start()
        time.sleep(1.0)
        panel.root.update()

    hwnd = user32.GetAncestor(panel.root.winfo_id(), 2)
    rect = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    w, h = rect.right - rect.left, rect.bottom - rect.top
    hdc = user32.GetWindowDC(hwnd)
    mdc = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, w, h)
    gdi32.SelectObject(mdc, bmp)
    user32.PrintWindow(hwnd, mdc, 2)

    class BIH(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                    ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                    ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                    ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                    ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                    ("biClrImportant", wintypes.DWORD)]

    bi = BIH(ctypes.sizeof(BIH), w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(mdc, bmp, 0, h, buf, ctypes.byref(bi), 0)
    Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1).convert("RGB").save(out_path)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(mdc)
    user32.ReleaseDC(hwnd, hdc)
    print("saved", out_path, w, h)
    if holder.get("srv") is not None:
        holder["srv"].shutdown()
    panel.root.destroy()


if __name__ == "__main__" and os.environ.get("CODEPROOF_SHOT"):
    _shot_for_test(os.environ["CODEPROOF_SHOT"])


__all__ = ["LauncherPanel", "has_display", "TkOK", "APP_NAME", "VERSION"]
