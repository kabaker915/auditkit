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
    from tkinter import filedialog
    TkOK = True
    TkErr: Optional[str] = None
except Exception as exc:  # noqa: BLE001
    tk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    TkOK = False
    TkErr = f"{type(exc).__name__}: {exc}"

APP_NAME = "CodeProof"
VERSION = "1.1.0"

FONT = ("Microsoft YaHei UI", 9)
FONT_S = ("Microsoft YaHei UI", 8)
FONT_B = ("Microsoft YaHei UI", 10, "bold")
FONT_T = ("Microsoft YaHei UI", 15, "bold")

PANEL_W = 640

BG = "#ffffff"
BG_SOFT = "#f6f8fb"
BG_HEAD = "#1f2d3d"
LINE = "#e3e8ef"
TEXT = "#1f2d3d"
TEXT_SUB = "#6b7a8d"
ACCENT = "#2563eb"
OK = "#0f9d58"
WARN = "#d97706"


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
        head = tk.Frame(self.root, bg=BG_HEAD, height=86)
        head.pack(fill="x")
        head.pack_propagate(False)
        tk.Label(head, text=f"{APP_NAME}", bg=BG_HEAD, fg="#ffffff", font=FONT_T
                 ).place(x=24, y=16)
        tk.Label(head, text="源码安全审计工作台 · 本地服务", bg=BG_HEAD, fg="#9fb0c3",
                 font=FONT_S).place(x=26, y=50)
        tk.Label(head, text=f"v{VERSION}", bg=BG_HEAD, fg="#9fb0c3", font=FONT_S
                 ).place(relx=1.0, x=-24, y=26, anchor="ne")

        # 主体：纯 place 布局。pack 在窗口尚未映射时量不准内层请求高度，
        # place 可以用「先按请求高度摆一次、再统一右对齐」的方式稳定排版。
        self._body = body = tk.Frame(self.root, bg=BG, width=PANEL_W - 48, height=420)
        body.place(x=24, y=98, width=PANEL_W - 48, height=420)

        # —— 将要执行的操作 ——
        body_row = tk.Frame(body, bg=BG)
        body_row.place(x=0, y=0, relwidth=1.0, height=26)
        tk.Label(body_row, text="启动后将执行以下操作", bg=BG, fg=TEXT, font=FONT_B,
                 anchor="w").place(x=0, y=0)

        ops = self._ops = tk.Frame(body, bg=BG_SOFT, highlightbackground=LINE,
                                   highlightthickness=1)
        ops.place(x=0, y=26, relwidth=1.0, height=266)

        row = 0
        self._op_row(ops, row, "1", "启动本地 Web 服务",
                     "在工作台内提供扫描 / 编辑 / 导出接口，仅监听本机回环地址")
        row += 1
        self._op_row(ops, row, "2", "监听 127.0.0.1",
                     "不对外开放端口，同网段的其他机器无法访问")
        row += 1
        row = self._op_row(ops, row, "3", "打开浏览器工作台", "",
                           check=self.var_browser, check_text="自动打开（可取消）")
        row += 1
        row = self._op_row(ops, row, "4", "定位待审计目录", "",
                           check=self.var_open_dir, check_text="启动后直接扫描该目录（可取消）")
        row += 1
        self._op_row(ops, row, "5", "不修改项目文件",
                     "扫描为只读；只有你在编辑器里点「保存」才会写盘，并自动备份 .bak",
                     last=True)

        pathbox = tk.Frame(ops, bg=BG_SOFT)
        pathbox.place(x=34, y=258, width=self.W - 48 - 68, height=26)
        ent = tk.Entry(pathbox, textvariable=self.var_path, font=FONT, relief="solid",
                       bd=1, bg="#ffffff", fg=TEXT, insertbackground=TEXT, width=40)
        ent.pack(side="left", fill="x", expand=True, ipady=3)
        tk.Button(pathbox, text="浏览…", command=self._pick_dir, font=FONT_S,
                  relief="groove", bd=1, bg="#ffffff", activebackground="#eef2f7",
                  cursor="hand2").pack(side="left", padx=(6, 0), ipadx=8, ipady=1)

        # —— 端口 ——
        self._port_row = port_row = tk.Frame(body, bg=BG)
        port_row.place(x=0, y=26 + 266 + 12, relwidth=1.0, height=28)
        tk.Label(port_row, text="服务端口", bg=BG, fg=TEXT, font=FONT).pack(side="left")
        self.spin_port = tk.Spinbox(port_row, from_=1024, to=65535, width=8,
                                    textvariable=self.var_port, font=FONT,
                                    relief="solid", bd=1, command=self._check_port)
        self.spin_port.pack(side="left", padx=(8, 12))
        tk.Label(port_row, textvariable=self.var_hint, bg=BG, fg=WARN, font=FONT_S
                 ).pack(side="left")
        tk.Button(port_row, text="检测占用", command=self._check_port, font=FONT_S,
                  relief="groove", bd=1, bg="#ffffff", cursor="hand2"
                  ).pack(side="right", ipadx=6, ipady=1)

        # —— 按钮 ——
        self._btns = btns = tk.Frame(body, bg=BG)
        btns.place(x=0, y=26 + 266 + 12 + 28 + 14, relwidth=1.0, height=41)
        self.btn_start = tk.Button(btns, text="启动服务", font=FONT_B, relief="flat",
                                   width=11,
                                   bg=ACCENT, fg="#ffffff", activebackground="#1d4ed8",
                                   activeforeground="#ffffff", cursor="hand2",
                                   disabledforeground="#ffffff",
                                   command=self._start)
        self.btn_start.pack(side="left", ipady=6)
        self.btn_stop = tk.Button(btns, text="停止服务", font=FONT, relief="groove", bd=1,
                                  width=10, bg="#ffffff", fg=TEXT, state="disabled",
                                  cursor="hand2", command=self._stop)
        self.btn_stop.pack(side="left", padx=(10, 0), ipady=5)
        self.btn_open = tk.Button(btns, text="打开工作台", font=FONT, relief="groove",
                                  bd=1, width=10, bg="#ffffff", fg=TEXT, state="disabled",
                                  cursor="hand2", command=self._open_browser)
        self.btn_open.pack(side="left", padx=(10, 0), ipady=5)
        tk.Button(btns, text="仅退出", font=FONT, relief="flat", bg=BG, fg=TEXT_SUB,
                  cursor="hand2", command=self._on_close).pack(side="right", ipady=5, ipadx=6)

        # —— 状态 ——
        self._stat = stat = tk.Frame(body, bg=BG_SOFT, highlightbackground=LINE,
                                     highlightthickness=1)
        stat.place(x=0, y=26 + 266 + 12 + 28 + 14 + 41 + 12, relwidth=1.0, height=34)
        self.dot = tk.Label(stat, text="●", bg=BG_SOFT, fg="#9aa7b6", font=("Segoe UI", 10))
        self.dot.pack(side="left", padx=(12, 6), pady=8)
        self.lbl_stat = tk.Label(stat, textvariable=self.var_status, bg=BG_SOFT,
                                 fg=TEXT_SUB, font=FONT, anchor="w", justify="left")
        self.lbl_stat.pack(side="left", fill="x", expand=True, pady=8)

        self._foot = foot = tk.Label(body, text="关闭此窗口等同退出；服务在后台运行，随时可点「停止服务」。",
                                     bg=BG, fg=TEXT_SUB, font=FONT_S, anchor="w")
        foot.place(x=0, y=26 + 266 + 12 + 28 + 14 + 41 + 12 + 34 + 8,
                   relwidth=1.0, height=20)

    # ------------------------------ 尺寸 ------------------------------

    def _fit(self) -> None:
        """按内容实际高度定窗口尺寸（宽度固定，避免长句把窗口横向撑开）。"""
        self.root.update_idletasks()
        ops = self._ops
        oh = ops.winfo_reqheight()
        if oh <= 2:                      # 尚未映射时拿不到请求高度，用默认值
            oh = 266
        self._ops_h = oh
        ops.place_configure(height=oh)

        y = 26 + oh + 12
        self._port_row.place_configure(y=y)
        y += 28 + 14
        self._btns.place_configure(y=y)
        y += 41 + 12
        self._stat.place_configure(y=y)
        y += 34 + 8
        self._foot.place_configure(y=y)
        y += 20

        self._body.configure(height=y)
        w, h = self.W, 98 + y + 18
        limit_h = int(self.root.winfo_screenheight() * 0.92)
        if h > limit_h:                  # 屏幕太矮时压缩行距，不压字
            self._compact()
            return
        self.window_size = (w, h)
        self._center(w, h)

    def _compact(self) -> None:
        """屏幕放不下时：收掉第 2 条说明、整体行距收紧。"""
        if getattr(self, "_op2_desc", None) is not None:
            self._op2_desc.destroy()
            self._op2_desc = None
        for f in self._op_frames:
            f.pack_configure(pady=(3, 2))
        self.root.update_idletasks()
        self._fit()

    def _op_row(self, parent: tk.Frame, r: int, no: str, title: str, desc: str,
                check: Optional[tk.BooleanVar] = None, check_text: str = "",
                last: bool = False) -> int:
        f = tk.Frame(parent, bg=BG_SOFT)
        f.pack(fill="x", padx=12, pady=((8 if r == 0 else 5), (7 if last else 3)))
        self._op_frames.append(f)
        badge = tk.Label(f, text=no, bg="#e5ecf6", fg=ACCENT, font=("Consolas", 8),
                         width=2)
        badge.pack(side="left", anchor="n", ipady=2)
        col = tk.Frame(f, bg=BG_SOFT)
        col.pack(side="left", fill="x", expand=True, padx=(10, 6))
        tk.Label(col, text=title, bg=BG_SOFT, fg=TEXT, font=FONT, anchor="w").pack(fill="x")
        if desc:
            lbl = tk.Label(col, text=desc, bg=BG_SOFT, fg=TEXT_SUB, font=FONT_S,
                           anchor="w", justify="left")
            lbl.pack(fill="x")
            if r == 1:
                self._op2_desc = lbl
        if check is not None:
            cb = tk.Checkbutton(f, text=check_text, variable=check, bg=BG_SOFT, fg=TEXT,
                                font=FONT_S, activebackground=BG_SOFT, cursor="hand2",
                                selectcolor="#ffffff", bd=0, highlightthickness=0)
            cb.pack(side="right", anchor="n")
        return r + 1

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
        self._set_status("正在启动服务，请稍候…", "#9aa7b6")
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
        self.btn_start.configure(state="normal", text="  启动服务  ")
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
        self.root.after(0, lambda: (self.var_status.set(text), self.dot.configure(fg=color),
                                    self.lbl_stat.configure(fg=color)))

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
            self._set_status(msg, "#d93025")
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
