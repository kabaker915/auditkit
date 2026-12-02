"""auditkit 图形界面。

双击运行即可扫描，扫描结果可直接双击打开源码修改、保存、重扫验证。

    auditkit-gui.exe                     打开窗口
    auditkit-gui.exe --selftest          无界面自检，结果写入 selftest.txt
    python auditkit_gui.py               源码方式启动界面
"""
from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import traceback
import webbrowser

APP_TITLE = "auditkit · 代码安全审计"
BG = "#f5f6f8"
CARD = "#ffffff"
LINE = "#e4e7ec"
TEXT = "#101828"
MUTED = "#667085"
BRAND = "#1d4ed8"
BRAND_HOVER = "#1e40af"
SEV_COLOR = {
    "critical": "#b42318",
    "high": "#d92d20",
    "medium": "#dc6803",
    "low": "#175cd3",
    "info": "#475467",
}
SEV_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
LEVEL_CHOICES = [("全部", "info"), ("高危及以上", "high"), ("仅严重", "critical")]
CATEGORY_LABEL = {
    "taint": "污点追踪",
    "pattern": "静态规则",
    "secret": "凭证泄露",
    "sca": "依赖漏洞",
    "config": "配置缺陷",
}


def app_dir() -> str:
    """exe 所在目录（源码运行时为脚本目录）。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def open_in_explorer(path: str) -> None:
    if not path or not os.path.exists(path):
        return
    if sys.platform == "win32":
        os.startfile(path)  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.run(["open", path], check=False)
    else:
        subprocess.run(["xdg-open", path], check=False)


def open_html(path: str) -> None:
    if not path or not os.path.exists(path):
        return
    url = "file:///" + path.replace("\\", "/")
    try:
        webbrowser.open(url)
    except Exception:
        open_in_explorer(path)


def _enable_dpi() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def _configure_fonts(root) -> None:
    import tkinter.font as tkfont

    family = "Microsoft YaHei UI" if sys.platform == "win32" else "PingFang SC"
    try:
        available = set(tkfont.families(root))
        if family not in available:
            family = "Microsoft YaHei" if sys.platform == "win32" else "Helvetica"
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            tkfont.nametofont(name).configure(family=family, size=10)
        tkfont.nametofont("TkFixedFont").configure(size=10)
    except Exception:
        pass


# ==================== 主窗口 ====================

def run_gui() -> int:
    _enable_dpi()
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    from auditkit_editor import EditorWindow

    root = tk.Tk()
    _configure_fonts(root)
    root.title(APP_TITLE)
    root.geometry("1080x760")
    root.minsize(880, 620)
    root.configure(bg=BG)

    try:
        from auditkit import __version__  # noqa: F401
    except Exception:
        pass

    state = {
        "running": False,
        "html": "",
        "dir": "",
        "queue": queue.Queue(),
        "findings": [],
        "root": "",
        "editors": {},
    }

    # ---------- 顶部 ----------
    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=22, pady=(16, 4))
    tk.Label(header, text="代码安全审计", bg=BG, fg=TEXT,
             font=("Microsoft YaHei UI", 17, "bold")).pack(anchor="w")
    tk.Label(header, text="扫描 → 双击问题定位源码 → 改完保存 → 重扫验证，闭环在同一窗口完成",
             bg=BG, fg=MUTED, font=("Microsoft YaHei UI", 9)).pack(anchor="w", pady=(2, 0))

    # ---------- 目标目录 ----------
    card = tk.Frame(root, bg=CARD, highlightbackground=LINE, highlightthickness=1)
    card.pack(fill="x", padx=22, pady=(12, 0))

    row1 = tk.Frame(card, bg=CARD)
    row1.pack(fill="x", padx=16, pady=(12, 4))
    tk.Label(row1, text="代码目录", bg=CARD, fg=TEXT).pack(side="left")
    path_var = tk.StringVar()
    entry = tk.Entry(row1, textvariable=path_var, relief="flat", bg="#fbfcfd", fg=TEXT,
                     insertbackground=TEXT, highlightbackground=LINE, highlightthickness=1)
    entry.pack(side="left", fill="x", expand=True, padx=10, ipady=4)

    def browse() -> None:
        chosen = filedialog.askdirectory(title="选择要扫描的代码目录")
        if chosen:
            path_var.set(chosen)

    def flat_button(parent, text, command):
        return tk.Button(parent, text=text, command=command, relief="flat", bd=0,
                         cursor="hand2", bg="#eef2ff", fg=BRAND,
                         activebackground="#e0e7ff", activeforeground=BRAND,
                         padx=14, pady=3)

    flat_button(row1, "浏览…", browse).pack(side="left")

    row2 = tk.Frame(card, bg=CARD)
    row2.pack(fill="x", padx=16, pady=(2, 12))
    tk.Label(row2, text="报告级别", bg=CARD, fg=MUTED,
             font=("Microsoft YaHei UI", 9)).pack(side="left")

    level_var = tk.StringVar(value="全部")
    level_menu = tk.OptionMenu(row2, level_var, *[c[0] for c in LEVEL_CHOICES])
    level_menu.configure(relief="flat", bg="#fbfcfd", fg=TEXT, activebackground="#eef2ff",
                         highlightthickness=1, highlightbackground=LINE, bd=0,
                         padx=8, cursor="hand2")
    level_menu["menu"].configure(bg=CARD, fg=TEXT)
    level_menu.pack(side="left", padx=(6, 16))

    sca_var = tk.BooleanVar(value=True)
    taint_var = tk.BooleanVar(value=True)
    autoopen_var = tk.BooleanVar(value=True)
    for var, label in ((taint_var, "污点分析"), (sca_var, "依赖漏洞"), (autoopen_var, "完成后打开报告")):
        tk.Checkbutton(row2, text=label, variable=var, bg=CARD, fg=TEXT,
                       activebackground=CARD, selectcolor="#ffffff",
                       highlightthickness=0, bd=0, cursor="hand2").pack(side="left", padx=(0, 12))

    # ---------- 按钮 ----------
    actions = tk.Frame(root, bg=BG)
    actions.pack(fill="x", padx=22, pady=(10, 0))

    scan_btn = tk.Button(actions, text="开始扫描", relief="flat", bg=BRAND, fg="#ffffff",
                         activebackground=BRAND_HOVER, activeforeground="#ffffff",
                         bd=0, padx=24, pady=6, cursor="hand2",
                         font=("Microsoft YaHei UI", 10, "bold"))
    scan_btn.pack(side="left")

    def bar_button(text):
        return tk.Button(actions, text=text, relief="flat", bg="#ffffff", fg=TEXT,
                         activebackground="#f1f3f7", bd=0, highlightbackground=LINE,
                         highlightthickness=1, padx=14, pady=5, cursor="hand2")

    open_btn = bar_button("打开报告")
    open_btn.configure(state="disabled")
    open_btn.pack(side="left", padx=8)
    folder_btn = bar_button("报告目录")
    folder_btn.pack(side="left")
    edit_btn = bar_button("打开文件编辑")
    edit_btn.pack(side="left", padx=8)

    progress = ttk.Progressbar(actions, mode="indeterminate", length=140)
    progress.pack(side="right", pady=5)

    # ---------- 概览 ----------
    summary_label = tk.Label(root, text="等待扫描", bg=BG, fg=MUTED, anchor="w",
                             font=("Microsoft YaHei UI", 9))
    summary_label.pack(fill="x", padx=24, pady=(10, 4))

    # ---------- 结果表 ----------
    table_wrap = tk.Frame(root, bg=CARD, highlightbackground=LINE, highlightthickness=1)
    table_wrap.pack(fill="both", expand=True, padx=22)

    style = ttk.Style()
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure("Audit.Treeview", background=CARD, fieldbackground=CARD,
                    foreground=TEXT, rowheight=26, borderwidth=0,
                    font=("Microsoft YaHei UI", 9))
    style.configure("Audit.Treeview.Heading", background="#f6f8fa", foreground=MUTED,
                    relief="flat", font=("Microsoft YaHei UI", 9, "bold"), padding=(6, 6))
    style.map("Audit.Treeview.Heading", background=[("active", "#eef2ff")])
    style.map("Audit.Treeview", background=[("selected", "#e0e7ff")],
              foreground=[("selected", TEXT)])

    tree = ttk.Treeview(table_wrap, columns=("sev", "title", "loc", "rule"),
                        show="headings", style="Audit.Treeview", selectmode="browse")
    tree.heading("sev", text="级别")
    tree.heading("title", text="问题")
    tree.heading("loc", text="位置")
    tree.heading("rule", text="规则")
    tree.column("sev", width=62, anchor="center", stretch=False)
    tree.column("title", width=470, anchor="w")
    tree.column("loc", width=250, anchor="w", stretch=False)
    tree.column("rule", width=150, anchor="w", stretch=False)

    tree_scroll = ttk.Scrollbar(table_wrap, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=tree_scroll.set)
    tree_scroll.pack(side="right", fill="y")
    tree.pack(fill="both", expand=True)

    for name, color in SEV_COLOR.items():
        tree.tag_configure(name, foreground=color)

    # ---------- 详情 ----------
    detail_wrap = tk.Frame(root, bg=CARD, highlightbackground=LINE, highlightthickness=1)
    detail_wrap.pack(fill="x", padx=22, pady=(8, 0))
    detail = tk.Text(detail_wrap, height=7, bg=CARD, fg=TEXT, relief="flat",
                     wrap="word", padx=14, pady=10, font=("Microsoft YaHei UI", 9),
                     state="disabled", cursor="arrow")
    detail_scroll = ttk.Scrollbar(detail_wrap, orient="vertical", command=detail.yview)
    detail.configure(yscrollcommand=detail_scroll.set)
    detail_scroll.pack(side="right", fill="y")
    detail.pack(fill="both", expand=True)

    detail.tag_configure("h", foreground=TEXT, font=("Microsoft YaHei UI", 9, "bold"))
    detail.tag_configure("muted", foreground=MUTED)
    detail.tag_configure("code", font=("Consolas", 9), foreground="#0a3069",
                         background="#f6f8fa")
    detail.tag_configure("hit", font=("Consolas", 9), foreground="#b42318",
                         background="#fff1f0")
    for name, color in SEV_COLOR.items():
        detail.tag_configure("sev_" + name, foreground=color,
                             font=("Microsoft YaHei UI", 9, "bold"))

    # ---------- 状态栏 ----------
    status = tk.Label(root, text="就绪", bg=BG, fg=MUTED, anchor="w",
                      font=("Microsoft YaHei UI", 9))
    status.pack(fill="x", padx=24, pady=(6, 12))

    # ---------- 工具 ----------
    def detail_clear() -> None:
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        detail.configure(state="disabled")

    def detail_write(text: str, tag: str | None = None) -> None:
        detail.configure(state="normal")
        detail.insert("end", text, tag) if tag else detail.insert("end", text)
        detail.configure(state="disabled")

    def resolve_path(rel: str) -> str:
        if os.path.isabs(rel):
            return rel
        base = state["root"] or os.getcwd()
        return os.path.normpath(os.path.join(base, rel))

    def on_rescanned(_text: str, result) -> None:
        if not result.findings:
            status.configure(text="该文件已无问题，修复生效", fg="#15803d")
        else:
            status.configure(text="该文件仍有 %d 项问题" % len(result.findings),
                             fg=SEV_COLOR["high"])

    def open_finding(finding) -> None:
        target = resolve_path(finding.path)
        if not os.path.isfile(target):
            messagebox.showerror("打不开", "文件不存在：\n%s" % target)
            return
        existing = state["editors"].get(target)
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.editor.goto_line(finding.line)
            existing.focus_force()
            return
        window = EditorWindow(root, target, line=finding.line, on_rescanned=on_rescanned)
        state["editors"][target] = window

    def show_detail(finding) -> None:
        detail_clear()
        detail_write("[%s] " % finding.severity.label, "sev_" + finding.severity.value)
        detail_write("%s\n" % finding.title, "h")
        detail_write("%s:%d   %s" % (finding.path, finding.line, finding.rule_id), "muted")
        if finding.cwe:
            detail_write("   %s" % finding.cwe, "muted")
        detail_write("\n\n")
        detail_write("说明  ", "h")
        detail_write("%s\n" % finding.message)
        if finding.remediation:
            detail_write("修复  ", "h")
            detail_write("%s\n" % finding.remediation)
        if finding.snippet:
            detail_write("\n")
            for raw in finding.snippet.splitlines():
                detail_write(raw + "\n", "hit" if raw.startswith(">>") else "code")

    def on_tree_select(_event=None) -> None:
        selection = tree.selection()
        if not selection:
            return
        index = int(selection[0])
        if 0 <= index < len(state["findings"]):
            show_detail(state["findings"][index])

    def on_tree_open(_event=None) -> None:
        selection = tree.selection()
        if not selection:
            return
        index = int(selection[0])
        if 0 <= index < len(state["findings"]):
            open_finding(state["findings"][index])
        return "break"

    def set_running(value: bool) -> None:
        state["running"] = value
        scan_btn.configure(state="disabled" if value else "normal",
                           bg=MUTED if value else BRAND)
        if value:
            progress.start(12)
        else:
            progress.stop()

    # ---------- 扫描 ----------
    def worker(target: str, min_level: str, use_sca: bool, use_taint: bool) -> None:
        try:
            from auditkit.config import Config
            from auditkit.reporters import write_reports
            from auditkit.scanner import Auditor, ScanOptions

            config = Config()
            config.min_severity = min_level
            config.enable_sca = use_sca
            config.enable_taint = use_taint
            config.enable_secrets = True

            outcome = Auditor(ScanOptions(roots=[target], config=config)).run()
            result = outcome.result

            out_dir = os.path.join(app_dir(), "audit-reports")
            meta = {
                "manifests": outcome.manifests,
                "dependencies": outcome.dependencies,
                "sca_online": outcome.sca_online,
            }
            written = write_reports(result, ["html", "md", "json"], out_dir, meta)
            state["queue"].put(("done", result, written, out_dir))
        except Exception as exc:  # noqa: BLE001
            state["queue"].put(("error", exc, traceback.format_exc()))

    def render_result(result) -> None:
        counts = result.counts()
        state["findings"] = list(result.findings)
        state["root"] = result.root

        tree.delete(*tree.get_children())
        for index, finding in enumerate(result.findings):
            tree.insert("", "end", iid=str(index),
                        values=(SEV_LABEL[finding.severity.value],
                                finding.title,
                                "%s:%d" % (finding.path, finding.line),
                                finding.rule_id),
                        tags=(finding.severity.value,))

        parts = ["发现 %d 项" % len(result.findings)]
        for key in ("critical", "high", "medium", "low", "info"):
            if counts.get(key):
                parts.append("%s %d" % (SEV_LABEL[key], counts[key]))
        parts.append("风险评分 %d/100（%s）" % (result.risk_score(), SEV_LABEL[result.risk_level()]))
        parts.append("%d 文件 · %d 行 · %.2f 秒" % (
            result.files_scanned, result.lines_scanned, result.duration))
        summary_label.configure(text="   ·   ".join(parts), fg=TEXT)

        if not result.findings:
            detail_clear()
            detail_write("未发现匹配的问题。\n", "h")
            detail_write("静态规则覆盖不到业务逻辑缺陷，建议再走一遍人工审计。\n", "muted")
        else:
            tree.selection_set("0")
            tree.focus("0")
            show_detail(result.findings[0])

        status.configure(text="完成 · 报告在 %s · 双击任意一行可直接改代码"
                             % os.path.join(app_dir(), "audit-reports"), fg=MUTED)

    def poll() -> None:
        try:
            while True:
                message = state["queue"].get_nowait()
                if message[0] == "done":
                    _, result, written, out_dir = message
                    state["html"] = written.get("html", "")
                    state["dir"] = out_dir
                    set_running(False)
                    render_result(result)
                    open_btn.configure(state="normal")
                    if state["html"] and autoopen_var.get():
                        open_html(state["html"])
                elif message[0] == "error":
                    _, exc, tb = message
                    set_running(False)
                    status.configure(text="扫描失败：%s" % exc, fg=SEV_COLOR["critical"])
                    detail_clear()
                    detail_write("扫描出错\n\n", "h")
                    detail_write("%s\n" % exc, "sev_critical")
                    messagebox.showerror("扫描失败", str(exc))
        except queue.Empty:
            pass
        root.after(120, poll)

    def start_scan() -> None:
        if state["running"]:
            return
        target = path_var.get().strip()
        if not target:
            messagebox.showwarning("还没选目录", "请先选择要扫描的代码目录。")
            return
        if not os.path.isdir(target):
            messagebox.showerror("目录不存在", "路径不存在或不是文件夹：\n%s" % target)
            return
        level = dict(LEVEL_CHOICES)[level_var.get()]
        set_running(True)
        status.configure(text="扫描中… 目录越大耗时越久", fg=MUTED)
        summary_label.configure(text="扫描中", fg=MUTED)
        tree.delete(*tree.get_children())
        detail_clear()
        detail_write("正在扫描 %s\n" % target, "muted")
        threading.Thread(target=worker, args=(target, level, sca_var.get(), taint_var.get()),
                         daemon=True).start()

    def do_open_report() -> None:
        if state["html"]:
            open_html(state["html"])

    def do_folder() -> None:
        open_in_explorer(state["dir"] or app_dir())

    def do_edit_file() -> None:
        initial = state["root"] or path_var.get() or os.getcwd()
        chosen = filedialog.askopenfilename(
            title="打开要编辑的代码文件",
            initialdir=initial if os.path.isdir(initial) else os.getcwd(),
            filetypes=[("代码文件", "*.py *.js *.ts *.java *.php *.go *.rb *.yml *.yaml *.json"),
                       ("所有文件", "*.*")])
        if not chosen:
            return
        key = os.path.abspath(chosen)
        existing = state["editors"].get(key)
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            return
        state["editors"][key] = EditorWindow(root, chosen, on_rescanned=on_rescanned)

    scan_btn.configure(command=start_scan)
    open_btn.configure(command=do_open_report)
    folder_btn.configure(command=do_folder)
    edit_btn.configure(command=do_edit_file)
    tree.bind("<Double-1>", on_tree_open)
    tree.bind("<<TreeviewSelect>>", on_tree_select)
    tree.bind("<Return>", on_tree_open)
    entry.bind("<Return>", lambda _event: start_scan())

    default_dir = os.path.join(app_dir(), "examples", "vulnerable_demo")
    path_var.set(default_dir if os.path.isdir(default_dir) else os.getcwd())

    detail_write("选好目录点「开始扫描」。扫完双击任意一条，直接打开源码并跳到那一行。\n\n", "muted")
    detail_write("改完 Ctrl+S 保存，再点编辑器里的「重新扫描」验证是否修好。\n", "muted")

    root.after(120, poll)
    root.mainloop()
    return 0


# ==================== 无界面自检 ====================

def run_selftest() -> int:
    """打包产物验证：不依赖窗口，跑一次扫描并把结论写入 selftest.txt。"""
    out_dir = os.path.join(app_dir(), "selftest-out")
    lines = []
    try:
        from auditkit import __version__
        from auditkit.config import Config
        from auditkit.reporters import write_reports
        from auditkit.scanner import Auditor, ScanOptions

        target = os.path.join(app_dir(), "examples", "vulnerable_demo")
        if not os.path.isdir(target):
            target = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "examples", "vulnerable_demo")

        lines.append("auditkit %s selftest" % __version__)
        lines.append("python %s" % sys.version.split()[0])
        lines.append("frozen %s" % getattr(sys, "frozen", False))
        lines.append("target %s" % target)

        outcome = Auditor(ScanOptions(roots=[target], config=Config())).run()
        result = outcome.result
        counts = result.counts()
        written = write_reports(result, ["html", "json"], out_dir, {})
        lines.append("files %d" % result.files_scanned)
        lines.append("findings %d" % len(result.findings))
        lines.append("counts %s" % counts)
        lines.append("risk %d" % result.risk_score())
        lines.append("reports %s" % ", ".join(sorted(written)))

        # 编辑器组件自检：语法正则能编译、能读取文件
        ok = result.files_scanned >= 10 and len(result.findings) >= 60
        try:
            import auditkit_editor

            pattern = auditkit_editor._compile_rules("python")
            lines.append("editor syntax %s" % ("OK" if pattern else "FAIL"))
            sample = os.path.join(target, "app.py")
            if os.path.isfile(sample):
                content, encoding, crlf = auditkit_editor.read_source(sample)
                lines.append("editor read %d chars / %s / crlf=%s"
                             % (len(content), encoding, crlf))
            ok = ok and pattern is not None
        except Exception as exc:  # noqa: BLE001
            lines.append("editor FAIL %s" % exc)
            ok = False

        lines.append("result %s" % ("PASS" if ok else "FAIL"))
        code = 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        lines.append("result FAIL")
        lines.append("%s" % exc)
        lines.append(traceback.format_exc())
        code = 1

    report_path = os.path.join(app_dir(), "selftest.txt")
    try:
        with open(report_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        pass
    try:
        print("\n".join(lines))
    except Exception:
        pass
    return code


def main() -> int:
    if "--selftest" in sys.argv:
        return run_selftest()
    try:
        return run_gui()
    except Exception:  # noqa: BLE001
        detail = traceback.format_exc()
        try:
            with open(os.path.join(app_dir(), "crash.log"), "w", encoding="utf-8") as handle:
                handle.write(detail)
        except OSError:
            pass
        try:
            import tkinter as tk
            from tkinter import messagebox

            box = tk.Tk()
            box.withdraw()
            messagebox.showerror("auditkit 启动失败", detail[-1500:])
            box.destroy()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
