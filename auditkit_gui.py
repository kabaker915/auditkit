"""auditkit 图形界面。

双击运行即可扫描，不需要命令行、不需要装 Python。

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

    root = tk.Tk()
    _configure_fonts(root)
    root.title(APP_TITLE)
    root.geometry("780x620")
    root.minsize(680, 520)
    root.configure(bg=BG)

    try:
        from auditkit import __version__
    except Exception:
        __version__ = "1.0.0"

    state = {
        "running": False,
        "html": "",
        "dir": "",
        "queue": queue.Queue(),
    }

    # ---------- 顶部 ----------
    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=22, pady=(20, 6))
    tk.Label(header, text="代码安全审计", bg=BG, fg=TEXT,
             font=("Microsoft YaHei UI", 17, "bold")).pack(anchor="w")
    tk.Label(header, text="扫描源码里的注入、反序列化、凭证泄露与依赖漏洞，生成可直接交付的报告",
             bg=BG, fg=MUTED, font=("Microsoft YaHei UI", 9)).pack(anchor="w", pady=(3, 0))

    # ---------- 目标目录 ----------
    card = tk.Frame(root, bg=CARD, highlightbackground=LINE, highlightthickness=1)
    card.pack(fill="x", padx=22, pady=(14, 0))

    row1 = tk.Frame(card, bg=CARD)
    row1.pack(fill="x", padx=16, pady=(14, 6))
    tk.Label(row1, text="代码目录", bg=CARD, fg=TEXT).pack(side="left")
    path_var = tk.StringVar()
    entry = tk.Entry(row1, textvariable=path_var, relief="flat", bg="#fbfcfd", fg=TEXT,
                     insertbackground=TEXT, highlightbackground=LINE, highlightthickness=1)
    entry.pack(side="left", fill="x", expand=True, padx=10, ipady=4)

    def browse() -> None:
        chosen = filedialog.askdirectory(title="选择要扫描的代码目录")
        if chosen:
            path_var.set(chosen)

    tk.Button(row1, text="浏览…", command=browse, relief="flat", bg="#eef2ff", fg=BRAND,
              activebackground="#e0e7ff", activeforeground=BRAND, bd=0,
              padx=14, pady=3, cursor="hand2").pack(side="left")

    # ---------- 选项 ----------
    row2 = tk.Frame(card, bg=CARD)
    row2.pack(fill="x", padx=16, pady=(4, 14))
    tk.Label(row2, text="报告级别", bg=CARD, fg=MUTED, font=("Microsoft YaHei UI", 9)).pack(side="left")

    level_var = tk.StringVar(value="全部")
    level_menu = tk.OptionMenu(row2, level_var, *[c[0] for c in LEVEL_CHOICES])
    level_menu.configure(relief="flat", bg="#fbfcfd", fg=TEXT, activebackground="#eef2ff",
                         highlightthickness=1, highlightbackground=LINE, bd=0,
                         padx=8, cursor="hand2")
    level_menu["menu"].configure(bg=CARD, fg=TEXT)
    level_menu.pack(side="left", padx=(6, 18))

    sca_var = tk.BooleanVar(value=True)
    taint_var = tk.BooleanVar(value=True)
    autoopen_var = tk.BooleanVar(value=True)
    for var, label in ((taint_var, "污点分析"), (sca_var, "依赖漏洞"), (autoopen_var, "完成后打开报告")):
        tk.Checkbutton(row2, text=label, variable=var, bg=CARD, fg=TEXT,
                       activebackground=CARD, selectcolor="#ffffff",
                       highlightthickness=0, bd=0, cursor="hand2").pack(side="left", padx=(0, 14))

    # ---------- 按钮 ----------
    actions = tk.Frame(root, bg=BG)
    actions.pack(fill="x", padx=22, pady=(14, 0))

    scan_btn = tk.Button(actions, text="开始扫描", relief="flat", bg=BRAND, fg="#ffffff",
                         activebackground=BRAND_HOVER, activeforeground="#ffffff",
                         bd=0, padx=24, pady=7, cursor="hand2",
                         font=("Microsoft YaHei UI", 10, "bold"))
    scan_btn.pack(side="left")

    open_btn = tk.Button(actions, text="打开报告", relief="flat", bg="#ffffff", fg=TEXT,
                         activebackground="#f1f3f7", bd=0, highlightbackground=LINE,
                         highlightthickness=1, padx=16, pady=6, cursor="hand2",
                         state="disabled")
    open_btn.pack(side="left", padx=10)

    folder_btn = tk.Button(actions, text="报告目录", relief="flat", bg="#ffffff", fg=TEXT,
                           activebackground="#f1f3f7", bd=0, highlightbackground=LINE,
                           highlightthickness=1, padx=16, pady=6, cursor="hand2")
    folder_btn.pack(side="left")

    progress = ttk.Progressbar(actions, mode="indeterminate", length=150)
    progress.pack(side="right", pady=6)

    # ---------- 结果 ----------
    result_wrap = tk.Frame(root, bg=CARD, highlightbackground=LINE, highlightthickness=1)
    result_wrap.pack(fill="both", expand=True, padx=22, pady=(14, 0))

    text_area = tk.Text(result_wrap, bg=CARD, fg=TEXT, relief="flat", wrap="none",
                        padx=16, pady=14, font=("Consolas", 10), state="disabled",
                        cursor="arrow")
    scroll = tk.Scrollbar(result_wrap, command=text_area.yview, relief="flat")
    text_area.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    text_area.pack(fill="both", expand=True)

    for name, color in SEV_COLOR.items():
        text_area.tag_configure("sev_" + name, foreground=color)
    text_area.tag_configure("muted", foreground=MUTED)
    text_area.tag_configure("title", foreground=TEXT, font=("Consolas", 10, "bold"))
    text_area.tag_configure("brand", foreground=BRAND, font=("Consolas", 10, "bold"))

    # ---------- 状态栏 ----------
    status = tk.Label(root, text="就绪", bg=BG, fg=MUTED, anchor="w",
                      font=("Microsoft YaHei UI", 9))
    status.pack(fill="x", padx=24, pady=(8, 14))

    # ---------- 逻辑 ----------
    def write(text: str, tag: str | None = None) -> None:
        text_area.configure(state="normal")
        text_area.insert("end", text, tag) if tag else text_area.insert("end", text)
        text_area.configure(state="disabled")

    def clear() -> None:
        text_area.configure(state="normal")
        text_area.delete("1.0", "end")
        text_area.configure(state="disabled")

    def set_running(value: bool) -> None:
        state["running"] = value
        scan_btn.configure(state="disabled" if value else "normal",
                           bg=MUTED if value else BRAND)
        if value:
            progress.start(12)
        else:
            progress.stop()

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

            options = ScanOptions(roots=[target], config=config)
            outcome = Auditor(options).run()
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

    def poll() -> None:
        try:
            while True:
                message = state["queue"].get_nowait()
                if message[0] == "done":
                    _, result, written, out_dir = message
                    state["html"] = written.get("html", "")
                    state["dir"] = out_dir
                    set_running(False)
                    render_result(result, out_dir)
                    open_btn.configure(state="normal")
                    if state["html"] and autoopen_var.get():
                        open_html(state["html"])
                elif message[0] == "error":
                    _, exc, tb = message
                    set_running(False)
                    status.configure(text="扫描失败：%s" % exc, fg=SEV_COLOR["critical"])
                    clear()
                    write("扫描出错\n\n", "title")
                    write("%s\n\n" % exc, "sev_critical")
                    write(tb, "muted")
                    messagebox.showerror("扫描失败", str(exc))
        except queue.Empty:
            pass
        root.after(120, poll)

    def render_result(result, out_dir: str) -> None:
        counts = result.counts()
        clear()
        write("扫描完成", "brand")
        write("   耗时 %.2f 秒\n\n" % result.duration, "muted")
        write("目标  %s\n" % result.root, "muted")
        write("文件  %d 个（跳过 %d）   代码 %d 行   规则 %d 条\n\n"
              % (result.files_scanned, result.files_skipped, result.lines_scanned, result.rules_loaded),
              "muted")

        write("发现 %d 项\n" % len(result.findings), "title")
        for key in ("critical", "high", "medium", "low", "info"):
            if counts.get(key):
                write("  %s %d" % (SEV_LABEL[key], counts[key]), "sev_" + key)
                write("   ")
        write("\n")
        write("风险评分 %d/100（%s）\n\n" % (result.risk_score(), SEV_LABEL[result.risk_level()]), "title")

        if result.by_category():
            parts = []
            for key, value in sorted(result.by_category().items(), key=lambda kv: -kv[1]):
                parts.append("%s %d" % (CATEGORY_LABEL.get(key, key), value))
            write("检测来源  %s\n\n" % " · ".join(parts), "muted")

        if not result.findings:
            write("未发现匹配的问题。\n", "muted")
            write("静态规则覆盖不到业务逻辑缺陷，建议再走一遍人工审计。\n", "muted")
        else:
            write("重点问题（前 20 条）\n", "title")
            for finding in result.findings[:20]:
                write("  [%s] " % SEV_LABEL[finding.severity.value], "sev_" + finding.severity.value)
                write("%s\n" % finding.title, "title")
                write("        %s:%d  %s\n" % (finding.path, finding.line, finding.rule_id), "muted")
            if len(result.findings) > 20:
                write("\n  其余 %d 条见报告\n" % (len(result.findings) - 20), "muted")

        write("\n报告已生成\n", "title")
        for key, path in sorted(written_items(out_dir).items()):
            write("  %-6s %s\n" % (key, path), "muted")
        status.configure(text="完成：%d 项问题，报告在 %s" % (len(result.findings), out_dir), fg=MUTED)

    def written_items(out_dir: str) -> dict:
        mapping = {}
        for key, name in (("html", "audit-report.html"), ("md", "audit-report.md"), ("json", "audit-report.json")):
            path = os.path.join(out_dir, name)
            if os.path.exists(path):
                mapping[key] = path
        return mapping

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
        clear()
        write("正在扫描 %s\n" % target, "muted")
        write("首次运行会稍微慢一点，之后很快。\n", "muted")
        threading.Thread(
            target=worker,
            args=(target, level, sca_var.get(), taint_var.get()),
            daemon=True,
        ).start()

    def do_open() -> None:
        if state["html"]:
            open_html(state["html"])

    def do_folder() -> None:
        if state["dir"]:
            open_in_explorer(state["dir"])
        else:
            open_in_explorer(app_dir())

    scan_btn.configure(command=start_scan)
    open_btn.configure(command=do_open)
    folder_btn.configure(command=do_folder)
    entry.bind("<Return>", lambda _event: start_scan())

    default_dir = os.path.join(app_dir(), "examples", "vulnerable_demo")
    if os.path.isdir(default_dir):
        path_var.set(default_dir)
    else:
        path_var.set(os.getcwd())

    write("选择代码目录后点「开始扫描」。\n\n", "muted")
    write("检测能力\n", "title")
    write("  · 污点分析   request 参数 → SQL/命令/反序列化/路径 的数据流追踪，支持跨函数\n", "muted")
    write("  · 静态规则   83 条 OWASP/CWE 规则，覆盖 7 种语言与 Docker/K8s 配置\n", "muted")
    write("  · 凭证泄露   云厂商密钥、私钥、连接串、高熵字符串\n", "muted")
    write("  · 依赖漏洞   6 类清单比对已知 CVE，可查 OSV\n", "muted")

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
            target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "examples", "vulnerable_demo")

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
        ok = result.files_scanned >= 10 and len(result.findings) >= 60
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
