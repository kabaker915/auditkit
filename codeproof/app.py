"""CodeProof · 源码安全审计工作台（本地服务入口）。

打包为单文件 exe 后运行：双击 -> 启动面板（列出将执行的操作）-> 确认启动服务
-> 浏览器工作台 -> 选择项目目录 -> 扫描与实时编辑。
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import uuid
import webbrowser
from datetime import datetime
from urllib.parse import quote

from flask import Flask, jsonify, request, send_from_directory

from scanner import ScanOptions, scan_file_text, scan_project, to_html, to_markdown
from scanner import files as fileutil
from scanner.model import SEVERITY_RANK, score_of, summarize

APP_NAME = "CodeProof"
VERSION = "1.1.0"


def resource_path(rel: str = "") -> str:
    """兼容开发目录与 PyInstaller 解包目录。"""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel) if rel else base


STATIC_DIR = resource_path("static")
app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="/static")
app.config["JSON_AS_ASCII"] = False
app.json.ensure_ascii = False

# 内存态：任务进度 + 各项目最近一次扫描结果
TASKS: dict[str, dict] = {}
LATEST: dict[str, dict] = {}
LOCK = threading.Lock()


# ------------------------------ 工具函数 ------------------------------

def safe_join(root: str, rel: str) -> str:
    """把相对路径限制在项目根目录内，防止 ../ 越权读取。"""
    root_abs = os.path.realpath(root)
    target = os.path.realpath(os.path.join(root_abs, rel.replace("/", os.sep)))
    if target != root_abs and not target.startswith(root_abs + os.sep):
        raise PermissionError("路径越界")
    return target


def api_ok(data: dict | None = None, **kw):
    payload = {"ok": True}
    if data:
        payload.update(data)
    payload.update(kw)
    return jsonify(payload)


def api_err(msg: str, code: int = 400):
    return jsonify({"ok": False, "error": msg}), code


def normalize_root(path: str) -> str:
    p = (path or "").strip().strip('"').strip("'")
    if p.startswith("file://"):
        p = p[7:]
    p = os.path.expanduser(p)
    return os.path.abspath(p)


# ------------------------------ 页面与静态资源 ------------------------------

@app.get("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.get("/api/health")
def health():
    return api_ok({"name": APP_NAME, "version": VERSION, "cwd": os.getcwd(),
                   "sample": resource_path(os.path.join("samples", "vuln_demo"))})


# ------------------------------ 目录浏览 ------------------------------

PROJECT_MARKERS = (".git", "package.json", "requirements.txt", "pom.xml", "go.mod",
                   "composer.json", "pyproject.toml", "Dockerfile", "manage.py")


@app.post("/api/browse")
def browse():
    data = request.get_json(silent=True) or {}
    raw = data.get("path") or os.path.expanduser("~")
    target = normalize_root(raw)
    if not os.path.isdir(target):
        return api_err("目录不存在：" + target)

    dirs = []
    try:
        entries = sorted(os.scandir(target), key=lambda e: e.name.lower())
    except PermissionError:
        return api_err("无权访问该目录")
    for e in entries:
        if not e.is_dir() or e.name.startswith("."):
            continue
        try:
            has_marker = any(os.path.exists(os.path.join(e.path, m)) for m in PROJECT_MARKERS)
        except OSError:
            has_marker = False
        dirs.append({"name": e.name, "path": e.path.replace("\\", "/"), "project": has_marker})

    parent = os.path.dirname(target.rstrip("\\/")) or target
    files = 0
    try:
        files = sum(1 for _ in os.scandir(target) if _.is_file())
    except OSError:
        pass
    return api_ok({"path": target.replace("\\", "/"), "parent": parent.replace("\\", "/"),
                   "dirs": dirs[:300], "files": files,
                   "home": os.path.expanduser("~").replace("\\", "/"),
                   "drives": list_drives()})


def list_drives() -> list[str]:
    if os.name != "nt":
        return ["/"]
    out = []
    for letter in "CDEFGHIJ":
        p = f"{letter}:/"
        if os.path.exists(p):
            out.append(p)
    return out


# ------------------------------ 扫描 ------------------------------

def _run_scan(task_id: str, root: str, options: ScanOptions) -> None:
    def progress(stage: str, done: int, total: int, current: str) -> None:
        with LOCK:
            t = TASKS.get(task_id)
            if not t:
                return
            t["stage"] = stage
            t["done"] = done
            t["total"] = total
            t["current"] = current

    try:
        result = scan_project(root, options, progress)
        with LOCK:
            LATEST[root] = result
            LATEST[root]["ignored"] = []
            TASKS[task_id].update({"status": "done", "result": result})
    except Exception as exc:  # noqa: BLE001
        with LOCK:
            TASKS[task_id].update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})


@app.post("/api/scan")
def api_scan():
    data = request.get_json(silent=True) or {}
    root = normalize_root(data.get("path", ""))
    if not root or not os.path.isdir(root):
        return api_err("请填写一个存在的目录路径")
    if not os.access(root, os.R_OK):
        return api_err("无读取权限：" + root)

    opts = ScanOptions(
        max_files=int(data.get("max_files") or 4000),
        min_severity=data.get("min_severity") or "info",
        excludes=list(data.get("excludes") or []),
        skip_vendor=bool(data.get("skip_vendor", True)),
    )
    task_id = uuid.uuid4().hex[:12]
    with LOCK:
        TASKS[task_id] = {"status": "running", "stage": "discover", "done": 0, "total": 0,
                          "current": "", "root": root, "started": time.time()}
    threading.Thread(target=_run_scan, args=(task_id, root, opts), daemon=True).start()
    return api_ok({"task_id": task_id, "root": root})


@app.get("/api/task/<task_id>")
def api_task(task_id: str):
    with LOCK:
        t = TASKS.get(task_id)
        if not t:
            return api_err("任务不存在", 404)
        return api_ok(t)


# ------------------------------ 文件读写 ------------------------------

@app.get("/api/file")
def api_file():
    root = normalize_root(request.args.get("root", ""))
    rel = request.args.get("path", "").replace("\\", "/")
    try:
        abspath = safe_join(root, rel)
    except PermissionError:
        return api_err("非法路径", 403)
    if not os.path.isfile(abspath):
        return api_err("文件不存在", 404)

    size = os.path.getsize(abspath)
    if size > 2 * 1024 * 1024:
        return api_err("文件超过 2MB，编辑器不予加载")

    content = fileutil.read_text(abspath)
    lang = fileutil.language_of(abspath)
    findings = []
    with LOCK:
        result = LATEST.get(root)
        if result:
            findings = [f for f in result["findings"] if f["file"] == rel]
    return api_ok({
        "path": rel, "content": content, "language": lang,
        "mode": fileutil.CM_MODE.get(lang, "null"),
        "size": size, "lines": content.count("\n") + 1,
        "mtime": datetime.fromtimestamp(os.path.getmtime(abspath)).strftime("%Y-%m-%d %H:%M:%S"),
        "findings": findings,
    })


@app.post("/api/file")
def api_save_file():
    data = request.get_json(silent=True) or {}
    root = normalize_root(data.get("root", ""))
    rel = str(data.get("path", "")).replace("\\", "/")
    content = data.get("content", "")
    try:
        abspath = safe_join(root, rel)
    except PermissionError:
        return api_err("非法路径", 403)
    if not os.path.isfile(abspath):
        return api_err("文件不存在", 404)
    if len(content) > 2 * 1024 * 1024:
        return api_err("内容过大")

    try:
        with open(abspath, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
    except OSError as exc:
        return api_err(f"写入失败：{exc}", 500)

    lang = fileutil.language_of(abspath)
    fresh = scan_file_text(rel, content, lang)

    with LOCK:
        result = LATEST.get(root)
        if result:
            ignored = set(result.get("ignored") or [])
            fresh = [f for f in fresh if f.uid not in ignored]
            others = [f for f in result["findings"] if f["file"] != rel]
            result["findings"] = others + [f.to_dict() for f in fresh]
            result["findings"].sort(
                key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["file"], f["line"]))
            result["stats"] = summarize([_F(**f) for f in result["findings"]])
            result["score"] = score_of([_F(**f) for f in result["findings"]],
                                       result.get("files_total", 1))
            _refresh_files(result)
            _update_tree(result["tree"], rel, len(fresh))
            payload = {"findings": [f.to_dict() for f in fresh],
                       "stats": result["stats"], "score": result["score"],
                       "files": result["files"], "tree": result["tree"]}
        else:
            payload = {"findings": [f.to_dict() for f in fresh]}

    payload["saved_at"] = datetime.now().strftime("%H:%M:%S")
    return api_ok(payload)


class _F:
    """把 dict 伪装成带 severity 属性的对象，供 summarize/score_of 复用。"""

    def __init__(self, **kw):
        self.severity = kw.get("severity", "info")
        self.file = kw.get("file", "")
        self.line = kw.get("line", 0)
        self.risk = 0


def _severity_weight(sev: str) -> int:
    from scanner.model import SEVERITY_WEIGHT
    return SEVERITY_WEIGHT.get(sev, 0)


def _refresh_files(result: dict) -> None:
    by_file: dict[str, list] = {}
    for f in result["findings"]:
        by_file.setdefault(f["file"], []).append(f)
    files = []
    for path, items in by_file.items():
        counts: dict[str, int] = {}
        for f in items:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        files.append({
            "path": path,
            "language": fileutil.language_of(path),
            "risk": sum(_severity_weight(f["severity"]) for f in items),
            "counts": counts, "total": len(items),
            "lines": 0,
        })
    files.sort(key=lambda x: (-x["risk"], x["path"]))
    result["files"] = files
    result["files_with_issues"] = len(files)


def _update_tree(node: dict, rel: str, total: int) -> None:
    """把某文件的告警数同步到目录树（含祖先累计）。"""
    def walk(n: dict, parents: list[dict]) -> bool:
        if n.get("type") == "file" and n.get("path") == rel:
            old = n.get("total", 0)
            n["total"] = total
            for p in parents:
                p["total"] = max(0, p.get("total", 0) - old) + total
            return True
        for c in n.get("children", []):
            if walk(c, parents + [n]):
                return True
        return False

    walk(node, [])


@app.post("/api/analyze")
def api_analyze():
    """实时预览：只分析编辑器里的内容，不写盘、不改动项目。"""
    data = request.get_json(silent=True) or {}
    root = normalize_root(data.get("root", ""))
    rel = str(data.get("path", "")).replace("\\", "/")
    content = data.get("content", "")
    if not root or not os.path.isdir(root):
        return api_err("项目路径无效")
    try:
        safe_join(root, rel)
    except PermissionError:
        return api_err("非法路径", 403)
    if len(content) > 2 * 1024 * 1024:
        return api_err("内容过大")

    lang = fileutil.language_of(rel)
    findings = scan_file_text(rel, content, lang)
    return api_ok({"findings": [f.to_dict() for f in findings], "language": lang})


@app.post("/api/ignore")
def api_ignore():
    data = request.get_json(silent=True) or {}
    root = normalize_root(data.get("root", ""))
    uid = data.get("uid", "")
    with LOCK:
        result = LATEST.get(root)
        if not result:
            return api_err("尚未扫描该项目", 404)
        ignored = set(result.get("ignored") or [])
        if uid:
            ignored.add(uid)
        result["ignored"] = list(ignored)
        result["findings"] = [f for f in result["findings"] if f["uid"] not in ignored]
        result["stats"] = summarize([_F(**f) for f in result["findings"]])
        result["score"] = score_of([_F(**f) for f in result["findings"]],
                                   result.get("files_total", 1))
        _refresh_files(result)
        return api_ok({"stats": result["stats"], "score": result["score"],
                       "files": result["files"], "ignored": len(ignored)})


# ------------------------------ 报告导出 ------------------------------

@app.get("/api/report")
def api_report():
    root = normalize_root(request.args.get("root", ""))
    fmt = (request.args.get("fmt") or "md").lower()
    with LOCK:
        result = LATEST.get(root)
    if not result:
        return api_err("尚未扫描该项目", 404)
    if fmt == "json":
        return jsonify(result)
    if fmt == "html":
        return to_html(result), 200, {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Disposition": "inline; filename=codeproof-report.html",
        }
    return to_markdown(result), 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": "inline; filename=codeproof-report.md",
    }


@app.post("/api/shutdown")
def api_shutdown():
    def bye() -> None:
        time.sleep(0.4)
        os._exit(0)
    threading.Thread(target=bye, daemon=True).start()
    return api_ok({"bye": True})


# ------------------------------ 启动 ------------------------------

def port_free(port: int) -> bool:
    """探测端口是否可绑定（用于启动面板的「检测占用」）。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def pick_port(start: int = 8420) -> int:
    for port in range(start, start + 40):
        if port_free(port):
            return port
    return start


def banner(url: str) -> None:
    print("=" * 62)
    print(f"  {APP_NAME} v{VERSION} · 源码安全审计工作台")
    print(f"  服务地址: {url}")
    print("  关闭窗口即停止服务（或按 Ctrl+C）")
    print("=" * 62)


def serve(port: int) -> None:
    """在后台线程里跑 werkzeug，返回句柄由调用方持有以便停止。"""
    from werkzeug.serving import make_server

    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> None:
    suggested = pick_port()
    sample_dir = resource_path(os.path.join("samples", "vuln_demo"))
    no_browser = os.environ.get("CODEPROOF_NO_BROWSER") == "1"

    # ---------- 无界面模式：直接启动（兼容命令行 / 自动化 / 无显示环境 / 无 Tk 的 Python） ----------
    import launcher as launcher_mod

    if not launcher_mod.has_display():
        port = suggested
        url = f"http://127.0.0.1:{port}/"
        banner(url)
        if not no_browser:
            threading.Timer(0.9, lambda: webbrowser.open(url)).start()
        app.run(host="127.0.0.1", port=port, debug=False, threaded=True,
                use_reloader=False)
        return

    # ---------- 图形模式：先确认再启动 ----------
    holder: dict = {}

    def start_service(choice: dict) -> None:
        port = int(choice.get("port") or suggested)
        url = f"http://127.0.0.1:{port}/"
        if choice.get("scan_path"):
            url += "?path=" + quote(choice["scan_path"], safe="")
        try:
            srv = serve(port)
        except OSError as exc:
            holder["panel"].fail(f"启动失败：端口 {port} 不可用（{exc}）")
            return
        holder["server"] = srv
        holder["panel"].attach_server(srv, url)
        banner(url)
        if choice.get("open_browser") and not no_browser:
            threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    import launcher as launcher_mod
    panel = launcher_mod.LauncherPanel(suggested, sample_dir,
                                       open_browser_default=not no_browser,
                                       on_start=start_service, probe_port=port_free)
    holder["panel"] = panel
    panel.root.mainloop()

    # 面板关闭 -> 退出进程（服务线程为 daemon，随之结束）
    if holder.get("server") is not None:
        try:
            holder["server"].shutdown()
        except Exception:  # noqa: BLE001
            pass
    os._exit(0)


if __name__ == "__main__":
    main()
