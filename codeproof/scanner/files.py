"""源码文件发现、语言识别与安全读取。"""
from __future__ import annotations

import os
from typing import Iterator, List, Tuple

MAX_FILE_BYTES = 2 * 1024 * 1024  # 单文件 2MB 上限，避免卡死

# 扩展名 -> 语言
EXT_LANGUAGE = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".vue": "javascript",
    ".php": "php", ".phtml": "php", ".php5": "php",
    ".java": "java", ".jsp": "java",
    ".go": "go",
    ".rb": "ruby", ".sh": "shell", ".bash": "shell",
    ".sql": "sql", ".html": "html", ".htm": "html",
    ".jspx": "java", ".xml": "xml",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json",
    ".env": "conf", ".ini": "conf", ".conf": "conf", ".properties": "conf",
    ".tf": "conf", ".toml": "conf", ".cfg": "conf",
    ".pem": "key", ".key": "key", ".p12": "key", ".pfx": "key",
}

# 特殊文件名
NAME_LANGUAGE = {
    "dockerfile": "docker",
    ".env": "conf",
    ".env.local": "conf",
    ".env.production": "conf",
    "id_rsa": "key",
    "id_dsa": "key",
    "id_ed25519": "key",
}

# CodeMirror 编辑器语法模式
CM_MODE = {
    "python": "python",
    "javascript": "javascript",
    "php": "php",
    "java": "clike",
    "go": "go",
    "ruby": "ruby",
    "shell": "shell",
    "sql": "sql",
    "html": "htmlmixed",
    "xml": "xml",
    "yaml": "yaml",
    "json": "javascript",
    "conf": "properties",
    "key": "null",
    "docker": "dockerfile",
    "text": "null",
}

# 不进入的目录
DEFAULT_EXCLUDES = {
    ".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", "venv", "env",
    ".idea", ".vscode", "dist", "build", "target", "vendor", ".next", ".nuxt",
    "coverage", ".pytest_cache", ".mypy_cache", ".ruff_cache", "site-packages",
    "bower_components", ".gradle", ".terraform", "obj", "bin",
}


def language_of(path: str) -> str:
    name = os.path.basename(path).lower()
    if name in NAME_LANGUAGE:
        return NAME_LANGUAGE[name]
    if name.startswith(".env"):
        return "conf"
    ext = os.path.splitext(name)[1]
    return EXT_LANGUAGE.get(ext, "text")


def is_scannable(path: str) -> bool:
    lang = language_of(path)
    if lang == "text":
        return False
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return False
    except OSError:
        return False
    return True


def read_text(path: str) -> str:
    """按 UTF-8 读取，失败回退 GBK，最后容错替换。"""
    for enc in ("utf-8", "utf-8-sig", "gbk"):
        try:
            with open(path, "r", encoding=enc) as fh:
                return fh.read()
        except UnicodeDecodeError:
            continue
        except OSError:
            return ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


# 打包/压缩后的第三方库（如 bootstrap.js / wangeditor/index.js），体积大且非项目代码
VENDOR_SIZE_BYTES = 200 * 1024


def _looks_vendored(abspath: str, rel: str) -> bool:
    """粗判第三方库：路径含 plugins/vendor/lib 段，或单文件超过 200KB。"""
    parts = [p.lower() for p in rel.split("/")[:-1]]
    if any(p in ("plugins", "plugin", "vendor", "vendors", "libs", "third_party", "thirdparty") for p in parts):
        return True
    try:
        return os.path.getsize(abspath) > VENDOR_SIZE_BYTES
    except OSError:
        return False


def walk_source_files(root: str, max_files: int = 4000,
                      excludes: set | None = None,
                      skip_vendor: bool = False) -> List[Tuple[str, str]]:
    """返回 [(绝对路径, 相对 POSIX 路径)]，跳过依赖目录与二进制文件。"""
    root = os.path.abspath(root)
    ex = set(DEFAULT_EXCLUDES)
    if excludes:
        ex |= {e.lower() for e in excludes}
    out: List[Tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in ex and not d.startswith(".")
        )
        if skip_vendor:
            dirnames[:] = [d for d in dirnames if d.lower() not in ("plugins", "vendor", "libs", "third_party")]
        for fn in sorted(filenames):
            if fn.endswith((".min.js", ".min.css", ".map", ".pyc", ".class", ".so", ".dll", ".exe")):
                continue
            abspath = os.path.join(dirpath, fn)
            if not is_scannable(abspath):
                continue
            rel = os.path.relpath(abspath, root).replace("\\", "/")
            if skip_vendor and _looks_vendored(abspath, rel):
                continue
            out.append((abspath, rel))
            if len(out) >= max_files:
                return out
    return out


def iter_lines(text: str) -> Iterator[Tuple[int, str]]:
    for i, line in enumerate(text.splitlines(), start=1):
        yield i, line
