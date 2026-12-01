"""通用工具：语言识别、片段提取、版本比较、忽略文件解析。"""
from __future__ import annotations

import fnmatch
import os
import re

# 扩展名 -> 语言标识（与内置规则里 languages 字段对应）
EXT_LANGUAGE = {
    ".py": "python",
    ".pyw": "python",
    ".java": "java",
    ".kt": "java",
    ".kts": "java",
    ".php": "php",
    ".phtml": "php",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".vue": "javascript",
    ".go": "go",
    ".rb": "ruby",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".xml": "xml",
    ".sh": "shell",
    ".bash": "shell",
    ".sql": "sql",
    ".tf": "terraform",
    ".env": "dotenv",
    ".ini": "ini",
    ".conf": "config",
    ".properties": "properties",
}

SPECIAL_FILES = {
    "dockerfile": "docker",
    "makefile": "make",
    "gemfile": "ruby",
    "pom.xml": "xml",
}

# 默认跳过的目录：体积大、非源码或属于依赖缓存
DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "node_modules", "bower_components",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    "venv", ".venv", "env", ".env.d", "site-packages", "dist", "build",
    "target", "out", "bin", "obj", "vendor", "coverage", "htmlcov",
    ".next", ".nuxt", ".cache", "logs", "reports_out",
}

# 默认跳过的文件：压缩产物、二进制、锁文件（锁文件另行由 SCA 处理）
DEFAULT_EXCLUDE_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "composer.lock", "go.sum", "Cargo.lock",
}

BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svgz",
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".jar", ".war", ".class",
    ".exe", ".dll", ".so", ".dylib", ".pyc", ".pyo", ".woff", ".woff2",
    ".ttf", ".eot", ".mp3", ".mp4", ".avi", ".mov", ".db", ".sqlite",
}


def detect_language(path: str) -> str:
    """根据文件名/扩展名推断语言。"""
    name = os.path.basename(path).lower()
    if name in SPECIAL_FILES:
        return SPECIAL_FILES[name]
    if name.startswith("dockerfile"):
        return "docker"
    if name in (".env", ".env.local", ".env.production", ".env.example"):
        return "dotenv"
    if name.endswith(".env"):
        return "dotenv"
    if re.match(r"^requirements[-_.\w]*\.txt$", name):
        return "requirements"
    if name in ("gemfile", "rakefile"):
        return "ruby"
    _, ext = os.path.splitext(name)
    return EXT_LANGUAGE.get(ext, "")


def is_binary_name(path: str) -> bool:
    _, ext = os.path.splitext(path.lower())
    return ext in BINARY_EXT


def looks_binary(sample: bytes) -> bool:
    """读前 4KB 判断是否二进制：出现 NUL 字节或不可解码比例过高。"""
    if b"\x00" in sample:
        return True
    if not sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def read_text(path: str, limit: int = 4 * 1024 * 1024) -> str | None:
    """安全读取文本文件，失败返回 None。"""
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    for encoding in ("utf-8", "utf-8-sig", "gbk", "latin-1"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None


def extract_snippet(lines: list[str], line_no: int, radius: int = 2) -> str:
    """取命中行上下若干行，命中行用 >> 标记。"""
    if not lines:
        return ""
    start = max(0, line_no - 1 - radius)
    end = min(len(lines), line_no + radius)
    out = []
    for idx in range(start, end):
        marker = ">>" if idx == line_no - 1 else "  "
        out.append("%s %4d | %s" % (marker, idx + 1, lines[idx].rstrip()))
    return "\n".join(out)


def strip_comment(line: str, language: str) -> str:
    """去掉行尾注释，用于判断"命中位置是否只在注释里"。"""
    stripped = line.strip()
    if not stripped:
        return ""
    markers = {
        "python": ("#",),
        "ruby": ("#",),
        "shell": ("#",),
        "yaml": ("#",),
        "php": ("//", "#"),
        "java": ("//",),
        "javascript": ("//",),
        "typescript": ("//",),
        "go": ("//",),
        "c": ("//",),
        "cpp": ("//",),
        "csharp": ("//",),
    }.get(language, ("//", "#"))
    if stripped.startswith("#!"):
        return ""
    for marker in markers:
        if stripped.startswith(marker) or stripped.startswith("*"):
            return ""
    return stripped


_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


def looks_like_hash(value: str) -> bool:
    """纯十六进制且长度像哈希（md5/sha1/sha256），用于降低密钥误报。"""
    return bool(_HEX_RE.match(value.strip()))


def version_tuple(version: str) -> tuple:
    """把版本号转成可比较元组，处理 1.2.3-rc1 / 1.2.3b1 / 2.0 这类写法。"""
    version = (version or "").strip().lstrip("vV=")
    if not version:
        return ()
    main, _, pre = version.partition("-")
    parts: list[tuple[int, str]] = []
    for chunk in re.split(r"[.]", main):
        match = re.match(r"^(\d+)([a-zA-Z]*)(\d*)$", chunk)
        if match:
            num = int(match.group(1))
            suffix = (match.group(2) or "").lower()
            if suffix:
                # 1.2.3b1 -> 主版本 1.2.3，带预发布标记，排序时排在同版本正式版之前
                pre_order = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2, "rc": 3}
                parts.append((num, "pre%d" % pre_order.get(suffix, 1)))
            else:
                parts.append((num, "zzz"))
        else:
            parts.append((0, "zzz"))
    if pre:
        parts.append((0, "pre0"))
    return tuple(parts)


def compare_versions(left: str, right: str) -> int:
    """-1 / 0 / 1 比较两个版本号。"""
    a, b = version_tuple(left), version_tuple(right)
    length = max(len(a), len(b))
    for idx in range(length):
        av = a[idx] if idx < len(a) else (0, "zzz")
        bv = b[idx] if idx < len(b) else (0, "zzz")
        if av[0] != bv[0]:
            return -1 if av[0] < bv[0] else 1
        if av[1] != bv[1]:
            return -1 if av[1] < bv[1] else 1
    return 0


def match_constraint(version: str, constraint: str) -> bool:
    """判断版本是否落在约束内，支持 ">=1.0 <2.0" 与 "^1.2.3" / "~1.2" 简易写法。"""
    constraint = (constraint or "").strip()
    if not constraint or constraint == "*":
        return True
    if constraint.startswith("^"):
        base = constraint[1:]
        if compare_versions(version, base) < 0:
            return False
        parts = [int(p) for p in re.findall(r"\d+", base)[:3]]
        while len(parts) < 3:
            parts.append(0)
        upper = "%d.0.0" % (parts[0] + 1)
        return compare_versions(version, upper) < 0
    if constraint.startswith("~"):
        base = constraint[1:]
        if compare_versions(version, base) < 0:
            return False
        parts = [int(p) for p in re.findall(r"\d+", base)[:3]]
        while len(parts) < 3:
            parts.append(0)
        upper = "%d.%d.0" % (parts[0], parts[1] + 1)
        return compare_versions(version, upper) < 0

    tokens = [t for t in re.split(r"[\s,]+", constraint) if t]
    for token in tokens:
        match = re.match(r"^(<=|>=|==|!=|<|>)\s*([0-9][0-9a-zA-Z.\-_]*)$", token)
        if not match:
            continue
        operator, target = match.group(1), match.group(2)
        cmp_result = compare_versions(version, target)
        ok = {
            "<": cmp_result < 0,
            "<=": cmp_result <= 0,
            ">": cmp_result > 0,
            ">=": cmp_result >= 0,
            "==": cmp_result == 0,
            "!=": cmp_result != 0,
        }[operator]
        if not ok:
            return False
    return True


def load_gitignore(root: str) -> list[str]:
    """读取根目录 .gitignore，转成用于 fnmatch 的模式列表（不做嵌套继承）。"""
    path = os.path.join(root, ".gitignore")
    if not os.path.isfile(path):
        return []
    patterns: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or line.startswith("#") or line.startswith("!"):
                    continue
                line = line.rstrip("/")
                if line.startswith("/"):
                    line = line[1:]
                patterns.append(line)
    except OSError:
        return []
    return patterns


def matches_any(rel_path: str, name: str, patterns: list[str]) -> bool:
    """rel_path 使用 / 分隔；同时匹配完整相对路径与文件名。"""
    rel_path = rel_path.replace(os.sep, "/")
    for pattern in patterns:
        if not pattern:
            continue
        if fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(name, pattern):
            return True
        if "**" in pattern and fnmatch.fnmatch(rel_path, pattern.replace("**/", "")):
            return True
    return False
