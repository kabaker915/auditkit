"""打包 auditkit 发布包。

用法：
    python build_release.py

产物：
    dist/auditkit-1.0.0.zip
    dist/auditkit-1.0.0.zip.sha256

只收源码、示例、测试与预生成的演示报告，排除缓存与中间产物；
run.sh 强制转成 LF 换行并保留执行位，避免 Linux 下出现 $'\r' 报错。
"""
from __future__ import annotations

import hashlib
import os
import sys
import time
import zipfile

VERSION = "1.0.0"
ROOT = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(ROOT, "dist")
PKG = "auditkit-%s" % VERSION

TOP_FILES = [
    "auditkit.py",
    "auditkit_gui.py",
    "auditkit_editor.py",
    "README.md",
    "QUICKSTART.txt",
    "使用说明.txt",
    "pyproject.toml",
    "run.sh",
    "run.bat",
]
SOURCE_DIRS = ["auditkit", "examples", "tests"]
EXTRA_FILES = ["reports/audit-report.html", "reports/audit-report.md"]

EXECUTABLE = {"run.sh"}
SKIP_DIRS = {"__pycache__", ".pytest_cache", ".git", ".mypy_cache", ".ruff_cache", "dist"}
SKIP_EXT = {".pyc", ".pyo", ".DS_Store"}


def iter_files():
    """产出 (绝对路径, 包内相对路径)。"""
    for name in TOP_FILES:
        path = os.path.join(ROOT, name)
        if os.path.isfile(path):
            yield path, name
        else:
            print("  [warn] 缺少文件: %s" % name)

    for name in EXTRA_FILES:
        path = os.path.join(ROOT, name.replace("/", os.sep))
        if os.path.isfile(path):
            yield path, name

    for base in SOURCE_DIRS:
        base_path = os.path.join(ROOT, base)
        if not os.path.isdir(base_path):
            print("  [warn] 缺少目录: %s" % base)
            continue
        for current, dirs, files in os.walk(base_path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                if os.path.splitext(name)[1] in SKIP_EXT:
                    continue
                abs_path = os.path.join(current, name)
                rel = os.path.relpath(abs_path, ROOT).replace(os.sep, "/")
                yield abs_path, rel


def build() -> str:
    os.makedirs(DIST, exist_ok=True)
    out_path = os.path.join(DIST, PKG + ".zip")
    timestamp = time.localtime()[:6]
    count = 0
    total_bytes = 0

    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for abs_path, rel in iter_files():
            with open(abs_path, "rb") as handle:
                data = handle.read()
            if rel.endswith(".sh"):
                # 换行统一为 LF，否则 Linux 下 bash 会报 $'\r': command not found
                data = data.replace(b"\r\n", b"\n")
            info = zipfile.ZipInfo("%s/%s" % (PKG, rel), date_time=timestamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # 标记为 Unix，让 unzip 识别权限位
            info.external_attr = (0o755 if rel in EXECUTABLE else 0o644) << 16
            archive.writestr(info, data)
            count += 1
            total_bytes += len(data)

    digest = hashlib.sha256()
    with open(out_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    sha = digest.hexdigest()

    sha_path = out_path + ".sha256"
    with open(sha_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("%s  %s\n" % (sha, os.path.basename(out_path)))

    size_kb = os.path.getsize(out_path) / 1024
    print("打包完成")
    print("  文件    %d 个（原始 %.1f KB）" % (count, total_bytes / 1024))
    print("  压缩包  %s（%.1f KB）" % (out_path, size_kb))
    print("  SHA256  %s" % sha)
    return out_path


if __name__ == "__main__":
    sys.exit(0 if build() else 1)
