"""打包 Windows 单文件 exe，并组装成绿色版目录 + zip。

前置：需要一个装了 PyInstaller 的 Python 环境
    pip install pyinstaller

用法：
    python build_exe.py

产物：
    dist/auditkit-1.0.0-win64/          绿色版目录，双击 auditkit.exe 即可
    dist/auditkit-1.0.0-win64.zip       可直接分发的压缩包
    dist/auditkit-1.0.0-win64.zip.sha256
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import zipfile

VERSION = "1.0.0"
ROOT = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(ROOT, "dist")
WORK = os.path.join(DIST, "_build")
PORTABLE_NAME = "auditkit-%s-win64" % VERSION
PORTABLE = os.path.join(DIST, PORTABLE_NAME)
EXE_NAME = "auditkit.exe"


def log(message: str) -> None:
    print("  %s" % message, flush=True)


def check_pyinstaller() -> None:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("[x] 当前 Python 没有 PyInstaller：%s" % sys.executable)
        print("    pip install pyinstaller")
        sys.exit(2)


def run_pyinstaller() -> None:
    data_file = os.path.join(ROOT, "auditkit", "vulndb.json")
    if not os.path.isfile(data_file):
        print("[x] 找不到 %s" % data_file)
        sys.exit(2)

    command = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--onefile", "--windowed",
        "--name", "auditkit",
        "--add-data", "%s%s." % (data_file, os.pathsep),
        "--distpath", os.path.join(WORK, "dist"),
        "--workpath", os.path.join(WORK, "work"),
        "--specpath", WORK,
        os.path.join(ROOT, "auditkit_gui.py"),
    ]
    log("调用 PyInstaller（首次约 1-2 分钟）")
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        tail = (result.stdout or "")[-2500:] + (result.stderr or "")[-1500:]
        print("[x] 打包失败：\n%s" % tail)
        sys.exit(1)

    built = os.path.join(WORK, "dist", EXE_NAME)
    if not os.path.isfile(built):
        print("[x] 未找到产物 %s" % built)
        sys.exit(1)
    log("exe 生成：%.1f MB" % (os.path.getsize(built) / 1024 / 1024))


def assemble() -> None:
    if os.path.isdir(PORTABLE):
        shutil.rmtree(PORTABLE)
    os.makedirs(PORTABLE)

    shutil.copy2(os.path.join(WORK, "dist", EXE_NAME), os.path.join(PORTABLE, EXE_NAME))
    log("复制 %s" % EXE_NAME)

    examples_src = os.path.join(ROOT, "examples")
    if os.path.isdir(examples_src):
        shutil.copytree(examples_src, os.path.join(PORTABLE, "examples"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        log("复制 examples（示例代码）")

    guide = os.path.join(ROOT, "使用说明.txt")
    if os.path.isfile(guide):
        shutil.copy2(guide, os.path.join(PORTABLE, "使用说明.txt"))
        log("复制 使用说明.txt")

    # 源码一并带上：命令行版（Windows 无 Python 时不可用）与交付审阅
    source_dir = os.path.join(PORTABLE, "源码")
    os.makedirs(source_dir)
    shutil.copy2(os.path.join(ROOT, "auditkit.py"), source_dir)
    shutil.copy2(os.path.join(ROOT, "README.md"), source_dir)
    shutil.copy2(os.path.join(ROOT, "QUICKSTART.txt"), source_dir)
    shutil.copytree(os.path.join(ROOT, "auditkit"), os.path.join(source_dir, "auditkit"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copytree(os.path.join(ROOT, "tests"), os.path.join(source_dir, "tests"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    log("复制 源码/（命令行版与测试）")

    os.makedirs(os.path.join(PORTABLE, "audit-reports"), exist_ok=True)
    keep = os.path.join(PORTABLE, "audit-reports", "把扫描报告放这里.txt")
    with open(keep, "w", encoding="utf-8") as handle:
        handle.write("双击 auditkit.exe 扫描后，报告会写在这个目录。\n")


def make_zip() -> str:
    zip_path = os.path.join(DIST, PORTABLE_NAME + ".zip")
    if os.path.exists(zip_path):
        os.remove(zip_path)
    count = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for current, dirs, files in os.walk(PORTABLE):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for name in files:
                if name.endswith(".pyc"):
                    continue
                abs_path = os.path.join(current, name)
                rel = os.path.relpath(abs_path, os.path.dirname(PORTABLE)).replace(os.sep, "/")
                archive.write(abs_path, rel)
                count += 1

    digest = hashlib.sha256()
    with open(zip_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    sha = digest.hexdigest()
    with open(zip_path + ".sha256", "w", encoding="utf-8", newline="\n") as handle:
        handle.write("%s  %s\n" % (sha, os.path.basename(zip_path)))

    log("打包 %d 个文件，zip %.1f MB" % (count, os.path.getsize(zip_path) / 1024 / 1024))
    log("SHA256 %s" % sha)
    return zip_path


def main() -> int:
    check_pyinstaller()
    os.makedirs(DIST, exist_ok=True)
    print("开始打包 auditkit %s（Windows 单文件）" % VERSION)
    run_pyinstaller()
    assemble()
    zip_path = make_zip()
    print("\n完成：%s" % zip_path)
    print("目录：%s" % PORTABLE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
