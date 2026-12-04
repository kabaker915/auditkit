"""打包为单文件 Windows 可执行程序。

用法（在项目根目录）：
    <python> build.py

产物：dist/CodeProof.exe（约 20MB，内置静态资源与示例项目）
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

ARGS = [
    "app.py",
    "--name", "CodeProof",
    "--onefile",
    "--noconfirm",
    "--clean",
    "--console",
    "--add-data", f"{os.path.join(ROOT, 'static')}{os.pathsep}static",
    "--add-data", f"{os.path.join(ROOT, 'samples')}{os.pathsep}samples",
    "--hidden-import", "flask",
    "--hidden-import", "jinja2",
    "--collect-submodules", "scanner",
    "--distpath", os.path.join(ROOT, "dist"),
    "--workpath", os.path.join(ROOT, "build"),
    "--specpath", os.path.join(ROOT, "build"),
]


def main() -> int:
    try:
        import PyInstaller.__main__ as pim
    except ImportError:
        print("缺少 PyInstaller，请先执行：pip install pyinstaller")
        return 1

    print("开始打包 CodeProof …")
    pim.run(ARGS)

    exe = os.path.join(ROOT, "dist", "CodeProof.exe")
    if os.path.exists(exe):
        size = os.path.getsize(exe) / 1024 / 1024
        print(f"\n打包完成：{exe}  ({size:.1f} MB)")
        return 0
    print("\n打包失败：未生成 exe")
    return 2


if __name__ == "__main__":
    sys.exit(main())
